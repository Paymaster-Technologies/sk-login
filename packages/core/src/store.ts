// Store for sign-in and data requests. A request lives for minutes, hence
// process memory by default. Several replicas need a shared implementation
// of this same interface (@paymastech/sk-login-redis, or your own): the
// browser and the phone are different clients, no balancer can keep them
// on one process. A record must survive JSON.stringify, including the
// `user` from the admission decision.
//
// A shared store hands out copies, so two requests may read the same
// record and both try to change it. The core therefore writes every change
// under the revision it read (`rev`): the store accepts the write only if
// the record still has that revision. This is what keeps the code attempt
// limit and "the result is handed over once" true on several replicas.

import type { RequestContext } from './context.js';

export type PendingState = 'new' | 'challenged' | 'authenticated' | 'denied' | 'cancelled' | 'used';

/** What every stored request has: the key and the revision. */
export interface SidEntry {
  sid: string;
  /** Revision: the core adds one with every write. The store compares it, never changes it. */
  rev: number;
}

export interface Pending<User = unknown> extends SidEntry {
  createdAt: number;
  /** Request deadline; a settled one (authenticated/denied/cancelled) lives
   *  one more TTL so the browser has time to pick up the outcome. */
  expiresAt: number;
  state: PendingState;
  /** The browser that received the sid (for challenge v2). */
  ctx?: RequestContext;
  /** Authenticated address of the request sender (after step 3). */
  sender?: string;
  code?: string;
  codeAttempts: number;
  /** Admitted user (state authenticated): for the session. */
  user?: User;
  /** Why access was refused (state denied). */
  denied?: string;
}

/**
 * Store keyed by sid; the same shape serves sign-in requests
 * (`PendingStore`) and data requests (`DataRequestStore` in request.ts).
 *
 * `set` and `delete` take the revision the caller read. With it the
 * operation goes through only if the stored record has exactly that `rev`;
 * otherwise (another revision, no record, an expired one) nothing changes
 * and the answer is `false`. The comparison and the write must be one
 * atomic step of the store (a Lua script in Redis, `UPDATE … WHERE rev = ?`
 * in SQL): a `get` followed by a `set` is not. Without a revision the
 * operation is unconditional and answers `true`: the core writes a new
 * request that way.
 */
export interface SidStore<Entry extends SidEntry> {
  /** A copy of the record, or `undefined` when there is none or it expired. */
  get(sid: string): Promise<Entry | undefined>;
  /** `ttlMs` is how long until the record must be dropped (with a margin for polling). */
  set(entry: Entry, ttlMs: number, expectedRev?: number): Promise<boolean>;
  delete(sid: string, expectedRev?: number): Promise<boolean>;
}

export type PendingStore<User = unknown> = SidStore<Pending<User>>;

/** What a step does with the record it changed: write it back or drop it;
 *  `done` gives the answer (or throws the refusal) once that went through. */
export interface Change<T> {
  write: 'set' | 'delete';
  done: () => T;
}

/**
 * One change of a stored request: read (`load` throws when the request is
 * gone), let `step` check the state and change the record, write under the
 * revision that was read. When another request got to the record first,
 * the whole thing runs again on the fresh record, and `step` then sees the
 * new state (and usually refuses). `saved` is called after a `set` that
 * went through.
 */
export async function changeEntry<Entry extends SidEntry, T>(
  store: SidStore<Entry>,
  load: () => Promise<Entry>,
  ttlMs: (entry: Entry) => number,
  step: (entry: Entry) => Change<T> | Promise<Change<T>>,
  saved?: (entry: Entry) => void | Promise<void>,
): Promise<T> {
  for (;;) {
    const entry = await load();
    const read = entry.rev;
    const change = await step(entry);
    entry.rev = read + 1;
    if (change.write === 'delete') {
      if (await store.delete(entry.sid, read)) return change.done();
    } else if (await store.set(entry, ttlMs(entry), read)) {
      await saved?.(entry);
      return change.done();
    }
  }
}

/** Process memory: expired records are swept on every access. Hands out and
 *  keeps copies, as a shared store does. */
export class MemorySidStore<Entry extends SidEntry> implements SidStore<Entry> {
  private readonly map = new Map<string, { entry: Entry; dropAt: number }>();

  constructor(private readonly now: () => number = Date.now) {}

  async get(sid: string): Promise<Entry | undefined> {
    this.sweep();
    const kept = this.map.get(sid);
    return kept && structuredClone(kept.entry);
  }

  async set(entry: Entry, ttlMs: number, expectedRev?: number): Promise<boolean> {
    if (expectedRev !== undefined && !this.holds(entry.sid, expectedRev)) return false;
    this.map.set(entry.sid, { entry: structuredClone(entry), dropAt: this.now() + ttlMs });
    return true;
  }

  async delete(sid: string, expectedRev?: number): Promise<boolean> {
    if (expectedRev !== undefined && !this.holds(sid, expectedRev)) return false;
    this.map.delete(sid);
    return true;
  }

  private holds(sid: string, rev: number): boolean {
    this.sweep();
    return this.map.get(sid)?.entry.rev === rev;
  }

  get size(): number {
    this.sweep();
    return this.map.size;
  }

  private sweep(): void {
    const now = this.now();
    for (const [sid, { dropAt }] of this.map) if (dropAt <= now) this.map.delete(sid);
  }
}

export class MemoryPendingStore<User = unknown> extends MemorySidStore<Pending<User>> {}
