// Data request from the Secret Keeper vault, server side (secret_keeper:
// docs/protocol.md § 4.6). The service asks for a record of type `kind`
// (a card, a login, personal data) and the app hands it over in an sk-data
// envelope. The envelopes mirror sign-in; the data travels only in the third.
//
// Steps:
//   1. A page with a session calls init(kind, owner, ctx, fields): a one-time
//      sid and the payload
//      `https://secretkeeper.net/request?v=1&sid=…&site=<site>&address=<sk1…>&kind=…`
//      (a QR for another device, `sk://request?…` for the same one); the
//      app derives the endpoint `https://<site>/sk/request` from the site.
//      `fields` narrows the request to a part of the kind dictionary and
//      goes to the link as `&fields=<k1>,<k2>`; without it the request set
//      is the whole dictionary.
//   2. The app POSTs an sk-data-request envelope (empty text, meta.data
//      {target, v, sid, kind, fields}) to the data endpoint. The decrypt
//      authenticates the address; `fields` is the request set as the app
//      understood it, the server does not check it. The reply
//      is an sk-data-challenge envelope with a one-time code (challenge v2
//      with the browser context when the app asks for it, as in sign-in,
//      after the lines the service gave to init about the request itself:
//      the shop, the amount).
//   3. The app POSTs an sk-data envelope: the code in meta.data.code, the
//      same `fields`, the field values as JSON in text. Code matched: the
//      values of the keys issued for the sid wait in memory (any other key
//      in the text is ignored, the card CVV of older app builds included),
//      state filled, reply 204. A refusal is a 4xx JSON {error, message} as in sign-in.
//   4. The page polls: on filled it receives the values once (the request
//      moves to used and is wiped); another session never sees the request.
//   "Cancel" on the confirmation sheet: an sk-data-cancel envelope (empty
//   text, meta.data {target, v, sid} without kind) from the request sender
//   while in challenged moves it to cancelled, reply 204.
//
// The service's own record (a draft): `kind` may be the service's own type
// `<host>:<name>`, the `type` of a record it gave to the vault (§ 4.8). The
// app then offers only the records this site saved under this type and
// sends one back as a packet with that one record, in the form the service
// gave it in. `fields` names the `key`s wanted; without it the whole
// record comes. On filled the page gets `record` and, for the fields that
// have a `key`, the same values by key in `values`. The mask of the test
// mode does not apply: this is the service's own data.
//
// There is no access list here: such a form usually lives on a page
// without sign-in (card payment, registration), any address may hand over
// a record. The values live only in the store until the first poll that
// returns them: never log them and never persist them.

import { createHash, randomBytes } from 'node:crypto';

import {
  CHALLENGE_V1,
  challengePlaintext,
  challengeVersion,
  describeContext,
  type ContextItem,
  type Describe,
  type GeoLookup,
  type RequestContext,
} from './context.js';
import { decryptEnvelope, encryptEnvelope, extractArmor, senderAddressFromArmor } from './crypto/envelope.js';
import type { IdentityKeys } from './crypto/identity.js';
import { type Lang, type Messages, mergeMessages } from './i18n.js';
import { DEFAULT_SID_TTL_MS, LoginError, codeMatches, generateCode, reportState, wrongCode } from './login.js';
import { SK_LOGIN_VERSION, type Service, type ServiceOptions, resolveService } from './payload.js';
import { SAVE_LIMITS, type SaveRecord, isFieldKey, isOwnType, returnedRecord } from './save.js';
import { type Change, MemorySidStore, type SidEntry, type SidStore, changeEntry } from './store.js';

/** Secret Keeper dispatcher page for data requests: universal link. */
export const SK_REQUEST_URL = 'https://secretkeeper.net/request';
/** Custom app scheme for the button on the same device. */
export const SK_REQUEST_SCHEME_URL = 'sk://request';

/** Vault record types and their request dictionaries (protocol § 4.6): the
 *  keys a service may receive, not every field of the record. The card
 *  security code (`cvv`) stays in the vault and is never handed over: the
 *  payer types it on the page. A request can be narrowed to a part of the
 *  dictionary (`fields`), never widened. */
export const KINDS = {
  'login-password': ['site', 'login', 'password'],
  'card-details': ['holder', 'pan', 'exp', 'billingAddress'],
  'personal-data': ['name', 'birthdate', 'phone', 'email', 'address'],
} as const;

export type Kind = keyof typeof KINDS;
export const KIND_IDS = Object.keys(KINDS) as Kind[];

export function isKind(value: unknown): value is Kind {
  return typeof value === 'string' && value in KINDS;
}

/**
 * The request set for `kind`: the whole dictionary, or the keys the site
 * asked for, in dictionary order. No list and an empty list both mean the
 * whole dictionary: the site narrowed nothing. `undefined` when `asked` is
 * not a list or names a key outside the dictionary (`cvv` included): the
 * protocol does not hand that over, and the app refuses such a link.
 */
export function requestFields(kind: Kind, asked?: unknown): string[] | undefined {
  const dictionary: readonly string[] = KINDS[kind];
  if (asked === undefined) return [...dictionary];
  if (!Array.isArray(asked) || !asked.every((key) => dictionary.includes(key))) return undefined;
  if (asked.length === 0) return [...dictionary];
  return dictionary.filter((key) => asked.includes(key));
}

/**
 * The request set for the service's own type: the `key` names of the
 * fields wanted, in the order given, without repeats. No list and an empty
 * list both mean the whole record, its fields without a `key` included.
 * `undefined` when `asked` is not a list of names by the rules of a packet
 * `key` or holds more names than a record has fields: the app refuses such
 * a link.
 */
export function ownTypeFields(asked?: unknown): string[] | undefined {
  if (asked === undefined) return [];
  if (!Array.isArray(asked) || !asked.every(isFieldKey)) return undefined;
  const set = [...new Set(asked as string[])];
  return set.length > SAVE_LIMITS.fields ? undefined : set;
}

/**
 * The request set for any `kind` a link may carry: a record type of the
 * protocol dictionary (`requestFields`) or the service's own type
 * (`ownTypeFields`). `undefined` for a kind that is neither, or for a
 * list the kind does not allow.
 */
export function requestSet(kind: unknown, asked?: unknown): string[] | undefined {
  if (isKind(kind)) return requestFields(kind, asked);
  if (isOwnType(kind)) return ownTypeFields(asked);
  return undefined;
}

export type DataRequestState = 'new' | 'challenged' | 'filled' | 'cancelled' | 'used';

export interface DataPending extends SidEntry {
  /** A record type of the protocol dictionary (`Kind`) or the service's own type. */
  kind: string;
  /** The request set: the keys the app may send, in dictionary order; for
   *  the service's own type the `key` names wanted, empty for the whole record. */
  fields: string[];
  /** The page session that opened the request: only it receives the values. */
  owner: string;
  createdAt: number;
  expiresAt: number;
  state: DataRequestState;
  /** The browser that opened the request (challenge v2). */
  ctx?: RequestContext;
  /** The service's lines about the request (challenge v2), before the context. */
  items?: ContextItem[];
  sender?: string;
  code?: string;
  codeAttempts: number;
  /** Field values after step 3 (state filled), until the first poll. */
  values?: Record<string, string>;
  /** The record the app sent back (the service's own type), with the same lifetime. */
  record?: SaveRecord;
  /** The app sent the values masked (test mode): they are not real data. */
  masked?: boolean;
  filledAt?: number;
}

export type DataRequestStore = SidStore<DataPending>;

export interface SkDataRequestOptions extends ServiceOptions {
  /** Server identity: the same one as for sign-in. */
  identity: IdentityKeys;
  /** Request store; process memory by default. */
  store?: DataRequestStore;
  /** Request lifetime, ms; restarts when the app scans (challenged), as in sign-in. */
  ttlMs?: number;
  /**
   * Test mode (protocol § 4.6), for a staging environment: the link carries
   * `mode=test` and the app sends the values partly masked
   * (`4111 1111 1111 1111` arrives as `41** **** **** **11`), so real
   * records do not reach the stand. Off by default.
   */
  testMode?: boolean;
  /**
   * A request moved to a new state (`challenged`, `filled`, `cancelled`):
   * the moment to signal the page over your own channel (a websocket, SSE,
   * a bus between replicas) instead of waiting for its next poll. The
   * event carries no values: the page still calls `poll` with its session
   * to get them, so only the owner does. `owner` is the key given to
   * `init`, to address the signal. Called after the change is stored; a
   * rejection is ignored.
   */
  onState?: (event: DataStateEvent) => void | Promise<void>;
  /** Context lines for challenge v2; by default IP, browser and OS, plus "Location" with `geo`. */
  describe?: Describe;
  geo?: GeoLookup;
  /** Text overrides (kind mismatch, context labels). */
  messages?: Partial<Record<Lang, Partial<Messages>>>;
  now?: () => number;
}

export interface DataStateEvent {
  sid: string;
  state: DataRequestState;
  /** The page session that opened the request. */
  owner: string;
}

export interface DataRequestInit {
  sid: string;
  kind: string;
  /** The request set: what the app will show on its consent screen. */
  fields: string[];
  payloadUrl: string;
  schemeUrl: string;
  expiresAt: number;
  ttlMs: number;
  /** Time left by the server clock (equals `ttlMs` here). */
  expiresInMs: number;
}

export type DataReply = { kind: 'challenge'; armored: string } | { kind: 'filled'; address: string } | { kind: 'cancelled' };

/** `expiresInMs` comes with an open request: time left by the server clock. */
export type DataRequestPoll =
  | { state: 'new' | 'challenged'; expiresInMs: number }
  | { state: 'cancelled' | 'expired' }
  | { state: 'filled'; values: Record<string, string>; record?: SaveRecord; sender: string; filledAt: number; masked?: true };

/** Owner key from a session token: the token itself never sits in the store. */
export function ownerKey(sessionToken: string): string {
  return createHash('sha256').update(sessionToken).digest('base64url');
}

export class SkDataRequest {
  /** `site` or the embedded target id: what `meta.data.target` carries. */
  readonly target: string;
  readonly site: string | undefined;
  readonly ttlMs: number;
  /** The links ask the app for masked values (`mode=test`). */
  readonly testMode: boolean;
  private readonly service: Service;
  readonly messages: Record<Lang, Messages>;
  private readonly identity: IdentityKeys;
  private readonly store: DataRequestStore;
  private readonly describe: Describe;
  private readonly onState: SkDataRequestOptions['onState'];
  private readonly now: () => number;

  constructor(options: SkDataRequestOptions) {
    this.onState = options.onState;
    this.identity = options.identity;
    this.service = resolveService(options);
    this.target = this.service.id;
    this.site = this.service.site;
    this.ttlMs = options.ttlMs ?? DEFAULT_SID_TTL_MS;
    this.testMode = options.testMode ?? false;
    this.now = options.now ?? Date.now;
    this.store = options.store ?? new MemorySidStore<DataPending>(this.now);
    this.messages = mergeMessages(options.messages);
    this.describe = options.describe ?? ((ctx, lang) => describeContext(ctx, lang, this.messages, options.geo));
  }

  get serverAddress(): string {
    return this.identity.address;
  }

  /** Step 1: a new request for a record of `kind` from the session `owner`;
   *  `ctx` is the browser that opened it (challenge v2). `fields` narrows
   *  the request to some keys of the kind dictionary; an empty list is the
   *  whole dictionary, a key outside the dictionary throws. `items` are
   *  the service's lines about this request (what the data is for: the
   *  shop, the amount, the order), ready to show: the app puts them on its
   *  consent screen as they are, before the browser context (challenge
   *  v2; a build that asks for v1 shows none).
   *
   *  `kind` may also be the service's own type (`shop.example:gift-card`,
   *  the `type` of a record it gave to the vault): the app sends back a
   *  record this site saved under that type. `fields` then names the
   *  `key`s wanted; without it the whole record comes. */
  async init(
    kind: Kind | string,
    owner: string,
    ctx?: RequestContext,
    fields?: readonly string[],
    items?: readonly ContextItem[],
  ): Promise<DataRequestInit> {
    if (!isKind(kind) && !isOwnType(kind)) {
      throw new Error(
        `sk-login: \`kind\` must be one of ${KIND_IDS.join(', ')} or the service's own type <host>:<name>, got ${JSON.stringify(kind)}`,
      );
    }
    const set = requestSet(kind, fields);
    if (!set) {
      throw new Error(
        isKind(kind)
          ? `sk-login: \`fields\` must be a list of keys from the ${kind} dictionary (${KINDS[kind].join(', ')}), got ${JSON.stringify(fields)}`
          : `sk-login: \`fields\` must be a list of at most ${SAVE_LIMITS.fields} field keys (latin letters, digits and . - _), got ${JSON.stringify(fields)}`,
      );
    }
    const sid = randomBytes(24).toString('base64url');
    const createdAt = this.now();
    const expiresAt = createdAt + this.ttlMs;
    const entry: DataPending = {
      sid,
      rev: 0,
      kind,
      fields: set,
      owner,
      createdAt,
      expiresAt,
      state: 'new',
      ctx,
      ...(items?.length ? { items: [...items] } : {}),
      codeAttempts: 0,
    };
    await this.store.set(entry, this.lifetime(entry));
    // The link names the set only when the site listed keys (an empty list
    // narrows nothing). Commas stay literal, as the protocol writes them
    // (`Service.query`). `mode=test` asks the app to mask the values.
    const query = this.service.query(sid, this.identity.address, {
      kind,
      ...(fields?.length ? { fields: set.join(',') } : {}),
      ...(this.testMode ? { mode: 'test' } : {}),
    });
    return {
      sid,
      kind,
      fields: set,
      payloadUrl: `${SK_REQUEST_URL}?${query}`,
      schemeUrl: `${SK_REQUEST_SCHEME_URL}?${query}`,
      expiresAt,
      ttlMs: this.ttlMs,
      expiresInMs: this.ttlMs,
    };
  }

  /** Steps 2-3: an envelope from the app (request, data or cancel). */
  async handleEnvelope(body: string, lang: Lang = 'en'): Promise<DataReply> {
    let armored: string;
    try {
      armored = extractArmor(body);
    } catch {
      throw new LoginError(400, 'bad-envelope', 'body is not a Secret Keeper envelope');
    }
    let text: string;
    let metaRaw: string | undefined;
    try {
      const content = decryptEnvelope({ recipient: this.identity, armored });
      text = content.text;
      metaRaw = content.meta;
    } catch {
      throw new LoginError(400, 'bad-envelope', 'envelope is not addressed to this server or is damaged');
    }
    const sender = senderAddressFromArmor(armored);
    const meta = this.parseMeta(metaRaw);

    if (meta.type === 'sk-data-cancel') {
      // As sk-login-cancel: only the request sender, only while challenged.
      return this.change(meta.sid, (entry) => {
        if (entry.state !== 'challenged' || entry.sender !== sender) {
          throw new LoginError(409, 'in-progress', 'nothing to cancel for this sender');
        }
        entry.state = 'cancelled';
        entry.code = undefined;
        return { write: 'set', done: () => ({ kind: 'cancelled' }) };
      });
    }

    if (meta.type !== 'sk-data-request' && meta.type !== 'sk-data') {
      throw new LoginError(400, 'bad-meta', `unexpected envelope type: ${meta.type}`);
    }
    const texts = this.messages[lang];
    // The app does not show the kind-mismatch text (it has its own "refresh
    // the QR"), but it goes out in the request language like other refusals.
    const sameKind = (entry: DataPending) => {
      if (meta.kind !== entry.kind) throw new LoginError(400, 'kind-mismatch', texts.kindMismatch);
    };
    // The set the app declares in meta (`fields`) is not checked: the server
    // takes from the values only the keys it issued for the sid and ignores
    // the rest (parseValues). So an app build that predates `fields` and
    // sends the whole former dictionary still works.

    if (meta.type === 'sk-data-request') {
      return this.change(meta.sid, (entry) => {
        sameKind(entry);
        if (entry.state !== 'new') {
          throw new LoginError(409, 'in-progress', 'this data request is already in progress');
        }
        entry.state = 'challenged';
        entry.sender = sender;
        entry.code = generateCode();
        entry.expiresAt = this.now() + this.ttlMs;
        const { plaintext, challenge: cv } = challengePlaintext(
          entry.code,
          entry.ctx,
          lang,
          meta.challenge,
          this.describe,
          entry.items,
        );
        const challenge = encryptEnvelope({
          sender: this.identity,
          recipientAddress: sender,
          plaintext,
          meta: requestMeta(this.target, 'sk-data-challenge', entry.sid, entry.kind, { challenge: cv }),
          sentAtMs: this.now(),
        });
        return { write: 'set', done: () => ({ kind: 'challenge', armored: challenge }) };
      });
    }

    // sk-data
    return this.change<DataReply>(meta.sid, (entry) => {
      sameKind(entry);
      if (entry.state !== 'challenged' || entry.sender !== sender) {
        throw new LoginError(409, 'in-progress', 'no challenge is waiting for this sender');
      }
      if (!codeMatches(entry.code, meta.code ?? '')) return wrongCode(entry);
      // Malformed data does not burn the code: the app may send it again.
      if (isKind(entry.kind)) {
        entry.values = parseValues(text, entry.fields, texts);
      } else {
        // The service's own type: a packet with the one record. What is
        // wrong with it never reaches the error text.
        entry.record = returnedRecord(text, entry.kind, entry.fields, () => new LoginError(400, 'kind-mismatch', texts.kindMismatch));
        entry.values = Object.fromEntries(entry.record.fields.filter((f) => f.key !== undefined).map((f) => [f.key, f.value]));
      }
      entry.code = undefined;
      entry.state = 'filled';
      // The app says so itself: by `mode=test` in the link or for a demo host
      // it knows. The page learns that the values are not real data.
      entry.masked = meta.masked || undefined;
      entry.filledAt = this.now();
      return { write: 'set', done: () => ({ kind: 'filled', address: sender }) };
    });
  }

  /**
   * Poll from the page. The values are returned once to the request owner
   * and wiped: the request is deleted under its revision, so of two polls
   * only one gets them. To another session the request looks expired.
   */
  async poll(sid: string, owner: string): Promise<DataRequestPoll> {
    const entry = await this.store.get(sid);
    if (!entry || entry.owner !== owner || entry.state === 'used') return { state: 'expired' };
    const open = entry.state === 'new' || entry.state === 'challenged';
    if (open && entry.expiresAt < this.now()) return { state: 'expired' };
    if (entry.state === 'filled') {
      // Nothing changes a filled request but the poll that takes it.
      if (!(await this.store.delete(sid, entry.rev))) return { state: 'expired' };
      const { values, record, sender, filledAt, masked } = entry;
      return {
        state: 'filled',
        values: values!,
        ...(record ? { record } : {}),
        sender: sender!,
        filledAt: filledAt!,
        ...(masked ? { masked: true as const } : {}),
      };
    }
    if (entry.state === 'cancelled') return { state: 'cancelled' };
    return { state: entry.state, expiresInMs: entry.expiresAt - this.now() };
  }

  /** One change of a live request, see `changeEntry`; a new state is reported to `onState`. */
  private change<T>(sid: string, step: (entry: DataPending) => Change<T> | Promise<Change<T>>): Promise<T> {
    let before: DataRequestState | undefined;
    return changeEntry(
      this.store,
      () => this.live(sid),
      (entry) => this.lifetime(entry),
      (entry) => {
        before = entry.state;
        return step(entry);
      },
      (entry) => (entry.state === before ? undefined : reportState(this.onState, { sid, state: entry.state, owner: entry.owner })),
    );
  }

  private async live(sid: string): Promise<DataPending> {
    const entry = await this.store.get(sid);
    if (!entry || entry.expiresAt < this.now() || entry.state === 'used') {
      throw new LoginError(404, 'sid-expired', 'data request expired, refresh the QR code');
    }
    return entry;
  }

  /** A settled request waits for the page one more TTL; the values go with it. */
  private lifetime(entry: DataPending): number {
    return Math.max(0, entry.expiresAt + this.ttlMs - this.now());
  }

  private parseMeta(raw: string | undefined): RequestMeta {
    if (!raw) throw new LoginError(400, 'bad-meta', 'envelope has no meta');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new LoginError(400, 'bad-meta', 'envelope meta is not JSON');
    }
    const meta = parsed as {
      type?: unknown;
      data?: { target?: unknown; v?: unknown; sid?: unknown; kind?: unknown; code?: unknown; challenge?: unknown; masked?: unknown };
    };
    if (typeof meta?.type !== 'string' || typeof meta.data?.sid !== 'string') {
      throw new LoginError(400, 'bad-meta', 'envelope meta lacks type or sid');
    }
    if (meta.type !== 'sk-data-cancel' && typeof meta.data.kind !== 'string') {
      throw new LoginError(400, 'bad-meta', 'envelope meta lacks kind');
    }
    if (!this.service.accepts(meta.data.target) || Number(meta.data.v) !== SK_LOGIN_VERSION) {
      throw new LoginError(400, 'bad-meta', 'envelope is meant for another service or protocol version');
    }
    return {
      type: meta.type,
      sid: meta.data.sid,
      kind: typeof meta.data.kind === 'string' ? meta.data.kind : undefined,
      code: typeof meta.data.code === 'string' ? meta.data.code : undefined,
      challenge: challengeVersion(meta.data.challenge),
      masked: meta.data.masked === true,
    };
  }
}

interface RequestMeta {
  type: string;
  sid: string;
  /** Absent only in sk-data-cancel: the cancel refers to the sid, not to a record type. */
  kind?: string;
  code?: string;
  /** Challenge version the app understands (no field means 1). */
  challenge: number;
  /** Test mode: the values of this envelope are masked. */
  masked: boolean;
}

/** What a data request envelope carries in meta besides the kind. */
export interface RequestMetaExtra {
  /** The request set as the app understood it (its sk-data-request and
   *  sk-data). The server does not check it. */
  fields?: readonly string[];
  /** The code from the challenge (sk-data). */
  code?: string;
  /** Challenge version, when above 1. */
  challenge?: number;
  /** Test mode: the app marks both of its envelopes, the values are masked. */
  masked?: boolean;
}

/** meta of data request envelopes: as loginMeta, plus kind and what the step adds. */
export function requestMeta(target: string, type: string, sid: string, kind: string, extra: RequestMetaExtra = {}): string {
  const data: Record<string, unknown> = { target, v: SK_LOGIN_VERSION, sid, kind };
  if (extra.fields) data.fields = extra.fields;
  if (extra.code !== undefined) data.code = extra.code;
  if (extra.challenge !== undefined && extra.challenge > CHALLENGE_V1) data.challenge = extra.challenge;
  if (extra.masked) data.masked = true;
  return JSON.stringify({ type, data });
}

/** Step 3 text: a JSON object with string values. Only the keys of the
 *  request set are taken; any other key is ignored, whatever its value (an
 *  older app build sends the whole record, the card with its CVV). Another
 *  shape is kind-mismatch; the content never reaches the error text. */
function parseValues(text: string, fields: readonly string[], texts: Messages): Record<string, string> {
  const mismatch = () => new LoginError(400, 'kind-mismatch', texts.kindMismatch);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw mismatch();
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw mismatch();
  const values: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!fields.includes(key)) continue;
    if (typeof value !== 'string') throw mismatch();
    values[key] = value;
  }
  return values;
}

