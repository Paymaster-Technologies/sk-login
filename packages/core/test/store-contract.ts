// What the core relies on in any request store (`SidStore`): copies, a
// lifetime, and writes that go through only under the revision the caller
// read. The same checks run against the memory store here and against Redis
// in @paymastech/sk-login-redis; run them against your own store too.

import { randomUUID } from 'node:crypto';

import { expect, it } from 'vitest';

import type { SidEntry, SidStore } from '../src/index.js';

export interface Probe extends SidEntry {
  note: string;
  nested?: { list: number[] };
}

export interface StoreUnderTest {
  store: SidStore<Probe>;
  /** Let `ms` of the store's time pass (advance a fake clock, or wait). */
  pass(ms: number): Promise<void>;
}

const TTL = 60_000;
const probe = (extra: Partial<Probe> = {}): Probe => ({ sid: randomUUID(), rev: 0, note: 'new', ...extra });

export function storeContract(make: () => Promise<StoreUnderTest> | StoreUnderTest): void {
  it('keeps a record under its sid and hands out copies', async () => {
    const { store } = await make();
    expect(await store.get(randomUUID())).toBeUndefined();
    const entry = probe({ nested: { list: [1, 2] } });
    expect(await store.set(entry, TTL)).toBe(true);
    // Neither the object given to `set` nor the one from `get` is the stored record.
    entry.note = 'changed after set';
    const read = (await store.get(entry.sid))!;
    expect(read).toEqual({ sid: entry.sid, rev: 0, note: 'new', nested: { list: [1, 2] } });
    read.nested!.list.push(3);
    expect((await store.get(entry.sid))!.nested).toEqual({ list: [1, 2] });
  });

  it('writes under a revision only when the record still has it', async () => {
    const { store } = await make();
    const entry = probe();
    await store.set(entry, TTL);
    expect(await store.set({ ...entry, rev: 1, note: 'first' }, TTL, 0)).toBe(true);
    // The revision that was read is gone: nothing changes.
    expect(await store.set({ ...entry, rev: 1, note: 'late' }, TTL, 0)).toBe(false);
    expect(await store.get(entry.sid)).toEqual({ ...entry, rev: 1, note: 'first' });
    // No record at all: a write under a revision does not create one.
    const absent = probe();
    expect(await store.set(absent, TTL, 0)).toBe(false);
    expect(await store.get(absent.sid)).toBeUndefined();
  });

  it('deletes under a revision only when the record still has it', async () => {
    const { store } = await make();
    const entry = probe();
    await store.set(entry, TTL);
    await store.set({ ...entry, rev: 1 }, TTL, 0);
    expect(await store.delete(entry.sid, 0)).toBe(false);
    expect(await store.get(entry.sid)).toBeDefined();
    expect(await store.delete(entry.sid, 1)).toBe(true);
    expect(await store.get(entry.sid)).toBeUndefined();
    expect(await store.delete(entry.sid, 1)).toBe(false);
    // Without a revision the delete is unconditional.
    const other = probe();
    await store.set(other, TTL);
    expect(await store.delete(other.sid)).toBe(true);
    expect(await store.get(other.sid)).toBeUndefined();
  });

  it('lets exactly one of several writers with the same revision through', async () => {
    const { store } = await make();
    const entry = probe();
    await store.set(entry, TTL);
    const writers = Array.from({ length: 8 }, (_, i) => store.set({ ...entry, rev: 1, note: `writer ${i}` }, TTL, 0));
    const won = (await Promise.all(writers)).map((ok, i) => (ok ? i : -1)).filter((i) => i >= 0);
    expect(won).toHaveLength(1);
    expect((await store.get(entry.sid))!.note).toBe(`writer ${won[0]}`);
    // The same for deletes: one taker.
    const takers = await Promise.all(Array.from({ length: 8 }, () => store.delete(entry.sid, 1)));
    expect(takers.filter(Boolean)).toHaveLength(1);
  });

  it('drops a record when its lifetime is over, and the write renews it', async () => {
    const { store, pass } = await make();
    const short = probe();
    await store.set(short, 200);
    const renewed = probe();
    await store.set(renewed, 200);
    expect(await store.set({ ...renewed, rev: 1 }, TTL, 0)).toBe(true);
    await pass(400);
    expect(await store.get(short.sid)).toBeUndefined();
    expect(await store.set({ ...short, rev: 1 }, TTL, 0)).toBe(false);
    expect(await store.delete(short.sid, 0)).toBe(false);
    expect((await store.get(renewed.sid))!.rev).toBe(1);
  });
}
