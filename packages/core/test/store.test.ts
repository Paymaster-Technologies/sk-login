import { describe, expect, it } from 'vitest';

import { type Change, EntrySeal, MemorySidStore, changeEntry, deriveIdentityKeys, generateMnemonic } from '../src/index.js';
import { type Probe, storeContract } from './store-contract.js';

describe('MemorySidStore keeps the store contract', () => {
  storeContract(() => {
    let now = 1_800_000_000_000;
    return {
      store: new MemorySidStore<Probe>(() => now),
      pass: async (ms) => {
        now += ms;
      },
    };
  });
});

describe('changeEntry', () => {
  const setup = async () => {
    const store = new MemorySidStore<Probe>();
    await store.set({ sid: 'a', rev: 0, note: '' }, 60_000);
    const load = async () => (await store.get('a'))!;
    return { store, load };
  };
  const append =
    (letter: string) =>
    (entry: Probe): Change<string> => {
      entry.note += letter;
      return { write: 'set', done: () => entry.note };
    };

  it('runs the step again on the fresh record when another writer got there first', async () => {
    const { store, load } = await setup();
    const saved: string[] = [];
    const results = await Promise.all(
      ['x', 'y', 'z'].map((letter) => changeEntry(store, load, () => 60_000, append(letter), (entry) => void saved.push(entry.note))),
    );
    // Every writer's change is in the record, none was lost.
    const final = (await store.get('a'))!;
    expect(final.rev).toBe(3);
    expect([...final.note].sort()).toEqual(['x', 'y', 'z']);
    expect(results.map((r) => r.length).sort()).toEqual([1, 2, 3]);
    expect(saved).toHaveLength(3);
  });

  it('a delete takes the record once; the losers see that it is gone', async () => {
    const { store } = await setup();
    const load = async () => {
      const entry = await store.get('a');
      if (!entry) throw new Error('gone');
      return entry;
    };
    const take = () => changeEntry(store, load, () => 60_000, (): Change<string> => ({ write: 'delete', done: () => 'taken' }));
    const results = await Promise.allSettled([take(), take(), take()]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(2);
  });

  it('a refusal from the step leaves the record as it was', async () => {
    const { store, load } = await setup();
    await expect(
      changeEntry(store, load, () => 60_000, (entry) => {
        entry.note = 'half-done';
        throw new Error('refused');
      }),
    ).rejects.toThrow('refused');
    expect(await store.get('a')).toEqual({ sid: 'a', rev: 0, note: '' });
  });
});

describe('EntrySeal', () => {
  const identity = deriveIdentityKeys(generateMnemonic());
  const entry = { sid: 'sid-1', rev: 3, values: { pan: '4111 1111 1111 1111' }, user: { id: 7 } };

  it('opens what it sealed, on any replica with the same identity', () => {
    const sealed = new EntrySeal(identity).seal(entry);
    expect(new EntrySeal(identity).open('sid-1', sealed)).toEqual(entry);
  });

  it('shows nothing of the entry and seals the same entry differently every time', () => {
    const seal = new EntrySeal(identity);
    const sealed = seal.seal(entry);
    expect(Buffer.from(sealed, 'base64').toString('latin1')).not.toMatch(/4111|sid-1|pan/);
    expect(seal.seal(entry)).not.toBe(sealed);
  });

  it('does not open under another sid, with another identity or after a change', () => {
    const seal = new EntrySeal(identity);
    const sealed = seal.seal(entry);
    expect(() => seal.open('sid-2', sealed)).toThrow(/does not open/);
    expect(() => new EntrySeal(deriveIdentityKeys(generateMnemonic())).open('sid-1', sealed)).toThrow(/seed phrase/);
    const bytes = Buffer.from(sealed, 'base64');
    bytes[30] ^= 1;
    expect(() => seal.open('sid-1', bytes.toString('base64'))).toThrow(/does not open/);
  });
});
