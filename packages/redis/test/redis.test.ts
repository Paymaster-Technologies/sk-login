// Runs against a live Redis: REDIS_URL=redis://127.0.0.1:6379 npm test.
// Without REDIS_URL the suite is skipped (the same store contract still
// runs on the memory store in the core).

import { randomUUID } from 'node:crypto';

import { Redis } from 'ioredis';
import { afterAll, describe, expect, it } from 'vitest';

import {
  type DataPending,
  type IdentityKeys,
  LoginError,
  type Pending,
  SkDataRequest,
  SkLogin,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  loginMeta,
  ownerKey,
  requestMeta,
} from '@paymastech/sk-login-core';

import { type Probe, storeContract } from '../../core/test/store-contract.js';
import { RedisSidStore } from '../src/index.js';

const url = process.env.REDIS_URL;
const TARGET = 'demo.example';

describe.skipIf(!url)('RedisSidStore', () => {
  const connections: Redis[] = [];
  const connect = (): Redis => {
    const redis = new Redis(url!);
    connections.push(redis);
    return redis;
  };
  // Every run under its own prefix: the Redis may be shared with something else.
  const prefix = `sk-login-test:${randomUUID()}:`;
  const server = deriveIdentityKeys(generateMnemonic());

  afterAll(async () => {
    const redis = connections[0];
    if (redis) {
      const left = await redis.keys(`${prefix}*`);
      if (left.length > 0) await redis.del(...left);
    }
    await Promise.all(connections.map((connection) => connection.quit()));
  });

  describe('keeps the store contract', () => {
    storeContract(() => ({
      store: new RedisSidStore<Probe>({ redis: connect(), identity: server, prefix }),
      pass: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    }));
  });

  it('keeps in Redis the revision and a sealed entry with the lifetime the core gave', async () => {
    const redis = connect();
    const store = new RedisSidStore<Probe>({ redis, identity: server, prefix });
    const sid = randomUUID();
    await store.set({ sid, rev: 4, note: '4111 1111 1111 1111' }, 30_000);
    const raw = await redis.hgetall(prefix + sid);
    expect(Object.keys(raw).sort()).toEqual(['data', 'rev']);
    expect(raw.rev).toBe('4');
    expect(Buffer.from(raw.data!, 'base64').toString('latin1')).not.toMatch(/4111|note/);
    const ttl = await redis.pttl(prefix + sid);
    expect(ttl).toBeGreaterThan(25_000);
    expect(ttl).toBeLessThanOrEqual(30_000);
    // A later write sets the lifetime anew.
    await store.set({ sid, rev: 5, note: 'x' }, 5_000, 4);
    expect(await redis.pttl(prefix + sid)).toBeLessThanOrEqual(5_000);
  });

  it('does not open the entries of a server with another seed phrase', async () => {
    const redis = connect();
    const sid = randomUUID();
    await new RedisSidStore<Probe>({ redis, identity: server, prefix }).set({ sid, rev: 0, note: 'n' }, 30_000);
    const other = new RedisSidStore<Probe>({ redis, identity: deriveIdentityKeys(generateMnemonic()), prefix });
    await expect(other.get(sid)).rejects.toThrow(/seed phrase/);
  });

  // Two replicas: each its own core and its own connection, one Redis, no
  // stickiness. The page talks to one, the phone to the other.
  describe('two replicas on one Redis', () => {
    const phone = deriveIdentityKeys(generateMnemonic());
    const envelope = (meta: string, plaintext = ''): string =>
      encryptEnvelope({ sender: phone, recipientAddress: server.address, plaintext, meta });
    const codeFrom = (body: string): string => decryptEnvelope({ recipient: phone, armored: extractArmor(body) }).text.trim();
    const statusOf = async (call: Promise<unknown>): Promise<number> => {
      try {
        await call;
        return 200;
      } catch (e) {
        if (e instanceof LoginError) return e.status;
        throw e;
      }
    };

    const loginReplica = (identity: IdentityKeys = server): SkLogin<string> =>
      new SkLogin<string>({
        identity,
        site: TARGET,
        access: (address) => ({ kind: 'granted', user: `user:${address}` }),
        store: new RedisSidStore<Pending<string>>({ redis: connect(), identity, prefix }),
      });
    const dataReplica = (): SkDataRequest =>
      new SkDataRequest({ identity: server, site: TARGET, store: new RedisSidStore<DataPending>({ redis: connect(), identity: server, prefix }) });

    it('signs in: the page on one replica, the phone on the other', async () => {
      const [a, b] = [loginReplica(), loginReplica()];
      const { sid } = await a.init({ ip: '1.2.3.4', ua: 'UA' });
      const challenge = await b.handleEnvelope(envelope(loginMeta(TARGET, 'sk-login', sid)));
      expect(challenge.kind).toBe('challenge');
      expect((await a.poll(sid)).state).toBe('challenged');
      const code = codeFrom((challenge as { armored: string }).armored);
      expect((await a.handleEnvelope(envelope(loginMeta(TARGET, 'sk-login-code', sid), code))).kind).toBe('code-accepted');
      // Both replicas are polled at once: the session is issued once.
      const polls = await Promise.all([a.poll(sid), b.poll(sid), a.poll(sid), b.poll(sid)]);
      expect(polls.filter((poll) => poll.state === 'authenticated').map((poll) => poll.user)).toEqual([`user:${phone.address}`]);
      expect(polls.filter((poll) => poll.state === 'expired')).toHaveLength(3);
    });

    it('counts wrong codes across the replicas', async () => {
      const [a, b] = [loginReplica(), loginReplica()];
      const { sid } = await a.init();
      await b.handleEnvelope(envelope(loginMeta(TARGET, 'sk-login', sid)));
      const tries = await Promise.all(Array.from({ length: 12 }, (_, i) => statusOf((i % 2 ? a : b).submitCode(sid, '000000'))));
      expect(tries.sort()).toEqual([400, 400, 400, 400, 404, 404, 404, 404, 404, 404, 404, 410]);
    });

    it('hands the card to the page once, whichever replica the poll reaches', async () => {
      const [a, b] = [dataReplica(), dataReplica()];
      const owner = ownerKey('session-token');
      const { sid } = await a.init('card-details', owner, { ip: '1.2.3.4', ua: 'UA' }, ['pan', 'exp']);
      const challenge = await b.handleEnvelope(envelope(requestMeta(TARGET, 'sk-data-request', sid, 'card-details', { fields: ['pan', 'exp'] })));
      const code = codeFrom((challenge as { armored: string }).armored);
      const values = JSON.stringify({ pan: '4111 1111 1111 1111', exp: '12/29' });
      await a.handleEnvelope(envelope(requestMeta(TARGET, 'sk-data', sid, 'card-details', { fields: ['pan', 'exp'], code }), values));
      // The card waits for the page in Redis: sealed.
      const raw = await connections[0]!.hget(prefix + sid, 'data');
      expect(Buffer.from(raw!, 'base64').toString('latin1')).not.toMatch(/4111/);
      const polls = await Promise.all([b.poll(sid, owner), a.poll(sid, owner), b.poll(sid, owner)]);
      expect(polls.filter((poll) => poll.state === 'filled').map((poll) => poll.values)).toEqual([{ pan: '4111 1111 1111 1111', exp: '12/29' }]);
      expect(await connections[0]!.exists(prefix + sid)).toBe(0);
    });
  });
});
