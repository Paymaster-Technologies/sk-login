// @paymastech/sk-login-redis: the request store for a service that runs on
// several replicas. One class serves sign-in requests (`store` of SkLogin)
// and data requests (`store` of SkDataRequest).
//
// A request is a Redis hash of two fields: `rev`, the revision in the
// clear, and `data`, the entry sealed with a key derived from the server
// seed phrase (EntrySeal of the core). Redis therefore sees the sid, the
// revision and the time to live, and nothing of the entry: neither the
// code nor the values the user sent. The lifetime is PEXPIRE with the ttl
// the core gives.
//
// A conditional write or delete is one Lua script: compare `rev` with the
// expected one, then write. Redis runs a script as a whole, so of two
// replicas that read the same revision exactly one gets through. Each
// script touches one key, which also suits Redis Cluster.

import { EntrySeal, type IdentityKeys, type SidEntry, type SidStore } from '@paymastech/sk-login-core';

/** What the store uses of an ioredis client; `Redis` and `Cluster` both fit. */
export interface RedisClient {
  hget(key: string, field: string): Promise<string | null>;
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
}

export interface RedisSidStoreOptions {
  redis: RedisClient;
  /**
   * The server identity, the same one SkLogin and SkDataRequest get: the
   * entries are sealed with a key derived from it, so every replica with
   * this seed phrase reads them and Redis does not.
   */
  identity: IdentityKeys;
  /** Key prefix, `sk-login:` by default: a request lives under `<prefix><sid>`. */
  prefix?: string;
}

// KEYS[1] the request; ARGV[1] the expected revision or '' for an
// unconditional write, ARGV[2] the new revision, ARGV[3] the sealed entry,
// ARGV[4] the time to live in ms. A missing or expired key has no `rev`
// (HGET gives false), which equals no expected revision.
const SET = `
if ARGV[1] ~= '' and redis.call('HGET', KEYS[1], 'rev') ~= ARGV[1] then return 0 end
redis.call('HSET', KEYS[1], 'rev', ARGV[2], 'data', ARGV[3])
redis.call('PEXPIRE', KEYS[1], ARGV[4])
return 1`;

const DELETE = `
if ARGV[1] ~= '' and redis.call('HGET', KEYS[1], 'rev') ~= ARGV[1] then return 0 end
redis.call('DEL', KEYS[1])
return 1`;

const expected = (rev: number | undefined): string => (rev === undefined ? '' : String(rev));

export class RedisSidStore<Entry extends SidEntry> implements SidStore<Entry> {
  private readonly redis: RedisClient;
  private readonly seal: EntrySeal;
  private readonly prefix: string;

  constructor(options: RedisSidStoreOptions) {
    this.redis = options.redis;
    this.seal = new EntrySeal(options.identity);
    this.prefix = options.prefix ?? 'sk-login:';
  }

  async get(sid: string): Promise<Entry | undefined> {
    const sealed = await this.redis.hget(this.prefix + sid, 'data');
    return sealed === null ? undefined : this.seal.open<Entry>(sid, sealed);
  }

  async set(entry: Entry, ttlMs: number, expectedRev?: number): Promise<boolean> {
    // PEXPIRE takes whole milliseconds; with none left the key is dropped at once.
    const ttl = Math.max(0, Math.ceil(ttlMs));
    const done = await this.redis.eval(SET, 1, this.prefix + entry.sid, expected(expectedRev), String(entry.rev), this.seal.seal(entry), ttl);
    return done === 1;
  }

  async delete(sid: string, expectedRev?: number): Promise<boolean> {
    return (await this.redis.eval(DELETE, 1, this.prefix + sid, expected(expectedRev))) === 1;
  }
}
