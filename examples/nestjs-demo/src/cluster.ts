// What the demo shares between replicas when REDIS_URL is set, and keeps in
// process memory otherwise: the page sessions and the bus that tells the
// replica holding a page's event stream that a request changed on another
// one. (The requests themselves are shared by RedisSidStore, see main.ts.)

import { EventEmitter } from 'node:events';

import type { Redis } from 'ioredis';

export interface Sessions<User> {
  get(token: string): Promise<User | undefined>;
  set(token: string, user: User): Promise<void>;
  delete(token: string): Promise<void>;
}

export function sessionStore<User>(redis?: Redis): Sessions<User> {
  if (!redis) {
    const memory = new Map<string, User>();
    return {
      get: async (token) => memory.get(token),
      set: async (token, user) => void memory.set(token, user),
      delete: async (token) => void memory.delete(token),
    };
  }
  const key = (token: string) => `demo:session:${token}`;
  return {
    get: async (token) => {
      const json = await redis.get(key(token));
      return json ? (JSON.parse(json) as User) : undefined;
    },
    set: async (token, user) => void (await redis.set(key(token), JSON.stringify(user), 'EX', 24 * 3600)),
    delete: async (token) => void (await redis.del(key(token))),
  };
}

export interface StateBus {
  /** A request changed its state (the module's `onState`). */
  publish(sid: string): void;
  /** Wake the listener on every change of the request; returns the unsubscribe. */
  listen(sid: string, wake: () => void): () => void;
}

const CHANNEL = 'demo:sk-state';

/**
 * Only the sid travels over the bus: the page answers a signal by asking
 * `status` with its own session. With Redis the signal goes through
 * pub/sub, so it reaches the page whichever replica the app posted to.
 */
export function stateBus(redis?: Redis): StateBus {
  const local = new EventEmitter();
  local.setMaxListeners(0);
  if (redis) {
    // A connection in subscriber mode cannot run other commands: a second one.
    const subscriber = redis.duplicate();
    void subscriber.subscribe(CHANNEL);
    subscriber.on('message', (_channel, sid) => local.emit(sid));
  }
  return {
    publish: (sid) => void (redis ? redis.publish(CHANNEL, sid) : local.emit(sid)),
    listen: (sid, wake) => {
      local.on(sid, wake);
      return () => local.off(sid, wake);
    },
  };
}
