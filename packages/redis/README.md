# @paymastech/sk-login-redis

A request store in Redis for [sk-login](https://github.com/Paymaster-Technologies/sk-login): what a service on several replicas needs. The page and the phone are different clients and reach different replicas, so the requests cannot live in the memory of one process.

```ts
import { Redis } from 'ioredis';
import { identityFromMnemonic } from '@paymastech/sk-login-core';
import { RedisSidStore } from '@paymastech/sk-login-redis';

const redis = new Redis(process.env.REDIS_URL!);
const identity = identityFromMnemonic(process.env.SK_SERVER_MNEMONIC!);

SkLoginModule.forRoot({
  identity,
  target: { site: 'example.com' },
  access,
  store: new RedisSidStore({ redis, identity }),
  dataRequest: { store: new RedisSidStore({ redis, identity }) },
  // save: { ..., store: new RedisSidStore({ redis, identity }) },   // saving to the vault (a draft): the records wait in the store, encrypted, until the app takes them
});
```

One class serves every store. `ioredis` is a peer dependency: `Redis` and `Cluster` clients both fit.

- Writes are atomic by revision (one Lua script each): the code attempt limit and "the result is handed over once" hold on any number of replicas.
- An entry is encrypted with a key derived from the server seed phrase. Redis sees the sid, the revision and the time to live, not the code and not the values the user sent. All replicas must be started with the same seed phrase.
- The lifetime of a key is set by the core; nothing is left in Redis after the page picks the result up.
- The admitted user is stored with the request until the page picks the session up: it must survive JSON.
- `prefix` (default `sk-login:`) is put before the sid in the key.

See "Running in a cluster" in the repository README.
