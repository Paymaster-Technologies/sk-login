# @paymastech/sk-login-nestjs

NestJS module for sign-in through Secret Keeper. It mounts the `init`,
`login`, `status`, `code` and `target` routes under a prefix (`api/sk` by
default) and exports `SkLoginService`. With `dataRequest` configured it also
mounts `request/init`, `request/status` and `data` for filling forms from
the user's vault. With `save` configured (a draft, pre-release only) it
mounts `save/init`, `save/status`, `save/approve`, `save/decline` and the
app endpoint `sk/save` for handing records to the user's vault. With
`sign` configured (a draft, pre-release only) it mounts `sign/init`,
`sign/status`, `sign/decline` and the app endpoint `sk/sign` for a
document the user signs in the app.

```bash
npm i @paymastech/sk-login-nestjs
```

```ts
import { SkLoginModule } from '@paymastech/sk-login-nestjs';

@Module({
  imports: [
    SkLoginModule.forRoot<User>({
      mnemonic: process.env.SK_SERVER_MNEMONIC!,
      target: { site: 'example.com' },   // the app posts to https://example.com/sk/login; 'example.com/my_application' for an application below the root of its host
      // Who to let in; the second argument is { sid, ctx } for a decision tied to the page's request
      access: async (address) => {
        const user = await users.findByAddress(address);
        return user ? { kind: 'granted', user } : { kind: 'denied', reason: 'unknown-address' };
      },
      onAuthenticated: async (user, { res }) => {
        res.header('set-cookie', await sessions.cookieFor(user));
        return { userId: user.id };
      },
      // Optional: data requests (§ 4.6). The owner is the page session; only it gets the values.
      // The page asks for a kind (`{ kind }`) or for some of its fields (`{ kind, fields }`).
      dataRequest: {
        owner: ({ req }) => {
          const token = sessions.tokenFrom(req);
          return token ? ownerKey(token) : undefined;
        },
        // items: ({ req }) => [{ name: 'Amount', value: orders.ofSession(req).amountText }],   // what the data is for, on the consent screen of the app
        // testMode: true,   // a staging environment: the app sends the values partly masked
      },
      // Optional, a draft: saving to the vault (§ 4.8). `offer` answers the page's save/init with
      // records from your own data; `address` is the Secret Keeper address of the signed-in user
      // (only it gets the records, at once); without it the page shows a code and asks.
      // save: {
      //   owner: ({ req }) => ownerKey(sessions.tokenFrom(req)),
      //   offer: async ({ req }, payload) => ({ records: await recordsFor(req, payload), address: (await sessions.userOf(req)).skAddress }),
      // },
      // Optional, a draft: signing a document (§ 4.9). `offer` answers the page's sign/init with a
      // document from your own data; `onSigned` gets the checked signature before the app hears "signed".
      // sign: {
      //   owner: ({ req }) => ownerKey(sessions.tokenFrom(req)),
      //   offer: async ({ req }, payload) => ({ document: await documentFor(req, payload), address: (await sessions.userOf(req)).skAddress }),
      //   onSigned: ({ site, address, sid, document, publicKey, signature }) => signatures.put(sid, { site, address, sid, document, publicKey, signature }),
      // },
    }),
  ],
})
export class AppModule {}
```

`ownerKey` and `verifyDocumentSignature` are exported from this package too.

With ConfigService:

```ts
SkLoginModule.forRootAsync<User>({
  imports: [ConfigModule],
  inject: [ConfigService, UsersService],
  routePrefix: 'auth/sk',
  useFactory: (config: ConfigService, users: UsersService) => ({
    mnemonic: config.getOrThrow('SK_SERVER_MNEMONIC'),
    target: { id: 'my-service', publicUrl: config.get('PUBLIC_URL') },
    access: (address) => users.decide(address),
  }),
});
```

Full description of the options, the HTTP API, error codes, target
onboarding and running on several replicas: [repository README](https://github.com/Paymaster-Technologies/sk-login#readme).
Browser side: [`@paymastech/sk-login-widget`](https://www.npmjs.com/package/@paymastech/sk-login-widget).

Works on Express and Fastify (Nest 10 and 11). The module reads the
`POST login` body (`text/plain`) itself, no global body parsers are needed.
You do not need `reflect-metadata` or `emitDecoratorMetadata`: all module
dependencies are declared via `@Inject`.
