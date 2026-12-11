# Sign in with Secret Keeper (SK login)

Passwordless sign-in and form filling from the Secret Keeper vault for
websites: Node core, NestJS module, browser widget, and a
[.NET package](https://github.com/Paymaster-Technologies/sk-login-dotnet).

Passwordless sign-in for a website: the user scans a QR code with the
Secret Keeper app (or opens it with a button on the phone), confirms in
the app, the site receives their `sk1…` address and decides who to let
in. The site's server and the app exchange encrypted envelopes; the site
sees only the user's address.

The same channel also fills forms from the user's vault (a data request):
the site asks for a login and password, card details or personal data, the
user picks a record in the app, and the values land in the form fields of
the page that asked. See ["Data request"](#data-request).

The reference consumer is [auth.secretkeeper.net](https://auth.secretkeeper.net):
a demo site on these packages (core on the server, the widget in the
browser) with both flows live, sign-in and filling a form from the vault.
The popups there are what any site gets out of the box.

No registration and no app release are needed to connect a site: the QR
carries the site (its host, with a path if the application lives below the
root) and its server address, the app derives the endpoints from the site
(`https://<site>/sk/login`, `https://<site>/sk/request`)
and encrypts to the address, like to a contact who showed their QR. See
["How the app finds your server"](#how-the-app-finds-your-server).

The repository is a monorepo of three packages and an example:

| Package | What it is |
| --- | --- |
| [`@paymastech/sk-login-core`](packages/core) | Framework-agnostic protocol: envelope cryptography, sign-in requests (`SkLogin`), data requests (`SkDataRequest`), challenge code, verification, stores. |
| [`@paymastech/sk-login-nestjs`](packages/nestjs) | NestJS module: `SkLoginModule.forRoot(...)` mounts the sign-in routes (and the data request routes when configured) and provides `SkLoginService`. |
| [`@paymastech/sk-login-widget`](packages/widget) | Browser popups: sign-in (QR, "with the app" button, waiting, manual code, refusal, timeout) and "fill from Secret Keeper". Own transport, `complete` step and inline mode for second-factor pages. No framework, ESM plus a single IIFE file. |
| [`examples/nestjs-demo`](examples/nestjs-demo) | Working application: module + widget + cookie session + a card form filled from the vault, plus a phone emulation for development. |

Adapters for other frameworks (Express, Fastify, Next.js, Koa) are built
on top of `core` in a few dozen lines, see ["Other frameworks"](#other-frameworks).
For .NET there is a separate implementation of the same protocol:
[Paymaster-Technologies/sk-login-dotnet](https://github.com/Paymaster-Technologies/sk-login-dotnet)
(`Paymastech.SkLogin` and `Paymastech.SkLogin.AspNetCore`); the widget from
this repository works with it unchanged.

## Quick start (NestJS)

```bash
npm i @paymastech/sk-login-nestjs @paymastech/sk-login-widget
```

Until the packages are published to npm, install them from the tarballs
of the [release](https://github.com/Paymaster-Technologies/sk-login/releases/latest)
(all three at once so that `core` resolves locally):

```bash
R=https://github.com/Paymaster-Technologies/sk-login/releases/download/v0.8.2
npm i $R/paymastech-sk-login-core-0.8.2.tgz $R/paymastech-sk-login-nestjs-0.8.2.tgz $R/paymastech-sk-login-widget-0.8.2.tgz
```

```ts
// app.module.ts
import { Module } from '@nestjs/common';
import { SkLoginModule } from '@paymastech/sk-login-nestjs';

interface User { id: string; address: string }

@Module({
  imports: [
    SkLoginModule.forRoot<User>({
      mnemonic: process.env.SK_SERVER_MNEMONIC!,   // 12 BIP-39 words, see "Secrets"
      target: { site: 'example.com' },           // the public host (or host/path): the app posts to https://example.com/sk/login
      // Who to let in: called once after confirmation, receives the sk1… address
      // and { sid, ctx } for a decision tied to the page's request (a 2FA step of a known session)
      access: async (address) => {
        const user = await users.findByAddress(address);
        return user ? { kind: 'granted', user } : { kind: 'denied', reason: 'unknown-address' };
      },
      // The browser learned about admission: issue a session. The return value is merged into the JSON reply.
      onAuthenticated: async (user, { res }) => {
        res.header('set-cookie', await sessions.cookieFor(user));
        return { userId: user.id };
      },
    }),
  ],
})
export class AppModule {}
```

The module mounts the app's endpoints `POST /sk/login` and `POST /sk/request`
at the root of the application (Secret Keeper derives them from the site in
the QR, so they must be reachable at `https://<site>/sk/...`) and the page's
routes under `api/sk`. It reads the envelope bodies itself (`text/plain`),
so the global body parser does not need to be touched. Works on both
Express and Fastify.

Sign-in page:

```html
<!-- serve node_modules/@paymastech/sk-login-widget/dist/sk-login-widget.global.js as a static file -->
<script src="/static/sk-login-widget.global.js"></script>
<button id="login">Sign in</button>
<script>
  const login = SkLoginWidget.mountSkLogin({
    apiBase: '/api/sk',          // module route prefix
    lang: 'en',                  // 'ru' | 'en'
    onSuccess: (extra) => location.reload(),   // extra = what onAuthenticated returned
    onDenied: (reason, message) => {},
    onCancelled: () => {},
  });
  document.getElementById('login').onclick = () => login.open();
</script>
```

Or as a module: `import { mountSkLogin } from '@paymastech/sk-login-widget'`.
The widget injects its own styles (`skl-` prefix, `--skl-*` variables), has
light and dark themes, and becomes a bottom sheet on narrow screens. A
service with its own routes (Secret Keeper as a second factor after a
password) can replace the server calls (`transport`), finish the sign-in
with its own request (`complete`), drop the manual code, add a recovery
link and render the sheet inline instead of a dialog: see the
[widget README](packages/widget/README.md#own-routes-second-factor).

## Data request

Besides signing in, a site can ask the app for a record from the user's
vault (protocol § 4.6): a login and password for a site, card details,
personal data. The flow mirrors the sign-in: the browser gets a QR, the app
scans it, shows the request to the user, the user picks a record and
confirms, the app sends the encrypted values to the site's server, and the
browser receives them once over `request/status`. The server never stores
the values beyond that single hand-over.

Server side, in the module options:

```ts
SkLoginModule.forRoot<User>({
  // ... sign-in options as above
  // Who may ask: a request belongs to the page session that created it,
  // and only that session gets the values back. Return undefined for 401.
  dataRequest: {
    owner: ({ req }) => {
      const token = sessions.tokenFrom(req);
      return token ? ownerKey(token) : undefined;   // ownerKey = sha256(token), base64url
    },
  },
});
```

This adds `POST request/init` (`{ kind, fields? }`), `GET request/status?sid=`
and the app's endpoint `POST /sk/request` (`text/plain` envelopes
`sk-data-request`, `sk-data`, `sk-data-cancel`); `GET target` gains
`requestUrl`. Kinds and their request dictionaries, the keys a site may
receive:

| Kind | Request dictionary |
| --- | --- |
| `login-password` | `site`, `login`, `password` |
| `card-details` | `holder`, `pan`, `exp`, `billingAddress` |
| `personal-data` | `name`, `birthdate`, `phone`, `email`, `address` |

**No CVV.** The card security code is not in the dictionary. The vault
keeps it, but nothing can ask for it and the page never receives it: the
payer types it on the page. Current Secret Keeper builds do not send it at
all; an older build sends the whole card, and the server drops the CVV
before the values reach the page. A request confirmed by mistake therefore
never hands over a complete set of card details. Keep the CVV an ordinary
input next to the fields the app fills.

**Asking for a part of a kind.** A site can narrow a request to the keys
it needs, never widen it. `fields: ['name', 'email']` in `request/init`
puts `&fields=name,email` into the link, and the consent screen of the app
lists exactly those fields with their values. A key outside the dictionary
is refused (`400 { error: 'bad-fields' }`). Without `fields`, or with an
empty list, the request set is the whole dictionary.

The server takes from the app's answer only the keys of the request set
issued for the sid and ignores everything else. The app declares the set it
understood in the meta of its envelopes (`fields`), but the server does not
check that declaration. So an app build that predates `fields` keeps
working: it sends the whole record, the card with its CVV, and the server
drops what it did not ask for before the values reach the page.

Browser side, the second popup of the widget:

```html
<script>
  const fill = SkLoginWidget.mountSkRequest({
    apiBase: '/api/sk',
    lang: 'en',
    onFilled: ({ kind, values, sender }) => { form.pan.value = values.pan ?? ''; /* ... */ },
    onCancelled: () => {},
  });
  document.getElementById('fill').onclick = () => fill.open('card-details');
  // only a part of the kind: fill.open('personal-data', { fields: ['name', 'email'] })
</script>
```

`GET request/status` answers `{ state: 'new' | 'challenged' | 'cancelled' | 'expired' }`
or `{ state: 'filled', values, sender, filledAt }`; a second call after
`filled` answers `expired` (the values were handed over once). Without a
session (`owner` returned `undefined`) the browser routes answer `401
{ error: 'unauthorized' }`; the widget then calls `onUnauthorized` (a page
reload by default).

### What the data is for

A payment page knows what the card is asked for: the shop, the amount, the
order. Give these lines to the app, and the payer sees them on the consent
screen before confirming, right under the name of the service:

```ts
dataRequest: {
  owner: ({ req }) => /* ... */,
  items: ({ req }, kind) => {
    const order = orders.ofSession(req);
    return [
      { name: 'Shop', value: order.shop },
      { name: 'Amount', value: order.amountText },   // a ready string: '100.00 USD'
      { name: 'Order', value: order.title },
    ];
  },
},
```

`items` is called on `request/init`. Take the lines from your own data
about the session, never from the request body: the page must not be able
to name its own amount. `name` and `value` are strings, the app shows them
as they are and does not parse them, so format and localize them yourself
(the page language is the best guess for the language of the app). Keep
them short, two to four lines. They travel inside the encrypted challenge
(protocol § 4.5, challenge v2), before the browser context lines (`describe`),
and never in the QR. With the core package the same list is the fifth
argument of `init`.

### Test mode

On a staging environment you do not want real cards and passwords. With
`dataRequest: { testMode: true }` the QR carries `mode=test`, and the app
sends every value partly masked: letters and digits become `*`, separators
stay, the edges of a longer value stay visible (`4111 1111 1111 1111`
arrives as `41** **** **** **11`, `12/29` as `1*/*9`, `123` as `***`). The
app tells the user that the data go out masked, and marks its envelopes;
`request/status` then answers `{ state: 'filled', …, masked: true }` and
the widget passes `masked: true` to `onFilled`. Treat such values as a
sample of the format, not as data: do not store them. Keep the option off
in production: the form would be filled with asterisks.

## How the app finds your server

The QR (and the "Sign in with the app" link) is
`https://secretkeeper.net/auth?v=1&sid=…&site=<site>&address=<sk1…>`
(`/request?…&kind=…`, plus `&fields=…` for a narrowed one, for a data
request). The app reads only `v`, `sid`, `site`, `address` (and `kind`,
`fields`):

- `site` is your public host, exactly what `target.site` is set to: bare
  ASCII, lower-case, no scheme or port (an IDN host in punycode); a path
  may follow it, see "An application below the root of the host". The
  app shows it on the consent screen as the name of the service and derives
  the endpoints from it by convention: `https://<site>/sk/login` and
  `https://<site>/sk/request`. There is no URL in the QR and the app will
  not take one: that is what makes a copied QR under a foreign host useless.
- `address` is your server's `sk1…` address (from the mnemonic). The app
  encrypts the request to it and accepts the challenge only from it, the
  same way it treats a contact who showed their own QR. The two-step
  exchange proves that the party behind the endpoint holds the key of that
  address; the binding of the address to the host comes from the channel
  the key arrived through, your page in the user's browser, not from the
  app's network path. Why this is safe and what it does not cover:
  `docs/protocol.md` § 4.5 "Security model" in the Secret Keeper repository
  (a copy is at [secretkeeper.net/protocol](https://secretkeeper.net/protocol)).
- `meta.data.target` of every envelope repeats the site; the module rejects
  envelopes meant for another service (`bad-meta`).

So onboarding is: generate the mnemonic once and keep it secret
(`node -e "import('@paymastech/sk-login-core').then(m => console.log(m.generateMnemonic().join(' ')))"`),
start the module with `target: { site: '<site>' }`, make sure
`https://<site>/sk/login` (and `/sk/request` with `dataRequest`) reaches
it over HTTPS from the internet, put the widget on the page. No
registration anywhere, no app release. `GET api/sk/target` publishes the
same facts (`site`, `url`, `requestUrl`, `serverAddress`, `checkDigits`)
for humans and agents; the app does not read it.

Apps that Secret Keeper knows by name (Tetatet) use `target: { id }` instead
of `site`: their URL and address are built into the app and the QR carries
`target=<id>`. A site that used to be such an entry can keep accepting
envelopes with the old id for a while with `target.legacyTargets: ['<id>']`.

### An application below the root of the host

When your application does not own the root of its host (it is mounted
under a path by a reverse proxy, or runs with a global prefix), put the
path into the site:

```ts
target: { site: 'example.com/my_application' }
```

The QR then carries `site=example.com/my_application`, and the app posts to
`https://example.com/my_application/sk/login` and
`https://example.com/my_application/sk/request`. The module's routes do not
change: `sk/login` and `sk/request` stay at the root of the application, so
they answer under the path when a proxy strips it before your server or
when the application sets `app.setGlobalPrefix('my_application')`. The
`/sk/` segment itself is fixed by the protocol.

- The path is one or more segments of letters, digits and `. _ ~ -`
  separated by `/`, at most 64 characters with the leading slash; no
  trailing slash, no `.` or `..` segment, no percent-encoding, no query.
  The host is lower-cased, the case of the path is kept (`normalizeSite`
  in core is the check).
- The user sees the whole site, path included, on the consent screen of
  the app, and the same value travels in every envelope
  (`meta.data.target`); the server compares it with its own as a whole.
  `example.com` and `example.com/my_application` are different services.
- Secret Keeper builds up to 1.1.27 do not know sites with a path: they
  refuse such a link ("update the app") and send nothing. Until your users
  have a newer build, give the application its own host name or route
  `/sk/*` of the host root to it and keep the bare host in `site`.

## Secrets and environment

- `SK_SERVER_MNEMONIC`: 12 words. The server's signing key and encryption
  key are derived from it. A leak means the ability to impersonate the
  service to the app. Keep it in a secret manager / `.env` outside the
  repository, do not log it. Instead of the mnemonic you can pass a
  ready-made `identity` (`identityFromMnemonic`) if the keys come from a vault.
- No external services: the module makes no network calls, everything
  happens between your server, the browser and the user's phone.
  `secretkeeper.net` in the QR is needed only as a universal link
  intercepted by the app (on a phone without the app it opens the install page).

## Module HTTP API

The app's endpoints are at the root of the application, where Secret
Keeper derives them from the host in the QR:

| Method and path | Caller | Request | Response |
| --- | --- | --- | --- |
| `POST /sk/login` | app | `text/plain`, envelope | challenge envelope `text/plain` (for `sk-login`), `{ sent: true }` (for `sk-login-code`), `204` (for `sk-login-cancel`) or `4xx { error, message }` |
| `POST /sk/request` | app | `text/plain`, envelope | challenge envelope `text/plain` (for `sk-data-request`), `204` (for `sk-data` and `sk-data-cancel`) or `4xx { error, message }`; `404 not-configured` without `dataRequest` |

The page's routes live under the prefix `api/sk` (`routePrefix` in
`forRoot`/`forRootAsync`):

| Method and path | Caller | Request | Response |
| --- | --- | --- | --- |
| `POST init` | browser | empty | `{ sid, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` |
| `GET status?sid=` | browser | | `{ state, expiresInMs? }` for `new` and `challenged` (the time left by the server clock; the widget's countdown follows it), `{ state, reason?, message? }` for `denied`, `{ state, ...extra }` for `authenticated`, `{ state }` for `cancelled` and `expired` |
| `POST code` | browser | `{ sid, code }` | `{ ok: true, ...extra }`, `403 { denied: true, reason, message }` or `4xx { error, message }` |
| `GET target` | humans, agents | | `{ id, site?, v, url, requestUrl?, serverAddress, checkDigits }`; for a site `url` and `requestUrl` are `https://<site>/sk/…` |
| `POST request/init` | browser | `{ kind, fields? }` | `{ sid, kind, fields, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` (`fields` is the request set: the asked keys in dictionary order, or the whole dictionary), `401 { error: 'unauthorized' }`, `400 { error: 'bad-kind' }`, `400 { error: 'bad-fields' }`; with `dataRequest` only |
| `GET request/status?sid=` | browser | | `{ state, expiresInMs }` for `new` and `challenged`, `{ state }` for `cancelled` and `expired`, `{ state: 'filled', values, sender, filledAt, masked? }` (`masked: true` when the app sent the values masked, see "Test mode"); with `dataRequest` only |
| `POST login`, `POST data` | older app builds | as `/sk/login` and `/sk/request` | aliases from the time the endpoints were per-service entries in the app |

Without `dataRequest` these routes answer `404 { error: 'not-configured' }`.

`error` codes in replies to the app and the browser:

| Code | Status | When |
| --- | --- | --- |
| `bad-envelope` | 400 | the body is not an envelope, the envelope did not decrypt or is addressed to another server |
| `bad-meta` | 400 | meta has no `type`/`sid`, the target is foreign or the envelope type is unknown |
| `in-progress` | 409 | a request from another address is already in progress for this sid, or a code/cancel arrived without a request |
| `sid-expired` | 404 | the sid is not found or has expired (2 minutes by default) |
| `code-invalid` | 400 / 410 | the code did not match; after 5 attempts the request is closed (410) |
| `access-denied` | 403 | `access` returned `denied`; `reason` carries its reason |
| `kind-mismatch` | 400 | (data request) the app sent a record of another kind than the one requested, or values that are not a JSON object of strings |

Flow: the browser calls `init`, draws a QR with `payloadUrl`, polls
`status` every 2 s. The app scans the QR, sends an `sk-login` envelope to
`/sk/login`, receives an envelope with a 6-digit code and the browser context
(IP, browser, OS, geo if `geo` is set) and shows it to the user. The user
confirms in the app: the app sends `sk-login-code`, the server calls
`access`, the status becomes `authenticated` or `denied`. If the app
cannot reach the server (for example, the site is on a local network), it
shows the code and the user types it into the browser by hand (`POST code`).

`onAuthenticated` is called exactly once per request: on the first
`status` with `authenticated` or on a successful `code`. After that the
request is marked `used`, and further `status` calls for this sid answer
`expired`.

## Module options

| Option | Default | Meaning |
| --- | --- | --- |
| `mnemonic` or `identity` | one is required | server identity |
| `target.site` | one of `site`/`id` | the public site of the service: a host (`example.com`), optionally with a path (`example.com/my_application`); in the QR with the server address and in `meta.data.target`; the app posts to `https://<site>/sk/login` |
| `target.id` | one of `site`/`id` | an embedded target id instead of a site (an app built into Secret Keeper, e.g. `tetatet`) |
| `target.legacyTargets` | | other `meta.data.target` values to accept for a while (the embedded id a site had before `site`) |
| `target.publicUrl` | from `Host` and `X-Forwarded-Proto` | origin for `GET target` of a service with `id`; a `site` gives its URLs itself |
| `access(address, { sid, ctx })` | required | `{ kind: 'granted', user }` or `{ kind: 'denied', reason, message? }`; `sid` ties the decision to the page's request (a 2FA step started for a known session), `ctx` is the browser context from `init` |
| `onAuthenticated(user, { req, res })` | | session, cookie, token; the return value goes into the JSON for the browser |
| `store` | `MemoryPendingStore` | request store, see "Multiple replicas" |
| `ttlMs` | 120000 | sid lifetime |
| `trustProxy` | `true` | take the IP from the last `X-Forwarded-For` entry |
| `geo(ip)` | | asynchronous city and country lookup for the context shown in the app |
| `describe(ctx, lang)` | built-in | fully custom context lines |
| `messages` | ru/en | override texts (e.g. `accessDenied`) |
| `qr` | `true` | include `qrSvg` in `init` |
| `maxBodyBytes` | 16 KiB | envelope body limit |
| `dataRequest` | off | data requests: `{ owner({ req, res }), items?({ req, res }, kind), store?, ttlMs?, testMode? (off), maxBodyBytes? (64 KiB) }`, see "Data request" |
| `routePrefix` | `api/sk` | route prefix |

`forRootAsync({ imports, inject, useFactory, routePrefix })` for
ConfigService and other dependencies. `SkLoginService` is exported: through
it you can call `init`/`poll`/`submitCode` from your own controllers if the
standard routes do not fit.

## Multiple replicas

A request lives for 2 minutes and spans three requests from two different
clients (the browser and the phone). With `MemoryPendingStore` they must
land on the same process. With several instances you need sticky sessions
by `sid` or your own `PendingStore` on top of Redis/a database:

```ts
interface PendingStore<User> {
  get(sid: string): Promise<Pending<User> | undefined>;
  set(entry: Pending<User>, ttlMs: number): Promise<void>;
  delete(sid: string): Promise<void>;
}
```

`Pending` is a flat JSON-serializable object (`sid`, `state`, `createdAt`,
`expiresAt`, `ctx`, `sender`, `code`, `codeAttempts`, `user`, `denied`);
`set` can be implemented as `SET sid json PX ttlMs`. Data requests use the
same shape of store (`DataRequestStore = SidStore<DataPending>`), passed as
`dataRequest.store`.

## Other frameworks

`@paymastech/sk-login-core` knows nothing about HTTP. An adapter does four things:

```ts
import { SkLogin, identityFromMnemonic, contextFromHeaders, langFromAcceptLanguage } from '@paymastech/sk-login-core';

const sk = new SkLogin({ identity: identityFromMnemonic(process.env.SK_SERVER_MNEMONIC!), site: 'example.com', access });

app.post('/api/sk/init', async (req, res) => res.json(await sk.init(contextFromHeaders((h) => req.headers[h], req.socket.remoteAddress))));
app.post('/sk/login', text(), async (req, res) => {   // the app derives this path from the site in the QR
  try {
    const r = await sk.handleEnvelope(req.body, langFromAcceptLanguage(req.headers['accept-language']));
    // r.kind: 'challenge' (r.armored -> text/plain) | 'code-accepted' ({ sent: true }) | 'cancelled' (204)
  } catch (e) {
    // LoginError: e.status, e.code, e.message -> res.status(e.status).json({ error: e.code, message: e.message })
  }
});
app.get('/api/sk/status', async (req, res) => res.json(await sk.poll(req.query.sid)));
app.post('/api/sk/code', async (req, res) => { const user = await sk.submitCode(req.body.sid, req.body.code); /* session */ });
```

An Express/Fastify adapter is not packaged in this repository yet; if
needed, it can be built following `packages/nestjs/src/sk-login.controller.ts`.

## Development

```bash
npm i
npm run check      # tsc for all packages + vitest
npm run build      # dist for core, nestjs, widget
npm run demo       # http://localhost:3000, random mnemonic
DEMO_FAKE_PHONE=1 npm run demo   # plus POST /demo/phone?sid=… instead of a phone
SK_TEST_MODE=1 npm run demo      # data requests in the test mode: the app sends masked values
```

The envelope cryptography (`packages/core/src/crypto`) is synced from the
Secret Keeper browser extension with `npm run sync-sk-crypto`; the source
revision is recorded in `SYNCED_FROM`.

## License

MIT.
