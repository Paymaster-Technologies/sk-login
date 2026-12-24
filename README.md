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

A pre-release adds the opposite direction, saving to the vault: the site
hands records to the user (a password it has just issued, recovery codes,
a gift card) and the app stores them. See
["Saving to the vault (draft)"](#saving-to-the-vault-draft).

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

The repository is a monorepo of four packages and an example:

| Package | What it is |
| --- | --- |
| [`@paymastech/sk-login-core`](packages/core) | Framework-agnostic protocol: envelope cryptography, sign-in requests (`SkLogin`), data requests (`SkDataRequest`), saving to the vault (`SkSave`, a draft), signing a document (`SkSign` and `verifyDocumentSignature`, a draft), challenge code, verification, stores. |
| [`@paymastech/sk-login-nestjs`](packages/nestjs) | NestJS module: `SkLoginModule.forRoot(...)` mounts the sign-in routes (and the data request routes when configured) and provides `SkLoginService`. |
| [`@paymastech/sk-login-widget`](packages/widget) | Browser popups: sign-in (QR, "with the app" button, waiting, manual code, refusal, timeout), "fill from Secret Keeper", "save to Secret Keeper" (a draft) and "sign a document" (a draft). Own transport, `complete` step and inline mode for second-factor pages. No framework, ESM plus a single IIFE file. |
| [`@paymastech/sk-login-redis`](packages/redis) | Request store in Redis for a service on several replicas: atomic by revision, entries encrypted with a key derived from the server seed phrase. See ["Running in a cluster"](#running-in-a-cluster). |
| [`examples/nestjs-demo`](examples/nestjs-demo) | Working application: module + widget + cookie session + a card form filled from the vault, sample records saved to the vault, a sample document signed and its signature checked, events instead of polling, optionally several replicas on one Redis, plus a phone emulation for development. |

Adapters for other frameworks (Express, Fastify, Next.js, Koa) are built
on top of `core` in a few dozen lines, see ["Other frameworks"](#other-frameworks).
For .NET there is a separate implementation of the same protocol:
[Paymaster-Technologies/sk-login-dotnet](https://github.com/Paymaster-Technologies/sk-login-dotnet)
(`Paymastech.SkLogin` and `Paymastech.SkLogin.AspNetCore`); the widget from
this repository works with it unchanged. For Python there is
[Paymaster-Technologies/sk-login-python](https://github.com/Paymaster-Technologies/sk-login-python)
(a pre-release: sign-in and data requests), with the same widget.

## Quick start (NestJS)

```bash
npm i @paymastech/sk-login-nestjs @paymastech/sk-login-widget
```

Until the packages are published to npm, install them from the tarballs
of the [release](https://github.com/Paymaster-Technologies/sk-login/releases/latest)
(all at once so that `core` resolves locally):

```bash
R=https://github.com/Paymaster-Technologies/sk-login/releases/download/v0.9.0
npm i $R/paymastech-sk-login-core-0.9.0.tgz $R/paymastech-sk-login-nestjs-0.9.0.tgz $R/paymastech-sk-login-widget-0.9.0.tgz
# a service on several replicas: plus the Redis store
npm i $R/paymastech-sk-login-redis-0.9.0.tgz ioredis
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

## Saving to the vault (draft)

> A draft: protocol § 4.8 is not final and the format may still change.
> It ships only in pre-releases (now `0.12.0-beta.2`) and needs a Secret
> Keeper build that knows the exchange (a beta; released builds answer
> that the link is not supported). Do not build production flows on it yet.

```bash
R=https://github.com/Paymaster-Technologies/sk-login/releases/download/v0.12.0-beta.2
npm i $R/paymastech-sk-login-core-0.12.0-beta.2.tgz $R/paymastech-sk-login-nestjs-0.12.0-beta.2.tgz $R/paymastech-sk-login-widget-0.12.0-beta.2.tgz
```

The mirror of a data request: the site hands records to the person and
the app stores them in the vault. The records travel in an envelope
encrypted to the app, never in a link: the link (the QR, the button)
carries only a one-time sid, the site and the server address, as in
sign-in. The app asks the person once, on its own screen, with the
records in front of them; the page never sees what was saved, only how
many records.

```ts
// server: records come from your own data for the session, never from the page
SkLoginModule.forRoot<User>({
  // ...
  save: {
    owner: ({ req }) => {
      const token = sessions.tokenFrom(req);
      return token ? ownerKey(token) : undefined;
    },
    offer: async ({ req }, payload) => {
      const user = await sessions.userOf(req);
      const card = await giftCards.issuedFor(user, (payload as { card?: string }).card);
      if (!card) return undefined;                      // 404 nothing-to-save
      return {
        records: [
          {
            type: 'shop.example:gift-card',             // your own type: <host>:<name>
            typeName: 'Gift card',                      // captions are yours, in the language of the page
            title: `Gift card for ${card.amountText}`,
            description: 'Name the code at the checkout.',
            fields: [
              { key: 'number', name: 'Number', value: card.number, copy: true },   // taken out of the record: a copy icon
              { key: 'code', name: 'Code', value: card.code, type: 'secret' },      // a secret has the icon anyway
            ],
          },
        ],
        address: user.skAddress,                        // signed in through Secret Keeper: see below
      };
    },
  },
});
```

```html
<script>
  const save = SkLoginWidget.mountSkSave({ apiBase: '/api/sk', lang: 'en', onSaved: ({ saved }) => showSaved(saved) });
  document.querySelector('#to-vault').addEventListener('click', () => save.open({ card: 'c-17' }));
</script>
```

### Who gets the records

Whoever scans the QR first makes the request, so the server must know it
hands the records to the right person. There are two ways, and the server
picks one per request:

- **Bound to an address** (`address` in the offer): the person signed in
  to the site through Secret Keeper, so the site knows their `sk1…`
  address. Only that profile gets the records, and it gets them at once,
  with no question on the page. Any other profile is refused
  (`access-denied`) and does not take the request. Use this whenever the
  address is known: it is the stronger way.
- **Confirmation on the page** (no `address`): after the scan the app
  shows a code, the popup shows the same code with "Hand over" and
  "Decline". The records leave the server only after "Hand over". The
  person must compare the codes: a stranger who scanned the QR sees a code
  too, and only the comparison tells the two apart. This is as strong as
  the person is attentive.

### Records

A packet holds up to 20 records; the whole packet is at most 64 KiB.

| Property | Meaning |
| --- | --- |
| `type` | A known type (`login-password`, `totp`, `text-note`, `links`): the app stores a record of its own kind. Or your own type `<host>:<name>`, lower-case: the app stores it in the general form ("site data") and shows it by your captions |
| `typeName` | The type for the person ("Gift card"), at most 100 characters |
| `title` | The record name, optional; without it the record is named `typeName` |
| `description` | What the record is and how to use it, optional, at most 500 characters |
| `fields` | 1 to 30 fields: `{ key?, name, value, type?, copy? }`. `name` is the caption (at most 60), `value` a non-empty string (at most 4000), `type` is `text` (default), `secret` (masked in the app) or `multiline`. `key` names the field for a program (latin letters, digits, `. - _`), unique in the record. `copy: true` marks an open value the person takes out of the record to paste elsewhere (a card number, a user name): the app puts a copy icon at it, as it does at a secret |

`copy` is a hint for display and nothing else. Any value of a record is
copied by a tap on its row; the mark tells which open values the record
is kept for and which the person just reads (terms, an expiry date). A
`secret` field does not need it. App builds that do not know the mark
skip it, and it does not come back with the record on a data request.
In a field of a known type that lands in a field of the app's own record
(`login` of a password) it has no effect.

Fields of the known types, selected by `key`:

| Type | Keys | Conditions |
| --- | --- | --- |
| `login-password` | `site`, `login`, `password` | `password` is required. `site`, if given, must be your host or its subdomain (optionally with `http(s)://`, a port and a path); without it the app puts your host. A password for another site is refused: `foreign-site` |
| `totp` | `secret`, `issuer`, `account`, `algorithm`, `digits`, `period` | `secret` is required, base32; `algorithm` SHA1 / SHA256 / SHA512, `digits` 6 to 8, `period` 1 to 3600 |
| `text-note` | `text` | exactly this one field |
| `links` | `items` | exactly this one field: lines `- [title](url)` or `- url`, every address `http(s)://` |

Any other field of a `login-password` or a `totp` (another `key` or no
`key`) is kept in the record as an extra field under your caption.

The app refuses a packet as a whole if any record breaks these rules, so
the library checks the packet by the same rules before it issues a sid:
`init` throws `SavePacketError` (`code`: `bad-packet`, `bad-version`,
`foreign-site`; the message says which record and why). The check and the
app's parser run on the same test vectors. `checkSavePacket(text, site)`
and `savePacket(records, site)` are exported for your own tests.

### What the page learns

`GET save/status` answers the session that opened the request:
`new`, `challenged` (the app scanned), `waiting` (with `code` and
`sender`: show the code and ask), `approved`, `delivered` (the records are
in the app, the person is looking at them), `saved` (with `saved`: how
many records of the packet are in the vault now, those that were already
there included), `cancelled` (declined in the app), `declined` (on the
page), `expired`. The records are wiped from the store the moment they
are handed over or the request ends; they are never logged.

The app reports `saved` once, without waiting for an answer. If that
report is lost, the page stays in `delivered` until the time runs out and
the widget says that the outcome is unknown. Do not tie anything
irreversible to `saved`.

## Getting a record back (draft)

> A draft: this part of protocol § 4.6 ("A service's own type") is not
> final and the format may still change. It ships only in pre-releases
> (now `0.12.0-beta.2`, installed from the release files as above) and
> needs a Secret Keeper build that knows it (a beta; released builds
> answer that the link is not supported). Do not build production flows
> on it yet.

A record the site gave to the vault under its own type
(`shop.example:gift-card`, see "Saving to the vault") can be asked back.
It is a data request whose `kind` is that type: the same routes, the same
popup, the same three envelopes.

```ts
// server: nothing new in the options, `dataRequest` is enough
const init = await sk.initRequest('shop.example:gift-card', owner, ctx);            // the whole record
const part = await sk.initRequest('shop.example:gift-card', owner, ctx, ['code']);  // only the field with key "code"
```

```html
<script>
  const back = SkLoginWidget.mountSkRequest({
    apiBase: '/api/sk',
    onFilled: ({ record, values, sender }) => {
      // record: { type, typeName, title?, description?, fields: [{ key?, name, value, type? }] }
      // values: the same values by key, for the fields that have one
      showCard(record.title, values.number, values.code);
    },
  });
  button.addEventListener('click', () => back.open('shop.example:gift-card'));
  // only some fields: back.open('shop.example:gift-card', { fields: ['code'] })
</script>
```

What the app does with such a link:

- It offers only the records **this site** saved under **this type**: the
  record keeps the site it came from, and the app compares it with the
  `site` of the link as a whole, path included. A record of another site
  is never offered, whatever type name that site wrote. A record the
  person received from a contact fits like one received from the site.
- Several records fit: the app offers the first and lets the person pick
  another of them. No record fits: the app says so and sends nothing,
  your page waits until the request runs out.
- The consent screen shows the record with the captions of the fields
  that will be sent, never the values.
- The answer is a packet with that one record, in the form you gave it
  in; `title` is the name the record has now (the person may have renamed
  it). With `fields`, only the fields with those `key`s come; a name the
  record does not have is simply absent.
- Records of known types (`login-password`, `totp`, `text-note`, `links`)
  are not returned this way: ask for a password with `kind:
  'login-password'`.

The server checks that the answer is a packet with exactly one record of
the type issued for the sid (otherwise `kind-mismatch`) and keeps only
the requested fields. The test mode does not mask such a record: it is
your own data.

**What it proves.** The sender's address is proven by the exchange; the
content of the record is the person's word, exactly like a form filled in
by hand, which this replaces. When you need to be sure of the content,
use what you would use for a form: ask for a signature (see "Signing a
document"), or put your own signature or number into a field of the
record when you issue it and check it when it comes back.

## Signing a document (draft)

> A draft: protocol § 4.9 is not final and the format may still change.
> It ships only in pre-releases (now `0.12.0-beta.2`, installed from the
> release files as above) and needs a Secret Keeper build that knows the
> exchange (a beta; released builds answer that the link is not
> supported). Do not build production flows on it yet.

The site gives the person a document, the app shows all of it and signs
it with the Ed25519 key of the person's address. The document travels in
an envelope encrypted to the app, never in a link: the link (the QR, the
button) carries only a one-time sid, the site and the server address, as
in sign-in. The app asks the person on its own screen, with every field
in front of them, and then for the PIN or biometrics. The server checks
the signature before it answers the app, and hands your code what a later
check needs.

```ts
// server: the document comes from your own data for the session, never from the page
SkLoginModule.forRoot<User>({
  // ...
  sign: {
    owner: ({ req }) => {
      const token = sessions.tokenFrom(req);
      return token ? ownerKey(token) : undefined;
    },
    offer: async ({ req }, payload) => {
      const user = await sessions.userOf(req);
      const order = await orders.pendingFor(user, (payload as { order?: string }).order);
      if (!order) return undefined;                      // 404 nothing-to-sign
      return {
        document: {
          type: 'registry.example:transfer',             // your own type: <host>:<name>
          typeName: 'Transfer order',                    // captions are yours, in the language of the page
          title: `Transfer of ${order.itemText}`,
          fields: [
            { key: 'item', name: 'Item', value: order.item },
            { key: 'to', name: 'New owner', value: order.recipientText },
            { key: 'operation', name: 'Operation', value: order.id },        // see "What a signature proves"
            { key: 'expires', name: 'Valid until', value: order.expiresAt },
          ],
        },
        address: user.skAddress,                         // only the profile that signed in gets the document
      };
    },
    // The signature is checked. Store it before the app hears "signed".
    // Called once per request: keep all six values, `site` is your own.
    onSigned: async ({ site, address, sid, document, publicKey, signature }) => {
      await orders.storeSignature(sid, { site, address, sid, document, publicKey, signature });
    },
  },
});
```

```html
<script>
  const sign = SkLoginWidget.mountSkSign({ apiBase: '/api/sk', lang: 'en', onSigned: (signed) => showSigned(signed) });
  document.querySelector('#sign').addEventListener('click', () => sign.open({ order: 'o-17' }));
</script>
```

### The document

`document` is an object, or the JSON text itself when you keep your own
serialization. The signature is made over the text exactly as the app
received it: nothing is parsed and written again on the way. The text is
at most 64 KiB.

| Property | Meaning |
| --- | --- |
| `v` | `1`; the library puts it for an object |
| `type` | your own type `<host>:<name>`, lower-case |
| `typeName` | the type for the person ("Transfer order"), at most 100 characters |
| `title` | the document name, optional |
| `description` | what the document is, optional, at most 500 characters |
| `fields` | 1 to 30 fields: `{ key?, name, value, type? }`. `name` is the caption (at most 60), `value` a non-empty string (at most 4000), `type` is `text` (default) or `multiline`. `key` names the field for a program (latin letters, digits, `. - _`), unique in the document |

There are no other properties and no masked fields: the app refuses a
document with a member it does not know or a field it cannot show in
full, because a person must not sign what they did not see. The library
checks the document by the same rules before it issues a sid: `init`
throws `SignDocumentError` (`code`: `bad-document`, `unsupported`).
`checkSignDocument(text)` and `signDocumentText(document)` are exported
for your own tests.

### What a signature proves

The signed message is

```
"secret-keeper/sign/v1" \n <site> \n <address> \n <sid> \n <document text>
```

so one signature stands for one document, on one site, from one address,
in one request: `sid` is the number of the request the library issued.
`verifyDocumentSignature({ site, address, sid, document, publicKey, signature })`
repeats the check anywhere, with no secret and no network: the six values
are all it needs (`publicKey` and `signature` in base64url without
padding, or as bytes). Keep all six, and keep the document as text.
The document is the last part and may hold line feeds; `site`, `address`
and `sid` may not, and a check with a line feed in one of them fails.

What it does not prove, and what is therefore yours to do:

- **That the key belongs to the address.** The address is made of the
  person's encryption key, the signing key is another one derived from the
  same seed phrase. Your server knows they go together: the reply arrived
  in an envelope from that address, and the library takes a signature only
  when its `address` is the sender of the envelope. A third party that
  gets the six values later has your word for it. Record the pair
  (address, public key) when you first see it and refuse a different key
  for the same address.
- **That the signature is used once.** A signature belongs to its
  request: sent in reply to another request, even for the same document
  text, it does not stand, and signing the same text again gives another
  signature. But the same six values verify forever, and the check does
  not know which requests you issued. Store the signature under its
  `sid` and act on a `sid` once; a deadline or an operation number in the
  fields tells the person, and anyone who reads the document later, what
  the signature was for.
- **That the person agreed to what you meant.** They agreed to the text
  the app showed. Write the fields so that they read without your page.

### Who signs

- **Bound to an address** (`address` in the offer): the person signed in
  to the site through Secret Keeper, so the site knows their `sk1…`
  address. Only that profile gets the document. Any other profile is
  refused (`access-denied`) and does not take the request.
- **Not bound** (no `address`): whoever opens the link reads the document
  and may sign it, and you learn who it was from `address` in `onSigned`.
  Use it only when the document is not private and any signer is
  acceptable, or when your own code decides by the address afterwards.

### What the page learns

`GET sign/status` answers the session that opened the request: `new`,
`challenged` (the app scanned), `delivered` (with `sender`: the document
is in the app, the person is reading it; this step lasts up to
`readTtlMs`, five minutes by default), `signed` (with `site`, `address`,
`sid`, `document`, `publicKey`, `signature`), `cancelled` (declined in
the app), `declined` (closed on the page), `rejected` (the app sent a
signature that does not stand), `expired`.

`onSigned` runs before the app gets its answer, and once per request:
while it runs, a second copy of the same reply, the app's refusal and the
page's decline are all answered `409 in-progress`, on any replica that
shares the store, and after it returned it is never called for that
request again. A `LoginError` thrown there goes to the app as the
refusal; any other failure answers the app with 500. Either way the
request is open again as it was. The app sends a signature once: after a
failure it tells the person that the outcome is unknown and does not try
again, so the page stays in `delivered` until the time runs out. A
process that dies inside `onSigned` leaves the request closed for
everyone until its time runs out.

### Closing the request from the page

`POST sign/decline { sid }` closes a request of the same session that is
not signed yet; the widget calls it when the popup is closed before the
signature. The app that already has the document then gets
`403 { error: 'declined' }` in reply to its signature (or to the code)
and tells the person that the request was closed on the page and the
document is not signed. A signature that reached the server first
stands: the decline is answered `409 in-progress`, `onSigned` has run,
and `sign/status` says `signed`. If your page acts on the signature,
act on what the server stored, not on the popup being open.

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
| `POST /sk/sign` (draft) | app | `text/plain`, envelope | challenge envelope `text/plain` (for `sk-sign-request`), the order envelope `text/plain` (for `sk-sign-claim`), `204` (for `sk-sign` with a signature that stands, and for `sk-sign-cancel`) or `4xx { error, message }` (`403 declined` after the page closed the request); `500` when `onSigned` failed; `404 not-configured` without `sign` |
| `POST /sk/save` (draft) | app | `text/plain`, envelope | challenge envelope `text/plain` (for `sk-save-request`); for `sk-save-claim` the packet envelope `text/plain`, or `202` with an empty body while the page has not confirmed (the app repeats the claim); `204` (for `sk-save-done` and `sk-save-cancel`) or `4xx { error, message }`; `404 not-configured` without `save` |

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
| `POST save/init` (draft) | browser | any JSON, passed to `save.offer` | `{ sid, count, bound, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }`, `401 { error: 'unauthorized' }`, `404 { error: 'nothing-to-save' }`, `500 { error: 'bad-packet' \| 'bad-version' \| 'foreign-site' }` when your records break the format (the reason is in the server log); with `save` only |
| `GET save/status?sid=` (draft) | browser | | `{ state, expiresInMs }` for `new`, `challenged`, `approved`; `{ state: 'waiting', code, sender, expiresInMs }`; `{ state: 'delivered', sender }`; `{ state: 'saved', sender, saved }`; `{ state }` for `cancelled`, `declined`, `expired`; with `save` only |
| `POST save/approve`, `POST save/decline` (draft) | browser | `{ sid }` | `204`, `401`, `404 { error: 'sid-expired' }` (unknown, expired or another session's request), `409 { error: 'in-progress' }` (nothing to confirm or decline in this state); with `save` only |
| `POST sign/init` (draft) | browser | any JSON, passed to `sign.offer` | `{ sid, document, bound, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` (`document` is the text that will be signed), `401 { error: 'unauthorized' }`, `404 { error: 'nothing-to-sign' }`, `500 { error: 'bad-document' \| 'unsupported' }` when your document breaks the format (the reason is in the server log); with `sign` only |
| `GET sign/status?sid=` (draft) | browser | | `{ state, expiresInMs }` for `new`, `challenged`; `{ state: 'delivered', sender, expiresInMs }`; `{ state: 'signed', site, address, sid, document, publicKey, signature }`; `{ state }` for `cancelled`, `declined`, `rejected`, `expired`; with `sign` only |
| `POST sign/decline` (draft) | browser | `{ sid }` | `204`, `401`, `404 { error: 'sid-expired' }` (unknown, expired or another session's request), `409 { error: 'in-progress' }` (signed, being stored or already closed); with `sign` only |
| `POST login`, `POST data` | older app builds | as `/sk/login` and `/sk/request` | aliases from the time the endpoints were per-service entries in the app |

Without `dataRequest` (or `save` for the save routes, `sign` for the sign routes) these routes answer `404 { error: 'not-configured' }`.

`error` codes in replies to the app and the browser:

| Code | Status | When |
| --- | --- | --- |
| `bad-envelope` | 400 | the body is not an envelope, the envelope did not decrypt or is addressed to another server |
| `bad-meta` | 400 | meta has no `type`/`sid`, the target is foreign or the envelope type is unknown |
| `in-progress` | 409 | a request from another address is already in progress for this sid, or a code/cancel arrived without a request |
| `sid-expired` | 404 | the sid is not found or has expired (2 minutes by default) |
| `code-invalid` | 400 / 410 | the code did not match; after 5 attempts the request is closed (410) |
| `access-denied` | 403 | `access` returned `denied`; `reason` carries its reason. Saving and signing (drafts): the request is bound to another Secret Keeper profile |
| `declined` | 403 | (saving, draft) the person pressed "Decline" on the page; (signing, draft) the page closed the request before the signature; the app that has the request gets this refusal |
| `bad-signature` | 400 | (signing, draft) the app's reply holds no signature of this document by the key of the sender that stands; the request becomes `rejected` |
| `kind-mismatch` | 400 | (data request) the app sent a record of another kind than the one requested, or values that are not a JSON object of strings; (a record asked back, draft) the answer is not a packet with exactly one record of the requested type, or none of the requested fields is in it |

Flow: the browser calls `init`, draws a QR with `payloadUrl`, polls
`status` every 2 s (or waits for a signal, see "Events instead of
polling"). The app scans the QR, sends an `sk-login` envelope to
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
| `store` | `MemoryPendingStore` | request store; a shared one is required on several replicas, see "Running in a cluster" |
| `onState({ sid, state })` | | a request changed its state: signal the page over your own channel instead of polling, see "Events instead of polling" |
| `ttlMs` | 120000 | sid lifetime |
| `trustProxy` | `true` | how many of your own proxies stand in front: `true` is one (the IP is the last `X-Forwarded-For` entry), `2` for a balancer and an ingress (the second entry from the end), `false` ignores the header |
| `geo(ip)` | | asynchronous city and country lookup for the context shown in the app |
| `describe(ctx, lang)` | built-in | fully custom context lines |
| `messages` | ru/en | override texts (e.g. `accessDenied`) |
| `qr` | `true` | include `qrSvg` in `init` |
| `maxBodyBytes` | 16 KiB | envelope body limit |
| `dataRequest` | off | data requests: `{ owner({ req, res }), items?({ req, res }, kind), store?, onState?({ sid, state, owner }), ttlMs?, testMode? (off), maxBodyBytes? (64 KiB) }`, see "Data request"; `kind` is a dictionary kind or the service's own type, see "Getting a record back (draft)" |
| `save` (draft) | off | saving to the vault: `{ owner({ req, res }), offer?({ req, res }, payload), store?, onState?({ sid, state, owner }), ttlMs?, maxBodyBytes? (16 KiB) }`, see "Saving to the vault (draft)" |
| `sign` (draft) | off | signing a document: `{ owner({ req, res }), offer?({ req, res }, payload), onSigned?(signed), store?, onState?({ sid, state, owner }), ttlMs?, readTtlMs? (5 min), maxBodyBytes? (16 KiB) }`, see "Signing a document (draft)" |
| `routePrefix` | `api/sk` | route prefix |

`forRootAsync({ imports, inject, useFactory, routePrefix })` for
ConfigService and other dependencies. `SkLoginService` is exported: through
it you can call `init`/`poll`/`submitCode` from your own controllers if the
standard routes do not fit.

## Running in a cluster

A request lives for 2 minutes and spans several HTTP requests from two
different clients: the browser (`init`, `status`) and the phone (the
envelopes to `/sk/login` and `/sk/request`). The phone comes from its own
network and knows nothing about the browser's connection, so no balancer
rule (sticky sessions, IP hash, a cookie) can bring both to one process.
With more than one replica the requests must live in a store all replicas
share. The default `MemoryPendingStore` is for a single process only.

### Redis

```bash
npm i @paymastech/sk-login-redis ioredis
```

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
  dataRequest: { owner, store: new RedisSidStore({ redis, identity }) },
});
```

What this gives and what it asks for:

- **Writes are atomic.** Every change of a request is written under the
  revision it was read with (one Lua script). Two replicas that handle
  requests for the same sid at the same moment cannot both win: the limit
  of 5 code attempts holds, a second phone is refused, the session and the
  vault record are handed to the page exactly once.
- **Redis does not see the data.** Between the app's envelope and the
  page's poll a data request holds what the user sent: a card number, a
  password. The entry is encrypted with a key derived from the server seed
  phrase; Redis keeps the sid, the revision and the time to live. After
  the page picks the result up, the key is deleted.
- **One seed phrase for all replicas.** The app encrypts to the address in
  the QR, and any replica must be able to open the envelope and the stored
  request. Every pod gets the same `SK_SERVER_MNEMONIC`.
- **Clocks in sync.** A replica compares the deadline of a request with
  its own clock; a skew between pods shifts the 2 minutes by as much.
- The admitted `user` is stored with the request until the page picks the
  session up: it must survive JSON.

### A store of your own

Any store works (SQL, another key-value database) if it keeps this
contract:

```ts
interface SidStore<Entry extends { sid: string; rev: number }> {
  get(sid: string): Promise<Entry | undefined>;
  set(entry: Entry, ttlMs: number, expectedRev?: number): Promise<boolean>;
  delete(sid: string, expectedRev?: number): Promise<boolean>;
}
```

`PendingStore<User>` is `SidStore<Pending<User>>`, `DataRequestStore` is
`SidStore<DataPending>`. With `expectedRev` a write or a delete goes
through only if the stored entry has exactly that `rev`; otherwise nothing
changes and the answer is `false`. The comparison and the write must be one
atomic step of the store: `UPDATE … WHERE sid = ? AND rev = ?` and the
affected row count in SQL, a script or a transaction elsewhere. A `get`
followed by a `set` is not atomic. Without `expectedRev` the operation is
unconditional and answers `true`. The store never changes `rev` itself and
drops an entry after `ttlMs`.

`get` returns a copy and `set` keeps one: the entries are flat JSON
(`JSON.stringify` is enough). Encrypt what you store with `EntrySeal` from
the core (`new EntrySeal(identity).seal(entry)` gives a string,
`open(sid, sealed)` the entry back): the same encryption the Redis package
uses. `packages/core/test/store-contract.ts` is the test suite both built-in
stores pass; run it against yours.

### Events instead of polling

By default the page asks `status` every 2 seconds while the popup is open.
On a busy service that is a steady stream of requests that mostly answer
"nothing yet". The module can tell you the moment a request changes:

```ts
SkLoginModule.forRoot({
  // …
  onState: ({ sid, state }) => bus.publish(sid),
  dataRequest: { owner, onState: ({ sid, state, owner }) => bus.publish(sid) },
});
```

`onState` is called after a change is stored: `challenged` (the app
scanned), then `authenticated` / `denied` / `cancelled` for a sign-in or
`filled` / `cancelled` for a data request. Deliver it to the page over
whatever channel you have (Server-Sent Events, a websocket); the widget
takes a `subscribe` function and asks `status` when signalled, see
["Events instead of polling"](packages/widget/README.md#events-instead-of-polling)
in the widget README.

Two rules keep this as safe as polling:

- **The event is only a signal.** It has no user, no session and no
  values, and the bus must not carry them either. The page reacts by
  calling `status` with its own session, and only the session that opened
  the request gets the result. Whoever listens to the channel learns that
  something happened to a sid.
- **The signal has to reach the right replica.** The app posts to one
  replica, the page holds its event stream on another. Publish the sid on
  a bus all replicas listen to (Redis pub/sub, your message broker) and
  let each replica wake the streams it holds.

The [demo](examples/nestjs-demo) does exactly this in about fifty lines:
an SSE route fed by `onState`, through Redis pub/sub when `REDIS_URL` is
set (`src/cluster.ts`). A hook that throws does not fail the app's request,
and the widget still asks `status` every 15 seconds as a safety net.

### Behind several proxies

The app shows the user where the request came from, so the server needs
the browser's real IP. Each of your proxies appends the address it got the
request from to `X-Forwarded-For`. Behind one proxy the browser is the last
entry (`trustProxy: true`, the default). Behind two, for example an
external balancer and then a Kubernetes ingress, it is the second from the
end: set `trustProxy: 2`. Entries further to the left were sent by the
client and are not trusted. `trustProxy: false` takes the connection
address.

### A server of your own

If you implement the protocol yourself instead of using these packages
(another language, your own request model), the cryptography is the easy
part. These are the properties the packages keep and a custom server has
to keep too:

1. **The sid is random and one-time.** At least 128 bits from a
   cryptographic generator, a new one for every `init`. Do not reuse an id
   you already have (an order or payment number): the sid is in the QR and
   in the link, and whoever knows it can start the exchange from their own
   phone. A repeated `init` for the same payment issues a new sid.
2. **The values go to the page that asked, once.** Bind the request to the
   page session at `init` and hand the record only to that session; then
   wipe it. Knowing the sid alone must not be enough to read the values.
3. **A push channel carries a signal, not the data.** If the page learns
   about the result over a websocket, send "the request changed" and let
   the page fetch the values with its session. A subscription by sid or by
   an order number is not an authorization.
4. **One phone per request, a limited number of code attempts.** The first
   `sk-data-request` (or `sk-login`) takes the sid, a second one gets
   `409 in-progress`. After 5 wrong codes the request is dropped. On
   several replicas both checks must be atomic in the shared store.
5. **Check every envelope.** `meta.data.target` is your site, `v` is 1,
   the data envelope comes from the same sender address as the request
   envelope, the kind is the one you asked for, and only the keys you
   asked for are taken from the values.
6. **Say what the data is for.** Put the lines about the request (the
   shop, the amount, the order) into `items` of the challenge, from your
   own data about the order and never from what the page sent. See
   ["What the data is for"](#what-the-data-is-for).
7. **Do not keep the values.** In memory until the hand-over, or encrypted
   in the shared store with a short lifetime; never in logs.
8. **A stand runs in the test mode.** `mode=test` in the link makes the
   app send masked values, see ["Test mode"](#test-mode).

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
npm run build      # dist for core, redis, nestjs, widget
npm run check      # tsc for all packages + vitest
REDIS_URL=redis://127.0.0.1:6379 npm run check   # the same plus the Redis store against a live Redis (skipped without it)
npm run demo       # http://localhost:3000, random mnemonic
DEMO_FAKE_PHONE=1 npm run demo   # plus POST /demo/phone?sid=… instead of a phone (phone-data, phone-save, phone-sign for the other flows)
SK_TEST_MODE=1 npm run demo      # data requests in the test mode: the app sends masked values
# several replicas on one Redis: the same mnemonic, different ports
REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" PORT=3000 npm run demo
REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" PORT=3001 npm run demo
```

The envelope cryptography (`packages/core/src/crypto`) is synced from the
Secret Keeper browser extension with `npm run sync-sk-crypto`; the source
revision is recorded in `SYNCED_FROM`. The packet vectors of saving to
the vault (`packages/core/test/fixtures/save_vectors.json`) come from the
Secret Keeper protocol vectors with `npm run sync-save-vectors`: the app's
parser runs on the same file. The same script copies
`save_edge_packets.json`, packets at the edges of the rules where Dart,
JavaScript and .NET read one rule differently; the app and the .NET
library run it too. Where the answers differ this library is stricter
than the app, never the other way round. The vectors of signing
(`sign_vectors.json`: signatures, forged ones, documents the app takes
and refuses) come with the same script, and `app_fixtures.json` holds the
envelopes the app itself sends in the exchange, signature included: the
tests let the library answer them.

## License

MIT.
