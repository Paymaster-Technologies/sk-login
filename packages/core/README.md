# @paymastech/sk-login-core

Server side of sign-in through Secret Keeper, independent of any HTTP
framework: envelope cryptography, requests keyed by sid, a challenge with a
6-digit code and browser context, code verification, the admission
decision, the request store. Also the data request (protocol § 4.6): a
vault record for a form, `SkDataRequest`.

Ready-made adapter for NestJS: [`@paymastech/sk-login-nestjs`](https://www.npmjs.com/package/@paymastech/sk-login-nestjs).
For other frameworks an adapter is written on top of this package:

```ts
import { SkLogin, identityFromMnemonic, contextFromHeaders, langFromAcceptLanguage, LoginError } from '@paymastech/sk-login-core';

const sk = new SkLogin<User>({
  identity: identityFromMnemonic(process.env.SK_SERVER_MNEMONIC!),
  site: 'example.com', // the public host, or host/path for an application below its root: in the QR with the server address; the app posts to https://<site>/sk/login
  // (address, { sid, ctx }): the request's sid and browser context, for a decision tied to the page's request
  access: async (address) => (await users.has(address) ? { kind: 'granted', user: await users.get(address) } : { kind: 'denied', reason: 'unknown' }),
});

// POST init (browser): QR and sid
const init = await sk.init(contextFromHeaders((h) => req.headers[h], req.socket.remoteAddress));

// POST /sk/login (the app, text/plain)
try {
  const r = await sk.handleEnvelope(bodyText, langFromAcceptLanguage(req.headers['accept-language']));
  // 'challenge' -> reply with r.armored as text/plain; 'code-accepted' -> { sent: true }; 'cancelled' -> 204
} catch (e) {
  if (e instanceof LoginError) res.status(e.status).json({ error: e.code, message: e.message });
}

// GET status (browser); expiresInMs comes with new/challenged for the page's countdown
const { state, user, reason, expiresInMs } = await sk.poll(sid);   // authenticated -> set a session for user

// POST code (browser, manual entry)
const user = await sk.submitCode(sid, code);          // LoginError on a wrong code or a refusal

// GET target (humans, agents): { id, site?, v, url, requestUrl?, serverAddress, checkDigits }
const info = sk.targetInfo(`https://${sk.site}/sk/login`, `https://${sk.site}/sk/request`);
```

Data request, the same shape:

```ts
import { SkDataRequest, ownerKey } from '@paymastech/sk-login-core';

const data = new SkDataRequest({ identity, site: 'example.com' });
// on a staging environment: { identity, site, testMode: true }, the link carries mode=test and the app sends masked values (poll: masked: true)

// POST request/init (browser, signed in): the owner is the page session, only it gets the values
const init = await data.init('card-details', ownerKey(sessionToken), ctx);   // { sid, kind, fields, payloadUrl, schemeUrl, expiresAt, ttlMs }
// only a part of the kind dictionary (never the CVV: it is not in it); a foreign key throws, an empty list is the whole dictionary
const part = await data.init('personal-data', ownerKey(sessionToken), ctx, ['name', 'email']);
// what the data is for: lines for the consent screen of the app, shown as they are before the browser context
const paid = await data.init('card-details', ownerKey(sessionToken), ctx, undefined, [
  { name: 'Shop', value: 'Test store' },
  { name: 'Amount', value: '100.00 USD' },
]);

// a record the site gave to the vault under its own type comes back (a draft): the kind is that type,
// `fields` names the `key`s wanted; poll then carries `record` and, by key, `values`
const back = await data.init('example.com:gift-card', ownerKey(sessionToken), ctx, ['code']);

// POST data (phone, text/plain): sk-data-request -> challenge envelope, sk-data / sk-data-cancel -> 204
const r = await data.handleEnvelope(bodyText, lang);   // r.kind: 'challenge' | 'filled' | 'cancelled'

// GET request/status (browser)
const poll = await data.poll(sid, ownerKey(sessionToken));   // { state } | { state: 'filled', values, sender, filledAt, masked? }
```

`poll` returns the values once and wipes them; a sid asked by another owner
answers `expired`. Only the keys of the request set issued for the sid are
taken from the app's answer; any other key is ignored, so an app build that
predates `fields` and sends the whole record keeps working. See "Data
request" in the repository README.

Saving to the vault (protocol § 4.8, a draft: pre-release only, the format
may change), the opposite direction:

```ts
import { SkSave, SavePacketError, ownerKey } from '@paymastech/sk-login-core';

const save = new SkSave({ identity, site: 'example.com' });

// POST save/init (browser): the records come from your own data for the session.
// `address` binds the request to the profile the person signed in with: it gets the
// records at once and no other profile does. Without it the page must show the code.
const init = await save.init(records, ownerKey(sessionToken), ctx, { address: user.skAddress });   // throws SavePacketError for records the app would refuse

// POST /sk/save (phone, text/plain)
const r = await save.handleEnvelope(bodyText, lang);
// 'challenge' | 'packet' -> reply with r.armored as text/plain; 'waiting' -> 202, empty body; 'saved' | 'cancelled' -> 204

// GET save/status (browser): { state } | { state: 'waiting', code, sender } | { state: 'saved', sender, saved }
const poll = await save.poll(sid, ownerKey(sessionToken));
// POST save/approve, save/decline (browser): the buttons next to the code
await save.approve(sid, ownerKey(sessionToken));
await save.decline(sid, ownerKey(sessionToken));
```

The packet is wiped from the store when it is handed over or the request
ends. See "Saving to the vault (draft)" in the repository README.

Signing a document (protocol § 4.9, a draft: pre-release only, the format
may change):

```ts
import { SkSign, SignDocumentError, verifyDocumentSignature, ownerKey } from '@paymastech/sk-login-core';

const sign = new SkSign({
  identity,
  site: 'example.com',
  // the signature is checked; store it before the app hears "signed" (called once per request)
  onSigned: async ({ site, address, sid, document, publicKey, signature }) => { await signatures.put(sid, { site, address, sid, document, publicKey, signature }); },
});

// POST sign/init (browser): the document comes from your own data for the session.
// `address` binds the request to the profile the person signed in with.
const init = await sign.init(document, ownerKey(sessionToken), ctx, { address: user.skAddress });   // throws SignDocumentError for a document the app would refuse

// POST /sk/sign (phone, text/plain)
const r = await sign.handleEnvelope(bodyText, lang);
// 'challenge' | 'order' -> reply with r.armored as text/plain; 'signed' | 'cancelled' -> 204; LoginError 'bad-signature' -> 400

// 'declined' (403) is what the app gets after the page closed the request

// GET sign/status (browser): { state } | { state: 'delivered', sender } | { state: 'signed', site, address, sid, document, publicKey, signature }
const poll = await sign.poll(sid, ownerKey(sessionToken));

// POST sign/decline (browser): the popup was closed before the signature
await sign.decline(sid, ownerKey(sessionToken));

// anywhere, later: no secret and no network
const stands = verifyDocumentSignature({ site, address, sid, document, publicKey, signature });
```

The signature is made over the document text as the app received it,
bound to the site, the address and the request (`sid`). See "Signing a document (draft)" in
the repository README for what it proves and what it does not.

Several replicas need a shared request store: `store` of every class takes
any `SidStore` (`get`, `set(entry, ttlMs, expectedRev?)`, `delete(sid,
expectedRev?)`, both conditional on the revision and atomic);
`@paymastech/sk-login-redis` is a ready one. `onState` of every class
reports every stored change of a request (`{ sid, state }`, plus `owner`
for a data request), to signal the page instead of polling. `EntrySeal`
encrypts an entry for a store outside the process with a key derived from
the server identity. See "Running in a cluster" in the repository README.

Exports: `SkLogin`, `SkDataRequest`, `SkSave`, `SavePacketError`, `checkSavePacket`, `savePacket`, `SAVE_LIMITS`, `saveMeta`, `SkSign`, `SignDocumentError`, `checkSignDocument`, `signDocumentText`, `verifyDocumentSignature`, `signMeta`, `signDocument` (the app's side, for tests), `LoginError`, `MemoryPendingStore`,
`MemorySidStore`, `PendingStore`, `DataRequestStore`, `SidStore`, `SidEntry`,
`changeEntry`, `EntrySeal`, `LoginStateEvent`, `DataStateEvent`,
`KINDS`, `isKind`, `requestFields`, `ownerKey`, `resolveService`, `normalizeSite`, `SITE_HOST_RE`, `SITE_PATH_RE`, `TargetInfo`, `contextFromHeaders`, `describeContext`,
`parseUserAgent`, `langFromAcceptLanguage`, `identityFromMnemonic`,
`generateMnemonic`, `deriveIdentityKeys`, `keyCheckDigits`, `encryptEnvelope`,
`decryptEnvelope`, `loginMeta`, `requestMeta`, `payloadQuery`.

Protocol, API and onboarding description: [repository README](https://github.com/Paymaster-Technologies/sk-login#readme).
