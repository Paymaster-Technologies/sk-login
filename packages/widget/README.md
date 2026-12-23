# @paymastech/sk-login-widget

Secret Keeper popups for the browser. `mountSkLogin` is the sign-in: a QR
code with the time left drawn as a shrinking ring around the logo (red in
the last seconds, like the TOTP card in the app), a "with the app" button
on the same device, waiting for confirmation, manual code entry, refusal
and timeout screens.
`mountSkRequest` is "fill from Secret Keeper": the same sheet asking the
app for a vault record (login and password, card details, personal data)
and handing the values to the page. `mountSkSave` (a draft, pre-release
only) is "save to Secret Keeper": the site hands records to the app, the
popup shows the QR and, when the server asks for it, the code of the app
with "Hand over" and "Decline". `mountSkSign` (a draft, pre-release only)
is "sign a document": the popup shows the QR and follows the app until
the server has checked the signature. A bottom sheet on narrow screens, a
centered card on wide ones. No framework, about 40 KB, injects its own
styles. The look is that of the popups on
[auth.secretkeeper.net](https://auth.secretkeeper.net), the reference consumer.

Works against the routes mounted by
[`@paymastech/sk-login-nestjs`](https://www.npmjs.com/package/@paymastech/sk-login-nestjs)
or any adapter on top of `@paymastech/sk-login-core` (`init`, `status`,
`code` for the sign-in; `request/init`, `request/status` for data requests;
`save/init`, `save/status`, `save/approve`, `save/decline` for saving;
`sign/init`, `sign/status`, `sign/decline` for signing).

## Setup

As a single file with the `SkLoginWidget` global, served by your site from
your own static files:

```html
<!-- dist/sk-login-widget.global.js from the package -->
<script src="/static/sk-login-widget.global.js"></script>
<script>
  const login = SkLoginWidget.mountSkLogin({
    apiBase: '/api/sk',
    lang: 'ru',
    onSuccess: (extra) => location.reload(),
  });
  document.getElementById('login').onclick = () => login.open();
</script>
```

As a module:

```ts
import { mountSkLogin } from '@paymastech/sk-login-widget';
const login = mountSkLogin({ apiBase: '/api/sk', lang: 'en', onSuccess: () => location.reload() });
```

Fill a form from the vault:

```ts
import { mountSkRequest } from '@paymastech/sk-login-widget';
const fill = mountSkRequest({
  apiBase: '/api/sk',
  lang: 'en',
  onFilled: ({ kind, values, sender, filledAt }) => { form.pan.value = values.pan ?? ''; },
});
button.onclick = () => fill.open('card-details');   // 'login-password' | 'card-details' | 'personal-data'
// only some fields of the kind: fill.open('personal-data', { fields: ['name', 'email'] })
```

Hand records to the vault (a draft: protocol § 4.8 is not final):

```ts
import { mountSkSave } from '@paymastech/sk-login-widget';
const save = mountSkSave({
  apiBase: '/api/sk',
  lang: 'en',
  onSaved: ({ saved, sender }) => { note.textContent = `In the vault: ${saved}`; },
});
button.onclick = () => save.open({ card: 'c-17' });   // the argument goes to the server's save/init as the JSON body
```

The records never pass through the page: the server hands them to the app
in an envelope, the widget follows only the state.

Give a document to sign (a draft: protocol § 4.9 is not final):

```ts
import { mountSkSign } from '@paymastech/sk-login-widget';
const sign = mountSkSign({
  apiBase: '/api/sk',
  lang: 'en',
  onDocument: (text) => { preview.textContent = text; },   // the text the app is about to show
  onSigned: ({ site, address, sid, document, publicKey, signature }) => { note.textContent = `Signed by ${address}`; },
});
button.onclick = () => sign.open({ order: 'o-17' });   // the argument goes to the server's sign/init as the JSON body
```

The page gets the signature for display only: the server has checked and
stored it before the popup says "signed".

## Options

Common to all popups:

| Option | Default | Meaning |
| --- | --- | --- |
| `apiBase` | `/api/sk` | module route prefix (may be an absolute URL of another origin, then see `credentials`) |
| `lang` | `ru` | `ru` or `en` |
| `onCancelled()` | | the user declined the request in the app |
| `onClose(reason)` | | the popup closed: `'user'` (the close button, Esc, the scrim, "Close" on a final view, the page's `close()`), `'result'` (it closed itself after a result; `onSuccess` / `onFilled` follows right away) or `'restart'` (see `onRestart`) |
| `onRestart()` | | the person asked for a new attempt ("Refresh" on an expired QR, "Try again" on a final view inline); when set, the sheet hides (`onClose('restart')`) and the page makes the next request itself (`open()`), for a flow that needs the person's input first; without it the widget requests a new QR on its own |
| `theme` | by `prefers-color-scheme` | force `light` or `dark` |
| `logoUrl` | built-in | logo in the center of the QR |
| `skSiteUrl` | `https://secretkeeper.net` | where the "install Secret Keeper" link points |
| `headers`, `credentials` | `same-origin` | for fetch calls to the API (CSRF header, cookies for another origin) |
| `pollMs` | 2000 | `status` polling period; with a transport that has `subscribe` the status is asked on a signal and by the clock only every 15 s (see "Events instead of polling") |
| `container` | | render inline into this element instead of a modal dialog (see "Inline") |
| `hideTitle` | `false` | inline only: no bar at all (the title and the empty close slot), the page has its own heading |
| `frameless` | `false` | inline only: no card around the views (border, background, radius) - the page is already a panel, a second frame would nest panels |
| `styleNonce` | | Content Security Policy nonce for the `<style>` the widget injects (see "Content Security Policy") |

`mountSkLogin`:

| Option | Default | Meaning |
| --- | --- | --- |
| `texts` | | override any strings (`Partial<Texts>`) |
| `onSuccess(extra)` | required | sign-in succeeded; `extra` is what `onAuthenticated` returned on the server, merged with what `complete` returned |
| `onDenied(reason, message)` | | the server did not let this address in |
| `transport` | the module's routes under `apiBase` | own server calls: `init()`, `status(sid)`, `submitCode?(sid, code)`, `cancel?(sid)`, `subscribe?(sid, onSignal)` (see "Own routes"); `mountSkRequest` takes its own: `init(kind, fields?)`, `status(sid)`, `subscribe?` |
| `complete(sid, extra)` | | finish the sign-in on the server after `authenticated`; the widget waits, does not close and does not call it twice; `onSuccess` only after it resolves; a rejection is shown as an error view (`error.message`, or `texts.completeFailed`) and is not retried |
| `onCompleteError(error)` | | `complete` rejected (the error is already on the screen) |
| `onCancelError(error)` | | `transport.cancel` rejected; the error is already on the screen with "Try again" |
| `onFailed(message)` | | `transport.status` answered `failed`: the request is over for the service's own reason, the view shows `message` (or `texts.completeFailed`) and polling stops |
| `manualCode` | `true` | offer the code entry after the scan; forced off when the transport has no `submitCode` |
| `recoveryLink` | | `{ text, href?, onClick? }`: a link under every view (the QR, the waiting, the errors), e.g. "No access to Secret Keeper?"; hidden only while `complete` or `transport.cancel` runs |
| `autoStart` | `true` | inline mode: request the QR right away on mount |

`mountSkSave` (a draft):

| Option | Default | Meaning |
| --- | --- | --- |
| `texts` | | override any strings (`Partial<SaveTexts>`) |
| `onSaved({ saved, sender })` | | the app reported that the records are in the vault (`saved`: how many of the packet, those already there included); the popup shows "Saved" with "Done" |
| `onDeclined()` | | the person pressed "Decline" next to the code; the popup is already closed |
| `onCancelled()` | | the person declined in the app (a final view) |
| `onUnauthorized()` | reload | the page session is gone (`save/init` or `save/status` answered 401) |
| `transport` | the module's routes under `apiBase` | own server calls: `init(payload?)`, `status(sid)`, `approve(sid)`, `decline(sid)`, `subscribe?(sid, onSignal)`; `httpSaveTransport(apiBase, fetchOpts?)` is the default one |

It returns `{ open(payload?), close(), destroy(), element }`. Whether the
popup shows a code is the server's choice per request (see "Who gets the
records" in the repository README): with a request bound to the person's
address it only waits; otherwise, after the scan, it shows the code the
app shows too, and the records leave the server only after "Hand over".
Closing the popup before the records went out declines the request on the
server (`transport.decline`, not awaited), so an app that scanned
meanwhile gets a refusal instead of the records. When the time runs out
after the records went to the app, the final view says that the outcome
is unknown: the app's report may have been lost.

`mountSkSign` (a draft):

| Option | Default | Meaning |
| --- | --- | --- |
| `texts` | | override any strings (`Partial<SignTexts>`) |
| `onDocument(document)` | | the server issued a request: the document text that will be signed, as `sign/init` returned it |
| `onSigned({ site, address, sid, document, publicKey, signature })` | | the server checked the signature: the six values a later check needs; the popup shows "signed" with "Done" |
| `onRejected()` | | the app sent a signature that does not stand (a final view) |
| `onCancelled()` | | the person declined in the app (a final view) |
| `onUnauthorized()` | reload | the page session is gone (`sign/init` or `sign/status` answered 401) |
| `transport` | the module's routes under `apiBase` | own server calls: `init(payload?)`, `status(sid)`, `decline(sid)`, `subscribe?(sid, onSignal)`; `httpSignTransport(apiBase, fetchOpts?)` is the default one |

It returns `{ open(payload?), close(), destroy(), element }`. The popup
never shows a code: the app asks the person on its own screen, with the
document in front of them. Closing the popup before the signature
declines the request on the server (`transport.decline`, not awaited):
an app that has the document gets a refusal in reply to its signature and
tells the person that the document is not signed. A signature that
reached the server before the decline stands, and `onSigned` of the
popup is not called for it: a page that acts on signatures reads them
from its server. While they read, the popup waits as long as the server does (five minutes
by default); when that time runs out the final view says that the
document is not signed.

`mountSkLogin` returns `{ open(), close(), destroy(), element }`. `close()` with a request
in flight ignores further answers to that sid and, when the transport has
`cancel`, calls `transport.cancel(sid)` first: the sheet shows a waiting
view and closes once it resolves (`onClose('user')`); a rejection keeps
the sheet open with the error message (`error.message`, or
`texts.cancelFailed`) and "Try again", which runs the cancel again, and
calls `onCancelError`. After `authenticated` nothing is cancelled.
`close()` is ignored while `complete` or the cancel runs. `destroy()`
removes the sheet; answers that arrive later (`init`, `complete`,
`cancel`) are dropped and no callbacks fire.

### Own routes (second factor)

A service that uses Secret Keeper as a second factor after a password
usually has its own routes and response formats, finishes the sign-in with
an extra server call (browser binding, session) and does not want the
manual code. Everything in the widget's flow is replaceable:

```ts
const login = mountSkLogin({
  container: document.getElementById('second-factor')!,   // inline, the QR appears at once
  lang: 'en',
  manualCode: false,
  recoveryLink: { text: 'No access to Secret Keeper?', href: '/account/recover' },
  transport: {
    init: () => post('/auth/2fa/sk/start'),                               // -> { sid, payloadUrl, schemeUrl, ttlMs, qrSvg }
    status: (sid) => get(`/auth/2fa/sk/state?sid=${sid}`),               // -> { state, ...extra }
    cancel: (sid) => post('/auth/2fa/sk/cancel', { sid }),               // the person gave up
  },
  complete: async (sid) => {
    const r = await fetch('/auth/2fa/sk/complete', { method: 'POST', body: JSON.stringify({ sid }) });
    if (!r.ok) throw new Error((await r.json()).message ?? 'Could not finish the sign-in');
    return r.json();                                                     // merged into onSuccess(extra)
  },
  onSuccess: () => location.assign('/'),
});
```

`init` must return what the module's `POST init` returns (`sid`,
`schemeUrl`, `ttlMs`, `qrSvg`, `payloadUrl`, plus `expiresInMs` when the
deadline is shorter than `ttlMs`); `status` returns `{ state, reason?,
message?, expiresInMs?, ...extra }` with the module's states (`new`,
`challenged`, `authenticated`, `denied`, `cancelled`, `expired`) or
`failed` with a `message` when the service ends the request for a reason
of its own (the site session is gone, a limit was hit): a final view, no
more polling. With `expiresInMs` on `new` and `challenged` the countdown
follows the server clock instead of the local `ttlMs`;
`submitCode` returns `{ kind: 'ok', extra? } | { kind: 'wrong' } | { kind:
'denied', reason?, message? } | { kind: 'stale' }`. A rejected `init` or
`submitCode` shows "could not reach the site"; a rejected `status` is
ignored and the next poll retries. The default transport is exported as
`httpTransport(apiBase, fetchOpts?)` if you only need to wrap it.

The data request popup has a transport of the same kind:

```ts
const fill = mountSkRequest({
  lang: 'en',
  transport: {
    init: (kind, fields) => post('/pay/sk/start', { kind, fields }),     // -> { sid, kind, fields, payloadUrl, schemeUrl, ttlMs, qrSvg }
    status: (sid) => get(`/pay/sk/state?sid=${sid}`),                    // -> { state, expiresInMs? } | { state: 'filled', values, sender, filledAt, masked? }
  },
  onFilled: ({ values }) => { form.pan.value = values.pan ?? ''; },
});
```

`status` returns the module's states (`new`, `challenged`, `filled`,
`cancelled`, `expired`). When the page session is gone, throw
`SkUnauthorizedError` from `init` or `status`: the popup closes and
`onUnauthorized` is called (the default transport does it on HTTP 401). The
default transport is `httpRequestTransport(apiBase, fetchOpts?)`; `fetchOpts`
is a function that adds to the options of every call (a CSRF header,
`credentials`), without it the calls are same-origin.

### Events instead of polling

Polling asks the server every two seconds per open popup. A service that
already has a push channel to the page (SSE, a websocket, SignalR) can use
it instead: give the transport a `subscribe`.

```ts
const events = (sid: string, onSignal: () => void) => {
  const source = new EventSource(`/api/sk-events?sid=${encodeURIComponent(sid)}`);
  source.onopen = onSignal;        // connected or reconnected: something may have passed meanwhile
  source.onmessage = onSignal;     // the server says: the request changed
  return () => source.close();     // the request is over or the popup closed
};

mountSkRequest({
  transport: { ...httpRequestTransport('/api/sk'), subscribe: events },
  onFilled,
});
```

`subscribe(sid, onSignal)` opens the channel for one request and returns a
function that closes it. On every signal the widget calls `status`, exactly
as a poll would, so the signal itself carries nothing: not the state and
never the values. The record still reaches the page only through
`status`, with the page's session, once. A stranger who listens to the
channel learns that something happened to a sid and nothing else.

Call `onSignal` when the channel connects or reconnects too: an event may
have passed while it was down. As a safety net the widget still asks
`status` every 15 seconds (or every `pollMs`, when that is longer).
Signals may come in bursts: the widget never has two `status` calls in
flight, a signal during a call leads to one more call after it.

On the server the signal comes from the `onState` option of the module
(`OnState` in the .NET package): it is called after every stored change of
a request, with the sid and the new state. See "Running in a cluster" in
the repository README for a server with several replicas.

### Inline

With `container` the sheet is rendered into the given element: no
backdrop, no close button, no Esc, the width follows the container (up to
480 px). The QR is requested on mount (`autoStart: false` to wait for
`open()`). On the final views (declined, timed out, refused, failed) the
button is "Try again" and starts a new request (or calls `onRestart` when
it is set); `close()` hides the sheet and `open()` shows it again with a
new request. `hideTitle` drops the bar (the title row) when the page has
its own heading; `frameless` drops the card (border, background, radius)
when the page already draws one. `element` is the inline
root (`div.skl.skl-inline`), otherwise the `<dialog>`.

`mountSkRequest`:

| Option | Default | Meaning |
| --- | --- | --- |
| `texts` | | override any strings (`Partial<RequestTexts>`) |
| `onFilled({ kind, values, record?, sender, filledAt, masked? })` | required | the record arrived; the popup is already closed. `masked: true`: the server runs data requests in the test mode and the app sent the values partly masked, they are not real data. `record` (draft): the kind was the service's own type (`open('shop.example:gift-card')`), the record the site gave to the vault came back as `{ type, typeName, title?, description?, fields: [{ key?, name, value, type? }] }`; `values` then holds the values of its fields that have a `key` |
| `onUnauthorized()` | `location.reload()` | the server answered 401: the page session is gone |

Returns `{ open(kind, { fields }?), close(), destroy(), element }`. `fields`
narrows the request to some keys of the kind dictionary (the server refuses
a key outside it); without it the app is asked for the whole kind. The card
CVV is never among the values: leave it an input the payer fills. The popup
shows a one-paragraph introduction to Secret Keeper until the first scan from this
browser (`localStorage` key `sk-intro-done`).

## Content Security Policy

The widget is one script file served by your site. It loads no code, makes
no calls to other origins (only `fetch` to `apiBase`) and uses no `eval`.
What a strict policy has to allow:

| Directive | Value | Why |
| --- | --- | --- |
| `script-src` | `'self'` | the widget file among your static files |
| `connect-src` | `'self'` | the module routes (the origin of `apiBase` when it is another one) |
| `style-src` | `'nonce-...'` with `styleNonce`, otherwise `'unsafe-inline'` | the widget injects one `<style>` element |
| `img-src` | `'self'` with `logoUrl`, otherwise `data:` | the built-in logo is a data URI |

```ts
mountSkRequest({ apiBase: '/api/sk', styleNonce: nonce, logoUrl: '/static/sk-logo.svg', onFilled });
```

`styleNonce` is the nonce of the current response, the one in the
`Content-Security-Policy` header. The styles are injected once per page, by
the first mount, so pass the same nonce to every mount. The markup has no
`style` attributes; the countdown ring is drawn through `element.style`,
which `style-src` does not restrict. The links in the sheet (the app site,
`sk://`) are plain navigation, not `connect-src`.

Not supported: a page that enforces Trusted Types
(`require-trusted-types-for 'script'`) without a default policy. The
widget builds its markup with `innerHTML` and fails to mount there.

## Appearance

Classes are prefixed with `skl-`, colors come from variables on `dialog.skl`:
`--skl-bg`, `--skl-item`, `--skl-text`, `--skl-secondary`, `--skl-primary`,
`--skl-primary-soft`, `--skl-separator`, `--skl-surface-high`,
`--skl-danger`, `--skl-font`, `--skl-mono`. Override them on `:root` or on `.skl`.
The variables are the supported surface; the `skl-*` class names and the
markup are internal and may change between releases.
Below 600 px the dialog becomes a bottom sheet with a handle and a
full-width action button.
