# nestjs-demo

A minimal NestJS application with `SkLoginModule` and the widget: a page
with a "Sign in" button, an in-memory cookie session, `GET /me`, `GET /logout`,
and, once signed in, a card form with "Fill from Secret Keeper" (a data
request, protocol § 4.6). The CVV field stays empty: the page never
receives it, the payer types it. "Save to the vault" (protocol § 4.8, a
draft) goes the other way: the site hands made-up records to the app.
Signed in, they go to the address of the session at once; not signed in,
the page shows the code of the app with "Hand over" and "Decline".
"And back" asks for a record the demo gave (protocol § 4.6, the
service's own type, a draft): the app offers only the records this site
saved under that type and sends one back; the page shows its fields.
"Sign a document" (protocol § 4.9, a draft) gives a made-up order to the
app; the page then shows the site, the address, the document, the public
key and the signature, and `POST /api/verify` repeats the check for any
six values, with no session and without the app.

The page does not poll: `onState` of the module feeds a Server-Sent Events
stream (`GET /api/sk-events?sid=…`) and the widget asks `status` on its
signals (`subscribe` of the transport, see `src/index.html`).

```bash
npm i && npm run build          # from the repository root
npm run demo                    # http://localhost:3000, random mnemonic
SK_SERVER_MNEMONIC="…" SK_SITE=my-service.example npm run demo   # the public host of the service in the QR
```

Phone emulation for development without the app:

```bash
DEMO_FAKE_PHONE=1 npm run demo
# open the popup, take the sid from the "Sign in with the app" link, then
curl -X POST 'http://localhost:3000/demo/phone?sid=…'           # request + code: signs in right away
curl -X POST 'http://localhost:3000/demo/phone?sid=…&show=1'    # request only, the code is in the reply (for manual entry)
curl -X POST 'http://localhost:3000/demo/phone?sid=…&cancel=1'  # request + cancel
# data request: open "Fill from Secret Keeper", take the sid from the "Send from the app" link, then
curl -X POST 'http://localhost:3000/demo/phone-data?sid=…&kind=card-details'           # sends a sample card
curl -X POST 'http://localhost:3000/demo/phone-data?sid=…&kind=card-details&cancel=1'  # declines in the app
# a narrowed request (the link carries `fields=`): pass the same set
curl -X POST 'http://localhost:3000/demo/phone-data?sid=…&kind=personal-data&fields=name,email'
# a record of the demo comes back: press "The gift card back", take the sid and the kind from the link, then
curl -X POST 'http://localhost:3000/demo/phone-data?sid=…&kind=demo.example:gift-card'   # sends a made-up record of that type
# saving to the vault: press a button under "Save to the vault", take the sid from the "Save in the app" link, then
curl -X POST 'http://localhost:3000/demo/phone-save?sid=…'           # takes the records and reports "saved"
curl -X POST 'http://localhost:3000/demo/phone-save?sid=…&cancel=1'  # takes the records and declines in the app
# not signed in, the call waits (a minute at most) until you press "Hand over" on the page;
# the fake phone signs in as one address, so a page signed in through it gets the records at once
# signing: press "Sign a transfer order", take the sid from the "Sign with the app" link, then
curl -X POST 'http://localhost:3000/demo/phone-sign?sid=…'           # takes the document and signs it
curl -X POST 'http://localhost:3000/demo/phone-sign?sid=…&cancel=1'  # takes the document and declines in the app
curl -X POST 'http://localhost:3000/demo/phone-sign?sid=…&forge=1'   # signs another text: the server answers bad-signature
```

Several replicas on one Redis (the requests in `RedisSidStore`, the demo
sessions and the signals of the event stream through the same Redis, see
`src/cluster.ts`). The page may talk to one process and the app to another:

```bash
export REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" DEMO_FAKE_PHONE=1
PORT=3000 npm run demo &
PORT=3001 npm run demo &
# open http://localhost:3000, take the sid from the link, and let the "phone" post to the other replica
curl -X POST 'http://localhost:3001/demo/phone?sid=…'
```
