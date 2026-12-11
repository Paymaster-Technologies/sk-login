# nestjs-demo

A minimal NestJS application with `SkLoginModule` and the widget: a page
with a "Sign in" button, an in-memory cookie session, `GET /me`, `GET /logout`,
and, once signed in, a card form with "Fill from Secret Keeper" (a data
request, protocol § 4.6). The CVV field stays empty: the page never
receives it, the payer types it.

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
