# nestjs-demo

A minimal NestJS application with `SkLoginModule` and the widget: a page
with a "Sign in" button, an in-memory cookie session, `GET /me`, `GET /logout`,
and, once signed in, a card form with "Fill from Secret Keeper" (a data
request, protocol § 4.6). The CVV field stays empty: the page never
receives it, the payer types it.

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
