// Minimal NestJS app with Secret Keeper sign-in: the module under /api/sk,
// a page with the widget at /, a cookie session, /me reads it. Signed in,
// the page also shows a card form with "Fill from Secret Keeper" (§ 4.6).
// "Save to the vault" (§ 4.8, a draft) hands sample records to the app:
// signed in, they go to the address of the session at once; not signed in,
// the page shows the code of the app and asks first.
//
//   SK_SERVER_MNEMONIC="word1 … word12" npm run demo
//
// Without a mnemonic in the environment a random one is generated for the
// lifetime of the process (the server address changes on every start,
// which is fine for a demo).
// DEMO_FAKE_PHONE=1 enables /demo/phone: an app emulation to go through
// the sign-in without a phone (development only, see phone.ts).
//
// The page does not poll: the module's `onState` feeds a Server-Sent Events
// stream (/api/sk-events) and the widget asks `status` on its signals.
//
// REDIS_URL=redis://… runs the demo as one replica of several: the requests
// live in Redis (RedisSidStore), so do the demo sessions, and the signals
// go through Redis pub/sub. Start as many processes as you like on
// different ports with the same SK_SERVER_MNEMONIC; the page may talk to
// one and the app to another.

import 'reflect-metadata';

import { Controller, Get, Module, Query, Req, Res } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { generateMnemonic, identityFromMnemonic, ownerKey, type AccessDecision, type SaveRecord } from '@paymastech/sk-login-core';
import { SkLoginModule } from '@paymastech/sk-login-nestjs';
import { RedisSidStore } from '@paymastech/sk-login-redis';
import { Redis } from 'ioredis';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sessionStore, stateBus } from './cluster.js';
import { FakePhoneController } from './phone.js';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const widgetJs = readFileSync(require.resolve('@paymastech/sk-login-widget/iife'), 'utf8');
const indexHtml = readFileSync(join(here, 'index.html'), 'utf8');

interface User {
  address: string;
}

const redis = process.env.REDIS_URL ? new Redis(process.env.REDIS_URL) : undefined;
// Replicas that share a store must share the seed phrase: a random one per process would not do.
if (redis && !process.env.SK_SERVER_MNEMONIC) throw new Error('REDIS_URL is for several replicas: set SK_SERVER_MNEMONIC, the same for all of them');

/** Demo sessions: token to user. */
const sessions = sessionStore<User>(redis);
const sessionToken = (req: any) => /(?:^|;\s*)demo_session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
/** A visitor without a sign-in still owns the save requests of the page: a cookie set with the page. */
const visitorToken = (req: any) => /(?:^|;\s*)demo_visitor=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
/** "A request changed", from the replica the app posted to, to the one holding the page's stream. */
const bus = stateBus(redis);

@Controller()
class PagesController {
  @Get()
  index(@Req() req: any, @Res() res: any) {
    if (!visitorToken(req)) res.header('set-cookie', `demo_visitor=${randomBytes(24).toString('base64url')}; Path=/; HttpOnly; SameSite=Lax`);
    res.type('text/html').send(indexHtml);
  }

  @Get('sk-login-widget.js')
  widget(@Res() res: any) {
    res.type('application/javascript').send(widgetJs);
  }

  @Get('me')
  async me(@Req() req: any, @Res() res: any) {
    const token = sessionToken(req);
    const user = token ? await sessions.get(token) : undefined;
    res.type('application/json').send(JSON.stringify(user ? { user } : { user: null }));
  }

  @Get('logout')
  async logout(@Req() req: any, @Res() res: any) {
    const token = sessionToken(req);
    if (token) await sessions.delete(token);
    res.header('set-cookie', 'demo_session=; Path=/; Max-Age=0').redirect('/');
  }

  /**
   * The push channel of the page: one event per change of the request. The
   * event says nothing but "ask status": the sid is known only to the page
   * that opened the request, and the outcome is handed over by `status` to
   * that page's session, so the stream needs no session check of its own.
   */
  @Get('api/sk-events')
  events(@Query('sid') sid: string, @Req() req: any, @Res() res: any) {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
    res.write(': connected\n\n');
    const stop = bus.listen(sid, () => res.write('data: changed\n\n'));
    req.on('close', stop);
  }
}

/** The order the card form pays for; the same lines are on the page. */
const DEMO_ORDER = { title: 'Demo order No. 1024', amount: '100.00 USD' };

const SITE = process.env.SK_SITE ?? 'demo.example';

/**
 * What the demo hands to the vault, all made up. A known type
 * (`login-password`, `totp`, `text-note`, `links`) becomes a record of that
 * kind in the app; the service's own type `<host>:<name>` is stored in the
 * general form and shown by the captions given here. A real service takes
 * the values from its own data for the session, never from the page.
 */
const SAVE_SAMPLES: Record<string, () => SaveRecord[]> = {
  password: () => [
    {
      type: 'login-password',
      typeName: 'Password',
      title: 'Demo account',
      fields: [
        { key: 'login', name: 'Login', value: 'demo-user' },
        { key: 'password', name: 'Password', value: randomBytes(9).toString('base64url'), type: 'secret' },
      ],
    },
  ],
  'gift-card': () => [
    {
      type: `${SITE.split('/')[0]}:gift-card`,
      typeName: 'Gift card',
      title: 'Gift card for 30 USD',
      description: 'Name the code at the checkout. Valid until the end of the year.',
      fields: [
        { key: 'number', name: 'Number', value: '4400 1234' },
        { key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' },
        { name: 'Terms', value: 'One purchase.\nNot combined with other cards.', type: 'multiline' },
      ],
    },
  ],
  'recovery-codes': () => [
    {
      type: `${SITE.split('/')[0]}:recovery-codes`,
      typeName: 'Recovery codes',
      description: 'Each code signs you in once when the second factor is not at hand.',
      fields: [{ key: 'codes', name: 'Codes', value: Array.from({ length: 6 }, () => randomBytes(5).toString('hex')).join('\n'), type: 'secret' }],
    },
  ],
};

const identity = identityFromMnemonic(process.env.SK_SERVER_MNEMONIC ?? generateMnemonic());

@Module({
  imports: [
    SkLoginModule.forRoot<User>({
      identity,
      // Several replicas: the requests live in Redis, sealed with a key derived from the seed phrase.
      store: redis && new RedisSidStore({ redis, identity }),
      // A request changed: signal the page. Only the sid goes out.
      onState: ({ sid }) => bus.publish(sid),
      // SK_SITE is the public site of this service (a host, or host/path for
      // an application below the root of its host): the QR carries it with
      // the server address and the app posts to https://<site>/sk/login.
      target: { site: SITE },
      // The demo lets everyone in: a real service would look up the user by
      // the sk1… address here, check an allowlist or link to an account.
      access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
      // The browser learned about admission: issue a cookie session. You may
      // also return fields for the JSON reply (the widget passes them to onSuccess).
      onAuthenticated: async (user, { res }) => {
        const token = randomBytes(24).toString('base64url');
        await sessions.set(token, user);
        res.header('set-cookie', `demo_session=${token}; Path=/; HttpOnly; SameSite=Lax`);
        return { address: user.address };
      },
      // Data requests (§ 4.6): the owner of a request is the page session;
      // only it receives the record. Here anyone with a session cookie.
      // SK_TEST_MODE=1: the QR asks the app for masked values (a stand).
      dataRequest: {
        owner: async ({ req }) => {
          const token = sessionToken(req);
          return token && (await sessions.get(token)) ? ownerKey(token) : undefined;
        },
        store: redis && new RedisSidStore({ redis, identity }),
        onState: ({ sid }) => bus.publish(sid),
        testMode: !!process.env.SK_TEST_MODE,
        // What the card is asked for: the app shows these lines on its
        // consent screen. A real service takes them from the order of the
        // session, never from the request body.
        items: () => [
          { name: 'Order', value: DEMO_ORDER.title },
          { name: 'Amount', value: DEMO_ORDER.amount },
        ],
      },
      // Saving to the vault (§ 4.8, a draft). The owner of a request is the
      // page session: the sign-in session or, without one, the visitor cookie.
      save: {
        owner: async ({ req }) => {
          const token = sessionToken(req);
          if (token && (await sessions.get(token))) return ownerKey(token);
          const visitor = visitorToken(req);
          return visitor ? ownerKey(visitor) : undefined;
        },
        // Signed in through Secret Keeper: the records go to that address and
        // to no other, without a question on the page. Not signed in: the
        // page shows the code of the app with "Hand over" and "Decline".
        offer: async ({ req }, payload) => {
          const sample = (payload as { sample?: unknown } | undefined)?.sample;
          const records = typeof sample === 'string' && Object.hasOwn(SAVE_SAMPLES, sample) ? SAVE_SAMPLES[sample]() : undefined;
          if (!records) return undefined;
          const token = sessionToken(req);
          const user = token ? await sessions.get(token) : undefined;
          return { records, address: user?.address };
        },
        store: redis && new RedisSidStore({ redis, identity }),
        onState: ({ sid }) => bus.publish(sid),
      },
    }),
  ],
  controllers: [PagesController, ...(process.env.DEMO_FAKE_PHONE ? [FakePhoneController] : [])],
})
class AppModule {}

const app = await NestFactory.create(AppModule, { logger: ['log', 'error', 'warn'] });
const port = Number(process.env.PORT ?? 3000);
await app.listen(port);
console.log(`demo: http://localhost:${port}/  target: http://localhost:${port}/api/sk/target`);
