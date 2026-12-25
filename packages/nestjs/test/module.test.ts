import 'reflect-metadata';

import { type INestApplication, Module } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  type AccessDecision,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  type IdentityKeys,
  loginMeta,
  ownerKey,
  requestMeta,
  saveMeta,
  type SaveRecord,
  signDocument,
  type SignDocument,
  type SignedDocument,
  signMeta,
  verifyDocumentSignature,
} from '@paymastech/sk-login-core';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { SkLoginModule, SkLoginService } from '../src/index.js';

/** The site host: in the QR with the server address, in meta.data.target of every envelope. */
const TARGET = 'demo.example';
const MNEMONIC = generateMnemonic();

interface User {
  address: string;
}

let app: INestApplication;

/**
 * The application listens on the loopback address for the whole test. Left to supertest, every request
 * binds a fresh port on all interfaces, and such a port may already belong to another program's loopback
 * listener: the request then reaches that program (a 403, a reset, a reply that is not HTTP).
 */
const listenLocal = (application: INestApplication) => application.listen(0, '127.0.0.1');
let server: IdentityKeys;
const phone = deriveIdentityKeys(generateMnemonic());
let blocked = false;
const authenticated: User[] = [];

const envelope = (type: string, sid: string, plaintext = '', challenge?: number) =>
  encryptEnvelope({
    sender: phone,
    recipientAddress: server.address,
    plaintext,
    meta: loginMeta(TARGET, type, sid, challenge),
  });

const openChallenge = (body: string) => {
  const armored = extractArmor(body);
  const content = decryptEnvelope({ recipient: phone, armored });
  return { text: content.text.trim(), meta: JSON.parse(content.meta!) };
};

beforeAll(async () => {
  @Module({
    imports: [
      SkLoginModule.forRootAsync<User>({
        routePrefix: 'auth/sk',
        useFactory: () => ({
          mnemonic: MNEMONIC,
          target: { site: TARGET, legacyTargets: ['demo'], publicUrl: 'https://api.example.com/' },
          access: async (address): Promise<AccessDecision<User>> =>
            blocked ? { kind: 'denied', reason: 'blocked', message: { en: 'Nope' } } : { kind: 'granted', user: { address } },
          onAuthenticated: (user, { res }) => {
            authenticated.push(user);
            res.header('set-cookie', `session=${user.address}; Path=/; HttpOnly`);
            return { token: `t-${user.address.slice(0, 8)}` };
          },
        }),
      }),
    ],
  })
  class AppModule {}

  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication();
  await listenLocal(app);
  server = deriveIdentityKeys(MNEMONIC);
  expect(app.get(SkLoginService).serverAddress).toBe(server.address);
});

afterAll(async () => {
  await app.close();
});

describe('SkLoginModule over HTTP', () => {
  it('target describes the service: the endpoint the app derives from the site', async () => {
    const r = await request(app.getHttpServer()).get('/auth/sk/target').expect(200);
    expect(r.body).toEqual({
      id: TARGET,
      site: TARGET,
      v: 1,
      // From the site, whatever host answered and whatever publicUrl says: that is where the app posts.
      url: 'https://demo.example/sk/login',
      serverAddress: server.address,
      checkDigits: expect.stringMatching(/^\d{5}( \d{5}){4}$/),
    });
  });

  it('the QR carries the site and the server address; the app posts to /sk/login at the root', async () => {
    const http = request(app.getHttpServer());
    const init = await http.post('/auth/sk/init').expect(200);
    const url = new URL(init.body.payloadUrl);
    expect(url.searchParams.get('site')).toBe(TARGET);
    expect(url.searchParams.get('address')).toBe(server.address);
    expect(url.searchParams.has('target')).toBe(false);
    const sid = init.body.sid;
    const ch = await http.post('/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', sid)).expect(200);
    expect(openChallenge(ch.text).meta.data.target).toBe(TARGET);
    expect((await http.get(`/auth/sk/status?sid=${sid}`)).body).toEqual({ state: 'challenged', expiresInMs: expect.any(Number) });
    // An older app build with the embedded id posts the old target to the old alias.
    const { sid: sid2 } = (await http.post('/auth/sk/init')).body;
    const old = encryptEnvelope({ sender: phone, recipientAddress: server.address, plaintext: '', meta: loginMeta('demo', 'sk-login', sid2) });
    await http.post('/auth/sk/login').set('content-type', 'text/plain').send(old).expect(200);
    expect((await http.get(`/auth/sk/status?sid=${sid2}`)).body).toEqual({ state: 'challenged', expiresInMs: expect.any(Number) });
  });

  it('an embedded target keeps the older payload form', async () => {
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { id: 'tetatet', publicUrl: 'https://api.example.com/' },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
        }),
      ],
    })
    class EmbeddedModule {}
    const ref = await Test.createTestingModule({ imports: [EmbeddedModule] }).compile();
    const embeddedApp = ref.createNestApplication();
    await listenLocal(embeddedApp);
    try {
      const http = request(embeddedApp.getHttpServer());
      const target = await http.get('/api/sk/target').expect(200);
      expect(target.body.id).toBe('tetatet');
      expect(target.body.site).toBeUndefined();
      // No site to derive the URL from: the origin is publicUrl.
      expect(target.body.url).toBe('https://api.example.com/sk/login');
      const init = await http.post('/api/sk/init').expect(200);
      const url = new URL(init.body.payloadUrl);
      expect(url.searchParams.get('target')).toBe('tetatet');
      expect(url.searchParams.has('site')).toBe(false);
    } finally {
      await embeddedApp.close();
    }
  });

  it('full flow: init → envelope → challenge → code → status with session', async () => {
    const http = request(app.getHttpServer());
    const init = await http
      .post('/auth/sk/init')
      .set('user-agent', 'Mozilla/5.0 (Windows NT 10.0) Chrome/140 Safari/537.36')
      .set('x-forwarded-for', '203.0.113.9')
      .expect(200);
    const { sid, payloadUrl, schemeUrl, ttlMs, qrSvg } = init.body;
    expect(payloadUrl).toContain(`site=${TARGET}`);
    expect(schemeUrl.startsWith('sk://auth?')).toBe(true);
    expect(ttlMs).toBe(120_000);
    expect(qrSvg).toContain('<svg');

    expect((await http.get(`/auth/sk/status?sid=${sid}`).expect(200)).body).toEqual({ state: 'new', expiresInMs: expect.any(Number) });

    // The app: a request with challenge v2, text/plain, no body parser on the server.
    const ch = await http
      .post('/auth/sk/login')
      .set('content-type', 'text/plain')
      .set('accept-language', 'ru')
      .send(envelope('sk-login', sid, '', 2))
      .expect(200);
    expect(ch.headers['content-type']).toMatch(/text\/plain/);
    const { text, meta } = openChallenge(ch.text);
    expect(meta).toEqual({ type: 'sk-login-challenge', data: { target: TARGET, v: 1, sid, challenge: 2 } });
    const { code, items } = JSON.parse(text);
    expect(items).toEqual([
      { name: 'IP-адрес', value: '203.0.113.9' },
      { name: 'Браузер', value: 'Chrome, Windows' },
    ]);
    expect((await http.get(`/auth/sk/status?sid=${sid}`)).body).toEqual({ state: 'challenged', expiresInMs: expect.any(Number) });

    const ok = await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login-code', sid, code)).expect(200);
    expect(ok.body).toEqual({ sent: true });

    const done = await http.get(`/auth/sk/status?sid=${sid}`).expect(200);
    expect(done.body).toEqual({ state: 'authenticated', token: `t-${phone.address.slice(0, 8)}` });
    expect(done.headers['set-cookie'][0]).toContain(`session=${phone.address}`);
    expect(authenticated).toEqual([{ address: phone.address }]);
    // A second poll does not hand out a session.
    expect((await http.get(`/auth/sk/status?sid=${sid}`)).body).toEqual({ state: 'expired' });
  });

  it('manual code and cancel paths, refusal JSON for the app', async () => {
    const http = request(app.getHttpServer());
    const { sid } = (await http.post('/auth/sk/init')).body;
    const ch = await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', sid)).expect(200);
    const code = openChallenge(ch.text).text;

    expect((await http.post('/auth/sk/code').send({ sid, code: '000000' }).expect(400)).body).toEqual({ error: 'code-invalid' });
    const ok = await http.post('/auth/sk/code').send({ sid, code }).expect(200);
    expect(ok.body).toEqual({ ok: true, token: `t-${phone.address.slice(0, 8)}` });

    // Cancel from the app.
    const { sid: sid2 } = (await http.post('/auth/sk/init')).body;
    await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', sid2)).expect(200);
    await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login-cancel', sid2)).expect(204);
    expect((await http.get(`/auth/sk/status?sid=${sid2}`)).body).toEqual({ state: 'cancelled' });

    // Garbage and an unknown sid.
    expect((await http.post('/auth/sk/login').set('content-type', 'text/plain').send('hello').expect(400)).body).toEqual({
      error: 'bad-envelope',
      message: expect.any(String),
    });
    expect((await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', 'nope')).expect(404)).body.error).toBe(
      'sid-expired',
    );
    expect((await http.post('/auth/sk/code').send({ sid: 1 }).expect(400)).body).toEqual({ error: 'bad-json' });
    expect((await http.get('/auth/sk/status')).body).toEqual({ state: 'expired' });
  });

  it('access denied: 403 for the app with the service message, denied state for the browser', async () => {
    blocked = true;
    try {
      const http = request(app.getHttpServer());
      const { sid } = (await http.post('/auth/sk/init')).body;
      const ch = await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', sid)).expect(200);
      const code = openChallenge(ch.text).text;
      const r = await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login-code', sid, code)).expect(403);
      expect(r.body).toEqual({ error: 'access-denied', message: 'Nope' });
      expect((await http.get(`/auth/sk/status?sid=${sid}`)).body).toEqual({ state: 'denied', reason: 'blocked' });

      const { sid: sid2 } = (await http.post('/auth/sk/init')).body;
      const ch2 = await http.post('/auth/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', sid2)).expect(200);
      const r2 = await http.post('/auth/sk/code').send({ sid: sid2, code: openChallenge(ch2.text).text }).expect(403);
      expect(r2.body).toEqual({ denied: true, reason: 'blocked', message: 'Nope' });
    } finally {
      blocked = false;
    }
  });
});

describe('data requests (§ 4.6) over HTTP', () => {
  it('answers not-configured without the dataRequest option, target has no requestUrl', async () => {
    const http = request(app.getHttpServer());
    const target = await http.get('/auth/sk/target').expect(200);
    expect(target.body.requestUrl).toBeUndefined();
    await http.post('/auth/sk/request/init').send({ kind: 'card-details' }).expect(404);
    await http.get('/auth/sk/request/status?sid=x').expect(404);
    await http.post('/auth/sk/data').set('content-type', 'text/plain').send('hello').expect(404);
  });

  it('full flow: request/init → sk-data-request → challenge → sk-data → status hands the values once', async () => {
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { site: TARGET, publicUrl: 'https://api.example.com/' },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
          // The owner is the page session: here a header, in a real service a cookie.
          dataRequest: {
            owner: ({ req }) => (req.headers['x-session'] ? ownerKey(req.headers['x-session']) : undefined),
            // What the data is for, from the session: the app shows it before the browser context.
            items: ({ req }, kind) => (kind === 'card-details' ? [{ name: 'Order', value: `#${req.headers['x-session']}` }] : undefined),
          },
        }),
      ],
    })
    class DataModule {}
    const ref = await Test.createTestingModule({ imports: [DataModule] }).compile();
    const dataApp = ref.createNestApplication();
    await listenLocal(dataApp);
    try {
      const http = request(dataApp.getHttpServer());
      const target = await http.get('/api/sk/target').expect(200);
      expect(target.body.requestUrl).toBe('https://demo.example/sk/request');

      await http.post('/api/sk/request/init').send({ kind: 'card-details' }).expect(401);
      const badKind = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: 'pin' }).expect(400);
      expect(badKind.body.error).toBe('bad-kind');
      // The page may only narrow the request: no CVV, no other shape.
      for (const fields of [['pan', 'cvv'], 'pan']) {
        const bad = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: 'card-details', fields }).expect(400);
        expect(bad.body.error).toBe('bad-fields');
      }
      // An empty list is not an error: the whole dictionary, as without `fields`.
      const empty = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: 'card-details', fields: [] }).expect(200);
      expect(empty.body.fields).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
      expect(new URL(empty.body.payloadUrl).searchParams.has('fields')).toBe(false);
      const narrowed = await http
        .post('/api/sk/request/init')
        .set('x-session', 'a')
        .send({ kind: 'personal-data', fields: ['email', 'name'] })
        .expect(200);
      expect(narrowed.body.fields).toEqual(['name', 'email']);
      expect(new URL(narrowed.body.payloadUrl).searchParams.get('fields')).toBe('name,email');

      const init = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: 'card-details' }).expect(200);
      const { sid, fields } = init.body;
      expect(new URL(init.body.payloadUrl).searchParams.get('kind')).toBe('card-details');
      expect(new URL(init.body.payloadUrl).searchParams.has('fields')).toBe(false);
      expect(fields).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
      expect(init.body.qrSvg).toContain('<svg');

      const first = await http
        .post('/sk/request')
        .set('content-type', 'text/plain')
        .send(
          encryptEnvelope({
            sender: phone,
            recipientAddress: server.address,
            plaintext: '',
            meta: requestMeta(TARGET, 'sk-data-request', sid, 'card-details', { fields, challenge: 2 }),
          }),
        )
        .expect(200);
      const { text, meta } = openChallenge(first.text);
      expect(meta.type).toBe('sk-data-challenge');
      const { code, items } = JSON.parse(text);
      expect(items[0]).toEqual({ name: 'Order', value: '#a' });
      expect(items.at(-1).name).toBe('Browser');
      const status = await http.get(`/api/sk/request/status?sid=${sid}`).set('x-session', 'a').expect(200);
      expect(status.body.state).toBe('challenged');

      const values = { holder: 'IVAN IVANOV', pan: '4111 1111 1111 1111', exp: '12/29' };
      await http
        .post('/sk/request')
        .set('content-type', 'text/plain')
        .send(
          encryptEnvelope({
            sender: phone,
            recipientAddress: server.address,
            plaintext: JSON.stringify(values),
            meta: requestMeta(TARGET, 'sk-data', sid, 'card-details', { fields, code }),
          }),
        )
        .expect(204);

      // A stranger's session sees nothing, the owner gets the values once.
      const other = await http.get(`/api/sk/request/status?sid=${sid}`).set('x-session', 'b').expect(200);
      expect(other.body.state).toBe('expired');
      const filled = await http.get(`/api/sk/request/status?sid=${sid}`).set('x-session', 'a').expect(200);
      expect(filled.body).toMatchObject({ state: 'filled', values, sender: phone.address });
      const again = await http.get(`/api/sk/request/status?sid=${sid}`).set('x-session', 'a').expect(200);
      expect(again.body.state).toBe('expired');

      // The service's own type: a record this site gave to the vault comes
      // back as a packet with that one record; the page gets `record` and
      // the values by key.
      const OWN = `${TARGET}:gift-card`;
      for (const fields of [['a b'], 'code']) {
        const bad = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: OWN, fields }).expect(400);
        expect(bad.body.error).toBe('bad-fields');
      }
      const own = await http.post('/api/sk/request/init').set('x-session', 'a').send({ kind: OWN, fields: ['code'] }).expect(200);
      expect(own.body.fields).toEqual(['code']);
      expect(own.body.payloadUrl.endsWith(`&kind=${OWN}&fields=code`)).toBe(true);
      const ownFirst = await http
        .post('/sk/request')
        .set('content-type', 'text/plain')
        .send(
          encryptEnvelope({
            sender: phone,
            recipientAddress: server.address,
            plaintext: '',
            meta: requestMeta(TARGET, 'sk-data-request', own.body.sid, OWN, { fields: ['code'], challenge: 2 }),
          }),
        )
        .expect(200);
      const ownChallenge = JSON.parse(openChallenge(ownFirst.text).text);
      // The lines of the card order are not for this request.
      expect(ownChallenge.items[0].name).not.toBe('Order');
      const record = {
        type: OWN,
        typeName: 'Gift card',
        title: 'Card for 30',
        fields: [{ key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' }],
      };
      await http
        .post('/sk/request')
        .set('content-type', 'text/plain')
        .send(
          encryptEnvelope({
            sender: phone,
            recipientAddress: server.address,
            plaintext: JSON.stringify({ v: 1, records: [record] }),
            meta: requestMeta(TARGET, 'sk-data', own.body.sid, OWN, { fields: ['code'], code: ownChallenge.code }),
          }),
        )
        .expect(204);
      const returned = await http.get(`/api/sk/request/status?sid=${own.body.sid}`).set('x-session', 'a').expect(200);
      expect(returned.body).toMatchObject({ state: 'filled', record, values: { code: '7QX9-2MLD' }, sender: phone.address });

      // A refusal is JSON for the app, in the request language.
      const wrongKind = await http
        .post('/api/sk/data')
        .set('content-type', 'text/plain')
        .set('accept-language', 'ru')
        .send(
          encryptEnvelope({
            sender: phone,
            recipientAddress: server.address,
            plaintext: '',
            meta: requestMeta(TARGET, 'sk-data-request', sid, 'login-password'),
          }),
        )
        .expect(404);
      expect(wrongKind.body.error).toBe('sid-expired');
    } finally {
      await dataApp.close();
    }
  });

  it('an application below the root of its host: the site carries the path, a global prefix puts the routes under it', async () => {
    const SITE = 'demo.example/my_application';
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { site: 'Demo.Example/my_application' },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
          // A stand: the QR asks the app for masked values.
          dataRequest: { owner: ({ req }) => (req.headers['x-session'] ? ownerKey(req.headers['x-session']) : undefined), testMode: true },
        }),
      ],
    })
    class BelowModule {}
    const ref = await Test.createTestingModule({ imports: [BelowModule] }).compile();
    const below = ref.createNestApplication();
    below.setGlobalPrefix('my_application');
    await listenLocal(below);
    try {
      const http = request(below.getHttpServer());
      const target = await http.get('/my_application/api/sk/target').expect(200);
      expect(target.body).toMatchObject({
        id: SITE,
        site: SITE,
        url: 'https://demo.example/my_application/sk/login',
        requestUrl: 'https://demo.example/my_application/sk/request',
      });

      // Sign-in: the QR names the site with its path, the envelope comes to <path>/sk/login.
      const init = await http.post('/my_application/api/sk/init').expect(200);
      expect(init.body.payloadUrl).toContain(`&site=${SITE}&address=${server.address}`);
      const login = (target: string, sid: string) =>
        encryptEnvelope({ sender: phone, recipientAddress: server.address, plaintext: '', meta: loginMeta(target, 'sk-login', sid) });
      await http.post('/sk/login').set('content-type', 'text/plain').send(login(SITE, init.body.sid)).expect(404);
      const ch = await http.post('/my_application/sk/login').set('content-type', 'text/plain').send(login(SITE, init.body.sid)).expect(200);
      expect(openChallenge(ch.text).meta.data.target).toBe(SITE);
      // An app that knows only the host names another service: its envelope is refused.
      const next = await http.post('/my_application/api/sk/init').expect(200);
      const bare = await http.post('/my_application/sk/login').set('content-type', 'text/plain').send(login(TARGET, next.body.sid)).expect(400);
      expect(bare.body.error).toBe('bad-meta');

      // A data request goes the same way, to <path>/sk/request.
      const asked = await http.post('/my_application/api/sk/request/init').set('x-session', 'a').send({ kind: 'card-details', fields: ['pan', 'exp'] }).expect(200);
      expect(asked.body.payloadUrl).toBe(
        `https://secretkeeper.net/request?v=1&sid=${asked.body.sid}&site=${SITE}&address=${server.address}&kind=card-details&fields=pan,exp&mode=test`,
      );
      const data = (type: string, plaintext: string, extra: { code?: string } = {}) =>
        encryptEnvelope({
          sender: phone,
          recipientAddress: server.address,
          plaintext,
          meta: requestMeta(SITE, type, asked.body.sid, 'card-details', { fields: asked.body.fields, masked: true, ...extra }),
        });
      const first = await http.post('/my_application/sk/request').set('content-type', 'text/plain').send(data('sk-data-request', '')).expect(200);
      const { text: code } = openChallenge(first.text);
      const values = { pan: '41** **** **** **11', exp: '1*/*9' };
      await http.post('/my_application/sk/request').set('content-type', 'text/plain').send(data('sk-data', JSON.stringify(values), { code })).expect(204);
      const filled = await http.get(`/my_application/api/sk/request/status?sid=${asked.body.sid}`).set('x-session', 'a').expect(200);
      expect(filled.body).toMatchObject({ state: 'filled', values, masked: true });
    } finally {
      await below.close();
    }
  });

  it('a cluster setup: state events for a push channel, the browser IP behind two proxies', async () => {
    const events: unknown[] = [];
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { site: TARGET },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
          onState: (event) => void events.push(event),
          // A balancer, then an ingress: the browser is the second X-Forwarded-For entry from the end.
          trustProxy: 2,
          describe: (ctx) => [{ name: 'IP', value: ctx.ip }],
          dataRequest: {
            owner: ({ req }) => (req.headers['x-session'] ? ownerKey(req.headers['x-session']) : undefined),
            onState: (event) => void events.push(event),
          },
        }),
      ],
    })
    class ClusterModule {}
    const ref = await Test.createTestingModule({ imports: [ClusterModule] }).compile();
    const cluster = ref.createNestApplication();
    await listenLocal(cluster);
    try {
      const http = request(cluster.getHttpServer());
      const forwarded = '6.6.6.6, 2.2.2.2, 10.0.0.1';

      const init = await http.post('/api/sk/init').set('x-forwarded-for', forwarded).expect(200);
      const ch = await http.post('/sk/login').set('content-type', 'text/plain').send(envelope('sk-login', init.body.sid, '', 2)).expect(200);
      const challenge = JSON.parse(openChallenge(ch.text).text);
      expect(challenge.items).toEqual([{ name: 'IP', value: '2.2.2.2' }]);
      await http.post('/sk/login').set('content-type', 'text/plain').send(envelope('sk-login-code', init.body.sid, challenge.code)).expect(200);

      const asked = await http.post('/api/sk/request/init').set('x-session', 'a').set('x-forwarded-for', forwarded).send({ kind: 'card-details' }).expect(200);
      const data = (type: string, plaintext: string, extra: { code?: string; challenge?: number } = {}) =>
        encryptEnvelope({
          sender: phone,
          recipientAddress: server.address,
          plaintext,
          meta: requestMeta(TARGET, type, asked.body.sid, 'card-details', { fields: asked.body.fields, ...extra }),
        });
      const first = await http.post('/sk/request').set('content-type', 'text/plain').send(data('sk-data-request', '', { challenge: 2 })).expect(200);
      const asks = JSON.parse(openChallenge(first.text).text);
      expect(asks.items).toEqual([{ name: 'IP', value: '2.2.2.2' }]);
      await http
        .post('/sk/request')
        .set('content-type', 'text/plain')
        .send(data('sk-data', JSON.stringify({ pan: '4111 1111 1111 1111' }), { code: asks.code }))
        .expect(204);

      expect(events).toEqual([
        { sid: init.body.sid, state: 'challenged' },
        { sid: init.body.sid, state: 'authenticated' },
        { sid: asked.body.sid, state: 'challenged', owner: ownerKey('a') },
        { sid: asked.body.sid, state: 'filled', owner: ownerKey('a') },
      ]);
      expect(JSON.stringify(events)).not.toContain('4111');
    } finally {
      await cluster.close();
    }
  });
});

describe('saving to the vault (§ 4.8) over HTTP', () => {
  const giftCard: SaveRecord = {
    type: 'demo.example:gift-card',
    typeName: 'Gift card',
    fields: [{ key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' }],
  };
  const save = (type: string, sid: string, extra: { code?: string; challenge?: number; saved?: number } = {}) =>
    encryptEnvelope({ sender: phone, recipientAddress: server.address, plaintext: '', meta: saveMeta(TARGET, type, sid, extra) });

  it('answers not-configured without the save option', async () => {
    const http = request(app.getHttpServer());
    await http.post('/auth/sk/save/init').send({}).expect(404);
    await http.get('/auth/sk/save/status?sid=x').expect(404);
    await http.post('/auth/sk/save/approve').send({ sid: 'x' }).expect(404);
    await http.post('/auth/sk/save/decline').send({ sid: 'x' }).expect(404);
    await http.post('/sk/save').set('content-type', 'text/plain').send('hello').expect(404);
  });

  it('both ways: the bound address gets the packet at once, another session confirms on the page', async () => {
    const states: string[] = [];
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { site: TARGET },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
          save: {
            owner: ({ req }) => (req.headers['x-session'] ? ownerKey(req.headers['x-session']) : undefined),
            // The records come from the service's own data; the body only names the sample.
            offer: ({ req }, payload) => {
              const sample = (payload as { sample?: unknown } | undefined)?.sample;
              if (sample === 'broken') return { records: [{ ...giftCard, fields: [] }] };
              if (sample !== 'gift-card') return undefined;
              return {
                records: [giftCard],
                address: req.headers['x-signed-in'] ? phone.address : undefined,
                items: [{ name: 'Order', value: '#17' }],
              };
            },
            onState: (event) => void states.push(event.state),
          },
        }),
      ],
    })
    class SaveModule {}
    const ref = await Test.createTestingModule({ imports: [SaveModule] }).compile();
    const saveApp = ref.createNestApplication();
    await listenLocal(saveApp);
    try {
      const http = request(saveApp.getHttpServer());
      const text = (type: string, sid: string, extra?: { code?: string; challenge?: number; saved?: number }) =>
        http.post('/sk/save').set('content-type', 'text/plain').send(save(type, sid, extra));

      await http.post('/api/sk/save/init').send({ sample: 'gift-card' }).expect(401);
      await http.get('/api/sk/save/status?sid=x').expect(401);
      const nothing = await http.post('/api/sk/save/init').set('x-session', 'a').send({ sample: 'other' }).expect(404);
      expect(nothing.body.error).toBe('nothing-to-save');
      // Records the app would refuse: the developer's mistake, not the person's.
      const broken = await http.post('/api/sk/save/init').set('x-session', 'a').send({ sample: 'broken' }).expect(500);
      expect(broken.body.error).toBe('bad-packet');

      // Signed in through Secret Keeper: no code on the page.
      const bound = await http.post('/api/sk/save/init').set('x-session', 'a').set('x-signed-in', '1').send({ sample: 'gift-card' }).expect(200);
      expect(bound.body).toMatchObject({ count: 1, bound: true });
      expect(bound.body.payloadUrl).toBe(`https://secretkeeper.net/save?v=1&sid=${bound.body.sid}&site=${TARGET}&address=${server.address}`);
      expect(bound.body.qrSvg).toContain('<svg');
      const first = await text('sk-save-request', bound.body.sid, { challenge: 2 }).expect(200);
      const { code, items } = JSON.parse(openChallenge(first.text).text);
      expect(openChallenge(first.text).meta.type).toBe('sk-save-challenge');
      expect(items[0]).toEqual({ name: 'Order', value: '#17' });
      const packet = await text('sk-save-claim', bound.body.sid, { code }).expect(200);
      expect(packet.headers['cache-control']).toBe('no-store');
      const opened = openChallenge(packet.text);
      expect(opened.meta.type).toBe('sk-save');
      expect(JSON.parse(opened.text)).toEqual({ v: 1, records: [giftCard] });
      await text('sk-save-done', bound.body.sid, { saved: 1 }).expect(204);
      const saved = await http.get(`/api/sk/save/status?sid=${bound.body.sid}`).set('x-session', 'a').expect(200);
      expect(saved.body).toEqual({ state: 'saved', sender: phone.address, saved: 1 });

      // No Secret Keeper sign-in: the page shows the code and asks.
      const open = await http.post('/api/sk/save/init').set('x-session', 'b').send({ sample: 'gift-card' }).expect(200);
      const { sid } = open.body;
      expect(open.body.bound).toBe(false);
      const ch = await text('sk-save-request', sid).expect(200);
      const shown = openChallenge(ch.text).text;
      const waiting = await text('sk-save-claim', sid, { code: shown }).expect(202);
      expect(waiting.text).toBe('');
      const status = await http.get(`/api/sk/save/status?sid=${sid}`).set('x-session', 'b').expect(200);
      expect(status.body).toMatchObject({ state: 'waiting', code: shown, sender: phone.address });
      // Another session neither sees nor confirms the request.
      expect((await http.get(`/api/sk/save/status?sid=${sid}`).set('x-session', 'a').expect(200)).body).toEqual({ state: 'expired' });
      await http.post('/api/sk/save/approve').set('x-session', 'a').send({ sid }).expect(404);
      await http.post('/api/sk/save/approve').send({ sid }).expect(401);
      await http.post('/api/sk/save/approve').set('x-session', 'b').send({}).expect(400);
      await http.post('/api/sk/save/approve').set('x-session', 'b').send({ sid }).expect(204);
      await text('sk-save-claim', sid, { code: shown }).expect(200);
      await text('sk-save-cancel', sid).expect(204);
      expect((await http.get(`/api/sk/save/status?sid=${sid}`).set('x-session', 'b').expect(200)).body).toEqual({ state: 'cancelled' });

      // "Decline" on the page: the waiting app is refused in its language.
      const third = await http.post('/api/sk/save/init').set('x-session', 'b').send({ sample: 'gift-card' }).expect(200);
      const ch3 = await text('sk-save-request', third.body.sid).expect(200);
      const code3 = openChallenge(ch3.text).text;
      await text('sk-save-claim', third.body.sid, { code: code3 }).expect(202);
      await http.post('/api/sk/save/decline').set('x-session', 'b').send({ sid: third.body.sid }).expect(204);
      const refused = await text('sk-save-claim', third.body.sid, { code: code3 }).set('accept-language', 'ru').expect(403);
      expect(refused.body.error).toBe('declined');
      expect(refused.body.message).toMatch(/[а-я]/);

      expect(states).toEqual([
        ...['challenged', 'delivered', 'saved'],
        ...['challenged', 'waiting', 'approved', 'delivered', 'cancelled'],
        ...['challenged', 'waiting', 'declined'],
      ]);
    } finally {
      await saveApp.close();
    }
  });
});

describe('signing a document (§ 4.9) over HTTP', () => {
  const transfer: SignDocument = {
    type: 'demo.example:transfer',
    typeName: 'Transfer order',
    fields: [
      { key: 'item', name: 'Item', value: '4400 1234' },
      { key: 'operation', name: 'Operation', value: '8f2c51a0' },
    ],
  };
  const sign = (type: string, sid: string, extra: { code?: string; challenge?: number } = {}, plaintext = '') =>
    encryptEnvelope({ sender: phone, recipientAddress: server.address, plaintext, meta: signMeta(TARGET, type, sid, extra) });
  const signature = (sid: string, document: string, site = TARGET) =>
    JSON.stringify({
      v: 1,
      signatures: [
        {
          address: phone.address,
          publicKey: Buffer.from(phone.ed25519Public).toString('base64url'),
          signature: Buffer.from(signDocument(phone, site, sid, document)).toString('base64url'),
        },
      ],
    });

  it('answers not-configured without the sign option', async () => {
    const http = request(app.getHttpServer());
    await http.post('/auth/sk/sign/init').send({}).expect(404);
    await http.get('/auth/sk/sign/status?sid=x').expect(404);
    await http.post('/auth/sk/sign/decline').send({ sid: 'x' }).expect(404);
    await http.post('/sk/sign').set('content-type', 'text/plain').send('hello').expect(404);
  });

  it('the app takes the document, the service checks and stores the signature, the page sees it', async () => {
    const states: string[] = [];
    const stored: SignedDocument[] = [];
    let down = false;
    @Module({
      imports: [
        SkLoginModule.forRoot<User>({
          mnemonic: MNEMONIC,
          target: { site: TARGET },
          access: async (address): Promise<AccessDecision<User>> => ({ kind: 'granted', user: { address } }),
          sign: {
            owner: ({ req }) => (req.headers['x-session'] ? ownerKey(req.headers['x-session']) : undefined),
            // The document comes from the service's own data; the body only names the sample.
            offer: ({ req }, payload) => {
              const sample = (payload as { sample?: unknown } | undefined)?.sample;
              if (sample === 'broken') return { document: { ...transfer, fields: [] } };
              if (sample !== 'transfer') return undefined;
              return {
                document: transfer,
                address: req.headers['x-signed-in'] ? phone.address : undefined,
                items: [{ name: 'Order', value: '#17' }],
              };
            },
            onSigned: (signed) => {
              if (down) throw new Error('database is down');
              stored.push(signed);
            },
            onState: (event) => void states.push(event.state),
          },
        }),
      ],
    })
    class SignModule {}
    const ref = await Test.createTestingModule({ imports: [SignModule] }).compile();
    const signApp = ref.createNestApplication();
    await listenLocal(signApp);
    try {
      const http = request(signApp.getHttpServer());
      const text = (type: string, sid: string, extra?: { code?: string; challenge?: number }, plaintext?: string) =>
        http.post('/sk/sign').set('content-type', 'text/plain').send(sign(type, sid, extra, plaintext));
      /** Steps 2-3 on behalf of the app: the document from the order. */
      const takeOrder = async (sid: string): Promise<string> => {
        const first = await text('sk-sign-request', sid, { challenge: 2 }).expect(200);
        const challenge = openChallenge(first.text);
        expect(challenge.meta.type).toBe('sk-sign-challenge');
        const { code, items } = JSON.parse(challenge.text);
        expect(items[0]).toEqual({ name: 'Order', value: '#17' });
        const second = await text('sk-sign-claim', sid, { code }).expect(200);
        const order = openChallenge(second.text);
        expect(order.meta.type).toBe('sk-sign-order');
        const parsed = JSON.parse(order.text);
        expect(parsed).toEqual({ v: 1, alg: 'ed25519', format: 'sk-document/1', signers: [{ kind: 'main' }], document: parsed.document });
        return parsed.document;
      };

      await http.post('/api/sk/sign/init').send({ sample: 'transfer' }).expect(401);
      await http.get('/api/sk/sign/status?sid=x').expect(401);
      await http.post('/api/sk/sign/decline').send({ sid: 'x' }).expect(401);
      const nothing = await http.post('/api/sk/sign/init').set('x-session', 'a').send({ sample: 'other' }).expect(404);
      expect(nothing.body.error).toBe('nothing-to-sign');
      // A document the app would refuse is the service's own fault.
      const broken = await http.post('/api/sk/sign/init').set('x-session', 'a').send({ sample: 'broken' }).expect(500);
      expect(broken.body.error).toBe('bad-document');

      // The whole way.
      const init = await http.post('/api/sk/sign/init').set('x-session', 'a').set('x-signed-in', '1').send({ sample: 'transfer' }).expect(200);
      expect(init.body).toMatchObject({ bound: true, qrSvg: expect.stringContaining('<svg') });
      expect(init.body.payloadUrl).toBe(`https://secretkeeper.net/sign?v=1&sid=${init.body.sid}&site=${TARGET}&address=${server.address}`);
      expect(JSON.parse(init.body.document)).toEqual({ v: 1, ...transfer });
      const sid = init.body.sid;
      const document = await takeOrder(sid);
      expect(document).toBe(init.body.document);
      expect((await http.get(`/api/sk/sign/status?sid=${sid}`).set('x-session', 'a').expect(200)).body).toEqual({
        state: 'delivered',
        sender: phone.address,
        expiresInMs: expect.any(Number),
      });

      // The service could not store the signature: not "signed" for the app.
      down = true;
      await text('sk-sign', sid, {}, signature(sid, document)).expect(500);
      down = false;
      await text('sk-sign', sid, {}, signature(sid, document)).expect(204);
      const signed = await http.get(`/api/sk/sign/status?sid=${sid}`).set('x-session', 'a').expect(200);
      expect(signed.body).toEqual({
        state: 'signed',
        site: TARGET,
        address: phone.address,
        sid,
        document,
        publicKey: Buffer.from(phone.ed25519Public).toString('base64url'),
        signature: expect.any(String),
      });
      expect(verifyDocumentSignature(signed.body)).toBe(true);
      const { state: _state, ...evidence } = signed.body;
      expect(stored).toEqual([{ owner: ownerKey('a'), ...evidence }]);
      // Signed stays signed: the page closing the popup after that changes nothing.
      expect((await http.post('/api/sk/sign/decline').set('x-session', 'a').send({ sid }).expect(409)).body).toEqual({ error: 'in-progress' });
      // Another session does not see the request.
      expect((await http.get(`/api/sk/sign/status?sid=${sid}`).set('x-session', 'b').expect(200)).body).toEqual({ state: 'expired' });

      // A signature that does not stand: the refusal with the service's text.
      const second = await http.post('/api/sk/sign/init').set('x-session', 'b').send({ sample: 'transfer' }).expect(200);
      expect(second.body.bound).toBe(false);
      const document2 = await takeOrder(second.body.sid);
      const refused = await text('sk-sign', second.body.sid, {}, signature(second.body.sid, document2, 'other.example')).set('accept-language', 'ru').expect(400);
      expect(refused.body.error).toBe('bad-signature');
      expect(refused.body.message).toMatch(/[а-я]/);
      expect((await http.get(`/api/sk/sign/status?sid=${second.body.sid}`).set('x-session', 'b').expect(200)).body).toEqual({ state: 'rejected' });

      // A refusal of the person.
      const third = await http.post('/api/sk/sign/init').set('x-session', 'b').send({ sample: 'transfer' }).expect(200);
      await takeOrder(third.body.sid);
      await text('sk-sign-cancel', third.body.sid).expect(204);
      expect((await http.get(`/api/sk/sign/status?sid=${third.body.sid}`).set('x-session', 'b').expect(200)).body).toEqual({ state: 'cancelled' });

      // The page closed the popup while the person was reading: the app's signature is refused.
      const fourth = await http.post('/api/sk/sign/init').set('x-session', 'b').send({ sample: 'transfer' }).expect(200);
      const document4 = await takeOrder(fourth.body.sid);
      await http.post('/api/sk/sign/decline').set('x-session', 'b').send({}).expect(400);
      // Another session cannot close it.
      await http.post('/api/sk/sign/decline').set('x-session', 'a').send({ sid: fourth.body.sid }).expect(404);
      await http.post('/api/sk/sign/decline').set('x-session', 'b').send({ sid: fourth.body.sid }).expect(204);
      const declined = await text('sk-sign', fourth.body.sid, {}, signature(fourth.body.sid, document4)).set('accept-language', 'ru').expect(403);
      expect(declined.body.error).toBe('declined');
      expect(declined.body.message).toMatch(/[а-я]/);
      expect((await http.get(`/api/sk/sign/status?sid=${fourth.body.sid}`).set('x-session', 'b').expect(200)).body).toEqual({ state: 'declined' });
      await http.post('/api/sk/sign/decline').set('x-session', 'b').send({ sid: fourth.body.sid }).expect(409);

      expect(stored).toHaveLength(1);
      expect(states).toEqual([
        ...['challenged', 'delivered', 'signed'],
        ...['challenged', 'delivered', 'rejected'],
        ...['challenged', 'delivered', 'cancelled'],
        ...['challenged', 'delivered', 'declined'],
      ]);
    } finally {
      await signApp.close();
    }
  });
});
