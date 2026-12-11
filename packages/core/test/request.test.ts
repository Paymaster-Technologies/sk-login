import { beforeEach, describe, expect, it } from 'vitest';

import {
  CHALLENGE_V2,
  DEFAULT_SID_TTL_MS,
  KINDS,
  KIND_IDS,
  type Kind,
  LoginError,
  MAX_CODE_ATTEMPTS,
  SK_LOGIN_VERSION,
  SkDataRequest,
  decryptEnvelope,
  defaultMessages,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  type IdentityKeys,
  isKind,
  ownerKey,
  requestFields,
  requestMeta,
  senderAddressFromArmor,
} from '../src/index.js';

const TARGET = 'demo.example';

/** The set the app declares for a link without `fields`: the whole dictionary. */
const whole = (kind: string): readonly string[] | undefined => (isKind(kind) ? KINDS[kind] : undefined);

// Fake app: sk-data-request, challenge parsing, sk-data with the code in
// meta and the values as JSON in text (protocol § 4.6). Both of its
// envelopes declare the request set (`fields`) as the app read it from
// the link; the server does not check the declaration.
class FakeApp {
  constructor(
    readonly keys: IdentityKeys,
    readonly serverAddress: string,
  ) {}

  private envelope(meta: string, plaintext = ''): string {
    return encryptEnvelope({ sender: this.keys, recipientAddress: this.serverAddress, plaintext, meta });
  }

  request(sid: string, kind: string, fields = whole(kind), challenge?: number): string {
    return this.envelope(requestMeta(TARGET, 'sk-data-request', sid, kind, { fields, challenge }));
  }

  /** A build from before `fields`: the same envelope, no set in meta. */
  oldRequest(sid: string, kind: string): string {
    return this.envelope(requestMeta(TARGET, 'sk-data-request', sid, kind));
  }

  /** An envelope with meta.data as given: for shapes the app never sends. */
  raw(type: string, data: Record<string, unknown>, plaintext = ''): string {
    return this.envelope(JSON.stringify({ type, data: { target: TARGET, v: SK_LOGIN_VERSION, ...data } }), plaintext);
  }

  codeFrom(challengeBody: string, sid: string, kind: string): string {
    const armored = extractArmor(challengeBody);
    const content = decryptEnvelope({ recipient: this.keys, armored });
    expect(senderAddressFromArmor(armored)).toBe(this.serverAddress);
    const meta = JSON.parse(content.meta!);
    expect(meta.type).toBe('sk-data-challenge');
    expect(meta.data).toEqual({ target: TARGET, v: SK_LOGIN_VERSION, sid, kind });
    expect(content.text.trim()).not.toBe('');
    return content.text.trim();
  }

  data(sid: string, kind: string, code: string, values: unknown, fields = whole(kind)): string {
    return this.envelope(
      requestMeta(TARGET, 'sk-data', sid, kind, { fields, code }),
      typeof values === 'string' ? values : JSON.stringify(values),
    );
  }

  /** "Cancel" on the confirmation sheet: meta without kind and fields, as the app sends it. */
  cancel(sid: string): string {
    return this.raw('sk-data-cancel', { sid });
  }
}

/** What the app sends for a sample record of each kind: the vault keeps the
 *  card's CVV too, but it is not in the request dictionary. */
const samples: Record<Kind, Record<string, string>> = {
  'login-password': { site: 'example.com', login: 'ivan', password: 'p@ss' },
  'card-details': { holder: 'IVAN IVANOV', pan: '4111 1111 1111 1111', exp: '12/29' },
  'personal-data': { name: 'Ivan Ivanov', birthdate: '1990-01-31', phone: '+7 900 000-00-00', email: 'ivan@example.com' },
};

let now = 1_800_000_000_000;
const clock = () => now;
let server: IdentityKeys;
let sk: SkDataRequest;
let app: FakeApp;
const owner = ownerKey('session-token-a');
const stranger = ownerKey('session-token-b');

beforeEach(() => {
  now = 1_800_000_000_000;
  server = deriveIdentityKeys(generateMnemonic());
  sk = new SkDataRequest({ identity: server, site: TARGET, now: clock });
  app = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
});

const failsWith = async (fn: () => Promise<unknown>, status: number, code?: string): Promise<LoginError> => {
  try {
    await fn();
  } catch (e) {
    expect(e).toBeInstanceOf(LoginError);
    expect((e as LoginError).status).toBe(status);
    if (code) expect((e as LoginError).code).toBe(code);
    return e as LoginError;
  }
  throw new Error(`expected LoginError ${status}`);
};

/** Steps 1-2 on behalf of the app: the code from the challenge. */
const challenge = async (sid: string, kind: Kind, fields = whole(kind)): Promise<string> => {
  const first = await sk.handleEnvelope(app.request(sid, kind, fields));
  expect(first.kind).toBe('challenge');
  return app.codeFrom((first as { armored: string }).armored, sid, kind);
};

describe('data request flow', () => {
  it('issues a payload with kind the app can parse', async () => {
    const init = await sk.init('card-details', owner);
    const url = new URL(init.payloadUrl);
    expect(url.origin + url.pathname).toBe('https://secretkeeper.net/request');
    expect(url.searchParams.get('v')).toBe('1');
    expect(url.searchParams.get('site')).toBe(TARGET);
    expect(url.searchParams.get('address')).toBe(server.address);
    expect(url.searchParams.has('target')).toBe(false);
    expect(url.searchParams.get('sid')).toBe(init.sid);
    expect(url.searchParams.get('kind')).toBe('card-details');
    // No `fields` asked: the link does not name the set, it is the whole dictionary.
    expect(url.searchParams.has('fields')).toBe(false);
    expect(init.fields).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
    expect(init.schemeUrl).toBe(`sk://request?${url.search.slice(1)}`);
    expect(init.expiresAt - now).toBe(DEFAULT_SID_TTL_MS);
    expect(init.ttlMs).toBe(DEFAULT_SID_TTL_MS);
  });

  it('puts a narrowed set into the link: dictionary order, literal commas', async () => {
    const init = await sk.init('personal-data', owner, undefined, ['email', 'name', 'email']);
    expect(init.fields).toEqual(['name', 'email']);
    expect(init.payloadUrl.endsWith('&kind=personal-data&fields=name,email')).toBe(true);
    expect(new URL(init.payloadUrl).searchParams.get('fields')).toBe('name,email');
    expect(init.schemeUrl).toBe(`sk://request?${new URL(init.payloadUrl).search.slice(1)}`);
    // The whole dictionary asked by name is still named in the link.
    const all = await sk.init('login-password', owner, undefined, [...KINDS['login-password']]);
    expect(new URL(all.payloadUrl).searchParams.get('fields')).toBe('site,login,password');
  });

  it('a site with a path: the link and every envelope carry it whole', async () => {
    const SITE = 'example.com/my_application';
    const below = new SkDataRequest({ identity: server, site: 'Example.com/my_application', now: clock });
    expect(below.site).toBe(SITE);
    const init = await below.init('card-details', owner, undefined, ['pan', 'exp']);
    expect(init.payloadUrl).toBe(
      `https://secretkeeper.net/request?v=1&sid=${init.sid}&site=${SITE}&address=${server.address}&kind=card-details&fields=pan,exp`,
    );
    const envelope = (target: string, sid: string) =>
      encryptEnvelope({
        sender: app.keys,
        recipientAddress: server.address,
        plaintext: '',
        meta: requestMeta(target, 'sk-data-request', sid, 'card-details', { fields: init.fields }),
      });
    // The bare host is another service.
    await failsWith(() => below.handleEnvelope(envelope('example.com', init.sid)), 400, 'bad-meta');
    const first = await below.handleEnvelope(envelope(SITE, init.sid));
    const challenge = decryptEnvelope({ recipient: app.keys, armored: extractArmor((first as { armored: string }).armored) });
    expect(JSON.parse(challenge.meta!).data.target).toBe(SITE);
  });

  it('refuses to open a request for a key outside the dictionary', async () => {
    for (const fields of [['cvv'], ['pan', 'cvv'], ['name']]) {
      await expect(sk.init('card-details', owner, undefined, fields)).rejects.toThrow(/`fields` must be a list of keys/);
    }
    expect(requestFields('card-details')).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
    expect(requestFields('card-details', ['exp', 'pan'])).toEqual(['pan', 'exp']);
    for (const asked of [['cvv'], 'pan', null, [1]]) expect(requestFields('card-details', asked)).toBeUndefined();
  });

  it('an empty list narrows nothing: the whole dictionary, no fields in the link', async () => {
    expect(requestFields('card-details', [])).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
    const init = await sk.init('card-details', owner, undefined, []);
    expect(init.fields).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
    expect(new URL(init.payloadUrl).searchParams.has('fields')).toBe(false);
  });

  it('legacyTargets: the old embedded id in meta is accepted during the transition', async () => {
    const moved = new SkDataRequest({ identity: server, site: TARGET, legacyTargets: ['demo'], now: clock });
    const init = await moved.init('login-password', owner);
    const first = await moved.handleEnvelope(
      encryptEnvelope({
        sender: app.keys,
        recipientAddress: server.address,
        plaintext: '',
        meta: requestMeta('demo', 'sk-data-request', init.sid, 'login-password', { fields: init.fields }),
      }),
    );
    expect(first.kind).toBe('challenge');
    expect((await moved.poll(init.sid, owner)).state).toBe('challenged');
  });

  for (const kind of KIND_IDS) {
    it(`fills ${kind} and hands the values to the owner once`, async () => {
      const { sid } = await sk.init(kind, owner);
      expect((await sk.poll(sid, owner)).state).toBe('new');
      const code = await challenge(sid, kind);
      expect((await sk.poll(sid, owner)).state).toBe('challenged');

      const reply = await sk.handleEnvelope(app.data(sid, kind, code, samples[kind]));
      expect(reply).toEqual({ kind: 'filled', address: app.keys.address });

      expect(await sk.poll(sid, owner)).toEqual({
        state: 'filled',
        values: samples[kind],
        sender: app.keys.address,
        filledAt: now,
      });
      // The second time the values are gone.
      expect((await sk.poll(sid, owner)).state).toBe('expired');
    });
  }

  it('test mode: the link asks for masked values, the page learns that they are not real', async () => {
    const stand = new SkDataRequest({ identity: server, site: TARGET, testMode: true, now: clock });
    expect(stand.testMode).toBe(true);
    const init = await stand.init('card-details', owner, undefined, ['pan', 'exp']);
    expect(init.payloadUrl).toBe(
      `https://secretkeeper.net/request?v=1&sid=${init.sid}&site=${TARGET}&address=${server.address}&kind=card-details&fields=pan,exp&mode=test`,
    );
    expect(init.schemeUrl).toBe(init.payloadUrl.replace('https://secretkeeper.net/request', 'sk://request'));
    expect(new URL((await stand.init('login-password', owner)).payloadUrl).searchParams.get('mode')).toBe('test');

    // The app marks both of its envelopes and sends the values masked.
    expect(JSON.parse(requestMeta(TARGET, 'sk-data', 's', 'card-details', { masked: true })).data.masked).toBe(true);
    const first = await stand.handleEnvelope(app.raw('sk-data-request', { sid: init.sid, kind: 'card-details', fields: init.fields, masked: true }));
    const code = app.codeFrom((first as { armored: string }).armored, init.sid, 'card-details');
    const values = { pan: '41** **** **** **11', exp: '1*/*9' };
    await stand.handleEnvelope(
      app.raw('sk-data', { sid: init.sid, kind: 'card-details', fields: init.fields, code, masked: true }, JSON.stringify(values)),
    );
    expect(await stand.poll(init.sid, owner)).toEqual({ state: 'filled', values, sender: app.keys.address, filledAt: now, masked: true });
  });

  it('without test mode the link has no mode; an app that masks on its own (a demo host) is still reported', async () => {
    expect(sk.testMode).toBe(false);
    const { sid, payloadUrl } = await sk.init('card-details', owner);
    expect(new URL(payloadUrl).searchParams.has('mode')).toBe(false);
    const code = await challenge(sid, 'card-details');
    await sk.handleEnvelope(app.raw('sk-data', { sid, kind: 'card-details', code, masked: true }, JSON.stringify({ pan: '41** **** **** **11' })));
    expect(await sk.poll(sid, owner)).toMatchObject({ state: 'filled', masked: true });

    // Only `true` is the mark; real values carry no key.
    expect(requestMeta(TARGET, 'sk-data', 's', 'card-details', { masked: false })).not.toContain('masked');
    const next = await sk.init('card-details', owner);
    const nextCode = await challenge(next.sid, 'card-details');
    await sk.handleEnvelope(app.raw('sk-data', { sid: next.sid, kind: 'card-details', code: nextCode, masked: 'yes' }, JSON.stringify({ pan: '4111' })));
    expect(await sk.poll(next.sid, owner)).not.toHaveProperty('masked');
  });

  it('accepts a partial record (empty fields are not sent)', async () => {
    const { sid } = await sk.init('personal-data', owner);
    const code = await challenge(sid, 'personal-data');
    await sk.handleEnvelope(app.data(sid, 'personal-data', code, { name: 'Ivan' }));
    expect(await sk.poll(sid, owner)).toMatchObject({ state: 'filled', values: { name: 'Ivan' } });
  });

  it('fills a narrowed request: the app declares the same set and sends only those keys', async () => {
    const { sid, fields } = await sk.init('personal-data', owner, undefined, ['name', 'email']);
    // The order of the declared set is the app's own business.
    const code = await challenge(sid, 'personal-data', ['email', 'name']);
    const values = { name: 'Ivan Ivanov', email: 'ivan@example.com' };
    await sk.handleEnvelope(app.data(sid, 'personal-data', code, values, fields));
    expect(await sk.poll(sid, owner)).toMatchObject({ state: 'filled', values });
  });

  it('serves an app build that declares no set and sends the whole record: the rest is ignored', async () => {
    const { sid } = await sk.init('card-details', owner, undefined, ['pan', 'exp']);
    // A build from before `fields` does not read the parameter of the link:
    // no set in meta, the whole former dictionary in the values, the CVV included.
    const reply = await sk.handleEnvelope(app.oldRequest(sid, 'card-details'));
    expect(reply.kind).toBe('challenge');
    const code = app.codeFrom((reply as { armored: string }).armored, sid, 'card-details');
    const sample = samples['card-details'];
    const record = { ...sample, cvv: '123', billingAddress: 'Lenina 1' };
    await sk.handleEnvelope(app.raw('sk-data', { sid, kind: 'card-details', code }, JSON.stringify(record)));
    const filled = await sk.poll(sid, owner);
    expect(filled.state).toBe('filled');
    // Exactly the two requested keys: the holder, the address and the CVV are dropped.
    expect((filled as { values: unknown }).values).toEqual({ pan: sample.pan, exp: sample.exp });
  });

  it('does not check the set the app declares: it takes the keys it asked for', async () => {
    const { sid } = await sk.init('personal-data', owner, undefined, ['name', 'email']);
    // The whole dictionary declared and sent for a narrowed request.
    const code = await challenge(sid, 'personal-data', KINDS['personal-data']);
    await sk.handleEnvelope(app.data(sid, 'personal-data', code, samples['personal-data'], KINDS['personal-data']));
    const { name, email } = samples['personal-data'];
    const filled = await sk.poll(sid, owner);
    expect(filled).toMatchObject({ state: 'filled' });
    expect((filled as { values: unknown }).values).toEqual({ name, email });
    // A declaration that is not a list of strings is ignored as well.
    const other = await sk.init('personal-data', owner);
    const odd = await sk.handleEnvelope(app.raw('sk-data-request', { sid: other.sid, kind: 'personal-data', fields: 'name,email' }));
    expect(odd.kind).toBe('challenge');
  });

  it('never hands the card CVV to the page, declared or not', async () => {
    const card = { ...samples['card-details'], cvv: '123' };
    for (const declared of [undefined, [...KINDS['card-details'], 'cvv']]) {
      const { sid } = await sk.init('card-details', owner);
      const code = await challenge(sid, 'card-details');
      await sk.handleEnvelope(app.data(sid, 'card-details', code, card, declared));
      const filled = await sk.poll(sid, owner);
      expect((filled as { values: unknown }).values).toEqual(samples['card-details']);
    }
  });

  it('rejects data without a preceding request', async () => {
    const { sid } = await sk.init('login-password', owner);
    await failsWith(
      () => sk.handleEnvelope(app.data(sid, 'login-password', '000000', samples['login-password'])),
      409,
      'in-progress',
    );
  });

  it('rejects data from a different sender than the request', async () => {
    const { sid } = await sk.init('login-password', owner);
    const code = await challenge(sid, 'login-password');
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    await failsWith(
      () => sk.handleEnvelope(other.data(sid, 'login-password', code, samples['login-password'])),
      409,
      'in-progress',
    );
  });

  it('limits wrong codes and then kills the request', async () => {
    const { sid } = await sk.init('login-password', owner);
    await challenge(sid, 'login-password');
    const wrong = () => sk.handleEnvelope(app.data(sid, 'login-password', '000000', samples['login-password']));
    for (let i = 1; i < MAX_CODE_ATTEMPTS; i++) await failsWith(wrong, 400, 'code-invalid');
    await failsWith(wrong, 410, 'code-invalid');
    await failsWith(wrong, 404, 'sid-expired');
  });

  it('rejects a second request for the same sid', async () => {
    const { sid } = await sk.init('login-password', owner);
    await challenge(sid, 'login-password');
    await failsWith(() => sk.handleEnvelope(app.request(sid, 'login-password')), 409, 'in-progress');
  });

  it('rejects a kind other than the one issued, with a localized message', async () => {
    const { sid } = await sk.init('card-details', owner);
    const err = await failsWith(() => sk.handleEnvelope(app.request(sid, 'login-password'), 'ru'), 400, 'kind-mismatch');
    expect(err.message).toBe(defaultMessages.ru.kindMismatch);
    // The request is untouched: the right kind goes through.
    expect((await sk.poll(sid, owner)).state).toBe('new');
    const code = await challenge(sid, 'card-details');
    await failsWith(
      () => sk.handleEnvelope(app.data(sid, 'login-password', code, samples['login-password'])),
      400,
      'kind-mismatch',
    );
  });

  it('rejects non-string values of the requested keys and non-JSON', async () => {
    const { sid } = await sk.init('card-details', owner);
    const code = await challenge(sid, 'card-details');
    const bad = (values: unknown) => () => sk.handleEnvelope(app.data(sid, 'card-details', code, values));
    await failsWith(bad({ pan: 4111 }), 400, 'kind-mismatch');
    await failsWith(bad('not json'), 400, 'kind-mismatch');
    await failsWith(bad(['a']), 400, 'kind-mismatch');
    // Malformed data does not burn the code: the request waits, the right envelope goes through.
    expect((await sk.poll(sid, owner)).state).toBe('challenged');
    await sk.handleEnvelope(app.data(sid, 'card-details', code, samples['card-details']));
    expect((await sk.poll(sid, owner)).state).toBe('filled');
  });

  it('answers challenge v2 with the browser context when the app asks for it', async () => {
    sk = new SkDataRequest({
      identity: server,
      target: TARGET,
      now: clock,
      describe: (ctx) => [{ name: 'Browser', value: ctx.ua }],
    });
    const { sid } = await sk.init('login-password', owner, { ip: '8.8.8.8', ua: 'Firefox' });
    const first = await sk.handleEnvelope(app.request(sid, 'login-password', undefined, 2));
    const armored = extractArmor((first as { armored: string }).armored);
    const content = decryptEnvelope({ recipient: app.keys, armored });
    expect(JSON.parse(content.meta!).data).toEqual({
      target: TARGET,
      v: SK_LOGIN_VERSION,
      sid,
      kind: 'login-password',
      challenge: CHALLENGE_V2,
    });
    const { code, items } = JSON.parse(content.text);
    expect(items).toEqual([{ name: 'Browser', value: 'Firefox' }]);
    await sk.handleEnvelope(app.data(sid, 'login-password', code, samples['login-password']));
    expect((await sk.poll(sid, owner)).state).toBe('filled');
  });

  it('puts the lines of the service about the request before the browser context', async () => {
    sk = new SkDataRequest({
      identity: server,
      target: TARGET,
      now: clock,
      describe: (ctx) => [{ name: 'Browser', value: ctx.ua }],
    });
    const lines = [
      { name: 'Shop', value: 'Test store' },
      { name: 'Amount', value: '100.00 ₽' },
    ];
    const itemsOf = async (sid: string): Promise<unknown> => {
      const first = await sk.handleEnvelope(app.request(sid, 'card-details', undefined, 2));
      const armored = extractArmor((first as { armored: string }).armored);
      return JSON.parse(decryptEnvelope({ recipient: app.keys, armored }).text).items;
    };
    const withBrowser = await sk.init('card-details', owner, { ip: '8.8.8.8', ua: 'Firefox' }, undefined, lines);
    expect(await itemsOf(withBrowser.sid)).toEqual([...lines, { name: 'Browser', value: 'Firefox' }]);
    // The lines are not a part of the link: the app reads them only from the encrypted challenge.
    expect(withBrowser.payloadUrl).not.toContain('Test');
    // No browser context: the lines alone.
    const alone = await sk.init('card-details', owner, undefined, undefined, lines);
    expect(await itemsOf(alone.sid)).toEqual(lines);
    // A build that asks for challenge v1 gets the bare code, as before.
    const old = await sk.init('card-details', owner, undefined, undefined, lines);
    expect(await challenge(old.sid, 'card-details')).toMatch(/^\d{6}$/);
  });

  it('restarts the TTL when the app scans (challenged)', async () => {
    const { sid } = await sk.init('login-password', owner);
    now += DEFAULT_SID_TTL_MS - 1;
    const code = await challenge(sid, 'login-password');
    now += DEFAULT_SID_TTL_MS - 1;
    expect((await sk.poll(sid, owner)).state).toBe('challenged');
    await sk.handleEnvelope(app.data(sid, 'login-password', code, samples['login-password']));
    expect((await sk.poll(sid, owner)).state).toBe('filled');
  });

  it('expires the sid after its TTL', async () => {
    const { sid } = await sk.init('login-password', owner);
    now += DEFAULT_SID_TTL_MS + 1;
    await failsWith(() => sk.handleEnvelope(app.request(sid, 'login-password')), 404, 'sid-expired');
    expect((await sk.poll(sid, owner)).state).toBe('expired');
  });

  it('cancels a challenged request on sk-data-cancel from the same sender', async () => {
    const { sid } = await sk.init('login-password', owner);
    const code = await challenge(sid, 'login-password');
    expect(await sk.handleEnvelope(app.cancel(sid))).toEqual({ kind: 'cancelled' });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'cancelled' });
    await failsWith(
      () => sk.handleEnvelope(app.data(sid, 'login-password', code, samples['login-password'])),
      409,
      'in-progress',
    );
    await failsWith(() => sk.handleEnvelope(app.cancel(sid)), 409, 'in-progress');
    expect(await sk.poll(sid, owner)).toEqual({ state: 'cancelled' });
  });

  it('ignores a cancel from another sender or before the request', async () => {
    const { sid } = await sk.init('login-password', owner);
    await failsWith(() => sk.handleEnvelope(app.cancel(sid)), 409, 'in-progress');
    const code = await challenge(sid, 'login-password');
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    await failsWith(() => sk.handleEnvelope(other.cancel(sid)), 409, 'in-progress');
    expect(await sk.poll(sid, owner)).toEqual({ state: 'challenged', expiresInMs: expect.any(Number) });
    expect(await sk.handleEnvelope(app.data(sid, 'login-password', code, samples['login-password']))).toEqual({
      kind: 'filled',
      address: app.keys.address,
    });
  });

  it('rejects garbage, envelopes for another server, another target and meta without kind', async () => {
    const { sid } = await sk.init('login-password', owner);
    await failsWith(() => sk.handleEnvelope('hello'), 400, 'bad-envelope');

    const other = deriveIdentityKeys(generateMnemonic());
    const notForUs = encryptEnvelope({
      sender: app.keys,
      recipientAddress: other.address,
      plaintext: '',
      meta: requestMeta(TARGET, 'sk-data-request', sid, 'login-password'),
    });
    await failsWith(() => sk.handleEnvelope(notForUs), 400, 'bad-envelope');

    const otherTarget = encryptEnvelope({
      sender: app.keys,
      recipientAddress: server.address,
      plaintext: '',
      meta: requestMeta('someone-else', 'sk-data-request', sid, 'login-password'),
    });
    await failsWith(() => sk.handleEnvelope(otherTarget), 400, 'bad-meta');

    const noKind = encryptEnvelope({
      sender: app.keys,
      recipientAddress: server.address,
      plaintext: '',
      meta: JSON.stringify({ type: 'sk-data-request', data: { target: TARGET, v: 1, sid } }),
    });
    await failsWith(() => sk.handleEnvelope(noKind), 400, 'bad-meta');

    const loginEnvelope = encryptEnvelope({
      sender: app.keys,
      recipientAddress: server.address,
      plaintext: '',
      meta: JSON.stringify({ type: 'sk-login', data: { target: TARGET, v: 1, sid, kind: 'login-password' } }),
    });
    await failsWith(() => sk.handleEnvelope(loginEnvelope), 400, 'bad-meta');
    expect((await sk.poll(sid, owner)).state).toBe('new');
  });

  it('hides the request from a session other than its owner', async () => {
    const { sid } = await sk.init('card-details', owner);
    const code = await challenge(sid, 'card-details');
    await sk.handleEnvelope(app.data(sid, 'card-details', code, samples['card-details']));
    expect((await sk.poll(sid, stranger)).state).toBe('expired');
    // The owner still gets the values: a stranger's poll did not burn them.
    expect((await sk.poll(sid, owner)).state).toBe('filled');
  });

  it('keeps the kind dictionaries as agreed with the app', () => {
    expect(KINDS['login-password']).toEqual(['site', 'login', 'password']);
    // The card's CVV is a field of the vault record, not of the request dictionary.
    expect(KINDS['card-details']).toEqual(['holder', 'pan', 'exp', 'billingAddress']);
    expect(KINDS['personal-data']).toEqual(['name', 'birthdate', 'phone', 'email', 'address']);
  });
});

// A shared store hands out copies: two requests may read the same record.
describe('several requests for one sid at once', () => {
  const outcomes = async (calls: Promise<unknown>[]) =>
    (await Promise.allSettled(calls)).map((r) => {
      if (r.status === 'fulfilled') return 'ok';
      const e = r.reason as LoginError;
      return `${e.status} ${e.code}`;
    });
  const count = (list: string[], what: string) => list.filter((x) => x === what).length;

  it('counts every wrong code, however many arrive together', async () => {
    const { sid } = await sk.init('card-details', owner);
    await challenge(sid, 'card-details');
    const wrong = () => sk.handleEnvelope(app.data(sid, 'card-details', '0000000', samples['card-details']));
    const got = await outcomes(Array.from({ length: 12 }, wrong));
    expect(count(got, '400 code-invalid')).toBe(MAX_CODE_ATTEMPTS - 1);
    expect(count(got, '410 code-invalid')).toBe(1);
    expect(count(got, '404 sid-expired')).toBe(12 - MAX_CODE_ATTEMPTS);
  });

  it('two phones scan one QR: one gets the challenge, the other is told the request is taken', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid } = await sk.init('card-details', owner);
    const got = await outcomes([
      sk.handleEnvelope(app.request(sid, 'card-details')),
      sk.handleEnvelope(other.request(sid, 'card-details')),
    ]);
    expect(got.sort()).toEqual(['409 in-progress', 'ok']);
  });

  it('hands the values to one of several polls of the owner', async () => {
    const { sid } = await sk.init('card-details', owner);
    const code = await challenge(sid, 'card-details');
    await sk.handleEnvelope(app.data(sid, 'card-details', code, samples['card-details']));
    const polls = await Promise.all(Array.from({ length: 5 }, () => sk.poll(sid, owner)));
    expect(polls.filter((p) => p.state === 'filled')).toHaveLength(1);
    expect(polls.filter((p) => p.state === 'expired')).toHaveLength(4);
  });

  it('the app sends its data twice: the second envelope finds the request taken', async () => {
    const { sid } = await sk.init('card-details', owner);
    const code = await challenge(sid, 'card-details');
    const send = () => sk.handleEnvelope(app.data(sid, 'card-details', code, samples['card-details']));
    expect((await outcomes([send(), send()])).sort()).toEqual(['409 in-progress', 'ok']);
  });
});

describe('onState', () => {
  it('reports every new state with the owner and without the values; a failing hook fails nothing', async () => {
    const events: unknown[] = [];
    sk = new SkDataRequest({
      identity: server,
      site: TARGET,
      now: clock,
      onState: (event) => {
        events.push(event);
        throw new Error('the bus is down');
      },
    });
    const { sid } = await sk.init('card-details', owner);
    const code = await challenge(sid, 'card-details');
    // A wrong code changes the record but not the state: no event.
    await failsWith(() => sk.handleEnvelope(app.data(sid, 'card-details', '0000000', samples['card-details'])), 400, 'code-invalid');
    await sk.handleEnvelope(app.data(sid, 'card-details', code, samples['card-details']));
    const cancelled = await sk.init('card-details', stranger);
    await challenge(cancelled.sid, 'card-details');
    await sk.handleEnvelope(app.cancel(cancelled.sid));
    expect(events).toEqual([
      { sid, state: 'challenged', owner },
      { sid, state: 'filled', owner },
      { sid: cancelled.sid, state: 'challenged', owner: stranger },
      { sid: cancelled.sid, state: 'cancelled', owner: stranger },
    ]);
    // The page still gets the values with its session.
    expect((await sk.poll(sid, owner)).state).toBe('filled');
  });
});
