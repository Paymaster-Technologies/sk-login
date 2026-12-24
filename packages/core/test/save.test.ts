import { readFileSync } from 'node:fs';

import { beforeEach, describe, expect, it } from 'vitest';

import {
  CHALLENGE_V2,
  DEFAULT_SID_TTL_MS,
  LoginError,
  MAX_CODE_ATTEMPTS,
  SAVE_LIMITS,
  SK_LOGIN_VERSION,
  SavePacketError,
  type SaveRecord,
  type SaveStateEvent,
  SkSave,
  checkSavePacket,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  type IdentityKeys,
  ownerKey,
  saveMeta,
  savePacket,
  senderAddressFromArmor,
} from '../src/index.js';

const TARGET = 'demo.example';

// The protocol vectors of the app (secret_keeper: tools/test_vectors,
// section `save`), copied by scripts/sync_save_vectors.sh.
interface Vectors {
  site: string;
  packets: { note: string; site?: string; packet: string; expect?: unknown; error?: string }[];
  exchange: {
    site: string;
    sid: string;
    challenge: { meta: string; code: string };
    packet: { meta: string; text: string };
  };
}
const vectors: Vectors = JSON.parse(readFileSync(new URL('./fixtures/save_vectors.json', import.meta.url), 'utf8'));

// Packets at the edges of the rules (secret_keeper: tools/test_vectors/
// save_edge_packets.json, the same script copies it): places where one rule
// reads differently in Dart, JavaScript and .NET. `error` is the answer of
// the app, `node` the refusal of this library where it is stricter.
interface EdgePackets {
  site: string;
  packets: { note: string; site?: string; packet: string; error?: string; node?: string; net?: string }[];
}
const edge: EdgePackets = JSON.parse(readFileSync(new URL('./fixtures/save_edge_packets.json', import.meta.url), 'utf8'));

const giftCard: SaveRecord = {
  type: 'demo.example:gift-card',
  typeName: 'Gift card',
  title: 'Card for 30',
  description: 'Name the code at the checkout.',
  fields: [
    { key: 'number', name: 'Number', value: '4400 1234', copy: true },
    { key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' },
  ],
};
const password: SaveRecord = {
  type: 'login-password',
  typeName: 'Password',
  fields: [
    { key: 'login', name: 'Login', value: 'ivan' },
    { key: 'password', name: 'Password', value: 'p@ss', type: 'secret' },
  ],
};

// Fake app (protocol § 4.8): sk-save-request, the code from the challenge,
// sk-save-claim with the code in meta, the packet from the sk-save
// envelope, sk-save-done or sk-save-cancel.
class FakeApp {
  constructor(
    readonly keys: IdentityKeys,
    readonly serverAddress: string,
  ) {}

  private envelope(meta: string): string {
    return encryptEnvelope({ sender: this.keys, recipientAddress: this.serverAddress, plaintext: '', meta });
  }

  request(sid: string, challenge?: number): string {
    return this.envelope(saveMeta(TARGET, 'sk-save-request', sid, { challenge }));
  }

  claim(sid: string, code: string): string {
    return this.envelope(saveMeta(TARGET, 'sk-save-claim', sid, { code }));
  }

  done(sid: string, saved?: number): string {
    return this.envelope(saveMeta(TARGET, 'sk-save-done', sid, { saved }));
  }

  cancel(sid: string): string {
    return this.envelope(saveMeta(TARGET, 'sk-save-cancel', sid));
  }

  raw(type: string, data: Record<string, unknown>): string {
    return this.envelope(JSON.stringify({ type, data: { target: TARGET, v: SK_LOGIN_VERSION, ...data } }));
  }

  /** Opens a reply of the server: it must come from the server and name the request. */
  open(body: string, type: string, sid: string): { text: string; data: Record<string, unknown> } {
    const armored = extractArmor(body);
    expect(senderAddressFromArmor(armored)).toBe(this.serverAddress);
    const content = decryptEnvelope({ recipient: this.keys, armored });
    const meta = JSON.parse(content.meta!);
    expect(meta.type).toBe(type);
    expect(meta.data.target).toBe(TARGET);
    expect(meta.data.sid).toBe(sid);
    return { text: content.text, data: meta.data };
  }
}

let now = 1_800_000_000_000;
const clock = () => now;
let server: IdentityKeys;
let sk: SkSave;
let app: FakeApp;
let events: SaveStateEvent[];
const owner = ownerKey('session-token-a');
const stranger = ownerKey('session-token-b');

beforeEach(() => {
  now = 1_800_000_000_000;
  events = [];
  server = deriveIdentityKeys(generateMnemonic());
  sk = new SkSave({ identity: server, site: TARGET, now: clock, onState: (e) => void events.push(e) });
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
const challenge = async (sid: string, from = app): Promise<string> => {
  const first = await sk.handleEnvelope(from.request(sid));
  expect(first.kind).toBe('challenge');
  return from.open((first as { armored: string }).armored, 'sk-save-challenge', sid).text.trim();
};

/** The packet is accepted, or refused with exactly this code. */
function expectAnswer(packet: string, site: string, error: string | undefined): void {
  const check = () => checkSavePacket(packet, site);
  if (error === undefined) return expect(check).not.toThrow();
  try {
    check();
  } catch (e) {
    expect(e).toBeInstanceOf(SavePacketError);
    expect((e as SavePacketError).code).toBe(error);
    return;
  }
  throw new Error(`expected a refusal ${error}`);
}

describe('save packet check: packets at the edges of the rules', () => {
  for (const vector of edge.packets) {
    const error = vector.node ?? vector.error;
    it(`${error ?? 'accepts'}: ${vector.note}`, () => expectAnswer(vector.packet, vector.site ?? edge.site, error));
  }

  // A packet the app refuses must not get a sid here: the person would get a
  // link and then a refusal in the app. The other way round is allowed.
  it('this library is stricter than the app only where the app accepts', () => {
    const stricter = edge.packets.filter((vector) => vector.node !== undefined);
    expect(stricter.length).toBeGreaterThan(0);
    for (const vector of stricter) expect(vector.error, vector.note).toBeUndefined();
  });

  it('a one-time code: only latin letters are upper-cased', () => {
    const totp = (fields: Record<string, string>): string =>
      JSON.stringify({
        v: 1,
        records: [{ type: 'totp', typeName: 'T', fields: Object.entries({ secret: 'JBSWY3DP', ...fields }).map(([key, value]) => ({ key, name: key, value })) }],
      });
    expect(() => checkSavePacket(totp({ secret: 'jbsw y3dp', algorithm: 'sha-256' }), TARGET)).not.toThrow();
    // toUpperCase would make "SS", "FI", "I" and "S" of these: base32 for this library, not for the app.
    for (const secret of ['JB\u00dfWY3DP', 'JB\ufb01WY3DP', 'JBSW\u0131Y3D', 'JB\u017fWY3DP']) {
      expect(() => checkSavePacket(totp({ secret }), TARGET), secret).toThrow(/bad-packet/);
    }
    expect(() => checkSavePacket(totp({ algorithm: '\u017fha1' }), TARGET)).toThrow(/bad-packet/);
  });
});

describe('save packet check: the protocol vectors', () => {
  for (const vector of vectors.packets) {
    it(`${vector.error ?? 'accepts'}: ${vector.note}`, () => expectAnswer(vector.packet, vector.site ?? vectors.site, vector.error));
  }

  it('the envelopes of the vectors carry the meta this library writes', () => {
    const { site, sid, challenge: ch, packet } = vectors.exchange;
    expect(saveMeta(site, 'sk-save-challenge', sid, { challenge: CHALLENGE_V2 })).toBe(ch.meta);
    expect(saveMeta(site, 'sk-save', sid)).toBe(packet.meta);
    expect(() => checkSavePacket(packet.text, site)).not.toThrow();
  });

  it('savePacket: the packet text for records, refused with a message for the developer', () => {
    expect(JSON.parse(savePacket([giftCard], TARGET))).toEqual({ v: 1, records: [giftCard] });
    expect(() => savePacket([{ ...giftCard, typeName: ' ' }], TARGET)).toThrow(/bad-packet.*records\[0\]\.typeName is empty/);
    expect(() => savePacket([{ ...password, fields: [...password.fields, { key: 'site', name: 'Site', value: 'other.example' }] }], TARGET)).toThrow(
      /foreign-site/,
    );
    expect(() => savePacket(Array.from({ length: SAVE_LIMITS.records + 1 }, () => giftCard), TARGET)).toThrow(SavePacketError);
  });

  it('copy: the mark of a value taken out of the record goes into the packet as given', () => {
    const marked = JSON.parse(savePacket([giftCard], TARGET)).records[0].fields;
    expect(marked[0].copy).toBe(true);
    expect(marked[1]).not.toHaveProperty('copy');
    const withCopy = (copy: unknown) => [{ ...giftCard, fields: [{ ...giftCard.fields[0], copy }] }] as SaveRecord[];
    expect(() => savePacket(withCopy(false), TARGET)).not.toThrow();
    for (const copy of ['true', 1, {}]) {
      expect(() => savePacket(withCopy(copy), TARGET), String(copy)).toThrow(/bad-packet.*records\[0\]\.fields\[0\]\.copy must be true or false/);
    }
  });
});

describe('save flow, bound to an address', () => {
  it('issues a link the app can parse and no sid for a packet the app would refuse', async () => {
    const init = await sk.init([giftCard], owner, undefined, { address: app.keys.address });
    expect(init.payloadUrl).toBe(`https://secretkeeper.net/save?v=1&sid=${init.sid}&site=${TARGET}&address=${server.address}`);
    expect(init.schemeUrl).toBe(init.payloadUrl.replace('https://secretkeeper.net/save', 'sk://save'));
    expect(init).toMatchObject({ count: 1, bound: true, ttlMs: DEFAULT_SID_TTL_MS, expiresAt: now + DEFAULT_SID_TTL_MS });
    await expect(sk.init([{ ...giftCard, fields: [] }], owner)).rejects.toThrow(SavePacketError);
  });

  it('hands the packet to the bound address at once and learns the outcome', async () => {
    const { sid } = await sk.init([giftCard, password], owner, undefined, { address: app.keys.address });
    expect((await sk.poll(sid, owner)).state).toBe('new');
    const code = await challenge(sid);
    expect((await sk.poll(sid, owner)).state).toBe('challenged');

    const reply = await sk.handleEnvelope(app.claim(sid, code));
    expect(reply.kind).toBe('packet');
    const packet = app.open((reply as { armored: string }).armored, 'sk-save', sid);
    expect(packet.data).toEqual({ target: TARGET, v: SK_LOGIN_VERSION, sid });
    expect(JSON.parse(packet.text)).toEqual({ v: 1, records: [giftCard, password] });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'delivered', sender: app.keys.address });

    // The packet goes out once.
    await failsWith(() => sk.handleEnvelope(app.claim(sid, code)), 409, 'in-progress');

    expect(await sk.handleEnvelope(app.done(sid, 2))).toEqual({ kind: 'saved', address: app.keys.address, saved: 2 });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'saved', sender: app.keys.address, saved: 2 });
    expect(events.map((e) => e.state)).toEqual(['challenged', 'delivered', 'saved']);
    expect(events.every((e) => e.sid === sid && e.owner === owner)).toBe(true);
  });

  it('another profile is refused and does not take the request', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid } = await sk.init([giftCard], owner, undefined, { address: app.keys.address });
    const refusal = await failsWith(() => sk.handleEnvelope(other.request(sid), 'en'), 403, 'access-denied');
    expect(refusal.message).toBe(sk.messages.en.saveOtherProfile);
    expect((await sk.poll(sid, owner)).state).toBe('new');
    // The right app still gets through.
    const code = await challenge(sid);
    expect((await sk.handleEnvelope(app.claim(sid, code))).kind).toBe('packet');
  });

  it('challenge v2 carries the code and the lines of the service', async () => {
    const { sid } = await sk.init([giftCard], owner, { ip: '203.0.113.7', ua: 'Mozilla/5.0 (Macintosh) Chrome/140.0' }, {
      address: app.keys.address,
      items: [{ name: 'Order', value: '#17' }],
    });
    const first = await sk.handleEnvelope(app.request(sid, CHALLENGE_V2), 'en');
    const opened = app.open((first as { armored: string }).armored, 'sk-save-challenge', sid);
    expect(opened.data.challenge).toBe(CHALLENGE_V2);
    const body = JSON.parse(opened.text);
    expect(body.code).toMatch(/^\d+$/);
    expect(body.items[0]).toEqual({ name: 'Order', value: '#17' });
  });

  it('a cancel in the app after the packet arrived ends the request', async () => {
    const { sid } = await sk.init([giftCard], owner, undefined, { address: app.keys.address });
    const code = await challenge(sid);
    await sk.handleEnvelope(app.claim(sid, code));
    expect(await sk.handleEnvelope(app.cancel(sid))).toEqual({ kind: 'cancelled' });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'cancelled' });
    await failsWith(() => sk.handleEnvelope(app.done(sid, 1)), 409, 'in-progress');
  });

  it('sk-save-done without a count means the whole packet', async () => {
    const { sid } = await sk.init([giftCard, password], owner, undefined, { address: app.keys.address });
    await sk.handleEnvelope(app.claim(sid, await challenge(sid)));
    expect(await sk.handleEnvelope(app.raw('sk-save-done', { sid, saved: 'all' }))).toMatchObject({ kind: 'saved', saved: 2 });
  });
});

describe('save flow with a confirmation on the page', () => {
  it('the page shows the code, "Hand over" lets the next claim take the packet', async () => {
    const { sid, bound } = await sk.init([giftCard], owner);
    expect(bound).toBe(false);
    const code = await challenge(sid);

    expect(await sk.handleEnvelope(app.claim(sid, code))).toEqual({ kind: 'waiting' });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'waiting', code, sender: app.keys.address, expiresInMs: DEFAULT_SID_TTL_MS });
    // The app repeats the same claim: still waiting, nothing changes.
    now += 2000;
    expect(await sk.handleEnvelope(app.claim(sid, code))).toEqual({ kind: 'waiting' });
    expect(await sk.poll(sid, owner)).toMatchObject({ state: 'waiting', expiresInMs: DEFAULT_SID_TTL_MS - 2000 });

    // Only the session that opened the request confirms it.
    await failsWith(() => sk.approve(sid, stranger), 404, 'sid-expired');
    expect((await sk.poll(sid, stranger)).state).toBe('expired');
    await sk.approve(sid, owner);
    expect((await sk.poll(sid, owner)).state).toBe('approved');
    await failsWith(() => sk.approve(sid, owner), 409, 'in-progress');

    const reply = await sk.handleEnvelope(app.claim(sid, code));
    expect(reply.kind).toBe('packet');
    expect(JSON.parse(app.open((reply as { armored: string }).armored, 'sk-save', sid).text).records).toEqual([giftCard]);
    await sk.handleEnvelope(app.done(sid, 1));
    expect(events.map((e) => e.state)).toEqual(['challenged', 'waiting', 'approved', 'delivered', 'saved']);
  });

  it('nothing to confirm before the app returned the code', async () => {
    const { sid } = await sk.init([giftCard], owner);
    await failsWith(() => sk.approve(sid, owner), 409, 'in-progress');
    await challenge(sid);
    await failsWith(() => sk.approve(sid, owner), 409, 'in-progress');
  });

  it('"Decline" on the page: the app that waits gets the refusal, the packet is gone', async () => {
    const { sid } = await sk.init([giftCard], owner);
    const code = await challenge(sid);
    await sk.handleEnvelope(app.claim(sid, code));
    await failsWith(() => sk.decline(sid, stranger), 404, 'sid-expired');
    await sk.decline(sid, owner);
    expect(await sk.poll(sid, owner)).toEqual({ state: 'declined' });
    const refusal = await failsWith(() => sk.handleEnvelope(app.claim(sid, code), 'en'), 403, 'declined');
    expect(refusal.message).toBe(sk.messages.en.saveDeclined);
    await failsWith(() => sk.approve(sid, owner), 409, 'in-progress');
    await failsWith(() => sk.decline(sid, owner), 409, 'in-progress');
  });

  it('a request declined before the scan is closed for the app', async () => {
    const { sid } = await sk.init([giftCard], owner);
    await sk.decline(sid, owner);
    await failsWith(() => sk.handleEnvelope(app.request(sid)), 409, 'in-progress');
  });

  it('a cancel in the app while the page shows the code', async () => {
    const { sid } = await sk.init([giftCard], owner);
    const code = await challenge(sid);
    await sk.handleEnvelope(app.claim(sid, code));
    expect(await sk.handleEnvelope(app.cancel(sid))).toEqual({ kind: 'cancelled' });
    expect(await sk.poll(sid, owner)).toEqual({ state: 'cancelled' });
    await failsWith(() => sk.approve(sid, owner), 409, 'in-progress');
  });

  it('a wrong code does not reach the page; the attempts are limited', async () => {
    const { sid } = await sk.init([giftCard], owner);
    const code = await challenge(sid);
    const wrong = code === '0000' ? '0001' : '0000';
    for (let i = 1; i < MAX_CODE_ATTEMPTS; i++) await failsWith(() => sk.handleEnvelope(app.claim(sid, wrong)), 400, 'code-invalid');
    expect((await sk.poll(sid, owner)).state).toBe('challenged');
    await failsWith(() => sk.handleEnvelope(app.claim(sid, wrong)), 410, 'code-invalid');
    expect((await sk.poll(sid, owner)).state).toBe('expired');
  });

  it('only the address that made the request claims, finishes or cancels it', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid } = await sk.init([giftCard], owner);
    const code = await challenge(sid);
    await failsWith(() => sk.handleEnvelope(other.request(sid)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(other.claim(sid, code)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(other.cancel(sid)), 409, 'in-progress');
    await sk.handleEnvelope(app.claim(sid, code));
    await sk.approve(sid, owner);
    await failsWith(() => sk.handleEnvelope(other.claim(sid, code)), 409, 'in-progress');
    await sk.handleEnvelope(app.claim(sid, code));
    await failsWith(() => sk.handleEnvelope(other.done(sid, 1)), 409, 'in-progress');
  });
});

describe('save request lifetime and refusals', () => {
  it('expires without the app and restarts with every step', async () => {
    const { sid } = await sk.init([giftCard], owner);
    now += DEFAULT_SID_TTL_MS - 1000;
    const code = await challenge(sid);
    now += DEFAULT_SID_TTL_MS - 1000;
    expect(await sk.handleEnvelope(app.claim(sid, code))).toEqual({ kind: 'waiting' });
    now += DEFAULT_SID_TTL_MS + 1;
    expect((await sk.poll(sid, owner)).state).toBe('expired');
    await failsWith(() => sk.handleEnvelope(app.claim(sid, code)), 404, 'sid-expired');
    await failsWith(() => sk.approve(sid, owner), 404, 'sid-expired');
  });

  it('refuses what is not an envelope of this service', async () => {
    const { sid } = await sk.init([giftCard], owner);
    await failsWith(() => sk.handleEnvelope('hello'), 400, 'bad-envelope');
    const elsewhere = deriveIdentityKeys(generateMnemonic());
    const foreign = encryptEnvelope({ sender: app.keys, recipientAddress: elsewhere.address, plaintext: '', meta: saveMeta(TARGET, 'sk-save-request', sid) });
    await failsWith(() => sk.handleEnvelope(foreign), 400, 'bad-envelope');
    const otherTarget = encryptEnvelope({
      sender: app.keys,
      recipientAddress: server.address,
      plaintext: '',
      meta: saveMeta('other.example', 'sk-save-request', sid),
    });
    await failsWith(() => sk.handleEnvelope(otherTarget), 400, 'bad-meta');
    await failsWith(() => sk.handleEnvelope(app.raw('sk-login', { sid })), 400, 'bad-meta');
    await failsWith(() => sk.handleEnvelope(app.request('no-such-sid')), 404, 'sid-expired');
  });
});
