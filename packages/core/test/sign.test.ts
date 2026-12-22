import { readFileSync } from 'node:fs';

import { beforeEach, describe, expect, it } from 'vitest';

import {
  CHALLENGE_V2,
  DEFAULT_SID_TTL_MS,
  DEFAULT_SIGN_READ_TTL_MS,
  LoginError,
  MemorySidStore,
  SK_LOGIN_VERSION,
  SK_SIGN_DOMAIN,
  SignDocumentError,
  type SignDocument,
  type SignPending,
  type SignStateEvent,
  type SignedDocument,
  SkSign,
  checkSignDocument,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  type IdentityKeys,
  ownerKey,
  senderAddressFromArmor,
  signDocument,
  signDocumentText,
  signMessage,
  signMeta,
  verifyDocumentSignature,
} from '../src/index.js';
import { deriveChildIdentity } from '../src/crypto/sign.js';
import { mnemonicToSeed } from '../src/crypto/identity.js';

const TARGET = 'demo.example';

// The protocol vectors of the app (secret_keeper: tools/test_vectors,
// section `sign`), copied by scripts/sync_save_vectors.sh.
interface Signed {
  note: string;
  signer?: 'main' | 'derived';
  n?: number;
  site: string;
  address: string;
  sid: string;
  document: string;
  message_hex: string;
  public_key_hex: string;
  signature_hex: string;
}
interface Vectors {
  mnemonic: string[];
  domain: string;
  site: string;
  signer: { address: string; ed25519_public_hex: string };
  signatures: Signed[];
  forged: Signed[];
  derived: { site: string; n: number; address: string; ed25519_public_hex: string }[];
  documents: { note: string; document: string; expect?: unknown; error?: string }[];
  exchange: {
    site: string;
    sid: string;
    challenge: { meta: string };
    order: { meta: string; text: string; document: string };
    reply: { text: string };
    app_address: string;
  };
}
const vectors: Vectors = JSON.parse(readFileSync(new URL('./fixtures/sign_vectors.json', import.meta.url), 'utf8'));

// What the app itself wrote (secret_keeper:
// tools/test_vectors/generate_app_fixtures.dart, section `sign`): the
// envelopes of one exchange, the signature made by the app's code.
interface AppFixtures {
  sender: { mnemonic: string[] };
  reader: { mnemonic: string[] };
  sign: {
    site: string;
    sid: string;
    app_address: string;
    server_address: string;
    order: string;
    document: string;
    request: { armored: string };
    claim: { armored: string; meta: { data: { code: string } } };
    sign: { armored: string; text: string };
    cancel: { armored: string };
  };
}
const fixtures: AppFixtures = JSON.parse(readFileSync(new URL('./fixtures/app_fixtures.json', import.meta.url), 'utf8'));

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const fromHex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));
const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

const transfer: SignDocument = {
  type: 'demo.example:transfer',
  typeName: 'Transfer order',
  title: 'Transfer of item 4400 1234',
  description: 'After signing the item belongs to the new owner.',
  fields: [
    { key: 'item', name: 'Item', value: '4400 1234' },
    { name: 'Terms', value: 'No recall.\nIn force at once.', type: 'multiline' },
    { key: 'operation', name: 'Operation', value: '8f2c51a0' },
  ],
};

// Fake app (protocol § 4.9): sk-sign-request, the code from the challenge,
// sk-sign-claim with the code in meta, the document from the sk-sign-order
// envelope, the signature in sk-sign or sk-sign-cancel.
class FakeApp {
  constructor(
    readonly keys: IdentityKeys,
    readonly serverAddress: string,
  ) {}

  private envelope(meta: string, plaintext = ''): string {
    return encryptEnvelope({ sender: this.keys, recipientAddress: this.serverAddress, plaintext, meta });
  }

  request(sid: string, challenge?: number): string {
    return this.envelope(signMeta(TARGET, 'sk-sign-request', sid, { challenge }));
  }

  claim(sid: string, code: string): string {
    return this.envelope(signMeta(TARGET, 'sk-sign-claim', sid, { code }));
  }

  /** The reply with a signature over `document`; `change` spoils it. */
  sign(sid: string, document: string, change: (entry: Record<string, unknown>) => unknown = (e) => [e]): string {
    const entry = {
      address: this.keys.address,
      publicKey: base64url(this.keys.ed25519Public),
      signature: base64url(signDocument(this.keys, TARGET, sid, document)),
    };
    return this.reply(sid, JSON.stringify({ v: 1, signatures: change(entry) }));
  }

  reply(sid: string, text: string): string {
    return this.envelope(signMeta(TARGET, 'sk-sign', sid), text);
  }

  cancel(sid: string): string {
    return this.envelope(signMeta(TARGET, 'sk-sign-cancel', sid));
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
let sk: SkSign;
let app: FakeApp;
let events: SignStateEvent[];
let stored: SignedDocument[];
const owner = ownerKey('session-token-a');
const stranger = ownerKey('session-token-b');

beforeEach(() => {
  now = 1_800_000_000_000;
  events = [];
  stored = [];
  server = deriveIdentityKeys(generateMnemonic());
  sk = new SkSign({
    identity: server,
    site: TARGET,
    now: clock,
    onState: (e) => void events.push(e),
    onSigned: (s) => void stored.push(s),
  });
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

/** Steps 2-3 on behalf of the app: the document from the order. */
const takeOrder = async (sid: string, from = app): Promise<string> => {
  const first = await sk.handleEnvelope(from.request(sid));
  expect(first.kind).toBe('challenge');
  const code = from.open((first as { armored: string }).armored, 'sk-sign-challenge', sid).text.trim();
  const second = await sk.handleEnvelope(from.claim(sid, code));
  expect(second.kind).toBe('order');
  const order = JSON.parse(from.open((second as { armored: string }).armored, 'sk-sign-order', sid).text);
  return order.document;
};

const verifyVector = (v: Signed) =>
  verifyDocumentSignature({
    site: v.site,
    address: v.address,
    sid: v.sid,
    document: v.document,
    publicKey: fromHex(v.public_key_hex),
    signature: fromHex(v.signature_hex),
  });

describe('document signature: the protocol vectors', () => {
  it('uses the domain of the vectors', () => {
    expect(SK_SIGN_DOMAIN).toBe(vectors.domain);
  });

  for (const v of vectors.signatures) {
    it(`verifies: ${v.note}`, () => {
      expect(hex(signMessage(v.site, v.address, v.sid, v.document))).toBe(v.message_hex);
      expect(verifyVector(v)).toBe(true);
      // The same check on the strings a service keeps.
      expect(
        verifyDocumentSignature({
          site: v.site,
          address: v.address,
          sid: v.sid,
          document: v.document,
          publicKey: base64url(fromHex(v.public_key_hex)),
          signature: base64url(fromHex(v.signature_hex)),
        }),
      ).toBe(true);
    });
  }

  for (const v of vectors.forged) {
    it(`refuses: ${v.note}`, () => expect(verifyVector(v)).toBe(false));
  }

  it('what is not a key or a signature is false, never an exception', () => {
    const v = vectors.signatures[0];
    const given = { site: v.site, address: v.address, sid: v.sid, document: v.document };
    const key = base64url(fromHex(v.public_key_hex));
    const signature = base64url(fromHex(v.signature_hex));
    expect(verifyDocumentSignature({ ...given, publicKey: key, signature })).toBe(true);
    expect(verifyDocumentSignature({ ...given, publicKey: '', signature })).toBe(false);
    expect(verifyDocumentSignature({ ...given, publicKey: key, signature: 'not base64url!' })).toBe(false);
    expect(verifyDocumentSignature({ ...given, publicKey: `${key}=`, signature })).toBe(false);
    expect(verifyDocumentSignature({ ...given, publicKey: key, signature: signature.slice(2) })).toBe(false);
    expect(verifyDocumentSignature({ ...given, site: 'other.example', publicKey: key, signature })).toBe(false);
    expect(verifyDocumentSignature({ ...given, sid: 'another-request', publicKey: key, signature })).toBe(false);
  });

  it('the sid is under the signature: the same document in another request is another signature', () => {
    const [first] = vectors.signatures;
    const again = vectors.signatures.filter((v) => v.document === first.document && v.site === first.site && v.address === first.address && v.sid !== first.sid);
    expect(again).toHaveLength(1);
    expect(again[0].signature_hex).not.toBe(first.signature_hex);
  });

  it('a line feed before the document is refused: the same bytes must not read as another request', () => {
    const shifted = vectors.forged.filter((v) => `${v.site}${v.address}${v.sid}`.includes('\n'));
    expect(shifted.length).toBeGreaterThanOrEqual(2);
    for (const v of shifted) {
      // Without the rule these would stand: the signature is a real one.
      expect(vectors.signatures.some((real) => real.signature_hex === v.signature_hex)).toBe(true);
      expect(verifyVector(v)).toBe(false);
    }
    expect(() => signMessage('demo.example', 'sk1x', 'sid\n{', '{}')).toThrow();
  });

  it('derived addresses come out as in the vectors', () => {
    const seed = mnemonicToSeed(vectors.mnemonic);
    for (const v of vectors.derived) {
      const child = deriveChildIdentity(seed, v.site, v.n);
      expect(child.address).toBe(v.address);
      expect(hex(child.ed25519Public)).toBe(v.ed25519_public_hex);
    }
  });
});

describe('document check: the protocol vectors', () => {
  for (const v of vectors.documents) {
    it(`${v.error ?? 'accepts'}: ${v.note}`, () => {
      const check = () => checkSignDocument(v.document);
      if (v.error === undefined) return expect(check).not.toThrow();
      try {
        check();
      } catch (e) {
        expect(e).toBeInstanceOf(SignDocumentError);
        expect((e as SignDocumentError).code).toBe(v.error);
        return;
      }
      throw new Error(`expected a refusal ${v.error}`);
    });
  }

  it('the envelopes of the vectors carry the meta and the order this library writes', async () => {
    const { site, sid, challenge, order } = vectors.exchange;
    expect(signMeta(site, 'sk-sign-challenge', sid, { challenge: CHALLENGE_V2 })).toBe(challenge.meta);
    expect(signMeta(site, 'sk-sign-order', sid)).toBe(order.meta);
    // The order of this library for the same document, letter for letter.
    const own = new SkSign({ identity: server, site, now: clock });
    const init = await own.init(order.document, owner);
    const vectorApp = new FakeApp(app.keys, server.address);
    const first = await own.handleEnvelope(encryptEnvelope({ sender: app.keys, recipientAddress: server.address, plaintext: '', meta: signMeta(site, 'sk-sign-request', init.sid) }));
    const code = decryptEnvelope({ recipient: app.keys, armored: (first as { armored: string }).armored }).text;
    const second = await own.handleEnvelope(
      encryptEnvelope({ sender: vectorApp.keys, recipientAddress: server.address, plaintext: '', meta: signMeta(site, 'sk-sign-claim', init.sid, { code }) }),
    );
    expect(decryptEnvelope({ recipient: app.keys, armored: (second as { armored: string }).armored }).text).toBe(order.text);
  });

  it('signDocumentText: the text for the fields, refused with a message for the developer', () => {
    const text = signDocumentText(transfer);
    expect(JSON.parse(text)).toEqual({ v: 1, ...transfer });
    expect(text.startsWith('{"v":1,"type":"demo.example:transfer","typeName":')).toBe(true);
    expect(() => signDocumentText({ ...transfer, typeName: ' ' })).toThrow(/bad-document.*typeName is empty/);
    expect(() => signDocumentText({ ...transfer, fields: [{ name: 'Code', value: '1', type: 'secret' as 'text' }] })).toThrow(/no secret fields/);
    expect(() => checkSignDocument(JSON.stringify({ v: 1, ...transfer, amount: '100' }))).toThrow(/unknown member "amount"/);
    expect(() => checkSignDocument(JSON.stringify({ v: 2, ...transfer }))).toThrow(/unsupported/);
  });
});

describe('sign flow', () => {
  it('issues a link the app can parse and no sid for a document the app would refuse', async () => {
    const init = await sk.init(transfer, owner);
    expect(init.payloadUrl).toBe(`https://secretkeeper.net/sign?v=1&sid=${init.sid}&site=${TARGET}&address=${server.address}`);
    expect(init.schemeUrl).toBe(init.payloadUrl.replace('https://secretkeeper.net/sign', 'sk://sign'));
    expect(init).toMatchObject({ bound: false, document: signDocumentText(transfer), ttlMs: DEFAULT_SID_TTL_MS, expiresAt: now + DEFAULT_SID_TTL_MS });
    await expect(sk.init({ ...transfer, fields: [] }, owner)).rejects.toThrow(SignDocumentError);
    await expect(sk.init('{"v":1}', owner)).rejects.toThrow(SignDocumentError);
  });

  it('hands the document out, checks the signature and keeps what a later check needs', async () => {
    const { sid, document } = await sk.init(transfer, owner);
    expect((await sk.poll(sid, owner)).state).toBe('new');
    expect(await takeOrder(sid)).toBe(document);
    expect(await sk.poll(sid, owner)).toEqual({ state: 'delivered', sender: app.keys.address, expiresInMs: DEFAULT_SIGN_READ_TTL_MS });

    const reply = await sk.handleEnvelope(app.sign(sid, document));
    const signed = {
      site: TARGET,
      address: app.keys.address,
      sid,
      document,
      publicKey: base64url(app.keys.ed25519Public),
      signature: base64url(signDocument(app.keys, TARGET, sid, document)),
    };
    expect(reply).toEqual({ kind: 'signed', owner, ...signed });
    expect(stored).toEqual([{ owner, ...signed }]);
    const poll = await sk.poll(sid, owner);
    expect(poll).toEqual({ state: 'signed', ...signed });
    // Anyone with these six values repeats the check.
    expect(verifyDocumentSignature(poll as typeof signed)).toBe(true);
    expect((await sk.poll(sid, stranger)).state).toBe('expired');

    // The request is closed: neither a second signature nor a cancel.
    await failsWith(() => sk.handleEnvelope(app.sign(sid, document)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(app.cancel(sid)), 409, 'in-progress');
    expect(events.map((e) => e.state)).toEqual(['challenged', 'delivered', 'signed']);
    expect(events.every((e) => e.sid === sid && e.owner === owner)).toBe(true);
  });

  it('the document text of the service is signed as it is', async () => {
    const text = `{ "v": 1,\n  "type": "demo.example:note", "typeName": "Note",\n  "fields": [ { "name": "Text", "value": "a" } ] }`;
    const { sid, document } = await sk.init(text, owner);
    expect(document).toBe(text);
    expect(await takeOrder(sid)).toBe(text);
    expect((await sk.handleEnvelope(app.sign(sid, text))).kind).toBe('signed');
  });

  it('a request bound to an address: another profile is refused and does not take it', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid, document } = await sk.init(transfer, owner, undefined, { address: app.keys.address });
    const refusal = await failsWith(() => sk.handleEnvelope(other.request(sid), 'en'), 403, 'access-denied');
    expect(refusal.message).toBe(sk.messages.en.signOtherProfile);
    expect((await sk.poll(sid, owner)).state).toBe('new');
    // The right app still gets through.
    expect(await takeOrder(sid)).toBe(document);
  });

  it('challenge v2 carries the code and the lines of the service', async () => {
    const { sid } = await sk.init(transfer, owner, { ip: '203.0.113.7', ua: 'Mozilla/5.0 (Macintosh) Chrome/140.0' }, { items: [{ name: 'Order', value: '#17' }] });
    const first = await sk.handleEnvelope(app.request(sid, CHALLENGE_V2), 'en');
    const opened = app.open((first as { armored: string }).armored, 'sk-sign-challenge', sid);
    expect(opened.data.challenge).toBe(CHALLENGE_V2);
    const body = JSON.parse(opened.text);
    expect(body.code).toMatch(/^\d+$/);
    expect(body.items[0]).toEqual({ name: 'Order', value: '#17' });
  });

  it('a cancel in the app ends the request, before the document and after it', async () => {
    const early = await sk.init(transfer, owner);
    await sk.handleEnvelope(app.request(early.sid));
    expect(await sk.handleEnvelope(app.cancel(early.sid))).toEqual({ kind: 'cancelled' });
    expect(await sk.poll(early.sid, owner)).toEqual({ state: 'cancelled' });

    const late = await sk.init(transfer, owner);
    const document = await takeOrder(late.sid);
    expect(await sk.handleEnvelope(app.cancel(late.sid))).toEqual({ kind: 'cancelled' });
    await failsWith(() => sk.handleEnvelope(app.sign(late.sid, document)), 409, 'in-progress');
    expect(stored).toEqual([]);
  });

  it('only the address that made the request claims, signs or cancels it', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid, document } = await sk.init(transfer, owner);
    const first = await sk.handleEnvelope(app.request(sid));
    const code = app.open((first as { armored: string }).armored, 'sk-sign-challenge', sid).text.trim();
    await failsWith(() => sk.handleEnvelope(other.request(sid)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(other.claim(sid, code)), 409, 'in-progress');
    await sk.handleEnvelope(app.claim(sid, code));
    // The document goes out once.
    await failsWith(() => sk.handleEnvelope(app.claim(sid, code)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(other.sign(sid, document)), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(other.cancel(sid)), 409, 'in-progress');
    expect((await sk.handleEnvelope(app.sign(sid, document))).kind).toBe('signed');
  });

  it('a wrong code does not give the document; the attempts are limited', async () => {
    const { sid } = await sk.init(transfer, owner);
    await sk.handleEnvelope(app.request(sid));
    await failsWith(() => sk.handleEnvelope(app.claim(sid, '000000x')), 400, 'code-invalid');
    expect((await sk.poll(sid, owner)).state).toBe('challenged');
  });
});

describe('sign flow: a reply without a signature that stands', () => {
  const other = () => deriveIdentityKeys(generateMnemonic());
  const cases: [string, (document: string, sid: string) => string][] = [
    ['a signature over another document', (document, sid) => app.sign(sid, `${document} `)],
    ['a signature for another site', (document, sid) => app.sign(sid, document, (e) => [{ ...e, signature: base64url(signDocument(app.keys, 'other.example', sid, document)) }])],
    [
      'a signature given in another request',
      (document, sid) => app.sign(sid, document, (e) => [{ ...e, signature: base64url(signDocument(app.keys, TARGET, 'another-request', document)) }]),
    ],
    [
      "another profile's signature under the sender's address",
      (document, sid) => {
        const keys = other();
        return app.sign(sid, document, (e) => [{ ...e, publicKey: base64url(keys.ed25519Public), signature: base64url(signDocument(keys, TARGET, sid, document)) }]);
      },
    ],
    [
      "another profile's signature with its own address",
      (document, sid) => {
        const keys = other();
        return app.sign(sid, document, () => [
          { address: keys.address, publicKey: base64url(keys.ed25519Public), signature: base64url(signDocument(keys, TARGET, sid, document)) },
        ]);
      },
    ],
    ['two signatures', (document, sid) => app.sign(sid, document, (e) => [e, e])],
    ['no signatures', (document, sid) => app.sign(sid, document, () => [])],
    ['a key that is not a string', (document, sid) => app.sign(sid, document, (e) => [{ ...e, publicKey: 7 }])],
    ['a key with padding', (document, sid) => app.sign(sid, document, (e) => [{ ...e, publicKey: `${e.publicKey}=` }])],
    ['a reply of another version', (document, sid) => app.reply(sid, JSON.stringify({ v: 2, signatures: [] }))],
    ['a reply that is not JSON', (_document, sid) => app.reply(sid, 'signed, trust me')],
    ['an empty reply', (_document, sid) => app.reply(sid, '')],
  ];
  for (const [name, reply] of cases) {
    it(name, async () => {
      const { sid } = await sk.init(transfer, owner);
      const document = await takeOrder(sid);
      const refusal = await failsWith(() => sk.handleEnvelope(reply(document, sid), 'en'), 400, 'bad-signature');
      expect(refusal.message).toBe(sk.messages.en.signRejected);
      expect(stored).toEqual([]);
      expect(await sk.poll(sid, owner)).toEqual({ state: 'rejected' });
      // The request is over: the right signature is late.
      await failsWith(() => sk.handleEnvelope(app.sign(sid, document)), 409, 'in-progress');
    });
  }
});

describe('sign flow: the service stores the signature before the app hears "signed"', () => {
  it('a refusal of the service goes to the app, the request stays open', async () => {
    let refuse = true;
    sk = new SkSign({
      identity: server,
      site: TARGET,
      now: clock,
      onSigned: (s) => {
        if (refuse) throw new LoginError(409, 'in-progress', 'the operation is closed');
        stored.push(s);
      },
    });
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    await failsWith(() => sk.handleEnvelope(app.sign(sid, document)), 409, 'in-progress');
    expect((await sk.poll(sid, owner)).state).toBe('delivered');
    refuse = false;
    expect((await sk.handleEnvelope(app.sign(sid, document))).kind).toBe('signed');
    expect(stored).toHaveLength(1);
  });

  it('a failure of the service is not "signed"', async () => {
    sk = new SkSign({
      identity: server,
      site: TARGET,
      now: clock,
      onSigned: () => {
        throw new Error('database is down');
      },
    });
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    await expect(sk.handleEnvelope(app.sign(sid, document))).rejects.toThrow('database is down');
    expect((await sk.poll(sid, owner)).state).toBe('delivered');
  });
});

describe('sign flow: a signature belongs to one request', () => {
  it('the same document signed twice gives two signatures, and one does not pass for the other', async () => {
    const first = await sk.init(transfer, owner);
    const second = await sk.init(transfer, owner);
    expect(second.document).toBe(first.document);
    const document = await takeOrder(first.sid);
    await takeOrder(second.sid);
    expect((await sk.handleEnvelope(app.sign(first.sid, document))).kind).toBe('signed');

    // The signature of the first request sent as the answer to the second one.
    const replayed = app.reply(
      second.sid,
      JSON.stringify({
        v: 1,
        signatures: [{ address: app.keys.address, publicKey: stored[0].publicKey, signature: stored[0].signature }],
      }),
    );
    await failsWith(() => sk.handleEnvelope(replayed), 400, 'bad-signature');
    expect(stored).toHaveLength(1);
    expect(await sk.poll(second.sid, owner)).toEqual({ state: 'rejected' });

    // A signature of its own for the same text: a different one.
    const third = await sk.init(transfer, owner);
    await takeOrder(third.sid);
    expect((await sk.handleEnvelope(app.sign(third.sid, document))).kind).toBe('signed');
    expect(stored).toHaveLength(2);
    expect(stored[1].document).toBe(stored[0].document);
    expect(stored[1].signature).not.toBe(stored[0].signature);
    expect(verifyDocumentSignature({ ...stored[0], sid: third.sid })).toBe(false);
  });
});

describe('sign flow: the page closes the request', () => {
  it('before the app came: the link is dead', async () => {
    const { sid } = await sk.init(transfer, owner);
    await sk.decline(sid, owner);
    expect(await sk.poll(sid, owner)).toEqual({ state: 'declined' });
    await failsWith(() => sk.handleEnvelope(app.request(sid)), 409, 'in-progress');
    expect(events.map((e) => e.state)).toEqual(['declined']);
  });

  it('after the code: the app gets `declined` instead of the document', async () => {
    const { sid } = await sk.init(transfer, owner);
    const first = await sk.handleEnvelope(app.request(sid));
    const code = app.open((first as { armored: string }).armored, 'sk-sign-challenge', sid).text.trim();
    await sk.decline(sid, owner);
    const refusal = await failsWith(() => sk.handleEnvelope(app.claim(sid, code), 'en'), 403, 'declined');
    expect(refusal.message).toBe(sk.messages.en.signDeclined);
  });

  it('while the person reads the document: the signature is not accepted', async () => {
    const other = new FakeApp(deriveIdentityKeys(generateMnemonic()), server.address);
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    await sk.decline(sid, owner);
    const refusal = await failsWith(() => sk.handleEnvelope(app.sign(sid, document), 'ru'), 403, 'declined');
    expect(refusal.message).toBe(sk.messages.ru.signDeclined);
    expect(stored).toEqual([]);
    expect(await sk.poll(sid, owner)).toEqual({ state: 'declined' });
    // The app's own cancel after that has nothing to cancel; a stranger learns nothing.
    await failsWith(() => sk.handleEnvelope(app.cancel(sid)), 403, 'declined');
    await failsWith(() => sk.handleEnvelope(other.sign(sid, document)), 409, 'in-progress');
    expect(events.map((e) => e.state)).toEqual(['challenged', 'delivered', 'declined']);
  });

  it('only the session that opened the request, only while it is open', async () => {
    const { sid } = await sk.init(transfer, owner);
    await failsWith(() => sk.decline(sid, stranger), 404, 'sid-expired');
    await failsWith(() => sk.decline('no-such-sid', owner), 404, 'sid-expired');
    expect((await sk.poll(sid, owner)).state).toBe('new');

    const document = await takeOrder(sid);
    expect((await sk.handleEnvelope(app.sign(sid, document))).kind).toBe('signed');
    // Signed stays signed: closing the popup after that changes nothing.
    await failsWith(() => sk.decline(sid, owner), 409, 'in-progress');
    expect((await sk.poll(sid, owner)).state).toBe('signed');

    const cancelled = await sk.init(transfer, owner);
    await takeOrder(cancelled.sid);
    await sk.handleEnvelope(app.cancel(cancelled.sid));
    await failsWith(() => sk.decline(cancelled.sid, owner), 409, 'in-progress');
    await sk.decline((await sk.init(transfer, owner)).sid, owner);
  });
});

describe('sign flow: `onSigned` runs once per request', () => {
  /** A service whose `onSigned` waits until the test lets it go. */
  const slowService = (store = new MemorySidStore<SignPending>(clock)) => {
    let release!: () => void;
    let fail!: (error: unknown) => void;
    const gate = new Promise<void>((resolve, reject) => {
      release = resolve;
      fail = reject;
    });
    let entered!: () => void;
    const running = new Promise<void>((resolve) => (entered = resolve));
    const service = new SkSign({
      identity: server,
      site: TARGET,
      now: clock,
      store,
      onState: (e) => void events.push(e),
      onSigned: async (s) => {
        stored.push(s);
        entered();
        await gate;
      },
    });
    return { service, store, release, fail, running };
  };

  it('two copies of the envelope at once: one is accepted, the other refused', async () => {
    const { service, release, running } = slowService();
    sk = service;
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    const envelope = app.sign(sid, document);
    const first = sk.handleEnvelope(envelope);
    await running;
    await failsWith(() => sk.handleEnvelope(envelope), 409, 'in-progress');
    // The page still sees a request the person is reading.
    expect((await sk.poll(sid, owner)).state).toBe('delivered');
    release();
    expect((await first).kind).toBe('signed');
    expect(stored).toHaveLength(1);
    expect((await sk.poll(sid, owner)).state).toBe('signed');
    await failsWith(() => sk.handleEnvelope(envelope), 409, 'in-progress');
    expect(stored).toHaveLength(1);
    expect(events.map((e) => e.state)).toEqual(['challenged', 'delivered', 'signed']);
  });

  it('two replicas on one store: the service is called by one of them', async () => {
    const shared = new MemorySidStore<SignPending>(clock);
    const a = slowService(shared);
    const b = slowService(shared);
    const { sid } = await a.service.init(transfer, owner);
    sk = a.service;
    const document = await takeOrder(sid);
    const envelope = app.sign(sid, document);
    const first = a.service.handleEnvelope(envelope);
    await a.running;
    await failsWith(() => b.service.handleEnvelope(envelope), 409, 'in-progress');
    a.release();
    expect((await first).kind).toBe('signed');
    expect(stored).toHaveLength(1);
    expect((await b.service.poll(sid, owner)).state).toBe('signed');
  });

  it('neither the page nor the app closes a request whose signature is being stored', async () => {
    const { service, release, running } = slowService();
    sk = service;
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    const first = sk.handleEnvelope(app.sign(sid, document));
    await running;
    await failsWith(() => sk.decline(sid, owner), 409, 'in-progress');
    await failsWith(() => sk.handleEnvelope(app.cancel(sid)), 409, 'in-progress');
    release();
    expect((await first).kind).toBe('signed');
    expect((await sk.poll(sid, owner)).state).toBe('signed');
  });

  it('the service failed: the request is open again and can be declined', async () => {
    const { service, fail, running } = slowService();
    sk = service;
    const { sid } = await sk.init(transfer, owner);
    const document = await takeOrder(sid);
    const first = sk.handleEnvelope(app.sign(sid, document));
    await running;
    fail(new Error('database is down'));
    await expect(first).rejects.toThrow('database is down');
    expect((await sk.poll(sid, owner)).state).toBe('delivered');
    await sk.decline(sid, owner);
    expect((await sk.poll(sid, owner)).state).toBe('declined');
  });
});

describe('sign request lifetime and refusals', () => {
  it('a step has the usual time, reading the document has more', async () => {
    const { sid } = await sk.init(transfer, owner);
    now += DEFAULT_SID_TTL_MS - 1000;
    const document = await takeOrder(sid);
    now += DEFAULT_SIGN_READ_TTL_MS - 1000;
    expect((await sk.poll(sid, owner)).state).toBe('delivered');
    expect((await sk.handleEnvelope(app.sign(sid, document))).kind).toBe('signed');

    const late = await sk.init(transfer, owner);
    const lateDocument = await takeOrder(late.sid);
    now += DEFAULT_SIGN_READ_TTL_MS + 1;
    expect((await sk.poll(late.sid, owner)).state).toBe('expired');
    await failsWith(() => sk.handleEnvelope(app.sign(late.sid, lateDocument)), 404, 'sid-expired');

    const unused = await sk.init(transfer, owner);
    now += DEFAULT_SID_TTL_MS + 1;
    await failsWith(() => sk.handleEnvelope(app.request(unused.sid)), 404, 'sid-expired');
  });

  it('refuses what is not an envelope of this service', async () => {
    const { sid } = await sk.init(transfer, owner);
    await failsWith(() => sk.handleEnvelope('hello'), 400, 'bad-envelope');
    const elsewhere = deriveIdentityKeys(generateMnemonic());
    const foreign = encryptEnvelope({ sender: app.keys, recipientAddress: elsewhere.address, plaintext: '', meta: signMeta(TARGET, 'sk-sign-request', sid) });
    await failsWith(() => sk.handleEnvelope(foreign), 400, 'bad-envelope');
    const otherTarget = encryptEnvelope({
      sender: app.keys,
      recipientAddress: server.address,
      plaintext: '',
      meta: signMeta('other.example', 'sk-sign-request', sid),
    });
    await failsWith(() => sk.handleEnvelope(otherTarget), 400, 'bad-meta');
    await failsWith(() => sk.handleEnvelope(app.raw('sk-save-request', { sid })), 400, 'bad-meta');
    await failsWith(() => sk.handleEnvelope(app.request('no-such-sid')), 404, 'sid-expired');
  });
});

describe('sign flow with the envelopes of the app itself', () => {
  const { sign } = fixtures;
  const appKeys = deriveIdentityKeys(fixtures.reader.mnemonic);

  /** The service of the fixtures with a request of the fixtures' sid. */
  const serviceWithRequest = async (): Promise<{ service: SkSign; store: MemorySidStore<SignPending> }> => {
    const store = new MemorySidStore<SignPending>(clock);
    const service = new SkSign({
      identity: deriveIdentityKeys(fixtures.sender.mnemonic),
      site: sign.site,
      now: clock,
      store,
      onSigned: (s) => void stored.push(s),
    });
    expect(service.serverAddress).toBe(sign.server_address);
    await store.set(
      { sid: sign.sid, rev: 0, owner, createdAt: now, expiresAt: now + DEFAULT_SID_TTL_MS, state: 'new', document: sign.document, codeAttempts: 0 },
      DEFAULT_SID_TTL_MS,
    );
    return { service, store };
  };

  /** Steps 2-3 with the app's envelopes; the code is the one the app's claim carries. */
  const takeOrderAsApp = async (service: SkSign, store: MemorySidStore<SignPending>): Promise<void> => {
    expect((await service.handleEnvelope(sign.request.armored)).kind).toBe('challenge');
    const entry = (await store.get(sign.sid))!;
    await store.set({ ...entry, code: sign.claim.meta.data.code }, DEFAULT_SID_TTL_MS);
    const reply = await service.handleEnvelope(sign.claim.armored);
    expect(reply.kind).toBe('order');
    // The order this library sends is the one the app's parser was fed.
    expect(decryptEnvelope({ recipient: appKeys, armored: (reply as { armored: string }).armored }).text).toBe(sign.order);
  };

  it('the signature the app made stands', async () => {
    expect(appKeys.address).toBe(sign.app_address);
    const { service, store } = await serviceWithRequest();
    await takeOrderAsApp(service, store);
    const reply = await service.handleEnvelope(sign.sign.armored);
    expect(reply.kind).toBe('signed');
    const given = JSON.parse(sign.sign.text).signatures[0];
    expect(stored).toEqual([{ sid: sign.sid, owner, site: sign.site, address: sign.app_address, document: sign.document, publicKey: given.publicKey, signature: given.signature }]);
    expect(given.publicKey).toBe(base64url(appKeys.ed25519Public));
    expect(verifyDocumentSignature(stored[0])).toBe(true);
    // The same signature does not stand for another site, request or document.
    expect(verifyDocumentSignature({ ...stored[0], site: TARGET })).toBe(false);
    expect(verifyDocumentSignature({ ...stored[0], sid: 'another-request' })).toBe(false);
    expect(verifyDocumentSignature({ ...stored[0], document: `${sign.document} ` })).toBe(false);
  });

  it("the app's signature is refused for a document the service did not hand out", async () => {
    const { service, store } = await serviceWithRequest();
    await takeOrderAsApp(service, store);
    const entry = (await store.get(sign.sid))!;
    await store.set({ ...entry, document: sign.document.replace('4400', '4401') }, DEFAULT_SID_TTL_MS);
    await failsWith(() => service.handleEnvelope(sign.sign.armored), 400, 'bad-signature');
  });

  it("the app's cancel ends the request", async () => {
    const { service, store } = await serviceWithRequest();
    await takeOrderAsApp(service, store);
    expect(await service.handleEnvelope(sign.cancel.armored)).toEqual({ kind: 'cancelled' });
    expect(await service.poll(sign.sid, owner)).toEqual({ state: 'cancelled' });
  });
});
