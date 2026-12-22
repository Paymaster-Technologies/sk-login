// Signing a document with Secret Keeper, server side (secret_keeper:
// docs/protocol.md § 4.9, a draft section). The service shows a link or a
// QR, the app fetches the document in an envelope, shows all of it to the
// person and, after a PIN or biometrics, returns an Ed25519 signature made
// with the signing key of the person's address. The document travels in an
// envelope addressed to the app, never in a link.
//
// Steps:
//   1. A page with a session calls init(document, owner, ctx, options): a
//      one-time sid and the payload
//      `https://secretkeeper.net/sign?v=1&sid=…&site=<site>&address=<sk1…>`
//      (a QR for another device, `sk://sign?…` for the same one); the app
//      derives the endpoint `https://<site>/sk/sign` from the site. The
//      document is checked right here (`checkSignDocument`): a document the
//      app would refuse to show never gets a sid.
//   2. The app POSTs an sk-sign-request envelope (empty text, meta.data
//      {target, v, sid, challenge}). The decrypt authenticates the address.
//      A request bound to an address (`options.address`: the person is
//      signed in through Secret Keeper) refuses any other address here with
//      `access-denied`. The reply is an sk-sign-challenge envelope with a
//      one-time code and the browser context, as in sign-in.
//   3. The app POSTs an sk-sign-claim envelope with the code in
//      meta.data.code. The reply is an sk-sign-order envelope: text is the
//      order, a JSON with the document as a string. There is no
//      confirmation on the page: an unbound request shows the document to
//      whoever opened the link, and that person signs it with a key of
//      their own, which the service sees by the address.
//   4. The app shows the document and asks the person.
//   5. The app POSTs an sk-sign envelope: text is
//      `{"v":1,"signatures":[{"address","publicKey","signature"}]}`. The
//      server checks that the address is the sender of the envelope and
//      that the signature stands over the document it handed out, for its
//      own site and for this very request, and answers 2xx or
//      `bad-signature`. A refusal of the person comes in an sk-sign-cancel
//      envelope.
//
// The page may close the request before the signature arrives (`decline`:
// the person closed the popup): the app then gets the refusal `declined`
// instead of an accepted signature.
//
// What the signature is made over and how anyone checks it: `signMessage`
// and `verifyDocumentSignature`. The sid of the request is under the
// signature, so a signature belongs to one request: the same document
// signed in another request gives another signature.

import { randomBytes } from 'node:crypto';

import {
  CHALLENGE_V1,
  challengePlaintext,
  challengeVersion,
  describeContext,
  type ContextItem,
  type Describe,
  type GeoLookup,
  type RequestContext,
} from './context.js';
import { decryptEnvelope, encryptEnvelope, extractArmor, senderAddressFromArmor } from './crypto/envelope.js';
import type { IdentityKeys } from './crypto/identity.js';
import { verifyDocumentSignature as verifyBytes } from './crypto/sign.js';
import { type Lang, type Messages, mergeMessages } from './i18n.js';
import { DEFAULT_SID_TTL_MS, LoginError, codeMatches, generateCode, reportState, wrongCode } from './login.js';
import { SK_LOGIN_VERSION, type Service, type ServiceOptions, resolveService } from './payload.js';
import { SAVE_LIMITS, checkRecordShape } from './save.js';
import { type Change, MemorySidStore, type SidEntry, type SidStore, changeEntry } from './store.js';

/** Secret Keeper dispatcher page for signing: universal link. */
export const SK_SIGN_URL = 'https://secretkeeper.net/sign';
/** Custom app scheme for the button on the same device. */
export const SK_SIGN_SCHEME_URL = 'sk://sign';

/** Document format version (protocol § 4.9). */
export const SIGN_DOCUMENT_VERSION = 1;
/** Version of the order and of the app's reply. */
export const SIGN_ORDER_VERSION = 1;
/** The signature algorithm and the document format an order names. */
export const SIGN_ALGORITHM = 'ed25519';
export const SIGN_FORMAT = 'sk-document/1';

/** How long the person may read the document before signing, ms. */
export const DEFAULT_SIGN_READ_TTL_MS = 5 * 60 * 1000;

/** How the app shows a field of a document: one line or a block of several
 *  lines. A document has no secret fields: what is signed is shown whole. */
export type SignFieldKind = 'text' | 'multiline';

export interface SignField {
  /** Name of the field for a program: latin letters, digits, `.`, `-`,
   *  `_`; unique in the document. The app does not show it. */
  key?: string;
  /** Caption for the person, in the language of the page. */
  name: string;
  value: string;
  type?: SignFieldKind;
}

/**
 * A document to sign: what the person reads on the screen of the app. A
 * signature is bound to its request by the sid, so it cannot be passed off
 * as a second consent to the same text. What the person must see and what
 * a later reader of the document must know (an operation number, a
 * deadline) still belongs in the fields: the protocol does not read them.
 */
export interface SignDocument {
  /** The type for a program; take your own, `<host>:<name>`
   *  (`registry.example:transfer`). The app does not show it. */
  type: string;
  /** The type for the person ("Transfer order"), in the language of the page. */
  typeName: string;
  /** Document name; without it the document is named `typeName`. */
  title?: string;
  /** What signing means, for the person. */
  description?: string;
  fields: SignField[];
}

/** Why a document was refused: the codes of the protocol vectors. */
export type SignDocumentErrorCode = 'unsupported' | 'bad-document';

/** A document the app would refuse to show; `message` says what is wrong,
 *  for the developer of the service. */
export class SignDocumentError extends Error {
  constructor(
    public readonly code: SignDocumentErrorCode,
    message: string,
  ) {
    super(`sk-login: document refused (${code}): ${message}`);
    this.name = 'SignDocumentError';
  }
}

function bad(message: string): SignDocumentError {
  return new SignDocumentError('bad-document', message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const DOCUMENT_MEMBERS = new Set(['v', 'type', 'typeName', 'title', 'description', 'fields']);
const FIELD_MEMBERS = new Set(['key', 'name', 'value', 'type']);

/**
 * Checks a document by the rules of the app (protocol § 4.9): `text` is
 * the document JSON exactly as it will be signed. The shape and the limits
 * are those of a record of a save packet (§ 4.8); on top of them a
 * document has no member and no field kind the app does not show, and no
 * secret fields. Throws `SignDocumentError`. The same vectors check this
 * function and the app (secret_keeper: tools/test_vectors, section `sign`).
 */
export function checkSignDocument(text: string): void {
  if (Buffer.byteLength(text, 'utf8') > SAVE_LIMITS.packetBytes) throw bad(`the document is larger than ${SAVE_LIMITS.packetBytes} bytes`);
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    throw bad('the document is not JSON');
  }
  if (!isObject(root)) throw bad('the document is not an object');
  if (root.v !== SIGN_DOCUMENT_VERSION) throw new SignDocumentError('unsupported', `v must be ${SIGN_DOCUMENT_VERSION}`);
  // A member the app does not know is not shown, yet it would be signed.
  for (const member of Object.keys(root)) {
    if (!DOCUMENT_MEMBERS.has(member)) throw bad(`unknown member "${member}": the app signs only what it shows`);
  }
  if (Array.isArray(root.fields)) {
    root.fields.forEach((field, i) => {
      if (!isObject(field)) throw bad(`fields[${i}] is not an object`);
      for (const member of Object.keys(field)) {
        if (!FIELD_MEMBERS.has(member)) throw bad(`fields[${i}]: unknown member "${member}"`);
      }
      if (field.type != null && field.type !== 'text' && field.type !== 'multiline') {
        throw bad(`fields[${i}].type must be "text" or "multiline": a document has no secret fields`);
      }
    });
  }
  checkRecordShape(root, 'document', bad);
}

/** The document text for `document`, checked. The text is what gets
 *  signed: keep it (or the signature reply, which carries it) as it is. */
export function signDocumentText(document: SignDocument): string {
  const { type, typeName, title, description, fields } = document;
  const text = JSON.stringify({
    v: SIGN_DOCUMENT_VERSION,
    type,
    typeName,
    ...(title === undefined ? {} : { title }),
    ...(description === undefined ? {} : { description }),
    fields: fields.map(({ key, name, value, type: kind }) => ({
      ...(key === undefined ? {} : { key }),
      name,
      value,
      ...(kind === undefined ? {} : { type: kind }),
    })),
  });
  checkSignDocument(text);
  return text;
}

/** The order the app receives at step 3: one signer, the main address. */
function orderText(document: string): string {
  return JSON.stringify({
    v: SIGN_ORDER_VERSION,
    alg: SIGN_ALGORITHM,
    format: SIGN_FORMAT,
    signers: [{ kind: 'main' }],
    document,
  });
}

/** A signature under a document, in the form the service keeps and hands
 *  to whoever wants to check it. */
export interface DocumentSignature {
  /** The site the signature was given to: `site` of the service. */
  site: string;
  /** The sk1… address of the signer. */
  address: string;
  /** The request the signature was given in: the sid of `init`. */
  sid: string;
  /** The document text exactly as it was signed. */
  document: string;
  /** Ed25519 public key of the signer: base64url without padding, or 32 bytes. */
  publicKey: string | Uint8Array;
  /** The signature: base64url without padding, or 64 bytes. */
  signature: string | Uint8Array;
}

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

function bytes(value: string | Uint8Array): Uint8Array | undefined {
  if (typeof value !== 'string') return value;
  return BASE64URL_RE.test(value) ? Uint8Array.from(Buffer.from(value, 'base64url')) : undefined;
}

/**
 * Checks a signature under a document: Ed25519 (RFC 8032, strict) over
 * `"secret-keeper/sign/v1" \n site \n address \n sid \n document`. Anyone
 * who has the six values can repeat the check; a damaged key or signature
 * is `false`, never an exception. So is a line feed in the site, the
 * address or the sid: the document comes last and may hold line feeds, the
 * values before it may not, or the same bytes would read as another
 * request and another document.
 *
 * What `true` proves: the holder of `publicKey` signed this document for
 * this site and named `address` as their own. That the key belongs to the
 * address is known to the service that ran the exchange (the reply came in
 * an envelope from that address); the address is an encryption key and
 * cannot confirm a signing key by itself.
 */
export function verifyDocumentSignature(signed: DocumentSignature): boolean {
  const publicKey = bytes(signed.publicKey);
  const signature = bytes(signed.signature);
  if (!publicKey || !signature) return false;
  return verifyBytes({ site: signed.site, address: signed.address, sid: signed.sid, document: signed.document, publicKey, signature });
}

/**
 * `new`: waiting for the app. `challenged`: the app made the request and
 * got the code. `delivered`: the document went to the app, the person is
 * reading it. `signed`: the signature is checked and accepted.
 * `cancelled`: the person refused in the app. `rejected`: the app's reply
 * held no valid signature. `declined`: the page closed the request before
 * a signature arrived.
 */
export type SignState = 'new' | 'challenged' | 'delivered' | 'signed' | 'cancelled' | 'rejected' | 'declined';

export interface SignPending extends SidEntry {
  /** The page session that opened the request: only it sees the outcome. */
  owner: string;
  createdAt: number;
  expiresAt: number;
  state: SignState;
  /** The document text: what the app signs. */
  document: string;
  /** The only address that may sign; without it whoever opens the link. */
  address?: string;
  /** The browser that opened the request (challenge v2). */
  ctx?: RequestContext;
  /** The service's lines about the request (challenge v2), before the context. */
  items?: ContextItem[];
  sender?: string;
  code?: string;
  codeAttempts: number;
  /** A signature that stands has arrived and `onSigned` is running: until
   *  it returns, nothing else changes the request. */
  signing?: boolean;
  /** The signer's key and signature, base64url (state signed). */
  publicKey?: string;
  signature?: string;
}

export type SignStore = SidStore<SignPending>;

/** A checked signature with the request it closes (`sid`). */
export interface SignedDocument extends DocumentSignature {
  /** The page session that opened the request. */
  owner: string;
  publicKey: string;
  signature: string;
}

export interface SkSignOptions extends ServiceOptions {
  /** Server identity: the same one as for sign-in. */
  identity: IdentityKeys;
  /** Request store; process memory by default. */
  store?: SignStore;
  /** Request lifetime, ms; restarts with every step of the exchange. */
  ttlMs?: number;
  /** How long the person may read the document before signing, ms. */
  readTtlMs?: number;
  /**
   * The signature is checked: the place to store it with your own data
   * (the site, the address, the sid, the document text, the key and the
   * signature are all a later check needs). Called before the app gets its
   * answer: a `LoginError` thrown here goes to the app as the refusal,
   * anything else fails the app's request, and the app then tells the
   * person that the outcome is unknown; in both cases the request stays
   * open. Runs once at a time per request: a second copy of the app's
   * envelope that arrives meanwhile is refused, on several replicas too,
   * and so are a cancel and a `decline`. After it returns the request is
   * signed and it is not called for this `sid` again.
   */
  onSigned?: (signed: SignedDocument) => void | Promise<void>;
  /**
   * A request moved to a new state: the moment to signal the page over
   * your own channel instead of waiting for its next poll. The event
   * carries neither the document nor the code: the page calls `poll` with
   * its session. Called after the change is stored; a rejection is ignored.
   */
  onState?: (event: SignStateEvent) => void | Promise<void>;
  /** Context lines for challenge v2; by default IP, browser and OS, plus "Location" with `geo`. */
  describe?: Describe;
  geo?: GeoLookup;
  /** Text overrides (refusals, context labels). */
  messages?: Partial<Record<Lang, Partial<Messages>>>;
  now?: () => number;
}

export interface SignStateEvent {
  sid: string;
  state: SignState;
  /** The page session that opened the request. */
  owner: string;
}

export interface SignInitOptions {
  /**
   * Bind the request to an address: only this Secret Keeper profile gets
   * the document and signs it. Use the address the person signed in with.
   * Without it anyone who opens the link reads the document and may sign
   * it with a key of their own: you learn who signed from the address.
   */
  address?: string;
  /** The service's lines about the request, ready to show: the app puts
   *  them on its screen as they are, before the browser context. */
  items?: readonly ContextItem[];
}

export interface SignInit {
  sid: string;
  /** The document text that will be signed. */
  document: string;
  /** The request is bound to an address. */
  bound: boolean;
  payloadUrl: string;
  schemeUrl: string;
  expiresAt: number;
  ttlMs: number;
  /** Time left by the server clock (equals `ttlMs` here). */
  expiresInMs: number;
}

export type SignReply =
  | { kind: 'challenge'; armored: string }
  /** The order for the app: HTTP 200, the armored envelope as the body. */
  | { kind: 'order'; armored: string; address: string }
  | ({ kind: 'signed' } & SignedDocument)
  | { kind: 'cancelled' };

/** `expiresInMs` comes with an open request: time left by the server clock. */
export type SignPoll =
  | { state: 'new' | 'challenged'; expiresInMs: number }
  /** The person is reading the document; `sender` is the address that took it. */
  | { state: 'delivered'; sender: string; expiresInMs: number }
  /** Everything a check needs, see `verifyDocumentSignature`. */
  | { state: 'signed'; site: string; address: string; sid: string; document: string; publicKey: string; signature: string }
  | { state: 'cancelled' | 'rejected' | 'declined' | 'expired' };

const OPEN: readonly SignState[] = ['new', 'challenged', 'delivered'];

export class SkSign {
  /** `site` or the embedded target id: what `meta.data.target` carries and
   *  what the signature is bound to. */
  readonly target: string;
  readonly site: string | undefined;
  readonly ttlMs: number;
  readonly readTtlMs: number;
  private readonly service: Service;
  readonly messages: Record<Lang, Messages>;
  private readonly identity: IdentityKeys;
  private readonly store: SignStore;
  private readonly describe: Describe;
  private readonly onSigned: SkSignOptions['onSigned'];
  private readonly onState: SkSignOptions['onState'];
  private readonly now: () => number;

  constructor(options: SkSignOptions) {
    this.onSigned = options.onSigned;
    this.onState = options.onState;
    this.identity = options.identity;
    this.service = resolveService(options);
    this.target = this.service.id;
    this.site = this.service.site;
    this.ttlMs = options.ttlMs ?? DEFAULT_SID_TTL_MS;
    this.readTtlMs = options.readTtlMs ?? DEFAULT_SIGN_READ_TTL_MS;
    this.now = options.now ?? Date.now;
    this.store = options.store ?? new MemorySidStore<SignPending>(this.now);
    this.messages = mergeMessages(options.messages);
    this.describe = options.describe ?? ((ctx, lang) => describeContext(ctx, lang, this.messages, options.geo));
  }

  get serverAddress(): string {
    return this.identity.address;
  }

  /**
   * Step 1: a new request to sign `document` for the session `owner`;
   * `ctx` is the browser that opened it (challenge v2). `document` is
   * either the fields (`SignDocument`) or the ready text, when the service
   * keeps the exact bytes itself. The document is checked by the rules of
   * the app: `SignDocumentError` says what is wrong with it.
   */
  async init(document: SignDocument | string, owner: string, ctx?: RequestContext, options: SignInitOptions = {}): Promise<SignInit> {
    const text = typeof document === 'string' ? document : signDocumentText(document);
    if (typeof document === 'string') checkSignDocument(text);
    const sid = randomBytes(24).toString('base64url');
    const createdAt = this.now();
    const expiresAt = createdAt + this.ttlMs;
    const entry: SignPending = {
      sid,
      rev: 0,
      owner,
      createdAt,
      expiresAt,
      state: 'new',
      document: text,
      ...(options.address ? { address: options.address } : {}),
      ctx,
      ...(options.items?.length ? { items: [...options.items] } : {}),
      codeAttempts: 0,
    };
    await this.store.set(entry, this.lifetime(entry));
    const query = this.service.query(sid, this.identity.address);
    return {
      sid,
      document: text,
      bound: !!options.address,
      payloadUrl: `${SK_SIGN_URL}?${query}`,
      schemeUrl: `${SK_SIGN_SCHEME_URL}?${query}`,
      expiresAt,
      ttlMs: this.ttlMs,
      expiresInMs: this.ttlMs,
    };
  }

  /** Steps 2-5: an envelope from the app (request, claim, the signature or cancel). */
  async handleEnvelope(body: string, lang: Lang = 'en'): Promise<SignReply> {
    let armored: string;
    try {
      armored = extractArmor(body);
    } catch {
      throw new LoginError(400, 'bad-envelope', 'body is not a Secret Keeper envelope');
    }
    let content: { text: string; meta?: string };
    try {
      content = decryptEnvelope({ recipient: this.identity, armored });
    } catch {
      throw new LoginError(400, 'bad-envelope', 'envelope is not addressed to this server or is damaged');
    }
    const sender = senderAddressFromArmor(armored);
    const meta = this.parseMeta(content.meta);
    const texts = this.messages[lang];
    const ownRequest = (entry: SignPending, ...states: SignState[]) => {
      // The page closed the request while this app had it: the app tells
      // the person so instead of "refresh the QR".
      if (entry.state === 'declined' && entry.sender === sender) throw new LoginError(403, 'declined', texts.signDeclined);
      if (!states.includes(entry.state) || entry.sender !== sender || entry.signing) {
        throw new LoginError(409, 'in-progress', 'no such step is waiting for this sender');
      }
    };

    switch (meta.type) {
      case 'sk-sign-request':
        return this.change(meta.sid, (entry) => {
          if (entry.state !== 'new') throw new LoginError(409, 'in-progress', 'this sign request is already in progress');
          // A bound request: a stranger's scan does not take it, the right
          // app can still come.
          if (entry.address && entry.address !== sender) throw new LoginError(403, 'access-denied', texts.signOtherProfile);
          entry.state = 'challenged';
          entry.sender = sender;
          entry.code = generateCode();
          this.restart(entry, this.ttlMs);
          const { plaintext, challenge: cv } = challengePlaintext(entry.code, entry.ctx, lang, meta.challenge, this.describe, entry.items);
          const challenge = this.envelope(sender, plaintext, signMeta(this.target, 'sk-sign-challenge', entry.sid, { challenge: cv }));
          return { write: 'set', done: () => ({ kind: 'challenge', armored: challenge }) };
        });

      case 'sk-sign-claim':
        return this.change<SignReply>(meta.sid, (entry) => {
          ownRequest(entry, 'challenged');
          if (!codeMatches(entry.code, meta.code ?? '')) return wrongCode(entry);
          const order = this.envelope(sender, orderText(entry.document), signMeta(this.target, 'sk-sign-order', entry.sid));
          entry.state = 'delivered';
          entry.code = undefined;
          // The person reads the document now: more time than for a step.
          this.restart(entry, this.readTtlMs);
          return { write: 'set', done: () => ({ kind: 'order', armored: order, address: sender }) };
        });

      case 'sk-sign': {
        // The request is taken first (`signing`, written under the revision
        // that was read), the service stores the signature second, the
        // request becomes signed third: of two copies of the envelope only
        // one gets past the first write, so `onSigned` runs once.
        const signed = await this.change<SignedDocument>(meta.sid, (entry) => {
          ownRequest(entry, 'delivered');
          const given = this.signatureOf(content.text, sender, entry);
          if (!given) {
            entry.state = 'rejected';
            return {
              write: 'set',
              done: () => {
                throw new LoginError(400, 'bad-signature', texts.signRejected);
              },
            };
          }
          entry.signing = true;
          const signed: SignedDocument = {
            sid: entry.sid,
            owner: entry.owner,
            site: this.target,
            address: sender,
            document: entry.document,
            ...given,
          };
          return { write: 'set', done: () => signed };
        });
        try {
          await this.onSigned?.(signed);
        } catch (error) {
          // The service did not take the signature: the request is open
          // again, as before the envelope. The service's error is what the
          // app must hear, whatever happens to this write.
          await this.settle(meta.sid, (entry) => {
            entry.signing = undefined;
          }).catch(() => {});
          throw error;
        }
        await this.settle(meta.sid, (entry) => {
          entry.state = 'signed';
          entry.signing = undefined;
          entry.publicKey = signed.publicKey;
          entry.signature = signed.signature;
        });
        return { kind: 'signed', ...signed };
      }

      case 'sk-sign-cancel':
        return this.change(meta.sid, (entry) => {
          ownRequest(entry, 'challenged', 'delivered');
          entry.state = 'cancelled';
          entry.code = undefined;
          return { write: 'set', done: () => ({ kind: 'cancelled' }) };
        });

      default:
        throw new LoginError(400, 'bad-meta', `unexpected envelope type: ${meta.type}`);
    }
  }

  /**
   * The page closed the request (the person closed the popup or pressed
   * "Cancel" there): it is over, and an app that has the document open
   * gets the refusal `declined` instead of an accepted signature. Only the
   * session that opened the request, only before a signature that stands
   * has arrived: after that the request is signed (or `onSigned` is
   * running) and the refusal here is 409.
   */
  async decline(sid: string, owner: string): Promise<void> {
    await this.change(sid, (entry) => {
      if (entry.owner !== owner) throw new LoginError(404, 'sid-expired', 'sign request expired');
      if (!OPEN.includes(entry.state) || entry.signing) throw new LoginError(409, 'in-progress', 'nothing to decline for this request');
      entry.state = 'declined';
      entry.code = undefined;
      return { write: 'set', done: () => undefined };
    });
  }

  /**
   * Poll from the page. Only the session that opened the request sees it;
   * to another one it looks expired. A signed request carries everything a
   * check of the signature needs.
   */
  async poll(sid: string, owner: string): Promise<SignPoll> {
    const entry = await this.store.get(sid);
    if (!entry || entry.owner !== owner) return { state: 'expired' };
    const open = OPEN.includes(entry.state);
    if (open && entry.expiresAt < this.now()) return { state: 'expired' };
    const expiresInMs = entry.expiresAt - this.now();
    switch (entry.state) {
      case 'new':
      case 'challenged':
        return { state: entry.state, expiresInMs };
      case 'delivered':
        return { state: 'delivered', sender: entry.sender!, expiresInMs };
      case 'signed':
        return {
          state: 'signed',
          site: this.target,
          address: entry.sender!,
          sid: entry.sid,
          document: entry.document,
          publicKey: entry.publicKey!,
          signature: entry.signature!,
        };
      default:
        return { state: entry.state };
    }
  }

  /**
   * The signature from the app's reply, or `undefined` when there is none
   * that stands: the reply must hold exactly one entry, for the address
   * that sent the envelope, with a signature over the document of the
   * request, for this site and this request.
   */
  private signatureOf(text: string, sender: string, request: SignPending): { publicKey: string; signature: string } | undefined {
    let reply: unknown;
    try {
      reply = JSON.parse(text);
    } catch {
      return undefined;
    }
    if (!isObject(reply) || reply.v !== SIGN_ORDER_VERSION) return undefined;
    const list = reply.signatures;
    if (!Array.isArray(list) || list.length !== 1) return undefined;
    const entry: unknown = list[0];
    if (!isObject(entry)) return undefined;
    const { address, publicKey, signature } = entry;
    if (address !== sender || typeof publicKey !== 'string' || typeof signature !== 'string') return undefined;
    const ok = verifyDocumentSignature({ site: this.target, address: sender, sid: request.sid, document: request.document, publicKey, signature });
    return ok ? { publicKey, signature } : undefined;
  }

  private envelope(recipientAddress: string, plaintext: string, meta: string): string {
    return encryptEnvelope({ sender: this.identity, recipientAddress, plaintext, meta, sentAtMs: this.now() });
  }

  /** Every step of the exchange gives the person more time. */
  private restart(entry: SignPending, ttlMs: number): void {
    entry.expiresAt = this.now() + ttlMs;
  }

  /** One change of a live request, see `changeEntry`; a new state is reported to `onState`. */
  private change<T>(
    sid: string,
    step: (entry: SignPending) => Change<T> | Promise<Change<T>>,
    load: () => Promise<SignPending> = () => this.live(sid),
  ): Promise<T> {
    let before: SignState | undefined;
    return changeEntry(
      this.store,
      load,
      (entry) => this.lifetime(entry),
      (entry) => {
        before = entry.state;
        return step(entry);
      },
      (entry) => (entry.state === before ? undefined : reportState(this.onState, { sid, state: entry.state, owner: entry.owner })),
    );
  }

  /**
   * The write after `onSigned`: the request was taken by this very
   * envelope, so its deadline is not asked again (the service may have
   * stored the signature a moment past it).
   */
  private settle(sid: string, apply: (entry: SignPending) => void): Promise<void> {
    return this.change(
      sid,
      (entry) => {
        apply(entry);
        return { write: 'set', done: () => undefined };
      },
      async () => {
        const entry = await this.store.get(sid);
        if (!entry) throw new Error(`sk-login: sign request ${sid} is gone from the store`);
        return entry;
      },
    );
  }

  private async live(sid: string): Promise<SignPending> {
    const entry = await this.store.get(sid);
    if (!entry || entry.expiresAt < this.now()) {
      throw new LoginError(404, 'sid-expired', 'sign request expired, refresh the QR code');
    }
    return entry;
  }

  /** A settled request waits for the page one more TTL. */
  private lifetime(entry: SignPending): number {
    return Math.max(0, entry.expiresAt + this.ttlMs - this.now());
  }

  private parseMeta(raw: string | undefined): SignMeta {
    if (!raw) throw new LoginError(400, 'bad-meta', 'envelope has no meta');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new LoginError(400, 'bad-meta', 'envelope meta is not JSON');
    }
    const meta = parsed as { type?: unknown; data?: { target?: unknown; v?: unknown; sid?: unknown; code?: unknown; challenge?: unknown } };
    if (typeof meta?.type !== 'string' || typeof meta.data?.sid !== 'string') {
      throw new LoginError(400, 'bad-meta', 'envelope meta lacks type or sid');
    }
    if (!this.service.accepts(meta.data.target) || Number(meta.data.v) !== SK_LOGIN_VERSION) {
      throw new LoginError(400, 'bad-meta', 'envelope is meant for another service or protocol version');
    }
    return {
      type: meta.type,
      sid: meta.data.sid,
      code: typeof meta.data.code === 'string' ? meta.data.code : undefined,
      challenge: challengeVersion(meta.data.challenge),
    };
  }
}

interface SignMeta {
  type: string;
  sid: string;
  code?: string;
  /** Challenge version the app understands (no field means 1). */
  challenge: number;
}

/** What a sign envelope carries in meta besides the sid. */
export interface SignMetaExtra {
  /** The code from the challenge (sk-sign-claim). */
  code?: string;
  /** Challenge version (the app's request says which one it understands). */
  challenge?: number;
}

/** meta of sign envelopes: as loginMeta, plus what the step adds. */
export function signMeta(target: string, type: string, sid: string, extra: SignMetaExtra = {}): string {
  const data: Record<string, unknown> = { target, v: SK_LOGIN_VERSION, sid };
  if (extra.code !== undefined) data.code = extra.code;
  if (extra.challenge !== undefined && extra.challenge > CHALLENGE_V1) data.challenge = extra.challenge;
  return JSON.stringify({ type, data });
}
