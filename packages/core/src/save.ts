// Saving to the Secret Keeper vault, server side (secret_keeper:
// docs/protocol.md § 4.8, a draft section). The mirror of a data request:
// the service hands records to the person (a password it has just issued,
// recovery codes, a gift card) and the app stores them in the vault. The
// records travel in an envelope addressed to the app, never in a link.
//
// Steps:
//   1. A page with a session calls init(records, owner, ctx, options): a
//      one-time sid and the payload
//      `https://secretkeeper.net/save?v=1&sid=…&site=<site>&address=<sk1…>`
//      (a QR for another device, `sk://save?…` for the same one); the app
//      derives the endpoint `https://<site>/sk/save` from the site. The
//      packet is checked right here (`checkSavePacket`): a packet the app
//      would refuse never gets a sid.
//   2. The app POSTs an sk-save-request envelope (empty text, meta.data
//      {target, v, sid, challenge}). The decrypt authenticates the
//      address. The reply is an sk-save-challenge envelope with a one-time
//      code and the browser context, as in sign-in.
//   3. The app POSTs an sk-save-claim envelope with the code in
//      meta.data.code. Who gets the packet depends on how the request was
//      opened:
//      - bound to an address (`options.address`: the person is signed in
//        through Secret Keeper): any other address is refused at step 2
//        with `access-denied`, the right one gets the packet at once;
//      - with a confirmation on the page: the reply is 202 with an empty
//        body, the page shows the same code and the buttons "Hand over"
//        and "Decline" (`approve` / `decline`); the app repeats the same
//        claim until it gets the packet or a refusal.
//      The packet goes out once, in an sk-save envelope (text is the
//      packet JSON), and is wiped from the store with that reply.
//   4. The app shows the records and asks the person. The outcome comes
//      in an sk-save-done envelope (meta.data.saved: how many records of
//      the packet are in the vault now) or an sk-save-cancel envelope; the
//      server accepts either only from the address that made the request.
//
// The packet lives only in the store until it is handed over: never log
// it and never persist it elsewhere.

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
import { type Lang, type Messages, mergeMessages } from './i18n.js';
import { DEFAULT_SID_TTL_MS, LoginError, codeMatches, generateCode, reportState, wrongCode } from './login.js';
import { SK_LOGIN_VERSION, type Service, type ServiceOptions, resolveService } from './payload.js';
import { type Change, MemorySidStore, type SidEntry, type SidStore, changeEntry } from './store.js';

/** Secret Keeper dispatcher page for saving: universal link. */
export const SK_SAVE_URL = 'https://secretkeeper.net/save';
/** Custom app scheme for the button on the same device. */
export const SK_SAVE_SCHEME_URL = 'sk://save';

/** Packet format version (protocol § 4.8). */
export const SAVE_PACKET_VERSION = 1;

/** Packet limits. String lengths are in UTF-16 code units (`length`), the
 *  packet size is in UTF-8 bytes. */
export const SAVE_LIMITS = {
  records: 20,
  fields: 30,
  type: 100,
  title: 100,
  typeName: 100,
  fieldKey: 60,
  fieldName: 60,
  description: 500,
  value: 4000,
  packetBytes: 64 * 1024,
} as const;

/** How the app shows a field: plain text, a masked secret, or a block of
 *  several lines. No kind means `text`; a kind the app does not know is
 *  shown as a secret. */
export type SaveFieldKind = 'text' | 'secret' | 'multiline';

export interface SaveField {
  /** Name of the field for a program: latin letters, digits, `.`, `-`,
   *  `_`; unique in the record. For a known type it selects the dictionary
   *  field (`password`, `secret`); any other field becomes a custom one. */
  key?: string;
  /** Caption for the person, in the language of the page. */
  name: string;
  value: string;
  type?: SaveFieldKind;
  /** `true`: a value the person takes out of the record to paste
   *  elsewhere (a card number, a user name). The app puts a copy icon at
   *  such a field, as it does at a secret; a `secret` field does not need
   *  the mark. A hint for display only: any value can be copied, and the
   *  mark does not come back with the record on a data request. */
  copy?: boolean;
}

export interface SaveRecord {
  /**
   * A known type (`login-password`, `totp`, `text-note`, `links`): the app
   * stores a record of its own kind. Or the service's own type
   * `<host>:<name>` (`shop.example:gift-card`): the app stores it in the
   * general form and shows it by the captions.
   */
  type: string;
  /** The type for the person ("Gift card"), in the language of the page. */
  typeName: string;
  /** Record name; without it the record is named `typeName`. */
  title?: string;
  /** What the record is and how to use it, for the person. */
  description?: string;
  fields: SaveField[];
}

/** Why a packet was refused: the codes of the protocol vectors. */
export type SavePacketErrorCode = 'bad-version' | 'bad-packet' | 'foreign-site';

/** A packet the app would refuse; `message` says what is wrong, for the
 *  developer of the service. */
export class SavePacketError extends Error {
  constructor(
    public readonly code: SavePacketErrorCode,
    message: string,
  ) {
    super(`sk-login: save packet refused (${code}): ${message}`);
    this.name = 'SavePacketError';
  }
}

const TYPE_RE = /^[a-z0-9][a-z0-9._:-]*$/;
const KEY_RE = /^[A-Za-z0-9._-]+$/;
// The `site` of a password: an optional http(s) scheme, a host of latin
// letters, digits, hyphens and dots, an optional port and path. A regular
// expression and not a URL parser on purpose: the app, this library and
// the browser that later opens the address must read the same host
// (`https://evil.example\@shop.example` goes to evil.example in a browser).
const PASSWORD_SITE_RE =
  /^(?:https?:\/\/)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::[0-9]{1,5})?(?:[/?#]\S*)?$/i;
const TOTP_SECRET_RE = /^[A-Z2-7]+$/;
const TOTP_ALGORITHMS = new Set(['', 'SHA1', 'SHA256', 'SHA512']);
const TOTP_DIGITS_RE = /^[678]$/;
const TOTP_PERIOD_RE = /^[1-9][0-9]{0,3}$/;
// A line of a link list: `- [title](url)` or a bare `- url`; the marker is
// optional (the list format of the vault record, protocol § 6.1).
const LINK_LINE_RE = /^\s*(?:[-*+]\s+)?\[([^\]]*)\]\(\s*(\S+?)\s*\)\s*$/;
const BARE_LINE_RE = /^\s*(?:[-*+]\s+)?(\S+)\s*$/;
const HTTP_URL_RE = /^https?:\/\/[^\s/?#]+/i;

const KNOWN_DICTIONARIES: Record<string, readonly string[]> = {
  'login-password': ['site', 'login', 'password'],
  totp: ['secret', 'issuer', 'account', 'algorithm', 'digits', 'period'],
  'text-note': ['text'],
  links: ['items'],
};

/** The types the app stores as records of its own kind. */
export const SAVE_KNOWN_TYPES = Object.keys(KNOWN_DICTIONARIES);

/** The service's own type `<host>:<name>` (`shop.example:gift-card`): a
 *  type by the rules of the packet with a colon in it. The app stores such
 *  a record in the general form, and the service can ask for it back with
 *  a data request (protocol § 4.6). */
export function isOwnType(value: unknown): value is string {
  return typeof value === 'string' && value.includes(':') && value.length <= SAVE_LIMITS.type && TYPE_RE.test(value);
}

/** A field name for a program by the rules of the packet (`key`). */
export function isFieldKey(value: unknown): value is string {
  return typeof value === 'string' && value.length <= SAVE_LIMITS.fieldKey && KEY_RE.test(value);
}

/** The host of the sending site: `site` without the path, lower-cased. */
function senderHost(site: string): string {
  return site.split('/')[0].toLowerCase();
}

/** A line for the person: runs of whitespace become one space, the edges
 *  are cut. */
function line(raw: unknown, max: number, what: string, bad: Refusal): string {
  if (typeof raw !== 'string') throw bad(`${what} must be a string`);
  const value = raw.replace(/\s+/g, ' ').replace(/^ | $/g, '');
  if (value.length > max) throw bad(`${what} is longer than ${max}`);
  return value;
}

/** The refusal for a rule that is broken: what to throw with `message`. */
type Refusal = (message: string) => Error;

function bad(message: string): SavePacketError {
  return new SavePacketError('bad-packet', message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Checks a packet by the rules of the app (protocol § 4.8): the shape, the
 * limits and the conditions of the known types. `text` is the packet JSON,
 * `site` is the site of the service (the sender). Throws `SavePacketError`;
 * the app refuses such a packet as a whole. The same vectors check this
 * function and the app (secret_keeper: tools/test_vectors, section `save`).
 */
export function checkSavePacket(text: string, site: string): void {
  if (Buffer.byteLength(text, 'utf8') > SAVE_LIMITS.packetBytes) throw bad(`the packet is larger than ${SAVE_LIMITS.packetBytes} bytes`);
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    throw bad('the packet is not JSON');
  }
  if (!isObject(root)) throw bad('the packet is not an object');
  if (root.v !== SAVE_PACKET_VERSION) throw new SavePacketError('bad-version', `v must be ${SAVE_PACKET_VERSION}`);
  const records = root.records;
  if (!Array.isArray(records) || records.length === 0 || records.length > SAVE_LIMITS.records) {
    throw bad(`records must be a list of 1 to ${SAVE_LIMITS.records} records`);
  }
  records.forEach((record, i) => checkRecord(record, site, `records[${i}]`));
}

/** A field that passed the shape check. Not a part of the public API. */
export interface CheckedField {
  key?: string;
  value: string;
}

/**
 * The shape and the limits of one record, whatever its type: the part of
 * the rules a record of a packet shares with a document to sign (protocol
 * § 4.9). `bad` makes the refusal. Not a part of the public API.
 */
export function checkRecordShape(raw: unknown, at: string, bad: Refusal): { type: string; fields: CheckedField[] } {
  if (!isObject(raw)) throw bad(`${at} is not an object`);
  const type = raw.type;
  if (typeof type !== 'string' || type.length > SAVE_LIMITS.type || !TYPE_RE.test(type)) {
    throw bad(`${at}.type must be lower-case latin letters, digits and . - _ : (at most ${SAVE_LIMITS.type}), starting with a letter or a digit`);
  }
  if (line(raw.typeName, SAVE_LIMITS.typeName, `${at}.typeName`, bad) === '') throw bad(`${at}.typeName is empty`);
  if (raw.title != null) line(raw.title, SAVE_LIMITS.title, `${at}.title`, bad);
  const description = raw.description ?? '';
  if (typeof description !== 'string' || description.length > SAVE_LIMITS.description) {
    throw bad(`${at}.description must be a string of at most ${SAVE_LIMITS.description}`);
  }
  const rawFields = raw.fields;
  if (!Array.isArray(rawFields) || rawFields.length === 0 || rawFields.length > SAVE_LIMITS.fields) {
    throw bad(`${at}.fields must be a list of 1 to ${SAVE_LIMITS.fields} fields`);
  }
  const fields: CheckedField[] = [];
  const keys = new Set<string>();
  rawFields.forEach((field, i) => {
    const checked = checkField(field, `${at}.fields[${i}]`, bad);
    if (checked.key !== undefined) {
      if (keys.has(checked.key)) throw bad(`${at}.fields: the key ${checked.key} repeats`);
      keys.add(checked.key);
    }
    fields.push(checked);
  });
  return { type, fields };
}

/**
 * The one record of a packet the app sends back on a data request for the
 * service's own type (protocol § 4.6): `text` is a packet with exactly one
 * record of the type `kind`. `keys` is the request set: with names in it
 * only the fields with these `key` names are kept, an empty set keeps
 * every field. `bad` makes the refusal: not a packet, not one record,
 * another type, nothing left of the fields. Not a part of the public API.
 */
export function returnedRecord(text: string, kind: string, keys: readonly string[], bad: Refusal): SaveRecord {
  if (Buffer.byteLength(text, 'utf8') > SAVE_LIMITS.packetBytes) throw bad('the packet is too large');
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    throw bad('the text is not JSON');
  }
  if (!isObject(root) || root.v !== SAVE_PACKET_VERSION) throw bad('the text is not a packet');
  const records = root.records;
  if (!Array.isArray(records) || records.length !== 1) throw bad('the packet must hold exactly one record');
  const raw = records[0] as Record<string, unknown>;
  const { type } = checkRecordShape(raw, 'record', bad);
  if (type !== kind) throw bad('the record is of another type');
  const fields = (raw.fields as Record<string, unknown>[])
    .filter((field) => keys.length === 0 || (typeof field.key === 'string' && keys.includes(field.key)))
    .map((field) => ({
      ...(field.key != null ? { key: field.key as string } : {}),
      name: field.name as string,
      value: field.value as string,
      ...(field.type != null ? { type: field.type as SaveFieldKind } : {}),
    }));
  if (fields.length === 0) throw bad('the record has none of the requested fields');
  return {
    type,
    typeName: raw.typeName as string,
    ...(raw.title != null ? { title: raw.title as string } : {}),
    ...(raw.description ? { description: raw.description as string } : {}),
    fields,
  };
}

function checkRecord(raw: unknown, site: string, at: string): void {
  const { type, fields } = checkRecordShape(raw, at, bad);
  const dictionary = KNOWN_DICTIONARIES[type];
  if (!dictionary) return;
  const values = new Map<string, string>();
  let custom = 0;
  for (const field of fields) {
    if (field.key !== undefined && dictionary.includes(field.key)) values.set(field.key, field.value);
    else custom += 1;
  }
  switch (type) {
    case 'login-password':
      return checkPassword(values, site, at);
    case 'totp':
      return checkTotp(values, at);
    case 'text-note':
      if (!values.has('text') || custom > 0) throw bad(`${at}: a text-note has exactly one field, key "text"`);
      return;
    case 'links':
      if (!values.has('items') || custom > 0) throw bad(`${at}: links has exactly one field, key "items"`);
      return checkLinks(values.get('items')!, at);
  }
}

function checkField(raw: unknown, at: string, bad: Refusal): CheckedField {
  if (!isObject(raw)) throw bad(`${at} is not an object`);
  const key = raw.key;
  if (key != null && (typeof key !== 'string' || key.length > SAVE_LIMITS.fieldKey || !KEY_RE.test(key))) {
    throw bad(`${at}.key must be latin letters, digits and . - _ (at most ${SAVE_LIMITS.fieldKey})`);
  }
  if (line(raw.name, SAVE_LIMITS.fieldName, `${at}.name`, bad) === '') throw bad(`${at}.name is empty`);
  const value = raw.value;
  if (typeof value !== 'string' || value === '' || value.length > SAVE_LIMITS.value) {
    throw bad(`${at}.value must be a non-empty string of at most ${SAVE_LIMITS.value}`);
  }
  if (raw.type != null && typeof raw.type !== 'string') throw bad(`${at}.type must be a string`);
  if (raw.copy != null && typeof raw.copy !== 'boolean') throw bad(`${at}.copy must be true or false`);
  return { key: key ?? undefined, value };
}

function checkPassword(values: Map<string, string>, site: string, at: string): void {
  if (!values.has('password')) throw bad(`${at}: a login-password needs the field "password"`);
  const claimed = values.get('site');
  if (claimed === undefined) return;
  const sender = senderHost(site);
  const host = PASSWORD_SITE_RE.exec(claimed)?.[1]?.toLowerCase();
  if (host === undefined || !(host === sender || host.endsWith(`.${sender}`))) {
    throw new SavePacketError('foreign-site', `${at}: "site" must be ${sender} or its subdomain (a host, optionally with http(s)://, a port and a path)`);
  }
}

/** Upper case for latin letters only. `toUpperCase` also turns "ß" into
 *  "SS", a ligature into two letters, the dotless i and the long s into
 *  "I" and "S": a secret or an algorithm with such a letter would pass as
 *  base32 or as SHA1 here, while the app reads it by its own rules and may
 *  refuse the packet. */
function asciiUpper(value: string): string {
  return value.replace(/[a-z]+/g, (letters) => letters.toUpperCase());
}

function checkTotp(values: Map<string, string>, at: string): void {
  const secret = values.get('secret');
  if (secret === undefined) throw bad(`${at}: a totp needs the field "secret"`);
  if (!TOTP_SECRET_RE.test(asciiUpper(secret).replace(/[\s=-]/g, ''))) throw bad(`${at}: "secret" is not base32`);
  const algorithm = asciiUpper((values.get('algorithm') ?? '').trim()).replace(/-/g, '');
  if (!TOTP_ALGORITHMS.has(algorithm)) throw bad(`${at}: "algorithm" must be SHA1, SHA256 or SHA512`);
  const digits = (values.get('digits') ?? '').trim();
  if (digits !== '' && !TOTP_DIGITS_RE.test(digits)) throw bad(`${at}: "digits" must be 6, 7 or 8`);
  const period = (values.get('period') ?? '').trim();
  if (period !== '' && !(TOTP_PERIOD_RE.test(period) && Number(period) <= 3600)) throw bad(`${at}: "period" must be 1 to 3600`);
}

function checkLinks(items: string, at: string): void {
  let count = 0;
  for (const raw of items.split('\n')) {
    const url = LINK_LINE_RE.exec(raw)?.[2] ?? BARE_LINE_RE.exec(raw)?.[1];
    if (url === undefined) {
      if (raw.trim() === '') continue;
      throw bad(`${at}: every line of "items" must be "- [title](url)" or "- url"`);
    }
    if (!HTTP_URL_RE.test(url)) throw bad(`${at}: every link must start with http:// or https:// and a host`);
    count += 1;
  }
  if (count === 0) throw bad(`${at}: "items" holds no links`);
}

/** The packet text for `records`, checked for the site. */
export function savePacket(records: readonly SaveRecord[], site: string): string {
  const text = JSON.stringify({ v: SAVE_PACKET_VERSION, records });
  checkSavePacket(text, site);
  return text;
}

/**
 * `new`: waiting for the app. `challenged`: the app made the request and
 * got the code. `waiting`: the app returned the code, the page must show it
 * and ask the person (only without a bound address). `approved`: the
 * person pressed "Hand over", the app's next claim gets the packet.
 * `delivered`: the packet went to the app, the person is looking at it.
 * `saved` / `cancelled`: the outcome from the app. `declined`: refused on
 * the page.
 */
export type SaveState = 'new' | 'challenged' | 'waiting' | 'approved' | 'delivered' | 'saved' | 'cancelled' | 'declined';

export interface SavePending extends SidEntry {
  /** The page session that opened the request: only it sees and confirms it. */
  owner: string;
  createdAt: number;
  expiresAt: number;
  state: SaveState;
  /** The packet JSON; wiped when it is handed over or the request is refused. */
  packet?: string;
  /** How many records the packet holds. */
  count: number;
  /** The only address that may receive the packet; without it the page confirms. */
  address?: string;
  /** The browser that opened the request (challenge v2). */
  ctx?: RequestContext;
  /** The service's lines about the request (challenge v2), before the context. */
  items?: ContextItem[];
  sender?: string;
  code?: string;
  codeAttempts: number;
  /** How many records of the packet are in the vault, as the app reported (state saved). */
  saved?: number;
}

export type SaveStore = SidStore<SavePending>;

export interface SkSaveOptions extends ServiceOptions {
  /** Server identity: the same one as for sign-in. */
  identity: IdentityKeys;
  /** Request store; process memory by default. */
  store?: SaveStore;
  /** Request lifetime, ms; restarts with every step of the exchange. */
  ttlMs?: number;
  /**
   * A request moved to a new state: the moment to signal the page over
   * your own channel instead of waiting for its next poll. The event
   * carries neither the packet nor the code: the page calls `poll` with
   * its session. Called after the change is stored; a rejection is ignored.
   */
  onState?: (event: SaveStateEvent) => void | Promise<void>;
  /** Context lines for challenge v2; by default IP, browser and OS, plus "Location" with `geo`. */
  describe?: Describe;
  geo?: GeoLookup;
  /** Text overrides (refusals, context labels). */
  messages?: Partial<Record<Lang, Partial<Messages>>>;
  now?: () => number;
}

export interface SaveStateEvent {
  sid: string;
  state: SaveState;
  /** The page session that opened the request. */
  owner: string;
}

export interface SaveInitOptions {
  /**
   * Bind the request to an address: only this Secret Keeper profile gets
   * the packet, and it gets it without a confirmation on the page. Use the
   * address the person signed in with. Without it the page must show the
   * code and ask ("Hand over" / "Decline"): whoever scans the QR first
   * makes the request, so the person has to compare the code.
   */
  address?: string;
  /** The service's lines about the request, ready to show: the app puts
   *  them on its screen as they are, before the browser context. */
  items?: readonly ContextItem[];
}

export interface SaveInit {
  sid: string;
  /** How many records the packet holds. */
  count: number;
  /** The request is bound to an address: the page shows no code. */
  bound: boolean;
  payloadUrl: string;
  schemeUrl: string;
  expiresAt: number;
  ttlMs: number;
  /** Time left by the server clock (equals `ttlMs` here). */
  expiresInMs: number;
}

export type SaveReply =
  | { kind: 'challenge'; armored: string }
  /** The claim is accepted, the page has not confirmed yet: HTTP 202, empty body. */
  | { kind: 'waiting' }
  /** The packet for the app: HTTP 200, the armored envelope as the body. */
  | { kind: 'packet'; armored: string; address: string }
  | { kind: 'saved'; address: string; saved: number }
  | { kind: 'cancelled' };

/** `expiresInMs` comes with an open request: time left by the server clock. */
export type SavePoll =
  | { state: 'new' | 'challenged' | 'approved'; expiresInMs: number }
  /** The page shows `code` and the buttons; `sender` is the address that asks. */
  | { state: 'waiting'; code: string; sender: string; expiresInMs: number }
  | { state: 'delivered'; sender: string }
  | { state: 'saved'; sender: string; saved: number }
  | { state: 'cancelled' | 'declined' | 'expired' };

const OPEN: readonly SaveState[] = ['new', 'challenged', 'waiting', 'approved'];

export class SkSave {
  /** `site` or the embedded target id: what `meta.data.target` carries. */
  readonly target: string;
  readonly site: string | undefined;
  readonly ttlMs: number;
  private readonly service: Service;
  readonly messages: Record<Lang, Messages>;
  private readonly identity: IdentityKeys;
  private readonly store: SaveStore;
  private readonly describe: Describe;
  private readonly onState: SkSaveOptions['onState'];
  private readonly now: () => number;

  constructor(options: SkSaveOptions) {
    this.onState = options.onState;
    this.identity = options.identity;
    this.service = resolveService(options);
    this.target = this.service.id;
    this.site = this.service.site;
    this.ttlMs = options.ttlMs ?? DEFAULT_SID_TTL_MS;
    this.now = options.now ?? Date.now;
    this.store = options.store ?? new MemorySidStore<SavePending>(this.now);
    this.messages = mergeMessages(options.messages);
    this.describe = options.describe ?? ((ctx, lang) => describeContext(ctx, lang, this.messages, options.geo));
  }

  get serverAddress(): string {
    return this.identity.address;
  }

  /**
   * Step 1: a new request to hand `records` to the person of the session
   * `owner`; `ctx` is the browser that opened it (challenge v2). The
   * packet is checked by the rules of the app: `SavePacketError` says what
   * is wrong with it.
   */
  async init(records: readonly SaveRecord[], owner: string, ctx?: RequestContext, options: SaveInitOptions = {}): Promise<SaveInit> {
    const packet = savePacket(records, this.target);
    const sid = randomBytes(24).toString('base64url');
    const createdAt = this.now();
    const expiresAt = createdAt + this.ttlMs;
    const entry: SavePending = {
      sid,
      rev: 0,
      owner,
      createdAt,
      expiresAt,
      state: 'new',
      packet,
      count: records.length,
      ...(options.address ? { address: options.address } : {}),
      ctx,
      ...(options.items?.length ? { items: [...options.items] } : {}),
      codeAttempts: 0,
    };
    await this.store.set(entry, this.lifetime(entry));
    const query = this.service.query(sid, this.identity.address);
    return {
      sid,
      count: records.length,
      bound: !!options.address,
      payloadUrl: `${SK_SAVE_URL}?${query}`,
      schemeUrl: `${SK_SAVE_SCHEME_URL}?${query}`,
      expiresAt,
      ttlMs: this.ttlMs,
      expiresInMs: this.ttlMs,
    };
  }

  /** Steps 2-4: an envelope from the app (request, claim, done or cancel). */
  async handleEnvelope(body: string, lang: Lang = 'en'): Promise<SaveReply> {
    let armored: string;
    try {
      armored = extractArmor(body);
    } catch {
      throw new LoginError(400, 'bad-envelope', 'body is not a Secret Keeper envelope');
    }
    let metaRaw: string | undefined;
    try {
      metaRaw = decryptEnvelope({ recipient: this.identity, armored }).meta;
    } catch {
      throw new LoginError(400, 'bad-envelope', 'envelope is not addressed to this server or is damaged');
    }
    const sender = senderAddressFromArmor(armored);
    const meta = this.parseMeta(metaRaw);
    const texts = this.messages[lang];
    const ownRequest = (entry: SavePending, ...states: SaveState[]) => {
      if (!states.includes(entry.state) || entry.sender !== sender) {
        throw new LoginError(409, 'in-progress', 'no such step is waiting for this sender');
      }
    };

    switch (meta.type) {
      case 'sk-save-request':
        return this.change(meta.sid, (entry) => {
          if (entry.state !== 'new') throw new LoginError(409, 'in-progress', 'this save request is already in progress');
          // A bound request: a stranger's scan does not take it, the right
          // app can still come.
          if (entry.address && entry.address !== sender) throw new LoginError(403, 'access-denied', texts.saveOtherProfile);
          entry.state = 'challenged';
          entry.sender = sender;
          entry.code = generateCode();
          this.restart(entry);
          const { plaintext, challenge: cv } = challengePlaintext(entry.code, entry.ctx, lang, meta.challenge, this.describe, entry.items);
          const challenge = this.envelope(sender, plaintext, saveMeta(this.target, 'sk-save-challenge', entry.sid, { challenge: cv }));
          return { write: 'set', done: () => ({ kind: 'challenge', armored: challenge }) };
        });

      case 'sk-save-claim':
        return this.change<SaveReply>(meta.sid, (entry) => {
          if (entry.state === 'declined' && entry.sender === sender) throw new LoginError(403, 'declined', texts.saveDeclined);
          ownRequest(entry, 'challenged', 'waiting', 'approved');
          // The code is checked on every claim: the repeats carry it too.
          if (!codeMatches(entry.code, meta.code ?? '')) return wrongCode(entry);
          if (!entry.address && entry.state !== 'approved') {
            // Nothing to write on a repeat: the page has not answered yet.
            if (entry.state === 'waiting') throw WAITING;
            entry.state = 'waiting';
            this.restart(entry);
            return { write: 'set', done: () => ({ kind: 'waiting' }) };
          }
          const packet = this.envelope(sender, entry.packet!, saveMeta(this.target, 'sk-save', entry.sid));
          entry.state = 'delivered';
          entry.packet = undefined;
          entry.code = undefined;
          this.restart(entry);
          return { write: 'set', done: () => ({ kind: 'packet', armored: packet, address: sender }) };
        }).catch((error) => {
          if (error === WAITING) return { kind: 'waiting' };
          throw error;
        });

      case 'sk-save-done':
        return this.change(meta.sid, (entry) => {
          ownRequest(entry, 'delivered');
          const saved = meta.saved ?? entry.count;
          entry.state = 'saved';
          entry.saved = saved;
          return { write: 'set', done: () => ({ kind: 'saved', address: sender, saved }) };
        });

      case 'sk-save-cancel':
        return this.change(meta.sid, (entry) => {
          ownRequest(entry, 'challenged', 'waiting', 'approved', 'delivered');
          entry.state = 'cancelled';
          entry.packet = undefined;
          entry.code = undefined;
          return { write: 'set', done: () => ({ kind: 'cancelled' }) };
        });

      default:
        throw new LoginError(400, 'bad-meta', `unexpected envelope type: ${meta.type}`);
    }
  }

  /** "Hand over" on the page: the app's next claim gets the packet. Only
   *  the session that opened the request, only while the code is shown. */
  async approve(sid: string, owner: string): Promise<void> {
    await this.change(sid, (entry) => {
      if (entry.owner !== owner) throw new LoginError(404, 'sid-expired', 'save request expired');
      if (entry.state !== 'waiting') throw new LoginError(409, 'in-progress', 'nothing to confirm for this request');
      entry.state = 'approved';
      this.restart(entry);
      return { write: 'set', done: () => undefined };
    });
  }

  /** "Decline" (or closing the dialog) on the page: the request is over,
   *  the packet is wiped; an app that waits gets the refusal `declined`. */
  async decline(sid: string, owner: string): Promise<void> {
    await this.change(sid, (entry) => {
      if (entry.owner !== owner) throw new LoginError(404, 'sid-expired', 'save request expired');
      if (!OPEN.includes(entry.state)) throw new LoginError(409, 'in-progress', 'nothing to decline for this request');
      entry.state = 'declined';
      entry.packet = undefined;
      entry.code = undefined;
      return { write: 'set', done: () => undefined };
    });
  }

  /**
   * Poll from the page. Only the session that opened the request sees it;
   * to another one it looks expired. In `waiting` the poll carries the
   * code to show next to the buttons and the address that asks.
   */
  async poll(sid: string, owner: string): Promise<SavePoll> {
    const entry = await this.store.get(sid);
    if (!entry || entry.owner !== owner) return { state: 'expired' };
    const open = OPEN.includes(entry.state);
    if (open && entry.expiresAt < this.now()) return { state: 'expired' };
    const expiresInMs = entry.expiresAt - this.now();
    switch (entry.state) {
      case 'new':
      case 'challenged':
      case 'approved':
        return { state: entry.state, expiresInMs };
      case 'waiting':
        return { state: 'waiting', code: entry.code!, sender: entry.sender!, expiresInMs };
      case 'delivered':
        return { state: 'delivered', sender: entry.sender! };
      case 'saved':
        return { state: 'saved', sender: entry.sender!, saved: entry.saved! };
      default:
        return { state: entry.state };
    }
  }

  private envelope(recipientAddress: string, plaintext: string, meta: string): string {
    return encryptEnvelope({ sender: this.identity, recipientAddress, plaintext, meta, sentAtMs: this.now() });
  }

  /** Every step of the exchange gives the person one more TTL. */
  private restart(entry: SavePending): void {
    entry.expiresAt = this.now() + this.ttlMs;
  }

  /** One change of a live request, see `changeEntry`; a new state is reported to `onState`. */
  private change<T>(sid: string, step: (entry: SavePending) => Change<T> | Promise<Change<T>>): Promise<T> {
    let before: SaveState | undefined;
    return changeEntry(
      this.store,
      () => this.live(sid),
      (entry) => this.lifetime(entry),
      (entry) => {
        before = entry.state;
        return step(entry);
      },
      (entry) => (entry.state === before ? undefined : reportState(this.onState, { sid, state: entry.state, owner: entry.owner })),
    );
  }

  private async live(sid: string): Promise<SavePending> {
    const entry = await this.store.get(sid);
    if (!entry || entry.expiresAt < this.now()) {
      throw new LoginError(404, 'sid-expired', 'save request expired, refresh the QR code');
    }
    return entry;
  }

  /** A settled request waits for the page one more TTL. */
  private lifetime(entry: SavePending): number {
    return Math.max(0, entry.expiresAt + this.ttlMs - this.now());
  }

  private parseMeta(raw: string | undefined): SaveMeta {
    if (!raw) throw new LoginError(400, 'bad-meta', 'envelope has no meta');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new LoginError(400, 'bad-meta', 'envelope meta is not JSON');
    }
    const meta = parsed as {
      type?: unknown;
      data?: { target?: unknown; v?: unknown; sid?: unknown; code?: unknown; challenge?: unknown; saved?: unknown };
    };
    if (typeof meta?.type !== 'string' || typeof meta.data?.sid !== 'string') {
      throw new LoginError(400, 'bad-meta', 'envelope meta lacks type or sid');
    }
    if (!this.service.accepts(meta.data.target) || Number(meta.data.v) !== SK_LOGIN_VERSION) {
      throw new LoginError(400, 'bad-meta', 'envelope is meant for another service or protocol version');
    }
    const saved = meta.data.saved;
    return {
      type: meta.type,
      sid: meta.data.sid,
      code: typeof meta.data.code === 'string' ? meta.data.code : undefined,
      challenge: challengeVersion(meta.data.challenge),
      saved: typeof saved === 'number' && Number.isInteger(saved) && saved >= 0 ? saved : undefined,
    };
  }
}

/** A repeated claim while the page has not answered: nothing to store. */
const WAITING = Symbol('waiting');

interface SaveMeta {
  type: string;
  sid: string;
  code?: string;
  /** Challenge version the app understands (no field means 1). */
  challenge: number;
  /** sk-save-done: how many records of the packet are in the vault. */
  saved?: number;
}

/** What a save envelope carries in meta besides the sid. */
export interface SaveMetaExtra {
  /** The code from the challenge (sk-save-claim). */
  code?: string;
  /** Challenge version (the app's request says which one it understands). */
  challenge?: number;
  /** How many records of the packet are in the vault (sk-save-done). */
  saved?: number;
}

/** meta of save envelopes: as loginMeta, plus what the step adds. */
export function saveMeta(target: string, type: string, sid: string, extra: SaveMetaExtra = {}): string {
  const data: Record<string, unknown> = { target, v: SK_LOGIN_VERSION, sid };
  if (extra.code !== undefined) data.code = extra.code;
  if (extra.challenge !== undefined && extra.challenge > CHALLENGE_V1) data.challenge = extra.challenge;
  if (extra.saved !== undefined) data.saved = extra.saved;
  return JSON.stringify({ type, data });
}
