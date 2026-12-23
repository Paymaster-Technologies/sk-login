import type {
  AccessDecider,
  ContextItem,
  DataRequestStore,
  DataStateEvent,
  Describe,
  GeoLookup,
  IdentityKeys,
  Kind,
  Lang,
  LoginStateEvent,
  Messages,
  PendingStore,
  SaveRecord,
  SaveStateEvent,
  SaveStore,
  SignDocument,
  SignStateEvent,
  SignStore,
  SignedDocument,
} from '@paymastech/sk-login-core';

/** Provider token with the module options (for forRootAsync and your own providers). */
export const SK_LOGIN_OPTIONS = Symbol('SK_LOGIN_OPTIONS');

/** Platform HTTP objects (Express or Fastify) as Nest sees them. */
export interface HttpPair {
  req: any;
  res: any;
}

/**
 * What the service does when the browser learns about admission (status
 * with `authenticated` or a manual code): set a cookie via `res`, issue a
 * token, etc. The returned object is merged into the JSON reply to the
 * browser (e.g. `{ token }`); the widget passes it to `onSuccess`.
 */
export type OnAuthenticated<User> = (
  user: User,
  http: HttpPair,
) => void | Record<string, unknown> | Promise<void | Record<string, unknown>>;

export interface SkLoginModuleOptions<User = unknown> {
  /** BIP-39 mnemonic of the server identity (a secret: env or vault). Or `identity`. */
  mnemonic?: string | string[];
  identity?: IdentityKeys;
  target: {
    /** The site: its host (`example.com`), optionally followed by a path
     *  when the application does not own the root of the host
     *  (`example.com/my_application`). The QR carries it with the server
     *  address, the app posts to `https://<site>/sk/login` and
     *  `https://<site>/sk/request`, so this module must answer there (the
     *  routes `sk/login` and `sk/request` are mounted at the root of the
     *  application; a global prefix or a proxy puts them under the path).
     *  The host is lower-case ASCII, no scheme or port; IDN in punycode. */
    site?: string;
    /** An embedded target id instead of `site`: an app whose URL and
     *  server address are built into Secret Keeper (e.g. `tetatet`). */
    id?: string;
    /** Other `meta.data.target` values to accept for a while: the embedded
     *  id a site had before it moved to `site` (older app builds send it). */
    legacyTargets?: string[];
    /** Public origin of a service with an embedded `id`, for `GET target`
     *  (e.g. https://api.example.com); without it, built from the request's
     *  Host and X-Forwarded-Proto. A service with `site` does not need it:
     *  its URLs follow from the site. */
    publicUrl?: string;
  };
  /** Who to let in. Called once per sign-in, after the code check. */
  access: AccessDecider<User>;
  onAuthenticated?: OnAuthenticated<User>;
  /**
   * Data requests from the vault (protocol § 4.6): routes `request/init`,
   * `request/status` and the app endpoint `sk/request`. Without this option
   * those routes answer 404 `not-configured` and `GET target` has no `requestUrl`.
   */
  dataRequest?: DataRequestOptions;
  /**
   * Saving to the vault (protocol § 4.8, a draft): routes `save/init`,
   * `save/status`, `save/approve`, `save/decline` and the app endpoint
   * `sk/save`. Without this option those routes answer 404 `not-configured`.
   */
  save?: SaveOptions;
  /**
   * Signing a document (protocol § 4.9, a draft): routes `sign/init`,
   * `sign/status`, `sign/decline` and the app endpoint `sk/sign`. Without this option those
   * routes answer 404 `not-configured`.
   */
  sign?: SignOptions;
  /** Request store; process memory by default (a single replica). Several
   *  replicas need a shared one: `RedisSidStore` of @paymastech/sk-login-redis. */
  store?: PendingStore<User>;
  /**
   * A sign-in request moved to a new state (`challenged`, `authenticated`,
   * `denied`, `cancelled`): the moment to signal the page over your own
   * channel (SSE, a websocket, a bus between replicas) instead of waiting
   * for its next poll. The event has the sid and the state, no user and no
   * session: the page still calls `status` to pick the outcome up. Called
   * after the change is stored; what it throws is ignored.
   */
  onState?: (event: LoginStateEvent) => void | Promise<void>;
  ttlMs?: number;
  describe?: Describe;
  geo?: GeoLookup;
  messages?: Partial<Record<Lang, Partial<Messages>>>;
  /**
   * How many of your own proxies stand in front of the application, for the
   * browser IP in the request context: `true` (the default) is one, the IP
   * is the last X-Forwarded-For entry; `2` for a balancer and an ingress
   * behind it, the IP is the second entry from the end; `false` ignores the
   * header and takes the connection address.
   */
  trustProxy?: boolean | number;
  /** Return the QR as SVG from `init` (for the widget). Defaults to true. */
  qr?: boolean;
  /** Envelope body limit; real envelopes are hundreds of bytes. */
  maxBodyBytes?: number;
}

export interface DataRequestOptions {
  /**
   * Who owns a request: a key of the page session (e.g. `ownerKey(token)`
   * from core over the session cookie). Only this owner receives the
   * values on `request/status`. `undefined` means no session: 401.
   */
  owner: (http: HttpPair) => string | undefined | Promise<string | undefined>;
  /**
   * Lines about the request for the app's consent screen: what the data is
   * for (the shop, the amount, the order). Taken from your own session
   * data, never from the request body: the app shows them as they are,
   * after the service name and before the browser context. Localize them
   * yourself. No option or an empty list: the browser context only.
   */
  items?: (http: HttpPair, kind: Kind | string) => readonly ContextItem[] | undefined | Promise<readonly ContextItem[] | undefined>;
  /** Request store; process memory by default. Several replicas need a
   *  shared one: `RedisSidStore` of @paymastech/sk-login-redis. */
  store?: DataRequestStore;
  /**
   * A data request moved to a new state (`challenged`, `filled`,
   * `cancelled`): the moment to signal the page over your own channel. The
   * event has the sid, the state and the owner key (to address the signal),
   * never the values: the page gets them from `request/status` with its
   * session, so only the owner does. Called after the change is stored;
   * what it throws is ignored.
   */
  onState?: (event: DataStateEvent) => void | Promise<void>;
  ttlMs?: number;
  /**
   * Test mode, for a staging environment: the QR carries `mode=test` and the
   * app sends the values partly masked, so real records do not reach the
   * stand; `request/status` then answers with `masked: true`. Off by default.
   */
  testMode?: boolean;
  /** Body limit of the `data` route; a vault record is a few kilobytes. Defaults to 64 KiB. */
  maxBodyBytes?: number;
}

/** What a page hands to the person: the answer of `SaveOptions.offer`. */
export interface SaveOffer {
  records: readonly SaveRecord[];
  /**
   * The Secret Keeper address the person signed in with: only this profile
   * gets the records, and it gets them without a confirmation on the page.
   * Without it the page shows a code with "Hand over" and "Decline".
   */
  address?: string;
  /** Lines about the request for the app's screen, before the browser context. */
  items?: readonly ContextItem[];
}

export interface SaveOptions {
  /**
   * Who owns a request: a key of the page session (e.g. `ownerKey(token)`
   * from core over the session cookie). Only this owner sees the request
   * and confirms it. `undefined` means no session: 401.
   */
  owner: (http: HttpPair) => string | undefined | Promise<string | undefined>;
  /**
   * What to hand over, for `save/init`: the records come from your own
   * data for this session, `payload` (the JSON body of the page's call)
   * only says which of them the person asked for. `undefined` means there
   * is nothing to hand over: 404 `nothing-to-save`. A service that starts
   * the request from its own controller calls `SkLoginService.initSave`
   * and does not need this option.
   */
  offer?: (http: HttpPair, payload: unknown) => SaveOffer | undefined | Promise<SaveOffer | undefined>;
  /** Request store; process memory by default. Several replicas need a
   *  shared one: `RedisSidStore` of @paymastech/sk-login-redis. The
   *  records live in it until the app takes them. */
  store?: SaveStore;
  /**
   * A save request moved to a new state: the moment to signal the page
   * over your own channel. The event has the sid, the state and the owner
   * key, never the records or the code. Called after the change is
   * stored; what it throws is ignored.
   */
  onState?: (event: SaveStateEvent) => void | Promise<void>;
  ttlMs?: number;
  /** Body limit of the `sk/save` route; the app's envelopes carry no data. Defaults to 16 KiB. */
  maxBodyBytes?: number;
}

/** What a page gives to sign: the answer of `SignOptions.offer`. */
export interface SignOffer {
  /** The fields of the document, or its ready text when the service keeps
   *  the exact bytes itself. */
  document: SignDocument | string;
  /**
   * The Secret Keeper address the person signed in with: only this profile
   * gets the document and signs it. Without it anyone who opens the link
   * reads the document and may sign it with a key of their own.
   */
  address?: string;
  /** Lines about the request for the app's screen, before the browser context. */
  items?: readonly ContextItem[];
}

export interface SignOptions {
  /**
   * Who owns a request: a key of the page session (e.g. `ownerKey(token)`
   * from core over the session cookie). Only this owner sees the request
   * and its outcome. `undefined` means no session: 401.
   */
  owner: (http: HttpPair) => string | undefined | Promise<string | undefined>;
  /**
   * What to sign, for `sign/init`: the document comes from your own data
   * for this session, `payload` (the JSON body of the page's call) only
   * says which one the person asked for. `undefined` means there is
   * nothing to sign: 404 `nothing-to-sign`. A service that starts the
   * request from its own controller calls `SkLoginService.initSign` and
   * does not need this option.
   */
  offer?: (http: HttpPair, payload: unknown) => SignOffer | undefined | Promise<SignOffer | undefined>;
  /**
   * The signature is checked: store it with your own data (the site, the
   * address, the sid, the document text, the key and the signature are
   * all a later check needs). Called before the app gets its answer: a
   * `LoginError` thrown here goes to the app as the refusal, anything else
   * answers the app with 500, and the app then tells the person that the
   * outcome is unknown; in both cases the request stays open. Runs once
   * at a time per request, on several replicas too, and never again for a
   * `sid` once it has returned.
   */
  onSigned?: (signed: SignedDocument) => void | Promise<void>;
  /** Request store; process memory by default. Several replicas need a
   *  shared one: `RedisSidStore` of @paymastech/sk-login-redis. */
  store?: SignStore;
  /**
   * A sign request moved to a new state: the moment to signal the page
   * over your own channel. The event has the sid, the state and the owner
   * key, never the document or the code. Called after the change is
   * stored; what it throws is ignored.
   */
  onState?: (event: SignStateEvent) => void | Promise<void>;
  ttlMs?: number;
  /** How long the person may read the document before signing, ms. Defaults to five minutes. */
  readTtlMs?: number;
  /** Body limit of the `sk/sign` route; the app's envelopes carry a
   *  signature, not the document. Defaults to 16 KiB. */
  maxBodyBytes?: number;
}

export interface SkLoginModuleAsyncOptions<User = unknown> {
  imports?: any[];
  inject?: any[];
  useFactory: (...args: any[]) => SkLoginModuleOptions<User> | Promise<SkLoginModuleOptions<User>>;
  /** The route prefix is known before the factory runs (the controller is declared statically). */
  routePrefix?: string;
}

export const DEFAULT_ROUTE_PREFIX = 'api/sk';
/** The app's endpoints, derived from the site by convention (protocol § 4.5-4.9). */
export const SK_LOGIN_ENDPOINT = 'sk/login';
export const SK_REQUEST_ENDPOINT = 'sk/request';
/** Saving to the vault (protocol § 4.8, a draft). */
export const SK_SAVE_ENDPOINT = 'sk/save';
/** Signing a document (protocol § 4.9, a draft). */
export const SK_SIGN_ENDPOINT = 'sk/sign';
export const DEFAULT_MAX_BODY = 16 * 1024;
export const DEFAULT_DATA_MAX_BODY = 64 * 1024;
