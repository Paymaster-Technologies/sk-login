// The "Fill from Secret Keeper" popup (data request, protocol § 4.6): a
// request via POST request/init for a record kind, a QR and an app button,
// status polling, waiting for the record, cancel and timeout as an info
// sheet. When the record arrives, `onFilled` gets the values and the popup
// closes: the page fills its own fields.
//
//   const fill = mountSkRequest({ apiBase: '/api/sk', onFilled: ({ values }) => form.fill(values) });
//   button.addEventListener('click', () => fill.open('card-details'));
//   // only some fields of the kind: fill.open('personal-data', { fields: ['name', 'email'] })
//   // a record this site gave to the vault comes back (the service's own type):
//   //   fill.open('shop.example:gift-card') and `onFilled` also gets `record`
//
// Beyond the module's routes: `transport` replaces the built-in fetch calls
// (a service with its own routes and response formats), and its `subscribe`
// replaces polling with a push channel (SSE, a websocket).

import {
  type Lang,
  type QrInit,
  type SheetOptions,
  type SheetTexts,
  type Subscribe,
  createSheet,
  esc,
  plainFetchOpts,
  sheetTexts,
  waitingHtml,
} from './sheet.js';

export interface RequestTexts extends SheetTexts {
  title: string;
  /** For someone who sees Secret Keeper for the first time: what it is and
   *  what happens now, in one sentence. Shown until the first scan from this browser. */
  intro: string;
  introLink: string;
  send: string;
  waiting: string;
}

export const requestTexts: Record<Lang, RequestTexts> = {
  ru: {
    ...sheetTexts.ru,
    title: 'Заполнить форму',
    intro:
      'Secret Keeper - зашифрованный сейф для паролей, карт и документов на ваших устройствах. Подтвердите запрос в приложении: поля заполнятся сами. ',
    introLink: 'Подробнее',
    send: 'Отправьте из приложения',
    waiting: 'Ожидание подтверждения в Secret Keeper…',
    timeout: 'Время ожидания истекло: запись из Secret Keeper не пришла. Попробуйте ещё раз.',
  },
  en: {
    ...sheetTexts.en,
    title: 'Fill the form',
    intro:
      'Secret Keeper is an encrypted vault for passwords, cards and documents on your own devices. Confirm the request in the app: the fields fill in on their own. ',
    introLink: 'Learn more',
    send: 'Send from the app',
    waiting: 'Waiting for confirmation in Secret Keeper…',
    timeout: 'Time ran out: no record came from Secret Keeper. Try again.',
  },
};

/** The module's `POST request/init` response. */
export interface RequestInitResponse extends QrInit {
  kind: string;
  /** The request set: the keys the app may send. */
  fields: string[];
  payloadUrl: string;
}

export interface SkRequestOpenOptions {
  /** Ask only for these keys of the kind dictionary; the whole dictionary
   *  without it. For the service's own type: the `key` names of the record
   *  fields wanted; the whole record without it. */
  fields?: readonly string[];
}

/** A field of a record the app sent back (the service's own type). */
export interface SkRecordField {
  /** Name of the field for a program, as the service gave it; absent for a field given without one. */
  key?: string;
  /** Caption for the person, as the service gave it. */
  name: string;
  value: string;
  /** `secret` or `multiline`; absent for plain text. */
  type?: string;
}

/** A record the service gave to the vault and got back, in the form it gave it in. */
export interface SkRecord {
  type: string;
  typeName: string;
  /** The record name in the vault: the person may have changed it. */
  title?: string;
  description?: string;
  fields: SkRecordField[];
}

export interface SkFilled {
  kind: string;
  /** Field values by key. For the service's own type: the values of the
   *  record fields that have a `key`. */
  values: Record<string, string>;
  /** The service's own type: the record as it came back, with the captions. */
  record?: SkRecord;
  /** sk1… address of the app that sent the record. */
  sender: string;
  filledAt: number;
  /** Test mode: the values are partly masked by the app, not real data. */
  masked?: boolean;
}

/** The module's `GET request/status` response. */
export type RequestStatusResponse =
  | { state: 'new' | 'challenged'; expiresInMs?: number }
  | { state: 'cancelled' | 'expired' }
  | { state: 'filled'; values: Record<string, string>; record?: SkRecord; sender: string; filledAt: number; masked?: boolean };

/** A transport throws it when the page session is gone (the module answers
 *  401): the popup closes and `onUnauthorized` is called. */
export class SkUnauthorizedError extends Error {
  constructor() {
    super('unauthorized');
    this.name = 'SkUnauthorizedError';
  }
}

/**
 * How the widget talks to the server. The default one calls the module's
 * routes under `apiBase`; a service with its own routes and response
 * formats supplies its own. A rejected promise from `init` is shown as
 * "could not reach the site"; from `status` it is ignored and the next
 * poll retries. `SkUnauthorizedError` from either ends the request.
 */
export interface SkRequestTransport {
  /** A new data request for a record kind, for the whole kind or for some of its fields. */
  init(kind: string, fields?: readonly string[]): Promise<RequestInitResponse>;
  /** The state of the request; `filled` carries the values, once, to the session that opened it. */
  status(sid: string): Promise<RequestStatusResponse>;
  /** A push channel (SSE, a websocket) instead of polling: `status` is then
   *  asked on its signals. The values never travel over it. See `Subscribe`. */
  subscribe?: Subscribe;
}

/** The module's routes under `apiBase` (`request/init`, `request/status`); the widget's default transport.
 *  `fetchOpts` adds to every call (a CSRF header, `credentials`); same-origin without it. */
export function httpRequestTransport(apiBase: string, fetchOpts: (init?: RequestInit) => RequestInit = plainFetchOpts): SkRequestTransport {
  const api = apiBase.replace(/\/$/, '');
  return {
    async init(kind, fields) {
      const r = await fetch(
        `${api}/request/init`,
        fetchOpts({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ kind, fields }) }),
      );
      if (r.status === 401) throw new SkUnauthorizedError();
      if (!r.ok) throw new Error(String(r.status));
      return (await r.json()) as RequestInitResponse;
    },
    async status(sid) {
      const r = await fetch(`${api}/request/status?sid=${encodeURIComponent(sid)}`, fetchOpts());
      if (r.status === 401) throw new SkUnauthorizedError();
      return (await r.json()) as RequestStatusResponse;
    },
  };
}

export interface SkRequestWidgetOptions extends SheetOptions {
  texts?: Partial<RequestTexts>;
  /** Own server calls instead of the module's routes under `apiBase`. */
  transport?: SkRequestTransport;
  /** The record arrived; the popup is already closed. */
  onFilled: (filled: SkFilled) => void;
  /** The page session is gone (`request/init` or `request/status` answered 401). Defaults to a reload. */
  onUnauthorized?: () => void;
}

export interface SkRequestWidget {
  /** Open the popup for a record kind (`login-password`, `card-details`,
   *  `personal-data`), for the whole kind or for some of its fields. */
  open(kind: string, request?: SkRequestOpenOptions): void;
  close(): void;
  destroy(): void;
  /** The dialog, or the inline root when `container` is set. */
  readonly element: HTMLElement;
}

/** The intro is shown until the first scan from this browser: a scan proves
 *  the person has the app, however the request ends. */
const INTRO_DONE = 'sk-intro-done';
const introDone = () => {
  try {
    return localStorage.getItem(INTRO_DONE) === '1';
  } catch {
    return false;
  }
};
const markIntroDone = () => {
  try {
    localStorage.setItem(INTRO_DONE, '1');
  } catch {
    // Private mode without storage: the text is shown once more.
  }
};

export function mountSkRequest(options: SkRequestWidgetOptions): SkRequestWidget {
  const t: RequestTexts = { ...requestTexts[options.lang ?? 'ru'], ...options.texts };
  const skSite = options.skSiteUrl ?? 'https://secretkeeper.net';
  const sheet = createSheet({
    options,
    texts: t,
    title: t.title,
    action: t.send,
    intro: `<p class="skl-intro" data-r="intro">${esc(t.intro)}<a href="${esc(skSite)}" target="_blank" rel="noopener">${esc(t.introLink)}</a></p>`,
    // The app scanned: confirmation happens there. No manual code in sk-data, only waiting.
    challenged: (logo) => waitingHtml(logo, t.waiting),
  });
  const intro = sheet.el('intro');
  const transport = options.transport ?? httpRequestTransport(sheet.api, sheet.fetchOpts);

  let kind = '';
  let fields: readonly string[] | undefined;
  let sid = '';
  let generation = 0;

  const unauthorized = () => {
    sheet.stop();
    sheet.close();
    if (options.onUnauthorized) options.onUnauthorized();
    else window.location.reload();
  };

  // The record arrived: hand it to the page, the popup closes.
  const fill = (filled: Omit<SkFilled, 'kind'>) => {
    sheet.stop();
    sheet.done();
    // A confirmation between two polls skips the `challenged` state.
    markIntroDone();
    const { values, record, sender, filledAt, masked } = filled;
    options.onFilled({ kind, values, ...(record ? { record } : {}), sender, filledAt, ...(masked ? { masked: true } : {}) });
  };

  const cancelled = () => {
    sheet.stop();
    sheet.reopen('cancelled');
    options.onCancelled?.();
  };

  const tick = async () => {
    const mine = generation;
    try {
      const poll = await transport.status(sid);
      // While we waited the request may have ended (close, a new request): the answer is about the past.
      if (!sheet.watching() || mine !== generation) return;
      if (poll.state === 'filled') return fill(poll);
      if (poll.state === 'expired') return sheet.expire();
      if (poll.state === 'cancelled') return cancelled();
      // The app scanned: the server restarted the TTL.
      if (poll.state === 'challenged' && sheet.current() !== 'challenged') {
        sheet.renew();
        markIntroDone();
        sheet.show('challenged');
      }
      if ('expiresInMs' in poll && typeof poll.expiresInMs === 'number') sheet.sync(poll.expiresInMs);
    } catch (e) {
      if (e instanceof SkUnauthorizedError && sheet.watching() && mine === generation) return unauthorized();
      // The network blinked: the next tick will retry.
    }
  };

  // A new request for the current kind and fields: sid and QR from the server, then the status is followed.
  const start = async () => {
    sheet.stop();
    const mine = ++generation;
    intro.classList.toggle('skl-hidden', introDone());
    sheet.loading();
    try {
      const init = await transport.init(kind, fields);
      if (mine !== generation || !sheet.isOpen()) return;
      sid = init.sid;
      sheet.showQr(init);
      sheet.watch(sid, tick, transport.subscribe);
    } catch (e) {
      if (mine !== generation || !sheet.isOpen()) return;
      if (e instanceof SkUnauthorizedError) return unauthorized();
      sheet.expire('offline');
    }
  };
  sheet.onRefresh(start);

  return {
    open(next: string, request: SkRequestOpenOptions = {}) {
      if (sheet.isOpen()) return;
      kind = next;
      fields = request.fields;
      sheet.open();
    },
    close: sheet.close,
    destroy() {
      // A late `init` answer must not start polling for a removed sheet.
      generation++;
      sheet.destroy();
    },
    element: sheet.root,
  };
}
