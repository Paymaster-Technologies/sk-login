// The "Sign with Secret Keeper" popup (protocol § 4.9, a draft): the site
// gives a document, the app shows all of it to the person and returns a
// signature made with the key of the person's address. A request via POST
// sign/init, a QR and an app button, status polling.
//
//   const sign = mountSkSign({
//     apiBase: '/api/sk',
//     onSigned: ({ address, signature }) => show(address, signature),
//   });
//   button.addEventListener('click', () => sign.open({ order: 17 }));
//
// The page does not take part in the signature: the document goes to the
// app from the server, the signature comes back to the server, which checks
// it and stores it. The widget gets the state and, once signed, what a
// later check needs. Closing the popup before the signature arrives
// declines the request on the server: a person who has the document open
// in the app then gets a refusal instead of signing for a page nobody
// looks at. `transport` replaces the built-in fetch calls, its `subscribe`
// replaces polling with a push channel.

import {
  DONE_ICON,
  ERROR_ICON,
  type Lang,
  type QrInit,
  type SheetOptions,
  type SheetTexts,
  type Subscribe,
  createSheet,
  infoViewHtml,
  plainFetchOpts,
  sheetTexts,
  waitingHtml,
} from './sheet.js';
import { SkUnauthorizedError } from './request.js';

export interface SignTexts extends SheetTexts {
  title: string;
  /** The app button under the QR. */
  send: string;
  /** The app made the request and is taking the document. */
  waiting: string;
  /** The document is in the app, the person is reading it there. */
  delivered: string;
  signed: string;
  done: string;
  /** The app's reply held no signature that stands over the document. */
  rejected: string;
}

export const signTexts: Record<Lang, SignTexts> = {
  ru: {
    ...sheetTexts.ru,
    title: 'Подписать документ',
    send: 'Подпишите в приложении',
    waiting: 'Secret Keeper получает документ…',
    delivered: 'Документ в Secret Keeper. Прочитайте его и подпишите в приложении.',
    signed: 'Документ подписан.',
    done: 'Готово',
    rejected: 'Подпись не прошла проверку: документ не подписан. Попробуйте ещё раз.',
    cancelled: 'Вы отказались подписывать документ в Secret Keeper.',
    timeout: 'Время ожидания истекло: документ не подписан. Попробуйте ещё раз.',
  },
  en: {
    ...sheetTexts.en,
    title: 'Sign a document',
    send: 'Sign with the app',
    waiting: 'Secret Keeper is taking the document…',
    delivered: 'The document is in Secret Keeper. Read it and sign it in the app.',
    signed: 'The document is signed.',
    done: 'Done',
    rejected: 'The signature did not pass the check: the document is not signed. Try again.',
    cancelled: 'You declined to sign the document in Secret Keeper.',
    timeout: 'Time ran out: the document is not signed. Try again.',
  },
};

/** The module's `POST sign/init` response. */
export interface SignInitResponse extends QrInit {
  /** The document text that will be signed. */
  document: string;
  /** The request is bound to the person's address: only that profile signs. */
  bound: boolean;
  payloadUrl: string;
}

/** A signature under a document: the six values a check needs
 *  (`verifyDocumentSignature` of the core package). */
export interface SkSigned {
  /** The site the signature was given to. */
  site: string;
  /** sk1… address of the signer. */
  address: string;
  /** The request the signature was given in. */
  sid: string;
  /** The document text exactly as it was signed. */
  document: string;
  /** Ed25519 public key of the signer, base64url. */
  publicKey: string;
  /** The signature, base64url. */
  signature: string;
}

/** The module's `GET sign/status` response. */
export type SignStatusResponse =
  | { state: 'new' | 'challenged'; expiresInMs?: number }
  | { state: 'delivered'; sender: string; expiresInMs?: number }
  | ({ state: 'signed' } & SkSigned)
  | { state: 'cancelled' | 'rejected' | 'declined' | 'expired' };

/**
 * How the widget talks to the server. The default one calls the module's
 * routes under `apiBase`. A rejected promise from `init` is shown as
 * "could not reach the site"; from `status` it is ignored and the next
 * poll retries; from `decline` it is ignored (the popup is already
 * closed). `SkUnauthorizedError` from `init` or `status` ends the request.
 */
export interface SkSignTransport {
  /** A new sign request; `payload` is what the page passed to `open` (which document the person asked for). */
  init(payload?: unknown): Promise<SignInitResponse>;
  status(sid: string): Promise<SignStatusResponse>;
  /** The popup closed before the signature arrived: the request is over, the app gets a refusal. */
  decline(sid: string): Promise<void>;
  /** A push channel instead of polling; neither the document nor the code travel over it. See `Subscribe`. */
  subscribe?: Subscribe;
}

/** The module's routes under `apiBase` (`sign/init`, `sign/status`, `sign/decline`). */
export function httpSignTransport(apiBase: string, fetchOpts: (init?: RequestInit) => RequestInit = plainFetchOpts): SkSignTransport {
  const api = apiBase.replace(/\/$/, '');
  const post = (route: string, body: unknown) =>
    fetch(`${api}/${route}`, fetchOpts({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}) }));
  return {
    async init(payload) {
      const r = await post('sign/init', payload);
      if (r.status === 401) throw new SkUnauthorizedError();
      if (!r.ok) throw new Error(String(r.status));
      return (await r.json()) as SignInitResponse;
    },
    async status(sid) {
      const r = await fetch(`${api}/sign/status?sid=${encodeURIComponent(sid)}`, fetchOpts());
      if (r.status === 401) throw new SkUnauthorizedError();
      return (await r.json()) as SignStatusResponse;
    },
    async decline(sid) {
      const r = await post('sign/decline', { sid });
      if (!r.ok) throw new Error(String(r.status));
    },
  };
}

export interface SkSignWidgetOptions extends SheetOptions {
  texts?: Partial<SignTexts>;
  /** Own server calls instead of the module's routes under `apiBase`. */
  transport?: SkSignTransport;
  /** The request is open: the document text the app is about to show, to show it on the page too. */
  onDocument?: (document: string) => void;
  /** The server checked the signature; the popup shows "Signed" with "Done". */
  onSigned?: (signed: SkSigned) => void;
  /** The app's reply held no signature that stands; the popup says so. */
  onRejected?: () => void;
  /** The page session is gone (`sign/init` or `sign/status` answered 401). Defaults to a reload. */
  onUnauthorized?: () => void;
}

export interface SkSignWidget {
  /** Open the popup; `payload` goes to the server's `sign/init` (which document the person asked for). */
  open(payload?: unknown): void;
  /** As the close button: a request that has no signature yet is declined on the server. */
  close(): void;
  destroy(): void;
  /** The dialog, or the inline root when `container` is set. */
  readonly element: HTMLElement;
}

export function mountSkSign(options: SkSignWidgetOptions = {}): SkSignWidget {
  const t: SignTexts = { ...signTexts[options.lang ?? 'ru'], ...options.texts };
  const sheet = createSheet({
    options,
    texts: t,
    title: t.title,
    action: t.send,
    challenged: (logo) => waitingHtml(logo, t.waiting),
    extraViews: (logo) =>
      `<section data-view="delivered" class="skl-hidden">${waitingHtml(logo, t.delivered)}</section>` +
      infoViewHtml('signed', DONE_ICON, t.signed, t.done, undefined, 'signed-done') +
      infoViewHtml('rejected', ERROR_ICON, t.rejected, t.close),
    infoViews: ['signed', 'rejected'],
    timeoutViews: { delivered: 'timeout' },
  });
  const transport = options.transport ?? httpSignTransport(sheet.api, sheet.fetchOpts);

  let payload: unknown;
  /** The request the server may still be told to decline; empty once it ended. */
  let sid = '';
  let generation = 0;

  const unauthorized = () => {
    sid = '';
    sheet.stop();
    sheet.close();
    if (options.onUnauthorized) options.onUnauthorized();
    else window.location.reload();
  };

  // A step of the exchange: the server restarted the TTL, the view follows.
  const step = (view: string) => {
    if (sheet.current() === view) return;
    sheet.renew();
    sheet.show(view);
  };

  const tick = async () => {
    const mine = generation;
    try {
      const poll = await transport.status(sid);
      // While we waited the request may have ended (close, a new request): the answer is about the past.
      if (!sheet.watching() || mine !== generation) return;
      switch (poll.state) {
        case 'signed': {
          sid = '';
          sheet.stop();
          sheet.reopen('signed');
          const { state: _state, ...signed } = poll;
          options.onSigned?.(signed);
          return;
        }
        case 'cancelled':
          sid = '';
          sheet.stop();
          sheet.reopen('cancelled');
          options.onCancelled?.();
          return;
        case 'rejected':
          sid = '';
          sheet.stop();
          sheet.reopen('rejected');
          options.onRejected?.();
          return;
        case 'declined':
          // Declined from another tab of the same session.
          sid = '';
          sheet.stop();
          sheet.close();
          return;
        case 'expired':
          sid = '';
          return sheet.expire();
        case 'delivered':
        case 'challenged':
          step(poll.state);
          break;
      }
      if ('expiresInMs' in poll && typeof poll.expiresInMs === 'number') sheet.sync(poll.expiresInMs);
    } catch (e) {
      if (e instanceof SkUnauthorizedError && sheet.watching() && mine === generation) return unauthorized();
      // The network blinked: the next tick will retry.
    }
  };

  // A new request for the current payload: sid and QR from the server, then the status is followed.
  const start = async () => {
    sheet.stop();
    const mine = ++generation;
    sid = '';
    sheet.loading();
    try {
      const init = await transport.init(payload);
      if (mine !== generation || !sheet.isOpen()) {
        // The popup closed while the request was being opened: do not leave the document waiting for a signature.
        void transport.decline(init.sid).catch(() => {});
        return;
      }
      sid = init.sid;
      options.onDocument?.(init.document);
      sheet.showQr(init);
      sheet.watch(sid, tick, transport.subscribe);
    } catch (e) {
      if (mine !== generation || !sheet.isOpen()) return;
      if (e instanceof SkUnauthorizedError) return unauthorized();
      sheet.expire('offline');
    }
  };
  sheet.onRefresh(start);
  // The person closed the popup: a request without a signature is declined,
  // so an app that has the document open gets a refusal instead of signing
  // for a page nobody looks at. The popup does not wait for the answer; a
  // signature that reached the server first stands (the decline is refused).
  sheet.onBeforeClose(() => {
    generation++;
    if (sid) void transport.decline(sid).catch(() => {});
    sid = '';
  });
  sheet.el('signed-done').addEventListener('click', () => sheet.done());

  return {
    open(next?: unknown) {
      if (sheet.isOpen()) return;
      payload = next;
      sheet.open();
    },
    close: sheet.close,
    destroy() {
      generation++;
      sheet.destroy();
    },
    element: sheet.root,
  };
}
