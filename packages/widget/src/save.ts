// The "Save to Secret Keeper" popup (protocol § 4.8, a draft): the site
// hands records to the person and the app stores them in the vault. A
// request via POST save/init, a QR and an app button, status polling.
//
// Two ways, chosen by the server when it opens the request:
// - the request is bound to the address the person signed in with: the
//   popup only waits, the app gets the records at once;
// - no such address: after the scan the popup shows the code the app shows
//   too, with "Hand over" and "Decline". The person compares the codes:
//   whoever scans the QR first makes the request, so the code is what ties
//   the app in the person's hand to this page.
//
//   const save = mountSkSave({ apiBase: '/api/sk', onSaved: ({ saved }) => toast(saved) });
//   button.addEventListener('click', () => save.open({ sample: 'gift-card' }));
//
// The records never pass through the page: the widget gets only the state.
// `transport` replaces the built-in fetch calls, its `subscribe` replaces
// polling with a push channel.

import {
  DONE_ICON,
  type Lang,
  type QrInit,
  type SheetOptions,
  type SheetTexts,
  type Subscribe,
  createSheet,
  esc,
  infoViewHtml,
  plainFetchOpts,
  sheetTexts,
  waitingHtml,
} from './sheet.js';
import { SkUnauthorizedError } from './request.js';

export interface SaveTexts extends SheetTexts {
  title: string;
  /** The app button under the QR. */
  send: string;
  waiting: string;
  /** Above the code: what the person compares and why. */
  codeLead: string;
  approve: string;
  decline: string;
  /** The records are in the app, the person is looking at them there. */
  delivered: string;
  saved: string;
  done: string;
  /** The time ran out after the records went to the app: the outcome is unknown. */
  unconfirmed: string;
}

export const saveTexts: Record<Lang, SaveTexts> = {
  ru: {
    ...sheetTexts.ru,
    title: 'Сохранить в Сейф',
    send: 'Сохраните в приложении',
    waiting: 'Ожидание подтверждения в Secret Keeper…',
    codeLead: 'Secret Keeper показывает код. Передавайте данные, только если на его экране тот же код:',
    approve: 'Передать',
    decline: 'Отказать',
    delivered: 'Данные в Secret Keeper. Подтвердите сохранение в приложении.',
    saved: 'Сохранено в Сейфе Secret Keeper.',
    done: 'Готово',
    cancelled: 'Вы отказались от сохранения в Secret Keeper.',
    timeout: 'Время ожидания истекло: данные не переданы. Попробуйте ещё раз.',
    unconfirmed: 'Данные переданы в Secret Keeper, но приложение не сообщило, сохранены ли они. Проверьте Сейф.',
  },
  en: {
    ...sheetTexts.en,
    title: 'Save to the vault',
    send: 'Save in the app',
    waiting: 'Waiting for confirmation in Secret Keeper…',
    codeLead: 'Secret Keeper shows a code. Hand the data over only if its screen shows the same code:',
    approve: 'Hand over',
    decline: 'Decline',
    delivered: 'The data is in Secret Keeper. Confirm saving in the app.',
    saved: 'Saved to the Secret Keeper vault.',
    done: 'Done',
    cancelled: 'You declined saving in Secret Keeper.',
    timeout: 'Time ran out: the data was not handed over. Try again.',
    unconfirmed: 'The data went to Secret Keeper, but the app did not report whether it was saved. Check the vault.',
  },
};

/** The module's `POST save/init` response. */
export interface SaveInitResponse extends QrInit {
  /** How many records the server is about to hand over. */
  count: number;
  /** The request is bound to the person's address: no code on the page. */
  bound: boolean;
  payloadUrl: string;
}

/** The module's `GET save/status` response. */
export type SaveStatusResponse =
  | { state: 'new' | 'challenged' | 'approved'; expiresInMs?: number }
  | { state: 'waiting'; code: string; sender: string; expiresInMs?: number }
  | { state: 'delivered'; sender: string }
  | { state: 'saved'; sender: string; saved: number }
  | { state: 'cancelled' | 'declined' | 'expired' };

export interface SkSaved {
  /** How many records of the packet are in the vault now (those already there count too). */
  saved: number;
  /** sk1… address of the app that took the records. */
  sender: string;
}

/**
 * How the widget talks to the server. The default one calls the module's
 * routes under `apiBase`. A rejected promise from `init` is shown as
 * "could not reach the site"; from `status` it is ignored and the next
 * poll retries; from `approve` the buttons come back. `SkUnauthorizedError`
 * from `init` or `status` ends the request.
 */
export interface SkSaveTransport {
  /** A new save request; `payload` is what the page passed to `open` (which records the person asked for). */
  init(payload?: unknown): Promise<SaveInitResponse>;
  status(sid: string): Promise<SaveStatusResponse>;
  /** "Hand over": the app's next claim gets the records. */
  approve(sid: string): Promise<void>;
  /** "Decline", or the popup closed before the records went out. */
  decline(sid: string): Promise<void>;
  /** A push channel instead of polling; neither the records nor the code travel over it. See `Subscribe`. */
  subscribe?: Subscribe;
}

/** The module's routes under `apiBase` (`save/init`, `save/status`, `save/approve`, `save/decline`). */
export function httpSaveTransport(apiBase: string, fetchOpts: (init?: RequestInit) => RequestInit = plainFetchOpts): SkSaveTransport {
  const api = apiBase.replace(/\/$/, '');
  const post = (route: string, body: unknown) =>
    fetch(`${api}/${route}`, fetchOpts({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}) }));
  const answer = async (route: string, sid: string) => {
    const r = await post(route, { sid });
    if (!r.ok) throw new Error(String(r.status));
  };
  return {
    async init(payload) {
      const r = await post('save/init', payload);
      if (r.status === 401) throw new SkUnauthorizedError();
      if (!r.ok) throw new Error(String(r.status));
      return (await r.json()) as SaveInitResponse;
    },
    async status(sid) {
      const r = await fetch(`${api}/save/status?sid=${encodeURIComponent(sid)}`, fetchOpts());
      if (r.status === 401) throw new SkUnauthorizedError();
      return (await r.json()) as SaveStatusResponse;
    },
    approve: (sid) => answer('save/approve', sid),
    decline: (sid) => answer('save/decline', sid),
  };
}

export interface SkSaveWidgetOptions extends SheetOptions {
  texts?: Partial<SaveTexts>;
  /** Own server calls instead of the module's routes under `apiBase`. */
  transport?: SkSaveTransport;
  /** The app reported that the records are in the vault; the popup shows "Saved" with "Done". */
  onSaved?: (saved: SkSaved) => void;
  /** The person pressed "Decline" on the page; the popup is already closed. */
  onDeclined?: () => void;
  /** The page session is gone (`save/init` or `save/status` answered 401). Defaults to a reload. */
  onUnauthorized?: () => void;
}

export interface SkSaveWidget {
  /** Open the popup; `payload` goes to the server's `save/init` (which records the person asked for). */
  open(payload?: unknown): void;
  /** As the close button: a request that has not handed the records over yet is declined on the server. */
  close(): void;
  destroy(): void;
  /** The dialog, or the inline root when `container` is set. */
  readonly element: HTMLElement;
}

export function mountSkSave(options: SkSaveWidgetOptions = {}): SkSaveWidget {
  const t: SaveTexts = { ...saveTexts[options.lang ?? 'ru'], ...options.texts };
  const sheet = createSheet({
    options,
    texts: t,
    title: t.title,
    action: t.send,
    challenged: (logo) => waitingHtml(logo, t.waiting),
    extraViews: (logo) =>
      `<section data-view="confirm" class="skl-hidden">
        <p class="skl-secondary skl-lead">${esc(t.codeLead)}</p>
        <p class="skl-save-code" data-r="save-code" aria-live="polite"></p>
        <div class="skl-actions">
          <button class="skl-btn neutral" type="button" data-r="decline">${esc(t.decline)}</button>
          <button class="skl-btn" type="button" data-r="approve">${esc(t.approve)}</button>
        </div>
      </section>` +
      `<section data-view="delivered" class="skl-hidden">${waitingHtml(logo, t.delivered)}</section>` +
      infoViewHtml('saved', DONE_ICON, t.saved, t.done, undefined, 'saved-done') +
      infoViewHtml('unconfirmed', DONE_ICON, t.unconfirmed, t.close),
    infoViews: ['saved', 'unconfirmed'],
    timeoutViews: { confirm: 'timeout', delivered: 'unconfirmed' },
  });
  const transport = options.transport ?? httpSaveTransport(sheet.api, sheet.fetchOpts);
  const code = sheet.el('save-code');
  const approveButton = sheet.el<HTMLButtonElement>('approve');
  const declineButton = sheet.el<HTMLButtonElement>('decline');

  let payload: unknown;
  /** The request the server may still be told to decline; empty once the records went out or it ended. */
  let sid = '';
  let generation = 0;

  const answering = (on: boolean) => {
    approveButton.disabled = on;
    declineButton.disabled = on;
  };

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
        case 'saved':
          sid = '';
          sheet.stop();
          sheet.reopen('saved');
          options.onSaved?.({ saved: poll.saved, sender: poll.sender });
          return;
        case 'cancelled':
          sid = '';
          sheet.stop();
          sheet.reopen('cancelled');
          options.onCancelled?.();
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
        case 'waiting':
          if (sheet.current() !== 'confirm') {
            code.textContent = poll.code;
            answering(false);
          }
          step('confirm');
          break;
        case 'delivered':
          // The records are out: nothing to decline any more.
          step('delivered');
          break;
        case 'challenged':
        case 'approved':
          step('challenged');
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
        // The popup closed while the request was being opened: do not leave the records waiting.
        void transport.decline(init.sid).catch(() => {});
        return;
      }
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

  approveButton.addEventListener('click', async () => {
    const mine = generation;
    answering(true);
    try {
      await transport.approve(sid);
      if (mine !== generation) return;
      step('challenged');
    } catch {
      // The request may have ended meanwhile (a cancel in the app, the
      // deadline): the status says which; a network error brings the buttons back.
      if (mine !== generation) return;
      answering(false);
    }
    void tick();
  });

  declineButton.addEventListener('click', () => {
    // close() declines on the server (onBeforeClose below).
    const open = sid !== '';
    sheet.close();
    if (open) options.onDeclined?.();
  });

  // The person closed the popup: a request whose records have not gone out
  // is declined, so an app that scanned meanwhile gets a refusal instead of
  // the records. The popup does not wait for the answer.
  sheet.onBeforeClose(() => {
    generation++;
    if (sid && sheet.current() !== 'delivered') void transport.decline(sid).catch(() => {});
    sid = '';
  });
  sheet.el('saved-done').addEventListener('click', () => sheet.done());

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
