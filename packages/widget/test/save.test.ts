// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type SaveInitResponse, type SkSaveTransport, mountSkSave } from '../src/save.js';

const INIT: SaveInitResponse = {
  sid: 'sid-1',
  count: 2,
  bound: false,
  payloadUrl: 'https://secretkeeper.net/save?v=1&sid=sid-1&site=demo.example&address=sk1server',
  schemeUrl: 'sk://save?v=1&sid=sid-1&site=demo.example&address=sk1server',
  ttlMs: 120_000,
  qrSvg: '<svg viewBox="0 0 1 1"></svg>',
};

/** What `save/status` answers; `new` until a test says otherwise. */
const NEW = { state: 'new', expiresInMs: 120_000 };
let status: unknown = NEW;

/** The module's routes: `save/init` answers INIT, `save/status` answers `status`, the answers of the person get 204. */
const fetchMock = vi.fn(async (url: string, _init?: RequestInit) => {
  if (url.endsWith('/save/approve') || url.endsWith('/save/decline')) return new Response(null, { status: 204 });
  const body = url.endsWith('/save/init') ? INIT : status;
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
});

/** The bodies the page posted to a route, call by call. */
const posted = (route: string) =>
  fetchMock.mock.calls.filter(([url]) => url.endsWith(route)).map(([, init]) => JSON.parse(String(init!.body)));

const view = (el: HTMLElement) => el.querySelector<HTMLElement>('[data-view]:not(.skl-hidden)')!.dataset.view;
const ref = (el: HTMLElement, name: string) => el.querySelector<HTMLElement>(`[data-r="${name}"]`)!;

beforeEach(() => {
  vi.useFakeTimers();
  status = NEW;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('bound to the address of the session', () => {
  it('passes the payload to save/init, waits and reports the outcome', async () => {
    const onSaved = vi.fn();
    const save = mountSkSave({ apiBase: '/api/sk', lang: 'en', onSaved });
    save.open({ sample: 'gift-card' });
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/init')).toEqual([{ sample: 'gift-card' }]);
    expect(view(save.element)).toBe('scan');
    expect(ref(save.element, 'open').getAttribute('href')).toBe(INIT.schemeUrl);

    status = { state: 'challenged', expiresInMs: 120_000 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('challenged');
    status = { state: 'delivered', sender: 'sk1app' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('delivered');
    status = { state: 'saved', sender: 'sk1app', saved: 2 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('saved');
    expect(onSaved).toHaveBeenCalledExactlyOnceWith({ saved: 2, sender: 'sk1app' });

    // The request is over: nothing is asked any more, "Done" closes without a decline.
    const calls = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    ref(save.element, 'saved-done').click();
    expect(fetchMock.mock.calls.length).toBe(calls);
    expect((save.element as HTMLDialogElement).open).toBe(false);
    save.destroy();
  });

  it('a cancel in the app is a final view', async () => {
    const onCancelled = vi.fn();
    const save = mountSkSave({ lang: 'en', onCancelled });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/init')).toEqual([{}]);
    status = { state: 'cancelled' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('cancelled');
    expect(onCancelled).toHaveBeenCalledTimes(1);
    save.destroy();
  });
});

describe('confirmation on the page', () => {
  const waiting = { state: 'waiting', code: '4821', sender: 'sk1app', expiresInMs: 120_000 };

  it('shows the code of the app; "Hand over" approves and goes on waiting', async () => {
    const save = mountSkSave({ lang: 'en' });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    status = waiting;
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('confirm');
    expect(ref(save.element, 'save-code').textContent).toBe('4821');

    status = { state: 'approved', expiresInMs: 120_000 };
    ref(save.element, 'approve').click();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/approve')).toEqual([{ sid: 'sid-1' }]);
    expect(view(save.element)).toBe('challenged');
    expect(posted('/save/decline')).toEqual([]);
    save.destroy();
  });

  it('"Decline" tells the server, closes the popup and the page', async () => {
    const onDeclined = vi.fn();
    const onClose = vi.fn();
    const save = mountSkSave({ lang: 'en', onDeclined, onClose });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    status = waiting;
    await vi.advanceTimersByTimeAsync(2000);
    ref(save.element, 'decline').click();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/decline')).toEqual([{ sid: 'sid-1' }]);
    expect(onDeclined).toHaveBeenCalledTimes(1);
    expect((save.element as HTMLDialogElement).open).toBe(false);
    save.destroy();
  });

  it('a failed "Hand over" brings the buttons back', async () => {
    const save = mountSkSave({ lang: 'en' });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    status = waiting;
    await vi.advanceTimersByTimeAsync(2000);
    fetchMock.mockRejectedValueOnce(new Error('offline'));
    const approve = ref(save.element, 'approve') as HTMLButtonElement;
    approve.click();
    expect(approve.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(approve.disabled).toBe(false);
    expect(view(save.element)).toBe('confirm');
    save.destroy();
  });
});

describe('closing and deadlines', () => {
  it('closing before the records went out declines the request; after that there is nothing to decline', async () => {
    const save = mountSkSave({ lang: 'en' });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    save.close();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/decline')).toEqual([{ sid: 'sid-1' }]);

    save.open();
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'delivered', sender: 'sk1app' };
    await vi.advanceTimersByTimeAsync(2000);
    save.close();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/decline')).toHaveLength(1);
    save.destroy();
  });

  it('the time ran out: before the scan the QR is refreshed, with the records in the app the outcome is unknown', async () => {
    const save = mountSkSave({ lang: 'en' });
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'expired' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(ref(save.element, 'expired').classList.contains('skl-hidden')).toBe(false);
    status = NEW;
    ref(save.element, 'refresh').click();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/save/init')).toHaveLength(2);

    status = { state: 'delivered', sender: 'sk1app' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(save.element)).toBe('delivered');
    await vi.advanceTimersByTimeAsync(125_000);
    expect(view(save.element)).toBe('unconfirmed');
    save.destroy();
  });

  it('a lost session closes the popup and tells the page', async () => {
    const onUnauthorized = vi.fn();
    const save = mountSkSave({ lang: 'en', onUnauthorized });
    fetchMock.mockResolvedValueOnce(new Response('{"error":"unauthorized"}', { status: 401 }));
    save.open();
    await vi.advanceTimersByTimeAsync(0);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect((save.element as HTMLDialogElement).open).toBe(false);
    save.destroy();
  });
});

describe('transport', () => {
  it('own calls instead of the module routes', async () => {
    const transport: SkSaveTransport = {
      init: vi.fn(async () => INIT),
      status: vi.fn(async () => ({ state: 'waiting' as const, code: '7', sender: 'sk1app' })),
      approve: vi.fn(async () => {}),
      decline: vi.fn(async () => {}),
    };
    const save = mountSkSave({ lang: 'en', transport });
    save.open('own');
    await vi.advanceTimersByTimeAsync(2000);
    expect(transport.init).toHaveBeenCalledWith('own');
    ref(save.element, 'approve').click();
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.approve).toHaveBeenCalledWith('sid-1');
    expect(fetchMock).not.toHaveBeenCalled();
    save.destroy();
  });
});
