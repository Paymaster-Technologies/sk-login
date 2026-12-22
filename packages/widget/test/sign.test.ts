// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type SignInitResponse, type SkSignTransport, mountSkSign } from '../src/sign.js';

const DOCUMENT = '{"v":1,"type":"demo.example:transfer","typeName":"Transfer order","fields":[{"name":"Item","value":"4400 1234"}]}';
const INIT: SignInitResponse = {
  sid: 'sid-1',
  document: DOCUMENT,
  bound: false,
  payloadUrl: 'https://secretkeeper.net/sign?v=1&sid=sid-1&site=demo.example&address=sk1server',
  schemeUrl: 'sk://sign?v=1&sid=sid-1&site=demo.example&address=sk1server',
  ttlMs: 120_000,
  qrSvg: '<svg viewBox="0 0 1 1"></svg>',
};
const SIGNED = { site: 'demo.example', address: 'sk1app', sid: 'sid-1', document: DOCUMENT, publicKey: 'a2V5', signature: 'c2ln' };

/** What `sign/status` answers; `new` until a test says otherwise. */
const NEW = { state: 'new', expiresInMs: 120_000 };
let status: unknown = NEW;

/** The module's routes: `sign/init` answers INIT, `sign/status` answers `status`, `sign/decline` answers 204. */
const fetchMock = vi.fn(async (url: string, _init?: RequestInit) => {
  if (url.endsWith('/sign/decline')) return new Response(null, { status: 204 });
  const body = url.endsWith('/sign/init') ? INIT : status;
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

describe('signing a document', () => {
  it('passes the payload to sign/init, follows the app and hands the signature to the page', async () => {
    const onDocument = vi.fn();
    const onSigned = vi.fn();
    const sign = mountSkSign({ apiBase: '/api/sk', lang: 'en', onDocument, onSigned });
    sign.open({ order: 17 });
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/sign/init')).toEqual([{ order: 17 }]);
    expect(onDocument).toHaveBeenCalledExactlyOnceWith(DOCUMENT);
    expect(view(sign.element)).toBe('scan');
    expect(ref(sign.element, 'open').getAttribute('href')).toBe(INIT.schemeUrl);

    status = { state: 'challenged', expiresInMs: 120_000 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('challenged');
    status = { state: 'delivered', sender: 'sk1app', expiresInMs: 300_000 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('delivered');
    // Reading the document takes longer than a step: the popup waits as long as the server does.
    await vi.advanceTimersByTimeAsync(200_000);
    expect(view(sign.element)).toBe('delivered');

    status = { state: 'signed', ...SIGNED };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('signed');
    expect(onSigned).toHaveBeenCalledExactlyOnceWith(SIGNED);

    // The request is over: nothing is asked any more, "Done" closes.
    const calls = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    ref(sign.element, 'signed-done').click();
    expect(fetchMock.mock.calls.length).toBe(calls);
    expect((sign.element as HTMLDialogElement).open).toBe(false);
    sign.destroy();
  });

  it('closing the popup before the signature declines the request, at any step', async () => {
    const onSigned = vi.fn();
    const sign = mountSkSign({ lang: 'en', onSigned });
    const steps = [NEW, { state: 'challenged', expiresInMs: 120_000 }, { state: 'delivered', sender: 'sk1app', expiresInMs: 300_000 }];
    for (const [i, step] of steps.entries()) {
      status = NEW;
      sign.open();
      await vi.advanceTimersByTimeAsync(0);
      status = step;
      await vi.advanceTimersByTimeAsync(2000);
      sign.close();
      expect((sign.element as HTMLDialogElement).open).toBe(false);
      expect(posted('/sign/decline')).toHaveLength(i + 1);
    }
    expect(posted('/sign/decline')).toEqual([{ sid: 'sid-1' }, { sid: 'sid-1' }, { sid: 'sid-1' }]);
    // A closed popup asks nothing and reports nothing, whatever the server says later.
    status = { state: 'signed', ...SIGNED };
    const calls = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fetchMock.mock.calls.length).toBe(calls);
    expect(onSigned).not.toHaveBeenCalled();
    sign.destroy();
  });

  it('the popup closed while the request was being opened: it is declined once the sid arrives', async () => {
    const sign = mountSkSign({ lang: 'en' });
    let answer!: (r: Response) => void;
    fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => (answer = resolve)));
    sign.open();
    sign.close();
    expect(posted('/sign/decline')).toEqual([]);
    answer(new Response(JSON.stringify(INIT), { status: 200 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/sign/decline')).toEqual([{ sid: 'sid-1' }]);
    sign.destroy();
  });

  it('a decline that fails does not keep the popup open', async () => {
    const sign = mountSkSign({ lang: 'en' });
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    fetchMock.mockRejectedValueOnce(new Error('offline'));
    sign.close();
    await vi.advanceTimersByTimeAsync(0);
    expect((sign.element as HTMLDialogElement).open).toBe(false);
    sign.destroy();
  });

  it('declined from another tab of the same session: the popup closes and declines nothing', async () => {
    const onClose = vi.fn();
    const sign = mountSkSign({ lang: 'en', onClose });
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'declined' };
    await vi.advanceTimersByTimeAsync(2000);
    expect((sign.element as HTMLDialogElement).open).toBe(false);
    expect(posted('/sign/decline')).toEqual([]);
    sign.destroy();
  });

  it('a refusal in the app and a signature that does not stand are final views', async () => {
    const onCancelled = vi.fn();
    const onRejected = vi.fn();
    const onSigned = vi.fn();
    const sign = mountSkSign({ lang: 'en', onCancelled, onRejected, onSigned });
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/sign/init')).toEqual([{}]);
    status = { state: 'cancelled' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('cancelled');
    expect(onCancelled).toHaveBeenCalledTimes(1);
    sign.close();

    status = NEW;
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'rejected' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('rejected');
    expect(onRejected).toHaveBeenCalledTimes(1);
    expect(onSigned).not.toHaveBeenCalled();
    sign.close();
    // Both requests ended on their own: there was nothing left to decline.
    expect(posted('/sign/decline')).toEqual([]);
    sign.destroy();
  });

  it('the time ran out: before the scan the QR is refreshed, with the document in the app it is not signed', async () => {
    const sign = mountSkSign({ lang: 'en' });
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'expired' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(ref(sign.element, 'expired').classList.contains('skl-hidden')).toBe(false);
    status = NEW;
    ref(sign.element, 'refresh').click();
    await vi.advanceTimersByTimeAsync(0);
    expect(posted('/sign/init')).toHaveLength(2);

    status = { state: 'delivered', sender: 'sk1app', expiresInMs: 300_000 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('delivered');
    // The server's deadline for reading passed.
    status = { state: 'expired' };
    await vi.advanceTimersByTimeAsync(2000);
    expect(view(sign.element)).toBe('timeout');
    sign.close();
    expect(posted('/sign/decline')).toEqual([]);
    sign.destroy();
  });

  it('a lost session closes the popup and tells the page', async () => {
    const onUnauthorized = vi.fn();
    const sign = mountSkSign({ lang: 'en', onUnauthorized });
    fetchMock.mockResolvedValueOnce(new Response('{"error":"unauthorized"}', { status: 401 }));
    sign.open();
    await vi.advanceTimersByTimeAsync(0);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect((sign.element as HTMLDialogElement).open).toBe(false);
    sign.destroy();
  });
});

describe('transport', () => {
  it('own calls instead of the module routes', async () => {
    const onSigned = vi.fn();
    const transport: SkSignTransport = {
      init: vi.fn(async () => INIT),
      status: vi.fn(async () => ({ state: 'signed' as const, ...SIGNED })),
      decline: vi.fn(async () => {}),
    };
    const sign = mountSkSign({ lang: 'en', transport, onSigned });
    sign.open({ order: 17 });
    await vi.advanceTimersByTimeAsync(2000);
    expect(transport.init).toHaveBeenCalledExactlyOnceWith({ order: 17 });
    expect(transport.status).toHaveBeenCalledWith('sid-1');
    expect(onSigned).toHaveBeenCalledExactlyOnceWith(SIGNED);
    expect(fetchMock).not.toHaveBeenCalled();
    sign.close();
    expect(transport.decline).not.toHaveBeenCalled();

    // A request still open when the popup closes goes to the transport's decline.
    (transport.status as ReturnType<typeof vi.fn>).mockResolvedValue({ state: 'delivered', sender: 'sk1app' });
    sign.open();
    await vi.advanceTimersByTimeAsync(2000);
    sign.close();
    expect(transport.decline).toHaveBeenCalledExactlyOnceWith('sid-1');
    sign.destroy();
  });
});
