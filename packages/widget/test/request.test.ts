// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type RequestInitResponse, type RequestStatusResponse, type SkRequestTransport, SkUnauthorizedError, mountSkRequest } from '../src/request.js';

const INIT: RequestInitResponse = {
  sid: 'sid-1',
  kind: 'personal-data',
  fields: ['name', 'email'],
  payloadUrl: 'https://secretkeeper.net/request?v=1&sid=sid-1&target=demo&kind=personal-data&fields=name,email',
  schemeUrl: 'sk://request?v=1&sid=sid-1&target=demo&kind=personal-data&fields=name,email',
  ttlMs: 120_000,
  qrSvg: '<svg viewBox="0 0 1 1"></svg>',
};

/** What `request/status` answers; `new` until a test says otherwise. */
const WAITING = { state: 'new', expiresInMs: 120_000 };
let status: unknown = WAITING;

/** The module's routes: `request/init` answers INIT, `request/status` answers `status`. */
const fetchMock = vi.fn(async (url: string, _init?: RequestInit) => {
  const body = url.endsWith('/request/init') ? INIT : status;
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
});

/** What the page asked `request/init` for, call by call. */
const asked = () =>
  fetchMock.mock.calls.filter(([url]) => url.endsWith('/request/init')).map(([, init]) => JSON.parse(String(init!.body)));

beforeEach(() => {
  vi.useFakeTimers();
  status = WAITING;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('request set', () => {
  it('asks for the whole kind by default and for the named fields with `fields`', async () => {
    const fill = mountSkRequest({ apiBase: '/api/sk', lang: 'en', onFilled: () => {} });

    fill.open('personal-data', { fields: ['name', 'email'] });
    await vi.advanceTimersByTimeAsync(0);
    expect(asked()).toEqual([{ kind: 'personal-data', fields: ['name', 'email'] }]);
    fill.close();
    await vi.advanceTimersByTimeAsync(0);

    // The next request is for the whole kind: the set of the previous one is not carried over.
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    expect(asked()[1]).toEqual({ kind: 'card-details' });
    fill.destroy();
  });
});

describe('filled', () => {
  const values = { name: 'Iv** ****ov', email: 'iv**@*******.**om' };

  it('hands the record to the page; masked values of the test mode come with the mark', async () => {
    const onFilled = vi.fn();
    const fill = mountSkRequest({ apiBase: '/api/sk', lang: 'en', onFilled });
    fill.open('personal-data');
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'filled', values, sender: 'sk1app', filledAt: 1, masked: true };
    await vi.advanceTimersByTimeAsync(5000);
    expect(onFilled).toHaveBeenCalledExactlyOnceWith({ kind: 'personal-data', values, sender: 'sk1app', filledAt: 1, masked: true });
    fill.destroy();
  });

  it('real values carry no mark', async () => {
    const onFilled = vi.fn();
    const fill = mountSkRequest({ apiBase: '/api/sk', lang: 'en', onFilled });
    fill.open('personal-data');
    await vi.advanceTimersByTimeAsync(0);
    status = { state: 'filled', values, sender: 'sk1app', filledAt: 1 };
    await vi.advanceTimersByTimeAsync(5000);
    expect(onFilled).toHaveBeenCalledExactlyOnceWith({ kind: 'personal-data', values, sender: 'sk1app', filledAt: 1 });
    fill.destroy();
  });
});

describe('a record of the service comes back (the service\'s own type)', () => {
  it('asks for the own type with the key names and hands the record to the page', async () => {
    const onFilled = vi.fn();
    const fill = mountSkRequest({ apiBase: '/api/sk', lang: 'en', onFilled });
    fill.open('demo.example:gift-card', { fields: ['code'] });
    await vi.advanceTimersByTimeAsync(0);
    expect(asked()).toEqual([{ kind: 'demo.example:gift-card', fields: ['code'] }]);
    const record = {
      type: 'demo.example:gift-card',
      typeName: 'Gift card',
      title: 'Card for 30',
      fields: [{ key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' }],
    };
    status = { state: 'filled', values: { code: '7QX9-2MLD' }, record, sender: 'sk1app', filledAt: 1 };
    await vi.advanceTimersByTimeAsync(5000);
    expect(onFilled).toHaveBeenCalledExactlyOnceWith({
      kind: 'demo.example:gift-card',
      values: { code: '7QX9-2MLD' },
      record,
      sender: 'sk1app',
      filledAt: 1,
    });
    fill.destroy();
  });
});

describe('the page session is gone', () => {
  it('closes the popup and tells the page, whether init or status answered 401', async () => {
    const onUnauthorized = vi.fn();
    const fill = mountSkRequest({ apiBase: '/api/sk', lang: 'en', onFilled: () => {}, onUnauthorized });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    fetchMock.mockResolvedValueOnce(new Response('{"error":"unauthorized"}', { status: 401 }));
    await vi.advanceTimersByTimeAsync(2000);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    // The request is over: nothing is asked any more.
    const calls = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fetchMock.mock.calls.length).toBe(calls);

    fetchMock.mockResolvedValueOnce(new Response('{"error":"unauthorized"}', { status: 401 }));
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
    fill.destroy();
  });
});

describe('transport', () => {
  const values = { pan: '4111 1111 1111 1111' };

  /** A service's own server; `signal` is what its push channel calls. */
  function ownTransport(states: RequestStatusResponse[]) {
    const queue = [...states];
    let signal: (() => void) | undefined;
    const closed = vi.fn();
    const transport = {
      init: vi.fn(async () => INIT),
      status: vi.fn(async () => (queue.length > 1 ? queue.shift()! : queue[0]!)),
      subscribe: vi.fn((_sid: string, onSignal: () => void) => {
        signal = onSignal;
        return closed;
      }),
    } satisfies SkRequestTransport;
    return { transport, closed, signal: () => signal?.() };
  }

  it('replaces the module routes: no fetch, the kind and the fields go to init', async () => {
    const { transport } = ownTransport([{ state: 'new' }]);
    const { subscribe: _none, ...polling } = transport;
    const fill = mountSkRequest({ transport: polling, pollMs: 1000, lang: 'en', onFilled: () => {} });
    fill.open('card-details', { fields: ['pan'] });
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.init).toHaveBeenCalledExactlyOnceWith('card-details', ['pan']);
    // Without `subscribe`: polling, as with the module.
    await vi.advanceTimersByTimeAsync(3000);
    expect(transport.status).toHaveBeenCalledTimes(3);
    expect(transport.status).toHaveBeenLastCalledWith('sid-1');
    expect(fetchMock).not.toHaveBeenCalled();
    fill.destroy();
  });

  it('with subscribe asks the status on a signal, and by the clock only rarely', async () => {
    const onFilled = vi.fn();
    const { transport, closed, signal } = ownTransport([{ state: 'challenged' }, { state: 'filled', values, sender: 'sk1app', filledAt: 1 }]);
    const fill = mountSkRequest({ transport, pollMs: 1000, lang: 'en', onFilled });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.subscribe).toHaveBeenCalledExactlyOnceWith('sid-1', expect.any(Function));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(transport.status).not.toHaveBeenCalled();

    // The app scanned: the server pushed a signal, the widget asks what happened.
    signal();
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.status).toHaveBeenCalledTimes(1);
    expect(fill.element.querySelector('[data-view="challenged"]')!.classList.contains('skl-hidden')).toBe(false);

    // The record arrived: the values come from `status`, not over the channel.
    signal();
    await vi.advanceTimersByTimeAsync(0);
    expect(onFilled).toHaveBeenCalledExactlyOnceWith({ kind: 'card-details', values, sender: 'sk1app', filledAt: 1 });
    expect(closed).toHaveBeenCalledTimes(1);
    // The request is over: a late signal asks nothing.
    signal();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(transport.status).toHaveBeenCalledTimes(2);
    fill.destroy();
  });

  it('signals in a row do not race for the result the server hands over once', async () => {
    // The app sends its request and the record back to back, so two signals come within milliseconds. The
    // server gives the values to the first status call that reaches it and "expired" to any later one, and
    // the answers may come back in either order.
    const onFilled = vi.fn();
    let state: 'challenged' | 'filled' | 'gone' = 'challenged';
    const answers: (() => void)[] = [];
    let signal: () => void = () => {};
    const transport = {
      init: async () => INIT,
      status: vi.fn(
        () =>
          new Promise<RequestStatusResponse>((resolve) => {
            const answer: RequestStatusResponse =
              state === 'challenged' ? { state } : state === 'filled' ? { state, values, sender: 'sk1app', filledAt: 1 } : { state: 'expired' };
            if (state === 'filled') state = 'gone';
            answers.push(() => resolve(answer));
          }),
      ),
      subscribe: (_sid: string, onSignal: () => void) => {
        signal = onSignal;
      },
    } satisfies SkRequestTransport;
    const fill = mountSkRequest({ transport, lang: 'en', onFilled });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);

    signal();
    state = 'filled';
    signal();
    signal();
    await vi.advanceTimersByTimeAsync(0);
    // One call at a time: the later signals wait for the answer in flight.
    expect(transport.status).toHaveBeenCalledTimes(1);
    answers.pop()!();
    await vi.advanceTimersByTimeAsync(0);
    // They are not lost: one more call, for all of them.
    expect(transport.status).toHaveBeenCalledTimes(2);
    answers.pop()!();
    await vi.advanceTimersByTimeAsync(0);
    expect(onFilled).toHaveBeenCalledExactlyOnceWith({ kind: 'card-details', values, sender: 'sk1app', filledAt: 1 });
    expect(transport.status).toHaveBeenCalledTimes(2);
    fill.destroy();
  });

  it('a lost signal does not hang the sheet: the status is still asked every 15 seconds', async () => {
    const onFilled = vi.fn();
    const { transport, closed } = ownTransport([{ state: 'filled', values, sender: 'sk1app', filledAt: 1 }]);
    const fill = mountSkRequest({ transport, lang: 'en', onFilled });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(14_000);
    expect(onFilled).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1000);
    expect(onFilled).toHaveBeenCalledTimes(1);
    expect(closed).toHaveBeenCalledTimes(1);
    fill.destroy();
  });

  it('closes the channel when the person closes the popup, and opens a new one for a new request', async () => {
    const { transport, closed } = ownTransport([{ state: 'new' }]);
    const fill = mountSkRequest({ transport, lang: 'en', onFilled: () => {} });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    fill.close();
    await vi.advanceTimersByTimeAsync(0);
    expect(closed).toHaveBeenCalledTimes(1);
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.subscribe).toHaveBeenCalledTimes(2);
    fill.destroy();
    expect(closed).toHaveBeenCalledTimes(2);
  });

  it('a transport says the session is gone with SkUnauthorizedError', async () => {
    const onUnauthorized = vi.fn();
    const { transport, closed, signal } = ownTransport([{ state: 'new' }]);
    transport.status.mockRejectedValueOnce(new SkUnauthorizedError());
    const fill = mountSkRequest({ transport, lang: 'en', onFilled: () => {}, onUnauthorized });
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    signal();
    await vi.advanceTimersByTimeAsync(0);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(closed).toHaveBeenCalledTimes(1);
    // Any other failure of `status` is a blink of the network: the request goes on.
    transport.status.mockRejectedValueOnce(new Error('offline'));
    fill.open('card-details');
    await vi.advanceTimersByTimeAsync(0);
    signal();
    await vi.advanceTimersByTimeAsync(0);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(closed).toHaveBeenCalledTimes(1);
    fill.destroy();
  });
});
