// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type RequestInitResponse, mountSkRequest } from '../src/request.js';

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
