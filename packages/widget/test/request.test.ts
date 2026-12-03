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

/** The module's routes: `request/init` answers INIT, `request/status` answers `new`. */
const fetchMock = vi.fn(async (url: string, _init?: RequestInit) => {
  const body = url.endsWith('/request/init') ? INIT : { state: 'new', expiresInMs: 120_000 };
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
});

/** What the page asked `request/init` for, call by call. */
const asked = () =>
  fetchMock.mock.calls.filter(([url]) => url.endsWith('/request/init')).map(([, init]) => JSON.parse(String(init!.body)));

beforeEach(() => {
  vi.useFakeTimers();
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
