// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest';

// The styles are injected once per page, so every test starts from a fresh
// module and a head without them.
async function freshWidget() {
  vi.resetModules();
  document.getElementById('skl-styles')?.remove();
  return import('../src/index.js');
}

const styles = () => Array.from(document.head.querySelectorAll('style#skl-styles'));

afterEach(() => {
  document.body.innerHTML = '';
});

describe('styleNonce', () => {
  it('sign-in: the injected <style> carries the nonce', async () => {
    const { mountSkLogin } = await freshWidget();
    mountSkLogin({ styleNonce: 'n0nce', onSuccess: () => {} });
    expect(styles()).toHaveLength(1);
    expect(styles()[0]!.getAttribute('nonce')).toBe('n0nce');
    expect(styles()[0]!.textContent).toContain('.skl');
  });

  it('data request: the injected <style> carries the nonce', async () => {
    const { mountSkRequest } = await freshWidget();
    mountSkRequest({ styleNonce: 'n0nce', onFilled: () => {} });
    expect(styles()).toHaveLength(1);
    expect(styles()[0]!.getAttribute('nonce')).toBe('n0nce');
  });

  it('without the option there is no nonce attribute', async () => {
    const { mountSkLogin } = await freshWidget();
    mountSkLogin({ onSuccess: () => {} });
    expect(styles()).toHaveLength(1);
    expect(styles()[0]!.hasAttribute('nonce')).toBe(false);
  });

  it('the second mount on the page reuses the styles of the first', async () => {
    const { mountSkLogin, mountSkRequest } = await freshWidget();
    mountSkLogin({ styleNonce: 'n0nce', onSuccess: () => {} });
    mountSkRequest({ styleNonce: 'n0nce', onFilled: () => {} });
    expect(styles()).toHaveLength(1);
  });
});
