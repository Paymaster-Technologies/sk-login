import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha256.js';
import { deriveIdentityKeysFromSeed, type IdentityKeys } from './identity';

// Порт lib/crypto/sk_sign.dart: подпись документа (docs/protocol.md § 4.9)
// и порождённые адреса (§ 2.2). Обмен sk-sign ведёт только приложение,
// плагин держит формулы и сверяет их общими векторами
// (tools/test_vectors, секция `sign`) и подписью, снятой приложением
// (app_fixtures.json, секция `sign`).

/// Первая строка сообщения под подписью.
export const SK_SIGN_DOMAIN = 'secret-keeper/sign/v1';

const SITE_ROOT_INFO = 'secret-keeper/child/v1/';
const CHILD_KEY_INFO = 'secret-keeper/child-key/v1/';

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/// Сообщение под подписью: домен, сайт, адрес подписанта и документ через
/// перевод строки. `document` - строка документа как пришла от сервиса.
export function signMessage(site: string, address: string, document: string): Uint8Array {
  return utf8(`${SK_SIGN_DOMAIN}\n${site}\n${address}\n${document}`);
}

/// Подпись документа личностью `keys` для сайта `site`: 64 байта.
export function signDocument(keys: IdentityKeys, site: string, document: string): Uint8Array {
  return ed25519.sign(signMessage(site, keys.address, document), keys.ed25519Private);
}

/// Проверка подписи: `publicKey` - ключ подписи Ed25519 подписанта,
/// `address` - его адрес `sk1…`. Кривые ключ или подпись - `false`.
export function verifyDocumentSignature(args: {
  site: string;
  address: string;
  document: string;
  publicKey: Uint8Array;
  signature: Uint8Array;
}): boolean {
  try {
    // zip215: false - строгая проверка RFC 8032, как у остальных реализаций.
    return ed25519.verify(
      args.signature,
      signMessage(args.site, args.address, args.document),
      args.publicKey,
      { zip215: false },
    );
  } catch {
    // Ключ или подпись не той длины либо ключ не точка кривой.
    return false;
  }
}

/// Личность порождённого адреса номер `n` для сайта `site` (§ 2.2): корень
/// сайта из seed, из корня seed порождённой личности, дальше § 2.
export function deriveChildIdentity(seed: Uint8Array, site: string, n: number): IdentityKeys {
  const root = hkdf(sha256, seed, undefined, utf8(SITE_ROOT_INFO + site), 64);
  return deriveIdentityKeysFromSeed(hkdf(sha256, root, undefined, utf8(CHILD_KEY_INFO + n), 64));
}
