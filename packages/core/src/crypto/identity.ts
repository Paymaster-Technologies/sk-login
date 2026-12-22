import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha256.js';
import { bech32 } from '@scure/base';
import {
  generateMnemonic as scureGenerateMnemonic,
  mnemonicToSeedSync,
  validateMnemonic as scureValidateMnemonic,
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';

// Порт lib/crypto/{identity_keys,bech32,bip39}.dart на noble/scure.
// Совместимость проверяется тестами на tools/test_vectors/test_vectors.json —
// теми же векторами, что и Dart-реализация (test/protocol_cross_test.dart).

const HKDF_X25519_INFO = new TextEncoder().encode('secret-keeper/x25519/v1');
const HKDF_ED25519_INFO = new TextEncoder().encode('secret-keeper/ed25519/v1');

export interface IdentityKeys {
  x25519Private: Uint8Array;
  x25519Public: Uint8Array;
  ed25519Private: Uint8Array;
  ed25519Public: Uint8Array;
  address: string;
}

/// 12 слов, английский словарь (128 бит энтропии) — как в приложении.
export function generateMnemonic(): string[] {
  return scureGenerateMnemonic(wordlist, 128).split(' ');
}

export function validateMnemonic(mnemonic: string[]): boolean {
  return mnemonic.length === 12 && scureValidateMnemonic(mnemonic.join(' '), wordlist);
}

/// Слова не из словаря BIP-39 (для подсказки «проверьте написание»).
export function unknownMnemonicWords(mnemonic: string[]): string[] {
  return mnemonic.filter((w) => !wordlist.includes(w));
}

/// Разбор фразы из текста - зеркало splitMnemonic приложения
/// (passkey_kit/lib/src/bip39.dart): пробелы, переводы строк и запятые
/// любые, регистр - в нижний, пустые куски отбрасываются. Номера слов
/// пропускаются: фразу показываем и копируем списком `1. слово`
/// (numberedMnemonic). У каждого куска срезаются цифры и точки по краям,
/// так разбирается и столбик, склеенный однострочным полем (`abandon2.`).
/// Цифра внутри куска остаётся: это опечатка, её покажет подсказка «нет в
/// словаре».
export function splitMnemonic(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[\s,]+/)
    .map((w) => w.replace(/^[0-9.]+|[0-9.]+$/g, ''))
    .filter(Boolean);
}

/// Фраза для буфера обмена: столбик `1. слово`, по слову на строку, как
/// на экране. Обратное - splitMnemonic.
export function numberedMnemonic(mnemonic: string[]): string {
  return mnemonic.map((word, i) => `${i + 1}. ${word}`).join('\n');
}

export function mnemonicToSeed(mnemonic: string[]): Uint8Array {
  return mnemonicToSeedSync(mnemonic.join(' '));
}

/// X25519-клампинг приватного ключа (RFC 7748). Dart-реализация хранит
/// уже клампленный ключ, поэтому повторяем, чтобы hex совпадал байт в байт.
function clampX25519(key: Uint8Array): Uint8Array {
  const out = new Uint8Array(key);
  out[0] &= 248;
  out[31] &= 127;
  out[31] |= 64;
  return out;
}

export function deriveIdentityKeys(mnemonic: string[]): IdentityKeys {
  return deriveIdentityKeysFromSeed(mnemonicToSeed(mnemonic));
}

export function deriveIdentityKeysFromSeed(seed: Uint8Array): IdentityKeys {
  const x25519Private = clampX25519(hkdf(sha256, seed, undefined, HKDF_X25519_INFO, 32));
  const ed25519Private = hkdf(sha256, seed, undefined, HKDF_ED25519_INFO, 32);
  const x25519Public = x25519.getPublicKey(x25519Private);
  return {
    x25519Private,
    x25519Public,
    ed25519Private,
    ed25519Public: ed25519.getPublicKey(ed25519Private),
    address: encodeIdentityAddress(x25519Public),
  };
}

/// Адрес `sk1...` — bech32 (BIP-173) с HRP `sk` поверх X25519-ключа.
export function encodeIdentityAddress(x25519Public: Uint8Array): string {
  if (x25519Public.length !== 32) throw new Error('X25519 public key must be 32 bytes');
  return bech32.encode('sk', bech32.toWords(x25519Public));
}

export function decodeIdentityAddress(address: string): Uint8Array {
  const { prefix, words } = bech32.decode(address.toLowerCase() as `${string}1${string}`);
  if (prefix !== 'sk') throw new Error(`Expected HRP sk, got ${prefix}`);
  const decoded = bech32.fromWords(words);
  if (decoded.length !== 32) throw new Error(`Expected 32-byte pubkey, got ${decoded.length}`);
  return Uint8Array.from(decoded);
}

/// Safety numbers пары контактов: SHA-256 обоих ключей в каноническом
/// (лексикографическом) порядке — обе стороны видят одни и те же 25 цифр.
export function safetyNumbers(myPublic: Uint8Array, contactPublic: Uint8Array): string {
  const ordered =
    compareBytes(myPublic, contactPublic) <= 0
      ? concatBytes(myPublic, contactPublic)
      : concatBytes(contactPublic, myPublic);
  return digestDigits(ordered);
}

/// Контрольные цифры ОДНОГО ключа — как keyCheckDigits в приложении.
export function keyCheckDigits(publicKey: Uint8Array): string {
  return digestDigits(publicKey);
}

/// 25 цифр (5 групп по 5) из первых 10 байт SHA-256.
function digestDigits(data: Uint8Array): string {
  const digest = sha256(data);
  let value = 0n;
  for (let i = 0; i < 10; i++) {
    value = (value << 8n) | BigInt(digest[i]);
  }
  const digits = value.toString().padStart(25, '0').slice(0, 25);
  const groups: string[] = [];
  for (let i = 0; i < 25; i += 5) {
    groups.push(digits.slice(i, i + 5));
  }
  return groups.join(' ');
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length && i < b.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export const hkdfSha256 = (ikm: Uint8Array, info: Uint8Array): Uint8Array =>
  hkdf(sha256, ikm, undefined, info, 32);

// --- Ключ облачной копии (протокол хранилища SKS1, docs/protocol.md § 6.2) ---
// Порт lib/crypto/storage_keys.dart. Тот же сид, другой HKDF-info: из адреса
// `sk1…` storage-id не выводится. Сервер хранения видит только `sks1…` и
// подписи запросов.

const HKDF_STORAGE_INFO = new TextEncoder().encode('secret-keeper/storage-ed25519/v1');
export const STORAGE_HRP = 'sks';
export const STORAGE_SIGNING_PREFIX = 'SKS1';

export interface StorageKeys {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  storageId: string;
}

/// Ключ хранилища копии нового формата (#77432, storage_keys.dart
/// приложения): отдельный storage-id для объектов-контейнеров SKC1.
const HKDF_STORAGE_INFO_V2 = new TextEncoder().encode('secret-keeper/storage-ed25519/v2');

export function deriveStorageKeysFromSeed(seed: Uint8Array): StorageKeys {
  return storageKeys(seed, HKDF_STORAGE_INFO);
}

export function deriveStorageKeysV2FromSeed(seed: Uint8Array): StorageKeys {
  return storageKeys(seed, HKDF_STORAGE_INFO_V2);
}

function storageKeys(seed: Uint8Array, info: Uint8Array): StorageKeys {
  const privateKey = hkdf(sha256, seed, undefined, info, 32);
  const publicKey = ed25519.getPublicKey(privateKey);
  return { privateKey, publicKey, storageId: encodeStorageId(publicKey) };
}

export function encodeStorageId(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return bech32.encode(STORAGE_HRP, bech32.toWords(publicKey), 90);
}

export function decodeStorageId(id: string): Uint8Array {
  const { prefix, words } = bech32.decode(id.toLowerCase() as `${string}1${string}`, 90);
  if (prefix !== STORAGE_HRP) throw new Error(`Expected HRP ${STORAGE_HRP}, got ${prefix}`);
  const decoded = bech32.fromWords(words);
  if (decoded.length !== 32) throw new Error(`Expected 32-byte pubkey, got ${decoded.length}`);
  return Uint8Array.from(decoded);
}

export interface StorageRequest {
  method: string;
  /** Путь с query ровно так, как уходит в запросе, например `/v1/o/meta.sk1e`. */
  path: string;
  timeMs: number;
  nonce: string;
  bodySha256Hex: string;
}

/// `SKS1\n{METHOD}\n{path}\n{time}\n{nonce}\n{sha256(body) hex}`.
export function storageSigningString(r: StorageRequest): string {
  return [STORAGE_SIGNING_PREFIX, r.method.toUpperCase(), r.path, String(r.timeMs), r.nonce, r.bodySha256Hex].join('\n');
}

/// Четыре заголовка аутентификации запроса к хранилищу.
export function signStorageRequest(keys: StorageKeys, r: StorageRequest): Record<string, string> {
  const sig = ed25519.sign(new TextEncoder().encode(storageSigningString(r)), keys.privateKey);
  return {
    'X-SK-Storage': keys.storageId,
    'X-SK-Time': String(r.timeMs),
    'X-SK-Nonce': r.nonce,
    'X-SK-Sig': btoa(String.fromCharCode(...sig)),
  };
}

export { x25519, xchacha20poly1305 };
