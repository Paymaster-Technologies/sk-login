// Encryption of request entries for a store outside the process.
//
// Between the app's envelope and the poll of the page an entry holds what
// the user sent: a card number, a password. In process memory that is the
// same exposure as the request handler itself. In Redis or a database it is
// one more place where the values lie in the clear: dumps, replicas,
// MONITOR, whoever administers the store. So a shared store keeps the entry
// sealed, with a key only the service processes have.
//
// The key comes from the server identity (HKDF-SHA256 of the X25519 private
// key, info "sk-login/store-entry/v1"), so every replica started with the
// same seed phrase reads the entries of the others and there is no second
// secret to distribute. The entry is JSON under XChaCha20-Poly1305 with a
// random 24-byte nonce; the sid goes in as associated data, so an entry
// copied under another key does not open. The result is
// base64(nonce || ciphertext || tag).

import { randomBytes } from 'node:crypto';

import { type IdentityKeys, hkdfSha256, xchacha20poly1305 } from './crypto/identity.js';
import type { SidEntry } from './store.js';

const KEY_INFO = new TextEncoder().encode('sk-login/store-entry/v1');
const NONCE_LENGTH = 24;

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

export class EntrySeal {
  private readonly key: Uint8Array;

  constructor(identity: Pick<IdentityKeys, 'x25519Private'>) {
    this.key = hkdfSha256(identity.x25519Private, KEY_INFO);
  }

  /** The entry as an opaque string. Everything in it must survive JSON (the admitted user too). */
  seal(entry: SidEntry): string {
    const nonce = randomBytes(NONCE_LENGTH);
    const box = xchacha20poly1305(this.key, nonce, utf8(entry.sid)).encrypt(utf8(JSON.stringify(entry)));
    return Buffer.concat([nonce, box]).toString('base64');
  }

  /**
   * @throws when the string was sealed for another sid or by another
   *   identity: replicas that share a store must share the seed phrase
   */
  open<Entry extends SidEntry>(sid: string, sealed: string): Entry {
    const bytes = Buffer.from(sealed, 'base64');
    let clear: Uint8Array;
    try {
      clear = xchacha20poly1305(this.key, bytes.subarray(0, NONCE_LENGTH), utf8(sid)).decrypt(bytes.subarray(NONCE_LENGTH));
    } catch {
      throw new Error('sk-login: a stored request does not open with this server identity (replicas sharing a store must share the seed phrase)');
    }
    return JSON.parse(new TextDecoder().decode(clear)) as Entry;
  }
}
