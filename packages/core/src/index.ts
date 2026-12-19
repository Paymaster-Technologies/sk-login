// @paymastech/sk-login-core: sign-in (§ 4.5), data requests (§ 4.6) and
// saving to the vault (§ 4.8, a draft) through Secret Keeper,
// framework-agnostic server side. An adapter provides the HTTP routes on
// top of SkLogin, SkDataRequest and SkSave (see
// @paymastech/sk-login-nestjs), the widget is the browser popup.

export {
  DEFAULT_SID_TTL_MS,
  LoginError,
  MAX_CODE_ATTEMPTS,
  SK_AUTH_SCHEME_URL,
  SK_AUTH_URL,
  SK_LOGIN_VERSION,
  SkLogin,
  loginMeta,
  type AccessDecider,
  type AccessDecision,
  type AccessRequest,
  type EnvelopeReply,
  type InitResult,
  type LoginStateEvent,
  type PollResult,
  type RefusalCode,
  type SkLoginOptions,
  type TargetInfo,
} from './login.js';
export {
  KINDS,
  KIND_IDS,
  SK_REQUEST_SCHEME_URL,
  SK_REQUEST_URL,
  SkDataRequest,
  isKind,
  ownerKey,
  requestFields,
  requestMeta,
  type DataPending,
  type DataReply,
  type DataRequestInit,
  type DataRequestPoll,
  type DataRequestState,
  type DataStateEvent,
  type DataRequestStore,
  type Kind,
  type RequestMetaExtra,
  type SkDataRequestOptions,
} from './request.js';
export {
  SAVE_KNOWN_TYPES,
  SAVE_LIMITS,
  SAVE_PACKET_VERSION,
  SK_SAVE_SCHEME_URL,
  SK_SAVE_URL,
  SavePacketError,
  SkSave,
  checkSavePacket,
  saveMeta,
  savePacket,
  type SaveField,
  type SaveFieldKind,
  type SaveInit,
  type SaveInitOptions,
  type SaveMetaExtra,
  type SavePacketErrorCode,
  type SavePending,
  type SavePoll,
  type SaveRecord,
  type SaveReply,
  type SaveState,
  type SaveStateEvent,
  type SaveStore,
  type SkSaveOptions,
} from './save.js';
export {
  MAX_SITE_PATH_LENGTH,
  SITE_HOST_RE,
  SITE_PATH_RE,
  normalizeSite,
  resolveService,
  type Service,
  type ServiceOptions,
} from './payload.js';
export {
  MemoryPendingStore,
  MemorySidStore,
  changeEntry,
  type Change,
  type Pending,
  type PendingState,
  type PendingStore,
  type SidEntry,
  type SidStore,
} from './store.js';
export { EntrySeal } from './seal.js';
export {
  CHALLENGE_V1,
  CHALLENGE_V2,
  challengePlaintext,
  challengeVersion,
  clientIp,
  contextFromHeaders,
  describeContext,
  parseUserAgent,
  type ContextItem,
  type Describe,
  type GeoLookup,
  type HeaderGetter,
  type RequestContext,
} from './context.js';
export { defaultMessages, langFromAcceptLanguage, mergeMessages, type Lang, type Messages } from './i18n.js';
export {
  decodeIdentityAddress,
  deriveIdentityKeys,
  encodeIdentityAddress,
  generateMnemonic,
  keyCheckDigits,
  validateMnemonic,
  type IdentityKeys,
} from './crypto/identity.js';
export {
  containsArmor,
  decryptEnvelope,
  encryptEnvelope,
  extractArmor,
  senderAddressFromArmor,
} from './crypto/envelope.js';

import { deriveIdentityKeys, type IdentityKeys, validateMnemonic } from './crypto/identity.js';

/**
 * Server identity from a BIP-39 mnemonic (a space-separated string or an
 * array of words). The same key scheme as an app user: X25519 for
 * envelopes, an sk1… address. Keep the mnemonic as a secret (env, vault);
 * leaking it allows impersonating the server to the app.
 */
export function identityFromMnemonic(mnemonic: string | string[]): IdentityKeys {
  const words = Array.isArray(mnemonic) ? mnemonic : mnemonic.trim().split(/\s+/);
  if (!validateMnemonic(words)) throw new Error('invalid BIP-39 mnemonic for the server identity');
  return deriveIdentityKeys(words);
}
