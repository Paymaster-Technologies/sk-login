// @paymastech/sk-login-nestjs: Secret Keeper sign-in module for NestJS.
export { SkLoginModule } from './sk-login.module.js';
export { SkLoginService, type TargetInfo } from './sk-login.service.js';
export {
  DEFAULT_ROUTE_PREFIX,
  SK_LOGIN_ENDPOINT,
  SK_LOGIN_OPTIONS,
  SK_REQUEST_ENDPOINT,
  SK_SAVE_ENDPOINT,
  SK_SIGN_ENDPOINT,
  type DataRequestOptions,
  type HttpPair,
  type OnAuthenticated,
  type SaveOffer,
  type SaveOptions,
  type SignOffer,
  type SignOptions,
  type SkLoginModuleAsyncOptions,
  type SkLoginModuleOptions,
} from './options.js';
export { LoginError, SavePacketError, SignDocumentError, ownerKey, verifyDocumentSignature } from '@paymastech/sk-login-core';
export type {
  AccessDecider,
  AccessDecision,
  DataRequestStore,
  Kind,
  Lang,
  PendingStore,
  SaveField,
  SaveRecord,
  SaveStore,
  DocumentSignature,
  SignDocument,
  SignField,
  SignStore,
  SignedDocument,
} from '@paymastech/sk-login-core';
