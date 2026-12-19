// @paymastech/sk-login-nestjs: Secret Keeper sign-in module for NestJS.
export { SkLoginModule } from './sk-login.module.js';
export { SkLoginService, type TargetInfo } from './sk-login.service.js';
export {
  DEFAULT_ROUTE_PREFIX,
  SK_LOGIN_ENDPOINT,
  SK_LOGIN_OPTIONS,
  SK_REQUEST_ENDPOINT,
  SK_SAVE_ENDPOINT,
  type DataRequestOptions,
  type HttpPair,
  type OnAuthenticated,
  type SaveOffer,
  type SaveOptions,
  type SkLoginModuleAsyncOptions,
  type SkLoginModuleOptions,
} from './options.js';
export { SavePacketError, ownerKey } from '@paymastech/sk-login-core';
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
} from '@paymastech/sk-login-core';
