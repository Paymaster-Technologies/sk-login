// @paymastech/sk-login-widget: the Secret Keeper popups without a framework.
// The look and behavior are those of the Secret Keeper app sheets, as seen
// on auth.secretkeeper.net (the reference consumer): a bottom sheet on a
// narrow screen, a centered card on a wide one.
//
//   mountSkLogin    "Sign in with Secret Keeper" (protocol § 4.5)
//   mountSkRequest  "Fill from Secret Keeper", a vault record for a form (§ 4.6)
//   mountSkSave     "Save to Secret Keeper", records of the site for the vault (§ 4.8, a draft)
//   mountSkSign     "Sign with Secret Keeper", a signature under a document of the site (§ 4.9, a draft)
//
//   const login = mountSkLogin({ apiBase: '/api/sk', onSuccess: () => location.reload() });
//   button.addEventListener('click', () => login.open());

export {
  httpTransport,
  mountSkLogin,
  texts,
  type CodeResult,
  type InitResponse,
  type RecoveryLink,
  type SkLoginTransport,
  type SkLoginWidget,
  type SkLoginWidgetOptions,
  type StatusResponse,
  type Texts,
} from './login.js';
export {
  SkUnauthorizedError,
  httpRequestTransport,
  mountSkRequest,
  requestTexts,
  type RequestInitResponse,
  type RequestStatusResponse,
  type RequestTexts,
  type SkFilled,
  type SkRecord,
  type SkRecordField,
  type SkRequestOpenOptions,
  type SkRequestTransport,
  type SkRequestWidget,
  type SkRequestWidgetOptions,
} from './request.js';
export {
  httpSaveTransport,
  mountSkSave,
  saveTexts,
  type SaveInitResponse,
  type SaveStatusResponse,
  type SaveTexts,
  type SkSaveTransport,
  type SkSaveWidget,
  type SkSaveWidgetOptions,
  type SkSaved,
} from './save.js';
export {
  httpSignTransport,
  mountSkSign,
  signTexts,
  type SignInitResponse,
  type SignStatusResponse,
  type SignTexts,
  type SkSignTransport,
  type SkSignWidget,
  type SkSignWidgetOptions,
  type SkSigned,
} from './sign.js';
export { type CloseReason, type Lang, type SheetOptions, type SheetTexts, type Subscribe, sheetTexts } from './sheet.js';
export { SK_LOGO } from './logo.js';
