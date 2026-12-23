import { Inject, Injectable } from '@nestjs/common';
import {
  type ContextItem,
  type DataReply,
  type DataRequestInit,
  type DataRequestPoll,
  type EnvelopeReply,
  type InitResult,
  type Kind,
  type Lang,
  type PollResult,
  type RequestContext,
  type SaveInit,
  type SaveInitOptions,
  type SavePoll,
  type SaveRecord,
  type SaveReply,
  type SignDocument,
  type SignInit,
  type SignInitOptions,
  type SignPoll,
  type SignReply,
  SkDataRequest,
  SkLogin,
  SkSave,
  SkSign,
  type TargetInfo,
  identityFromMnemonic,
} from '@paymastech/sk-login-core';
import QRCode from 'qrcode';

import { SK_LOGIN_OPTIONS, type SkLoginModuleOptions } from './options.js';

export type { TargetInfo } from '@paymastech/sk-login-core';

/**
 * Wrapper around SkLogin from core for Nest: one instance per application,
 * injectable into your own controllers and services (for example to show
 * the server address in an admin panel).
 */
@Injectable()
export class SkLoginService<User = unknown> {
  readonly login: SkLogin<User>;
  /** Data requests (§ 4.6); undefined without the `dataRequest` option. */
  readonly request: SkDataRequest | undefined;
  /** Saving to the vault (§ 4.8); undefined without the `save` option. */
  readonly save: SkSave | undefined;
  /** Signing a document (§ 4.9); undefined without the `sign` option. */
  readonly sign: SkSign | undefined;

  constructor(@Inject(SK_LOGIN_OPTIONS) readonly options: SkLoginModuleOptions<User>) {
    const identity = options.identity ?? (options.mnemonic ? identityFromMnemonic(options.mnemonic) : undefined);
    if (!identity) throw new Error('SkLoginModule: either `mnemonic` or `identity` is required');
    this.login = new SkLogin<User>({
      identity,
      site: options.target.site,
      target: options.target.id,
      legacyTargets: options.target.legacyTargets,
      access: options.access,
      store: options.store,
      onState: options.onState,
      ttlMs: options.ttlMs,
      describe: options.describe,
      geo: options.geo,
      messages: options.messages,
    });
    this.request = options.dataRequest
      ? new SkDataRequest({
          identity,
          site: options.target.site,
          target: options.target.id,
          legacyTargets: options.target.legacyTargets,
          store: options.dataRequest.store,
          onState: options.dataRequest.onState,
          ttlMs: options.dataRequest.ttlMs ?? options.ttlMs,
          testMode: options.dataRequest.testMode,
          describe: options.describe,
          geo: options.geo,
          messages: options.messages,
        })
      : undefined;
    this.save = options.save
      ? new SkSave({
          identity,
          site: options.target.site,
          target: options.target.id,
          legacyTargets: options.target.legacyTargets,
          store: options.save.store,
          onState: options.save.onState,
          ttlMs: options.save.ttlMs ?? options.ttlMs,
          describe: options.describe,
          geo: options.geo,
          messages: options.messages,
        })
      : undefined;
    this.sign = options.sign
      ? new SkSign({
          identity,
          site: options.target.site,
          target: options.target.id,
          legacyTargets: options.target.legacyTargets,
          store: options.sign.store,
          onSigned: options.sign.onSigned,
          onState: options.sign.onState,
          ttlMs: options.sign.ttlMs ?? options.ttlMs,
          readTtlMs: options.sign.readTtlMs,
          describe: options.describe,
          geo: options.geo,
          messages: options.messages,
        })
      : undefined;
  }

  get serverAddress(): string {
    return this.login.serverAddress;
  }

  /** Request plus the QR as SVG (level H: the widget may draw a logo in the center). */
  async init(ctx?: RequestContext): Promise<InitResult & { qrSvg?: string }> {
    const init = await this.login.init(ctx);
    if (this.options.qr === false) return init;
    const qrSvg = await QRCode.toString(init.payloadUrl, { type: 'svg', margin: 0, errorCorrectionLevel: 'H' });
    return { ...init, qrSvg };
  }

  handleEnvelope(body: string, lang: Lang): Promise<EnvelopeReply> {
    return this.login.handleEnvelope(body, lang);
  }

  submitCode(sid: string, code: string, lang: Lang): Promise<User> {
    return this.login.submitCode(sid, code, lang);
  }

  poll(sid: string): Promise<PollResult<User>> {
    return this.login.poll(sid);
  }

  /** Data request plus the QR as SVG; `fields` narrows it to some keys of
   *  the kind dictionary, `items` are the service's lines about the request
   *  for the app's consent screen. `kind` may be the service's own type
   *  (`shop.example:gift-card`): the app sends back a record this site gave
   *  to the vault, `fields` then names the `key`s wanted. Throws without
   *  the `dataRequest` option. */
  async initRequest(
    kind: Kind | string,
    owner: string,
    ctx?: RequestContext,
    fields?: readonly string[],
    items?: readonly ContextItem[],
  ): Promise<DataRequestInit & { qrSvg?: string }> {
    const init = await this.dataRequest().init(kind, owner, ctx, fields, items);
    if (this.options.qr === false) return init;
    const qrSvg = await QRCode.toString(init.payloadUrl, { type: 'svg', margin: 0, errorCorrectionLevel: 'H' });
    return { ...init, qrSvg };
  }

  handleDataEnvelope(body: string, lang: Lang): Promise<DataReply> {
    return this.dataRequest().handleEnvelope(body, lang);
  }

  pollRequest(sid: string, owner: string): Promise<DataRequestPoll> {
    return this.dataRequest().poll(sid, owner);
  }

  /**
   * Save request plus the QR as SVG: `records` go to the person of the
   * session `owner`; `options.address` binds the request to the profile
   * the person signed in with. Throws `SavePacketError` for records the
   * app would refuse, and without the `save` option.
   */
  async initSave(
    records: readonly SaveRecord[],
    owner: string,
    ctx?: RequestContext,
    options?: SaveInitOptions,
  ): Promise<SaveInit & { qrSvg?: string }> {
    const init = await this.saving().init(records, owner, ctx, options);
    if (this.options.qr === false) return init;
    const qrSvg = await QRCode.toString(init.payloadUrl, { type: 'svg', margin: 0, errorCorrectionLevel: 'H' });
    return { ...init, qrSvg };
  }

  handleSaveEnvelope(body: string, lang: Lang): Promise<SaveReply> {
    return this.saving().handleEnvelope(body, lang);
  }

  pollSave(sid: string, owner: string): Promise<SavePoll> {
    return this.saving().poll(sid, owner);
  }

  /** "Hand over" on the page, see `SkSave.approve`. */
  approveSave(sid: string, owner: string): Promise<void> {
    return this.saving().approve(sid, owner);
  }

  /** "Decline" on the page, see `SkSave.decline`. */
  declineSave(sid: string, owner: string): Promise<void> {
    return this.saving().decline(sid, owner);
  }

  /**
   * Sign request plus the QR as SVG: `document` goes to the person of the
   * session `owner`; `options.address` binds the request to the profile
   * the person signed in with. Throws `SignDocumentError` for a document
   * the app would refuse to show, and without the `sign` option.
   */
  async initSign(
    document: SignDocument | string,
    owner: string,
    ctx?: RequestContext,
    options?: SignInitOptions,
  ): Promise<SignInit & { qrSvg?: string }> {
    const init = await this.signing().init(document, owner, ctx, options);
    if (this.options.qr === false) return init;
    const qrSvg = await QRCode.toString(init.payloadUrl, { type: 'svg', margin: 0, errorCorrectionLevel: 'H' });
    return { ...init, qrSvg };
  }

  handleSignEnvelope(body: string, lang: Lang): Promise<SignReply> {
    return this.signing().handleEnvelope(body, lang);
  }

  /** The state for the page; a signed request carries the six values a
   *  check needs: the site, the address, the sid, the document, the key
   *  and the signature. */
  pollSign(sid: string, owner: string): Promise<SignPoll> {
    return this.signing().poll(sid, owner);
  }

  /** The page closed the request before a signature arrived, see `SkSign.decline`. */
  declineSign(sid: string, owner: string): Promise<void> {
    return this.signing().decline(sid, owner);
  }

  /** Public information about the service (`GET target`). */
  target(loginUrl: string, requestUrl?: string): TargetInfo {
    return this.login.targetInfo(loginUrl, this.request ? requestUrl : undefined);
  }

  private signing(): SkSign {
    if (!this.sign) throw new Error('SkLoginModule: signing documents is not configured (`sign` option)');
    return this.sign;
  }

  private saving(): SkSave {
    if (!this.save) throw new Error('SkLoginModule: saving to the vault is not configured (`save` option)');
    return this.save;
  }

  private dataRequest(): SkDataRequest {
    if (!this.request) throw new Error('SkLoginModule: data requests are not configured (`dataRequest` option)');
    return this.request;
  }
}
