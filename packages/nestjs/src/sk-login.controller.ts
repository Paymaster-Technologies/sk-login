import { Body, Controller, Get, Inject, Logger, Post, Query, Req, Res, type Type } from '@nestjs/common';
import {
  LoginError,
  SavePacketError,
  SignDocumentError,
  contextFromHeaders,
  requestSet,
  langFromAcceptLanguage,
} from '@paymastech/sk-login-core';

import {
  DEFAULT_DATA_MAX_BODY,
  DEFAULT_MAX_BODY,
  SK_LOGIN_ENDPOINT,
  SK_LOGIN_OPTIONS,
  SK_REQUEST_ENDPOINT,
  SK_SAVE_ENDPOINT,
  SK_SIGN_ENDPOINT,
  type SkLoginModuleOptions,
} from './options.js';
import { SkLoginService } from './sk-login.service.js';

/** Platform reply (Express `Response` or Fastify `FastifyReply`): the common subset. */
interface Reply {
  status(code: number): Reply;
  header(name: string, value: string): Reply;
  type(value: string): Reply;
  send(body?: unknown): unknown;
}

/**
 * The app's endpoints at the root of the application, where Secret Keeper
 * derives them from the site (protocol § 4.5-4.9; an application below the
 * root of its host names its path in `target.site` and gets these routes
 * under that path from its global prefix or its proxy):
 *
 *   POST sk/login       raw text/plain envelope;
 *                       200 challenge envelope | 200 {sent:true} | 204 (cancel) | 4xx {error, message}
 *   POST sk/request     raw envelope (only with `dataRequest`); 200 challenge envelope | 204 | 4xx {error, message}
 *   POST sk/save        raw envelope (only with `save`); 200 challenge or packet envelope | 202 (the page
 *                       has not confirmed yet) | 204 (done, cancel) | 4xx {error, message}
 *   POST sk/sign        raw envelope (only with `sign`); 200 challenge or order envelope | 204 (the
 *                       signature is accepted, cancel) | 4xx {error, message}
 *
 * The page's routes under a prefix (`api/sk` by default), the contract the
 * widget expects:
 *
 *   POST init           request: sid, payloadUrl, schemeUrl, ttlMs, qrSvg (widget)
 *   GET  status?sid=    poll from the browser: {state[, reason][, ...onAuthenticated]}
 *   POST code           manual code entry {sid, code}: 200 {ok[, ...]} | 403 {denied, reason} | 4xx {error}
 *   GET  target         public information about the service
 *   POST request/init   {kind, fields?} from a page with a session: sid, fields, payloadUrl, schemeUrl, ttlMs, qrSvg
 *   GET  request/status?sid=  poll by the owner: {state} | {state:'filled', values, sender, filledAt} once
 *                             (a request for the service's own type also carries `record`)
 *   POST save/init      {…} from a page with a session, passed to `save.offer`: sid, count, bound, payloadUrl,
 *                       schemeUrl, ttlMs, qrSvg
 *   GET  save/status?sid=     poll by the owner: {state[, code, sender][, saved]}
 *   POST save/approve, save/decline  {sid} by the owner: 204 | 4xx {error}
 *   POST sign/init      {…} from a page with a session, passed to `sign.offer`: sid, document, bound,
 *                       payloadUrl, schemeUrl, ttlMs, qrSvg
 *   GET  sign/status?sid=     poll by the owner: {state[, sender]} | {state:'signed', site, address,
 *                       sid, document, publicKey, signature}
 *   POST sign/decline   {sid} by the owner, the page closed the request before a signature
 *                       arrived: 204 | 4xx {error}
 *   POST login, data    aliases of sk/login and sk/request from the time the endpoints were
 *                       per-service entries in the app; older app builds still post here
 *
 * The class is created by a factory so that the prefix can be a module parameter.
 */
export function createSkLoginController(prefix: string): Type<unknown> {
  const p = (route: string) => `${prefix.replace(/^\/|\/$/g, '')}/${route}`;

  @Controller()
  class SkLoginController {
    private readonly log = new Logger('SkLogin');

    constructor(
      @Inject(SkLoginService) private readonly sk: SkLoginService,
      @Inject(SK_LOGIN_OPTIONS) private readonly options: SkLoginModuleOptions,
    ) {}

    @Post(p('init'))
    async init(@Req() req: any, @Res() res: Reply) {
      const ctx = contextFromHeaders((n) => req.headers?.[n], remoteAddress(req), this.options.trustProxy ?? true);
      const init = await this.sk.init(ctx);
      json(res, 200, init);
    }

    @Post([SK_LOGIN_ENDPOINT, p('login')])
    async login(@Req() req: any, @Res() res: Reply) {
      const lang = langFromAcceptLanguage(req.headers?.['accept-language']);
      let body: string;
      try {
        body = await rawBody(req, this.options.maxBodyBytes ?? DEFAULT_MAX_BODY);
      } catch {
        return json(res, 413, { error: 'bad-envelope', message: 'body too large' });
      }
      try {
        const reply = await this.sk.handleEnvelope(body, lang);
        // One line per envelope: the app swallows refusals (especially on
        // cancel), so the server log is the only place where the outcome is visible.
        this.log.log(reply.kind);
        if (reply.kind === 'challenge') {
          res.status(200).header('cache-control', 'no-store').type('text/plain; charset=utf-8').send(reply.armored);
          return;
        }
        if (reply.kind === 'cancelled') {
          res.status(204).header('cache-control', 'no-store').send();
          return;
        }
        json(res, 200, { sent: true });
      } catch (e) {
        if (e instanceof LoginError) {
          this.log.log(`${e.status} ${e.code}: ${e.message}`);
          return json(res, e.status, { error: e.code, message: e.message });
        }
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal', message: 'internal error' });
      }
    }

    @Get(p('status'))
    async status(@Query('sid') sid: string | undefined, @Req() req: any, @Res() res: Reply) {
      const result = await this.sk.poll(sid ?? '');
      if (result.state === 'authenticated') {
        const extra = await this.options.onAuthenticated?.(result.user, { req, res });
        return json(res, 200, { state: 'authenticated', ...extra });
      }
      if (result.state === 'denied') return json(res, 200, { state: 'denied', reason: result.reason });
      json(res, 200, result.expiresInMs === undefined ? { state: result.state } : { state: result.state, expiresInMs: result.expiresInMs });
    }

    @Post(p('code'))
    async code(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      const p = (payload ?? {}) as { sid?: unknown; code?: unknown };
      if (typeof p.sid !== 'string' || typeof p.code !== 'string') return json(res, 400, { error: 'bad-json' });
      const lang = langFromAcceptLanguage(req.headers?.['accept-language']);
      try {
        const user = await this.sk.submitCode(p.sid, p.code, lang);
        const extra = await this.options.onAuthenticated?.(user, { req, res });
        json(res, 200, { ok: true, ...extra });
      } catch (e) {
        if (e instanceof LoginError) {
          // The widget takes the refusal text from its own dictionary by reason.
          if (e.code === 'access-denied') return json(res, 403, { denied: true, reason: e.reason, message: e.message });
          return json(res, e.status, { error: e.code });
        }
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal' });
      }
    }

    @Get(p('target'))
    target(@Req() req: any, @Res() res: Reply) {
      // A site's endpoints follow from the site itself: that is where the app
      // posts, whatever host answers this request. An embedded id has its
      // URLs built into the app; show ours.
      const site = this.sk.login.site;
      const root = site ? `https://${site}` : (this.options.target.publicUrl?.replace(/\/$/, '') ?? originOf(req));
      res
        .status(200)
        .type('application/json')
        .send(JSON.stringify(this.sk.target(`${root}/${SK_LOGIN_ENDPOINT}`, `${root}/${SK_REQUEST_ENDPOINT}`), null, 2));
    }

    @Post(p('request/init'))
    async requestInit(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      if (!this.options.dataRequest) return notConfigured(res);
      const owner = await this.options.dataRequest.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      const { kind, fields } = (payload ?? {}) as { kind?: unknown; fields?: unknown };
      // A record type of the protocol dictionary or the service's own type
      // (a record this site gave to the vault comes back).
      if (typeof kind !== 'string' || !requestSet(kind)) return json(res, 400, { error: 'bad-kind' });
      // The page may narrow the request to some keys of the kind dictionary
      // (for an own type, to some `key`s of the record), nothing else; no
      // list or an empty one asks for the whole dictionary or record.
      const set = requestSet(kind, fields);
      if (!set) return json(res, 400, { error: 'bad-fields' });
      const ctx = contextFromHeaders((n) => req.headers?.[n], remoteAddress(req), this.options.trustProxy ?? true);
      const items = await this.options.dataRequest.items?.({ req, res }, kind);
      json(res, 200, await this.sk.initRequest(kind, owner, ctx, Array.isArray(fields) && fields.length ? set : undefined, items));
    }

    @Get(p('request/status'))
    async requestStatus(@Query('sid') sid: string | undefined, @Req() req: any, @Res() res: Reply) {
      if (!this.options.dataRequest) return notConfigured(res);
      const owner = await this.options.dataRequest.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      json(res, 200, await this.sk.pollRequest(sid ?? '', owner));
    }

    @Post([SK_REQUEST_ENDPOINT, p('data')])
    async data(@Req() req: any, @Res() res: Reply) {
      if (!this.options.dataRequest) return notConfigured(res);
      const lang = langFromAcceptLanguage(req.headers?.['accept-language']);
      let body: string;
      try {
        body = await rawBody(req, this.options.dataRequest.maxBodyBytes ?? DEFAULT_DATA_MAX_BODY);
      } catch {
        return json(res, 413, { error: 'bad-envelope', message: 'body too large' });
      }
      try {
        const reply = await this.sk.handleDataEnvelope(body, lang);
        this.log.log(`data ${reply.kind}`);
        if (reply.kind === 'challenge') {
          res.status(200).header('cache-control', 'no-store').type('text/plain; charset=utf-8').send(reply.armored);
          return;
        }
        // filled and cancelled: the values wait for the page, nothing for the app.
        res.status(204).header('cache-control', 'no-store').send();
      } catch (e) {
        if (e instanceof LoginError) {
          this.log.log(`data ${e.status} ${e.code}: ${e.message}`);
          return json(res, e.status, { error: e.code, message: e.message });
        }
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal', message: 'internal error' });
      }
    }

    @Post(p('save/init'))
    async saveInit(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      const save = this.options.save;
      if (!save?.offer) return saveNotConfigured(res);
      const owner = await save.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      const offer = await save.offer({ req, res }, payload);
      if (!offer) return json(res, 404, { error: 'nothing-to-save' });
      const ctx = contextFromHeaders((n) => req.headers?.[n], remoteAddress(req), this.options.trustProxy ?? true);
      try {
        json(res, 200, await this.sk.initSave(offer.records, owner, ctx, { address: offer.address, items: offer.items }));
      } catch (e) {
        if (!(e instanceof SavePacketError)) throw e;
        // The service's own records do not fit the format: its developer reads the log.
        this.log.error(e.message);
        json(res, 500, { error: e.code });
      }
    }

    @Get(p('save/status'))
    async saveStatus(@Query('sid') sid: string | undefined, @Req() req: any, @Res() res: Reply) {
      const save = this.options.save;
      if (!save) return saveNotConfigured(res);
      const owner = await save.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      json(res, 200, await this.sk.pollSave(sid ?? '', owner));
    }

    @Post(p('save/approve'))
    saveApprove(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      return this.saveAnswer(payload, req, res, (sid, owner) => this.sk.approveSave(sid, owner));
    }

    @Post(p('save/decline'))
    saveDecline(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      return this.saveAnswer(payload, req, res, (sid, owner) => this.sk.declineSave(sid, owner));
    }

    /** The person's answer on the page: "Hand over" or "Decline". */
    private saveAnswer(payload: unknown, req: any, res: Reply, answer: (sid: string, owner: string) => Promise<void>) {
      const save = this.options.save;
      if (!save) return saveNotConfigured(res);
      return this.ownerAnswer(save, payload, req, res, answer);
    }

    /** A step the page takes on its own request (`{sid}` in the body): only the session that opened it. */
    private async ownerAnswer(
      flow: { owner: (http: { req: any; res: any }) => string | undefined | Promise<string | undefined> },
      payload: unknown,
      req: any,
      res: Reply,
      answer: (sid: string, owner: string) => Promise<void>,
    ) {
      const owner = await flow.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      const sid = (payload as { sid?: unknown } | undefined)?.sid;
      if (typeof sid !== 'string') return json(res, 400, { error: 'bad-json' });
      try {
        await answer(sid, owner);
        res.status(204).header('cache-control', 'no-store').send();
      } catch (e) {
        if (e instanceof LoginError) return json(res, e.status, { error: e.code });
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal' });
      }
    }

    @Post(SK_SAVE_ENDPOINT)
    async save(@Req() req: any, @Res() res: Reply) {
      if (!this.options.save) return saveNotConfigured(res);
      const lang = langFromAcceptLanguage(req.headers?.['accept-language']);
      let body: string;
      try {
        body = await rawBody(req, this.options.save.maxBodyBytes ?? DEFAULT_MAX_BODY);
      } catch {
        return json(res, 413, { error: 'bad-envelope', message: 'body too large' });
      }
      try {
        const reply = await this.sk.handleSaveEnvelope(body, lang);
        // The kind only: the packet is never logged.
        this.log.log(`save ${reply.kind}`);
        if (reply.kind === 'challenge' || reply.kind === 'packet') {
          res.status(200).header('cache-control', 'no-store').type('text/plain; charset=utf-8').send(reply.armored);
          return;
        }
        // waiting: the page has not confirmed yet, the app repeats the claim.
        res.status(reply.kind === 'waiting' ? 202 : 204).header('cache-control', 'no-store').send();
      } catch (e) {
        if (e instanceof LoginError) {
          this.log.log(`save ${e.status} ${e.code}: ${e.message}`);
          return json(res, e.status, { error: e.code, message: e.message });
        }
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal', message: 'internal error' });
      }
    }

    @Post(p('sign/init'))
    async signInit(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      const sign = this.options.sign;
      if (!sign?.offer) return signNotConfigured(res);
      const owner = await sign.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      const offer = await sign.offer({ req, res }, payload);
      if (!offer) return json(res, 404, { error: 'nothing-to-sign' });
      const ctx = contextFromHeaders((n) => req.headers?.[n], remoteAddress(req), this.options.trustProxy ?? true);
      try {
        json(res, 200, await this.sk.initSign(offer.document, owner, ctx, { address: offer.address, items: offer.items }));
      } catch (e) {
        if (!(e instanceof SignDocumentError)) throw e;
        // The service's own document does not fit the format: its developer reads the log.
        this.log.error(e.message);
        json(res, 500, { error: e.code });
      }
    }

    @Get(p('sign/status'))
    async signStatus(@Query('sid') sid: string | undefined, @Req() req: any, @Res() res: Reply) {
      const sign = this.options.sign;
      if (!sign) return signNotConfigured(res);
      const owner = await sign.owner({ req, res });
      if (!owner) return json(res, 401, { error: 'unauthorized' });
      json(res, 200, await this.sk.pollSign(sid ?? '', owner));
    }

    @Post(p('sign/decline'))
    signDecline(@Body() payload: unknown, @Req() req: any, @Res() res: Reply) {
      const sign = this.options.sign;
      if (!sign) return signNotConfigured(res);
      return this.ownerAnswer(sign, payload, req, res, (sid, owner) => this.sk.declineSign(sid, owner));
    }

    @Post(SK_SIGN_ENDPOINT)
    async sign(@Req() req: any, @Res() res: Reply) {
      if (!this.options.sign) return signNotConfigured(res);
      const lang = langFromAcceptLanguage(req.headers?.['accept-language']);
      let body: string;
      try {
        body = await rawBody(req, this.options.sign.maxBodyBytes ?? DEFAULT_MAX_BODY);
      } catch {
        return json(res, 413, { error: 'bad-envelope', message: 'body too large' });
      }
      try {
        const reply = await this.sk.handleSignEnvelope(body, lang);
        // The kind only: the document is never logged.
        this.log.log(`sign ${reply.kind}`);
        if (reply.kind === 'challenge' || reply.kind === 'order') {
          res.status(200).header('cache-control', 'no-store').type('text/plain; charset=utf-8').send(reply.armored);
          return;
        }
        // signed and cancelled: nothing for the app but the status.
        res.status(204).header('cache-control', 'no-store').send();
      } catch (e) {
        if (e instanceof LoginError) {
          this.log.log(`sign ${e.status} ${e.code}: ${e.message}`);
          return json(res, e.status, { error: e.code, message: e.message });
        }
        // `onSigned` failed: the app tells the person that the outcome is unknown.
        this.log.error('unexpected', e instanceof Error ? e.stack : String(e));
        json(res, 500, { error: 'internal', message: 'internal error' });
      }
    }
  }
  return SkLoginController;
}

function notConfigured(res: Reply): void {
  json(res, 404, { error: 'not-configured', message: 'data requests are not enabled on this service' });
}

function saveNotConfigured(res: Reply): void {
  json(res, 404, { error: 'not-configured', message: 'saving to the vault is not enabled on this service' });
}

function signNotConfigured(res: Reply): void {
  json(res, 404, { error: 'not-configured', message: 'signing documents is not enabled on this service' });
}

function json(res: Reply, status: number, body: unknown): void {
  res.status(status).header('cache-control', 'no-store').type('application/json').send(JSON.stringify(body));
}

function remoteAddress(req: any): string | undefined {
  return req.socket?.remoteAddress ?? req.raw?.socket?.remoteAddress ?? req.ip;
}

function originOf(req: any): string {
  const h = req.headers ?? {};
  const proto = String(h['x-forwarded-proto'] ?? (req.protocol || 'http')).split(',')[0].trim();
  const host = String(h['x-forwarded-host'] ?? h.host ?? 'localhost').split(',')[0].trim();
  return `${proto}://${host}`;
}

/**
 * Envelope body as a string. Express without `express.text()` does not read
 * the stream, so we read it ourselves (`req` is the stream). Fastify and
 * Nest's `rawBody: true` put the already read body into `req.body` / `req.rawBody`.
 */
async function rawBody(req: any, limit: number): Promise<string> {
  if (typeof req.body === 'string') return sized(req.body, limit);
  if (req.rawBody) return sized(Buffer.from(req.rawBody).toString('utf8'), limit);
  const stream = typeof req.on === 'function' ? req : req.raw;
  if (!stream || typeof stream.on !== 'function') return '';
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream as AsyncIterable<Buffer | string>) {
    const b = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += b.length;
    if (total > limit) throw new Error('body too large');
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sized(body: string, limit: number): string {
  if (Buffer.byteLength(body) > limit) throw new Error('body too large');
  return body;
}
