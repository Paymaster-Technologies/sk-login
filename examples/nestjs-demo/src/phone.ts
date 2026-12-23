// Secret Keeper app emulation for development without a phone: given a
// sid, it does what sendSkLogin does in the app: request, challenge
// parsing, code. Enabled with DEMO_FAKE_PHONE=1, not needed in production.
//
//   POST /demo/phone?sid=…           request + code: the sign-in completes right away
//   POST /demo/phone?sid=…&show=1    request only, the code is returned in the reply
//                                    (to test manual entry)
//   POST /demo/phone?sid=…&cancel=1  request + cancel
//   POST /demo/phone-data?sid=…&kind=…  data request: sk-data-request, then sk-data
//                                    with a sample record of that kind (&cancel=1 cancels);
//                                    &fields=k1,k2 as in the link when the page narrowed the request.
//                                    With the demo's own type (kind=<host>:gift-card) the reply is a
//                                    packet with a made-up record of that type, as the app would send
//                                    back a record the site gave to the vault
//   POST /demo/phone-save?sid=…      saving to the vault: sk-save-request, sk-save-claim (repeated while
//                                    the page shows the code and waits for "Hand over"), then sk-save-done;
//                                    &cancel=1 declines in the app after the records arrived. The reply
//                                    names the records, never their values.
//   POST /demo/phone-sign?sid=…      signing a document: sk-sign-request, sk-sign-claim, then sk-sign with
//                                    a signature made by the key of the fake phone; &cancel=1 declines
//                                    after the document arrived, &forge=1 signs another document (the
//                                    server answers `bad-signature`)

import { Controller, Inject, Post, Query, Res } from '@nestjs/common';
import {
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  isKind,
  loginMeta,
  requestMeta,
  requestSet,
  saveMeta,
  signDocument,
  signMeta,
} from '@paymastech/sk-login-core';
import { SkLoginService } from '@paymastech/sk-login-nestjs';

const phone = deriveIdentityKeys(generateMnemonic());

/** A sample vault record of each kind. The card keeps its CVV in the vault;
 *  the app sends only the keys of the request set, and `cvv` is never one. */
/** What the fake phone sends back for the demo's own type: a made-up
 *  record, as if the site had saved it to the vault before. */
const ownRecord = (type: string, keys: readonly string[]) => ({
  type,
  typeName: 'Gift card',
  title: 'Gift card for 30 USD',
  fields: [
    { key: 'number', name: 'Number', value: '4400 1234' },
    { key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' },
    { name: 'Terms', value: 'One purchase.\nNot combined with other cards.', type: 'multiline' },
  ].filter((field) => keys.length === 0 || (field.key !== undefined && keys.includes(field.key))),
});

const samples: Record<string, Record<string, string>> = {
  'login-password': { site: 'example.com', login: 'ivan', password: 'p@ss-w0rd' },
  'card-details': { holder: 'IVAN IVANOV', pan: '4111 1111 1111 1111', exp: '12/29', cvv: '123' },
  'personal-data': { name: 'Ivan Ivanov', birthdate: '1990-01-31', phone: '+7 900 000-00-00', email: 'ivan@example.com' },
};

@Controller('demo')
export class FakePhoneController {
  constructor(@Inject(SkLoginService) private readonly sk: SkLoginService) {}

  @Post('phone')
  async act(@Query('sid') sid: string, @Query('show') show: string | undefined, @Query('cancel') cancel: string | undefined, @Res() res: any) {
    const target = this.sk.login.target;
    const to = this.sk.serverAddress;
    const envelope = (type: string, plaintext = '', challenge?: number) =>
      encryptEnvelope({ sender: phone, recipientAddress: to, plaintext, meta: loginMeta(target, type, sid, challenge) });
    try {
      const reply = await this.sk.handleEnvelope(envelope('sk-login', '', 2), 'ru');
      if (reply.kind !== 'challenge') throw new Error(reply.kind);
      const content = decryptEnvelope({ recipient: phone, armored: extractArmor(reply.armored) });
      const { code, items } = JSON.parse(content.text) as { code: string; items: unknown[] };
      if (cancel) {
        await this.sk.handleEnvelope(envelope('sk-login-cancel'), 'ru');
        return res.type('application/json').send(JSON.stringify({ cancelled: true, items }));
      }
      if (show) return res.type('application/json').send(JSON.stringify({ code, items }));
      await this.sk.handleEnvelope(envelope('sk-login-code', code), 'ru');
      res.type('application/json').send(JSON.stringify({ sent: true, items, address: phone.address }));
    } catch (e) {
      res.status(400).type('application/json').send(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
    }
  }

  @Post('phone-data')
  async data(
    @Query('sid') sid: string,
    @Query('kind') kind: string,
    @Query('fields') asked: string | undefined,
    @Query('cancel') cancel: string | undefined,
    @Res() res: any,
  ) {
    const target = this.sk.login.target;
    const to = this.sk.serverAddress;
    try {
      // The request set as the app reads it from the link: `fields` or,
      // without it or with an empty value, the whole dictionary (for the
      // service's own type, the whole record). Both envelopes declare it
      // in meta.
      const fields = requestSet(kind, asked ? asked.split(',') : undefined);
      if (!fields) throw new Error('unknown kind or unsupported fields');
      const envelope = (type: string, plaintext: string, extra: { code?: string; challenge?: number } = {}) =>
        encryptEnvelope({ sender: phone, recipientAddress: to, plaintext, meta: requestMeta(target, type, sid, kind, { fields, ...extra }) });
      const reply = await this.sk.handleDataEnvelope(envelope('sk-data-request', '', { challenge: 2 }), 'ru');
      if (reply.kind !== 'challenge') throw new Error(reply.kind);
      const content = decryptEnvelope({ recipient: phone, armored: extractArmor(reply.armored) });
      const { code, items } = JSON.parse(content.text) as { code: string; items: unknown[] };
      if (cancel) {
        const meta = JSON.stringify({ type: 'sk-data-cancel', data: { target, v: 1, sid } });
        await this.sk.handleDataEnvelope(encryptEnvelope({ sender: phone, recipientAddress: to, plaintext: '', meta }), 'ru');
        return res.type('application/json').send(JSON.stringify({ cancelled: true, items }));
      }
      // A dictionary kind is answered by the values, the service's own type by a packet with the one record.
      const text = isKind(kind)
        ? JSON.stringify(Object.fromEntries(fields.filter((key) => key in samples[kind]).map((key) => [key, samples[kind][key]])))
        : JSON.stringify({ v: 1, records: [ownRecord(kind, fields)] });
      await this.sk.handleDataEnvelope(envelope('sk-data', text, { code }), 'ru');
      res.type('application/json').send(JSON.stringify({ sent: true, items, address: phone.address }));
    } catch (e) {
      res.status(400).type('application/json').send(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
    }
  }

  @Post('phone-save')
  async save(@Query('sid') sid: string, @Query('cancel') cancel: string | undefined, @Res() res: any) {
    const save = this.sk.save;
    const to = this.sk.serverAddress;
    try {
      if (!save) throw new Error('saving is not configured');
      const envelope = (type: string, extra: { code?: string; challenge?: number; saved?: number } = {}) =>
        encryptEnvelope({ sender: phone, recipientAddress: to, plaintext: '', meta: saveMeta(save.target, type, sid, extra) });
      const first = await save.handleEnvelope(envelope('sk-save-request', { challenge: 2 }), 'en');
      if (first.kind !== 'challenge') throw new Error(first.kind);
      const challenge = decryptEnvelope({ recipient: phone, armored: extractArmor(first.armored) });
      const { code } = JSON.parse(challenge.text) as { code: string };
      // The app repeats the same claim every two seconds while the page
      // shows the code; here for a minute at most.
      let reply = await save.handleEnvelope(envelope('sk-save-claim', { code }), 'en');
      const waited = reply.kind === 'waiting';
      if (waited) console.log(`fake phone: the code is ${code}, press "Hand over" on the page`);
      for (let i = 0; reply.kind === 'waiting' && i < 60; i++) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        reply = await save.handleEnvelope(envelope('sk-save-claim', { code }), 'en');
      }
      if (reply.kind !== 'packet') throw new Error(reply.kind);
      const packet = JSON.parse(decryptEnvelope({ recipient: phone, armored: extractArmor(reply.armored) }).text) as {
        records: { type: string; typeName: string; title?: string; fields: unknown[] }[];
      };
      const records = packet.records.map((r) => ({ type: r.type, typeName: r.typeName, title: r.title, fields: r.fields.length }));
      if (cancel) {
        await save.handleEnvelope(envelope('sk-save-cancel'), 'en');
        return res.type('application/json').send(JSON.stringify({ cancelled: true, code, waited, records }));
      }
      await save.handleEnvelope(envelope('sk-save-done', { saved: packet.records.length }), 'en');
      res.type('application/json').send(JSON.stringify({ saved: packet.records.length, code, waited, records, address: phone.address }));
    } catch (e) {
      res.status(400).type('application/json').send(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
    }
  }

  @Post('phone-sign')
  async sign(@Query('sid') sid: string, @Query('cancel') cancel: string | undefined, @Query('forge') forge: string | undefined, @Res() res: any) {
    const sign = this.sk.sign;
    const to = this.sk.serverAddress;
    try {
      if (!sign) throw new Error('signing is not configured');
      const envelope = (type: string, extra: { code?: string; challenge?: number } = {}, plaintext = '') =>
        encryptEnvelope({ sender: phone, recipientAddress: to, plaintext, meta: signMeta(sign.target, type, sid, extra) });
      const first = await sign.handleEnvelope(envelope('sk-sign-request', { challenge: 2 }), 'en');
      if (first.kind !== 'challenge') throw new Error(first.kind);
      const challenge = decryptEnvelope({ recipient: phone, armored: extractArmor(first.armored) });
      const { code, items } = JSON.parse(challenge.text) as { code: string; items: unknown[] };
      const second = await sign.handleEnvelope(envelope('sk-sign-claim', { code }), 'en');
      if (second.kind !== 'order') throw new Error(second.kind);
      const order = JSON.parse(decryptEnvelope({ recipient: phone, armored: extractArmor(second.armored) }).text) as { document: string };
      // The app shows the document here and asks the person, then the PIN.
      if (cancel) {
        await sign.handleEnvelope(envelope('sk-sign-cancel'), 'en');
        return res.type('application/json').send(JSON.stringify({ cancelled: true, items, document: order.document }));
      }
      // The site and the sid in the message are the ones from the link: here the target of the service.
      const signature = signDocument(phone, sign.target, sid, forge ? `${order.document} ` : order.document);
      const reply = JSON.stringify({
        v: 1,
        signatures: [
          {
            address: phone.address,
            publicKey: Buffer.from(phone.ed25519Public).toString('base64url'),
            signature: Buffer.from(signature).toString('base64url'),
          },
        ],
      });
      await sign.handleEnvelope(envelope('sk-sign', {}, reply), 'en');
      res.type('application/json').send(JSON.stringify({ signed: true, items, address: phone.address }));
    } catch (e) {
      res.status(400).type('application/json').send(JSON.stringify({ error: e instanceof Error ? e.message : String(e) }));
    }
  }
}
