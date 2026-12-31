import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  checkAction, createCard, decode, hash, readAvowHeaders, verifyReceiptChain, verifyWitnessedReceipt,
  type GrantLimits, type ReceiptPayload,
} from '@avowprotocol/sdk';
import { buildGateway } from '../src/app.js';
import { loadConfig, validateConfig, type MessagesConfig } from '../src/config.js';
import type { RegistryClient } from '../src/registry-client.js';
import { memoryStore, type Store } from '../src/store.js';
import { canonicalText, isStopKeyword, verifyLines } from '../src/text.js';
import { AGENT_ID, GATEWAY_ID, SALT, TOKEN, TOKEN_SHA, world, type World } from './fixtures.js';

const auth = { authorization: `Bearer ${TOKEN}` };
const TO = '+919876543210';
const EMAIL = 'Asha.Patient@Mail.example';
const CHANNELS = [
  { type: 'voice', numbers: ['+918031904402'] }, { type: 'whatsapp', numbers: ['+918031904402'] },
  { type: 'sms', numbers: ['+918031904402'] }, { type: 'email' },
];
const SCOPES = ['call.place', 'message.send:whatsapp', 'message.send:sms', 'message.send:email', 'optout.record'];
const MESSAGES: MessagesConfig = {
  channels: ['sms', 'whatsapp', 'email'], verify_line: { en: 'Check this message is genuine: {url}', hi: 'Code {code}: {url}' },
  email: { from_domains: ['clinic.example'], sign_headers: true }, stop_words: {},
};

function fakeRegistry(): RegistryClient & { intents: string[] } {
  const intents: string[] = [];
  return {
    intents,
    async registerIntent(jws) { intents.push(jws); const c = String(482913 + intents.length - 1); return { code: c, verify_url: `https://avowprotocol.dev/v/${c}`, expires_at: decode<{ exp: number }>(jws).payload.exp }; },
    async postLogHead(jws) { return { seq: decode<ReceiptPayload>(jws).payload.seq, hash: 'sha256:x' }; },
  };
}

async function setup(opts: { limits?: GrantLimits; messages?: MessagesConfig | null; store?: Store; logs?: string[] } = {}) {
  const w: World = await world({ channels: CHANNELS, scopes: SCOPES, ...(opts.limits ? { limits: opts.limits } : {}) });
  const agent = await w.load(opts.messages === null ? {} : { messages: opts.messages ?? MESSAGES });
  const store = opts.store ?? memoryStore();
  const registry = fakeRegistry();
  const app = buildGateway({
    gatewayId: GATEWAY_ID, gatewayName: 'Clinic gateway', gatewaySigner: w.gatewayKey, agents: [agent], store, registry,
    salt: SALT, platformTokens: [TOKEN_SHA], isRevoked: async () => false,
    ...(opts.logs ? { logger: { level: 'debug', stream: { write: (l: string) => { opts.logs!.push(l); } } } } : {}),
  });
  const post = (url: string, payload: unknown = {}) => app.inject({ method: 'POST', url, payload: payload as object, headers: auth });
  const receipts = async () => (await app.inject({ url: '/v1/receipts', headers: auth })).json().receipts as string[];
  const payloads = async () => (await receipts()).map((r) => decode<ReceiptPayload & { subject?: string }>(r).payload);
  return { w, app, store, registry, post, receipts, payloads };
}

const msg = (over: Record<string, unknown> = {}) => ({
  agent: AGENT_ID, message_ref: 'm-1', channel: 'sms', to: TO, from: '+918031904402', purpose: 'appointment',
  purpose_text: 'Appointment reminder', basis: 'contract', basis_ref: 'appt:GL-1', body: 'Your appointment is on Friday at 10.', ...over,
});
const call = (over: Record<string, unknown> = {}) => ({ agent: AGENT_ID, call_ref: 'c-1', to: TO, purpose: 'appointment', ...over });

describe('gateway messages', () => {
  it('allows an SMS: signed intent with the sms channel, code, verify line per language; no headers', async () => {
    const { post, registry } = await setup();
    const r = await post('/v1/messages', msg());
    expect(r.statusCode, r.body).toBe(200);
    const a = r.json();
    expect(a).toMatchObject({ result: 'allow', code: '482913', verify_url: 'https://avowprotocol.dev/v/482913' });
    expect(a.verify_line).toEqual({ en: 'Check this message is genuine: https://avowprotocol.dev/v/482913', hi: 'Code 482913: https://avowprotocol.dev/v/482913' });
    expect(a.headers).toBeUndefined();
    expect(a.first_body_hash).toBeUndefined();
    const intent = decode<any>(registry.intents[0]!).payload;
    expect(intent).toMatchObject({ iss: AGENT_ID, channel: 'sms', purpose: 'appointment', ref: 'msg:m-1', to: { type: 'tel', value: TO } });
    expect(await hash(registry.intents[0]!)).toBe(a.intent_hash);
  });

  it('validates input; an agent without a messages section cannot send (old configs keep working)', async () => {
    const { post } = await setup();
    expect((await post('/v1/messages', msg({ channel: 'fax' }))).statusCode).toBe(400);
    expect((await post('/v1/messages', msg({ to: '98765' }))).statusCode).toBe(400);
    expect((await post('/v1/messages', msg({ channel: 'email', to: EMAIL }))).statusCode).toBe(400); // no from
    expect((await post('/v1/messages', msg({ channel: 'email', to: EMAIL, from: 'x@other.example' }))).statusCode).toBe(400);
    expect((await post('/v1/messages', msg({ body_hash: 'sha256:abc' }))).statusCode).toBe(400);
    expect((await post('/v1/messages', msg({ body_hash: await hash('something else') }))).statusCode).toBe(400);
    const off = await setup({ messages: null });
    expect((await off.post('/v1/messages', msg())).json()).toMatchObject({ result: 'deny', reason: 'channel_not_allowed' });
    expect((await off.post('/v1/calls', call())).json().result).toBe('allow');
  });

  it('WhatsApp outside the grant hours is denied, with a denied receipt and no code', async () => {
    const h = (new Date().getUTCHours() + 2) % 24;
    const hh = String(h).padStart(2, '0');
    const { post, registry, payloads } = await setup({ limits: { hours: { from: `${hh}:00`, to: `${hh}:30`, tz: 'UTC' } } });
    const r = (await post('/v1/messages', msg({ channel: 'whatsapp' }))).json();
    expect(r).toMatchObject({ result: 'deny', reason: 'outside_hours' });
    expect(registry.intents).toHaveLength(0);
    expect((await payloads())[0]).toMatchObject({ action: 'message.send:whatsapp', outcome: 'denied', subject: AGENT_ID, detail: { code: 'outside_hours' } });
  });

  it('countries apply to numbers, not to email', async () => {
    const { post } = await setup({ limits: { countries: ['IN'] } });
    expect((await post('/v1/messages', msg({ to: '+447700900123' }))).json()).toMatchObject({ result: 'deny', reason: 'country_not_allowed' });
    expect((await post('/v1/messages', msg({ message_ref: 'e', channel: 'email', to: EMAIL, from: 'care@clinic.example' }))).json().result).toBe('allow');
  });

  it('an opted-out number is denied on every channel; the opt-out from a call covers messages', async () => {
    const { post } = await setup();
    expect((await post('/v1/optouts', { to: TO, agent: AGENT_ID })).json()).toMatchObject({ ok: true, optout: true });
    expect((await post('/v1/messages', msg())).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
    expect((await post('/v1/messages', msg({ message_ref: 'm-2', channel: 'whatsapp' }))).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
    expect((await post('/v1/calls', call())).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
  });

  it('per-person limit is shared with calls: 1 call + 1 message count 2', async () => {
    const { post, store } = await setup({ limits: { max_contacts_per_person: { count: 2, days: 7 } } });
    expect((await post('/v1/calls', call())).json().result).toBe('allow');
    expect((await post('/v1/messages', msg({ channel: 'whatsapp' }))).json().result).toBe('allow');
    expect((await post('/v1/messages', msg({ message_ref: 'm-2' }))).json()).toMatchObject({ result: 'deny', reason: 'limit_exceeded' });
    expect((await post('/v1/calls', call({ call_ref: 'c-2' }))).json()).toMatchObject({ result: 'deny', reason: 'limit_exceeded' });
    expect(await store.countContacts(AGENT_ID, 0)).toBe(2);
  });

  it('per-day limit counts messages too', async () => {
    const { post } = await setup({ limits: { max_contacts_per_day: 1 } });
    expect((await post('/v1/messages', msg())).json().result).toBe('allow');
    expect((await post('/v1/calls', call({ to: '+919800000001' }))).json()).toMatchObject({ result: 'deny', reason: 'limit_exceeded' });
  });

  it('same message_ref: same answer, one code, one count; a different message with that ref is a conflict', async () => {
    const { post, registry, store } = await setup();
    const a = (await post('/v1/messages', msg())).json();
    expect((await post('/v1/messages', msg())).json()).toEqual(a);
    const [x, y] = await Promise.all([post('/v1/messages', msg({ message_ref: 'm-9' })), post('/v1/messages', msg({ message_ref: 'm-9' }))]);
    expect(x.json()).toEqual(y.json());
    expect(registry.intents).toHaveLength(2);
    expect(await store.countContacts(AGENT_ID, 0)).toBe(2);
    expect((await post('/v1/messages', msg({ to: '+919800000002' }))).statusCode).toBe(409);
    expect((await post('/v1/messages', msg({ purpose_text: 'Something else' }))).statusCode).toBe(409);
    expect((await post('/v1/messages', msg({ body: 'Another text' }))).statusCode).toBe(409);
  });

  it('email: Avow headers; the envelope verifies with the SDK against the agent key and binds body_hash', async () => {
    const { post, w } = await setup();
    const text = 'Dear Asha,\r\nyour appointment is on Friday.\r\n\r\n';
    const r = (await post('/v1/messages', msg({ channel: 'email', to: EMAIL, from: 'care@clinic.example', body: text }))).json();
    expect(r.result).toBe('allow');
    expect(Object.keys(r.headers).sort()).toEqual(['Avow-Envelope', 'Avow-Grant', 'Avow-Intent', 'Avow-Verify']);
    expect(r.headers['Avow-Verify']).toBe(r.verify_url);
    const h = readAvowHeaders(r.headers);
    const base = { card: w.cardJws, intent: h.intent!, envelope: h.envelope!, grants: h.grants, resolveKey: w.resolveKey };
    const ok = await checkAction({ ...base, body: canonicalText(text) });
    expect(ok.ok, JSON.stringify(ok)).toBe(true);
    if (ok.ok) {
      expect(ok.envelope).toMatchObject({ iss: AGENT_ID, action: 'message.send:email', to: { type: 'email', value: EMAIL.toLowerCase() } });
      expect(ok.envelope.exp).toBe(ok.intent.exp); // email is read later: the envelope lives as long as the intent
      expect(ok.intent.channel).toBe('email');
    }
    expect(await checkAction({ ...base, body: 'Dear Asha, your appointment is on Saturday.' })).toMatchObject({ ok: false, code: 'body_mismatch' });

    // The usual flow: ask first, put the verify line in the text, then sign the final body.
    const s = (await post('/v1/messages', msg({ message_ref: 'e-2', channel: 'email', to: EMAIL, from: 'care@clinic.example', body: undefined }))).json();
    expect(s.headers['Avow-Envelope']).toBeUndefined();
    const final = `Dear Asha, see you Friday.\n${s.verify_line.en}`;
    expect((await post(`/v1/messages/${s.message}/sign`, { to: 'someone@else.example', body: final })).statusCode).toBe(400);
    const signed = (await post(`/v1/messages/${s.message}/sign`, { to: EMAIL, body: final })).json();
    const ok2 = await checkAction({ card: w.cardJws, intent: s.headers['Avow-Intent'], envelope: signed.headers['Avow-Envelope'], grants: [w.grantJws], body: final, resolveKey: w.resolveKey });
    expect(ok2.ok, JSON.stringify(ok2)).toBe(true);
    // Repeating the first request still gives the intent and the first answer.
    const again = (await post('/v1/messages', msg({ channel: 'email', to: EMAIL, from: 'care@clinic.example', body: text }))).json();
    expect(again.headers['Avow-Intent']).toBe(r.headers['Avow-Intent']);
    expect(again.headers['Avow-Envelope']).toBe(r.headers['Avow-Envelope']);
    expect(again.first_body_hash).toBeUndefined();
  });

  it('results become witnessed receipts; the chain verifies; nothing in receipts or logs is text, number or address', async () => {
    const logs: string[] = [];
    const { post, w, receipts, payloads, app } = await setup({ logs });
    const body = 'Private: your test result is ready.';
    const sms = (await post('/v1/messages', msg({ body }))).json();
    expect((await post(`/v1/messages/${sms.message}/result`, { outcome: 'sent' })).json().ok).toBe(true);
    expect((await post(`/v1/messages/${sms.message}/result`, { outcome: 'sent' })).statusCode).toBe(409);
    expect((await post(`/v1/messages/${sms.message}/result`, { outcome: 'delivered' })).json().ok).toBe(true);
    expect((await post(`/v1/messages/${sms.message}/result`, { outcome: 'failed' })).statusCode).toBe(409);
    const em = (await post('/v1/messages', msg({ message_ref: 'e-1', channel: 'email', to: EMAIL, from: 'care@clinic.example', body }))).json();
    expect((await post(`/v1/messages/${em.message}/result`, { outcome: 'failed' })).json().ok).toBe(true);
    expect((await post('/v1/messages/gw_nope/result', { outcome: 'sent' })).statusCode).toBe(404);

    const ps = await payloads();
    expect(ps.map((p) => `${p.action}:${p.outcome}`)).toEqual(['message.send:sms:done', 'message.send:sms:done', 'message.send:email:failed']);
    expect(ps[0]!.evidence).toEqual([{ type: 'message', hash: await hash(body) }]);
    expect(ps[0]).toMatchObject({ subject: AGENT_ID, intent: sms.intent_hash, detail: { status: 'sent', channel: 'sms', verify_code: 'issued' } });
    expect(ps[1]!.detail).toMatchObject({ status: 'delivered' });

    const rs = await receipts();
    expect(await verifyReceiptChain(rs, { resolveKey: w.resolveKey })).toMatchObject({ ok: true });
    const gatewayCard = await createCard({
      sub: GATEWAY_ID, kind: 'machine', name: 'Clinic gateway', operator: { id: w.operator.iss, name: 'Green Leaf Clinic' }, ai: false,
      purposes: ['support'], max_scopes: [], keys: { keys: [w.gatewayKey.publicJwk] }, gateway: { channels: ['sms', 'whatsapp', 'email'], mode: 'hook' },
    } as never, w.operator);
    for (const r of rs) expect((await verifyWitnessedReceipt(r, { resolveKey: w.resolveKey, gatewayCard, subjectCard: w.cardJws })).ok).toBe(true);

    await app.close();
    const all = rs.map((r) => JSON.stringify(decode(r).payload)).join('') + logs.join('');
    expect(logs.length).toBeGreaterThan(0);
    for (const secret of [TO, '9876543210', EMAIL, EMAIL.toLowerCase(), 'Private', 'test result']) expect(all).not.toContain(secret);
  });

  it('a message with no result gets a failed receipt once its intent expires', async () => {
    const { post, payloads, app, store } = await setup();
    const a = (await post('/v1/messages', msg())).json();
    expect(await app.sweepMessages()).toBe(0);
    const m = (await store.getMessage(a.message))!;
    m.sign!.exp = 1; // pretend it expired
    (store as any).staleMessages = async () => [m];
    expect(await app.sweepMessages()).toBe(1);
    expect((await payloads()).at(-1)).toMatchObject({ action: 'message.send:sms', outcome: 'failed', detail: { code: 'no_result', reason: 'no result was reported before the intent expired' } });
  });

  it('STOP reply: opt-out receipt, then the next message is denied; other replies change nothing', async () => {
    const { post, payloads } = await setup();
    expect((await post('/v1/optouts', { to: TO, agent: AGENT_ID, channel: 'sms', text: 'Please call me tomorrow' })).json()).toEqual({ ok: true, optout: false });
    expect((await post('/v1/messages', msg())).json().result).toBe('allow');
    const r = (await post('/v1/optouts', { to: TO, agent: AGENT_ID, channel: 'sms', text: ' stop! ', source: 'sms-inbound' })).json();
    expect(r).toMatchObject({ ok: true, optout: true });
    expect((await payloads()).at(-1)).toMatchObject({ action: 'optout.record', subject: AGENT_ID, detail: { channel: 'sms', trigger: 'stop_keyword', source: 'sms-inbound', counterparty: { type: 'tel' } } });
    expect((await post('/v1/messages', msg({ message_ref: 'm-2', channel: 'whatsapp' }))).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
    // Email unsubscribe
    expect((await post('/v1/optouts', { to: EMAIL, agent: AGENT_ID, text: 'Unsubscribe', channel: 'email' })).json().optout).toBe(true);
    expect((await post('/v1/messages', msg({ message_ref: 'e-1', channel: 'email', to: EMAIL, from: 'care@clinic.example' }))).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
    expect((await post('/v1/optouts', { to: 'not an address' })).statusCode).toBe(400);
  });

  it('stop words are opt-in for other languages', async () => {
    const { post } = await setup({ messages: { ...MESSAGES, stop_words: { hi: ['बंद करो'] } } });
    expect((await post('/v1/optouts', { to: TO, agent: AGENT_ID, text: 'बंद करो', language: 'hi' })).json().optout).toBe(true);
  });
});

describe('message helpers and config', () => {
  it('isStopKeyword matches whole replies only', () => {
    for (const t of ['STOP', 'stop', ' Stop. ', 'STOP ALL', 'stopall', 'Unsubscribe!', 'opt-out', 'OPT OUT', 'cancel', 'END', 'quit', 'revoke']) expect(isStopKeyword(t), t).toBe(true);
    for (const t of ['stop calling me at 5', 'please stop', 'ok', '', 'STOPPED', 'x'.repeat(200)]) expect(isStopKeyword(t), t).toBe(false);
    expect(isStopKeyword('nahi', 'hi')).toBe(false);
    expect(isStopKeyword('Nahi', 'hi-IN', { hi: ['nahi'] })).toBe(true);
    expect(isStopKeyword(42)).toBe(false);
  });

  it('canonical text and verify lines', () => {
    expect(canonicalText('a\r\nb\rc  \n\n')).toBe('a\nb\nc');
    expect(verifyLines({ en: 'See {url} ({code})' }, '123456', 'https://x/v/123456')).toEqual({ en: 'See https://x/v/123456 (123456)' });
    expect(verifyLines({ en: '{url}' }, null, null)).toEqual({});
  });

  it('the example config still loads; messages sections are checked', () => {
    const c = loadConfig(fileURLToPath(new URL('../gateway.example.yaml', import.meta.url)));
    expect(c.agents[0]!.messages).toBeUndefined();
    const base = {
      gateway: { id: 'avow:a.example:machine:gw', key_file: 'k' }, platforms: [{ name: 'p', token_sha256: 'a'.repeat(64) }],
      agents: [{ id: 'avow:a.example:agent:x', card: 'c', grant: 'g', key_file: 'k' }],
    };
    const withMsgs = (m: unknown) => validateConfig({ ...base, agents: [{ ...base.agents[0], messages: m }] });
    expect(withMsgs({ channels: ['sms', 'whatsapp'] }).agents[0]!.messages).toEqual({
      channels: ['sms', 'whatsapp'], verify_line: { en: 'Check this message is genuine: {url}' }, email: { from_domains: [], sign_headers: true }, stop_words: {},
    });
    expect(() => withMsgs({ channels: ['fax'] })).toThrow(/messages.channels\[0\]/);
    expect(() => withMsgs({ channels: [] })).toThrow(/at least one/);
    expect(() => withMsgs({ channels: ['email'] })).toThrow(/from_domains/);
    expect(() => withMsgs({ channels: ['sms'], verify_line: { en: 'no link' } })).toThrow(/\{url\}/);
    expect(withMsgs({ channels: ['email'], email: { from_domains: ['Clinic.Example'] } }).agents[0]!.messages!.email.from_domains).toEqual(['clinic.example']);
  });
});
