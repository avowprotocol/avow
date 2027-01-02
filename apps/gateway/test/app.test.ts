import { describe, expect, it } from 'vitest';
import { decode, staticResolver, verifyReceiptChain, type ReceiptPayload } from '@avowprotocol/sdk';
import { buildGateway, type GatewayOptions } from '../src/app.js';
import type { RegistryClient } from '../src/registry-client.js';
import { memoryStore, type Store } from '../src/store.js';
import { AGENT_ID, DOMAIN, GATEWAY_ID, SALT, TOKEN, TOKEN_SHA, world, type World } from './fixtures.js';

const auth = { authorization: `Bearer ${TOKEN}` };
const TO = '+919876543210';

function fakeRegistry(over: Partial<RegistryClient> = {}): RegistryClient & { intents: string[]; heads: string[] } {
  const intents: string[] = [], heads: string[] = [];
  return {
    intents, heads,
    async registerIntent(jws) { intents.push(jws); return { code: String(482913 + intents.length - 1), verify_url: `https://avowprotocol.dev/v/${482913 + intents.length - 1}`, expires_at: decode<{ exp: number }>(jws).payload.exp }; },
    async postLogHead(jws) { heads.push(jws); return { seq: decode<ReceiptPayload>(jws).payload.seq, hash: 'sha256:x' }; },
    ...over,
  };
}

async function setup(opts: { w?: World; registry?: RegistryClient; store?: Store; agentOver?: Record<string, unknown> } = {}) {
  const w = opts.w ?? (await world());
  const agent = opts.agentOver ? await w.load(opts.agentOver) : w.agent;
  const store = opts.store ?? memoryStore();
  const registry = opts.registry ?? fakeRegistry();
  const o: GatewayOptions = {
    gatewayId: GATEWAY_ID, gatewayName: 'Clinic voice gateway', gatewaySigner: w.gatewayKey, agents: [agent], store, registry,
    salt: SALT, platformTokens: [TOKEN_SHA], isRevoked: async () => false,
  };
  const app = buildGateway(o);
  const post = (url: string, payload: unknown = {}) => app.inject({ method: 'POST', url, payload: payload as object, headers: auth });
  const receipts = async () => (await app.inject({ url: '/v1/receipts', headers: auth })).json().receipts as string[];
  const payloads = async () => (await receipts()).map((r) => decode<ReceiptPayload & { subject: string }>(r).payload);
  return { w, app, store, registry, post, receipts, payloads };
}

const callBody = (over: Record<string, unknown> = {}) => ({
  agent: AGENT_ID, call_ref: 'c-1', to: TO, from: '+918031904402', direction: 'outbound', purpose: 'appointment',
  purpose_text: 'Reminder of your appointment\u0007 on Friday.', basis: 'contract', basis_ref: 'appt:GL-1', ...over,
});

describe('gateway hook API', () => {
  it('refuses requests without the platform token; health needs none', async () => {
    const { app } = await setup();
    expect((await app.inject({ method: 'POST', url: '/v1/calls', payload: callBody() })).statusCode).toBe(401);
    expect((await app.inject({ method: 'POST', url: '/v1/calls', payload: callBody(), headers: { authorization: 'Bearer wrong' } })).statusCode).toBe(401);
    expect((await app.inject({ url: '/health' })).json()).toMatchObject({ ok: true, gateway: GATEWAY_ID, agents: 1 });
  });

  it('refuses a percent-encoded /v1 path without the token (the router decodes it)', async () => {
    const { app } = await setup();
    for (const url of ['/%761/receipts', '/v%31/receipts', '/%76%31/receipts']) {
      expect((await app.inject({ url })).statusCode, url).toBe(401);
    }
    expect((await app.inject({ method: 'POST', url: `/%761/agents/${AGENT_ID}/resume` })).statusCode).toBe(401);
  });

  it('allows a call: signed intent, code, spoken line, SIP header; same call_ref gives the same answer', async () => {
    const { post, registry, payloads } = await setup();
    const r = await post('/v1/calls', callBody());
    expect(r.statusCode).toBe(200);
    const a = r.json();
    expect(a).toMatchObject({ result: 'allow', code: '482913', verify_url: 'https://avowprotocol.dev/v/482913' });
    expect(a.say.en).toBe('To check this call, visit avowprotocol dot dev and enter 4 8 2, 9 1 3.');
    expect(a.sip_headers['Avow-Intent']).toBe(a.intent_hash);
    const intent = decode<any>((registry as any).intents[0]).payload;
    expect(intent).toMatchObject({ iss: AGENT_ID, purpose: 'appointment', ref: 'c-1', channel: 'voice', to: { type: 'tel', value: TO } });
    expect(intent.purpose_text).toBe('Reminder of your appointment on Friday.'); // control character stripped
    expect(intent.grant).toMatch(/^sha256:/);
    const again = await post('/v1/calls', callBody());
    expect(again.json()).toEqual(a);
    expect((registry as any).intents).toHaveLength(1);
    const ps = await payloads();
    expect(ps).toHaveLength(1);
    expect(ps[0]).toMatchObject({ iss: GATEWAY_ID, log: GATEWAY_ID, seq: 1, subject: AGENT_ID, action: 'call.start', outcome: 'done', intent: a.intent_hash });
  });

  it('concurrent requests with one call_ref get one code', async () => {
    const { post, registry } = await setup();
    const [x, y] = await Promise.all([post('/v1/calls', callBody()), post('/v1/calls', callBody())]);
    expect(x.json()).toEqual(y.json());
    expect((registry as any).intents).toHaveLength(1);
  });

  it('validates input', async () => {
    const { post } = await setup();
    expect((await post('/v1/calls', callBody({ to: '98765' }))).statusCode).toBe(400);
    expect((await post('/v1/calls', callBody({ call_ref: '' }))).statusCode).toBe(400);
    expect((await post('/v1/calls', callBody({ basis: 'request', basis_ref: undefined }))).statusCode).toBe(400);
    expect((await post('/v1/calls', callBody({ agent: 'avow:clinic.example:agent:nobody' }))).statusCode).toBe(404);
  });

  it('a denied call gets a denied receipt and no code', async () => {
    const { post, registry, payloads } = await setup({ w: await world({ limits: { countries: ['IN'] } }) });
    const r = (await post('/v1/calls', callBody({ to: '+447700900123' }))).json();
    expect(r).toMatchObject({ result: 'deny', reason: 'country_not_allowed' });
    expect((registry as any).intents).toHaveLength(0);
    expect((await payloads())[0]).toMatchObject({ action: 'call.start', outcome: 'denied', detail: { code: 'country_not_allowed' } });
  });

  it('registry down: allow without a code (default), or deny when require_code is set', async () => {
    const down = fakeRegistry({ registerIntent: async () => { throw new Error('timeout'); } });
    const a = await setup({ registry: down });
    const r = (await a.post('/v1/calls', callBody())).json();
    expect(r).toMatchObject({ result: 'allow', code: null, verify_url: null, say: {} });
    expect((await a.payloads())[0]!.detail).toMatchObject({ verify_code: 'unavailable' });
    const b = await setup({ registry: down, agentOver: { require_code: true } });
    expect((await b.post('/v1/calls', callBody())).json()).toMatchObject({ result: 'deny', reason: 'code_unavailable' });
  });

  it('no call without a record: a receipt that cannot be written means deny', async () => {
    const store = memoryStore();
    store.appendReceipt = async () => { throw new Error('disk full'); };
    const { post } = await setup({ store });
    const r = await post('/v1/calls', callBody());
    expect(r.statusCode).toBe(503);
    expect(r.json()).toMatchObject({ result: 'deny', reason: 'receipt_failed' });
    expect(await store.countContacts(AGENT_ID, 0)).toBe(0);
  });

  it('counts contacts: the per-person limit blocks a second call, opt-outs block too', async () => {
    const { post } = await setup({ w: await world({ limits: { max_contacts_per_person: { count: 1, days: 7 } } }) });
    expect((await post('/v1/calls', callBody())).json().result).toBe('allow');
    expect((await post('/v1/calls', callBody({ call_ref: 'c-2' }))).json()).toMatchObject({ result: 'deny', reason: 'limit_exceeded' });
    const oo = await post('/v1/optouts', { to: '+919800000009' });
    expect(oo.json(), oo.body).toMatchObject({ ok: true });
    expect((await post('/v1/calls', callBody({ call_ref: 'c-3', to: '+919800000009' }))).json()).toMatchObject({ result: 'deny', reason: 'opted_out' });
  });

  it('a full call: actions allowed and denied, results, end with an unreported action; the chain verifies and holds no number', async () => {
    const { post, w, receipts, payloads, app, registry } = await setup();
    const call = (await post('/v1/calls', callBody())).json();
    expect((await post(`/v1/calls/${call.call}/answered`)).json().ok).toBe(true);
    const act = (await post(`/v1/calls/${call.call}/actions`, { action: 'message.send:whatsapp', detail: { template: 'x' } })).json();
    expect(act.result).toBe('allow');
    expect((await post(`/v1/actions/${act.action}/result`, { outcome: 'done', evidence: [{ type: 'message', hash: call.intent_hash }] })).json().ok).toBe(true);
    expect((await post(`/v1/actions/${act.action}/result`, { outcome: 'done' })).statusCode).toBe(409);
    expect((await post(`/v1/calls/${call.call}/actions`, { action: 'message.send:sms' })).json()).toMatchObject({ result: 'deny', reason: 'scope_denied' });
    const open = (await post(`/v1/calls/${call.call}/actions`, { action: 'booking.create' })).json();
    expect((await post(`/v1/calls/${call.call}/end`, { evidence: [{ type: 'transcript', hash: 'not-a-hash' }] })).statusCode).toBe(400);
    expect((await post(`/v1/calls/${call.call}/end`, { end_reason: 'completed', duration_ms: 92000, evidence: [{ type: 'transcript', hash: call.intent_hash }] })).json().ok).toBe(true);
    expect((await post(`/v1/calls/${call.call}/end`)).statusCode).toBe(409);
    expect((await post(`/v1/calls/${call.call}/actions`, { action: 'booking.create' })).statusCode).toBe(409);

    const ps = await payloads();
    expect(ps.map((p) => `${p.action}:${p.outcome}`)).toEqual([
      'call.start:done', 'message.send:whatsapp:done', 'message.send:sms:denied', 'booking.create:failed', 'call.end:done',
    ]);
    expect(ps.every((p) => p.subject === AGENT_ID && p.iss === GATEWAY_ID)).toBe(true);
    expect(ps[4]!.evidence).toEqual([{ type: 'transcript', hash: call.intent_hash }]);
    expect(ps[3]!.detail).toMatchObject({ action: open.action });
    const all = (await receipts()).map((r) => JSON.stringify(decode(r).payload)).join('');
    expect(all).not.toContain(TO);
    expect(all).not.toContain('9876543210');

    const chain = await verifyReceiptChain(await receipts(), { resolveKey: staticResolver({ [DOMAIN]: w.domainKeys }) });
    expect(chain).toMatchObject({ ok: true });

    expect(await app.publishLogHead()).toMatchObject({ seq: 5 });
    expect(await app.publishLogHead()).toBeNull(); // nothing new
    await app.close();
    expect((registry as any).heads).toHaveLength(1);
  });

  it('not answered: call.end cancelled', async () => {
    const { post, payloads } = await setup();
    const call = (await post('/v1/calls', callBody())).json();
    expect((await post(`/v1/calls/${call.call}/not-answered`, { reason: 'busy' })).json().ok).toBe(true);
    expect((await payloads()).at(-1)).toMatchObject({ action: 'call.end', outcome: 'cancelled', detail: { end_reason: 'busy' } });
  });

  it('Stop wins at once: new calls and actions in a running call are denied, and both are receipted', async () => {
    const { post, payloads } = await setup();
    const call = (await post('/v1/calls', callBody())).json();
    expect((await post(`/v1/agents/${encodeURIComponent(AGENT_ID)}/stop`)).json()).toMatchObject({ ok: true, stopped: true });
    expect((await post(`/v1/calls/${call.call}/actions`, { action: 'booking.create' })).json()).toMatchObject({ result: 'deny', reason: 'stopped' });
    expect((await post('/v1/calls', callBody({ call_ref: 'c-9' }))).json()).toMatchObject({ result: 'deny', reason: 'stopped' });
    await post(`/v1/agents/${encodeURIComponent(AGENT_ID)}/resume`);
    expect((await post('/v1/calls', callBody({ call_ref: 'c-10' }))).json().result).toBe('allow');
    expect((await payloads()).map((p) => p.action)).toContain('agent.stop');
  });

  it('rate-limits per agent', async () => {
    const { post } = await setup({ agentOver: { rate_limit_per_minute: 2 } });
    await post('/v1/calls', callBody({ call_ref: 'a' }));
    await post('/v1/calls', callBody({ call_ref: 'b' }));
    expect((await post('/v1/calls', callBody({ call_ref: 'c' }))).statusCode).toBe(429);
  });
});
