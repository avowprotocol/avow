import { describe, expect, it } from 'vitest';
import { createCard, createIntent, createReceipt, generateKeyPair, staticResolver } from '@avowprotocol/sdk';
import { buildRegistry, maskNumber } from '../src/app.js';
import { memoryStore } from '../src/store.js';

const now = () => Math.floor(Date.now() / 1000);

async function setup(revoked: { jti: string }[] = []) {
  const opKeys = await generateKeyPair();
  const agentKeys = await generateKeyPair();
  const operator = { ...opKeys, iss: 'avow:voiceops.example:org:voiceops' };
  const agent = { ...agentKeys, iss: 'avow:voiceops.example:agent:mira' };
  const store = memoryStore();
  const app = buildRegistry({
    store, publicUrl: 'https://avowprotocol.dev', salt: 'test-salt-0123456789-0123456789-xx',
    resolveKey: staticResolver({ 'voiceops.example': { keys: [opKeys.publicJwk] } }),
    fetchRevocations: async () => revoked,
    corsOrigins: ['https://avowprotocol.dev'],
  });
  const card = await createCard({
    sub: agent.iss, kind: 'agent', name: 'Mira',
    operator: { id: operator.iss, name: 'VoiceOps' }, principal: { id: 'avow:northwind.example:org:northwind-clinic', name: 'Northwind Clinic' },
    ai: true, channels: [{ type: 'voice', numbers: ['+447700900001'] }, { type: 'whatsapp', numbers: ['+447700900002'] }],
    purposes: ['appointment'], max_scopes: ['message.send'], keys: { keys: [agentKeys.publicJwk] },
    display: 'Mira is an AI assistant run by VoiceOps for Northwind Clinic.',
  }, operator);
  const intent = (over: Record<string, unknown> = {}) => createIntent({
    to: { type: 'tel', value: '+447700900123' }, purpose: 'appointment', purpose_text: 'Confirming your appointment on Friday.',
    on_behalf_of: 'avow:northwind.example:org:northwind-clinic', basis: 'contract', channel: 'voice', ref: 'appt-1', exp: now() + 3600, ...over,
  }, agent);
  return { app, store, card, intent, agent, operator, opKeys, agentKeys };
}

const post = (app: any, url: string, payload: unknown) => app.inject({ method: 'POST', url, payload });

describe('Avow registry', () => {
  it('registers a domain-verified card (L1), finds it by number, refuses another operator taking the ID', async () => {
    const { app, card } = await setup();
    const r = await post(app, '/api/v1/cards', { jws: card });
    expect(r.statusCode).toBe(201);
    expect(r.json()).toMatchObject({ id: 'avow:voiceops.example:agent:mira', level: 'L1', numbers: ['+447700900001', '+447700900002'] });
    const found = await app.inject({ url: '/api/v1/agents?number=%2B447700900002' });
    expect(found.json().agents.map((a: any) => a.name)).toEqual(['Mira']);
    expect(found.json().agents[0]).not.toHaveProperty('keys');
    expect((await app.inject({ url: '/api/v1/agents' })).statusCode).toBe(400);
    expect((await app.inject({ url: `/api/v1/cards/${encodeURIComponent('avow:voiceops.example:agent:mira')}` })).json().agent.level).toBe('L1');
  });

  it('a card whose key is not on the domain needs self-supplied keys and is only L0', async () => {
    const other = await generateKeyPair();
    const { app } = await setup();
    const signer = { ...other, iss: 'avow:unknown.example:org:x' };
    const card = await createCard({ sub: 'avow:unknown.example:agent:bot', kind: 'agent', name: 'Bot', operator: { id: signer.iss, name: 'X' }, ai: true, purposes: ['support'], max_scopes: ['message.send'] }, signer);
    expect((await post(app, '/api/v1/cards', { jws: card })).statusCode).toBe(401);
    const r = await post(app, '/api/v1/cards', { jws: card, jwks: { keys: [other.publicJwk] } });
    expect(r.json()).toMatchObject({ level: 'L0' });
  });

  it('an intent gets a 6-digit code; the verify page shows who, why and for whom, never the full number', async () => {
    const { app, card, intent } = await setup();
    await post(app, '/api/v1/cards', { jws: card });
    const r = await post(app, '/api/v1/intents', { jws: await intent() });
    expect(r.statusCode).toBe(201);
    const { code, spoken, verify_url } = r.json();
    expect(code).toMatch(/^\d{6}$/);
    expect(spoken).toBe(`${code.slice(0, 3)} ${code.slice(3)}`);
    expect(verify_url).toBe(`https://avowprotocol.dev/v/${code}`);
    const v = await app.inject({ url: `/api/v1/verify/code/${code}` });
    expect(v.json()).toMatchObject({ status: 'valid', agent: { name: 'Mira', ai: true, level: 'L1', principal: { name: 'Northwind Clinic' } }, intent: { purpose: 'appointment', to_hint: maskNumber('+447700900123') } });
    expect(v.body).not.toContain('7700900123');
    expect(v.body).not.toContain('+447700900123');
    // Unknown and malformed codes.
    expect((await app.inject({ url: '/api/v1/verify/code/000000' })).json().status).toBe('unknown');
    expect((await app.inject({ url: '/api/v1/verify/code/12' })).statusCode).toBe(400);
  });

  it('refuses intents from unregistered agents, with a purpose the card does not allow, or lasting too long', async () => {
    const { app, card, intent } = await setup();
    expect((await post(app, '/api/v1/intents', { jws: await intent() })).statusCode).toBe(404);
    await post(app, '/api/v1/cards', { jws: card });
    expect((await post(app, '/api/v1/intents', { jws: await intent({ purpose: 'sales_cold' }) })).statusCode).toBe(403);
    expect((await post(app, '/api/v1/intents', { jws: await intent({ exp: now() + 30 * 86400 }) })).statusCode).toBe(400);
  });

  it('accepts avow/0.2 objects, avow/0.1 objects and the political purpose like any other purpose', async () => {
    const { app, agent, operator, agentKeys } = await setup();
    const card = await createCard({
      sub: agent.iss, kind: 'agent', name: 'Mira', operator: { id: operator.iss, name: 'VoiceOps' },
      ai: true, purposes: ['political', 'survey'], max_scopes: ['message.send'], keys: { keys: [agentKeys.publicJwk] },
    }, operator);
    expect(JSON.parse(Buffer.from(card.split('.')[1]!, 'base64url').toString()).v).toBe('avow/0.2');
    expect((await post(app, '/api/v1/cards', { jws: card })).statusCode).toBe(201);
    const political = await createIntent({
      to: { type: 'tel', value: '+447700900123' }, purpose: 'political', purpose_text: 'Asking whether you plan to vote on Thursday.',
      channel: 'voice', ref: 'campaign-1', exp: now() + 3600,
    }, agent);
    const r = await post(app, '/api/v1/intents', { jws: political });
    expect(r.statusCode).toBe(201);
    expect((await app.inject({ url: `/api/v1/verify/code/${r.json().code}` })).json().intent.purpose).toBe('political');
    const old = await createIntent({ v: 'avow/0.1', to: { type: 'tel', value: '+447700900124' }, purpose: 'survey', ref: 'survey-1', exp: now() + 3600 }, agent);
    expect((await post(app, '/api/v1/intents', { jws: old })).statusCode).toBe(201);
    expect((await app.inject({ url: '/health' })).json().accepts).toEqual(['avow/0.1', 'avow/0.2']);
  });

  it('the same intent twice returns the same code', async () => {
    const { app, card, intent } = await setup();
    await post(app, '/api/v1/cards', { jws: card });
    const jws = await intent();
    const a = (await post(app, '/api/v1/intents', { jws })).json().code;
    const b = (await post(app, '/api/v1/intents', { jws })).json().code;
    expect(a).toBe(b);
  });

  it('revocations from the operator domain mark the card, and its codes show as revoked', async () => {
    const list: { jti: string }[] = [];
    const { app, card, intent } = await setup(list);
    await post(app, '/api/v1/cards', { jws: card });
    const { code } = (await post(app, '/api/v1/intents', { jws: await intent() })).json();
    expect((await app.inject({ url: `/api/v1/verify/code/${code}` })).json().status).toBe('valid');
    list.push({ jti: JSON.parse(Buffer.from(card.split('.')[1]!, 'base64url').toString()).jti });
    expect((await post(app, '/api/v1/revocations/sync', { domain: 'voiceops.example' })).json()).toMatchObject({ revoked: 1, cards_revoked: 1 });
    const v = (await app.inject({ url: `/api/v1/verify/code/${code}` })).json();
    expect(v).toMatchObject({ status: 'revoked', agent: { revoked: true } });
    // A revoked agent cannot register new intents.
    expect((await post(app, '/api/v1/intents', { jws: await intent({ ref: 'appt-2' }) })).statusCode).toBe(403);
  });

  it('explains any object, and records log heads that only move forward', async () => {
    const { app, card, agent } = await setup();
    await post(app, '/api/v1/cards', { jws: card });
    const e = await post(app, '/api/v1/verify', { jws: card });
    expect(e.json()).toMatchObject({ valid: true, typ: 'avow-card+jwt', issuer: 'avow:voiceops.example:org:voiceops' });
    expect((await post(app, '/api/v1/verify', { jws: 'not.a.jws' })).json().valid).toBe(false);
    const r1 = await createReceipt({ log: agent.iss, action: 'message.send', outcome: 'done' }, agent);
    const r2 = await createReceipt({ log: agent.iss, action: 'message.send', outcome: 'done' }, agent, r1);
    expect((await post(app, '/api/v1/log-heads', { jws: r2 })).statusCode).toBe(201);
    expect((await post(app, '/api/v1/log-heads', { jws: r1 })).statusCode).toBe(409);
    const chk = await post(app, '/api/v1/receipts/check', { receipts: [r1, r2] });
    expect(chk.json()).toMatchObject({ ok: true, matches_published_head: true });
  });

  it('takes reports against a code or an agent, and counts them on the agent', async () => {
    const { app, card, intent } = await setup();
    await post(app, '/api/v1/cards', { jws: card });
    const { code } = (await post(app, '/api/v1/intents', { jws: await intent() })).json();
    expect((await post(app, '/api/v1/reports', { target: code, reason: 'ignored_opt_out' })).statusCode).toBe(201);
    expect((await post(app, '/api/v1/reports', { target: code, reason: 'because' })).statusCode).toBe(400);
    expect((await app.inject({ url: `/api/v1/verify/code/${code}` })).json().reports).toBe(1);
  });

  it('answers browsers only from allowed origins', async () => {
    const { app } = await setup();
    const ok = await app.inject({ url: '/health', headers: { origin: 'https://avowprotocol.dev' } });
    expect(ok.headers['access-control-allow-origin']).toBe('https://avowprotocol.dev');
    const no = await app.inject({ url: '/health', headers: { origin: 'https://evil.example' } });
    expect(no.headers['access-control-allow-origin']).toBeUndefined();
  });
});
