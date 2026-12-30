import { describe, expect, it } from 'vitest';
import { createCard, createIntent, generateKeyPair, staticResolver } from '@avowprotocol/sdk';
import { buildRegistry, logSerializers } from '../src/app.js';
import { memoryStore } from '../src/store.js';

const now = () => Math.floor(Date.now() / 1000);
const enc = encodeURIComponent;

/** Two operators: voiceops.example runs its own agent (Native) and a gateway that holds a clinic agent's key (Wrapped). */
async function setup(opts: { reportThreshold?: number } = {}) {
  const opKeys = await generateKeyPair();
  const agentKeys = await generateKeyPair();
  const wrappedKeys = await generateKeyPair();
  const operator = { ...opKeys, iss: 'avow:voiceops.example:org:voiceops' };
  const agent = { ...agentKeys, iss: 'avow:voiceops.example:agent:mira' };
  const wrappedAgent = { ...wrappedKeys, iss: 'avow:voiceops.example:agent:priya' };
  const store = memoryStore();
  const app = buildRegistry({
    store, publicUrl: 'https://avowprotocol.dev', salt: 'test-salt-0123456789-0123456789-xx',
    resolveKey: staticResolver({ 'voiceops.example': { keys: [opKeys.publicJwk] } }),
    corsOrigins: ['https://avowprotocol.dev'], ...opts,
  });
  const post = (url: string, payload: unknown, remoteAddress = '198.51.100.1') => app.inject({ method: 'POST', url, payload, remoteAddress });
  const base = { operator: { id: operator.iss, name: 'VoiceOps' }, ai: true, purposes: ['appointment'], max_scopes: ['message.send'] };
  const native = await createCard({
    ...base, sub: agent.iss, kind: 'agent', name: 'Mira',
    channels: [
      { type: 'voice', numbers: ['+447700900001'] },
      { type: 'sms', sender_ids: ['VOICEOPS'] },
      { type: 'http', endpoints: ['https://api.voiceops.example/agent'] },
    ],
    tools: [{ name: 'book', description_hash: 'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', server: 'https://mcp.tools.example/mcp' }],
    keys: { keys: [agentKeys.publicJwk] },
  }, operator);
  const gateway = await createCard({
    ...base, sub: 'avow:voiceops.example:machine:voice-gw', kind: 'machine', name: 'VoiceOps voice gateway', ai: false,
    purposes: ['appointment'], gateway: { channels: ['voice'], mode: 'hook' },
  } as never, operator);
  const wrapped = await createCard({
    ...base, sub: wrappedAgent.iss, kind: 'agent', name: 'Priya', channels: [{ type: 'voice', numbers: ['+447700900009'] }],
    custody: { gateway: 'avow:voiceops.example:machine:voice-gw' }, keys: { keys: [wrappedKeys.publicJwk] },
  } as never, operator);
  for (const c of [native, gateway, wrapped]) expect((await post('/api/v1/cards', { jws: c })).statusCode).toBe(201);
  const intent = (signer = agent, over: Record<string, unknown> = {}) => createIntent({
    to: { type: 'tel', value: '+447700900123' }, purpose: 'appointment', channel: 'voice', exp: now() + 3600, ...over,
  }, signer);
  return { app, store, post, agent, wrappedAgent, intent };
}
const status = async (app: any, q: string) => (await app.inject({ url: `/api/v1/status?${q}` })).json();

describe('labels on registered agents', () => {
  it('Native agents are verified; agents whose key a gateway holds are wrapped, never plain verified', async () => {
    const { app } = await setup();
    const mira = (await app.inject({ url: `/api/v1/cards/${enc('avow:voiceops.example:agent:mira')}` })).json().agent;
    expect(mira).toMatchObject({ status: 'verified', wrapped_by: null });
    const priya = (await app.inject({ url: `/api/v1/cards/${enc('avow:voiceops.example:agent:priya')}` })).json().agent;
    expect(priya).toMatchObject({ status: 'wrapped', wrapped_by: { gateway: 'avow:voiceops.example:machine:voice-gw', operator: 'VoiceOps' } });
    const list = (await app.inject({ url: '/api/v1/agents?domain=voiceops.example' })).json().agents;
    expect(Object.fromEntries(list.map((a: any) => [a.name, a.status]))).toMatchObject({ Mira: 'verified', Priya: 'wrapped' });
  });

  it('a verify code of a wrapped agent says wrapped, and the demo code says verified', async () => {
    const { app, post, wrappedAgent, intent } = await setup();
    const r = await post('/api/v1/intents', { jws: await intent(wrappedAgent) });
    expect(r.statusCode).toBe(201);
    const d = (await app.inject({ url: `/api/v1/verify/code/${r.json().code}` })).json();
    expect(d.agent).toMatchObject({ status: 'wrapped', wrapped_by: { operator: 'VoiceOps' } });
    expect((await app.inject({ url: '/api/v1/verify/code/000000' })).json().agent.status).toBe('verified');
  });
});

describe('open status lookup', () => {
  it('always answers: an unknown number is unverified, with neutral wording', async () => {
    const { app } = await setup();
    const r = await app.inject({ url: `/api/v1/status?number=${enc('+91 98765 43210')}` });
    expect(r.statusCode).toBe(200);
    expect(r.headers['cache-control']).toBe('no-store');
    const d = r.json();
    expect(d).toMatchObject({ query: 'number', status: 'unverified', title: 'Unverified', agents: [], reports: { count_30d: 0 }, live_code: false });
    expect(d.meaning).toMatch(/does not mean it is bad/);
    expect(d.note).toMatch(/does not mean it is bad/);
  });

  it('finds agents by number, sender ID, domain, tool server URL and ID', async () => {
    const { app } = await setup();
    expect(await status(app, `number=${enc('0044 7700 900001')}`)).toMatchObject({ status: 'verified', agents: [{ name: 'Mira' }] });
    expect(await status(app, 'sender=VM-VOICEOPS')).toMatchObject({ status: 'verified', agents: [{ name: 'Mira' }] });
    expect(await status(app, `sender=${enc('+447700900009')}`)).toMatchObject({ status: 'wrapped', wrapped_by: { operator: 'VoiceOps' } });
    expect((await status(app, 'domain=voiceops.example')).agents.map((a: any) => a.name).sort()).toEqual(['Mira', 'Priya', 'VoiceOps voice gateway']);
    expect(await status(app, `domain=${enc('https://API.voiceops.example/x')}`)).toMatchObject({ agents: [{ name: 'Mira' }] });
    expect(await status(app, `url=${enc('https://mcp.tools.example/other/path')}`)).toMatchObject({ status: 'verified', agents: [{ name: 'Mira' }] });
    expect(await status(app, `url=${enc('https://elsewhere.example/mcp')}`)).toMatchObject({ status: 'unverified', agents: [] });
    expect(await status(app, `id=${enc('avow:voiceops.example:agent:priya')}`)).toMatchObject({ status: 'wrapped' });
    // POST keeps the value out of URLs and access logs.
    const p = await app.inject({ method: 'POST', url: '/api/v1/status', payload: { number: '+447700900001' } });
    expect(p.json()).toMatchObject({ status: 'verified' });
  });

  it('says when an agent has a live verify code', async () => {
    const { app, post, intent } = await setup();
    expect((await status(app, `number=${enc('+447700900001')}`)).live_code).toBe(false);
    await post('/api/v1/intents', { jws: await intent() });
    expect((await status(app, `number=${enc('+447700900001')}`)).live_code).toBe(true);
  });

  it('refuses unclear questions', async () => {
    const { app } = await setup();
    for (const q of ['', 'number=12345', 'number=%2B447700900001&domain=voiceops.example', 'url=ftp%3A%2F%2Fx.example', 'id=nope', 'sender=-']) {
      expect((await app.inject({ url: `/api/v1/status?${q}` })).statusCode).toBe(400);
    }
  });

  it('shows reported only after enough different people report, and counts reports that name a number', async () => {
    const { app, post } = await setup({ reportThreshold: 3 });
    // One person reporting many times is not enough.
    for (let i = 0; i < 5; i++) await post('/api/v1/reports', { target: 'avow:voiceops.example:agent:mira', reason: 'scam' }, '203.0.113.7');
    expect(await status(app, 'id=avow%3Avoiceops.example%3Aagent%3Amira')).toMatchObject({ status: 'verified', reports: { count_30d: 5 } });
    for (const ip of ['203.0.113.8', '203.0.113.9']) await post('/api/v1/reports', { target: 'avow:voiceops.example:agent:mira', reason: 'scam' }, ip);
    expect(await status(app, 'id=avow%3Avoiceops.example%3Aagent%3Amira')).toMatchObject({ status: 'reported', title: 'Reported or revoked' });
    // A number with no agent: reports of fake codes that name it as the caller.
    const scam = '+919800000001';
    for (const ip of ['192.0.2.1', '192.0.2.2', '192.0.2.3']) await post('/api/v1/reports', { target: '123456', reason: 'scam', from: scam }, ip);
    expect(await status(app, `number=${enc(scam)}`)).toMatchObject({ status: 'reported', agents: [], reports: { count_30d: 3 } });
    expect((await status(app, `number=${enc('+919800000011')}`)).status).toBe('unverified');
  });

  it('any website may call it from a browser; other routes keep their origin list', async () => {
    const { app } = await setup();
    const r = await app.inject({ url: '/api/v1/status?domain=voiceops.example', headers: { origin: 'https://bank.example' } });
    expect(r.headers['access-control-allow-origin']).toBe('*');
    const pre = await app.inject({ method: 'OPTIONS', url: '/api/v1/status', headers: { origin: 'https://bank.example' } });
    expect(pre.statusCode).toBe(204);
    expect(pre.headers['access-control-allow-origin']).toBe('*');
    const other = await app.inject({ url: '/api/v1/agents?domain=voiceops.example', headers: { origin: 'https://bank.example' } });
    expect(other.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('request logs drop query strings, so looked-up numbers are never logged', () => {
    expect(logSerializers.req({ method: 'GET', url: '/api/v1/status?number=%2B919876543210', hostname: 'x' })).toEqual({ method: 'GET', url: '/api/v1/status', hostname: 'x' });
  });
});

describe('intent rate limits', () => {
  it('a registered agent is limited per issuer, not per IP, so one gateway can serve many calls', async () => {
    const { post, intent } = await setup();
    for (let i = 0; i < 70; i++) expect((await post('/api/v1/intents', { jws: await intent() })).statusCode).toBe(201);
  });

  it('failed signatures count per IP, block that IP, and never use up the real agent\'s limit', async () => {
    const { post, agent, intent } = await setup();
    const forger = { ...(await generateKeyPair()), iss: agent.iss };
    for (let i = 0; i < 60; i++) expect((await post('/api/v1/intents', { jws: await intent(forger) }, '192.0.2.50')).statusCode).toBe(401);
    expect((await post('/api/v1/intents', { jws: await intent(forger) }, '192.0.2.50')).statusCode).toBe(401);
    // Blocked now, even for a correct intent from that IP.
    expect((await post('/api/v1/intents', { jws: await intent() }, '192.0.2.50')).statusCode).toBe(429);
    // The real agent, elsewhere, is not affected.
    expect((await post('/api/v1/intents', { jws: await intent() }, '198.51.100.20')).statusCode).toBe(201);
  });

  it('unknown agents still count per IP', async () => {
    const { post } = await setup();
    const stranger = { ...(await generateKeyPair()), iss: 'avow:nobody.example:agent:x' };
    const jws = await createIntent({ to: { type: 'tel', value: '+447700900123' }, purpose: 'appointment', exp: now() + 3600 }, stranger);
    let last = 0;
    for (let i = 0; i < 61; i++) last = (await post('/api/v1/intents', { jws }, '192.0.2.60')).statusCode;
    expect(last).toBe(429);
  });
});
