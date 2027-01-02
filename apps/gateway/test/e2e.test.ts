/**
 * End to end against the real Avow registry (in-process, memory store): the operator registers the agent's card,
 * the gateway places a call and gets a verify code, a person looks the code up, tools run and are refused, the call
 * ends, the receipt chain verifies and its head is published to the registry and matches.
 */
import { describe, expect, it } from 'vitest';
import { hash, staticResolver, verifyReceiptChain } from '@avowprotocol/sdk';
import { buildRegistry } from '../../registry/src/app.js';
import { memoryStore as registryStore } from '../../registry/src/store.js';
import { buildGateway } from '../src/app.js';
import { registryClient } from '../src/registry-client.js';
import { memoryStore } from '../src/store.js';
import { AGENT_ID, DOMAIN, GATEWAY_ID, SALT, TOKEN, TOKEN_SHA, world } from './fixtures.js';

describe('gateway + registry', () => {
  it('call → code → lookup → actions → end → chain → published log head', async () => {
    const w = await world({ limits: { countries: ['IN'], channels: ['voice', 'whatsapp'] } });
    const registry = buildRegistry({
      store: registryStore(), publicUrl: 'https://avowprotocol.dev', salt: 'registry-test-salt-0123456789-0123',
      resolveKey: staticResolver({ [DOMAIN]: w.domainKeys }),
    });
    // The registry speaks HTTP; route the gateway's fetch into it.
    const viaInject = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = new URL(String(url));
      const r = await registry.inject({ method: (init?.method ?? 'GET') as 'POST', url: u.pathname + u.search, payload: init?.body as string, headers: { 'content-type': 'application/json' } });
      return new Response(r.body, { status: r.statusCode, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;

    // 1. The operator registers the agent card (with custody) at the registry.
    const reg = await registry.inject({ method: 'POST', url: '/api/v1/cards', payload: { jws: w.cardJws } });
    expect(reg.statusCode).toBe(201);
    expect(reg.json().level).toBe('L1');

    const gw = buildGateway({
      gatewayId: GATEWAY_ID, gatewayName: 'Clinic voice gateway', gatewaySigner: w.gatewayKey, agents: [w.agent], store: memoryStore(),
      registry: registryClient('https://avowprotocol.dev', { fetch: viaInject }), salt: SALT, platformTokens: [TOKEN_SHA], isRevoked: async () => false,
    });
    const post = (url: string, payload: unknown = {}) => gw.inject({ method: 'POST', url, payload: payload as object, headers: { authorization: `Bearer ${TOKEN}` } });

    // 2. Before dialling.
    const call = (await post('/v1/calls', { agent: AGENT_ID, call_ref: 'sx-1', to: '+919876543210', purpose: 'appointment', purpose_text: 'Your appointment on Friday at 11:00.' })).json();
    expect(call).toMatchObject({ result: 'allow' });
    expect(call.code).toMatch(/^\d{6}$/);

    // 3. The person checks the code.
    const look = (await registry.inject({ url: `/api/v1/verify/code/${call.code}` })).json();
    expect(look).toMatchObject({ status: 'valid', agent: { id: AGENT_ID, name: 'Priya' }, intent: { purpose: 'appointment', purpose_text: 'Your appointment on Friday at 11:00.' } });
    expect(look.agent).not.toHaveProperty('keys');

    // 4. Tools: one allowed and done, one refused.
    const act = (await post(`/v1/calls/${call.call}/actions`, { action: 'message.send:whatsapp' })).json();
    expect(act.result).toBe('allow');
    await post(`/v1/actions/${act.action}/result`, { outcome: 'done' });
    expect((await post(`/v1/calls/${call.call}/actions`, { action: 'payment.initiate', amount: { value: 10, currency: 'INR' } })).json().result).toBe('allow');
    expect((await post(`/v1/calls/${call.call}/actions`, { action: 'account.delete' })).json()).toMatchObject({ result: 'deny', reason: 'scope_denied' });

    // 5. End, then check the chain and publish its head.
    await post(`/v1/calls/${call.call}/end`, { end_reason: 'completed', duration_ms: 61000 });
    const receipts = (await gw.inject({ url: '/v1/receipts', headers: { authorization: `Bearer ${TOKEN}` } })).json().receipts as string[];
    expect(receipts).toHaveLength(5); // call.start, whatsapp done, account.delete denied, payment failed (no result), call.end
    const chain = await verifyReceiptChain(receipts, { resolveKey: staticResolver({ [DOMAIN]: w.domainKeys }) });
    expect(chain.ok).toBe(true);

    const head = await gw.publishLogHead();
    expect(head).toMatchObject({ seq: 5, hash: await hash(receipts[4]!) });
    const published = (await registry.inject({ url: `/api/v1/log-heads?log=${encodeURIComponent(GATEWAY_ID)}` })).json();
    expect(published).toMatchObject({ log: GATEWAY_ID, seq: 5, hash: chain.head });
    const check = (await registry.inject({ method: 'POST', url: '/api/v1/receipts/check', payload: { receipts } })).json();
    expect(check).toMatchObject({ ok: true, matches_published_head: true });
    await gw.close();
  });
});
