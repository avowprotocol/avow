import { describe, expect, it } from 'vitest';
import { createCard, createIntent, generateKeyPair, staticResolver } from '@avowprotocol/sdk';
import { buildRegistry } from '../src/app.js';
import { rateLimiter } from '../src/limits.js';
import { memoryStore } from '../src/store.js';

describe('rateLimiter', () => {
  it('allows at most max calls in any window, including across a window boundary', () => {
    const allow = rateLimiter(3, 60);
    expect([allow('ip', 59), allow('ip', 59.5), allow('ip', 59.9)]).toEqual([true, true, true]);
    // A fixed window starting at 0 would reset at 60 and allow 3 more here: 6 calls in 2 seconds.
    expect(allow('ip', 60.1)).toBe(false);
    expect(allow('ip', 61)).toBe(false);
    expect(allow('ip', 119.1)).toBe(true); // the call at 59 has left the window
    expect(allow('ip', 119.2)).toBe(false);
  });

  it('counts keys separately', () => {
    const allow = rateLimiter(1, 60);
    expect(allow('a', 0)).toBe(true);
    expect(allow('b', 0)).toBe(true);
    expect(allow('a', 1)).toBe(false);
  });

  it('never allows more than max in any 60-second span under steady pressure', () => {
    const allow = rateLimiter(10, 60);
    const ok: number[] = [];
    for (let t = 0; t < 600; t += 0.7) if (allow('x', t)) ok.push(t);
    for (const t of ok) expect(ok.filter((u) => u > t - 60 && u <= t).length).toBeLessThanOrEqual(10);
    expect(ok.length).toBeGreaterThanOrEqual(90);
  });
});

describe('HTTP sliding-window burst limits', () => {
  async function createTestApp() {
    let clock = Math.floor(Date.now() / 1000);
    const opKeys = await generateKeyPair();
    const agentKeys = await generateKeyPair();
    const operator = { ...opKeys, iss: 'avow:limit.example:org:ops' };
    const agent = { ...agentKeys, iss: 'avow:limit.example:agent:bot' };
    const app = buildRegistry({
      store: memoryStore(),
      publicUrl: 'https://avowprotocol.dev',
      salt: 'test-salt-0123456789-0123456789-xx',
      resolveKey: staticResolver({ 'limit.example': { keys: [opKeys.publicJwk] } }),
      now: () => clock,
    });
    const card = await createCard({
      sub: agent.iss,
      kind: 'agent',
      name: 'Burst Bot',
      operator: { id: operator.iss, name: 'Limit Org' },
      ai: true,
      purposes: ['support'],
      max_scopes: ['message.send'],
      keys: { keys: [agentKeys.publicJwk] },
    }, operator);
    const intent = await createIntent({
      to: { type: 'avow', value: 'avow:limit.example:machine:api' },
      purpose: 'support',
      ref: 'burst-ref-1',
      exp: clock + 3600,
    }, agent);
    return { app, card, intent, agent, advance: (s: number) => { clock += s; } };
  }

  it('caps burst requests per IP on verify-code lookups and receipts/check at 30', async () => {
    const { app, card, intent } = await createTestApp();
    await app.inject({ method: 'POST', url: '/api/v1/cards', headers: { 'x-forwarded-for': '198.51.100.1' }, payload: { jws: card } });
    const created = await app.inject({ method: 'POST', url: '/api/v1/intents', headers: { 'x-forwarded-for': '198.51.100.1' }, payload: { jws: intent } });
    const validCode = created.json().code as string;

    const codeStatuses: number[] = [];
    for (let i = 0; i < 35; i++) {
      const r = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.10' } });
      codeStatuses.push(r.statusCode);
    }
    expect(codeStatuses.filter((s) => s !== 429).length).toBe(30);
    expect(codeStatuses.filter((s) => s === 429).length).toBe(5);

    // Different IP is counted independently.
    const otherIp = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.11' } });
    expect(otherIp.statusCode).not.toBe(429);

    // receipts/check shares lookupLimit (30/min/IP).
    const receiptStatuses: number[] = [];
    for (let i = 0; i < 35; i++) {
      const r = await app.inject({
        method: 'POST',
        url: '/api/v1/receipts/check',
        headers: { 'x-forwarded-for': '203.0.113.20' },
        payload: { receipts: [] },
      });
      receiptStatuses.push(r.statusCode);
    }
    expect(receiptStatuses.filter((s) => s !== 429).length).toBe(30);
    expect(receiptStatuses.filter((s) => s === 429).length).toBe(5);
  });

  it('caps burst read requests per IP across cards, agents, and log-heads at 120', async () => {
    const { app, agent } = await createTestApp();
    const id = encodeURIComponent(agent.iss);
    const urls = [
      `/api/v1/cards/${id}`,
      '/api/v1/agents?domain=limit.example',
      `/api/v1/log-heads?log=${id}`,
    ];
    const statuses: number[] = [];
    for (let i = 0; i < 125; i++) {
      const r = await app.inject({ url: urls[i % urls.length]!, headers: { 'x-forwarded-for': '203.0.113.30' } });
      statuses.push(r.statusCode);
    }
    expect(statuses.filter((s) => s !== 429).length).toBe(120);
    expect(statuses.filter((s) => s === 429).length).toBe(5);
  });

  it('caps burst intent submissions per issuer at 600 even when rotating IPs', async () => {
    const { app, card, intent } = await createTestApp();
    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/cards',
      headers: { 'x-forwarded-for': '198.51.100.1' },
      payload: { jws: card },
    });
    expect(reg.statusCode).toBe(201);

    // Spread 605 requests across 11 IPs so per-IP writeLimit (60/min) is not hit first.
    let allowed = 0;
    let limited = 0;
    for (let i = 0; i < 605; i++) {
      const ip = `198.51.100.${10 + (i % 11)}`;
      const r = await app.inject({
        method: 'POST',
        url: '/api/v1/intents',
        headers: { 'x-forwarded-for': ip },
        payload: { jws: intent },
      });
      if (r.statusCode === 429) limited++;
      else allowed++;
    }
    expect(allowed).toBe(600);
    expect(limited).toBe(5);
  });

  it('locks out an IP after 10 wrong verify codes in 10 minutes without blocking valid codes or other IPs', async () => {
    const { app, card, intent, advance } = await createTestApp();
    await app.inject({ method: 'POST', url: '/api/v1/cards', headers: { 'x-forwarded-for': '198.51.100.1' }, payload: { jws: card } });
    const created = await app.inject({ method: 'POST', url: '/api/v1/intents', headers: { 'x-forwarded-for': '198.51.100.1' }, payload: { jws: intent } });
    expect(created.statusCode).toBe(201);
    const validCode = created.json().code as string;

    // 10 valid lookups do not trigger lockout.
    for (let i = 0; i < 10; i++) {
      const ok = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.70' } });
      expect(ok.statusCode).toBe(200);
    }

    // 10 wrong codes (skip 000000, which is the fixed demo code) return 404; 11th request (even valid code) is locked out with 429.
    for (let i = 1; i <= 10; i++) {
      const wrongCode = String(i).padStart(6, '0');
      const r = await app.inject({ url: `/api/v1/verify/code/${wrongCode}`, headers: { 'x-forwarded-for': '203.0.113.71' } });
      expect(r.statusCode).toBe(404);
      advance(30); // spread inside 10-minute window (total elapsed: 300s)
    }
    const blockedValid = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.71' } });
    expect(blockedValid.statusCode).toBe(429);

    // Another IP is unaffected.
    const otherIp = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.72' } });
    expect(otherIp.statusCode).toBe(200);

    // After the oldest wrong code leaves the 10-minute window, the IP is unblocked.
    advance(301);
    const unblocked = await app.inject({ url: `/api/v1/verify/code/${validCode}`, headers: { 'x-forwarded-for': '203.0.113.71' } });
    expect(unblocked.statusCode).toBe(200);
  });
});
