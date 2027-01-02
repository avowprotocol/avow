import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  VoicePasskeyClient,
  VoicePasskeyError,
  computeAssurance,
  validateVoicePasskeyProof,
} from '../src/index.js';

interface MockState {
  enrolled: Map<string, { locked: boolean; failedAttempts: number }>;
  requests: Array<{ method: string; path: string; headers: http.IncomingHttpHeaders }>;
  nextOverride: { status: number; body: string } | null;
  delayMs: number;
  customProof: unknown;
  setCustomProof: boolean;
  seq: number;
}

async function startMockServer(opts: { apiKey?: string; clock?: () => number } = {}) {
  const state: MockState = {
    enrolled: new Map(),
    requests: [],
    nextOverride: null,
    delayMs: 0,
    customProof: undefined,
    setCustomProof: false,
    seq: 0,
  };
  const nowFn = opts.clock ?? (() => Math.floor(Date.now() / 1000));

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const raw = Buffer.concat(chunks).toString('utf8');
      state.requests.push({ method: req.method ?? 'GET', path: url.pathname, headers: req.headers });

      const respond = (status: number, body: string, type = 'application/json') => {
        res.writeHead(status, { 'Content-Type': type });
        res.end(body);
      };
      const sendJson = (status: number, obj: unknown) => respond(status, JSON.stringify(obj));

      const run = () => {
        if (state.nextOverride) {
          const ov = state.nextOverride;
          state.nextOverride = null;
          return respond(ov.status, ov.body, 'text/plain');
        }
        if (opts.apiKey && req.headers.authorization !== `Bearer ${opts.apiKey}`) {
          return sendJson(401, { ok: false, code: 'unauthorized', message: 'Invalid bearer token' });
        }

        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const keyOf = (cid: string, cref: string) => `${cid}|${cref}`;

        if (req.method === 'POST' && url.pathname === '/v1/voice-passkey/enrol') {
          state.enrolled.set(keyOf(String(body.client_id), String(body.caller_ref)), { locked: false, failedAttempts: 0 });
          return sendJson(200, { ok: true, enrolled: true, status: 'enrolled' });
        }
        if (req.method === 'GET' && url.pathname === '/v1/voice-passkey/status') {
          const rec = state.enrolled.get(keyOf(url.searchParams.get('client_id') ?? '', url.searchParams.get('caller_ref') ?? ''));
          return sendJson(200, {
            ok: true,
            enrolled: Boolean(rec),
            locked: rec?.locked ?? false,
            failed_attempts: rec?.failedAttempts ?? 0,
          });
        }
        if (req.method === 'POST' && url.pathname === '/v1/voice-passkey/revoke') {
          const existed = state.enrolled.delete(keyOf(String(body.client_id), String(body.caller_ref)));
          return sendJson(200, { ok: true, revoked: existed, message: existed ? 'revoked' : 'not found' });
        }
        if (req.method === 'POST' && url.pathname === '/v1/voice-passkey/verify') {
          const rec = state.enrolled.get(keyOf(String(body.client_id), String(body.caller_ref)));
          if (!rec) return sendJson(200, { ok: false, match: false, code: 'not_enrolled', message: 'Caller not enrolled' });
          if (rec.locked) return sendJson(200, { ok: false, match: false, code: 'auth_locked', message: 'Caller is locked' });
          if (String(body.caller_ref).endsWith('-mismatch')) {
            return sendJson(200, { ok: false, match: false, score: 0.2, code: 'voice_mismatch', message: 'Voice did not match' });
          }
          if (state.setCustomProof) {
            const p = state.customProof;
            state.setCustomProof = false;
            return sendJson(200, { ok: true, match: true, score: 0.9, proof: p });
          }
          state.seq += 1;
          const amr = Array.isArray(body.amr) ? (body.amr as string[]) : ['voice'];
          return sendJson(200, {
            ok: true,
            match: true,
            score: 0.94,
            proof: {
              amr,
              assurance: computeAssurance(amr),
              auth_ref: `vp-mock-${String(state.seq).padStart(4, '0')}`,
              auth_at: nowFn(),
            },
          });
        }
        return sendJson(404, { ok: false, code: 'not_found', message: 'Not found' });
      };

      if (state.delayMs > 0) setTimeout(run, state.delayMs);
      else run();
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Expected TCP address');
  const url = `http://127.0.0.1:${addr.port}`;
  const close = () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  return { url, state, close };
}

describe('VoicePasskeyClient', () => {
  it('validates configuration', () => {
    expect(() => new VoicePasskeyClient({ baseUrl: '' })).toThrow(RangeError);
    expect(() => new VoicePasskeyClient({ baseUrl: 'ftp://example.test' })).toThrow(RangeError);
    expect(() => new VoicePasskeyClient({ baseUrl: 'https://example.test', timeoutMs: 0 })).toThrow(RangeError);
    expect(() => new VoicePasskeyClient({ baseUrl: 'https://example.test', maxAgeSeconds: 0 })).toThrow(RangeError);
  });

  it('runs enrol, status, verify, and revoke against a local mock server', async () => {
    const now = 1796133600;
    const mock = await startMockServer({ apiKey: 'test-token-123', clock: () => now });
    try {
      const client = new VoicePasskeyClient({
        baseUrl: mock.url,
        apiKey: 'test-token-123',
        headers: { 'X-Tenant': 'clinic-qa' },
        clock: () => now,
      });

      expect((await client.status({ clientId: 'clinic-1', callerRef: '+15550100' })).enrolled).toBe(false);
      const en = await client.enrol({ clientId: 'clinic-1', callerRef: '+15550100', metadata: { channel: 'voice' } });
      expect(en).toMatchObject({ ok: true, enrolled: true, status: 'enrolled' });
      expect(mock.state.requests.at(-1)?.headers['x-tenant']).toBe('clinic-qa');

      const st = await client.status({ clientId: 'clinic-1', callerRef: '+15550100' });
      expect(st).toMatchObject({ ok: true, enrolled: true, locked: false });

      const vr = await client.verify({
        clientId: 'clinic-1',
        callerRef: '+15550100',
        amr: ['voice', 'passcode'],
        requiredAmr: ['voice', 'passcode'],
        minAssurance: 'high',
      });
      expect(vr.ok).toBe(true);
      expect(vr.match).toBe(true);
      expect(vr.proof).toEqual({
        amr: ['voice', 'passcode'],
        assurance: 'high',
        auth_ref: 'vp-mock-0001',
        auth_at: now,
      });

      const rev = await client.revoke({ clientId: 'clinic-1', callerRef: '+15550100' });
      expect(rev).toMatchObject({ ok: true, revoked: true });
      expect((await client.status({ clientId: 'clinic-1', callerRef: '+15550100' })).enrolled).toBe(false);
    } finally {
      await mock.close();
    }
  });

  it('handles not_enrolled, voice_mismatch, and auth_locked', async () => {
    const now = 1796133600;
    const mock = await startMockServer({ clock: () => now });
    try {
      const client = new VoicePasskeyClient({ baseUrl: mock.url, clock: () => now });
      expect(await client.verify({ clientId: 'c1', callerRef: '+15550199' })).toMatchObject({ ok: false, match: false, code: 'not_enrolled' });

      await client.enrol({ clientId: 'c1', callerRef: '+15550100-mismatch' });
      expect(await client.verify({ clientId: 'c1', callerRef: '+15550100-mismatch' })).toMatchObject({ ok: false, code: 'voice_mismatch' });

      await client.enrol({ clientId: 'c1', callerRef: '+15550101' });
      mock.state.enrolled.get('c1|+15550101')!.locked = true;
      expect(await client.verify({ clientId: 'c1', callerRef: '+15550101' })).toMatchObject({ ok: false, code: 'auth_locked' });
    } finally {
      await mock.close();
    }
  });

  it('rejects missing, expired, future-skewed, spoofed, and secret-bearing proofs', async () => {
    const now = 1796133600;
    const mock = await startMockServer({ clock: () => now });
    try {
      const client = new VoicePasskeyClient({ baseUrl: mock.url, maxAgeSeconds: 300, clock: () => now });
      await client.enrol({ clientId: 'c1', callerRef: '+15550100' });

      expect(() => validateVoicePasskeyProof(null, { now })).toThrowError(expect.objectContaining({ code: 'auth_required' }));

      mock.state.setCustomProof = true;
      mock.state.customProof = { amr: ['voice'], assurance: 'medium', auth_ref: 'vp-old', auth_at: now - 301 };
      await expect(client.verify({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'auth_expired' });

      mock.state.setCustomProof = true;
      mock.state.customProof = { amr: ['voice'], assurance: 'medium', auth_ref: 'vp-fut', auth_at: now + 301 };
      await expect(client.verify({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'auth_expired' });

      mock.state.setCustomProof = true;
      mock.state.customProof = { amr: ['passcode'], assurance: 'high', auth_ref: 'vp-spf', auth_at: now };
      await expect(client.verify({ clientId: 'c1', callerRef: '+15550100', minAssurance: 'high' })).rejects.toMatchObject({ code: 'auth_insufficient' });

      mock.state.setCustomProof = true;
      mock.state.customProof = { amr: ['voice', 'passcode'], auth_ref: 'vp-bad', auth_at: now, pin: '1234' };
      await expect(client.verify({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'invalid_proof' });
    } finally {
      await mock.close();
    }
  });

  it('handles HTTP 401, 500, non-JSON, timeout, and custom paths', async () => {
    const mock = await startMockServer({ apiKey: 'ok-key' });
    try {
      const bad = new VoicePasskeyClient({ baseUrl: mock.url, apiKey: 'wrong' });
      await expect(bad.enrol({ clientId: 'c1', callerRef: '+15550100' })).rejects.toBeInstanceOf(VoicePasskeyError);

      const client = new VoicePasskeyClient({ baseUrl: mock.url, apiKey: 'ok-key', timeoutMs: 120 });

      mock.state.nextOverride = { status: 500, body: JSON.stringify({ code: 'upstream_down', message: 'boom' }) };
      await expect(client.status({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'upstream_down', status: 500 });

      mock.state.nextOverride = { status: 502, body: '<html>bad gateway</html>' };
      await expect(client.status({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'invalid_response', status: 502 });

      mock.state.delayMs = 350;
      await expect(client.status({ clientId: 'c1', callerRef: '+15550100' })).rejects.toMatchObject({ code: 'timeout' });
      mock.state.delayMs = 0;

      const seen: string[] = [];
      const custom = new VoicePasskeyClient({
        baseUrl: 'https://voice.example.test',
        paths: { enrol: '/custom/enrol' },
        fetchFn: async (input) => {
          seen.push(String(input));
          return new Response(JSON.stringify({ ok: true, enrolled: true }), { status: 200 });
        },
      });
      await custom.enrol({ clientId: 'c1', callerRef: '+15550100' });
      expect(seen).toEqual(['https://voice.example.test/custom/enrol']);
    } finally {
      await mock.close();
    }
  });
});
