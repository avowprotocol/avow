import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  decode, memoryReplayStore, verifyHttpRequest, verifyReceiptChain, verifyWitnessedReceipt,
  type CheckActionResult, type ReceiptPayload,
} from '@avowprotocol/sdk';
import { buildGateway } from '../src/app.js';
import { validateConfig, type AgentConfig } from '../src/config.js';
import { matchPattern, restOf, toolScope } from '../src/proxy.js';
import { memoryStore } from '../src/store.js';
import { AGENT_ID, GATEWAY_ID, SALT, world, type World } from './fixtures.js';

const AGENT_TOKEN = 'agent-proxy-token-for-tests-0123456789';
const AGENT_TOKEN_SHA = createHash('sha256').update(AGENT_TOKEN).digest('hex');
const auth = { authorization: `Bearer ${AGENT_TOKEN}` };
const SCOPES = ['payment.initiate', 'data.read:payments', 'data.read:crm', 'tool.search'];

interface Seen { method: string; url: string; headers: IncomingMessage['headers']; body: Buffer; check?: CheckActionResult }

/** A local API and MCP server that verify the gateway's Avow headers the way a real receiver would (spec §9.1). */
function upstream(w: () => World, base: () => string, mcpUrl: () => string): Promise<{ server: Server; port: number; seen: Seen[] }> {
  const seen: Seen[] = [];
  const replay = memoryReplayStore();
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const s: Seen = { method: req.method!, url: req.url!, headers: req.headers, body };
    seen.push(s);
    const url = req.url!;
    if (req.headers['avow-envelope']) {
      const audience = url.startsWith('/mcp') ? mcpUrl() : base();
      const amount = url === '/v1/payments' ? { value: JSON.parse(body.toString()).amount, currency: 'INR' } : undefined;
      s.check = await verifyHttpRequest({ headers: req.headers, body: new Uint8Array(body), card: w().cardJws, resolveKey: w().resolveKey, seen: replay, audience: { type: 'url', value: audience }, ...(amount ? { amount } : {}) });
    }
    if (url.startsWith('/mcp')) {
      const msg = JSON.parse(body.toString() || '{}');
      if (msg.method === 'tools/list') {
        const result = { tools: [{ name: 'lookup_customer' }, { name: 'delete_customer' }, { name: 'search' }] };
        if (url === '/mcp-sse') {
          res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 's-1' });
          return res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result })}\n\n`);
        }
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's-1' });
        return res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
      }
      if (msg.method === 'tools/call') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `ran ${msg.params.name}` }] } }));
      }
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's-1' });
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? null, result: { protocolVersion: '2025-06-18' } }));
    }
    if (url === '/v1/payments' && req.method === 'POST') { res.writeHead(201, { 'content-type': 'application/json', 'content-encoding': 'identity' }); return res.end('{"id":"pay_1","status":"created"}'); }
    if (url.startsWith('/v1/payments/') && req.method === 'GET') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"id":"pay_1"}'); }
    if (url === '/v1/redirect-out') { res.writeHead(302, { location: 'https://evil.example/steal' }); return res.end(); }
    if (url === '/v1/redirect-in') { res.writeHead(302, { location: '/v1/payments/pay_1?x=1' }); return res.end(); }
    if (url === '/v1/fail') { res.writeHead(500); return res.end('boom'); }
    res.writeHead(404); res.end();
  });
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => ok({ server, port: (server.address() as AddressInfo).port, seen })));
}

let up: Awaited<ReturnType<typeof upstream>>;
let w: World;
const baseUrl = () => `http://127.0.0.1:${up.port}/v1`;
const mcpUrl = () => `http://127.0.0.1:${up.port}/mcp`;

beforeAll(async () => {
  up = await upstream(() => w, baseUrl, mcpUrl);
});
afterAll(() => new Promise<void>((ok) => up.server.close(() => ok())));

function agentFromConfig(): AgentConfig {
  const cfg = validateConfig({
    gateway: { id: GATEWAY_ID, key_file: 'g.key' },
    agents: [{
      id: AGENT_ID, card: 'c.jwt', grant: 'g.jwt', key_file: 'a.key', proxy_token_sha256: AGENT_TOKEN_SHA,
      upstreams: [{
        name: 'payments', base_url: baseUrl(), allow_insecure_http: true, inject_headers: { 'X-Api-Key': 'PAY_KEY' },
        routes: [
          { method: 'POST', path: '/payments', action: 'payment.initiate', amount_from: { pointer: '/amount', currency: 'INR' } },
          { method: 'GET', path: '/payments/:id', action: 'data.read:payments' },
          { method: 'GET', path: '/redirect-out', action: 'data.read:payments' },
          { method: 'GET', path: '/redirect-in', action: 'data.read:payments' },
          { method: 'GET', path: '/fail', action: 'data.read:payments' },
          { method: '*', path: '/admin/**', action: 'data.delete:payments' },
        ],
      }],
      mcp_servers: [
        { name: 'crm', url: mcpUrl(), allow_insecure_http: true, tools: { lookup_customer: 'data.read:crm', delete_customer: 'data.delete:crm' } },
        { name: 'crm-sse', url: `http://127.0.0.1:${up.port}/mcp-sse`, allow_insecure_http: true, tools: { lookup_customer: 'data.read:crm' } },
      ],
    }],
  }, '/tmp');
  return cfg.agents[0]!;
}

async function setup(opts: { limits?: Record<string, unknown> } = {}) {
  w = await world({ scopes: SCOPES, maxScopes: [...SCOPES, 'data.delete'], limits: { max_amount: { value: 1000, currency: 'INR' }, ...opts.limits } });
  const agent = await w.load({ ...agentFromConfig(), card: w.cardJws, grant: [w.grantJws] });
  const store = memoryStore();
  const app = buildGateway({
    gatewayId: GATEWAY_ID, gatewayName: 'Clinic gateway', gatewaySigner: w.gatewayKey, agents: [agent], store,
    registry: { registerIntent: async () => { throw new Error('unused'); }, postLogHead: async () => ({ seq: 0, hash: '' }) },
    salt: SALT, platformTokens: [], isRevoked: async () => false, env: { PAY_KEY: 'secret-api-key' },
  });
  const receipts = async () => (await store.receipts(GATEWAY_ID, 1, 100)).map((r) => r.jws);
  const last = async () => decode<ReceiptPayload & { subject: string }>((await receipts()).at(-1)!).payload;
  up.seen.length = 0;
  return { app, store, receipts, last };
}

describe('route patterns', () => {
  it('matches :name, * and **', () => {
    expect(matchPattern('/payments/:id', ['payments', 'p1'])).toBe(true);
    expect(matchPattern('/payments/:id', ['payments'])).toBe(false);
    expect(matchPattern('/payments/:id', ['payments', 'p1', 'x'])).toBe(false);
    expect(matchPattern('/admin/**', ['admin', 'a', 'b'])).toBe(true);
    expect(matchPattern('/a/*/c', ['a', 'b', 'c'])).toBe(true);
    expect(toolScope('Get-Weather!')).toBe('tool.get-weather');
    expect(toolScope('9lives')).toBe('tool.t9lives');
  });
});

describe('HTTP proxy', () => {
  it('needs the agent token (unknown agent and bad token look the same)', async () => {
    const { app } = await setup();
    expect((await app.inject({ url: '/proxy/priya/payments/payments/p1' })).statusCode).toBe(401);
    expect((await app.inject({ url: '/proxy/priya/payments/payments/p1', headers: { authorization: 'Bearer wrong' } })).statusCode).toBe(401);
    expect((await app.inject({ url: '/proxy/nobody/payments/payments/p1', headers: auth })).statusCode).toBe(401);
    expect(up.seen).toHaveLength(0);
  });

  it('forwards an allowed call, signed so the API verifies it, and records a receipt without the body', async () => {
    const { app, last } = await setup();
    const body = JSON.stringify({ amount: 499, to: 'secret-patient-name' });
    const res = await app.inject({ method: 'POST', url: '/proxy/priya/payments/payments', headers: { ...auth, 'content-type': 'application/json', 'avow-envelope': 'forged' }, payload: body });
    expect(res.statusCode).toBe(201);
    expect(res.json()).toEqual({ id: 'pay_1', status: 'created' });
    expect(res.headers['avow-receipt']).toBeTruthy();
    expect(res.headers['content-encoding']).toBeUndefined();
    const s = up.seen[0]!;
    expect(s.body.toString()).toBe(body); // byte for byte: the envelope's body_hash covers exactly this
    expect(s.headers['x-api-key']).toBe('secret-api-key');
    expect(s.headers.authorization).toBeUndefined(); // the agent's gateway token never reaches the API
    expect(s.check?.ok).toBe(true);
    expect(s.check?.envelope?.action).toBe('payment.initiate');
    const r = await last();
    expect(r.subject).toBe(AGENT_ID);
    expect(r.action).toBe('payment.initiate');
    expect(r.outcome).toBe('done');
    expect(r.detail).toMatchObject({ mode: 'proxy', upstream: 'payments', method: 'POST', route: '/payments', status: 201, amount: { value: 499, currency: 'INR' } });
    expect(JSON.stringify(r)).not.toContain('secret-patient-name');
    expect(r.intent).toMatch(/^sha256:/);
  });

  it('records the route template, not the real path', async () => {
    const { app, last } = await setup();
    const res = await app.inject({ url: '/proxy/priya/payments/payments/pay_SECRET42?expand=1', headers: auth });
    expect(res.statusCode).toBe(200);
    expect(up.seen[0]!.url).toBe('/v1/payments/pay_SECRET42?expand=1');
    const r = await last();
    expect(r.detail).toMatchObject({ route: '/payments/:id', method: 'GET' });
    expect(JSON.stringify(r)).not.toContain('SECRET42');
  });

  it('denies an amount above max_amount without forwarding', async () => {
    const { app, last } = await setup();
    const res = await app.inject({ method: 'POST', url: '/proxy/priya/payments/payments', headers: { ...auth, 'content-type': 'application/json' }, payload: '{"amount":5000}' });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toMatchObject({ error: 'avow_denied', reason: 'amount_exceeded' });
    expect(up.seen).toHaveLength(0);
    expect((await last()).outcome).toBe('denied');
  });

  it('denies a scope the grant does not give, and an unknown route', async () => {
    const { app } = await setup();
    const a = await app.inject({ method: 'DELETE', url: '/proxy/priya/payments/admin/users/1', headers: auth });
    expect(a.json()).toMatchObject({ reason: 'scope_denied' });
    const b = await app.inject({ url: '/proxy/priya/payments/other', headers: auth });
    expect(b.statusCode).toBe(403);
    expect(b.json()).toMatchObject({ reason: 'no_route' });
    expect(up.seen).toHaveLength(0);
  });

  it('Stop blocks the very next call', async () => {
    const { app, store } = await setup();
    expect((await app.inject({ url: '/proxy/priya/payments/payments/p1', headers: auth })).statusCode).toBe(200);
    await store.setStopped(AGENT_ID, true, Math.floor(Date.now() / 1000));
    const res = await app.inject({ url: '/proxy/priya/payments/payments/p1', headers: auth });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toMatchObject({ reason: 'stopped' });
    expect(up.seen).toHaveLength(1);
  });

  it('never follows a redirect to another host; rewrites one inside the API', async () => {
    const { app, last } = await setup();
    const out = await app.inject({ url: '/proxy/priya/payments/redirect-out', headers: auth });
    expect(out.statusCode).toBe(502);
    expect(out.json()).toMatchObject({ error: 'redirect_blocked' });
    expect((await last()).outcome).toBe('failed');
    expect(up.seen.map((s) => s.url)).toEqual(['/v1/redirect-out']);
    const inside = await app.inject({ url: '/proxy/priya/payments/redirect-in', headers: auth });
    expect(inside.statusCode).toBe(302);
    expect(inside.headers.location).toBe('/proxy/priya/payments/payments/pay_1?x=1');
  });

  it('refuses dot segments and encoded slashes', async () => {
    const { app } = await setup();
    // The raw URL as a real HTTP server receives it (the test client would normalise dot segments first).
    expect(restOf('/proxy/priya/payments/payments/%2e%2e', 3)).toBeNull();
    expect(restOf('/proxy/priya/payments/a/../b', 3)).toBeNull();
    expect(restOf('/proxy/priya/payments/payments%2F..%2Fadmin', 3)).toBeNull();
    expect(restOf('/proxy/priya/payments/a%5Cb', 3)).toBeNull();
    expect(restOf('/proxy/priya/payments/payments/p%201?x=1', 3)).toEqual({ path: '/payments/p%201', segs: ['payments', 'p 1'], query: '?x=1' });
    expect((await app.inject({ url: '/proxy/priya/payments/payments%2F..%2Fadmin', headers: auth })).statusCode).toBe(400);
    expect(up.seen).toHaveLength(0);
  });

  it('records a failed call when the API answers with an error', async () => {
    const { app, last } = await setup();
    const res = await app.inject({ url: '/proxy/priya/payments/fail', headers: auth });
    expect(res.statusCode).toBe(500);
    expect(await last()).toMatchObject({ outcome: 'failed', detail: { status: 500 } });
  });
});

describe('MCP proxy', () => {
  const rpc = (app: Awaited<ReturnType<typeof setup>>['app'], server: string, msg: object) =>
    app.inject({ method: 'POST', url: `/mcp/priya/${server}`, headers: { ...auth, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, payload: JSON.stringify(msg) });

  it('passes initialize through and keeps the session header', async () => {
    const { app, receipts } = await setup();
    const res = await rpc(app, 'crm', { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    expect(res.statusCode).toBe(200);
    expect(res.headers['mcp-session-id']).toBe('s-1');
    expect(up.seen[0]!.headers['avow-envelope']).toBeUndefined();
    expect(await receipts()).toHaveLength(0);
  });

  it('removes tools the grant does not allow from tools/list (JSON and SSE)', async () => {
    const { app } = await setup();
    const res = await rpc(app, 'crm', { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(res.json().result.tools.map((t: { name: string }) => t.name)).toEqual(['lookup_customer', 'search']);
    const sse = await rpc(app, 'crm-sse', { jsonrpc: '2.0', id: 3, method: 'tools/list' });
    const data = JSON.parse(sse.body.split('\n').find((l) => l.startsWith('data:'))!.slice(5));
    expect(data.result.tools.map((t: { name: string }) => t.name)).toEqual(['lookup_customer', 'search']); // tool.search is granted
  });

  it('forwards an allowed tools/call signed, and blocks a denied one with the Blocked by Avow text', async () => {
    const { app, receipts } = await setup();
    const ok = await rpc(app, 'crm', { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'lookup_customer', arguments: { name: 'Asha secret' } } });
    expect(ok.json().result.content[0].text).toBe('ran lookup_customer');
    expect(up.seen[0]!.check?.ok).toBe(true);
    expect(up.seen[0]!.check?.envelope?.action).toBe('data.read:crm');
    const no = await rpc(app, 'crm', { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'delete_customer', arguments: {} } });
    expect(no.statusCode).toBe(200);
    expect(no.json()).toEqual({ jsonrpc: '2.0', id: 5, result: { isError: true, content: [{ type: 'text', text: expect.stringMatching(/^Blocked by Avow: scope_denied: /) }] } });
    expect(up.seen).toHaveLength(1);
    const rs = (await receipts()).map((r) => decode<ReceiptPayload>(r).payload);
    expect(rs.map((r) => [r.action, r.outcome])).toEqual([['data.read:crm', 'done'], ['data.delete:crm', 'denied']]);
    expect(JSON.stringify(rs)).not.toContain('Asha');
  });

  it('refuses JSON-RPC batches', async () => {
    const { app } = await setup();
    const res = await app.inject({ method: 'POST', url: '/mcp/priya/crm', headers: { ...auth, 'content-type': 'application/json' }, payload: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'delete_customer' } }]) });
    expect(res.statusCode).toBe(400);
    expect(up.seen).toHaveLength(0);
  });
});

describe('receipts', () => {
  it('form one chain the SDK verifies, each a witnessed receipt about the agent', async () => {
    const { app, receipts } = await setup();
    await app.inject({ url: '/proxy/priya/payments/payments/p1', headers: auth });
    await app.inject({ method: 'POST', url: '/proxy/priya/payments/payments', headers: { ...auth, 'content-type': 'application/json' }, payload: '{"amount":5000}' });
    await app.inject({ method: 'POST', url: '/mcp/priya/crm', headers: { ...auth, 'content-type': 'application/json' }, payload: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'search' } }) });
    const rs = await receipts();
    expect(rs).toHaveLength(3);
    const chain = await verifyReceiptChain(rs, { resolveKey: w.resolveKey });
    expect(chain.ok).toBe(true);
    const gatewayCard = await import('@avowprotocol/sdk').then((m) => m.createCard({
      sub: GATEWAY_ID, kind: 'machine', name: 'Clinic gateway', operator: { id: w.operator.iss, name: 'Green Leaf Clinic' }, ai: false,
      purposes: ['support'], max_scopes: [], keys: { keys: [w.gatewayKey.publicJwk] }, gateway: { channels: ['http', 'mcp'], mode: 'proxy' },
    } as never, w.operator));
    for (const r of rs) {
      const v = await verifyWitnessedReceipt(r, { resolveKey: w.resolveKey, gatewayCard, subjectCard: w.cardJws });
      expect(v.ok).toBe(true);
    }
  });
});

describe('proxy config', () => {
  const cfg = (agent: Record<string, unknown>) => () => validateConfig({ gateway: { id: GATEWAY_ID, key_file: 'g.key' }, agents: [{ id: AGENT_ID, card: 'c', grant: 'g', key_file: 'a', ...agent }] }, '/tmp');
  const up1 = { name: 'api', base_url: 'https://api.example/v1', routes: [{ method: 'GET', path: '/x', action: 'data.read:x' }] };
  it('needs https, a proxy token, safe headers and real scopes', () => {
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [up1] })).not.toThrow();
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, base_url: 'http://api.example' }] })).toThrow(/https/);
    expect(cfg({ upstreams: [up1] })).toThrow(/proxy_token_sha256/);
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, inject_headers: { Host: 'X' } }] })).toThrow(/may set/);
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, inject_headers: { 'X-Key': 'sk_live_value-123' } }] })).toThrow(/environment variable/);
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, routes: [{ path: '/x', action: 'data.*' }] }] })).toThrow(/one scope/);
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, routes: [{ path: '/../x', action: 'data.read' }] }] })).toThrow(/\.\./);
    expect(cfg({ proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, base_url: 'https://u:p@api.example' }] })).toThrow(/user name/);
  });
  it('refuses to start when an injected secret is missing', async () => {
    const w2 = await world({ scopes: SCOPES, maxScopes: SCOPES });
    const parsed = validateConfig({ gateway: { id: GATEWAY_ID, key_file: 'g.key' }, agents: [{ id: AGENT_ID, card: 'c', grant: 'g', key_file: 'a', proxy_token_sha256: AGENT_TOKEN_SHA, upstreams: [{ ...up1, inject_headers: { 'X-Key': 'MISSING_ENV' } }] }] }, '/tmp').agents[0]!;
    const agent = await w2.load({ ...parsed, card: w2.cardJws, grant: [w2.grantJws] });
    expect(() => buildGateway({
      gatewayId: GATEWAY_ID, gatewayName: 'g', gatewaySigner: w2.gatewayKey, agents: [agent], store: memoryStore(),
      registry: { registerIntent: async () => { throw new Error('x'); }, postLogHead: async () => ({ seq: 0, hash: '' }) },
      salt: SALT, platformTokens: [], isRevoked: async () => false, env: {},
    })).toThrow(/MISSING_ENV/);
  });
});
