import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { Readable, Transform } from 'node:stream';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  avowHeaders, createEnvelope, createIntent, decode, hash, scopeAllowed,
  type AmountLimit, type CounterpartyRef, type EnvelopePayload, type Outcome, type RevocationChecker,
} from '@avowprotocol/sdk';
import type { LoadedAgent } from './agents.js';
import type { McpServerConfig, RouteConfig, UpstreamConfig } from './config.js';
import { checkRequest, REASON_TEXT, type Decision } from './policy.js';
import type { ReceiptRow } from './store.js';

/**
 * Proxy mode (docs/gateway/proxy-design.md): the agent points its base URL at the gateway. Every API call and MCP
 * tool call is checked against the agent's grant, signed with the agent key the gateway holds (spec §9.1 headers,
 * so the API can verify it), forwarded, and recorded as a witnessed receipt. Bodies are never stored: receipts
 * hold the route template, the status and the body hash.
 */

export interface ProxyContext {
  agents: LoadedAgent[];
  now: () => number;
  writeReceipt(r: { subject: string; action: string; outcome: Outcome; intent?: string | null; grant?: string; detail?: Record<string, unknown>; display?: string }): Promise<ReceiptRow>;
  /** Per-agent rate limit; false = over the limit. */
  allow(agentId: string): boolean;
  isRevoked: RevocationChecker;
  isStopped(agent: string): Promise<boolean>;
  /** Values for inject_headers (environment variable name → value). */
  env: Record<string, string | undefined>;
  fetch?: typeof fetch;
}

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'trailers',
  'transfer-encoding', 'upgrade', 'host', 'content-length',
]);
/** Request headers never forwarded: the agent's gateway token, Avow headers the agent might try to set, forwarding info. */
const DROP_REQUEST = new Set(['authorization', 'accept-encoding', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip']);
/** fetch() decompresses bodies, so the length and encoding of the upstream answer no longer apply. */
const DROP_RESPONSE = new Set(['content-encoding', 'content-length']);

const BLOCK_TEXT = (d: Extract<Decision, { result: 'deny' }>) => `Blocked by Avow: ${d.reason}: ${d.display}`;

/** Default scope for an MCP tool: tool.<name>, like the Python connectors (lower case, other characters → "_"). */
export function toolScope(name: string): string {
  let seg = name.toLowerCase().replace(/[^a-z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || 'unnamed';
  if (!/^[a-z]/.test(seg)) seg = `t${seg}`;
  return `tool.${seg}`;
}

/** Matches a route pattern against decoded path segments. ":x" and "*" = one segment, "**" = the rest. */
export function matchPattern(pattern: string, segs: string[]): boolean {
  const ps = pattern.split('/').filter(Boolean);
  for (let i = 0; i < ps.length; i++) {
    const p = ps[i]!;
    if (p === '**') return true;
    const s = segs[i];
    if (s === undefined || s === '') return false;
    if (p !== '*' && !p.startsWith(':') && p !== s) return false;
  }
  return segs.length === ps.length;
}

export function findRoute(up: UpstreamConfig, method: string, segs: string[]): RouteConfig | { method: '*'; path: '(default)'; action: string } | null {
  const r = up.routes.find((x) => (x.method === '*' || x.method === method) && matchPattern(x.path, segs));
  if (r) return r;
  return up.default_action ? { method: '*', path: '(default)', action: up.default_action } : null;
}

/** RFC 6901 JSON pointer. */
function pointerGet(doc: unknown, pointer: string): unknown {
  let cur: unknown = doc;
  for (const raw of pointer.split('/').slice(1)) {
    const k = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (cur === null || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[k];
  }
  return cur;
}

/** Splits the raw request URL after /<kind>/<agent>/<name>. Refuses encoded slashes and dot segments. */
export function restOf(rawUrl: string, skip: number): { path: string; segs: string[]; query: string } | null {
  const q = rawUrl.indexOf('?');
  const pathPart = q === -1 ? rawUrl : rawUrl.slice(0, q);
  const query = q === -1 ? '' : rawUrl.slice(q);
  const rest = pathPart.split('/').slice(1 + skip);
  const segs: string[] = [];
  for (const s of rest) {
    let d: string;
    try { d = decodeURIComponent(s); } catch { return null; }
    if (d === '.' || d === '..' || /[\/\\\u0000]/.test(d)) return null;
    segs.push(d);
  }
  return { path: rest.length ? `/${rest.join('/')}` : '', segs, query };
}

function bufferOf(body: unknown): Buffer {
  return Buffer.isBuffer(body) ? body : Buffer.alloc(0);
}

/** Caps a streamed response body: past `max` bytes the stream ends with an error (the client sees a cut answer). */
function capped(max: number): Transform {
  let n = 0;
  return new Transform({
    transform(chunk: Buffer, _enc, cb) {
      n += chunk.length;
      if (n > max) return cb(new Error(`response is larger than ${max} bytes`));
      cb(null, chunk);
    },
  });
}

async function readCapped(res: Response, max: number): Promise<Buffer | null> {
  if (!res.body) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
    n += c.length;
    if (n > max) return null;
    chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks);
}

export function registerProxy(app: FastifyInstance, ctx: ProxyContext): void {
  const doFetch = ctx.fetch ?? fetch;
  const bySlug = new Map(ctx.agents.filter((a) => a.config.proxy_token_sha256).map((a) => [a.config.slug, a]));
  const tokenOf = new Map([...bySlug.values()].map((a) => [a.id, Buffer.from(a.config.proxy_token_sha256!, 'hex')]));

  // inject_headers are resolved once, at start-up: a missing secret is a configuration error, not a runtime surprise.
  const injected = new Map<string, Record<string, string>>();
  for (const a of bySlug.values()) {
    for (const f of [...a.config.upstreams, ...a.config.mcp_servers]) {
      const h: Record<string, string> = {};
      for (const [name, env] of Object.entries(f.inject_headers)) {
        const v = ctx.env[env];
        if (!v) throw new Error(`agent ${a.id}, ${f.name}: environment variable ${env} (for header ${name}) is not set`);
        h[name] = v;
      }
      injected.set(`${a.id}\u0000${f.name}`, h);
    }
  }
  const maxBody = Math.max(32 * 1024, ...[...bySlug.values()].flatMap((a) => [...a.config.upstreams, ...a.config.mcp_servers].map((f) => f.max_body_bytes)));

  /** The agent's own bearer token, compared in constant time on its SHA-256. Unknown agent and bad token look the same. */
  const authAgent = (req: FastifyRequest, reply: FastifyReply, slug: string): LoadedAgent | null => {
    const a = bySlug.get(slug);
    const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '');
    const given = m ? createHash('sha256').update(m[1]!).digest() : null;
    const want = a ? tokenOf.get(a.id)! : null;
    if (!a || !given || !want || !timingSafeEqual(want, given)) {
      reply.code(401).send({ error: 'unauthorized', detail: 'send Authorization: Bearer <agent proxy token>' });
      return null;
    }
    if (!ctx.allow(a.id)) { reply.code(429).send({ error: 'too_many_requests', detail: 'rate limit for this agent' }); return null; }
    return a;
  };

  const purposeOf = (a: LoadedAgent, f: { purpose?: string }) => f.purpose ?? a.config.default_purpose ?? a.card.purposes[0]!;

  const forwardHeaders = (req: FastifyRequest, extra: Record<string, string>): Headers => {
    const h = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      const key = k.toLowerCase();
      if (HOP_BY_HOP.has(key) || DROP_REQUEST.has(key) || key.startsWith('avow-') || v === undefined) continue;
      h.set(k, Array.isArray(v) ? v.join(', ') : v);
    }
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
    return h;
  };

  const copyResponseHeaders = (res: Response, reply: FastifyReply) => {
    res.headers.forEach((v, k) => {
      const key = k.toLowerCase();
      if (HOP_BY_HOP.has(key) || DROP_RESPONSE.has(key) || key === 'set-cookie') return;
      reply.header(k, v);
    });
    const cookies = (res.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
    if (cookies.length) reply.header('set-cookie', cookies);
  };

  /** Signs one intent + envelope for this request with the agent key (spec §9.1). */
  const sign = async (a: LoadedAgent, to: CounterpartyRef, purpose: string, channel: string | undefined, action: string, body: Buffer) => {
    const t = ctx.now();
    const intent = await createIntent({ to, purpose, ref: `gw-${randomUUID()}`, grant: a.grantHash, iat: t, exp: t + 300, ...(channel ? { channel } : {}) }, a.signer);
    const envelope = await createEnvelope({ to, intent, grant: a.grants[0]!, action, body: new Uint8Array(body), iat: t }, a.signer);
    return { intent, intentHash: await hash(intent), bodyHash: decode<EnvelopePayload>(envelope).payload.body_hash, headers: avowHeaders({ envelope, intent, grants: a.grants }) };
  };

  const decide = (a: LoadedAgent, action: string, purpose: string, channel: string | undefined, to: CounterpartyRef, amount: AmountLimit | null) =>
    checkRequest(a, { action, amount, purpose, ...(channel ? { channel } : {}), to }, { now: ctx.now(), isRevoked: ctx.isRevoked, isStopped: ctx.isStopped });

  /** A record of every decision and outcome. A failed write never undoes a call that already happened. */
  const record = async (req: FastifyRequest, r: Parameters<ProxyContext['writeReceipt']>[0]): Promise<string | null> => {
    try {
      return (await ctx.writeReceipt(r)).jws;
    } catch (e) {
      req.log.error({ err: (e as Error).message, action: r.action }, 'receipt not written');
      return null;
    }
  };

  const fetchUpstream = async (url: string, init: RequestInit, timeoutMs: number): Promise<{ res: Response; clear(): void } | { error: 'timeout' | 'unreachable' }> => {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await doFetch(url, { ...init, redirect: 'manual', signal: ac.signal });
      return { res, clear: () => clearTimeout(timer) };
    } catch (e) {
      clearTimeout(timer);
      return { error: (e as Error).name === 'AbortError' ? 'timeout' : 'unreachable' };
    }
  };

  app.register(async (sub) => {
    // Raw bytes: the envelope's body_hash must cover exactly what is forwarded.
    sub.removeAllContentTypeParsers();
    sub.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: maxBody }, (_req, body, done) => done(null, body));

    // ---- HTTP proxy ---------------------------------------------------------------------------------------------
    const proxy = async (req: FastifyRequest<{ Params: { agent: string; upstream: string } }>, reply: FastifyReply) => {
      const a = authAgent(req, reply, req.params.agent);
      if (!a) return reply;
      const up = a.config.upstreams.find((u) => u.name === req.params.upstream);
      if (!up) return reply.code(404).send({ error: 'unknown_upstream', detail: `this agent has no upstream named ${req.params.upstream}` });
      const rest = restOf(req.raw.url ?? '', 3);
      if (!rest) return reply.code(400).send({ error: 'bad_path', detail: 'the path may not contain encoded slashes or "." / ".." segments' });
      const body = bufferOf(req.body);
      if (body.length > up.max_body_bytes) return reply.code(413).send({ error: 'body_too_large', detail: `at most ${up.max_body_bytes} bytes` });
      const method = req.method.toUpperCase();
      const to: CounterpartyRef = { type: 'url', value: up.base_url };
      const purpose = purposeOf(a, up);
      const channel = a.effective.limits?.channels ? 'http' : undefined;
      const route = findRoute(up, method, rest.segs);
      const base = { mode: 'proxy', upstream: up.name, method, route: route?.path ?? null };

      let decision: Decision;
      let amount: AmountLimit | null = null;
      if (!route) {
        decision = { result: 'deny', reason: 'no_route', display: REASON_TEXT.no_route };
      } else {
        if ('amount_from' in route && route.amount_from) {
          let v: unknown;
          try { v = pointerGet(JSON.parse(body.toString('utf8')), route.amount_from.pointer); } catch { v = undefined; }
          if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
            return reply.code(400).send({ error: 'bad_request', detail: `the amount at ${route.amount_from.pointer} must be a number in a JSON body` });
          }
          amount = { value: v, currency: route.amount_from.currency };
        }
        decision = await decide(a, route.action, purpose, channel, to, amount);
      }
      const action = route?.action ?? 'http.request';
      if (decision.result === 'deny') {
        const jws = await record(req, { subject: a.id, action, outcome: 'denied', grant: a.grantHash, detail: { ...base, ...(amount ? { amount } : {}), reason: decision.reason }, display: decision.display });
        if (jws) reply.header('avow-receipt', jws);
        return reply.code(403).send({ error: 'avow_denied', reason: decision.reason, display: decision.display });
      }

      const s = await sign(a, to, purpose, channel, action, body);
      const target = `${up.base_url}${rest.path}${rest.query}`;
      const hasBody = method !== 'GET' && method !== 'HEAD';
      const r = await fetchUpstream(target, { method, headers: forwardHeaders(req, { ...injected.get(`${a.id}\u0000${up.name}`), ...s.headers }), ...(hasBody ? { body: new Uint8Array(body) } : {}) }, up.timeout_ms);
      const detail = { ...base, body_hash: s.bodyHash, ...(amount ? { amount } : {}) };
      if ('error' in r) {
        const jws = await record(req, { subject: a.id, action, outcome: 'failed', intent: s.intentHash, grant: a.grantHash, detail: { ...detail, error: r.error }, display: `The ${up.name} API did not answer (${r.error}).` });
        if (jws) reply.header('avow-receipt', jws);
        return reply.code(r.error === 'timeout' ? 504 : 502).send({ error: `upstream_${r.error}` });
      }
      const { res } = r;

      // Redirects are never followed. One to the same API is rewritten to the proxy path; one elsewhere is refused.
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        const loc = new URL(res.headers.get('location')!, target);
        const baseUrl = new URL(up.base_url);
        res.body?.cancel().catch(() => undefined);
        r.clear();
        const inside = loc.origin === baseUrl.origin && (loc.pathname === baseUrl.pathname || loc.pathname.startsWith(`${baseUrl.pathname.replace(/\/$/, '')}/`));
        if (!inside) {
          const jws = await record(req, { subject: a.id, action, outcome: 'failed', intent: s.intentHash, grant: a.grantHash, detail: { ...detail, status: res.status, error: 'redirect_blocked' }, display: `The ${up.name} API redirected to another host; the gateway did not follow.` });
          if (jws) reply.header('avow-receipt', jws);
          return reply.code(502).send({ error: 'redirect_blocked', detail: 'the API redirected to another host' });
        }
        const jws = await record(req, { subject: a.id, action, outcome: 'done', intent: s.intentHash, grant: a.grantHash, detail: { ...detail, status: res.status }, display: `${a.card.name}: ${action} through ${up.name} (redirect).` });
        if (jws) reply.header('avow-receipt', jws); else reply.header('avow-gateway-warning', 'receipt_failed');
        const prefix = `/proxy/${a.config.slug}/${up.name}`;
        return reply.code(res.status).header('location', `${prefix}${loc.pathname.slice(baseUrl.pathname.replace(/\/$/, '').length)}${loc.search}`).send();
      }

      const len = Number(res.headers.get('content-length') ?? 0);
      const outcome: Outcome = res.status < 400 ? 'done' : 'failed';
      const jws = await record(req, { subject: a.id, action, outcome, intent: s.intentHash, grant: a.grantHash, detail: { ...detail, status: res.status }, display: `${a.card.name}: ${action} through ${up.name} ${outcome === 'done' ? 'was done' : `failed (HTTP ${res.status})`}.` });
      if (len > up.max_response_bytes) {
        res.body?.cancel().catch(() => undefined);
        r.clear();
        return reply.code(502).send({ error: 'response_too_large', detail: `the API answer is larger than ${up.max_response_bytes} bytes` });
      }
      copyResponseHeaders(res, reply);
      if (jws) reply.header('avow-receipt', jws); else reply.header('avow-gateway-warning', 'receipt_failed');
      reply.code(res.status);
      if (!res.body || method === 'HEAD') { r.clear(); return reply.send(); }
      const stream = Readable.fromWeb(res.body as never).pipe(capped(up.max_response_bytes));
      stream.on('close', r.clear);
      return reply.send(stream);
    };
    const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
    sub.route({ method: [...METHODS], url: '/proxy/:agent/:upstream', handler: proxy });
    sub.route({ method: [...METHODS], url: '/proxy/:agent/:upstream/*', handler: proxy });

    // ---- MCP proxy (Streamable HTTP) ---------------------------------------------------------------------------
    const actionFor = (srv: McpServerConfig, tool: string) => srv.tools[tool] ?? toolScope(tool);
    const toolAllowed = (a: LoadedAgent, srv: McpServerConfig, tool: unknown) =>
      typeof tool === 'string' && scopeAllowed(a.effective.scopes, actionFor(srv, tool));

    /** Removes tools the grant does not allow from tools/list answers (JSON or one SSE stream of JSON messages). */
    const filterTools = (a: LoadedAgent, srv: McpServerConfig, text: string, sse: boolean): string => {
      const fix = (raw: string): string => {
        try {
          const m = JSON.parse(raw);
          if (m && Array.isArray(m.result?.tools)) {
            m.result.tools = m.result.tools.filter((t: { name?: unknown }) => toolAllowed(a, srv, t?.name));
            return JSON.stringify(m);
          }
        } catch { /* not JSON: leave it */ }
        return raw;
      };
      if (!sse) return fix(text);
      return text.split(/\r?\n\r?\n/).map((ev) => {
        const lines = ev.split(/\r?\n/);
        const data = lines.filter((l) => l.startsWith('data:')).map((l) => l.slice(5).replace(/^ /, '')).join('\n');
        if (!data) return ev;
        const fixed = fix(data);
        return fixed === data ? ev : [...lines.filter((l) => !l.startsWith('data:')), `data: ${fixed}`].join('\n');
      }).join('\n\n');
    };

    const mcpAuth = (req: FastifyRequest<{ Params: { agent: string; server: string } }>, reply: FastifyReply) => {
      const a = authAgent(req, reply, req.params.agent);
      if (!a) return null;
      const srv = a.config.mcp_servers.find((m) => m.name === req.params.server);
      if (!srv) { reply.code(404).send({ error: 'unknown_server', detail: `this agent has no MCP server named ${req.params.server}` }); return null; }
      return { a, srv };
    };

    /** Passes an answer through unchanged (streamed, size-capped). */
    const passThrough = (res: Response, clear: () => void, reply: FastifyReply, max: number, receipt?: string | null) => {
      copyResponseHeaders(res, reply);
      if (receipt) reply.header('avow-receipt', receipt);
      reply.code(res.status);
      if (!res.body) { clear(); return reply.send(); }
      const stream = Readable.fromWeb(res.body as never).pipe(capped(max));
      stream.on('close', clear);
      return reply.send(stream);
    };

    sub.post<{ Params: { agent: string; server: string } }>('/mcp/:agent/:server', async (req, reply) => {
      const f = mcpAuth(req, reply);
      if (!f) return reply;
      const { a, srv } = f;
      const body = bufferOf(req.body);
      if (body.length > srv.max_body_bytes) return reply.code(413).send({ error: 'body_too_large' });
      let msg: { jsonrpc?: string; id?: unknown; method?: unknown; params?: { name?: unknown } };
      try { msg = JSON.parse(body.toString('utf8')); } catch {
        return reply.code(400).send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      }
      if (Array.isArray(msg)) {
        return reply.code(400).send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'JSON-RPC batches are not supported by the Avow gateway: send one message per request' } });
      }
      const inject = injected.get(`${a.id}\u0000${srv.name}`) ?? {};
      const to: CounterpartyRef = { type: 'url', value: srv.url };

      if (msg?.method === 'tools/call') {
        const tool = typeof msg.params?.name === 'string' ? msg.params.name : '';
        if (!tool) return reply.code(400).send({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32602, message: 'tools/call needs params.name' } });
        const action = actionFor(srv, tool);
        const purpose = purposeOf(a, srv);
        const channel = a.effective.limits?.channels ? 'mcp' : undefined;
        const base = { mode: 'mcp', server: srv.name, tool };
        const d = await decide(a, action, purpose, channel, to, null);
        if (d.result === 'deny') {
          const jws = await record(req, { subject: a.id, action, outcome: 'denied', grant: a.grantHash, detail: { ...base, reason: d.reason }, display: d.display });
          if (jws) reply.header('avow-receipt', jws);
          return reply.code(200).type('application/json').send({ jsonrpc: '2.0', id: msg.id ?? null, result: { content: [{ type: 'text', text: BLOCK_TEXT(d) }], isError: true } });
        }
        const s = await sign(a, to, purpose, channel, action, body);
        const r = await fetchUpstream(srv.url, { method: 'POST', headers: forwardHeaders(req, { ...inject, ...s.headers }), body: new Uint8Array(body) }, srv.timeout_ms);
        const detail = { ...base, body_hash: s.bodyHash };
        if ('error' in r) {
          const jws = await record(req, { subject: a.id, action, outcome: 'failed', intent: s.intentHash, grant: a.grantHash, detail: { ...detail, error: r.error }, display: `The ${srv.name} tool server did not answer (${r.error}).` });
          if (jws) reply.header('avow-receipt', jws);
          return reply.code(r.error === 'timeout' ? 504 : 502).send({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: `tool server ${r.error}` } });
        }
        const { res } = r;
        const isJson = (res.headers.get('content-type') ?? '').includes('application/json');
        if (isJson) {
          const buf = await readCapped(res, srv.max_response_bytes);
          r.clear();
          if (!buf) return reply.code(502).send({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: 'tool server answer too large' } });
          let failed = res.status >= 400;
          try { const m = JSON.parse(buf.toString('utf8')); failed ||= Boolean(m?.error) || m?.result?.isError === true; } catch { failed = true; }
          const jws = await record(req, { subject: a.id, action, outcome: failed ? 'failed' : 'done', intent: s.intentHash, grant: a.grantHash, detail: { ...detail, status: res.status }, display: `${a.card.name}: tool ${tool} on ${srv.name} ${failed ? 'failed' : 'was done'}.` });
          copyResponseHeaders(res, reply);
          if (jws) reply.header('avow-receipt', jws); else reply.header('avow-gateway-warning', 'receipt_failed');
          return reply.code(res.status).send(buf);
        }
        // SSE (or anything else): the outcome is known only from the HTTP status; the stream is passed through.
        const outcome: Outcome = res.status < 400 ? 'done' : 'failed';
        const jws = await record(req, { subject: a.id, action, outcome, intent: s.intentHash, grant: a.grantHash, detail: { ...detail, status: res.status }, display: `${a.card.name}: tool ${tool} on ${srv.name} ${outcome === 'done' ? 'was sent' : 'failed'}.` });
        if (!jws) reply.header('avow-gateway-warning', 'receipt_failed');
        return passThrough(res, r.clear, reply, srv.max_response_bytes, jws);
      }

      // Everything else is forwarded unchanged, without Avow headers (protocol housekeeping, not actions).
      const r = await fetchUpstream(srv.url, { method: 'POST', headers: forwardHeaders(req, inject), body: new Uint8Array(body) }, srv.timeout_ms);
      if ('error' in r) return reply.code(r.error === 'timeout' ? 504 : 502).send({ jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32603, message: `tool server ${r.error}` } });
      const { res } = r;
      if (msg?.method === 'tools/list' && srv.filter_tools) {
        const sse = (res.headers.get('content-type') ?? '').includes('text/event-stream');
        const buf = await readCapped(res, srv.max_response_bytes);
        r.clear();
        if (!buf) return reply.code(502).send({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: 'tool server answer too large' } });
        copyResponseHeaders(res, reply);
        return reply.code(res.status).send(filterTools(a, srv, buf.toString('utf8'), sse));
      }
      return passThrough(res, r.clear, reply, srv.max_response_bytes);
    });

    // GET (server → client SSE stream) and DELETE (end session) pass through. Only the wait for headers is timed.
    const plain = async (req: FastifyRequest<{ Params: { agent: string; server: string } }>, reply: FastifyReply) => {
      const f = mcpAuth(req, reply);
      if (!f) return reply;
      const r = await fetchUpstream(f.srv.url, { method: req.method, headers: forwardHeaders(req, injected.get(`${f.a.id}\u0000${f.srv.name}`) ?? {}) }, f.srv.timeout_ms);
      if ('error' in r) return reply.code(r.error === 'timeout' ? 504 : 502).send({ error: `upstream_${r.error}` });
      r.clear();
      return passThrough(r.res, () => undefined, reply, f.srv.max_response_bytes);
    };
    sub.get('/mcp/:agent/:server', plain);
    sub.delete('/mcp/:agent/:server', plain);
  });
}
