import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import {
  BASES, createIntent, decode, hash, isAvowId, isHash, isValidScope,
  type Basis, type Evidence, type Outcome, type ReceiptPayload, type RevocationChecker, type Signer,
} from '@avowprotocol/sdk';
import type { LoadedAgent } from './agents.js';
import { createWitnessedReceipt } from './avow.js';
import { checkAction, checkCall, REASON_TEXT, type Decision } from './policy.js';
import { optoutTarget, personHashOf, registerMessages } from './messages.js';
import { registerProxy } from './proxy.js';
import type { RegistryClient } from './registry-client.js';
import type { CallRecord, ReceiptRow, Store } from './store.js';
import { E164, cleanText, isStopKeyword, sayLines } from './text.js';

export const GATEWAY_VERSION = 'avow-gateway/0.1';

export interface GatewayOptions {
  gatewayId: string;
  gatewayName: string;
  /** The gateway's own key: signs the witnessed receipts of its log. */
  gatewaySigner: Signer;
  agents: LoadedAgent[];
  store: Store;
  registry: RegistryClient;
  /** Operator salt for hashing phone numbers (never logged, never sent). */
  salt: string;
  /** Hex SHA-256 of each platform bearer token. */
  platformTokens: string[];
  isRevoked: RevocationChecker;
  /** Minutes between log-head publications (0: only on demand and at close). */
  logHeadMinutes?: number;
  now?: () => number;
  /** true/false, or Fastify logger options (e.g. a stream, for tests). */
  logger?: boolean | { level?: string; stream?: { write(line: string): void } };
  /** Environment for proxy-mode inject_headers (default process.env). */
  env?: Record<string, string | undefined>;
  /** fetch used to reach upstream APIs and MCP servers (tests). */
  fetch?: typeof fetch;
}

/** Small sliding-window limiter per key (design §12: rate limits per agent). */
function rateLimiter(max: number, windowSeconds: number) {
  const hits = new Map<string, number[]>();
  return (key: string, now = Date.now() / 1000): boolean => {
    const h = (hits.get(key) ?? []).filter((t) => t > now - windowSeconds);
    if (h.length >= max) { hits.set(key, h); return false; }
    h.push(now);
    hits.set(key, h);
    return true;
  };
}

type Body = Record<string, unknown>;
const bodyOf = (req: FastifyRequest): Body => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? (req.body as Body) : {});

export interface Gateway extends FastifyInstance {
  /** Publishes the newest receipt of the gateway log to the registry, if it changed. */
  publishLogHead(): Promise<{ seq: number; hash: string } | null>;
  /** Writes a failed receipt for allowed messages whose intent expired with no result; returns how many. */
  sweepMessages(): Promise<number>;
}

export function buildGateway(o: GatewayOptions): Gateway {
  const app = Fastify({ logger: (o.logger ?? false) as boolean, bodyLimit: 32 * 1024 }) as unknown as Gateway;
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  const agents = new Map(o.agents.map((a) => [a.id, a]));
  const tokenHashes = o.platformTokens.map((h) => Buffer.from(h, 'hex'));
  const limiters = new Map(o.agents.map((a) => [a.id, rateLimiter(a.config.rate_limit_per_minute, 60)]));
  const personHash = (to: string) => personHashOf(o.salt, { type: 'tel', value: to });
  const log = o.gatewayId;
  const status = { lastHead: null as { seq: number; hash: string; at: number } | null, lastHeadError: null as string | null, registryOk: null as boolean | null };

  /** Every decision and outcome becomes a witnessed receipt in the gateway's log (design §7). */
  const writeReceipt = (r: { subject?: string; action: string; outcome: Outcome; intent?: string | null; grant?: string; evidence?: Evidence[]; detail?: Record<string, unknown>; display?: string }): Promise<ReceiptRow> =>
    o.store.appendReceipt(log, async (last) => {
      const jws = await createWitnessedReceipt({
        log, ...(r.subject ? { subject: r.subject } : {}), action: r.action, outcome: r.outcome,
        ...(r.intent ? { intent: r.intent } : {}), ...(r.grant ? { grant: r.grant } : {}),
        ...(r.evidence ? { evidence: r.evidence } : {}), ...(r.detail ? { detail: r.detail } : {}),
        ...(r.display ? { display: `Seen by ${o.gatewayName}: ${r.display}`.slice(0, 400) } : {}),
      }, o.gatewaySigner, last?.jws);
      const p = decode<ReceiptPayload>(jws).payload;
      return { log, seq: p.seq, hash: await hash(jws), jws, at: now() };
    });

  // ---- Proxy mode: /proxy/<agent>/<upstream>/… and /mcp/<agent>/<server> (docs/gateway/proxy-design.md) ------------
  registerProxy(app, {
    agents: o.agents, now, writeReceipt, allow: (id) => limiters.get(id)!(id), isRevoked: o.isRevoked,
    isStopped: (a) => o.store.isStopped(a), env: o.env ?? process.env, ...(o.fetch ? { fetch: o.fetch } : {}),
  });

  // ---- Auth: one bearer token per platform, compared in constant time on its SHA-256 (design §6) --------------------
  app.addHook('onRequest', async (req, reply) => {
    reply.header('cache-control', 'no-store');
    // The matched route, not req.url: the router decodes the path, so "/%761/..." reaches the /v1 routes.
    if (!req.routeOptions.url?.startsWith('/v1/')) return;
    const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '');
    const given = m ? createHash('sha256').update(m[1]!).digest() : null;
    if (!given || !tokenHashes.some((h) => h.length === given.length && timingSafeEqual(h, given))) {
      return reply.code(401).send({ error: 'unauthorized', detail: 'send Authorization: Bearer <platform token>' });
    }
  });

  const agentFor = (id: unknown, reply: FastifyReply): LoadedAgent | null => {
    const a = typeof id === 'string' ? agents.get(id) : undefined;
    if (!a) { reply.code(404).send({ error: 'unknown_agent', detail: 'this agent is not configured on the gateway' }); return null; }
    if (!limiters.get(a.id)!(a.id)) { reply.code(429).send({ error: 'too_many_requests', detail: 'rate limit for this agent' }); return null; }
    return a;
  };
  const evidenceOf = (v: unknown): Evidence[] | 'bad' => {
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v) || v.length > 10) return 'bad';
    const out: Evidence[] = [];
    for (const e of v) {
      const t = cleanText((e as Body)?.type, 40);
      if (!t || !isHash((e as Body)?.hash)) return 'bad';
      out.push({ type: t, hash: String((e as Body).hash) });
    }
    return out;
  };
  const denyBody = (d: Extract<Decision, { result: 'deny' }> | { reason: string; display: string }, extra: Body = {}) => ({ result: 'deny', reason: d.reason, display: d.display, ...extra });

  // ---- Messaging and email (docs/gateway/messaging-design.md) ---------------------------------------------------------
  const messages = registerMessages(app, {
    agents, agentFor, store: o.store, registry: o.registry, isRevoked: o.isRevoked, now, salt: o.salt, writeReceipt,
    registryStatus: (ok) => { status.registryOk = ok; },
  });
  app.decorate('sweepMessages', messages.sweep);

  // ---- Health ------------------------------------------------------------------------------------------------------
  app.get('/health', async () => {
    const last = await o.store.lastReceipt(log).catch(() => null);
    return {
      ok: true, version: GATEWAY_VERSION, gateway: o.gatewayId, agents: agents.size, key_loaded: true,
      registry_reachable: status.registryOk, receipts: last?.seq ?? 0, last_log_head: status.lastHead, last_log_head_error: status.lastHeadError,
    };
  });

  // ---- §6.1 Before dialling ---------------------------------------------------------------------------------------
  const inFlight = new Map<string, Promise<{ code: number; body: unknown }>>();
  app.post('/v1/calls', async (req, reply) => {
    const b = bodyOf(req);
    const agent = agentFor(b.agent, reply);
    if (!agent) return reply;
    const callRef = cleanText(b.call_ref, 120);
    const to = typeof b.to === 'string' ? b.to.trim() : '';
    const from = typeof b.from === 'string' ? b.from.trim() : undefined;
    const direction = b.direction === undefined ? 'outbound' : b.direction;
    const purpose = cleanText(b.purpose, 64) ?? agent.config.default_purpose;
    const onBehalfOf = b.on_behalf_of === undefined ? undefined : b.on_behalf_of;
    const basis = b.basis === undefined ? undefined : b.basis;
    const problems = [
      !callRef && 'call_ref (the platform call id) is required',
      !E164.test(to) && 'to must be an E.164 number, e.g. +919876543210',
      from !== undefined && !E164.test(from) && 'from must be an E.164 number',
      direction !== 'outbound' && direction !== 'inbound' && 'direction must be "outbound" or "inbound"',
      !purpose && 'purpose is required',
      onBehalfOf !== undefined && !isAvowId(onBehalfOf) && 'on_behalf_of must be an Avow ID',
      basis !== undefined && !(BASES as readonly unknown[]).includes(basis) && `basis must be one of: ${BASES.join(', ')}`,
      basis === 'request' && !cleanText(b.basis_ref, 120) && 'basis "request" needs basis_ref (spec §13)',
    ].filter(Boolean);
    if (problems.length) return reply.code(400).send({ error: 'bad_request', detail: problems.join('; ') });

    // Same call_ref twice: the same answer, no second code, no second count (§5.1 intent ref rule).
    const key = `${agent.id}\u0000${callRef}`;
    const existing = await o.store.getCallByRef(agent.id, callRef!);
    if (existing) return reply.code(200).send(existing.answer);
    if (inFlight.has(key)) { const r = await inFlight.get(key)!; return reply.code(r.code).send(r.body); }

    const run = (async (): Promise<{ code: number; body: unknown }> => {
      const t = now();
      const person = personHash(to);
      const callId = `gw_${randomUUID()}`;
      const decision = await checkCall(agent, { to, purpose: purpose!, direction: direction as 'outbound' | 'inbound', personHash: person }, {
        now: t, isRevoked: o.isRevoked, isStopped: (a) => o.store.isStopped(a), isOptedOut: (p, a) => o.store.isOptedOut(p, a),
        countContacts: (a, s) => o.store.countContacts(a, s), personContacts: (a, p, s) => o.store.personContacts(a, p, s),
      });
      const save = async (status: CallRecord['status'], answer: Record<string, unknown>, intentHash: string | null, code: string | null) => {
        await o.store.putCall({ id: callId, agent: agent.id, callRef: callRef!, status, intentHash, code, personHash: person, answer, createdAt: t, endedAt: status === 'denied' ? t : null });
      };
      if (decision.result === 'deny') {
        const answer = denyBody(decision, { call: callId });
        await writeReceipt({ subject: agent.id, action: 'call.start', outcome: 'denied', grant: agent.grantHash, detail: { call_ref: callRef, counterparty: { type: 'tel', hash: person }, purpose, code: decision.reason }, display: decision.display }).catch(() => undefined);
        await save('denied', answer, null, null);
        return { code: 200, body: answer };
      }

      // Sign the intent with the agent key the gateway holds, and ask the registry for a verify code.
      const exp = t + agent.config.intent_ttl_seconds;
      const purposeText = cleanText(b.purpose_text);
      const intent = await createIntent({
        to: { type: 'tel', value: to }, purpose: purpose!, channel: 'voice', ref: callRef!, grant: agent.grantHash, exp, iat: t,
        ...(purposeText ? { purpose_text: purposeText } : {}),
        ...(onBehalfOf ? { on_behalf_of: onBehalfOf as string } : {}),
        ...(basis ? { basis: basis as Basis } : {}),
        ...(cleanText(b.basis_ref, 120) ? { basis_ref: cleanText(b.basis_ref, 120) } : {}),
      }, agent.signer);
      const intentHash = await hash(intent);
      let code: string | null = null, verifyUrl: string | null = null, expiresAt = exp;
      try {
        const r = await o.registry.registerIntent(intent);
        code = r.code; verifyUrl = r.verify_url; expiresAt = r.expires_at || exp;
        status.registryOk = true;
      } catch (e) {
        status.registryOk = false;
        req.log.warn({ err: (e as Error).message }, 'no verify code');
        if (agent.config.require_code) {
          const d = { reason: 'code_unavailable', display: 'No verify code could be issued, and this agent may only call with one.' };
          const answer = denyBody(d, { call: callId });
          await writeReceipt({ subject: agent.id, action: 'call.start', outcome: 'denied', intent: intentHash, grant: agent.grantHash, detail: { call_ref: callRef, counterparty: { type: 'tel', hash: person }, purpose, code: d.reason }, display: d.display }).catch(() => undefined);
          await save('denied', answer, intentHash, null);
          return { code: 200, body: answer };
        }
      }
      // No call without a record (design §9): if the receipt cannot be written, the call is not allowed.
      try {
        await writeReceipt({
          subject: agent.id, action: 'call.start', outcome: 'done', intent: intentHash, grant: agent.grantHash,
          detail: { call_ref: callRef, direction, counterparty: { type: 'tel', hash: person }, purpose, verify_code: code ? 'issued' : 'unavailable' },
          display: `${agent.card.name} was allowed to place a ${purpose} call${code ? ' with a verify code' : ' (no verify code was available)'}.`,
        });
      } catch {
        return { code: 503, body: denyBody({ reason: 'receipt_failed', display: 'The gateway could not record this call, so it is not allowed.' }) };
      }
      const answer = {
        result: 'allow', call: callId, code, verify_url: verifyUrl, expires_at: expiresAt, intent_hash: intentHash,
        sip_headers: { 'Avow-Intent': intentHash }, say: sayLines(agent.config.say, code),
      };
      if (direction === 'outbound') await o.store.addContact(agent.id, person, t);
      await save('placed', answer, intentHash, code);
      return { code: 200, body: answer };
    })();
    inFlight.set(key, run);
    try {
      const r = await run;
      return reply.code(r.code).send(r.body);
    } finally {
      inFlight.delete(key);
    }
  });

  const callFor = async (id: string, reply: FastifyReply): Promise<{ call: CallRecord; agent: LoadedAgent } | null> => {
    const call = await o.store.getCall(id);
    const agent = call ? agents.get(call.agent) : undefined;
    if (!call || !agent) { reply.code(404).send({ error: 'unknown_call' }); return null; }
    if (!limiters.get(agent.id)!(agent.id)) { reply.code(429).send({ error: 'too_many_requests' }); return null; }
    return { call, agent };
  };

  /** Ends a call: open actions get a "failed" receipt (no result was reported), then the call.end receipt. */
  const endCall = async (call: CallRecord, agent: LoadedAgent, outcome: Outcome, detail: Body, evidence: Evidence[] = []) => {
    for (const a of await o.store.openActions(call.id)) {
      await writeReceipt({ subject: agent.id, action: a.action, outcome: 'failed', intent: call.intentHash, grant: agent.grantHash, detail: { call: call.id, action: a.id, code: 'no_result', reason: 'no result was reported before the call ended' }, display: `No result was reported for ${a.action}.` });
      await o.store.updateAction(a.id, 'failed');
    }
    const r = await writeReceipt({
      subject: agent.id, action: 'call.end', outcome, intent: call.intentHash, grant: agent.grantHash, evidence,
      detail: { call: call.id, call_ref: call.callRef, ...detail },
      display: outcome === 'cancelled' ? `The ${agent.card.name} call was not answered.` : `The ${agent.card.name} call ended.`,
    });
    await o.store.updateCall(call.id, { status: outcome === 'cancelled' ? 'not_answered' : 'ended', endedAt: now() });
    return r;
  };
  const isOpen = (c: CallRecord) => c.status === 'placed' || c.status === 'answered';

  // ---- §6.2 Answered / not answered ---------------------------------------------------------------------------------
  app.post<{ Params: { call: string } }>('/v1/calls/:call/answered', async (req, reply) => {
    const f = await callFor(req.params.call, reply);
    if (!f) return reply;
    if (f.call.status !== 'placed') return reply.code(409).send({ error: 'call_closed', detail: `call is ${f.call.status}` });
    await o.store.updateCall(f.call.id, { status: 'answered' });
    return { ok: true };
  });
  app.post<{ Params: { call: string } }>('/v1/calls/:call/not-answered', async (req, reply) => {
    const f = await callFor(req.params.call, reply);
    if (!f) return reply;
    if (f.call.status !== 'placed') return reply.code(409).send({ error: 'call_closed', detail: `call is ${f.call.status}` });
    const reason = cleanText(bodyOf(req).reason, 40) ?? 'no_answer';
    const r = await endCall(f.call, f.agent, 'cancelled', { end_reason: reason });
    return { ok: true, receipt_seq: r.seq };
  });

  // ---- §6.3 Before a tool runs ------------------------------------------------------------------------------------
  app.post<{ Params: { call: string } }>('/v1/calls/:call/actions', async (req, reply) => {
    const f = await callFor(req.params.call, reply);
    if (!f) return reply;
    const b = bodyOf(req);
    const action = typeof b.action === 'string' ? b.action.trim() : '';
    if (!isValidScope(action) || action.includes('*')) return reply.code(400).send({ error: 'bad_request', detail: 'action must be one scope such as "message.send:whatsapp"' });
    let amount: { value: number; currency: string } | null = null;
    if (b.amount !== undefined && b.amount !== null) {
      const a = b.amount as Body;
      if (typeof a?.value !== 'number' || !Number.isFinite(a.value) || a.value < 0 || typeof a.currency !== 'string' || !/^[A-Z]{3}$/.test(a.currency)) {
        return reply.code(400).send({ error: 'bad_request', detail: 'amount must be {"value": <number>, "currency": "INR"}' });
      }
      amount = { value: a.value, currency: a.currency };
    }
    const { call, agent } = f;
    if (!isOpen(call)) return reply.code(409).send({ error: 'call_closed', detail: `call is ${call.status}` });
    const d = await checkAction(agent, { action, amount }, { now: now(), isRevoked: o.isRevoked, isStopped: (a) => o.store.isStopped(a) });
    const detail = { call: call.id, ...(amount ? { amount } : {}) };
    if (d.result === 'deny') {
      await writeReceipt({ subject: agent.id, action, outcome: 'denied', intent: call.intentHash, grant: agent.grantHash, detail: { ...detail, code: d.reason }, display: d.display }).catch(() => undefined);
      return denyBody(d);
    }
    const id = `act_${randomUUID()}`;
    try {
      await o.store.putAction({ id, callId: call.id, agent: agent.id, action, status: 'allowed', createdAt: now() });
    } catch {
      return reply.code(503).send(denyBody({ reason: 'receipt_failed', display: 'The gateway could not record this action, so it is not allowed.' }));
    }
    return { result: 'allow', action: id };
  });

  // ---- §6.4 Tool result ---------------------------------------------------------------------------------------------
  app.post<{ Params: { action: string } }>('/v1/actions/:action/result', async (req, reply) => {
    const a = await o.store.getAction(req.params.action);
    const call = a ? await o.store.getCall(a.callId) : null;
    const agent = call ? agents.get(call.agent) : undefined;
    if (!a || !call || !agent) return reply.code(404).send({ error: 'unknown_action' });
    if (a.status !== 'allowed') return reply.code(409).send({ error: 'already_reported', detail: `the result was already recorded (${a.status})` });
    const b = bodyOf(req);
    if (b.outcome !== 'done' && b.outcome !== 'failed') return reply.code(400).send({ error: 'bad_request', detail: 'outcome must be "done" or "failed"' });
    const evidence = evidenceOf(b.evidence);
    if (evidence === 'bad') return reply.code(400).send({ error: 'bad_request', detail: 'evidence must be a list of {"type": "...", "hash": "sha256:..."} (hashes only, never content)' });
    const r = await writeReceipt({
      subject: agent.id, action: a.action, outcome: b.outcome, intent: call.intentHash, grant: agent.grantHash, evidence,
      detail: { call: call.id, action: a.id }, display: `${agent.card.name}: ${a.action} ${b.outcome === 'done' ? 'was done' : 'failed'}.`,
    });
    await o.store.updateAction(a.id, b.outcome);
    return { ok: true, receipt_seq: r.seq };
  });

  // ---- §6.5 Call end ----------------------------------------------------------------------------------------------
  app.post<{ Params: { call: string } }>('/v1/calls/:call/end', async (req, reply) => {
    const f = await callFor(req.params.call, reply);
    if (!f) return reply;
    if (!isOpen(f.call)) return reply.code(409).send({ error: 'call_closed', detail: `call is ${f.call.status}` });
    const b = bodyOf(req);
    const evidence = evidenceOf(b.evidence);
    if (evidence === 'bad') return reply.code(400).send({ error: 'bad_request', detail: 'evidence must be a list of {"type": "...", "hash": "sha256:..."} (the platform hashes; the gateway never receives content)' });
    const endReason = cleanText(b.end_reason, 40) ?? 'completed';
    const duration = typeof b.duration_ms === 'number' && Number.isFinite(b.duration_ms) && b.duration_ms >= 0 ? Math.round(b.duration_ms) : undefined;
    const r = await endCall(f.call, f.agent, endReason === 'failed' || endReason === 'error' ? 'failed' : 'done', { end_reason: endReason, ...(duration !== undefined ? { duration_ms: duration } : {}) }, evidence);
    return { ok: true, receipt_seq: r.seq };
  });

  // ---- §6.6 Operator endpoints ------------------------------------------------------------------------------------
  const setStop = (stopped: boolean) => async (req: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) => {
    const agent = agents.get(decodeURIComponent(req.params.id));
    if (!agent) return reply.code(404).send({ error: 'unknown_agent' });
    await o.store.setStopped(agent.id, stopped, now());
    const r = await writeReceipt({ subject: agent.id, action: stopped ? 'agent.stop' : 'agent.resume', outcome: 'done', grant: agent.grantHash, display: stopped ? `${agent.card.name} was stopped by its operator.` : `${agent.card.name} was resumed by its operator.` });
    return { ok: true, stopped, receipt_seq: r.seq };
  };
  app.post('/v1/agents/:id/stop', setStop(true));
  app.post('/v1/agents/:id/resume', setStop(false));

  // Opt-outs (design §6.6, messaging design §4): a number or an email address; with `text`, only when it is a stop word.
  app.post('/v1/optouts', async (req, reply) => {
    const b = bodyOf(req);
    const target = optoutTarget(b.to);
    if (!target) return reply.code(400).send({ error: 'bad_request', detail: 'to must be an E.164 number or an email address' });
    const scope = b.agent === undefined || b.agent === '*' ? '*' : b.agent;
    if (scope !== '*' && !agents.has(scope as string)) return reply.code(404).send({ error: 'unknown_agent' });
    const channel = cleanText(b.channel, 20);
    if (b.text !== undefined) {
      const extra = scope === '*' ? {} : agents.get(scope as string)!.config.messages?.stop_words ?? {};
      if (!isStopKeyword(b.text, cleanText(b.language, 10), extra)) return { ok: true, optout: false };
    }
    const person = personHashOf(o.salt, target);
    await o.store.addOptout(person, scope as string, now());
    const r = await writeReceipt({
      ...(scope === '*' ? {} : { subject: scope as string }), action: 'optout.record', outcome: 'done',
      detail: { counterparty: { type: target.type, hash: person }, scope, source: cleanText(b.source, 40) ?? 'platform', ...(channel ? { channel } : {}), ...(b.text !== undefined ? { trigger: 'stop_keyword' } : {}) },
      display: 'A person asked not to be contacted again.',
    });
    return { ok: true, optout: true, receipt_seq: r.seq };
  });

  app.get<{ Querystring: { log?: string; from_seq?: string; limit?: string } }>('/v1/receipts', async (req, reply) => {
    const l = req.query.log ?? log;
    if (l !== log) return reply.code(404).send({ error: 'unknown_log', detail: `this gateway keeps one log: ${log}` });
    const from = Math.max(1, Number(req.query.from_seq ?? 1) || 1);
    const limit = Math.min(Math.max(Number(req.query.limit ?? 500) || 500, 1), 1000);
    const rows = await o.store.receipts(log, from, limit);
    const last = rows[rows.length - 1];
    return { log, receipts: rows.map((r) => r.jws), next_seq: rows.length === limit && last ? last.seq + 1 : null };
  });

  // ---- Log heads (design §7) ----------------------------------------------------------------------------------------
  let posted: string | null = null;
  app.decorate('publishLogHead', async () => {
    const last = await o.store.lastReceipt(log);
    if (!last || last.hash === posted) return null;
    try {
      const h = await o.registry.postLogHead(last.jws);
      posted = last.hash;
      status.lastHead = { seq: h.seq, hash: h.hash, at: now() };
      status.lastHeadError = null;
      return h;
    } catch (e) {
      status.lastHeadError = (e as Error).message;
      throw e;
    }
  });
  let timer: NodeJS.Timeout | null = null;
  if ((o.logHeadMinutes ?? 0) > 0) {
    timer = setInterval(() => {
      messages.sweep().catch((e) => app.log.warn({ err: (e as Error).message }, 'message sweep failed'))
        .finally(() => app.publishLogHead().catch((e) => app.log.warn({ err: (e as Error).message }, 'log head not published')));
    }, o.logHeadMinutes! * 60_000);
    timer.unref();
  }
  app.addHook('onClose', async () => {
    if (timer) clearInterval(timer);
    await messages.sweep().catch(() => undefined);
    await app.publishLogHead().catch(() => undefined);
  });

  return app;
}

export { REASON_TEXT };
