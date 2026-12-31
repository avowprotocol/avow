import { createHash, randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  BASES, TYP, VERSION, createIntent, hash, isAvowId, isHash, signObject,
  type Basis, type CounterpartyRef, type EnvelopePayload, type Evidence, type Outcome, type RevocationChecker,
} from '@avowprotocol/sdk';
import type { LoadedAgent } from './agents.js';
import { MESSAGE_CHANNELS, type MessageChannel } from './config.js';
import { checkMessage, type Decision } from './policy.js';
import type { RegistryClient } from './registry-client.js';
import type { MessageRecord, ReceiptRow, Store } from './store.js';
import { E164, canonicalText, cleanText, normalEmail, verifyLines } from './text.js';

/** Messaging and email in hook mode (docs/gateway/messaging-design.md). */
export interface MessagesDeps {
  agents: Map<string, LoadedAgent>;
  /** Looks up the agent and applies its rate limit; answers 404/429 itself and returns null. */
  agentFor(id: unknown, reply: FastifyReply): LoadedAgent | null;
  store: Store;
  registry: RegistryClient;
  isRevoked: RevocationChecker;
  now(): number;
  salt: string;
  writeReceipt(r: { subject?: string; action: string; outcome: Outcome; intent?: string | null; grant?: string; evidence?: Evidence[]; detail?: Record<string, unknown>; display?: string }): Promise<ReceiptRow>;
  registryStatus(ok: boolean): void;
}

type Body = Record<string, unknown>;
const bodyOf = (req: FastifyRequest): Body => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? (req.body as Body) : {});
const SENDER_ID = /^[A-Za-z0-9][A-Za-z0-9 ._-]{1,10}$/;

/**
 * The salted hash that stands for a person. Phone channels share the call hash (`tel:<number>`), so calls, SMS,
 * WhatsApp and RCS to one number share counters and opt-outs. Emails are their own identifier.
 */
export function personHashOf(salt: string, to: CounterpartyRef): string {
  const key = to.type === 'email' ? `email:${to.value}` : `tel:${to.value}`;
  return `sha256:${createHash('sha256').update(`${salt}|${key}`).digest('base64url')}`;
}

/** The intent's receiver: whatsapp for WhatsApp, email for email, tel for SMS and RCS. */
function counterpartyFor(channel: MessageChannel, to: string): CounterpartyRef {
  if (channel === 'email') return { type: 'email', value: to };
  return { type: channel === 'whatsapp' ? 'whatsapp' : 'tel', value: to };
}

/** body_hash from `body_hash` or `body` (canonical text, hashed and dropped). 'bad' on a mismatch or bad input. */
async function bodyHashOf(b: Body): Promise<string | null | 'bad'> {
  const given = b.body_hash === undefined || b.body_hash === null ? null : b.body_hash;
  if (given !== null && !isHash(given)) return 'bad';
  if (b.body === undefined || b.body === null) return (given as string | null);
  if (typeof b.body !== 'string') return 'bad';
  const h = await hash(canonicalText(b.body));
  if (given !== null && given !== h) return 'bad';
  return h;
}

export function registerMessages(app: FastifyInstance, d: MessagesDeps): { sweep(): Promise<number> } {
  const denyBody = (x: { reason: string; display: string }, extra: Body = {}) => ({ result: 'deny', reason: x.reason, display: x.display, ...extra });

  /** The request fields that make up the signed intent; a repeat with other values is a conflict. */
  interface Parsed {
    agent: LoadedAgent; messageRef: string; channel: MessageChannel; to: string; toRef: CounterpartyRef; purpose: string;
    purposeText?: string; onBehalfOf?: string; basis?: Basis; basisRef?: string; language?: string; template?: string;
    bodyHash: string | null;
  }

  const buildIntent = (p: Parsed, s: { iat: number; exp: number; jti: string }) => createIntent({
    to: p.toRef, purpose: p.purpose, channel: p.channel, ref: `msg:${p.messageRef}`, grant: p.agent.grantHash, exp: s.exp, iat: s.iat, jti: s.jti,
    ...(p.purposeText ? { purpose_text: p.purposeText } : {}),
    ...(p.onBehalfOf ? { on_behalf_of: p.onBehalfOf } : {}),
    ...(p.basis ? { basis: p.basis } : {}),
    ...(p.basisRef ? { basis_ref: p.basisRef } : {}),
  }, p.agent.signer);

  /** One envelope signed with the agent key over the email's body_hash (design §5). */
  const emailEnvelope = (agent: LoadedAgent, to: CounterpartyRef, intentHash: string, bodyHash: string, e: { iat: number; exp: number; jti: string; nonce: string }) => {
    const envelope: EnvelopePayload = {
      v: VERSION, iss: agent.id, iat: e.iat, exp: e.exp, jti: e.jti, to, intent: intentHash, grant: agent.grantHash,
      action: 'message.send:email', body_hash: bodyHash, nonce: e.nonce,
    };
    return signObject(TYP.envelope, envelope, agent.signer);
  };
  /** Email headers: the SDK's Avow-* names. Avow-Envelope only once the body hash is known (else use /sign). */
  const emailHeaders = async (agent: LoadedAgent, toRef: CounterpartyRef, intent: string, intentHash: string, bodyHash: string | null, s: NonNullable<MessageRecord['sign']>, verifyUrl: string | null) => ({
    'Avow-Intent': intent, 'Avow-Grant': agent.grants.join(','),
    ...(bodyHash ? { 'Avow-Envelope': await emailEnvelope(agent, toRef, intentHash, bodyHash, { iat: s.iat, exp: s.exp, jti: s.env_jti, nonce: s.env_nonce }) } : {}),
    ...(verifyUrl ? { 'Avow-Verify': verifyUrl } : {}),
  });
  const wantsHeaders = (agent: LoadedAgent, channel: string) => channel === 'email' && (agent.config.messages?.email.sign_headers ?? true);

  // ---- POST /v1/messages: before sending ----------------------------------------------------------------------------
  const inFlight = new Map<string, Promise<{ code: number; body: unknown }>>();
  app.post('/v1/messages', async (req, reply) => {
    const b = bodyOf(req);
    const agent = d.agentFor(b.agent, reply);
    if (!agent) return reply;
    const cfg = agent.config.messages;
    const messageRef = cleanText(b.message_ref, 120);
    const channel = typeof b.channel === 'string' && (MESSAGE_CHANNELS as readonly string[]).includes(b.channel) ? (b.channel as MessageChannel) : null;
    const rawTo = typeof b.to === 'string' ? b.to.trim() : '';
    const to = channel === 'email' ? normalEmail(rawTo) : E164.test(rawTo) ? rawTo : null;
    const from = typeof b.from === 'string' ? b.from.trim() : undefined;
    const fromEmail = channel === 'email' ? normalEmail(from) : null;
    const purpose = cleanText(b.purpose, 64) ?? agent.config.default_purpose;
    const bodyHash = await bodyHashOf(b);
    const basisRef = cleanText(b.basis_ref, 120);
    const problems = [
      !messageRef && 'message_ref (the platform message id) is required',
      !channel && `channel must be one of: ${MESSAGE_CHANNELS.join(', ')}`,
      channel && !to && (channel === 'email' ? 'to must be an email address' : 'to must be an E.164 number, e.g. +919876543210'),
      channel === 'email' && !fromEmail && 'from (the sender address) is required for email',
      channel && channel !== 'email' && from !== undefined && !E164.test(from) && !SENDER_ID.test(from) && 'from must be an E.164 number or a sender ID',
      !purpose && 'purpose is required',
      b.on_behalf_of !== undefined && !isAvowId(b.on_behalf_of) && 'on_behalf_of must be an Avow ID',
      b.basis !== undefined && !(BASES as readonly unknown[]).includes(b.basis) && `basis must be one of: ${BASES.join(', ')}`,
      b.basis === 'request' && !basisRef && 'basis "request" needs basis_ref (spec §13)',
      bodyHash === 'bad' && 'body_hash must be "sha256:<base64url>", body must be text, and both must match when both are given',
    ].filter(Boolean);
    if (problems.length) return reply.code(400).send({ error: 'bad_request', detail: problems.join('; ') });
    // From must be one of the operator's own sender domains (checked before anything is signed).
    if (channel === 'email' && !(cfg?.email.from_domains ?? []).includes(fromEmail!.split('@')[1]!)) {
      return reply.code(400).send({ error: 'bad_request', detail: 'from must use one of the agent\'s messages.email.from_domains' });
    }

    const toRef = counterpartyFor(channel!, to!);
    const p: Parsed = {
      agent, messageRef: messageRef!, channel: channel!, to: to!, toRef, purpose: purpose!,
      ...(cleanText(b.purpose_text) ? { purposeText: cleanText(b.purpose_text)! } : {}),
      ...(b.on_behalf_of ? { onBehalfOf: b.on_behalf_of as string } : {}),
      ...(b.basis ? { basis: b.basis as Basis } : {}),
      ...(basisRef ? { basisRef } : {}),
      ...(cleanText(b.language, 10) ? { language: cleanText(b.language, 10)! } : {}),
      ...(cleanText(b.template, 64) ? { template: cleanText(b.template, 64)! } : {}),
      bodyHash: bodyHash as string | null,
    };
    const person = personHashOf(d.salt, toRef);

    // Same message_ref again: the same answer, no second code, no second count. The signed intent is rebuilt from
    // the repeated request and the stored signing values; a different request is a conflict.
    const repeat = async (m: MessageRecord): Promise<{ code: number; body: unknown }> => {
      const first = (m.answer.first_body_hash as string | undefined) ?? null;
      if (m.channel !== p.channel || m.personHash !== person || (p.bodyHash && first && p.bodyHash !== first)) return conflict();
      const answer = { ...m.answer };
      delete answer.first_body_hash;
      if (!m.sign || !m.intentHash) return { code: 200, body: answer };
      const intent = await buildIntent(p, m.sign);
      if ((await hash(intent)) !== m.intentHash) return conflict();
      if (!wantsHeaders(agent, m.channel)) return { code: 200, body: answer };
      // The envelope of the first answer covered the first body hash (a later /sign does not change this answer).
      return { code: 200, body: { ...answer, headers: await emailHeaders(agent, toRef, intent, m.intentHash, first, m.sign, (m.answer.verify_url as string | null) ?? null) } };
    };
    const conflict = () => ({ code: 409, body: { error: 'message_ref_conflict', detail: 'this message_ref was already used for a different message' } });

    const key = `${agent.id}\u0000${messageRef}`;
    const existing = await d.store.getMessageByRef(agent.id, messageRef!);
    if (existing) { const r = await repeat(existing); return reply.code(r.code).send(r.body); }
    if (inFlight.has(key)) {
      await inFlight.get(key)!.catch(() => undefined);
      const m = await d.store.getMessageByRef(agent.id, messageRef!);
      const r = m ? await repeat(m) : { code: 503, body: { error: 'try_again' } };
      return reply.code(r.code).send(r.body);
    }

    const run = (async (): Promise<{ code: number; body: unknown }> => {
      const t = d.now();
      const id = `gw_${randomUUID()}`;
      const action = `message.send:${p.channel}`;
      const baseDetail = { message: id, message_ref: p.messageRef, channel: p.channel, counterparty: { type: toRef.type, hash: person }, purpose: p.purpose, ...(p.template ? { template: p.template } : {}) };
      const record = (status: MessageRecord['status'], answer: Record<string, unknown>, extra: Partial<MessageRecord> = {}): MessageRecord => ({
        id, agent: agent.id, messageRef: p.messageRef, channel: p.channel, status, intentHash: null, code: null, personHash: person,
        bodyHash: p.bodyHash, answer, sign: null, createdAt: t, closedAt: status === 'denied' ? t : null, ...extra,
      });
      const denied = async (x: Extract<Decision, { result: 'deny' }> | { reason: string; display: string }, intentHash?: string) => {
        const answer = denyBody(x, { message: id });
        await d.writeReceipt({ subject: agent.id, action, outcome: 'denied', ...(intentHash ? { intent: intentHash } : {}), grant: agent.grantHash, detail: { ...baseDetail, code: x.reason }, display: x.display }).catch(() => undefined);
        await d.store.putMessage(record('denied', answer, intentHash ? { intentHash } : {}));
        return { code: 200, body: answer };
      };

      const decision = await checkMessage(agent, { channel: p.channel, to: toRef, purpose: p.purpose, personHash: person, enabledChannels: cfg?.channels ?? [] }, {
        now: t, isRevoked: d.isRevoked, isStopped: (a) => d.store.isStopped(a), isOptedOut: (x, a) => d.store.isOptedOut(x, a),
        countContacts: (a, s) => d.store.countContacts(a, s), personContacts: (a, x, s) => d.store.personContacts(a, x, s),
      });
      if (decision.result === 'deny') return denied(decision);

      const sign = { iat: t, exp: t + agent.config.intent_ttl_seconds, jti: randomUUID(), env_jti: randomUUID(), env_nonce: randomUUID().replace(/-/g, '') };
      const intent = await buildIntent(p, sign);
      const intentHash = await hash(intent);
      let code: string | null = null, verifyUrl: string | null = null, expiresAt = sign.exp;
      try {
        const r = await d.registry.registerIntent(intent);
        code = r.code; verifyUrl = r.verify_url; expiresAt = r.expires_at || sign.exp;
        d.registryStatus(true);
      } catch (e) {
        d.registryStatus(false);
        req.log.warn({ err: (e as Error).message }, 'no verify code for message');
        if (agent.config.require_code) return denied({ reason: 'code_unavailable', display: 'No verify code could be issued, and this agent may only send messages with one.' }, intentHash);
      }
      const answer: Record<string, unknown> = {
        result: 'allow', message: id, code, verify_url: verifyUrl, expires_at: expiresAt, intent_hash: intentHash,
        verify_line: verifyLines(cfg?.verify_line ?? {}, code, verifyUrl),
      };
      // No message without a record: if it cannot be stored, it is not allowed (design §9 of the voice design).
      try {
        const stored = p.bodyHash ? { ...answer, first_body_hash: p.bodyHash } : answer;
        if (!(await d.store.putMessage(record('allowed', stored, { intentHash, code, sign })))) return { code: 503, body: { error: 'try_again' } };
        await d.store.addContact(agent.id, person, t);
      } catch {
        return { code: 503, body: denyBody({ reason: 'receipt_failed', display: 'The gateway could not record this message, so it is not allowed.' }) };
      }
      const headers = wantsHeaders(agent, p.channel) ? await emailHeaders(agent, toRef, intent, intentHash, p.bodyHash, sign, verifyUrl) : undefined;
      return { code: 200, body: { ...answer, ...(headers ? { headers } : {}) } };
    })();
    inFlight.set(key, run);
    try {
      const r = await run;
      return reply.code(r.code).send(r.body);
    } finally {
      inFlight.delete(key);
    }
  });

  const messageFor = async (id: string, reply: FastifyReply): Promise<{ m: MessageRecord; agent: LoadedAgent } | null> => {
    const m = await d.store.getMessage(id);
    const agent = m ? d.agents.get(m.agent) : undefined;
    if (!m || !agent) { reply.code(404).send({ error: 'unknown_message' }); return null; }
    if (!d.agentFor(agent.id, reply)) return null;
    return { m, agent };
  };

  // ---- POST /v1/messages/:id/sign: email headers once the final body is known ----------------------------------------
  app.post<{ Params: { id: string } }>('/v1/messages/:id/sign', async (req, reply) => {
    const f = await messageFor(req.params.id, reply);
    if (!f) return reply;
    const { m, agent } = f;
    if (m.status !== 'allowed') return reply.code(409).send({ error: 'message_closed', detail: `message is ${m.status}` });
    if (!wantsHeaders(agent, m.channel)) return reply.code(400).send({ error: 'bad_request', detail: 'only email messages with messages.email.sign_headers get signed headers' });
    const b = bodyOf(req);
    const bh = await bodyHashOf(b);
    if (!bh || bh === 'bad') return reply.code(400).send({ error: 'bad_request', detail: 'send body_hash ("sha256:<base64url>") or body' });
    const to = normalEmail(b.to);
    if (!to || personHashOf(d.salt, { type: 'email', value: to }) !== m.personHash) return reply.code(400).send({ error: 'bad_request', detail: 'to must be the address the message was allowed for' });
    // A fresh envelope over the stored intent hash; the platform keeps Avow-Intent from the first answer.
    const t = d.now();
    if (m.sign!.exp <= t) return reply.code(409).send({ error: 'message_closed', detail: 'the intent has expired' });
    const env = await emailEnvelope(agent, { type: 'email', value: to }, m.intentHash!, bh, { iat: t, exp: m.sign!.exp, jti: randomUUID(), nonce: randomUUID().replace(/-/g, '') });
    await d.store.updateMessage(m.id, { bodyHash: bh });
    return { headers: { 'Avow-Envelope': env } };
  });

  // ---- POST /v1/messages/:id/result: after sending -------------------------------------------------------------------
  app.post<{ Params: { id: string } }>('/v1/messages/:id/result', async (req, reply) => {
    const f = await messageFor(req.params.id, reply);
    if (!f) return reply;
    const { m, agent } = f;
    const b = bodyOf(req);
    const outcome = b.outcome;
    if (outcome !== 'sent' && outcome !== 'delivered' && outcome !== 'failed') return reply.code(400).send({ error: 'bad_request', detail: 'outcome must be "sent", "delivered" or "failed"' });
    if (m.status === 'denied') return reply.code(409).send({ error: 'message_denied', detail: 'this message was not allowed' });
    if (!(m.status === 'allowed' || (m.status === 'sent' && outcome !== 'sent'))) return reply.code(409).send({ error: 'already_reported', detail: `the result was already recorded (${m.status})` });
    const bh = await bodyHashOf(b);
    if (bh === 'bad') return reply.code(400).send({ error: 'bad_request', detail: 'body_hash must be "sha256:<base64url>" (hashes only, never content)' });
    const bodyHash = bh ?? m.bodyHash;
    const r = await d.writeReceipt({
      subject: agent.id, action: `message.send:${m.channel}`, outcome: outcome === 'failed' ? 'failed' : 'done', intent: m.intentHash, grant: agent.grantHash,
      ...(bodyHash ? { evidence: [{ type: 'message', hash: bodyHash }] } : {}),
      detail: { message: m.id, message_ref: m.messageRef, channel: m.channel, counterparty: { type: m.channel === 'email' ? 'email' : m.channel === 'whatsapp' ? 'whatsapp' : 'tel', hash: m.personHash }, status: outcome, verify_code: m.code ? 'issued' : 'unavailable' },
      display: `${agent.card.name}: a ${m.channel} message ${outcome === 'failed' ? 'could not be sent' : outcome === 'delivered' ? 'was delivered' : 'was sent'}.`,
    });
    await d.store.updateMessage(m.id, { status: outcome, ...(bodyHash ? { bodyHash } : {}), ...(outcome !== 'sent' ? { closedAt: d.now() } : {}) });
    return { ok: true, receipt_seq: r.seq };
  });

  // ---- Messages with no result: a failed receipt once the intent expired ------------------------------------------------
  const sweep = async (): Promise<number> => {
    const stale = await d.store.staleMessages(d.now());
    for (const m of stale) {
      const agent = d.agents.get(m.agent);
      if (!agent) continue;
      await d.writeReceipt({
        subject: agent.id, action: `message.send:${m.channel}`, outcome: 'failed', intent: m.intentHash, grant: agent.grantHash,
        detail: { message: m.id, message_ref: m.messageRef, channel: m.channel, code: 'no_result', reason: 'no result was reported before the intent expired' },
        display: `No result was reported for a ${m.channel} message.`,
      });
      await d.store.updateMessage(m.id, { status: 'failed', closedAt: d.now() });
    }
    return stale.length;
  };
  return { sweep };
}

/** Parses the opt-out target of POST /v1/optouts: an E.164 number or an email address. */
export function optoutTarget(v: unknown): CounterpartyRef | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (E164.test(s)) return { type: 'tel', value: s };
  const e = normalEmail(s);
  return e ? { type: 'email', value: e } : null;
}

