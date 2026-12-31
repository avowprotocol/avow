import { TYP } from './constants.js';
import { decode } from './decode.js';
import { nowSeconds } from './encoding.js';
import { toAvowError, type AvowErrorCode } from './errors.js';
import { verifyGrantChain } from './grants.js';
import { hash } from './hash.js';
import { countriesOf, sameCounterparty, withinHours } from './limits.js';
import { replayKeys, type ReplayStore } from './replay.js';
import { cardKeyResolver } from './resolvers.js';
import { scopeAllowed } from './scopes.js';
import type {
  AmountLimit,
  CardPayload,
  CounterpartyRef,
  EnvelopePayload,
  GrantPayload,
  IntentPayload,
  KeyResolver,
} from './types.js';
import { verify, type RevocationChecker } from './verify.js';

export interface CheckActionInput {
  /** Envelope JWS. */
  envelope: string;
  /** Intent JWS. */
  intent: string;
  /** Grant JWSs, leaf first (a delegated chain ends at the root grant). */
  grants: string[];
  /** The acting agent's Agent Card JWS (signed by its operator). */
  card: string;
  /** The exact message or HTTP body; omitted means an empty body. */
  body?: string | Uint8Array;
  resolveKey: KeyResolver;
  now?: number;
  /** Replay and duplicate-intent memory. Without it, replays are NOT detected. */
  seen?: ReplayStore;
  /** Who you are: when set, the envelope's `to` must name you. */
  audience?: CounterpartyRef | string;
  /** The counterparty's ISO country when you know it better than the phone number does. */
  country?: string;
  /** The amount this action moves, checked against limits.max_amount. */
  amount?: AmountLimit;
  isRevoked?: RevocationChecker;
}

export interface CheckActionResult {
  ok: boolean;
  status: 200 | 401 | 403 | 409;
  code?: AvowErrorCode;
  reason?: string;
  card?: CardPayload;
  intent?: IntentPayload;
  envelope?: EnvelopePayload;
  /** The effective (leaf) grant, with limits inherited down the chain. */
  grant?: GrantPayload;
  /** True when the action is listed in the grant's `confirm`: get an explicit yes and record it in the receipt (§6.2). */
  needsConfirmation?: boolean;
}

const UNAUTHENTICATED = new Set<AvowErrorCode>([
  'malformed', 'bad_alg', 'bad_typ', 'missing_kid', 'iss_mismatch', 'unknown_key', 'key_fetch_failed',
  'bad_signature', 'bad_version', 'iat_in_future', 'expired', 'missing_exp', 'invalid_payload',
  'missing_header', 'issuer_mismatch', 'intent_mismatch', 'grant_mismatch', 'body_mismatch',
  'audience_mismatch', 'replay', 'chain_empty', 'chain_broken', 'chain_incomplete',
]);

/** HTTP status for an error code (§9.1): 401 cannot be trusted, 403 not permitted, 409 duplicate intent. */
export function statusFor(code: AvowErrorCode): 401 | 403 | 409 {
  if (code === 'duplicate_intent') return 409;
  return UNAUTHENTICATED.has(code) ? 401 : 403;
}

class Denied {
  constructor(readonly code: AvowErrorCode, readonly reason: string) {}
}
const deny = (code: AvowErrorCode, reason: string): never => {
  throw new Denied(code, reason);
};

async function verifyAs<T>(what: string, jws: string, typ: string, opts: { resolveKey: KeyResolver; now: number; isRevoked?: RevocationChecker }): Promise<T> {
  try {
    return (await verify(jws, { ...opts, expectTyp: typ })).payload as T;
  } catch (err) {
    const e = toAvowError(err);
    return deny(e.code, `${what}: ${e.message}`);
  }
}

/**
 * Everything a receiver checks before acting on a request (§7, §9.1): the
 * card, intent, envelope and grant chain signatures; that they belong
 * together (issuers and hashes); the body hash; the scope, purpose, channel,
 * hours, countries, counterparties and amount limits; then envelope replay
 * and duplicate intent `ref`. Never throws for invalid input.
 */
export async function checkAction(input: CheckActionInput): Promise<CheckActionResult> {
  try {
    return await check(input);
  } catch (err) {
    if (err instanceof Denied) return { ok: false, status: statusFor(err.code), code: err.code, reason: err.reason };
    const e = toAvowError(err);
    return { ok: false, status: statusFor(e.code), code: e.code, reason: e.message };
  }
}

async function check(input: CheckActionInput): Promise<CheckActionResult> {
  const now = input.now ?? nowSeconds();
  const base = { now, ...(input.isRevoked ? { isRevoked: input.isRevoked } : {}) };

  // Identity: the card is signed by the operator; the agent's own keys come from it.
  const card = await verifyAs<CardPayload>('card', input.card, TYP.card, { ...base, resolveKey: input.resolveKey });
  const resolveKey = cardKeyResolver(card, input.resolveKey);

  const intent = await verifyAs<IntentPayload>('intent', input.intent, TYP.intent, { ...base, resolveKey });
  const envelope = await verifyAs<EnvelopePayload>('envelope', input.envelope, TYP.envelope, { ...base, resolveKey });

  // Binding: one agent, one intent, one body.
  if (intent.iss !== card.sub) deny('issuer_mismatch', `the intent was issued by ${intent.iss}, but the card is for ${card.sub}`);
  if (envelope.iss !== intent.iss) deny('issuer_mismatch', `the envelope was issued by ${envelope.iss}, but the intent by ${intent.iss}`);
  const intentHash = await hash(input.intent);
  if (envelope.intent !== intentHash) deny('intent_mismatch', 'the envelope does not reference this intent (intent hash differs)');
  if ((await hash(input.body ?? '')) !== envelope.body_hash) {
    deny('body_mismatch', 'the body does not match the envelope body_hash: it was changed in transit, or the wrong body was signed');
  }
  if (input.audience !== undefined && !matchesAudience(envelope.to, input.audience)) {
    deny('audience_mismatch', `the envelope is addressed to ${envelope.to.value ?? envelope.to.hash}, not to this receiver`);
  }

  // Permission: the grant chain.
  if (!Array.isArray(input.grants) || input.grants.length === 0) deny('chain_empty', 'no grant was given');
  const leafHash = await hash(input.grants[0]!);
  if (envelope.grant !== leafHash) deny('grant_mismatch', 'the envelope does not reference this grant (grant hash differs)');
  if (intent.grant !== undefined && intent.grant !== leafHash) deny('grant_mismatch', 'the intent references a different grant');
  const chain = await verifyGrantChain(input.grants, { ...base, resolveKey, card });
  if (!chain.ok) deny(chain.code ?? 'chain_broken', chain.reason ?? 'invalid grant chain');
  const grant = chain.effective!;

  checkPermission({ card, intent, envelope, grant, now, input });

  // Replay and duplicates last, so a rejected request does not use up its jti or ref.
  if (input.seen) {
    if (intent.ref !== undefined) {
      const first = await input.seen.putIfAbsent(replayKeys.intent(intent.iss, intent.ref), intentHash, intent.exp, now);
      if (first !== null && first !== intentHash) {
        deny('duplicate_intent', `intent ref "${intent.ref}" was already used by another intent from ${intent.iss}; treat this as a duplicate`);
      }
    }
    const seenEnvelope = await input.seen.putIfAbsent(replayKeys.envelope(envelope.iss, envelope.jti), '1', envelope.exp, now);
    if (seenEnvelope !== null) deny('replay', `envelope ${envelope.jti} was already used (replay)`);
  }

  return {
    ok: true,
    status: 200,
    card,
    intent,
    envelope,
    grant,
    needsConfirmation: scopeAllowed(grant.confirm ?? [], envelope.action),
  };
}

function checkPermission(ctx: {
  card: CardPayload;
  intent: IntentPayload;
  envelope: EnvelopePayload;
  grant: GrantPayload;
  now: number;
  input: CheckActionInput;
}): void {
  const { card, intent, envelope, grant, now, input } = ctx;
  const limits = grant.limits ?? {};

  if (!scopeAllowed(grant.scopes, envelope.action)) {
    deny('scope_denied', `action "${envelope.action}" is not in the grant's scopes (${grant.scopes.join(', ')})`);
  }
  if (!card.purposes.includes(intent.purpose)) {
    deny('purpose_not_in_card', `purpose "${intent.purpose}" is not in the card's purposes (${card.purposes.join(', ')})`);
  }
  if (limits.purposes && !limits.purposes.includes(intent.purpose)) {
    deny('purpose_not_allowed', `purpose "${intent.purpose}" is not allowed by the grant (${limits.purposes.join(', ')})`);
  }
  const expectedPrincipal = card.principal?.id ?? card.operator.id;
  if (intent.on_behalf_of !== undefined && intent.on_behalf_of !== expectedPrincipal) {
    deny('principal_mismatch', `the intent acts for ${intent.on_behalf_of}, but the card's principal is ${expectedPrincipal}`);
  }
  if (intent.channel !== undefined) {
    if (card.channels && !card.channels.some((c) => c.type === intent.channel)) {
      deny('channel_not_allowed', `channel "${intent.channel}" is not listed in the card`);
    }
    if (limits.channels && !limits.channels.includes(intent.channel)) {
      deny('channel_not_allowed', `channel "${intent.channel}" is not allowed by the grant (${limits.channels.join(', ')})`);
    }
  } else if (limits.channels) {
    deny('channel_not_allowed', 'the grant limits channels, but the intent does not say which channel it uses');
  }
  if (limits.hours && !withinHours(now, limits.hours)) {
    const h = limits.hours;
    deny('outside_hours', `the grant allows actions only ${h.from}-${h.to} (${h.tz})`);
  }
  if (limits.countries) {
    const candidates = input.country ? [input.country] : countriesOf(intent.to);
    if (candidates === null) {
      if (intent.to.type === 'tel' || intent.to.type === 'whatsapp') {
        deny('country_not_allowed', 'the grant limits countries, but the counterparty\'s country cannot be determined (pass `country`)');
      }
    } else if (!candidates.some((c) => limits.countries!.includes(c))) {
      deny('country_not_allowed', `the counterparty is in ${candidates.join('/')}, but the grant allows only ${limits.countries.join(', ')}`);
    }
  }
  if (limits.counterparties && !limits.counterparties.some((c) => sameCounterparty(c, intent.to))) {
    deny('counterparty_not_allowed', 'the counterparty is not in the grant\'s counterparties list');
  }
  if (limits.max_amount && input.amount) {
    const max = limits.max_amount;
    if (input.amount.currency !== max.currency) deny('amount_exceeded', `amount is in ${input.amount.currency}, but the grant allows ${max.currency}`);
    if (input.amount.value > max.value) deny('amount_exceeded', `amount ${input.amount.value} exceeds the grant's max_amount ${max.value} ${max.currency}`);
  }
}

function matchesAudience(to: CounterpartyRef, audience: CounterpartyRef | string): boolean {
  if (typeof audience === 'string') return to.type === 'avow' && to.value === audience;
  return sameCounterparty(to, audience);
}

/** Decodes the issuer of an intent without verifying it (to pick the card to fetch). */
export function intentIssuer(intentJws: string): string | null {
  try {
    const iss = decode<IntentPayload>(intentJws).payload.iss;
    return typeof iss === 'string' ? iss : null;
  } catch {
    return null;
  }
}
