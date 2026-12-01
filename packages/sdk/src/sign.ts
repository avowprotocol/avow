import { CompactSign } from 'jose';
import {
  DEFAULT_ENVELOPE_TTL_SECONDS,
  DEFAULT_INTENT_TTL_SECONDS,
  TYP,
  VERSION,
  type AvowTyp,
} from './constants.js';
import { decode } from './decode.js';
import { nowSeconds, randomId, utf8, uuid } from './encoding.js';
import { AvowError } from './errors.js';
import { hash, hashRef } from './hash.js';
import { isAvowId } from './ids.js';
import { importKey } from './keys.js';
import type {
  BasePayload,
  CardPayload,
  CounterpartyRef,
  EnvelopePayload,
  GrantPayload,
  IntentInput,
  IntentPayload,
  PayloadInput,
  ReceiptPayload,
  Signer,
} from './types.js';
import { validatePayload } from './validate.js';

function checkSigner(signer: Signer): void {
  if (!signer || typeof signer !== 'object') throw new AvowError('invalid_payload', 'signer is required: { privateJwk, kid, iss }');
  if (!isAvowId(signer.iss)) throw new AvowError('invalid_payload', `signer.iss must be the signer's Avow ID (got ${JSON.stringify(signer.iss)})`);
  if (typeof signer.kid !== 'string' || !signer.kid) throw new AvowError('missing_kid', 'signer.kid is required');
  if (!signer.privateJwk || typeof signer.privateJwk.d !== 'string') {
    throw new AvowError('invalid_payload', 'signer.privateJwk must be a private Ed25519 JWK (it has no "d")');
  }
}

function withDefaults<T extends BasePayload>(payload: PayloadInput<T>, signer: Signer): T {
  if (payload.iss !== undefined && payload.iss !== signer.iss) {
    throw new AvowError('iss_mismatch', `payload.iss (${String(payload.iss)}) does not match the signer (${signer.iss})`);
  }
  const { v, iat, jti, iss: _iss, ...rest } = payload as PayloadInput<BasePayload>;
  return {
    v: v ?? VERSION,
    iss: signer.iss,
    iat: iat ?? nowSeconds(),
    jti: jti ?? uuid(),
    ...rest,
  } as T;
}

/**
 * Low-level: validates a complete payload and signs it as a compact JWS with
 * the Avow protected header. The create* helpers fill defaults first.
 */
export async function signObject(typ: AvowTyp, payload: BasePayload, signer: Signer): Promise<string> {
  checkSigner(signer);
  if (payload.iss !== signer.iss) {
    throw new AvowError('iss_mismatch', `payload.iss (${String(payload.iss)}) does not match the signer (${signer.iss})`);
  }
  validatePayload(typ, payload);
  const key = await importKey(signer.privateJwk);
  return new CompactSign(utf8(JSON.stringify(payload)))
    .setProtectedHeader({ alg: 'EdDSA', typ, kid: signer.kid, iss: signer.iss })
    .sign(key);
}

/** Signs an Agent Card (§4). The signer is the operator; `operator.id` defaults to the signer. */
export async function createCard(payload: PayloadInput<CardPayload>, signer: Signer): Promise<string> {
  const full = withDefaults<CardPayload>(payload, signer);
  full.operator = full.operator ?? { id: signer.iss };
  return signObject(TYP.card, full, signer);
}

/** Signs an Intent (§5). `exp` defaults to one hour; `grant` may be a grant JWS or its hash. */
export async function createIntent(payload: IntentInput, signer: Signer): Promise<string> {
  const full = withDefaults<IntentPayload>(payload as PayloadInput<IntentPayload>, signer);
  full.exp = full.exp ?? full.iat + DEFAULT_INTENT_TTL_SECONDS;
  if (typeof full.grant === 'string') full.grant = await hashRef(full.grant);
  return signObject(TYP.intent, full, signer);
}

/** Signs a Grant (§6). `exp` is required; `parent` may be the parent grant JWS or its hash. */
export async function createGrant(payload: PayloadInput<GrantPayload>, signer: Signer): Promise<string> {
  const full = withDefaults<GrantPayload>(payload, signer);
  if (typeof full.parent === 'string') full.parent = await hashRef(full.parent);
  return signObject(TYP.grant, full, signer);
}

export interface EnvelopeInput {
  /** The receiver of this message or action. */
  to: CounterpartyRef;
  /** The intent JWS (or its hash). */
  intent: string;
  /** The leaf grant JWS (or its hash). */
  grant: string;
  /** The scope being exercised, e.g. "booking.request". */
  action: string;
  /** Exact message or HTTP body bytes; omitted means an empty body. */
  body?: string | Uint8Array;
  /** Lifetime in seconds; defaults to 300 (§7). */
  ttlSeconds?: number;
  display?: string;
  /** Overrides for deterministic output (tests, vectors). */
  iat?: number;
  jti?: string;
  nonce?: string;
}

/** Signs an Envelope (§7): computes body_hash, nonce, exp and the intent/grant hashes. */
export async function createEnvelope(input: EnvelopeInput, signer: Signer): Promise<string> {
  const iat = input.iat ?? nowSeconds();
  const ttl = input.ttlSeconds ?? DEFAULT_ENVELOPE_TTL_SECONDS;
  if (!Number.isInteger(ttl) || ttl <= 0) throw new AvowError('invalid_payload', 'ttlSeconds must be a positive integer');
  if (typeof input.intent !== 'string' || typeof input.grant !== 'string') {
    throw new AvowError('invalid_payload', 'envelope needs the intent and grant (JWS or hash)');
  }
  const payload: EnvelopePayload = {
    v: VERSION,
    iss: signer.iss,
    iat,
    exp: iat + ttl,
    jti: input.jti ?? uuid(),
    to: input.to,
    intent: await hashRef(input.intent),
    grant: await hashRef(input.grant),
    action: input.action,
    body_hash: await hash(input.body ?? ''),
    nonce: input.nonce ?? randomId(16),
    ...(input.display !== undefined ? { display: input.display } : {}),
  };
  return signObject(TYP.envelope, payload, signer);
}

export type ReceiptInput = Omit<PayloadInput<ReceiptPayload>, 'log' | 'seq' | 'prev'> &
  Partial<Pick<ReceiptPayload, 'log' | 'seq' | 'prev'>>;

/**
 * Signs a Receipt (§8). Pass the previous receipt JWS of the same log as
 * `prev`; seq and prev are then set to continue the hash chain. Without
 * `prev`, the receipt starts a new log (seq 1) unless seq/prev are given.
 * `envelope`, `intent` and `grant` may be JWSs or hashes.
 */
export async function createReceipt(payload: ReceiptInput, signer: Signer, prev?: string): Promise<string> {
  const full = withDefaults<ReceiptPayload>(payload as PayloadInput<ReceiptPayload>, signer);
  if (prev !== undefined) {
    const previous = decode<ReceiptPayload>(prev).payload;
    const log = full.log ?? previous.log;
    if (previous.log !== log) {
      throw new AvowError('log_mismatch', `previous receipt is in log ${String(previous.log)}, not ${log}`);
    }
    if (typeof previous.seq !== 'number') throw new AvowError('invalid_payload', 'previous receipt has no seq');
    full.log = log;
    full.seq = previous.seq + 1;
    full.prev = await hash(prev);
  } else {
    full.log = full.log ?? signer.iss;
    full.seq = full.seq ?? 1;
    if (full.prev === undefined || full.prev === null) delete full.prev;
  }
  for (const key of ['envelope', 'intent', 'grant'] as const) {
    const value = full[key];
    if (typeof value === 'string') full[key] = await hashRef(value);
  }
  return signObject(TYP.receipt, full, signer);
}
