import { compactVerify, errors as joseErrors } from 'jose';
import { MAX_IAT_SKEW_SECONDS, SUPPORTED_VERSIONS, TYP, type AvowTyp } from './constants.js';
import { decode, isAvowTyp } from './decode.js';
import { fromUtf8, nowSeconds } from './encoding.js';
import { AvowError, toAvowError } from './errors.js';
import { importKey } from './keys.js';
import type {
  AnyPayload,
  ApprovalPayload,
  CardPayload,
  EnvelopePayload,
  GrantPayload,
  IntentPayload,
  KeyResolver,
  ProtectedHeader,
  ReceiptPayload,
  VerifiedObject,
} from './types.js';
import { validatePayload } from './validate.js';

/** Revocation hook (§11): return true when the issuer has revoked this jti. */
export type RevocationChecker = (iss: string, jti: string) => Promise<boolean>;

export interface VerifyOptions {
  resolveKey: KeyResolver;
  /** Unix seconds; defaults to the current time. */
  now?: number;
  /** Reject any other `typ`, e.g. "avow-intent+jwt". */
  expectTyp?: AvowTyp | string;
  isRevoked?: RevocationChecker;
}

interface PayloadByTyp {
  'avow-card+jwt': CardPayload;
  'avow-intent+jwt': IntentPayload;
  'avow-grant+jwt': GrantPayload;
  'avow-env+jwt': EnvelopePayload;
  'avow-receipt+jwt': ReceiptPayload;
  'avow-approval+jwt': ApprovalPayload;
}

/**
 * Verifies an Avow object in the order of §3.3: header (alg, typ), key
 * resolution by `kid`, signature, then v / iat / exp / payload shape /
 * revocation. Throws an AvowError with a stable `code` on failure.
 */
export async function verify<T extends keyof PayloadByTyp>(
  jws: string,
  opts: VerifyOptions & { expectTyp: T },
): Promise<VerifiedObject<PayloadByTyp[T]>>;
export async function verify(jws: string, opts: VerifyOptions): Promise<VerifiedObject<AnyPayload>>;
export async function verify(jws: string, opts: VerifyOptions): Promise<VerifiedObject<AnyPayload>> {
  if (!opts || typeof opts.resolveKey !== 'function') {
    throw new AvowError('unknown_key', 'verify() needs opts.resolveKey to find the signer\'s public key');
  }
  const { header } = decode(jws);
  const now = opts.now ?? nowSeconds();

  // 1. Header
  if (header.alg !== 'EdDSA') throw new AvowError('bad_alg', `alg must be "EdDSA" (got ${JSON.stringify(header.alg)})`);
  if (!isAvowTyp(header.typ)) {
    throw new AvowError('bad_typ', `typ ${JSON.stringify(header.typ)} is not an Avow object type`);
  }
  if (opts.expectTyp && header.typ !== opts.expectTyp) {
    throw new AvowError('bad_typ', `expected a ${opts.expectTyp} but got a ${header.typ}`);
  }
  if (typeof header.kid !== 'string' || !header.kid) throw new AvowError('missing_kid', 'the JWS header has no "kid"');
  if (typeof header.iss !== 'string' || !header.iss) throw new AvowError('iss_mismatch', 'the JWS header has no "iss"');

  // 2. Key
  let jwk;
  try {
    jwk = await opts.resolveKey(header.iss, header.kid);
  } catch (err) {
    throw toAvowError(err, 'key_fetch_failed');
  }
  if (!jwk) throw new AvowError('unknown_key', `no public key "${header.kid}" found for ${header.iss}`);

  // 3. Signature
  let payloadBytes: Uint8Array;
  try {
    const result = await compactVerify(jws.trim(), await importKey(jwk), { algorithms: ['EdDSA'] });
    payloadBytes = result.payload;
  } catch (err) {
    if (err instanceof AvowError) throw err;
    if (err instanceof joseErrors.JWSSignatureVerificationFailed) {
      throw new AvowError('bad_signature', `signature does not verify with key "${header.kid}" of ${header.iss}`);
    }
    throw new AvowError('malformed', `could not verify JWS: ${(err as Error).message}`);
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(fromUtf8(payloadBytes)) as Record<string, unknown>;
  } catch {
    throw new AvowError('malformed', 'the JWS payload is not JSON');
  }

  // 4. Claims
  if (payload.iss !== header.iss) {
    throw new AvowError('iss_mismatch', `header iss (${header.iss}) and payload iss (${String(payload.iss)}) differ`);
  }
  if (!(SUPPORTED_VERSIONS as readonly unknown[]).includes(payload.v)) {
    throw new AvowError('bad_version', `v must be one of ${SUPPORTED_VERSIONS.map((x) => `"${x}"`).join(', ')} (got ${JSON.stringify(payload.v)})`);
  }
  if (typeof payload.iat === 'number' && payload.iat > now + MAX_IAT_SKEW_SECONDS) {
    throw new AvowError('iat_in_future', `iat is ${payload.iat - now}s in the future (max ${MAX_IAT_SKEW_SECONDS}s)`);
  }
  if (typeof payload.exp === 'number' && now >= payload.exp) {
    throw new AvowError('expired', `${describe(header.typ)} expired ${now - payload.exp}s ago`);
  }
  validatePayload(header.typ, payload);
  if (opts.isRevoked && (await opts.isRevoked(header.iss, payload.jti as string))) {
    throw new AvowError('revoked', `${describe(header.typ)} ${String(payload.jti)} has been revoked by ${header.iss}`);
  }
  return { header: header as ProtectedHeader, payload: payload as unknown as AnyPayload };
}

function describe(typ: string): string {
  switch (typ) {
    case TYP.card: return 'card';
    case TYP.intent: return 'intent';
    case TYP.grant: return 'grant';
    case TYP.envelope: return 'envelope';
    case TYP.receipt: return 'receipt';
    case TYP.approval: return 'approval';
    default: return 'object';
  }
}

/** Like verify(), but returns a result instead of throwing. */
export async function tryVerify(jws: string, opts: VerifyOptions): Promise<
  { ok: true; header: ProtectedHeader; payload: AnyPayload } | { ok: false; code: AvowError['code']; reason: string }
> {
  try {
    return { ok: true, ...(await verify(jws, opts)) };
  } catch (err) {
    const e = toAvowError(err);
    return { ok: false, code: e.code, reason: e.message };
  }
}
