/**
 * Reusable HTTP client for Voice Passkey services and AP-0004 proof validation.
 *
 * Configures any provider URL at runtime (never hardcodes a server):
 *
 *   import { VoicePasskeyClient } from '@avowprotocol/sdk';
 *
 *   const client = new VoicePasskeyClient({
 *     baseUrl: process.env.VOICE_PASSKEY_BASE_URL!,
 *     apiKey: process.env.VOICE_PASSKEY_API_KEY,
 *   });
 *   await client.enrol({ clientId: 'clinic-1', callerRef: '+15550100' });
 *   const res = await client.verify({ clientId: 'clinic-1', callerRef: '+15550100', minAssurance: 'medium' });
 *
 * Does not implement biometric storage or voice recognition itself — it is a lightweight client
 * wrapper handling HTTP requests, headers, timeouts, errors, and AP-0004 proof validation.
 */
import { MAX_IAT_SKEW_SECONDS } from './constants.js';
import { nowSeconds } from './encoding.js';

export type VoicePasskeyAssurance = 'low' | 'medium' | 'high';
export type VoicePasskeyAmr = 'voice' | 'passcode' | 'otp';

export const KNOWN_AMR: ReadonlySet<string> = new Set<string>(['voice', 'passcode', 'otp']);
const ASSURANCE_RANK: Record<string, number> = { low: 1, medium: 2, high: 3 };
const FORBIDDEN_PROOF_KEYS: ReadonlySet<string> = new Set<string>([
  'pin',
  'passcode',
  'otp_code',
  'raw_audio',
  'audio',
  'voiceprint',
  'template',
]);

export interface VoicePasskeyPaths {
  enrol: string;
  verify: string;
  status: string;
  revoke: string;
}

export const VOICE_PASSKEY_DEFAULT_PATHS: VoicePasskeyPaths = {
  enrol: '/v1/voice-passkey/enrol',
  verify: '/v1/voice-passkey/verify',
  status: '/v1/voice-passkey/status',
  revoke: '/v1/voice-passkey/revoke',
};

export class VoicePasskeyError extends Error {
  readonly code: string;
  readonly status?: number;

  constructor(code: string, message: string, status?: number) {
    super(message);
    this.name = 'VoicePasskeyError';
    this.code = code;
    if (status !== undefined) this.status = status;
  }
}

export interface VoicePasskeyProof {
  amr: VoicePasskeyAmr[];
  assurance: VoicePasskeyAssurance;
  auth_ref: string;
  auth_at: number;
}

export interface EnrolInput {
  clientId: string;
  callerRef: string;
  metadata?: Record<string, unknown>;
}

export interface EnrolResult {
  ok: true;
  enrolled: boolean;
  clientId: string;
  callerRef: string;
  status: string;
  detail: Record<string, unknown>;
}

export interface VerifyInput {
  clientId: string;
  callerRef: string;
  challengeRef?: string;
  amr?: string[];
  requiredAmr?: string[];
  minAssurance?: VoicePasskeyAssurance;
  maxAgeSeconds?: number;
}

export interface VerifyResult {
  ok: boolean;
  match: boolean;
  proof?: VoicePasskeyProof;
  score?: number;
  code?: string;
  message: string;
}

export interface CallerInput {
  clientId: string;
  callerRef: string;
}

export interface StatusResult {
  ok: true;
  enrolled: boolean;
  clientId: string;
  callerRef: string;
  locked: boolean;
  failedAttempts: number;
  detail: Record<string, unknown>;
}

export interface RevokeResult {
  ok: true;
  revoked: boolean;
  clientId: string;
  callerRef: string;
  message: string;
}

export interface ValidateProofOptions {
  requiredAmr?: string[];
  minAssurance?: VoicePasskeyAssurance;
  maxAgeSeconds?: number;
  now?: number;
  skewSeconds?: number;
}

export interface VoicePasskeyClientOptions {
  baseUrl: string;
  apiKey?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  paths?: Partial<VoicePasskeyPaths>;
  fetchFn?: typeof fetch;
  maxAgeSeconds?: number;
  clock?: () => number;
}

/** Derive the AP-0004 assurance level from unique known `amr` values. */
export function computeAssurance(amr: readonly string[]): VoicePasskeyAssurance | null {
  const known = new Set(amr.filter((m) => typeof m === 'string' && KNOWN_AMR.has(m)));
  if (known.size >= 2) return 'high';
  if (known.has('voice')) return 'medium';
  if (known.size === 1) return 'low';
  return null;
}

/**
 * Validate an AP-0004 proof object returned by a Voice Passkey verify endpoint.
 * Throws VoicePasskeyError on missing, malformed, secret-bearing, spoofed,
 * insufficient, expired, or future-skewed proof data.
 */
export function validateVoicePasskeyProof(raw: unknown, opts: ValidateProofOptions = {}): VoicePasskeyProof {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new VoicePasskeyError('auth_required', 'Verification response did not include an AP-0004 proof');
  }
  const obj = raw as Record<string, unknown>;

  const leaked = Object.keys(obj).filter((k) => FORBIDDEN_PROOF_KEYS.has(k)).sort();
  if (leaked.length > 0) {
    throw new VoicePasskeyError('invalid_proof', `Proof must not include sensitive raw field(s): ${leaked.join(', ')}`);
  }

  if (typeof obj.auth_ref !== 'string' || !obj.auth_ref.trim()) {
    throw new VoicePasskeyError('auth_failed', 'Proof is missing a non-empty auth_ref');
  }

  if (typeof obj.auth_at !== 'number' || !Number.isFinite(obj.auth_at)) {
    throw new VoicePasskeyError('auth_failed', 'Proof is missing a numeric auth_at timestamp');
  }

  const maxAge = opts.maxAgeSeconds ?? 300;
  if (!Number.isInteger(maxAge) || maxAge <= 0) {
    throw new RangeError('maxAgeSeconds must be a positive integer');
  }
  const skew = opts.skewSeconds ?? MAX_IAT_SKEW_SECONDS;
  const now = opts.now ?? nowSeconds();

  if (obj.auth_at > now + skew) {
    throw new VoicePasskeyError('auth_expired', `Proof auth_at is ${Math.floor(obj.auth_at - now)}s in the future (max skew ${skew}s)`);
  }
  if (now - obj.auth_at > maxAge) {
    throw new VoicePasskeyError('auth_expired', `Proof is ${Math.floor(now - obj.auth_at)}s old (max ${maxAge}s)`);
  }

  if (!Array.isArray(obj.amr)) {
    throw new VoicePasskeyError('auth_insufficient', 'Proof amr must be an array of method strings');
  }

  const uniqueAmr: string[] = [];
  for (const m of obj.amr) {
    if (typeof m === 'string' && m && !uniqueAmr.includes(m)) uniqueAmr.push(m);
  }

  const required = opts.requiredAmr ?? [];
  const missing = required.filter((m) => !uniqueAmr.includes(m));
  if (missing.length > 0) {
    throw new VoicePasskeyError('auth_insufficient', `Proof is missing required amr method(s): ${missing.join(', ')}`);
  }

  const actual = computeAssurance(uniqueAmr);
  if (!actual) {
    throw new VoicePasskeyError('auth_insufficient', 'Proof contains no recognised amr methods');
  }

  if (obj.assurance !== undefined) {
    if (typeof obj.assurance !== 'string' || !Object.hasOwn(ASSURANCE_RANK, obj.assurance)) {
      throw new VoicePasskeyError('auth_insufficient', `Proof has unknown assurance level ${JSON.stringify(obj.assurance)}`);
    }
    if (ASSURANCE_RANK[obj.assurance]! > ASSURANCE_RANK[actual]!) {
      throw new VoicePasskeyError('auth_insufficient', `Claimed assurance "${obj.assurance}" exceeds "${actual}" justified by amr`);
    }
  }

  if (opts.minAssurance !== undefined) {
    if (!Object.hasOwn(ASSURANCE_RANK, opts.minAssurance)) {
      throw new RangeError(`minAssurance must be low, medium or high (got ${JSON.stringify(opts.minAssurance)})`);
    }
    if (ASSURANCE_RANK[actual]! < ASSURANCE_RANK[opts.minAssurance]!) {
      throw new VoicePasskeyError('auth_insufficient', `Proof assurance "${actual}" is below required "${opts.minAssurance}"`);
    }
  }

  return {
    amr: uniqueAmr.filter((m): m is VoicePasskeyAmr => KNOWN_AMR.has(m)),
    assurance: actual,
    auth_ref: obj.auth_ref.trim(),
    auth_at: Math.trunc(obj.auth_at),
  };
}

function validateBaseUrl(baseUrl: string): string {
  if (typeof baseUrl !== 'string' || !baseUrl.trim()) {
    throw new RangeError('baseUrl is required and must be an http:// or https:// URL');
  }
  const cleaned = baseUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new RangeError(`baseUrl must be a valid http:// or https:// URL (got ${JSON.stringify(baseUrl)})`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new RangeError(`baseUrl must use http:// or https:// (got ${JSON.stringify(baseUrl)})`);
  }
  return cleaned;
}

function requireNonEmpty(name: string, value: string): string {
  if (typeof value !== 'string' || !value.trim()) {
    throw new RangeError(`${name} must be a non-empty string`);
  }
  return value.trim();
}

export class VoicePasskeyClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  readonly maxAgeSeconds: number;
  readonly paths: VoicePasskeyPaths;
  private readonly apiKey?: string;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchFn: typeof fetch;
  private readonly clock: () => number;

  constructor(opts: VoicePasskeyClientOptions) {
    this.baseUrl = validateBaseUrl(opts.baseUrl);
    const timeoutMs = opts.timeoutMs ?? 10_000;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError('timeoutMs must be a positive number');
    }
    const maxAge = opts.maxAgeSeconds ?? 300;
    if (!Number.isInteger(maxAge) || maxAge <= 0) {
      throw new RangeError('maxAgeSeconds must be a positive integer');
    }
    this.timeoutMs = timeoutMs;
    this.maxAgeSeconds = maxAge;
    this.paths = { ...VOICE_PASSKEY_DEFAULT_PATHS, ...(opts.paths ?? {}) };
    if (opts.apiKey !== undefined) this.apiKey = opts.apiKey;
    this.defaultHeaders = { ...(opts.headers ?? {}) };
    this.fetchFn = opts.fetchFn ?? fetch;
    this.clock = opts.clock ?? nowSeconds;
  }

  private buildHeaders(hasBody: boolean): Record<string, string> {
    const out: Record<string, string> = { Accept: 'application/json' };
    if (hasBody) out['Content-Type'] = 'application/json';
    if (this.apiKey) out.Authorization = `Bearer ${this.apiKey}`;
    return { ...out, ...this.defaultHeaders };
  }

  private async requestJson(
    method: 'GET' | 'POST',
    route: keyof VoicePasskeyPaths,
    opts: { body?: Record<string, unknown>; query?: Record<string, string> } = {},
  ): Promise<{ status: number; data: Record<string, unknown> }> {
    const rawPath = this.paths[route];
    const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
    let url = this.baseUrl + path;
    if (opts.query) {
      url += `?${new URLSearchParams(opts.query).toString()}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let resp: Response;
    try {
      resp = await this.fetchFn(url, {
        method,
        headers: this.buildHeaders(opts.body !== undefined),
        ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
        signal: controller.signal,
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new VoicePasskeyError('timeout', `Voice Passkey request timed out after ${this.timeoutMs}ms`);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new VoicePasskeyError('network_error', `Voice Passkey request failed: ${msg}`);
    } finally {
      clearTimeout(timer);
    }

    const text = await resp.text();
    let parsed: unknown = {};
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new VoicePasskeyError('invalid_response', `Voice Passkey server returned non-JSON response (HTTP ${resp.status})`, resp.status);
      }
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new VoicePasskeyError('invalid_response', `Voice Passkey server response must be a JSON object (HTTP ${resp.status})`, resp.status);
    }
    const data = parsed as Record<string, unknown>;

    if (resp.status >= 500) {
      throw new VoicePasskeyError(
        typeof data.code === 'string' ? data.code : 'server_error',
        String(data.message ?? data.error ?? `Voice Passkey server error (HTTP ${resp.status})`),
        resp.status,
      );
    }
    return { status: resp.status, data };
  }

  /** Enrol a caller profile with the configured Voice Passkey service. */
  async enrol(input: EnrolInput): Promise<EnrolResult> {
    const clientId = requireNonEmpty('clientId', input.clientId);
    const callerRef = requireNonEmpty('callerRef', input.callerRef);
    const body: Record<string, unknown> = { client_id: clientId, caller_ref: callerRef };
    if (input.metadata !== undefined) body.metadata = input.metadata;
    const { status, data } = await this.requestJson('POST', 'enrol', { body });
    if (status >= 400 || data.ok === false) {
      throw new VoicePasskeyError(
        typeof data.code === 'string' ? data.code : 'enrol_failed',
        String(data.message ?? data.error ?? `Enrol failed (HTTP ${status})`),
        status,
      );
    }
    const { ok: _ok, enrolled: _en, status: st, ...detail } = data;
    return {
      ok: true,
      enrolled: Boolean(data.enrolled ?? true),
      clientId,
      callerRef,
      status: typeof st === 'string' ? st : 'enrolled',
      detail,
    };
  }

  /** Verify a caller and validate the returned AP-0004 proof. */
  async verify(input: VerifyInput): Promise<VerifyResult> {
    const clientId = requireNonEmpty('clientId', input.clientId);
    const callerRef = requireNonEmpty('callerRef', input.callerRef);
    const body: Record<string, unknown> = { client_id: clientId, caller_ref: callerRef };
    if (input.challengeRef !== undefined) body.challenge_ref = input.challengeRef;
    if (input.amr !== undefined) body.amr = input.amr;
    const { status, data } = await this.requestJson('POST', 'verify', { body });

    if (status >= 400 || data.ok === false || data.match === false) {
      return {
        ok: false,
        match: false,
        ...(typeof data.score === 'number' && Number.isFinite(data.score) ? { score: data.score } : {}),
        code: typeof data.code === 'string' ? data.code : 'auth_failed',
        message: String(data.message ?? data.error ?? `Verification failed (HTTP ${status})`),
      };
    }

    const proof = validateVoicePasskeyProof(data.proof, {
      ...(input.requiredAmr ? { requiredAmr: input.requiredAmr } : {}),
      ...(input.minAssurance ? { minAssurance: input.minAssurance } : {}),
      maxAgeSeconds: input.maxAgeSeconds ?? this.maxAgeSeconds,
      now: this.clock(),
    });
    return {
      ok: true,
      match: true,
      proof,
      ...(typeof data.score === 'number' && Number.isFinite(data.score) ? { score: data.score } : {}),
      message: typeof data.message === 'string' ? data.message : 'Voice Passkey verified.',
    };
  }

  /** Check whether a caller is enrolled or temporarily locked. */
  async status(input: CallerInput): Promise<StatusResult> {
    const clientId = requireNonEmpty('clientId', input.clientId);
    const callerRef = requireNonEmpty('callerRef', input.callerRef);
    const { status, data } = await this.requestJson('GET', 'status', {
      query: { client_id: clientId, caller_ref: callerRef },
    });
    if (status >= 400 || data.ok === false) {
      throw new VoicePasskeyError(
        typeof data.code === 'string' ? data.code : 'status_failed',
        String(data.message ?? data.error ?? `Status check failed (HTTP ${status})`),
        status,
      );
    }
    const { ok: _ok, enrolled: _en, locked: _lk, failed_attempts: fa, ...detail } = data;
    return {
      ok: true,
      enrolled: Boolean(data.enrolled ?? false),
      clientId,
      callerRef,
      locked: Boolean(data.locked ?? false),
      failedAttempts: typeof fa === 'number' && Number.isFinite(fa) ? Math.trunc(fa) : 0,
      detail,
    };
  }

  /** Revoke or remove a caller's Voice Passkey enrolment. */
  async revoke(input: CallerInput): Promise<RevokeResult> {
    const clientId = requireNonEmpty('clientId', input.clientId);
    const callerRef = requireNonEmpty('callerRef', input.callerRef);
    const { status, data } = await this.requestJson('POST', 'revoke', {
      body: { client_id: clientId, caller_ref: callerRef },
    });
    if (status >= 400 || data.ok === false) {
      throw new VoicePasskeyError(
        typeof data.code === 'string' ? data.code : 'revoke_failed',
        String(data.message ?? data.error ?? `Revoke failed (HTTP ${status})`),
        status,
      );
    }
    return {
      ok: true,
      revoked: Boolean(data.revoked ?? true),
      clientId,
      callerRef,
      message: typeof data.message === 'string' ? data.message : 'Voice Passkey revoked.',
    };
  }
}
