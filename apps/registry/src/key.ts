import { readFileSync } from 'node:fs';
import { generateKeyPair, publicJwkOf, thumbprint, type Jwk } from '@avowprotocol/sdk';

export const DEFAULT_KEY_ROTATION_DAYS = 90;
export const DEFAULT_KEY_ROTATION_SECONDS = DEFAULT_KEY_ROTATION_DAYS * 86400;

export interface RevokedKeyEntry {
  kid: string;
  at: number;
  reason?: string;
}

export interface KeyRotationConfig {
  activeKey: Jwk;
  activeKid: string;
  jwks: { keys: Jwk[] };
  revokedKeys: RevokedKeyEntry[];
  rotationIntervalSeconds: number;
  activeKeyCreatedAt: number | null;
  nextRotationAt: number | null;
}

export interface KeyRotationStatus {
  active_kid: string;
  active_keys: number;
  revoked_keys: number;
  rotation_interval_seconds: number;
  active_key_created_at: number | null;
  next_rotation_at: number | null;
  rotation_due: boolean;
}

const MAX_REASON_LENGTH = 200;

function isEd25519Fields(jwk: Record<string, unknown>): boolean {
  return (
    jwk.kty === 'OKP'
    && jwk.crv === 'Ed25519'
    && typeof jwk.x === 'string'
    && jwk.x.length > 0
  );
}

function parseNonNegativeInt(raw: string, source: string, min: number): number {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${source} must be an integer >= ${min}.`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min) {
    throw new Error(`${source} must be an integer >= ${min}.`);
  }
  return value;
}

async function normalizePublicKey(jwk: Jwk): Promise<{ pub: Jwk; kid: string; tp: string }> {
  const tp = await thumbprint(jwk);
  const kid = typeof jwk.kid === 'string' && jwk.kid.length > 0 ? jwk.kid : tp;
  const pub: Jwk = {
    ...publicJwkOf(jwk),
    kid,
    alg: jwk.alg ?? 'EdDSA',
    use: jwk.use ?? 'sig',
  };
  return { pub, kid, tp };
}

/**
 * Parses and validates an Ed25519 private JWK without ever including secret
 * material in error messages.
 */
export function parsePrivateJwk(raw: string, source: string): Jwk {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${source} is not valid JSON.`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${source} must be a JSON object containing an Ed25519 private JWK.`);
  }
  const jwk = parsed as Record<string, unknown>;
  if (!isEd25519Fields(jwk) || typeof jwk.d !== 'string' || jwk.d.length === 0) {
    throw new Error(`${source} must be a private Ed25519 JWK (kty: "OKP", crv: "Ed25519", with "x" and "d").`);
  }
  return jwk as unknown as Jwk;
}

/**
 * Parses and validates a public-only Ed25519 JWK Set without leaking input
 * values. Rejects any key carrying private material (`d`).
 */
export function parsePublicJwks(raw: string, source: string): Jwk[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${source} is not valid JSON.`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${source} must be a JSON JWK Set object ({ "keys": [...] }).`);
  }
  const keys = (parsed as Record<string, unknown>).keys;
  if (!Array.isArray(keys)) {
    throw new Error(`${source} must contain a "keys" array.`);
  }
  const out: Jwk[] = [];
  for (let i = 0; i < keys.length; i++) {
    const item = keys[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`${source}.keys[${i}] must be a public Ed25519 JWK object.`);
    }
    const jwk = item as Record<string, unknown>;
    if ('d' in jwk && jwk.d !== undefined) {
      throw new Error(`${source}.keys[${i}] must be a public JWK only (private field "d" is forbidden).`);
    }
    if (!isEd25519Fields(jwk)) {
      throw new Error(`${source}.keys[${i}] must be a public Ed25519 JWK (kty: "OKP", crv: "Ed25519", with "x").`);
    }
    out.push(publicJwkOf(jwk as unknown as Jwk));
  }
  return out;
}

/**
 * Parses and validates a JSON array of revoked key entries:
 * `[{ "kid": "...", "at": 1796049999, "reason": "rotated" }]`.
 */
export function parseRevokedKeys(raw: string, source: string): RevokedKeyEntry[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${source} is not valid JSON.`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`${source} must be a JSON array of revoked key entries.`);
  }
  const seen = new Set<string>();
  const out: RevokedKeyEntry[] = [];
  for (let i = 0; i < parsed.length; i++) {
    const item = parsed[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`${source}[${i}] must be an object with "kid" and "at".`);
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.kid !== 'string' || rec.kid.trim().length === 0) {
      throw new Error(`${source}[${i}].kid must be a non-empty string.`);
    }
    if (typeof rec.at !== 'number' || !Number.isSafeInteger(rec.at) || rec.at < 0) {
      throw new Error(`${source}[${i}].at must be a non-negative integer Unix timestamp (seconds).`);
    }
    const kid = rec.kid.trim();
    if (seen.has(kid)) continue;
    seen.add(kid);
    const entry: RevokedKeyEntry = { kid, at: rec.at };
    if (rec.reason !== undefined) {
      if (typeof rec.reason !== 'string') {
        throw new Error(`${source}[${i}].reason must be a string.`);
      }
      const trimmed = rec.reason.trim().slice(0, MAX_REASON_LENGTH);
      if (trimmed.length > 0) entry.reason = trimmed;
    }
    out.push(entry);
  }
  return out;
}

/**
 * Loads the registry's Ed25519 signing key:
 * 1. REGISTRY_KEY_JWK (injected at runtime, e.g. by `infisical run`)
 * 2. REGISTRY_KEY_FILE (fallback for production / local dev)
 * 3. Fresh ephemeral key outside production; fail closed in production.
 */
export async function loadRegistryKey(env: NodeJS.ProcessEnv = process.env): Promise<Jwk> {
  const inline = env.REGISTRY_KEY_JWK?.trim();
  if (inline) return parsePrivateJwk(inline, 'REGISTRY_KEY_JWK');

  const file = env.REGISTRY_KEY_FILE?.trim();
  if (file) {
    const raw = readFileSync(file, 'utf8');
    return parsePrivateJwk(raw, 'REGISTRY_KEY_FILE');
  }

  if (env.NODE_ENV === 'production') {
    throw new Error('REGISTRY_KEY_JWK (or REGISTRY_KEY_FILE) must be set in production.');
  }

  return (await generateKeyPair()).privateJwk;
}

/**
 * Loads the active signing key, previous public keys for verification overlap,
 * revoked key metadata for `/.well-known/avow/revoked.json`, and rotation schedule.
 * Fails closed if the active signing key is revoked.
 */
export async function loadRegistryKeyState(env: NodeJS.ProcessEnv = process.env): Promise<KeyRotationConfig> {
  const activeKey = await loadRegistryKey(env);
  const previousRaw = env.REGISTRY_PREVIOUS_JWKS?.trim();
  const previousKeys = previousRaw ? parsePublicJwks(previousRaw, 'REGISTRY_PREVIOUS_JWKS') : [];
  const revokedRaw = env.REGISTRY_REVOKED_KEYS?.trim();
  const revokedKeys = revokedRaw ? parseRevokedKeys(revokedRaw, 'REGISTRY_REVOKED_KEYS') : [];

  const intervalRaw = env.REGISTRY_KEY_ROTATION_SECONDS?.trim();
  const rotationIntervalSeconds = intervalRaw
    ? parseNonNegativeInt(intervalRaw, 'REGISTRY_KEY_ROTATION_SECONDS', 1)
    : DEFAULT_KEY_ROTATION_SECONDS;

  const createdRaw = env.REGISTRY_KEY_CREATED_AT?.trim();
  const activeKeyCreatedAt = createdRaw
    ? parseNonNegativeInt(createdRaw, 'REGISTRY_KEY_CREATED_AT', 0)
    : null;
  if (activeKeyCreatedAt !== null && !Number.isSafeInteger(activeKeyCreatedAt + rotationIntervalSeconds)) {
    throw new Error('REGISTRY_KEY_CREATED_AT + REGISTRY_KEY_ROTATION_SECONDS exceeds safe integer range.');
  }

  const revokedIds = new Set(revokedKeys.map((r) => r.kid));
  const active = await normalizePublicKey(activeKey);
  if (revokedIds.has(active.kid) || revokedIds.has(active.tp)) {
    throw new Error('Active registry signing key is listed in REGISTRY_REVOKED_KEYS; rotate to a new key before starting.');
  }

  const seenKids = new Set<string>([active.kid]);
  const seenThumbprints = new Set<string>([active.tp]);
  const jwksKeys: Jwk[] = [active.pub];

  for (const prev of previousKeys) {
    const norm = await normalizePublicKey(prev);
    if (revokedIds.has(norm.kid) || revokedIds.has(norm.tp)) continue;
    if (seenKids.has(norm.kid) || seenThumbprints.has(norm.tp)) continue;
    seenKids.add(norm.kid);
    seenThumbprints.add(norm.tp);
    jwksKeys.push(norm.pub);
  }

  return {
    activeKey: { ...activeKey, kid: active.kid },
    activeKid: active.kid,
    jwks: { keys: jwksKeys },
    revokedKeys,
    rotationIntervalSeconds,
    activeKeyCreatedAt,
    nextRotationAt: activeKeyCreatedAt !== null ? activeKeyCreatedAt + rotationIntervalSeconds : null,
  };
}

/** Returns non-secret key rotation status suitable for `/health` and logs. */
export function keyRotationStatus(
  config: KeyRotationConfig,
  nowSeconds = Math.floor(Date.now() / 1000),
): KeyRotationStatus {
  return {
    active_kid: config.activeKid,
    active_keys: config.jwks.keys.length,
    revoked_keys: config.revokedKeys.length,
    rotation_interval_seconds: config.rotationIntervalSeconds,
    active_key_created_at: config.activeKeyCreatedAt,
    next_rotation_at: config.nextRotationAt,
    rotation_due: config.nextRotationAt !== null && nowSeconds >= config.nextRotationAt,
  };
}

export interface RotateKeyInput {
  currentPrivateJwk: Jwk;
  newPrivateJwk: Jwk;
  currentPreviousKeys?: Jwk[];
  currentRevokedKeys?: RevokedKeyEntry[];
  nowSeconds: number;
  /** When set, revokes the previous active key immediately instead of keeping it in previousJwks. */
  revokePreviousReason?: string;
}

export interface RotatedKeyState {
  activePrivateJwk: Jwk;
  activeKid: string;
  rotatedFromKid: string;
  previousJwks: { keys: Jwk[] };
  revokedKeys: RevokedKeyEntry[];
  activeKeyCreatedAt: number;
}

/**
 * Pure key-rotation state transition:
 * - Graceful rotation keeps the previous public key in `previousJwks` so old signatures still verify.
 * - Revoking rotation (`revokePreviousReason`) removes the previous key and lists it in `revokedKeys`.
 */
export async function buildRotatedKeyState(input: RotateKeyInput): Promise<RotatedKeyState> {
  const current = await normalizePublicKey(parsePrivateJwk(JSON.stringify(input.currentPrivateJwk), 'currentPrivateJwk'));
  const next = await normalizePublicKey(parsePrivateJwk(JSON.stringify(input.newPrivateJwk), 'newPrivateJwk'));
  if (current.tp === next.tp) {
    throw new Error('New signing key must be different from the current signing key.');
  }

  const revokedKeys: RevokedKeyEntry[] = [];
  const revokedIds = new Set<string>();
  for (const entry of input.currentRevokedKeys ?? []) {
    if (revokedIds.has(entry.kid)) continue;
    revokedIds.add(entry.kid);
    revokedKeys.push({ ...entry });
  }
  if (revokedIds.has(next.kid) || revokedIds.has(next.tp)) {
    throw new Error('New signing key is already listed as revoked.');
  }

  const reason = input.revokePreviousReason?.trim().slice(0, MAX_REASON_LENGTH);
  if (reason) {
    if (!revokedIds.has(current.kid) && !revokedIds.has(current.tp)) {
      revokedIds.add(current.kid);
      revokedKeys.push({ kid: current.kid, at: input.nowSeconds, reason });
    }
  }

  const candidates = reason ? (input.currentPreviousKeys ?? []) : [current.pub, ...(input.currentPreviousKeys ?? [])];
  const seenKids = new Set<string>([next.kid]);
  const seenTps = new Set<string>([next.tp]);
  const previous: Jwk[] = [];

  for (const candidate of candidates) {
    const norm = await normalizePublicKey(candidate);
    if (revokedIds.has(norm.kid) || revokedIds.has(norm.tp)) continue;
    if (seenKids.has(norm.kid) || seenTps.has(norm.tp)) continue;
    seenKids.add(norm.kid);
    seenTps.add(norm.tp);
    previous.push(norm.pub);
  }

  return {
    activePrivateJwk: { ...input.newPrivateJwk, kid: next.kid, alg: input.newPrivateJwk.alg ?? 'EdDSA', use: input.newPrivateJwk.use ?? 'sig' },
    activeKid: next.kid,
    rotatedFromKid: current.kid,
    previousJwks: { keys: previous },
    revokedKeys,
    activeKeyCreatedAt: input.nowSeconds,
  };
}

/**
 * Revokes a retired (non-active) key by `kid` or thumbprint, removing it from
 * `previousKeys` and appending it to `revokedKeys`.
 */
export async function revokeKeyFromState(input: {
  activePrivateJwk: Jwk;
  currentPreviousKeys?: Jwk[];
  currentRevokedKeys?: RevokedKeyEntry[];
  kid: string;
  nowSeconds: number;
  reason?: string;
}): Promise<{ previousJwks: { keys: Jwk[] }; revokedKeys: RevokedKeyEntry[] }> {
  const target = input.kid.trim();
  if (!target) throw new Error('Key ID to revoke must be a non-empty string.');

  const active = await normalizePublicKey(parsePrivateJwk(JSON.stringify(input.activePrivateJwk), 'activePrivateJwk'));
  if (target === active.kid || target === active.tp) {
    throw new Error('Cannot revoke the active signing key; rotate to a new key first.');
  }

  const revokedKeys: RevokedKeyEntry[] = [];
  const revokedIds = new Set<string>();
  for (const entry of input.currentRevokedKeys ?? []) {
    if (revokedIds.has(entry.kid)) continue;
    revokedIds.add(entry.kid);
    revokedKeys.push({ ...entry });
  }

  const previous: Jwk[] = [];
  let canonicalKid = target;
  let canonicalTp: string | null = null;
  for (const candidate of input.currentPreviousKeys ?? []) {
    const norm = await normalizePublicKey(candidate);
    if (norm.kid === target || norm.tp === target) {
      canonicalKid = norm.kid;
      canonicalTp = norm.tp;
      continue;
    }
    if (revokedIds.has(norm.kid) || revokedIds.has(norm.tp)) continue;
    previous.push(norm.pub);
  }

  if (!revokedIds.has(canonicalKid) && (!canonicalTp || !revokedIds.has(canonicalTp))) {
    const trimmedReason = input.reason?.trim().slice(0, MAX_REASON_LENGTH);
    revokedKeys.push({
      kid: canonicalKid,
      at: input.nowSeconds,
      ...(trimmedReason ? { reason: trimmedReason } : {}),
    });
  }

  return { previousJwks: { keys: previous }, revokedKeys };
}
