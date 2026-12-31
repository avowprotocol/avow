import { readFileSync } from 'node:fs';
import { generateKeyPair, type Jwk } from '@avowprotocol/sdk';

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
  if (
    jwk.kty !== 'OKP'
    || jwk.crv !== 'Ed25519'
    || typeof jwk.x !== 'string'
    || jwk.x.length === 0
    || typeof jwk.d !== 'string'
    || jwk.d.length === 0
  ) {
    throw new Error(`${source} must be a private Ed25519 JWK (kty: "OKP", crv: "Ed25519", with "x" and "d").`);
  }
  return jwk as unknown as Jwk;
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
