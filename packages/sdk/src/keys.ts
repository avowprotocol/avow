import { calculateJwkThumbprint, exportJWK, generateKeyPair as joseGenerateKeyPair, importJWK } from 'jose';
import type { JWK } from 'jose';
import { AvowError } from './errors.js';
import type { Jwk, JwkSet } from './types.js';

type CryptoKeyLike = Awaited<ReturnType<typeof importJWK>>;

/** Generates an Ed25519 key pair. `kid` is the RFC 7638 JWK thumbprint (§3.2). */
export async function generateKeyPair(): Promise<{ privateJwk: Jwk; publicJwk: Jwk; kid: string }> {
  const { privateKey } = await joseGenerateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
  const exported = await exportJWK(privateKey);
  const publicJwk = publicJwkOf(exported as Jwk);
  const kid = await thumbprint(publicJwk);
  return {
    privateJwk: { ...exported, kid, alg: 'EdDSA', use: 'sig' },
    publicJwk: { ...publicJwk, kid, alg: 'EdDSA', use: 'sig' },
    kid,
  };
}

/** Strips the private part of an Ed25519 JWK. */
export function publicJwkOf(jwk: Jwk): Jwk {
  const { kty, crv, x, kid, alg, use } = jwk;
  const out: Jwk = { kty, crv, x };
  if (kid !== undefined) out.kid = kid;
  if (alg !== undefined) out.alg = alg;
  if (use !== undefined) out.use = use;
  return out;
}

/** RFC 7638 SHA-256 thumbprint, base64url. */
export async function thumbprint(jwk: Jwk): Promise<string> {
  return calculateJwkThumbprint({ kty: jwk.kty, crv: jwk.crv, x: jwk.x } as JWK, 'sha256');
}

export function isEd25519(jwk: unknown): jwk is Jwk {
  const k = jwk as Jwk | null;
  return !!k && k.kty === 'OKP' && k.crv === 'Ed25519' && typeof k.x === 'string';
}

/** Finds a key by `kid` in a JWK set; keys without a `kid` match on their thumbprint. */
export async function findKey(set: JwkSet | null | undefined, kid: string): Promise<Jwk | null> {
  if (!set || !Array.isArray(set.keys)) return null;
  for (const key of set.keys) {
    if (!isEd25519(key)) continue;
    const id = typeof key.kid === 'string' ? key.kid : await thumbprint(key);
    if (id === kid) return publicJwkOf(key);
  }
  return null;
}

const keyCache = new Map<string, CryptoKeyLike>();

/** Imports an Ed25519 JWK (public or private) for jose, with a small cache. */
export async function importKey(jwk: Jwk): Promise<CryptoKeyLike> {
  if (!isEd25519(jwk)) {
    throw new AvowError('unknown_key', 'key must be an Ed25519 JWK ({"kty": "OKP", "crv": "Ed25519", "x": ...})');
  }
  const material = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, ...(jwk.d ? { d: jwk.d } : {}) } as JWK;
  const cacheKey = JSON.stringify(material);
  let key = keyCache.get(cacheKey);
  if (!key) {
    key = await importJWK(material, 'EdDSA');
    if (keyCache.size > 256) keyCache.clear();
    keyCache.set(cacheKey, key);
  }
  return key;
}
