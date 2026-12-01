import { base64url, utf8 } from './encoding.js';

export const HASH_PATTERN = /^sha256:[A-Za-z0-9_-]{43}$/;

/**
 * Avow hash (§3.3): `sha256:<base64url>`. Strings are hashed as UTF-8, so the
 * hash of a JWS is the hash of its compact serialization.
 */
export async function hash(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? utf8(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>);
  return `sha256:${base64url(new Uint8Array(digest))}`;
}

export function isHash(value: unknown): value is string {
  return typeof value === 'string' && HASH_PATTERN.test(value);
}

/** Accepts either an Avow hash or a JWS/string, returning the hash. */
export async function hashRef(value: string): Promise<string> {
  return isHash(value) ? value : hash(value);
}
