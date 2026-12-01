import { ALL_TYPS, type AvowTyp } from './constants.js';
import { fromBase64url, fromUtf8 } from './encoding.js';
import { AvowError } from './errors.js';
import type { AnyPayload, ProtectedHeader } from './types.js';

function parseJsonPart(part: string, what: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(fromUtf8(fromBase64url(part)));
  } catch {
    throw new AvowError('malformed', `the JWS ${what} is not base64url-encoded JSON`);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AvowError('malformed', `the JWS ${what} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Decodes a compact JWS WITHOUT verifying it. Use for display and debugging
 * only; use `verify` before trusting anything inside.
 */
export function decode<P = AnyPayload>(jws: string): { header: ProtectedHeader; payload: P } {
  if (typeof jws !== 'string') throw new AvowError('malformed', 'expected a compact JWS string');
  const parts = jws.trim().split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new AvowError('malformed', 'not a compact JWS: expected three base64url parts separated by "."');
  }
  return {
    header: parseJsonPart(parts[0]!, 'header') as ProtectedHeader,
    payload: parseJsonPart(parts[1]!, 'payload') as P,
  };
}

export function isAvowTyp(typ: unknown): typ is AvowTyp {
  return (ALL_TYPS as readonly unknown[]).includes(typ);
}
