import { checkAction, intentIssuer, type CheckActionInput, type CheckActionResult } from './check.js';
import { wellKnownCardResolver, type CardResolver } from './resolvers.js';

export const HEADER = {
  envelope: 'Avow-Envelope',
  intent: 'Avow-Intent',
  grant: 'Avow-Grant',
  receipt: 'Avow-Receipt',
} as const;

/** Builds the HTTP headers of §9.1. Grants are listed leaf first, separated by commas. */
export function avowHeaders(input: { envelope: string; intent?: string; grants?: string[] }): Record<string, string> {
  const out: Record<string, string> = { [HEADER.envelope]: input.envelope };
  if (input.intent) out[HEADER.intent] = input.intent;
  if (input.grants && input.grants.length) out[HEADER.grant] = input.grants.join(',');
  return out;
}

/** Fetch `Headers`, a Node/Express headers object, or a plain record. */
export type HeadersLike =
  | { get(name: string): string | null }
  | Record<string, string | string[] | undefined>;

function getHeader(headers: HeadersLike, name: string): string | undefined {
  if (typeof (headers as { get?: unknown }).get === 'function') {
    return (headers as { get(name: string): string | null }).get(name) ?? undefined;
  }
  const record = headers as Record<string, string | string[] | undefined>;
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() !== lower || value === undefined) continue;
    return Array.isArray(value) ? value.join(',') : value;
  }
  return undefined;
}

/** Reads Avow-Envelope, Avow-Intent and Avow-Grant (comma-separated chain) from request headers. */
export function readAvowHeaders(headers: HeadersLike): { envelope?: string; intent?: string; grants: string[] } {
  const envelope = getHeader(headers, HEADER.envelope)?.trim();
  const intent = getHeader(headers, HEADER.intent)?.trim();
  const grants = (getHeader(headers, HEADER.grant) ?? '')
    .split(',')
    .map((g) => g.trim())
    .filter(Boolean);
  return { ...(envelope ? { envelope } : {}), ...(intent ? { intent } : {}), grants };
}

export interface VerifyHttpRequestInput extends Omit<CheckActionInput, 'envelope' | 'intent' | 'grants' | 'card'> {
  headers: HeadersLike;
  /** The agent's card JWS, when you already have it. */
  card?: string;
  /** Looks up the card by the intent issuer. Defaults to the issuer's /.well-known/avow/agents/<name>.jwt. */
  resolveCard?: CardResolver;
}

/**
 * Framework-neutral check of an incoming HTTP request (§9.1). Pass the raw
 * body bytes exactly as received. Respond with `result.status` when not ok.
 */
export async function verifyHttpRequest(input: VerifyHttpRequestInput): Promise<CheckActionResult> {
  const { headers, card, resolveCard, ...rest } = input;
  const { envelope, intent, grants } = readAvowHeaders(headers);
  const missing = [!envelope && HEADER.envelope, !intent && HEADER.intent, grants.length === 0 && HEADER.grant].filter(Boolean);
  if (missing.length) {
    return { ok: false, status: 401, code: 'missing_header', reason: `missing header${missing.length > 1 ? 's' : ''}: ${missing.join(', ')}` };
  }
  let cardJws = card;
  if (!cardJws) {
    const agentId = intentIssuer(intent!);
    if (!agentId) return { ok: false, status: 401, code: 'malformed', reason: 'Avow-Intent is not a readable JWS' };
    try {
      cardJws = (await (resolveCard ?? wellKnownCardResolver())(agentId)) ?? undefined;
    } catch (err) {
      return { ok: false, status: 401, code: 'key_fetch_failed', reason: (err as Error).message };
    }
    if (!cardJws) return { ok: false, status: 401, code: 'unknown_key', reason: `no Agent Card found for ${agentId}` };
  }
  return checkAction({ ...rest, envelope: envelope!, intent: intent!, grants, card: cardJws });
}
