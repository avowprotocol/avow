import { parseAvowId, type CardPayload } from '@avowprotocol/sdk';
import type { CardRecord, Store } from './store.js';

/**
 * The open status lookup (roadmap Phase 2, "a trust record for everyone"): anyone can ask about a phone number,
 * a message sender, a domain, a tool server URL or an Avow ID, and always gets an answer, even "we know nothing".
 * This file turns the question into one normalised value and finds the registered cards that match it.
 * Nothing here stores or logs the value asked about.
 */
export type StatusQueryType = 'number' | 'sender' | 'domain' | 'url' | 'id';
export interface StatusQuery { type: StatusQueryType; value: string }

export const STATUS_QUERY_TYPES: readonly StatusQueryType[] = ['number', 'sender', 'domain', 'url', 'id'];
const MAX_AGENTS = 5;
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/** "+91 98765-43210", "0091 98765 43210" → "+919876543210"; null when it is not an international number. */
export function normaliseNumber(v: string): string | null {
  let n = v.trim().replace(/[\s().-]/g, '');
  if (n.startsWith('00')) n = `+${n.slice(2)}`;
  return /^\+[1-9]\d{6,14}$/.test(n) ? n : null;
}

/** "Sharyx.COM", "https://sharyx.com/x", "sharyx.com." → "sharyx.com". */
export function normaliseDomain(v: string): string | null {
  let d = v.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(d)) { try { d = new URL(d).hostname; } catch { return null; } }
  d = d.split(/[/?#]/)[0]!.replace(/:\d+$/, '').replace(/\.$/, '');
  return HOST.test(d) ? d : null;
}

/** An http(s) URL → its origin ("https://tools.example.com"); other schemes are refused. */
export function normaliseUrl(v: string): string | null {
  try {
    const u = new URL(v.trim());
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin.toLowerCase() : null;
  } catch { return null; }
}

/** An SMS / WhatsApp sender: a number (→ E.164) or an alphanumeric sender ID like "SHARYX" or "VM-SHARYX". */
export function normaliseSender(v: string): { kind: 'number' | 'id'; value: string } | null {
  const n = normaliseNumber(v);
  if (n) return { kind: 'number', value: n };
  const id = v.trim().toUpperCase().replace(/\s+/g, '');
  return /^[A-Z0-9][A-Z0-9-]{1,14}$/.test(id) && /[A-Z]/.test(id) ? { kind: 'id', value: id } : null;
}

/** Reads exactly one of number / sender / domain / url / id. Returns an error text for a bad question. */
export function parseStatusQuery(input: Record<string, unknown>): StatusQuery | { error: string } {
  const given = STATUS_QUERY_TYPES.filter((k) => typeof input[k] === 'string' && (input[k] as string).trim() !== '');
  if (given.length !== 1) return { error: 'ask about exactly one of: number, sender, domain, url, id' };
  const type = given[0]!;
  const raw = String(input[type]).slice(0, 300);
  switch (type) {
    case 'number': { const v = normaliseNumber(raw); return v ? { type, value: v } : { error: 'number: use the international form with the country code, e.g. +919876543210' }; }
    case 'sender': { const v = normaliseSender(raw); return v ? { type, value: v.value } : { error: 'sender: a phone number with country code, or a sender ID of 2 to 15 letters and digits' }; }
    case 'domain': { const v = normaliseDomain(raw); return v ? { type, value: v } : { error: 'domain: a host name such as example.com' }; }
    case 'url': { const v = normaliseUrl(raw); return v ? { type, value: v } : { error: 'url: an http or https address' }; }
    case 'id': return parseAvowId(raw.trim()) ? { type, value: raw.trim() } : { error: 'id: an Avow ID such as avow:example.com:agent:name' };
  }
}

const hostOf = (u: unknown): string | null => { try { return typeof u === 'string' ? new URL(u).hostname.toLowerCase() : null; } catch { return null; } };
const originOf = (u: unknown): string | null => { try { return typeof u === 'string' ? new URL(u).origin.toLowerCase() : null; } catch { return null; } };
const endpointsOf = (p: CardPayload): string[] => (p.channels ?? []).flatMap((c) => (Array.isArray(c.endpoints) ? c.endpoints : []));
const toolServersOf = (p: CardPayload): string[] => (p.tools ?? []).map((t) => t.server).filter((s): s is string => typeof s === 'string');
/** Sender IDs a card lists on its messaging channels (`sender_ids`, `senders` or `sender_id`), upper case. */
const senderIdsOf = (p: CardPayload): string[] => (p.channels ?? []).flatMap((c) => {
  const v = (c as Record<string, unknown>).sender_ids ?? (c as Record<string, unknown>).senders ?? (c as Record<string, unknown>).sender_id;
  return (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === 'string').map((x) => x.toUpperCase().replace(/\s+/g, ''));
});
/** "VM-SHARYX" and "SHARYX" are the same sender: Indian operators add a 2-letter route prefix. */
const sameSender = (a: string, b: string) => a === b || a.replace(/^[A-Z]{2}-/, '') === b.replace(/^[A-Z]{2}-/, '');

/** Registered cards that match the question, at most five, newest first. */
export async function matchCards(store: Store, q: StatusQuery): Promise<CardRecord[]> {
  const out = new Map<string, CardRecord>();
  const add = (cs: CardRecord[]) => { for (const c of cs) if (out.size < MAX_AGENTS && !out.has(c.id)) out.set(c.id, c); };
  switch (q.type) {
    case 'id': { const c = await store.getCard(q.value); if (c) add([c]); break; }
    case 'number': add(await store.findCards({ number: q.value, limit: MAX_AGENTS })); break;
    case 'sender':
      if (q.value.startsWith('+')) add(await store.findCards({ number: q.value, limit: MAX_AGENTS }));
      else add((await store.searchCards(q.value.replace(/^[A-Z]{2}-/, ''), 50)).filter((c) => senderIdsOf(c.payload as CardPayload).some((s) => sameSender(s, q.value))));
      break;
    case 'domain':
      add(await store.findCards({ domain: q.value, limit: MAX_AGENTS }));
      add((await store.searchCards(q.value, 50)).filter((c) => {
        const p = c.payload as CardPayload;
        return [...endpointsOf(p), ...toolServersOf(p)].some((u) => hostOf(u) === q.value);
      }));
      break;
    case 'url': {
      const host = hostOf(q.value);
      if (host) add((await store.searchCards(host, 50)).filter((c) => {
        const p = c.payload as CardPayload;
        return [...endpointsOf(p), ...toolServersOf(p)].some((u) => originOf(u) === q.value);
      }));
      break;
    }
  }
  return [...out.values()];
}
