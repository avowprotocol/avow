/** Privacy-friendly website analytics: daily counts only, no cookies, no raw IPs, nothing per person kept on disk. */
import { createHash, randomBytes } from 'node:crypto';

export interface Hit { path: string; referrer: string | null; lang: string | null; country: string | null }

const header = (h: Record<string, unknown>, name: string): string => {
  const v = h[name];
  return typeof v === 'string' ? v : Array.isArray(v) && typeof v[0] === 'string' ? v[0] : '';
};

/** True when the browser asks not to be tracked (Do Not Track or Global Privacy Control). */
export function optedOut(headers: Record<string, unknown>): boolean {
  return header(headers, 'dnt').trim() === '1' || header(headers, 'sec-gpc').trim() === '1';
}

const bareHost = (h: string) => h.toLowerCase().replace(/^www\./, '').replace(/:\d+$/, '');

/**
 * Validates a hit body. Keeps the path without its query string or fragment (they can carry tokens),
 * only the referrer's host name (dropped when it is one of our own hosts), and a 2-letter language.
 */
export function parseHit(body: unknown, headers: Record<string, unknown>, ownHosts: string[]): Hit | null {
  let b = body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch { return null; } } // navigator.sendBeacon sends text/plain
  if (!b || typeof b !== 'object') return null;
  const { path, ref, lang } = b as { path?: unknown; ref?: unknown; lang?: unknown };
  if (typeof path !== 'string' || !path.startsWith('/') || path.length > 200) return null;
  const clean = path.split(/[?#]/)[0]!;
  if (!/^\/[\w\-./~%@:+]*$/.test(clean)) return null;

  let referrer: string | null = null;
  if (typeof ref === 'string' && ref && ref.length <= 2000) {
    try {
      const u = new URL(ref);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        const h = bareHost(u.hostname);
        const own = ownHosts.map(bareHost);
        if (h && !own.includes(h) && /^[a-z0-9.-]+$/.test(h)) referrer = h.slice(0, 100);
      }
    } catch { /* not a URL: ignore */ }
  }

  const rawLang = (typeof lang === 'string' && lang ? lang : header(headers, 'accept-language')).trim().slice(0, 2).toLowerCase();
  const country = (header(headers, 'cf-ipcountry') || header(headers, 'x-country')).trim().toUpperCase();
  return {
    path: clean,
    referrer,
    lang: /^[a-z]{2}$/.test(rawLang) ? rawLang : null,
    country: /^[A-Z]{2}$/.test(country) && country !== 'XX' ? country : null, // XX / T1: unknown or Tor
  };
}

/**
 * Counts unique visitors per UTC day without storing anything about them: a hash of (ip + user agent) with a
 * random secret that is replaced at midnight, kept only in memory. After midnight yesterday's hashes cannot be
 * recomputed by anyone, including the registry operator.
 */
export function visitorCounter() {
  let day = '';
  let secret = Buffer.alloc(0);
  let seen = new Set<string>();
  return (ip: string, userAgent: string, today: string): boolean => {
    if (today !== day) { day = today; secret = randomBytes(32); seen = new Set(); }
    const id = createHash('sha256').update(secret).update(`${ip}\n${userAgent}`).digest('base64url').slice(0, 22);
    if (seen.has(id)) return false;
    if (seen.size < 1_000_000) seen.add(id);
    return true;
  };
}
