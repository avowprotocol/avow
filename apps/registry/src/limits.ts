/** A small fixed-window rate limiter, per key (IP or issuer). Enough for one registry node; use a shared store for several. */
export function rateLimiter(max: number, windowSeconds: number) {
  const hits = new Map<string, { n: number; until: number }>();
  return (key: string, now = Date.now() / 1000): boolean => {
    const h = hits.get(key);
    if (!h || h.until <= now) { hits.set(key, { n: 1, until: now + windowSeconds }); return true; }
    if (h.n >= max) return false;
    h.n++;
    if (hits.size > 50_000) for (const [k, v] of hits) if (v.until <= now) hits.delete(k);
    return true;
  };
}
