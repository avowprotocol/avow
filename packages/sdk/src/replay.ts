/**
 * Storage for replay and duplicate detection (§5.1, §7). Back it with Redis
 * (`SET key value NX EXAT exp`) or a database unique index in production.
 */
export interface ReplayStore {
  /**
   * Atomically stores `key = value` until `exp` (Unix seconds). When the key is
   * already stored and not expired, returns the stored value and changes
   * nothing; otherwise stores it and returns null.
   */
  putIfAbsent(key: string, value: string, exp: number, now: number): Promise<string | null>;
}

/** In-memory ReplayStore for one process: remembers envelope jti and intent iss+ref until exp. */
export function memoryReplayStore(): ReplayStore & { size(): number } {
  const entries = new Map<string, { value: string; exp: number }>();
  let lastSweep = 0;
  const sweep = (now: number) => {
    if (now - lastSweep < 60 && entries.size < 10_000) return;
    lastSweep = now;
    for (const [k, e] of entries) if (e.exp <= now) entries.delete(k);
  };
  return {
    async putIfAbsent(key, value, exp, now) {
      sweep(now);
      const existing = entries.get(key);
      if (existing && existing.exp > now) return existing.value;
      if (exp <= now) {
        if (existing) entries.delete(key);
        return null;
      }
      entries.set(key, { value, exp });
      return null;
    },
    size: () => entries.size,
  };
}

export const replayKeys = {
  // Length-prefix iss so colons inside Avow IDs, jti or ref cannot collide.
  envelope: (iss: string, jti: string) => `avow:env:${iss.length}:${iss}:${jti}`,
  intent: (iss: string, ref: string) => `avow:intent:${iss.length}:${iss}:${ref}`,
};
