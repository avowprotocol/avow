/** Everything the registry keeps. One interface; memory for development and tests, Postgres in production. */

export type Level = 'L0' | 'L1' | 'L2' | 'L3';

export interface CardRecord {
  id: string;            // the agent's Avow ID (card `sub`)
  domain: string;        // operator domain
  jws: string;           // the signed card
  payload: Record<string, any>;
  level: Level;
  numbers: string[];     // phone / WhatsApp numbers listed in the card, E.164
  revoked: boolean;
  updatedAt: number;     // unix seconds
}

export interface IntentRecord {
  code: string;          // 6 digits, unique while valid
  jti: string;
  iss: string;
  jws: string;
  payload: Record<string, any>;  // counterparty value already replaced by a hash
  expiresAt: number;
  createdAt: number;
}

export interface RevocationRecord { jti: string; iss: string; at: number; reason: string | null }
export interface LogHeadRecord { log: string; seq: number; hash: string; at: number }
export interface ReportRecord { target: string; reason: string; detail: string | null; at: number; ipHash: string }

export interface Store {
  putCard(card: CardRecord): Promise<void>;
  getCard(id: string): Promise<CardRecord | null>;
  findCards(q: { domain?: string; number?: string; limit: number }): Promise<CardRecord[]>;
  setCardRevoked(id: string, revoked: boolean): Promise<void>;

  /** Stores the intent under a fresh code; returns false if the code is already taken (caller retries). */
  putIntent(intent: IntentRecord): Promise<boolean>;
  getIntentByCode(code: string, now: number): Promise<IntentRecord | null>;
  getIntentByJti(jti: string): Promise<IntentRecord | null>;
  purgeIntents(before: number): Promise<number>;

  revoke(r: RevocationRecord): Promise<void>;
  isRevoked(jti: string): Promise<RevocationRecord | null>;

  putLogHead(h: LogHeadRecord): Promise<{ ok: boolean; reason?: string }>;
  getLogHead(log: string): Promise<LogHeadRecord | null>;

  addReport(r: ReportRecord): Promise<void>;
  countReports(target: string): Promise<number>;
}

export function memoryStore(): Store {
  const cards = new Map<string, CardRecord>();
  const intents = new Map<string, IntentRecord>(); // by code
  const byJti = new Map<string, IntentRecord>();
  const revoked = new Map<string, RevocationRecord>();
  const heads = new Map<string, LogHeadRecord>();
  const reports: ReportRecord[] = [];
  return {
    async putCard(c) { cards.set(c.id, c); },
    async getCard(id) { return cards.get(id) ?? null; },
    async findCards({ domain, number, limit }) {
      return [...cards.values()].filter((c) => (!domain || c.domain === domain) && (!number || c.numbers.includes(number))).slice(0, limit);
    },
    async setCardRevoked(id, r) { const c = cards.get(id); if (c) c.revoked = r; },
    async putIntent(i) {
      const old = intents.get(i.code);
      if (old && old.expiresAt > i.createdAt) return false;
      intents.set(i.code, i); byJti.set(i.jti, i); return true;
    },
    async getIntentByCode(code, now) { const i = intents.get(code); return i && i.expiresAt + 90 * 86400 > now ? i : null; },
    async getIntentByJti(jti) { return byJti.get(jti) ?? null; },
    async purgeIntents(before) {
      let n = 0;
      for (const [code, i] of intents) if (i.expiresAt < before) { intents.delete(code); byJti.delete(i.jti); n++; }
      return n;
    },
    async revoke(r) { revoked.set(r.jti, r); },
    async isRevoked(jti) { return revoked.get(jti) ?? null; },
    async putLogHead(h) {
      const cur = heads.get(h.log);
      if (cur && h.seq <= cur.seq) return { ok: false, reason: `log head must move forward (current seq ${cur.seq})` };
      heads.set(h.log, h); return { ok: true };
    },
    async getLogHead(log) { return heads.get(log) ?? null; },
    async addReport(r) { reports.push(r); },
    async countReports(target) { return reports.filter((r) => r.target === target).length; },
  };
}
