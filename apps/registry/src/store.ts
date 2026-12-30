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
  createdAt?: number;    // unix seconds, first registration
  /** L0 only: RFC 7638 thumbprint of the operator key that registered the card. Only that key may update it. */
  ownerKey?: string | null;
}

export interface IntentRecord {
  code: string;          // 6 digits, unique while valid
  jti: string;
  iss: string;
  jws: string;
  payload: Record<string, any>;  // counterparty value already replaced by a hash
  expiresAt: number;
  createdAt: number;
  /** How many times the code was looked up, and reported (counts only). */
  lookups?: number;
  reports?: number;
}

export interface RevocationRecord { jti: string; iss: string; at: number; reason: string | null }
export interface LogHeadRecord { log: string; seq: number; hash: string; at: number }
export interface ReportRecord { target: string; reason: string; detail: string | null; at: number; ipHash: string }

export interface PortalUser { id: string; email: string; createdAt: number; lastLoginAt: number | null }
export interface PortalOtpRecord { email: string; codeHash: string; attempts: number; expiresAt: number; createdAt: number }
export interface PortalSessionRecord { tokenHash: string; userId: string; expiresAt: number; createdAt: number }
export type PortalKeyStatus = 'active' | 'rotated' | 'revoked';
export interface PortalKeyRecord {
  kid: string;
  userId: string;
  label: string;
  publicJwk: Record<string, unknown>;
  status: PortalKeyStatus;
  replacedByKid: string | null;
  revokedReason: string | null;
  createdAt: number;
  updatedAt: number;
}

/** One row of the daily usage aggregates: never anything about a single person. */
export interface StatRow { day: string; metric: string; key: string; count: number }

/** What the owner dashboard shows besides the daily aggregates. No reporter data, no numbers, no IPs. */
export interface AdminOverview {
  cardsByLevel: Record<Level, number>;
  cardsTotal: number;
  cardsRevoked: number;
  activeIntents: number;
  reportsTotal: number;
  topDomains: { key: string; count: number }[];
  newestCards: { id: string; name: string | null; operator: string; level: Level; revoked: boolean; created: number }[];
  newestReports: { reason: string; target: string; created: number }[];
}

/** "YYYY-MM-DD" (UTC) for a unix time in seconds. */
export const utcDay = (unixSeconds: number): string => new Date(unixSeconds * 1000).toISOString().slice(0, 10);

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
  /** An agent's intents, newest first; `before` is an exclusive created_at cursor. */
  listIntents(iss: string, limit: number, before?: number): Promise<IntentRecord[]>;
  /** Adds 1 to an intent's lookup or report counter. */
  countIntent(jti: string, field: 'lookups' | 'reports'): Promise<void>;

  revoke(r: RevocationRecord): Promise<void>;
  /** A revocation counts only for the domain that published it: `iss` is `avow:<domain>`. */
  isRevoked(jti: string, iss: string): Promise<RevocationRecord | null>;

  putLogHead(h: LogHeadRecord): Promise<{ ok: boolean; reason?: string }>;
  getLogHead(log: string): Promise<LogHeadRecord | null>;

  addReport(r: ReportRecord): Promise<void>;
  countReports(target: string): Promise<number>;

  /** Adds 1 to the daily aggregate (day, metric, key). Callers must not let a failure here break a request. */
  bump(metric: string, key: string, day: string): Promise<void>;
  /** Aggregate rows from `fromDay` (inclusive, "YYYY-MM-DD"). */
  stats(fromDay: string): Promise<StatRow[]>;
  adminOverview(now: number, limit?: number): Promise<AdminOverview>;

  upsertPortalUser(id: string, email: string, now: number): Promise<PortalUser>;
  getPortalUser(id: string): Promise<PortalUser | null>;
  putPortalOtp(otp: PortalOtpRecord): Promise<void>;
  getPortalOtp(email: string): Promise<PortalOtpRecord | null>;
  incrementPortalOtpAttempts(email: string): Promise<number>;
  deletePortalOtp(email: string): Promise<void>;
  putPortalSession(session: PortalSessionRecord): Promise<void>;
  getPortalSession(tokenHash: string, now: number): Promise<{ session: PortalSessionRecord; user: PortalUser } | null>;
  deletePortalSession(tokenHash: string): Promise<void>;
  purgePortalExpired(now: number): Promise<void>;

  listPortalKeys(userId: string): Promise<PortalKeyRecord[]>;
  getPortalKey(userId: string, kid: string): Promise<PortalKeyRecord | null>;
  createPortalKey(key: PortalKeyRecord): Promise<void>;
  updatePortalKeyStatus(
    userId: string,
    kid: string,
    patch: { status: PortalKeyStatus; replacedByKid?: string | null; revokedReason?: string | null; updatedAt: number },
  ): Promise<boolean>;
}

export function memoryStore(): Store {
  const cards = new Map<string, CardRecord>();
  const intents = new Map<string, IntentRecord>(); // by code
  const byJti = new Map<string, IntentRecord>();
  const revoked = new Map<string, RevocationRecord>();
  const heads = new Map<string, LogHeadRecord>();
  const reports: ReportRecord[] = [];
  const stats = new Map<string, StatRow>();
  const portalUsers = new Map<string, PortalUser>(); // by id
  const portalUserByEmail = new Map<string, string>(); // email -> id
  const portalOtps = new Map<string, PortalOtpRecord>(); // by email
  const portalSessions = new Map<string, PortalSessionRecord>(); // by tokenHash
  const portalKeys = new Map<string, PortalKeyRecord>(); // `${userId}|${kid}`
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
      for (const [code, i] of intents) if (i.expiresAt < before) intents.delete(code);
      for (const [jti, i] of byJti) if (i.expiresAt < before) { byJti.delete(jti); n++; }
      return n;
    },
    async listIntents(iss, limit, before) {
      return [...byJti.values()].filter((i) => i.iss === iss && (before === undefined || i.createdAt < before))
        .sort((a, b) => b.createdAt - a.createdAt).slice(0, limit).map((i) => ({ ...i, lookups: i.lookups ?? 0, reports: i.reports ?? 0 }));
    },
    async countIntent(jti, field) { const i = byJti.get(jti); if (i) i[field] = (i[field] ?? 0) + 1; },
    async revoke(r) { const k = `${r.iss}|${r.jti}`; if (!revoked.has(k)) revoked.set(k, r); },
    async isRevoked(jti, iss) { return revoked.get(`${iss}|${jti}`) ?? null; },
    async putLogHead(h) {
      const cur = heads.get(h.log);
      if (cur && h.seq <= cur.seq) return { ok: false, reason: `log head must move forward (current seq ${cur.seq})` };
      heads.set(h.log, h); return { ok: true };
    },
    async getLogHead(log) { return heads.get(log) ?? null; },
    async addReport(r) { reports.push(r); },
    async countReports(target) { return reports.filter((r) => r.target === target).length; },
    async bump(metric, key, day) {
      const k = `${day}|${metric}|${key}`;
      const row = stats.get(k);
      if (row) row.count++; else stats.set(k, { day, metric, key, count: 1 });
    },
    async stats(fromDay) { return [...stats.values()].filter((r) => r.day >= fromDay).map((r) => ({ ...r })); },
    async adminOverview(now, limit = 20) {
      const all = [...cards.values()];
      const cardsByLevel: Record<Level, number> = { L0: 0, L1: 0, L2: 0, L3: 0 };
      const domains = new Map<string, number>();
      for (const c of all) { cardsByLevel[c.level]++; domains.set(c.domain, (domains.get(c.domain) ?? 0) + 1); }
      const created = (c: CardRecord) => c.createdAt ?? c.updatedAt;
      return {
        cardsByLevel, cardsTotal: all.length, cardsRevoked: all.filter((c) => c.revoked).length,
        activeIntents: [...intents.values()].filter((i) => i.expiresAt > now).length,
        reportsTotal: reports.length,
        topDomains: [...domains].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)).slice(0, limit),
        newestCards: all.sort((a, b) => created(b) - created(a)).slice(0, limit)
          .map((c) => ({ id: c.id, name: c.payload?.name ?? null, operator: c.domain, level: c.level, revoked: c.revoked, created: created(c) })),
        newestReports: [...reports].sort((a, b) => b.at - a.at).slice(0, limit).map((r) => ({ reason: r.reason, target: r.target, created: r.at })),
      };
    },
    async upsertPortalUser(id, email, now) {
      const existingId = portalUserByEmail.get(email);
      if (existingId) {
        const u = portalUsers.get(existingId)!;
        u.lastLoginAt = now;
        return { ...u };
      }
      const u: PortalUser = { id, email, createdAt: now, lastLoginAt: now };
      portalUsers.set(id, u);
      portalUserByEmail.set(email, id);
      return { ...u };
    },
    async getPortalUser(id) {
      const u = portalUsers.get(id);
      return u ? { ...u } : null;
    },
    async putPortalOtp(otp) { portalOtps.set(otp.email, { ...otp }); },
    async getPortalOtp(email) {
      const o = portalOtps.get(email);
      return o ? { ...o } : null;
    },
    async incrementPortalOtpAttempts(email) {
      const o = portalOtps.get(email);
      if (!o) return 0;
      o.attempts += 1;
      return o.attempts;
    },
    async deletePortalOtp(email) { portalOtps.delete(email); },
    async putPortalSession(session) { portalSessions.set(session.tokenHash, { ...session }); },
    async getPortalSession(tokenHash, now) {
      const s = portalSessions.get(tokenHash);
      if (!s || s.expiresAt <= now) return null;
      const u = portalUsers.get(s.userId);
      if (!u) return null;
      return { session: { ...s }, user: { ...u } };
    },
    async deletePortalSession(tokenHash) { portalSessions.delete(tokenHash); },
    async purgePortalExpired(now) {
      for (const [k, v] of portalOtps) if (v.expiresAt <= now) portalOtps.delete(k);
      for (const [k, v] of portalSessions) if (v.expiresAt <= now) portalSessions.delete(k);
    },
    async listPortalKeys(userId) {
      return [...portalKeys.values()]
        .filter((k) => k.userId === userId)
        .sort((a, b) => b.createdAt - a.createdAt)
        .map((k) => ({ ...k }));
    },
    async getPortalKey(userId, kid) {
      const k = portalKeys.get(`${userId}|${kid}`);
      return k ? { ...k } : null;
    },
    async createPortalKey(key) {
      portalKeys.set(`${key.userId}|${key.kid}`, { ...key });
    },
    async updatePortalKeyStatus(userId, kid, patch) {
      const k = portalKeys.get(`${userId}|${kid}`);
      if (!k) return false;
      k.status = patch.status;
      if (patch.replacedByKid !== undefined) k.replacedByKid = patch.replacedByKid;
      if (patch.revokedReason !== undefined) k.revokedReason = patch.revokedReason;
      k.updatedAt = patch.updatedAt;
      return true;
    },
  };
}
