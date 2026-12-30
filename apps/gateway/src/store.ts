/** Gateway storage (design §11). Holds no call content and no full phone numbers: people are salted hashes. */

export type CallStatus = 'placed' | 'denied' | 'answered' | 'not_answered' | 'ended';

export interface CallRecord {
  id: string;
  agent: string;
  callRef: string;
  status: CallStatus;
  intentHash: string | null;
  code: string | null;
  /** Salted hash of the person's number (never the number). */
  personHash: string;
  /** The answer given to POST /v1/calls, returned again for the same call_ref (idempotency). */
  answer: Record<string, unknown>;
  createdAt: number;
  endedAt?: number | null;
}

export type ActionStatus = 'allowed' | 'done' | 'failed';

export interface ActionRecord {
  id: string;
  callId: string;
  agent: string;
  /** The scope checked, e.g. "message.send:whatsapp". */
  action: string;
  status: ActionStatus;
  createdAt: number;
}

export type MessageStatus = 'allowed' | 'denied' | 'sent' | 'delivered' | 'failed';

/** One message the platform asked about (messaging design §4). No text, no number, no address: only hashes. */
export interface MessageRecord {
  id: string;
  agent: string;
  messageRef: string;
  channel: string;
  status: MessageStatus;
  intentHash: string | null;
  code: string | null;
  /** Salted hash of the number or address. */
  personHash: string;
  bodyHash: string | null;
  /** The answer to POST /v1/messages without the email headers (they hold the address); repeats rebuild them. */
  answer: Record<string, unknown>;
  /** Values that make the signed intent and envelope reproducible for repeats: iat, exp, jti, env_jti, env_nonce. */
  sign: { iat: number; exp: number; jti: string; env_jti: string; env_nonce: string } | null;
  createdAt: number;
  closedAt?: number | null;
}

export interface ReceiptRow {
  log: string;
  seq: number;
  hash: string;
  jws: string;
  at: number;
}

export interface Store {
  getCall(id: string): Promise<CallRecord | null>;
  getCallByRef(agent: string, callRef: string): Promise<CallRecord | null>;
  /** False when (agent, callRef) already exists. */
  putCall(c: CallRecord): Promise<boolean>;
  updateCall(id: string, patch: Partial<Pick<CallRecord, 'status' | 'endedAt'>>): Promise<void>;

  putAction(a: ActionRecord): Promise<void>;
  getAction(id: string): Promise<ActionRecord | null>;
  updateAction(id: string, status: ActionStatus): Promise<void>;
  openActions(callId: string): Promise<ActionRecord[]>;

  getMessage(id: string): Promise<MessageRecord | null>;
  getMessageByRef(agent: string, messageRef: string): Promise<MessageRecord | null>;
  /** False when (agent, messageRef) already exists. */
  putMessage(m: MessageRecord): Promise<boolean>;
  updateMessage(id: string, patch: Partial<Pick<MessageRecord, 'status' | 'bodyHash' | 'closedAt'>>): Promise<void>;
  /** Allowed messages with no result whose intent expired before `before`. */
  staleMessages(before: number): Promise<MessageRecord[]>;

  /** Records a new contact (one allowed call) for the stateful limits of §6.3. */
  addContact(agent: string, personHash: string, at: number): Promise<void>;
  countContacts(agent: string, since: number): Promise<number>;
  personContacts(agent: string, personHash: string, since: number): Promise<number[]>;

  /** scope: an agent ID, or "*" for every agent of this gateway. */
  addOptout(personHash: string, scope: string, at: number): Promise<void>;
  isOptedOut(personHash: string, agent: string): Promise<boolean>;

  setStopped(agent: string, stopped: boolean, at: number): Promise<void>;
  isStopped(agent: string): Promise<boolean>;

  /**
   * Appends one receipt to a log. `make` gets the last row (or null) and returns the new one; calls for one log never
   * run at the same time, so seq and prev are always the true previous receipt.
   */
  appendReceipt(log: string, make: (last: ReceiptRow | null) => Promise<ReceiptRow>): Promise<ReceiptRow>;
  lastReceipt(log: string): Promise<ReceiptRow | null>;
  receipts(log: string, fromSeq: number, limit: number): Promise<ReceiptRow[]>;

  /** Deletes calls, messages, actions and contact history older than `callsBefore`, receipts older than `receiptsBefore`. */
  purge(callsBefore: number, receiptsBefore: number): Promise<void>;
  close?(): Promise<void>;
}

export function memoryStore(): Store {
  const calls = new Map<string, CallRecord>();
  const byRef = new Map<string, string>();
  const actions = new Map<string, ActionRecord>();
  const messages = new Map<string, MessageRecord>();
  const msgByRef = new Map<string, string>();
  const contacts: { agent: string; person: string; at: number }[] = [];
  const optouts = new Map<string, number>();
  const stopped = new Map<string, boolean>();
  const logs = new Map<string, ReceiptRow[]>();
  const locks = new Map<string, Promise<unknown>>();
  const refKey = (agent: string, ref: string) => `${agent}\u0000${ref}`;

  return {
    async getCall(id) { return calls.get(id) ?? null; },
    async getCallByRef(agent, ref) { const id = byRef.get(refKey(agent, ref)); return id ? calls.get(id) ?? null : null; },
    async putCall(c) {
      const k = refKey(c.agent, c.callRef);
      if (byRef.has(k)) return false;
      byRef.set(k, c.id);
      calls.set(c.id, structuredClone(c));
      return true;
    },
    async updateCall(id, patch) { const c = calls.get(id); if (c) Object.assign(c, patch); },
    async putAction(a) { actions.set(a.id, { ...a }); },
    async getAction(id) { const a = actions.get(id); return a ? { ...a } : null; },
    async updateAction(id, status) { const a = actions.get(id); if (a) a.status = status; },
    async openActions(callId) { return [...actions.values()].filter((a) => a.callId === callId && a.status === 'allowed').map((a) => ({ ...a })); },
    async getMessage(id) { const m = messages.get(id); return m ? structuredClone(m) : null; },
    async getMessageByRef(agent, ref) { const id = msgByRef.get(refKey(agent, ref)); const m = id ? messages.get(id) : undefined; return m ? structuredClone(m) : null; },
    async putMessage(m) {
      const k = refKey(m.agent, m.messageRef);
      if (msgByRef.has(k)) return false;
      msgByRef.set(k, m.id);
      messages.set(m.id, structuredClone(m));
      return true;
    },
    async updateMessage(id, patch) { const m = messages.get(id); if (m) Object.assign(m, patch); },
    async staleMessages(before) { return [...messages.values()].filter((m) => m.status === 'allowed' && (m.sign?.exp ?? m.createdAt) < before).map((m) => structuredClone(m)); },
    async addContact(agent, person, at) { contacts.push({ agent, person, at }); },
    async countContacts(agent, since) { return contacts.filter((c) => c.agent === agent && c.at > since).length; },
    async personContacts(agent, person, since) { return contacts.filter((c) => c.agent === agent && c.person === person && c.at > since).map((c) => c.at); },
    async addOptout(person, scope, at) { optouts.set(`${person}|${scope}`, at); },
    async isOptedOut(person, agent) { return optouts.has(`${person}|${agent}`) || optouts.has(`${person}|*`); },
    async setStopped(agent, s) { stopped.set(agent, s); },
    async isStopped(agent) { return stopped.get(agent) === true; },
    async appendReceipt(log, make) {
      const before = locks.get(log) ?? Promise.resolve();
      const run = before.catch(() => undefined).then(async () => {
        const rows = logs.get(log) ?? [];
        const row = await make(rows[rows.length - 1] ?? null);
        rows.push(row);
        logs.set(log, rows);
        return row;
      });
      locks.set(log, run);
      return run;
    },
    async lastReceipt(log) { const rows = logs.get(log) ?? []; return rows[rows.length - 1] ?? null; },
    async receipts(log, fromSeq, limit) { return (logs.get(log) ?? []).filter((r) => r.seq >= fromSeq).slice(0, limit); },
    async purge(callsBefore, receiptsBefore) {
      for (const [id, c] of calls) if (c.createdAt < callsBefore) { calls.delete(id); byRef.delete(refKey(c.agent, c.callRef)); }
      for (const [id, a] of actions) if (a.createdAt < callsBefore) actions.delete(id);
      for (const [id, m] of messages) if (m.createdAt < callsBefore) { messages.delete(id); msgByRef.delete(refKey(m.agent, m.messageRef)); }
      for (let i = contacts.length - 1; i >= 0; i--) if (contacts[i]!.at < callsBefore) contacts.splice(i, 1);
      // The newest receipt of each log is kept, so the chain can always continue.
      for (const [log, rows] of logs) logs.set(log, rows.filter((r, i) => r.at >= receiptsBefore || i === rows.length - 1));
    },
  };
}
