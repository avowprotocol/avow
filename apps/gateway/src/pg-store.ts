import { readFileSync } from 'node:fs';
import pg from 'pg';
import type { ActionRecord, CallRecord, MessageRecord, ReceiptRow, Store } from './store.js';

const schema = () => readFileSync(new URL('./schema.sql', import.meta.url).pathname.replace(/\/dist\/schema\.sql$/, '/src/schema.sql'), 'utf8');

const call = (r: any): CallRecord => ({
  id: r.id, agent: r.agent, callRef: r.call_ref, status: r.status, intentHash: r.intent_hash, code: r.code, personHash: r.person_hash,
  answer: r.answer, createdAt: Number(r.created_at), endedAt: r.ended_at == null ? null : Number(r.ended_at),
});
const action = (r: any): ActionRecord => ({ id: r.id, callId: r.call_id, agent: r.agent, action: r.action, status: r.status, createdAt: Number(r.created_at) });
const message = (r: any): MessageRecord => ({
  id: r.id, agent: r.agent, messageRef: r.message_ref, channel: r.channel, status: r.status, intentHash: r.intent_hash, code: r.code,
  personHash: r.person_hash, bodyHash: r.body_hash, answer: r.answer, sign: r.sign ?? null, createdAt: Number(r.created_at),
  closedAt: r.closed_at == null ? null : Number(r.closed_at),
});
const receipt = (r: any): ReceiptRow => ({ log: r.log, seq: Number(r.seq), hash: r.hash, jws: r.jws, at: Number(r.at) });

export async function pgStore(url: string): Promise<Store> {
  const pool = new pg.Pool({ connectionString: url, max: 10 });
  await pool.query(schema());
  const q = (sql: string, args: unknown[] = []) => pool.query(sql, args);

  return {
    async getCall(id) { const r = await q('SELECT * FROM gw_calls WHERE id = $1', [id]); return r.rows[0] ? call(r.rows[0]) : null; },
    async getCallByRef(agent, ref) { const r = await q('SELECT * FROM gw_calls WHERE agent = $1 AND call_ref = $2', [agent, ref]); return r.rows[0] ? call(r.rows[0]) : null; },
    async putCall(c) {
      const r = await q(
        `INSERT INTO gw_calls (id, agent, call_ref, status, intent_hash, code, person_hash, answer, created_at, ended_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (agent, call_ref) DO NOTHING`,
        [c.id, c.agent, c.callRef, c.status, c.intentHash, c.code, c.personHash, JSON.stringify(c.answer), c.createdAt, c.endedAt ?? null],
      );
      return (r.rowCount ?? 0) > 0;
    },
    async updateCall(id, patch) {
      await q('UPDATE gw_calls SET status = COALESCE($2, status), ended_at = COALESCE($3, ended_at) WHERE id = $1', [id, patch.status ?? null, patch.endedAt ?? null]);
    },
    async putAction(a) {
      await q('INSERT INTO gw_actions (id, call_id, agent, action, status, created_at) VALUES ($1,$2,$3,$4,$5,$6)', [a.id, a.callId, a.agent, a.action, a.status, a.createdAt]);
    },
    async getAction(id) { const r = await q('SELECT * FROM gw_actions WHERE id = $1', [id]); return r.rows[0] ? action(r.rows[0]) : null; },
    async updateAction(id, status) { await q('UPDATE gw_actions SET status = $2 WHERE id = $1', [id, status]); },
    async openActions(callId) { return (await q(`SELECT * FROM gw_actions WHERE call_id = $1 AND status = 'allowed' ORDER BY created_at`, [callId])).rows.map(action); },
    async getMessage(id) { const r = await q('SELECT * FROM gw_messages WHERE id = $1', [id]); return r.rows[0] ? message(r.rows[0]) : null; },
    async getMessageByRef(agent, ref) { const r = await q('SELECT * FROM gw_messages WHERE agent = $1 AND message_ref = $2', [agent, ref]); return r.rows[0] ? message(r.rows[0]) : null; },
    async putMessage(m) {
      const r = await q(
        `INSERT INTO gw_messages (id, agent, message_ref, channel, status, intent_hash, code, person_hash, body_hash, answer, sign, created_at, closed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT (agent, message_ref) DO NOTHING`,
        [m.id, m.agent, m.messageRef, m.channel, m.status, m.intentHash, m.code, m.personHash, m.bodyHash, JSON.stringify(m.answer), m.sign ? JSON.stringify(m.sign) : null, m.createdAt, m.closedAt ?? null],
      );
      return (r.rowCount ?? 0) > 0;
    },
    async updateMessage(id, patch) {
      await q('UPDATE gw_messages SET status = COALESCE($2, status), body_hash = COALESCE($3, body_hash), closed_at = COALESCE($4, closed_at) WHERE id = $1', [id, patch.status ?? null, patch.bodyHash ?? null, patch.closedAt ?? null]);
    },
    async staleMessages(before) {
      return (await q(`SELECT * FROM gw_messages WHERE status = 'allowed' AND COALESCE((sign->>'exp')::bigint, created_at) < $1 ORDER BY created_at LIMIT 500`, [before])).rows.map(message);
    },
    async addContact(agent, person, at) { await q('INSERT INTO gw_contacts (agent, person_hash, at) VALUES ($1,$2,$3)', [agent, person, at]); },
    async countContacts(agent, since) { return (await q('SELECT count(*)::int AS n FROM gw_contacts WHERE agent = $1 AND at > $2', [agent, since])).rows[0].n; },
    async personContacts(agent, person, since) {
      return (await q('SELECT at FROM gw_contacts WHERE agent = $1 AND person_hash = $2 AND at > $3', [agent, person, since])).rows.map((r) => Number(r.at));
    },
    async addOptout(person, scope, at) {
      await q('INSERT INTO gw_optouts (person_hash, scope, at) VALUES ($1,$2,$3) ON CONFLICT (person_hash, scope) DO UPDATE SET at = EXCLUDED.at', [person, scope, at]);
    },
    async isOptedOut(person, agent) {
      return (await q(`SELECT 1 FROM gw_optouts WHERE person_hash = $1 AND scope IN ($2, '*') LIMIT 1`, [person, agent])).rowCount! > 0;
    },
    async setStopped(agent, stopped, at) {
      await q('INSERT INTO gw_stopped (agent, stopped, at) VALUES ($1,$2,$3) ON CONFLICT (agent) DO UPDATE SET stopped = EXCLUDED.stopped, at = EXCLUDED.at', [agent, stopped, at]);
    },
    async isStopped(agent) { return (await q('SELECT stopped FROM gw_stopped WHERE agent = $1', [agent])).rows[0]?.stopped === true; },
    async appendReceipt(log, make) {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        // One writer per log at a time, also across several gateway processes sharing one database.
        await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [log]);
        const last = (await c.query('SELECT * FROM gw_receipts WHERE log = $1 ORDER BY seq DESC LIMIT 1', [log])).rows[0];
        const row = await make(last ? receipt(last) : null);
        await c.query('INSERT INTO gw_receipts (log, seq, hash, jws, at) VALUES ($1,$2,$3,$4,$5)', [row.log, row.seq, row.hash, row.jws, row.at]);
        await c.query('COMMIT');
        return row;
      } catch (e) {
        await c.query('ROLLBACK').catch(() => undefined);
        throw e;
      } finally {
        c.release();
      }
    },
    async lastReceipt(log) { const r = await q('SELECT * FROM gw_receipts WHERE log = $1 ORDER BY seq DESC LIMIT 1', [log]); return r.rows[0] ? receipt(r.rows[0]) : null; },
    async receipts(log, fromSeq, limit) { return (await q('SELECT * FROM gw_receipts WHERE log = $1 AND seq >= $2 ORDER BY seq LIMIT $3', [log, fromSeq, limit])).rows.map(receipt); },
    async purge(callsBefore, receiptsBefore) {
      await q('DELETE FROM gw_calls WHERE created_at < $1', [callsBefore]);
      await q('DELETE FROM gw_actions WHERE created_at < $1', [callsBefore]);
      await q('DELETE FROM gw_messages WHERE created_at < $1', [callsBefore]);
      await q('DELETE FROM gw_contacts WHERE at < $1', [callsBefore]);
      // The newest receipt of each log is kept, so the chain can always continue.
      await q('DELETE FROM gw_receipts r WHERE at < $1 AND seq < (SELECT max(seq) FROM gw_receipts x WHERE x.log = r.log)', [receiptsBefore]);
    },
    async close() { await pool.end(); },
  };
}
