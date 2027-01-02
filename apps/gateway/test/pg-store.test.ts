/** Runs only when GATEWAY_TEST_DATABASE_URL points at a throwaway Postgres database. */
import { describe, expect, it } from 'vitest';
import { pgStore } from '../src/pg-store.js';

const url = process.env.GATEWAY_TEST_DATABASE_URL;

describe.skipIf(!url)('pg store', () => {
  it('calls, idempotency, actions, contacts, opt-outs, stop, receipts in order under concurrency, purge', async () => {
    const s = await pgStore(url!);
    const pg = (await import('pg')).default;
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    await c.query('TRUNCATE gw_calls, gw_messages, gw_actions, gw_contacts, gw_optouts, gw_stopped, gw_receipts');
    await c.end();
    const call = { id: 'gw_1', agent: 'a', callRef: 'r1', status: 'placed' as const, intentHash: 'sha256:i', code: '123456', personHash: 'sha256:p', answer: { result: 'allow' }, createdAt: 100 };
    expect(await s.putCall(call)).toBe(true);
    expect(await s.putCall({ ...call, id: 'gw_2' })).toBe(false);
    expect(await s.getCallByRef('a', 'r1')).toMatchObject({ id: 'gw_1', answer: { result: 'allow' }, endedAt: null });
    await s.updateCall('gw_1', { status: 'ended', endedAt: 200 });
    expect(await s.getCall('gw_1')).toMatchObject({ status: 'ended', endedAt: 200 });

    const m = { id: 'gw_m1', agent: 'a', messageRef: 'm1', channel: 'sms', status: 'allowed' as const, intentHash: 'sha256:i', code: '123456', personHash: 'sha256:p', bodyHash: null, answer: { result: 'allow' }, sign: { iat: 100, exp: 150, jti: 'j', env_jti: 'e', env_nonce: 'n' }, createdAt: 100 };
    expect(await s.putMessage(m)).toBe(true);
    expect(await s.putMessage({ ...m, id: 'gw_m2' })).toBe(false);
    expect(await s.getMessageByRef('a', 'm1')).toMatchObject({ id: 'gw_m1', sign: { exp: 150 }, closedAt: null });
    expect((await s.staleMessages(200)).map((x) => x.id)).toEqual(['gw_m1']);
    await s.updateMessage('gw_m1', { status: 'sent', bodyHash: 'sha256:b' });
    expect(await s.getMessage('gw_m1')).toMatchObject({ status: 'sent', bodyHash: 'sha256:b' });
    expect(await s.staleMessages(200)).toHaveLength(0);

    await s.putAction({ id: 'act_1', callId: 'gw_1', agent: 'a', action: 'booking.create', status: 'allowed', createdAt: 100 });
    expect(await s.openActions('gw_1')).toHaveLength(1);
    await s.updateAction('act_1', 'done');
    expect(await s.openActions('gw_1')).toHaveLength(0);

    await s.addContact('a', 'sha256:p', 100);
    await s.addContact('a', 'sha256:q', 150);
    expect(await s.countContacts('a', 99)).toBe(2);
    expect(await s.personContacts('a', 'sha256:p', 0)).toEqual([100]);
    await s.addOptout('sha256:p', '*', 1);
    expect(await s.isOptedOut('sha256:p', 'a')).toBe(true);
    expect(await s.isOptedOut('sha256:q', 'a')).toBe(false);
    await s.setStopped('a', true, 1);
    expect(await s.isStopped('a')).toBe(true);

    // 20 writers at once: seq must still be 1..20 without gaps.
    await Promise.all(Array.from({ length: 20 }, (_, i) => s.appendReceipt('L', async (last) => ({ log: 'L', seq: (last?.seq ?? 0) + 1, hash: `h${i}`, jws: `j${i}`, at: 100 + i }))));
    expect((await s.receipts('L', 1, 100)).map((r) => r.seq)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    await s.purge(1000, 1000);
    expect(await s.getCall('gw_1')).toBeNull();
    expect((await s.receipts('L', 1, 100)).map((r) => r.seq)).toEqual([20]); // newest kept
    await s.close?.();
  });
});
