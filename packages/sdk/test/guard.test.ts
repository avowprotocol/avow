// Mirrors packages/python/tests/test_guard.py: same grant, same actions, same codes.
import { describe, expect, it } from 'vitest';
import { ActionBlocked, ActionGuard, GuardSetupError, ReceiptLog, type GuardAction } from '../src/index.js';
import { NOW } from './helpers.js';
import { AGENT, Clock, make } from './guard-helpers.js';

const blocked = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    if (e instanceof ActionBlocked) return e;
    throw e;
  }
  throw new Error('expected ActionBlocked');
};

describe('ActionGuard', () => {
  it('runs an allowed action and records it', async () => {
    const { guard, events } = await make();
    expect(await guard.perform({ name: 'browser.navigate', resource: 'crm.example.com' }, () => 'ok')).toBe('ok');
    const [r] = guard.log.entries();
    expect([r!.action, r!.outcome, r!.log, r!.seq]).toEqual(['browser.navigate:crm.example.com', 'done', AGENT, 1]);
    expect(events.at(-1)!.type).toBe('done');
  });

  it.each([
    [{ name: 'browser.navigate', resource: 'evil.example.com' }, 'scope_denied'],
    [{ name: 'file.delete', resource: 'downloads' }, 'scope_denied'], // covered by file.* but on the deny list
    [{ name: 'shell.run' }, 'scope_denied'],
    [{ name: 'payment.initiate', amount: { value: 9000, currency: 'INR' } }, 'amount_exceeded'],
    [{ name: 'payment.initiate', amount: { value: 10, currency: 'USD' } }, 'amount_exceeded'],
  ] as [GuardAction, string][])('does not run a denied action: %o -> %s', async (action, code) => {
    const { guard, events } = await make();
    const ran: number[] = [];
    const e = await blocked(guard.perform(action, () => ran.push(1)));
    expect(ran).toEqual([]);
    expect(e.decision.code).toBe(code);
    const last = guard.log.entries().at(-1)!;
    expect(last.outcome).toBe('denied');
    expect(last.detail!.code).toBe(code);
    expect(typeof last.detail!.reason).toBe('string');
    expect(events.at(-1)!.type).toBe('blocked');
  });

  it('refuses outside hours', async () => {
    const { guard } = await make({ clock: new Clock(NOW + 9 * 3600) }); // 23:00 IST
    expect((await guard.check({ name: 'browser.click', resource: 'crm.example.com' })).code).toBe('outside_hours');
  });

  it('asks for confirmation and records who approved', async () => {
    const asked: string[] = [];
    const { guard, events } = await make({
      approver: async (a) => {
        asked.push(a.name);
        return { approved: true, by: { type: 'tel', value: '+919800000000' } };
      },
    });
    await guard.perform({ name: 'payment.initiate', amount: { value: 499, currency: 'INR' } }, () => null);
    expect(asked).toEqual(['payment.initiate']);
    const r = guard.log.entries().at(-1)!;
    expect(r.outcome).toBe('done');
    expect(r.confirmed_by?.value).toBe('+919800000000');
    expect(events.map((e) => e.type)).toEqual(['needs_approval', 'approved', 'done']);
  });

  it('keeps the record when the approver gives a bad ID', async () => {
    const { guard } = await make({ approver: () => ({ approved: true, by: { type: 'avow', value: 'console' } }) });
    await guard.perform({ name: 'payment.initiate', amount: { value: 1, currency: 'INR' } }, () => null);
    const r = guard.log.entries().at(-1)!;
    expect(r.outcome).toBe('done');
    expect(r.confirmed_by).toBeUndefined();
    expect(r.detail!.approved_by).toBe('console');
  });

  it('treats no approver as no', async () => {
    const { guard, events } = await make();
    const e = await blocked(guard.perform({ name: 'payment.initiate', amount: { value: 1, currency: 'INR' } }, () => null));
    expect(e.decision.code).toBe('not_confirmed');
    expect(events.at(-1)!.type).toBe('rejected');
  });

  it('treats an approver that throws as no', async () => {
    const { guard } = await make({ approver: () => { throw new Error('sms gateway down'); } });
    const e = await blocked(guard.perform({ name: 'payment.initiate', amount: { value: 1, currency: 'INR' } }, () => null));
    expect(e.decision.code).toBe('not_confirmed');
  });

  it('applies rate limits and warns near the daily limit', async () => {
    const clock = new Clock();
    const { guard, events } = await make({ clock });
    const click = { name: 'browser.click', resource: 'crm.example.com' };
    for (let i = 0; i < 5; i++) await guard.perform(click, () => null);
    expect((await blocked(guard.perform(click, () => null))).decision.code).toBe('rate_limited');
    clock.t += 61;
    for (let i = 0; i < 5; i++) await guard.perform(click, () => null);
    expect(events.some((e) => e.type === 'limit_near')).toBe(true);
    clock.t += 61;
    expect((await blocked(guard.perform(click, () => null))).decision.reason).toContain('daily');
  });

  it('counts concurrent actions correctly', async () => {
    const { guard } = await make();
    const click = { name: 'browser.click', resource: 'crm.example.com' };
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => guard.perform(click, async () => null)));
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(5);
    expect(guard.log.entries().map((r) => r.seq)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
  });

  it('has a kill switch', async () => {
    const { guard } = await make();
    guard.stop('owner pressed stop');
    expect((await guard.check({ name: 'browser.click', resource: 'crm.example.com' })).code).toBe('stopped');
    guard.resume();
    expect((await guard.check({ name: 'browser.click', resource: 'crm.example.com' })).allowed).toBe(true);
  });

  it('lets Stop win over an approval that arrives later', async () => {
    const holder: { guard?: ActionGuard } = {};
    const { guard, events } = await make({
      approver: () => {
        holder.guard!.stop('Avow Monitor: owner pressed stop');
        return { approved: true, by: { type: 'tel', value: '+919800000000' } };
      },
    });
    holder.guard = guard;
    const ran: number[] = [];
    const e = await blocked(guard.perform({ name: 'payment.initiate', amount: { value: 499, currency: 'INR' } }, () => ran.push(1)));
    expect(ran).toEqual([]);
    expect(e.decision.code).toBe('stopped');
    const r = guard.log.entries().at(-1)!;
    expect([r.outcome, r.detail!.code]).toEqual(['denied', 'stopped']);
    expect(events.map((ev) => ev.type)).toEqual(['needs_approval', 'stopped', 'approved', 'blocked']);
  });

  it('lets grant expiry win over an approval that arrives later', async () => {
    const clock = new Clock();
    const { guard } = await make({
      clock,
      approver: () => {
        clock.t += 2 * 86400; // the person answers two days later
        return { approved: true, by: { type: 'tel', value: '+919800000000' } };
      },
    });
    const ran: number[] = [];
    const e = await blocked(guard.perform({ name: 'payment.initiate', amount: { value: 499, currency: 'INR' } }, () => ran.push(1)));
    expect(ran).toEqual([]);
    expect(e.decision.code).toBe('expired');
  });

  it('records failures and re-throws them', async () => {
    const { guard } = await make();
    class RuntimeError extends Error {}
    await expect(
      guard.perform({ name: 'browser.click', resource: 'crm.example.com', target: 'Save' }, () => {
        throw new RuntimeError('button missing');
      }),
    ).rejects.toThrow('button missing');
    const r = guard.log.entries().at(-1)!;
    expect([r.outcome, r.detail!.error]).toEqual(['failed', 'RuntimeError']);
    expect(JSON.stringify(r)).not.toContain('button missing');
  });

  it('keeps a receipt chain that verifies and detects tampering', async () => {
    const lines: string[] = [];
    const { guard, resolveAll } = await make({ receipts: new ReceiptLog({ onAppend: (j) => void lines.push(j) }) });
    await guard.perform({ name: 'browser.navigate', resource: 'crm.example.com' }, () => null);
    await blocked(guard.perform({ name: 'browser.navigate', resource: 'evil.example.com' }, () => null));
    await guard.perform({ name: 'browser.click', resource: 'crm.example.com' }, () => null);
    expect((await guard.log.verify(resolveAll, NOW)).ok).toBe(true);
    const reloaded = ReceiptLog.fromLines(lines.join('\n') + '\n');
    expect(reloaded.length).toBe(3);
    expect((await reloaded.verify(resolveAll, NOW)).ok).toBe(true);
    const tampered = ReceiptLog.fromLines([lines[0], lines[2]].join('\n')); // hide the denied action
    expect((await tampered.verify(resolveAll, NOW)).ok).toBe(false);
  });

  it('exports CSV with and without verification', async () => {
    const lines: string[] = [];
    const { guard, resolveAll } = await make({ receipts: new ReceiptLog({ onAppend: (j) => void lines.push(j) }) });
    await guard.perform({ name: 'browser.navigate', resource: 'crm.example.com' }, () => null);
    await blocked(guard.perform({ name: 'browser.navigate', resource: 'evil.example.com' }, () => null));
    await guard.perform({ name: 'browser.click', resource: 'crm.example.com', target: '=cmd' }, () => null);
    const rows = (await guard.log.toCsv()).trim().split('\n').map((l) => l.split(','));
    expect(rows[0]).toEqual(['time', 'action', 'outcome', 'code', 'reason', 'target', 'seq', 'confirmed', 'verified']);
    expect(rows.slice(1).map((r) => r[2])).toEqual(['done', 'denied', 'done']);
    expect(rows.slice(1).every((r) => r.at(-1) === '')).toBe(true);
    expect(rows.slice(1).map((r) => r[5])).toContain("'=cmd");
    const verified = (await guard.log.toCsv(resolveAll)).trim().split('\n').slice(1);
    expect(verified.every((l) => l.endsWith(',yes'))).toBe(true);
    const tampered = ReceiptLog.fromLines([lines[0], lines[2]].join('\n'));
    expect((await tampered.toCsv(resolveAll)).trim().split('\n').slice(1).every((l) => l.endsWith(',no'))).toBe(true);
  });

  it('refuses to start with an expired grant', async () => {
    await expect(make({ grant: { exp: NOW - 1 } })).rejects.toBeInstanceOf(GuardSetupError);
  });

  it('refuses to start with a grant wider than the card', async () => {
    await expect(make({ grant: { scopes: ['message.send'] } })).rejects.toMatchObject({ code: 'exceeds_card_scopes' });
  });

  it('wraps functions with guarded()', async () => {
    const { guard } = await make();
    const del = guard.guarded('file.delete', (_path: string) => {
      throw new Error('must not run');
    }, { resource: () => 'downloads' });
    await expect(del('/tmp/x')).rejects.toBeInstanceOf(ActionBlocked);
  });

  it('records a bypass', async () => {
    const { guard, events } = await make();
    const action = { name: 'browser.navigate', resource: 'evil.example.com' };
    await guard.reportViolation(action, await guard.check(action), 'the page navigated by itself');
    const r = guard.log.entries().at(-1)!;
    expect([r.outcome, r.detail!.code]).toEqual(['failed', 'bypassed']);
    expect(events.at(-1)!.type).toBe('bypassed');
  });

  it('keeps going when an alert handler throws', async () => {
    const { guard } = await make();
    guard.addListener(() => {
      throw new Error('webhook down');
    });
    expect(await guard.perform({ name: 'browser.click', resource: 'crm.example.com' }, () => 7)).toBe(7);
  });
});
