// Mirrors packages/python/tests/test_openai_agents.py for the Vercel AI SDK tool shape
// ({ description, inputSchema, execute(input, options) }), without importing `ai`.
import { describe, expect, it } from 'vitest';
import { ActionBlocked, type Approval } from '../src/index.js';
import { blockedMessage, guardTool, guardTools, toolScope } from '../src/integrations/ai-sdk.js';
import { make } from './guard-helpers.js';

const CALLS: [string, string][] = [];
const OPTS = { toolCallId: 'call_1', messages: [] };
/** Call a tool's execute the way the AI SDK does: (input, options). */
const run = (t: { execute?: unknown }, input: unknown): any => (t.execute as (i: unknown, o: unknown) => unknown)(input, OPTS);

const schema = { jsonSchema: { type: 'object' } };
const tools = () => ({
  sendEmail: {
    description: 'Send an email.',
    inputSchema: schema,
    execute: async ({ to }: { to: string; body: string }) => {
      CALLS.push(['sendEmail', to]);
      return `sent to ${to}`;
    },
  },
  payInvoice: {
    description: 'Pay an invoice.',
    inputSchema: schema,
    needsApproval: false,
    execute: ({ invoice }: { invoice: string; amount: number }) => {
      CALLS.push(['payInvoice', invoice]);
      return `paid ${invoice}`;
    },
  },
  deleteRecords: {
    description: 'Delete records.',
    inputSchema: schema,
    execute: async ({ table }: { table: string }) => {
      CALLS.push(['deleteRecords', table]);
      return 'deleted';
    },
  },
  'Web Search': {
    description: 'Search the web.',
    inputSchema: schema,
    toModelOutput: (o: unknown) => ({ type: 'text', value: String(o) }),
    execute: async ({ query }: { query: string }) => {
      CALLS.push(['search', query]);
      return 'results';
    },
  },
});

async function setup(approver?: (a: { name: string }) => Approval) {
  CALLS.length = 0;
  const w = await make({
    grant: { scopes: ['message.send', 'payment.initiate', 'tool.web_search'], limits: { max_amount: { value: 5000, currency: 'INR' } }, confirm: ['payment.initiate'] },
    ...(approver ? { approver } : {}),
    maxScopes: ['message.send', 'payment.initiate', 'tool.*'],
  });
  const originals = tools();
  const t = guardTools(w.guard, originals, {
    actions: {
      sendEmail: 'message.send',
      payInvoice: (input: { amount: number }) => ({ name: 'payment.initiate', target: 'pay invoice', amount: { value: input.amount, currency: 'INR' } }),
    },
  });
  return { ...w, t, originals };
}

describe('Vercel AI SDK connector', () => {
  it('names default scopes like the Python SDK', () => {
    expect(toolScope('Web Search')).toBe('tool.web_search');
    expect(toolScope('42go')).toBe('tool.t42go');
    expect(toolScope('***')).toBe('tool.unnamed');
  });

  it('runs an allowed tool and records it without its input', async () => {
    const { guard, t } = await setup();
    expect(await run(t.sendEmail, { to: 'ravi@example.com', body: 'secret quarterly numbers' })).toBe('sent to ravi@example.com');
    const r = guard.log.entries().at(-1)!;
    expect([r.action, r.outcome, r.detail!.target]).toEqual(['message.send', 'done', 'sendEmail']);
    expect(guard.log.receipts.join('')).not.toContain('secret quarterly numbers');
    expect(guard.log.receipts.join('')).not.toContain('ravi@example.com');
  });

  it('blocks an unlisted tool and tells the model', async () => {
    const { guard, events, t } = await setup();
    const out = (await run(t.deleteRecords, { table: 'customers' })) as string;
    expect(out.startsWith('Blocked by Avow: scope_denied')).toBe(true);
    expect(CALLS).not.toContainEqual(['deleteRecords', 'customers']);
    const r = guard.log.entries().at(-1)!;
    expect([r.action, r.outcome, r.detail!.code]).toEqual(['tool.deleterecords', 'denied', 'scope_denied']);
    expect(events.at(-1)!.type).toBe('blocked');
  });

  it('asks for approval and respects the amount limit', async () => {
    const asked: string[] = [];
    const { t } = await setup((a) => (asked.push(a.name), { approved: true, by: { type: 'tel', value: '+919800000000' } }));
    expect(await run(t.payInvoice, { invoice: 'INV-7', amount: 1200 })).toBe('paid INV-7');
    expect(asked).toEqual(['payment.initiate']);
    expect(await run(t.payInvoice, { invoice: 'INV-8', amount: 9000 })).toContain('amount_exceeded');
    expect(CALLS).not.toContainEqual(['payInvoice', 'INV-8']);
  });

  it('uses tool.<name> for unlisted tools', async () => {
    const { guard, t } = await setup();
    expect(await run(t['Web Search'], { query: 'avow' })).toBe('results');
    expect(guard.log.entries().at(-1)!.action).toBe('tool.web_search');
  });

  it('keeps every other property and leaves the original alone', async () => {
    const { t, originals } = await setup();
    expect(t.payInvoice).not.toBe(originals.payInvoice);
    expect(t.payInvoice.execute).not.toBe(originals.payInvoice.execute);
    expect([t.payInvoice.description, t.payInvoice.inputSchema, t.payInvoice.needsApproval]).toEqual(['Pay an invoice.', schema, false]);
    expect(t['Web Search'].toModelOutput).toBe(originals['Web Search'].toModelOutput);
  });

  it('records a failing tool and re-throws its error', async () => {
    const { guard } = await setup();
    class TimeoutError extends Error {}
    const g = guardTool(guard, 'sendEmail', {
      inputSchema: schema,
      execute: async () => {
        throw new TimeoutError('smtp timed out for ravi@example.com');
      },
    }, { action: 'message.send' });
    await expect(run(g, {})).rejects.toThrow('smtp timed out');
    const r = guard.log.entries().at(-1)!;
    expect([r.outcome, r.detail!.error]).toEqual(['failed', 'TimeoutError']);
    expect(guard.log.receipts.join('')).not.toContain('ravi@example.com');
  });

  it('records a streaming tool when the stream ends', async () => {
    const { guard } = await setup();
    const g = guardTool(guard, 'sendEmail', {
      inputSchema: schema,
      async *execute() {
        yield 'drafting';
        expect(guard.log.length).toBe(0); // not recorded before the stream ends
        yield 'sent';
      },
    }, { action: 'message.send' });
    const items: unknown[] = [];
    for await (const x of run(g, {}) as AsyncIterable<unknown>) items.push(x);
    expect(items).toEqual(['drafting', 'sent']);
    expect(guard.log.entries().map((r) => r.outcome)).toEqual(['done']);
  });

  it('records a streaming tool that is closed early as failed', async () => {
    const { guard } = await setup();
    const g = guardTool(guard, 'sendEmail', {
      inputSchema: schema,
      async *execute() {
        yield 1;
        yield 2;
      },
    }, { action: 'message.send' });
    for await (const _ of run(g, {}) as AsyncIterable<unknown>) break;
    expect(guard.log.entries().map((r) => [r.outcome, r.detail!.error])).toEqual([['failed', 'Cancelled']]);
  });

  it('tells the model when a streaming tool is blocked', async () => {
    const { guard } = await setup();
    const g = guardTool(guard, 'shell', {
      inputSchema: schema,
      async *execute() {
        yield 'must not run';
      },
    });
    const items: unknown[] = [];
    for await (const x of run(g, {}) as AsyncIterable<unknown>) items.push(x);
    expect(items).toHaveLength(1);
    expect(String(items[0])).toMatch(/^Blocked by Avow: scope_denied/);
  });

  it('returns the last item when a plain function returns a stream', async () => {
    const { guard } = await setup();
    async function* parts() {
      yield 'a';
      yield 'b';
    }
    const g = guardTool(guard, 'sendEmail', { inputSchema: schema, execute: () => parts() }, { action: 'message.send' });
    expect(await run(g, {})).toBe('b');
    expect(guard.log.entries().map((r) => r.outcome)).toEqual(['done']);
  });

  it('throws in throw mode and rejects bad input', async () => {
    const { guard } = await make({ grant: { scopes: ['message.send'] }, maxScopes: ['message.send', 'tool.*'] });
    const ts = tools();
    expect(() => guardTools(guard, { sendEmail: ts.sendEmail }, { actions: { nope: 'message.send' } as never })).toThrow(RangeError);
    expect(() => guardTool(guard, 'sendEmail', ts.sendEmail, { onBlock: 'ignore' as never })).toThrow(RangeError);
    expect(() => guardTool(guard, 'client', { inputSchema: schema })).toThrow(TypeError);
    const { deleteRecords } = guardTools(guard, { deleteRecords: ts.deleteRecords }, { onBlock: 'throw' });
    await expect(run(deleteRecords, { table: 'x' })).rejects.toBeInstanceOf(ActionBlocked);
    const raise = guardTool(guard, 'deleteRecords', ts.deleteRecords, { onBlock: 'raise' });
    await expect(run(raise, { table: 'x' })).rejects.toBeInstanceOf(ActionBlocked);
    expect(CALLS).not.toContainEqual(['deleteRecords', 'x']);
  });

  it('writes receipts that verify', async () => {
    const { guard, resolveAll, t } = await setup();
    await run(t.sendEmail, { to: 'a@example.com', body: 'hi' });
    await run(t.deleteRecords, { table: 'x' });
    expect(guard.log.entries().map((r) => r.outcome)).toEqual(['done', 'denied']);
    expect((await guard.log.verify(resolveAll)).ok).toBe(true);
  });

  it('formats the blocked message like Python', async () => {
    const { guard } = await setup();
    const d = await guard.check({ name: 'shell.run' });
    expect(blockedMessage(new ActionBlocked(d))).toBe(`Blocked by Avow: scope_denied: ${d.reason}`);
  });
});
