/**
 * Put Vercel AI SDK tools behind an Avow guard. No dependency on the `ai` package: a tool is any
 * object with an `execute(input, options)` function, which is the shape of `tool({...})` in AI SDK
 * 5, 6 and 7.
 *
 *     import { generateText, tool } from 'ai';
 *     import { guardTools } from '@avowprotocol/sdk/ai-sdk';
 *
 *     const tools = guardTools(guard, { sendEmail, payInvoice, search }, {
 *       actions: {
 *         sendEmail: 'message.send',
 *         payInvoice: (input) => ({ name: 'payment.initiate', target: 'pay invoice',
 *                                   amount: { value: input.amount, currency: 'INR' } }),
 *       },
 *     });
 *     await generateText({ model, tools, prompt: '...' });
 *
 * Every call of a guarded tool is checked against the agent's Avow Grant first: allowed calls run
 * and get a signed receipt; blocked ones do not run and the model receives
 * "Blocked by Avow: <code>: <reason>" as the tool result, so it can explain or try something else.
 * Tools in the grant's `confirm` list wait for the guard's approver.
 *
 * Mapping: `actions[name]` is a scope string ("message.send", "data.read:crm") or a function
 * (input) => GuardAction, where input is the tool call's parsed input. Unlisted tools become
 * `tool.<name>` (lower case, other characters -> "_"), so a grant can allow them one by one
 * ("tool.search") or together ("tool.*"). Tool inputs are never put in receipts: only the scope
 * and a short target (the tool name, or what your action function sets).
 *
 * Tools without `execute` (client-side tools, provider-executed tools) do not run in this process,
 * so there is nothing to stop: leave them out. Everything else about a tool (description,
 * inputSchema, outputSchema, needsApproval, toModelOutput, ...) is kept as it was. A streaming
 * tool (`execute` is an `async function*`) is checked before its first item, and its receipt is
 * written when the stream ends.
 */
import { ActionBlocked, actionScope, type ActionGuard, type Authorization, type GuardAction } from '../guard.js';

/** Default scope for a tool: tool.<name>, made a valid scope segment (same rule as the Python SDK). */
export function toolScope(name: string): string {
  let seg = name.toLowerCase().replace(/[^a-z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || 'unnamed';
  if (!/^[a-z]/.test(seg)) seg = `t${seg}`;
  return `tool.${seg}`;
}

/** What the model is told when a tool call is blocked. */
export function blockedMessage(e: ActionBlocked): string {
  return `Blocked by Avow: ${e.decision.code}: ${e.decision.reason}`;
}

/** A scope string, or a function from the tool call's input to the action. */
export type ToolActionSpec<I = any> = string | ((input: I) => GuardAction | Promise<GuardAction>);

/** "return": the model gets a "Blocked by Avow" result (default). "throw" (or "raise"): ActionBlocked is thrown. */
export type OnBlock = 'return' | 'throw' | 'raise';

/** The part of an AI SDK tool the guard needs. Every other property is passed through unchanged. */
export interface ExecutableTool {
  execute?: (input: any, options: any) => unknown;
  [key: string]: unknown;
}

export interface GuardToolOptions {
  action?: ToolActionSpec;
  onBlock?: OnBlock;
}

const isAsyncIterable = (v: unknown): v is AsyncIterable<unknown> =>
  v !== null && typeof v === 'object' && typeof (v as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === 'function';

const errorName = (e: unknown): string =>
  e instanceof Error ? (e.constructor?.name && e.constructor.name !== 'Error' ? e.constructor.name : e.name) : typeof e;

async function actionFor(name: string, spec: ToolActionSpec | undefined, input: unknown): Promise<GuardAction> {
  if (spec === undefined) return { name: toolScope(name), target: name };
  if (typeof spec === 'string') {
    const i = spec.indexOf(':');
    return i < 0 ? { name: spec, target: name } : { name: spec.slice(0, i), resource: spec.slice(i + 1) || null, target: name };
  }
  const act = await spec(input);
  if (!act || typeof act !== 'object' || typeof act.name !== 'string') {
    throw new TypeError(`the action function for ${name} must return a GuardAction ({ name, resource?, target?, amount? })`);
  }
  return act.target === undefined || act.target === null ? { ...act, target: name } : act;
}

const failWith = (guard: ActionGuard, auth: Authorization, e: unknown) => {
  const n = errorName(e);
  return guard.complete(auth, { outcome: 'failed', error: n, eventReason: `${n}: ${e instanceof Error ? e.message : String(e)}` });
};

const isAsyncGeneratorFunction = (fn: unknown): boolean => Object.prototype.toString.call(fn) === '[object AsyncGeneratorFunction]';

/**
 * One tool. `name` is the tool's key in your tools object (what the model calls it). Returns a new
 * tool object; the original is not changed.
 */
export function guardTool<T extends ExecutableTool>(guard: ActionGuard, name: string, tool: T, opts: GuardToolOptions = {}): T {
  const onBlock = opts.onBlock ?? 'return';
  if (!['return', 'throw', 'raise'].includes(onBlock)) throw new RangeError('onBlock must be "return", "throw" or "raise"');
  if (!tool || typeof tool !== 'object') throw new TypeError(`tool ${name} is not a tool object`);
  const inner = tool.execute;
  if (typeof inner !== 'function') {
    throw new TypeError(`tool ${name} has no execute function: it runs on the client or on the provider's servers, so leave it out of guardTools`);
  }

  /** Check and approve, or the "Blocked by Avow" text for the model (null = authorized). */
  const authorize = async (input: unknown): Promise<{ auth: Authorization } | { blocked: string }> => {
    const act = await actionFor(name, opts.action, input);
    try {
      return { auth: await guard.authorize(act) };
    } catch (e) {
      if (e instanceof ActionBlocked && onBlock === 'return') return { blocked: blockedMessage(e) };
      throw e;
    }
  };

  // A streaming tool (async function*): the AI SDK checks the return value for an async iterable
  // before awaiting it, so the wrapper must be a generator too. Its last item is the final result.
  if (isAsyncGeneratorFunction(inner)) {
    const execute = async function* (input: unknown, options: unknown): AsyncGenerator<unknown> {
      const a = await authorize(input);
      if ('blocked' in a) {
        yield a.blocked;
        return;
      }
      let finished = false;
      try {
        yield* inner.call(tool, input, options) as AsyncIterable<unknown>;
        finished = true;
        await guard.complete(a.auth, { outcome: 'done' });
      } catch (e) {
        finished = true;
        await failWith(guard, a.auth, e);
        throw e;
      } finally {
        // The consumer stopped early (return() on the generator): the tool did not finish.
        if (!finished) await guard.complete(a.auth, { outcome: 'failed', error: 'Cancelled', eventReason: 'the stream was closed before it ended' });
      }
    };
    return { ...tool, execute } as T;
  }

  const execute = async (input: unknown, options: unknown): Promise<unknown> => {
    const a = await authorize(input);
    if ('blocked' in a) return a.blocked;
    let result: unknown;
    try {
      result = await inner.call(tool, input, options);
      // A plain function that returns a stream: read it to the end and return the last item, which
      // is what the AI SDK would use as the final result (preliminary results are not passed on).
      if (isAsyncIterable(result)) {
        let last: unknown;
        for await (const item of result) last = item;
        result = last;
      }
    } catch (e) {
      await failWith(guard, a.auth, e);
      throw e;
    }
    await guard.complete(a.auth, { outcome: 'done' });
    return result;
  };
  return { ...tool, execute } as T;
}

/**
 * Wrap every tool in an AI SDK tools object. `actions` maps tool names to a scope or a function
 * (input) => GuardAction. Throws when `actions` names a tool that is not in `tools`.
 */
export function guardTools<T extends Record<string, ExecutableTool>>(
  guard: ActionGuard,
  tools: T,
  opts: { actions?: { [K in keyof T]?: ToolActionSpec }; onBlock?: OnBlock } = {},
): T {
  const actions = (opts.actions ?? {}) as Record<string, ToolActionSpec | undefined>;
  const unknown = Object.keys(actions).filter((k) => !(k in tools));
  if (unknown.length) throw new RangeError(`actions given for tools that are not in the tools object: ${unknown.sort().join(', ')}`);
  const out: Record<string, ExecutableTool> = {};
  for (const [name, t] of Object.entries(tools)) {
    out[name] = guardTool(guard, name, t, { ...(actions[name] !== undefined ? { action: actions[name] } : {}), ...(opts.onBlock ? { onBlock: opts.onBlock } : {}) });
  }
  return out as T;
}

export { ActionBlocked, actionScope };
