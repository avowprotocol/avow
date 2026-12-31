/**
 * The Avow action guard: checks every action an agent takes against its Avow Grant, asks a person
 * when the grant says so, and writes a signed receipt for each decision. Action names, limits and
 * check order follow AP-0001 (spec/proposals/AP-0001-computer-use-actions.md).
 *
 * This is the TypeScript twin of the Python `avow.guard.ActionGuard`: the same checks in the same
 * order, the same decision codes, the same receipt fields and the same events, so a team can move
 * between the two SDKs without surprises. Differences that come from the language: everything that
 * may wait (revocation checks, approvers, receipt signing) is async, and the guard is built with
 * `await ActionGuard.create(...)`.
 */
import type { AmountLimit, CardPayload, CounterpartyRef, Evidence, GrantPayload, KeyResolver, ReceiptPayload, Signer } from './types.js';
import type { Outcome } from './constants.js';
import { AvowError } from './errors.js';
import { decode } from './decode.js';
import { hash } from './hash.js';
import { withinHours } from './limits.js';
import { verifyReceiptChain, type ReceiptChainResult } from './receipts.js';
import { scopeAllowed } from './scopes.js';
import { createReceipt } from './sign.js';
import { validateCounterparty } from './validate.js';
import { verify, type RevocationChecker } from './verify.js';
import { verifyGrantChain } from './grants.js';

// ------------------------------------------------------------------------------------------------
// Data types
// ------------------------------------------------------------------------------------------------

/**
 * One thing the agent wants to do. `name` is a dotted verb (AP-0001 §1), `resource` where it
 * happens (host, app id or folder label). `target` is a short human description (a button label or
 * a tool name); it goes into the receipt, so never put typed text, arguments or secrets in it.
 */
export interface GuardAction {
  name: string;
  resource?: string | null;
  target?: string | null;
  amount?: AmountLimit | null;
  /** Extra receipt detail. Keys the guard sets itself (code, reason, target, ...) win. */
  detail?: Record<string, unknown>;
}

/** The scope an action exercises: `name`, or `name:resource`. */
export function actionScope(a: GuardAction): string {
  return a.resource ? `${a.name}:${a.resource}` : a.name;
}

/** A one-line description for people (approval prompts, alerts). */
export function describeAction(a: GuardAction): string {
  const parts = [actionScope(a)];
  if (a.target) parts.push(`(${a.target})`);
  if (a.amount) parts.push(`${a.amount.value} ${a.amount.currency}`);
  return parts.join(' ');
}

export type DecisionOutcome = 'allow' | 'deny' | 'confirm';

/** The guard's answer for one action. */
export class GuardDecision {
  constructor(
    readonly action: GuardAction,
    readonly outcome: DecisionOutcome,
    /** Stable reason code, e.g. scope_denied, outside_hours (null when allowed). */
    readonly code: string | null = null,
    /** Human-readable reason. */
    readonly reason: string = '',
  ) {}

  get allowed(): boolean {
    return this.outcome === 'allow';
  }

  get needsConfirmation(): boolean {
    return this.outcome === 'confirm';
  }
}

/**
 * A person's answer to a confirmation request. `by` is a counterparty reference (§5.2), for
 * example `{type: 'tel', value: '+919800000000'}` or `{type: 'avow', value: '<id>'}`.
 */
export interface Approval {
  approved: boolean;
  by?: CounterpartyRef | { type: string; value: string } | null;
  note?: string;
}

/** Thrown by `perform()` when an action is denied or not approved. */
export class ActionBlocked extends Error {
  constructor(readonly decision: GuardDecision) {
    super(`${actionScope(decision.action)}: ${decision.code}: ${decision.reason}`);
    this.name = 'ActionBlocked';
  }
}

/** The guard could not start: the card or grant chain did not verify. */
export class GuardSetupError extends Error {
  constructor(
    readonly code: string,
    readonly reason: string,
  ) {
    super(`${code}: ${reason}`);
    this.name = 'GuardSetupError';
  }
}

export type Approver = (action: GuardAction, decision: GuardDecision) => Approval | Promise<Approval>;

/** Every event the guard emits. Field names match the Python SDK and Avow Monitor. */
export interface GuardEvent {
  type: 'blocked' | 'needs_approval' | 'approved' | 'rejected' | 'done' | 'failed' | 'limit_near' | 'stopped' | 'bypassed';
  agent: string;
  agent_name: string | null;
  action: string | null;
  target: string | null;
  code: string | null;
  reason: string;
  at: number;
}

export type GuardEventHandler = (event: GuardEvent) => void;

/** Default approver: nobody is asked, so actions that need confirmation are not taken. */
export const denyAllApprover: Approver = () => ({ approved: false, note: 'no approver configured' });

// ------------------------------------------------------------------------------------------------
// Receipt log
// ------------------------------------------------------------------------------------------------

const csvCell = (value: unknown): string => {
  const text = value === null || value === undefined ? '' : String(value);
  // A cell starting with one of these is a formula to Excel and Sheets (CSV injection).
  return /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
};

const csvQuote = (cell: string): string => (/[",\n\r]/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell);

export interface ReceiptLogOptions {
  /** Receipts already written (JWSs, oldest first), e.g. read back from a file. */
  receipts?: string[];
  /**
   * Called with each new receipt JWS after it is signed, before `append` returns. Use it to persist
   * the log (one JWS per line), e.g. `(jws) => appendFileSync(path, jws + '\n')`. If it throws,
   * `append` throws too and the receipt is not kept.
   */
  onAppend?: (jws: string) => void | Promise<void>;
}

/**
 * An append-only log of signed Avow Receipts (§8). Each receipt is chained to the one before it
 * (seq + prev hash), so removing, editing or reordering one is detected by `verify()`. The log lives
 * in memory; `onAppend` persists it, and `ReceiptLog.fromLines(text)` reads a saved log back.
 */
export class ReceiptLog {
  private items: string[];
  private readonly onAppend: ReceiptLogOptions['onAppend'];
  private tail: Promise<unknown> = Promise.resolve();

  constructor(opts: ReceiptLogOptions = {}) {
    this.items = [...(opts.receipts ?? [])];
    this.onAppend = opts.onAppend;
  }

  /** A log from JSON-lines text (one receipt JWS per line; blank lines are skipped). */
  static fromLines(text: string, opts: Omit<ReceiptLogOptions, 'receipts'> = {}): ReceiptLog {
    return new ReceiptLog({ ...opts, receipts: text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) });
  }

  get length(): number {
    return this.items.length;
  }

  get receipts(): string[] {
    return [...this.items];
  }

  get last(): string | null {
    return this.items.at(-1) ?? null;
  }

  /** Signs and appends a receipt. Appends are serialised, so concurrent calls keep the chain intact. */
  append(payload: Record<string, unknown>, signer: Signer, now?: number): Promise<string> {
    const run = this.tail.then(async () => {
      const body: Record<string, unknown> = { ...payload };
      if (now !== undefined && body.iat === undefined) body.iat = now;
      let prev: string | undefined = this.items.at(-1);
      if (prev !== undefined && decode<ReceiptPayload>(prev).payload.log !== signer.iss) prev = undefined; // another agent's log: new chain
      const jws = await createReceipt(body as never, signer, prev);
      if (this.onAppend) await this.onAppend(jws);
      this.items.push(jws);
      return jws;
    });
    this.tail = run.catch(() => undefined);
    return run;
  }

  /** Decoded payloads, oldest first (not verified: use `verify()` for that). */
  entries(): ReceiptPayload[] {
    return this.items.map((j) => decode<ReceiptPayload>(j).payload);
  }

  /** Checks every signature and the hash chain. */
  verify(resolveKey: KeyResolver, now?: number): Promise<ReceiptChainResult> {
    return verifyReceiptChain(this.items, { resolveKey, ...(now !== undefined ? { now } : {}) });
  }

  /**
   * One CSV row per receipt, oldest first, with the same columns as the Python SDK. Nothing is
   * verified unless `resolveKey` is given: then the chain is checked once and `verified` says
   * whether it held.
   */
  async toCsv(resolveKey?: KeyResolver): Promise<string> {
    const verified = resolveKey ? ((await verifyReceiptChain(this.items, { resolveKey })).ok ? 'yes' : 'no') : '';
    const rows = [['time', 'action', 'outcome', 'code', 'reason', 'target', 'seq', 'confirmed', 'verified']];
    for (const p of this.entries()) {
      const d = (p.detail ?? {}) as Record<string, unknown>;
      rows.push([
        new Date(Number(p.iat ?? 0) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
        csvCell(p.action),
        csvCell(p.outcome),
        csvCell(d.code),
        csvCell(d.reason),
        csvCell(d.target),
        String(p.seq ?? ''),
        p.confirmed_by || d.approved_by ? 'True' : 'False',
        verified,
      ]);
    }
    return rows.map((r) => r.map(csvQuote).join(',')).join('\n') + '\n';
  }
}

// ------------------------------------------------------------------------------------------------
// The guard
// ------------------------------------------------------------------------------------------------

export interface ActionGuardOptions {
  /** Grant JWSs, leaf first (a single root grant is the usual case). */
  grants: string[];
  /** The agent's Agent Card JWS. */
  card: string;
  /** The agent's own key; it signs the receipts. `iss` must be the card's `sub`. */
  signer: Signer;
  resolveKey: KeyResolver;
  /** Where receipts go. Default: a new in-memory log. */
  receipts?: ReceiptLog;
  /** Asked when the grant's `confirm` covers an action. Default: nobody, so the answer is no. */
  approver?: Approver;
  /**
   * Called with every event (blocked, needs_approval, approved, rejected, done, failed,
   * limit_near, stopped, bypassed): route it to email, WhatsApp or a dashboard.
   */
  onEvent?: GuardEventHandler;
  isRevoked?: RevocationChecker;
  /** Current time in Unix seconds (tests). */
  clock?: () => number;
  /** Send `limit_near` when this share of max_actions_per_day is used (default 0.8). */
  limitWarningRatio?: number;
}

/** What `authorize()` returns for an action that may now run. */
export interface Authorization {
  action: GuardAction;
  decision: GuardDecision;
  confirmedBy: Approval['by'] | null;
}

export interface CompleteOptions {
  outcome: 'done' | 'failed';
  /** The error's type name, for outcome "failed" (never its message: it may hold user data). */
  error?: string;
  /** Extra evidence items ({type, hash: "sha256:..."}). */
  evidence?: Evidence[];
  /** Human-readable reason for the event of a failure (not put in the receipt). */
  eventReason?: string;
}

const errorName = (e: unknown): string => {
  if (e instanceof Error) return e.constructor?.name && e.constructor.name !== 'Error' ? e.constructor.name : e.name;
  return typeof e;
};

/**
 * Enforces one agent's effective grant on every action.
 *
 *     const guard = await ActionGuard.create({ grants: [grant], card, signer, resolveKey, approver });
 *     await guard.perform({ name: 'payment.initiate', amount: { value: 499, currency: 'INR' } }, () => pay());
 */
export class ActionGuard {
  /** Verified Agent Card payload. */
  card!: CardPayload;
  /** The effective grant (limits and confirmations inherited down the chain). */
  grant!: GrantPayload;
  limits!: Record<string, unknown>;
  readonly log: ReceiptLog;

  private grantRef!: string;
  private stoppedReason: string | null = null;
  private minute: number[] = [];
  private dayKey: string | null = null;
  private dayCount = 0;
  private warnedDay = false;
  private readonly listeners: GuardEventHandler[] = [];
  private readonly approver: Approver;
  private readonly clock: () => number;
  private readonly warnRatio: number;

  private constructor(private readonly opts: ActionGuardOptions) {
    this.approver = opts.approver ?? denyAllApprover;
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    this.warnRatio = opts.limitWarningRatio ?? 0.8;
    this.log = opts.receipts ?? new ReceiptLog();
  }

  /** Verifies the card and the grant chain, then returns a ready guard. Throws GuardSetupError. */
  static async create(opts: ActionGuardOptions): Promise<ActionGuard> {
    const g = new ActionGuard(opts);
    await g.load();
    return g;
  }

  private async load(): Promise<void> {
    const now = Math.floor(this.clock());
    const rev = this.opts.isRevoked ? { isRevoked: this.opts.isRevoked } : {};
    let card: CardPayload;
    try {
      card = (await verify(this.opts.card, { resolveKey: this.opts.resolveKey, now, expectTyp: 'avow-card+jwt', ...rev })).payload;
    } catch (e) {
      if (e instanceof AvowError) throw new GuardSetupError(e.code, `agent card: ${e.message}`);
      throw e;
    }
    if (this.opts.signer.iss !== card.sub) {
      throw new GuardSetupError('sub_mismatch', `the signer ${this.opts.signer.iss} is not the card's agent ${card.sub}`);
    }
    const result = await verifyGrantChain(this.opts.grants, { resolveKey: this.opts.resolveKey, now, card, ...rev });
    if (!result.ok || !result.effective) throw new GuardSetupError(result.code ?? 'invalid_grant', result.reason ?? 'grant chain did not verify');
    this.card = card;
    this.grant = { ...result.effective };
    this.limits = { ...(result.effective.limits ?? {}) };
    this.grantRef = await hash(this.opts.grants[0]!);
  }

  /** The agent's Agent Card as given (a JWS). */
  get cardJws(): string {
    return this.opts.card;
  }

  /** Re-verify card and grants, for example after a revocation list update. */
  refresh(): Promise<void> {
    return this.load();
  }

  // -- kill switch --------------------------------------------------------------------------------

  /** Refuse every further action until `resume()`. Actions waiting for approval are refused too. */
  stop(reason = 'stopped by operator'): void {
    this.stoppedReason = reason;
    this.emit('stopped', null, 'stopped', reason);
  }

  resume(): void {
    this.stoppedReason = null;
  }

  get stopped(): boolean {
    return this.stoppedReason !== null;
  }

  // -- decisions ----------------------------------------------------------------------------------

  /** Decide without acting, counting or recording anything (AP-0001 §3, steps 1-8). */
  check(action: GuardAction): Promise<GuardDecision> {
    return this.decide(action, false);
  }

  private async revoked(): Promise<boolean> {
    return this.opts.isRevoked ? this.opts.isRevoked(this.grant.iss ?? '', this.grant.jti ?? '') : false;
  }

  private async decide(action: GuardAction, count: boolean): Promise<GuardDecision> {
    const deny = (code: string, reason: string) => new GuardDecision(action, 'deny', code, reason);
    if (this.stoppedReason !== null) return deny('stopped', this.stoppedReason);
    if (this.clock() >= (this.grant.exp ?? 0)) return deny('expired', "the agent's grant has expired");
    if (await this.revoked()) return deny('revoked', "the agent's grant has been revoked");
    // Everything below runs without awaiting, so the rate check and the count happen together.
    if (this.stoppedReason !== null) return deny('stopped', this.stoppedReason);
    const now = this.clock();
    const scope = actionScope(action);
    const denyList = (this.limits.deny as string[] | undefined) ?? [];
    if (denyList.length && scopeAllowed(denyList, scope)) return deny('scope_denied', `${scope} is on the grant's deny list`);
    if (!scopeAllowed(this.grant.scopes ?? [], scope)) return deny('scope_denied', `the grant does not allow ${scope}`);
    const hours = this.limits.hours as { tz: string; from: string; to: string } | undefined | null;
    if (hours && !withinHours(Math.floor(now), hours)) return deny('outside_hours', `allowed only ${hours.from}-${hours.to} ${hours.tz}`);
    const cap = this.limits.max_amount as AmountLimit | undefined | null;
    if (cap && action.amount) {
      if (action.amount.currency !== cap.currency || Number(action.amount.value ?? 0) > Number(cap.value ?? 0)) {
        return deny('amount_exceeded', `over the limit of ${cap.value} ${cap.currency} per action`);
      }
    }
    const rate = this.rateCheck(now);
    if (rate !== null) return deny('rate_limited', rate);
    if (count) this.count(now);
    if (scopeAllowed(this.grant.confirm ?? [], scope)) return new GuardDecision(action, 'confirm', null, `${scope} needs a person's approval`);
    return new GuardDecision(action, 'allow');
  }

  /**
   * The checks that can change while an action waits for approval (stop, expiry, revocation).
   * Limits are not applied again: the action was already counted.
   */
  private async recheck(action: GuardAction): Promise<GuardDecision | null> {
    if (this.stoppedReason !== null) return new GuardDecision(action, 'deny', 'stopped', this.stoppedReason);
    if (this.clock() >= (this.grant.exp ?? 0)) return new GuardDecision(action, 'deny', 'expired', "the agent's grant expired while waiting for approval");
    if (await this.revoked()) return new GuardDecision(action, 'deny', 'revoked', "the agent's grant was revoked while waiting for approval");
    return null;
  }

  private day(now: number): string {
    const tz = (this.limits.hours as { tz?: string } | undefined | null)?.tz;
    const at = new Date(now * 1000);
    if (tz) {
      try {
        return new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(at);
      } catch {
        // unknown time zone: fall back to UTC, as the Python SDK does
      }
    }
    return at.toISOString().slice(0, 10);
  }

  private rateCheck(now: number): string | null {
    const perMin = this.limits.max_actions_per_minute as number | undefined | null;
    this.minute = this.minute.filter((t) => t > now - 60);
    if (perMin !== undefined && perMin !== null && this.minute.length >= Math.trunc(perMin)) return `more than ${perMin} actions in a minute`;
    const perDay = this.limits.max_actions_per_day as number | undefined | null;
    const day = this.day(now);
    if (day !== this.dayKey) {
      this.dayKey = day;
      this.dayCount = 0;
      this.warnedDay = false;
    }
    if (perDay !== undefined && perDay !== null && this.dayCount >= Math.trunc(perDay)) return `daily limit of ${perDay} actions reached`;
    return null;
  }

  private count(now: number): void {
    this.minute.push(now);
    this.dayCount += 1;
    const perDay = this.limits.max_actions_per_day as number | undefined | null;
    if (perDay && !this.warnedDay && this.dayCount >= this.warnRatio * Math.trunc(perDay)) {
      this.warnedDay = true;
      this.emit('limit_near', null, 'limit_near', `${this.dayCount} of ${perDay} actions used today`);
    }
  }

  // -- acting -------------------------------------------------------------------------------------

  /**
   * The first half of `perform()`, for connectors that cannot hand the guard a function (streams,
   * callbacks): check, count, ask for approval when needed, and re-check after approval. Throws
   * ActionBlocked (after recording a "denied" receipt) when the action must not run. Call
   * `complete()` once the action has finished.
   */
  async authorize(action: GuardAction): Promise<Authorization> {
    const decision = await this.decide(action, true);
    if (decision.outcome === 'deny') {
      await this.record(action, 'denied', decision);
      this.emit('blocked', action, decision.code, decision.reason);
      throw new ActionBlocked(decision);
    }
    let confirmedBy: Approval['by'] | null = null;
    if (decision.outcome === 'confirm') {
      this.emit('needs_approval', action, null, decision.reason);
      let approval: Approval;
      try {
        approval = await this.approver(action, decision);
      } catch (e) {
        approval = { approved: false, note: `the approver failed (${errorName(e)})` };
      }
      if (!approval.approved) {
        const refused = new GuardDecision(action, 'deny', 'not_confirmed', approval.note || 'the person did not approve');
        await this.record(action, 'denied', refused);
        this.emit('rejected', action, refused.code, refused.reason);
        throw new ActionBlocked(refused);
      }
      confirmedBy = approval.by ?? null;
      this.emit('approved', action, null, approval.note || 'approved');
      // Waiting for a person can take minutes: Stop, expiry or revocation in that time still wins.
      const late = await this.recheck(action);
      if (late !== null) {
        await this.record(action, 'denied', late, { confirmedBy });
        this.emit('blocked', action, late.code, late.reason);
        throw new ActionBlocked(late);
      }
    }
    return { action, decision, confirmedBy };
  }

  /** The second half of `perform()`: record the result of an authorized action. */
  async complete(auth: Authorization, opts: CompleteOptions): Promise<string> {
    const jws = await this.record(auth.action, opts.outcome, auth.decision, {
      confirmedBy: auth.confirmedBy,
      ...(opts.evidence ? { evidence: opts.evidence } : {}),
      ...(opts.error ? { error: opts.error } : {}),
    });
    if (opts.outcome === 'done') this.emit('done', auth.action, null, '');
    else this.emit('failed', auth.action, 'failed', opts.eventReason ?? opts.error ?? 'failed');
    return jws;
  }

  /**
   * Check `action`, ask for approval if needed, run `fn()` and record a receipt. Throws
   * ActionBlocked when the action is denied or not approved; re-throws fn's errors after recording
   * outcome "failed". `evidence` returns extra evidence items after fn runs.
   */
  async perform<T>(action: GuardAction, fn: () => T | Promise<T>, opts: { evidence?: () => Evidence[] | Promise<Evidence[]> } = {}): Promise<T> {
    const auth = await this.authorize(action);
    let result: T;
    try {
      result = await fn();
    } catch (e) {
      const name = errorName(e);
      await this.complete(auth, { outcome: 'failed', error: name, eventReason: `${name}: ${e instanceof Error ? e.message : String(e)}` });
      throw e;
    }
    const evidence = opts.evidence ? await opts.evidence() : undefined;
    await this.complete(auth, { outcome: 'done', ...(evidence ? { evidence } : {}) });
    return result;
  }

  /**
   * Wraps an agent tool function: every call becomes an action.
   *
   *     const deleteFile = guard.guarded('file.delete', (path: string) => rm(path), { resource: () => 'downloads' });
   */
  guarded<A extends unknown[], R>(
    name: string,
    fn: (...args: A) => R | Promise<R>,
    opts: {
      resource?: (...args: A) => string | null | undefined;
      target?: (...args: A) => string | null | undefined;
      amount?: (...args: A) => AmountLimit | null | undefined;
    } = {},
  ): (...args: A) => Promise<R> {
    return (...args: A) =>
      this.perform(
        {
          name,
          resource: opts.resource ? (opts.resource(...args) ?? null) : null,
          target: opts.target ? (opts.target(...args) ?? null) : null,
          amount: opts.amount ? (opts.amount(...args) ?? null) : null,
        },
        () => fn(...args),
      );
  }

  /**
   * Record and alert an action that happened outside the guard's control (adapters call this when
   * they detect one). The receipt says "failed" with code "bypassed".
   */
  async reportViolation(action: GuardAction, decision: GuardDecision, reason: string): Promise<void> {
    const bypass = new GuardDecision(action, 'deny', 'bypassed', `${reason}: ${decision.reason}`);
    await this.record(action, 'failed', bypass);
    this.emit('bypassed', action, 'bypassed', bypass.reason);
  }

  // -- receipts and events ------------------------------------------------------------------------

  private record(
    action: GuardAction,
    outcome: Outcome,
    decision: GuardDecision,
    extra: { confirmedBy?: Approval['by'] | null; evidence?: Evidence[]; error?: string } = {},
  ): Promise<string> {
    const detail: Record<string, unknown> = { resource: action.resource ?? null };
    if (action.target) detail.target = action.target.slice(0, 200);
    if (action.amount) detail.amount = action.amount;
    if (decision.code) detail.code = decision.code;
    if (decision.reason && outcome !== 'done') detail.reason = decision.reason.slice(0, 300);
    if (extra.error) detail.error = extra.error;
    for (const [k, v] of Object.entries(action.detail ?? {})) if (!(k in detail)) detail[k] = v;
    const payload: Record<string, unknown> = { action: actionScope(action), outcome, grant: this.grantRef, detail };
    if (extra.confirmedBy) {
      try {
        validateCounterparty(extra.confirmedBy, 'confirmed_by');
        payload.confirmed_by = extra.confirmedBy;
      } catch (e) {
        if (!(e instanceof AvowError)) throw e;
        detail.approved_by = String((extra.confirmedBy as { value?: unknown }).value ?? '').slice(0, 100);
      }
    }
    if (extra.evidence?.length) payload.evidence = extra.evidence;
    return this.log.append(payload, this.opts.signer, Math.floor(this.clock()));
  }

  /** Also send every event to `handler` (Avow Monitor links use this). */
  addListener(handler: GuardEventHandler): void {
    this.listeners.push(handler);
  }

  private emit(type: GuardEvent['type'], action: GuardAction | null, code: string | null, reason: string): void {
    const handlers = [...(this.opts.onEvent ? [this.opts.onEvent] : []), ...this.listeners];
    if (!handlers.length) return;
    const event: GuardEvent = {
      type,
      agent: this.card.sub,
      agent_name: this.card.name ?? null,
      action: action ? actionScope(action) : null,
      target: action?.target ?? null,
      code,
      reason,
      at: Math.floor(this.clock()),
    };
    for (const h of handlers) {
      try {
        h(event);
      } catch {
        // an alert channel failing must never let an action through or crash the agent
      }
    }
  }
}
