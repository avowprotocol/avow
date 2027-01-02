/**
 * Transaction-bound approvals and maker-checker rules (proposal AP-0005, DRAFT, not normative).
 *
 * A maker signs the exact transaction (`decision: "submit"`); approvers sign the same transaction
 * (`"approve"` or `"reject"`). Each signature covers every field (beneficiary, amount, currency,
 * purpose, expiry, nonce), so a transaction changed after approval no longer matches. The rules
 * that decide how many approvals are needed live in the maker's grant (`limits.approvals`), and an
 * approver's authority is an ordinary grant with the scope `payment.approve[:<role>]`.
 *
 * Everything here is deterministic. Risk scores or language models may advise a person; they
 * never decide (AP-0005 §8).
 */
import {
  APPROVE_SCOPE,
  ASSURANCE_LEVELS,
  DEFAULT_APPROVAL_AUTH_MAX_AGE_SECONDS,
  MAX_IAT_SKEW_SECONDS,
  TXN_FIELDS,
  TYP,
  VERSION,
  type AssuranceLevel,
} from './constants.js';
import { nowSeconds, uuid } from './encoding.js';
import { AvowError, toAvowError, type AvowErrorCode } from './errors.js';
import { verifyGrantChain } from './grants.js';
import { hash, hashRef } from './hash.js';
import type { ReplayStore } from './replay.js';
import { scopeAllowed } from './scopes.js';
import { createReceipt, signObject } from './sign.js';
import { canonicalJson } from './tools.js';
import type { ApprovalAuth, ApprovalPayload, ApprovalRule, Evidence, GrantPayload, KeyResolver, Signer, Transaction } from './types.js';
import { validateApprovalRules, validateTransaction } from './validate.js';
import { verify, type RevocationChecker } from './verify.js';

// ---- Hashes ------------------------------------------------------------------------------------

/**
 * Salted hash of an account, UPI ID, IBAN… (AP-0005 §2.2): sha256 over the canonical JSON of
 * `{"n": <txn nonce>, "t": <type>, "v": <value>}`. The nonce makes hashes differ between
 * transactions. It does not stop someone who holds the transaction from testing a guessed account
 * number, so transactions and approvals are confidential; receipts carry only txn_hash.
 * `value` is the identifier exactly as the bank stores it (normalise it first, e.g. "HDFC0001234:50100012345678").
 */
export async function partyHash(type: string, value: string, nonce: string): Promise<string> {
  if (typeof type !== 'string' || !type || typeof value !== 'string' || !value || typeof nonce !== 'string' || !nonce) {
    throw new TypeError('partyHash needs a type, a value and the transaction nonce');
  }
  return hash(canonicalJson({ n: nonce, t: type, v: value }));
}

/** txn_hash (AP-0005 §2.3): sha256 over the canonical JSON of the whole transaction. Validates it first. */
export async function transactionHash(txn: Transaction): Promise<string> {
  validateTransaction(txn);
  return hash(canonicalJson(txn));
}

/** Top-level transaction fields whose values differ, in TXN_FIELDS order, then unknown fields sorted. */
export function txnDiff(a: Record<string, unknown>, b: Record<string, unknown>): string[] {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  const known = TXN_FIELDS as readonly string[];
  const order = [...known.filter((k) => keys.has(k)), ...[...keys].filter((k) => !known.includes(k)).sort()];
  const same = (k: string) => a[k] === undefined && b[k] === undefined
    ? true
    : a[k] !== undefined && b[k] !== undefined && canonicalJson(a[k]) === canonicalJson(b[k]);
  return order.filter((k) => !same(k));
}

// ---- Amounts -----------------------------------------------------------------------------------

const SCALE = 6;

/** A canonical decimal string as an integer number of millionths. */
function scaled(value: string): bigint {
  const [int, frac = ''] = value.split('.');
  return BigInt(int!) * 10n ** BigInt(SCALE) + BigInt((frac + '0'.repeat(SCALE)).slice(0, SCALE));
}

/** -1, 0 or 1. Both arguments are canonical decimal strings (validate first). */
export function compareAmounts(a: string, b: string): number {
  const x = scaled(a);
  const y = scaled(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

/**
 * A Core `max_amount.value` (a JSON number) as a canonical decimal string, or null when it cannot
 * be written without an exponent or more than 6 decimals. Write limits as plain decimals.
 */
export function numberToDecimal(n: number): string | null {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return null;
  const s = String(n);
  if (/e/i.test(s)) return null;
  const [int, frac = ''] = s.split('.');
  const f = frac.replace(/0+$/, '');
  if (f.length > SCALE) return null;
  return f ? `${int}.${f}` : int!;
}

// ---- Authentication ----------------------------------------------------------------------------

/** Methods that count for approvals. `voice` never counts for money (AP-0005 §5); unknown values are ignored. */
const APPROVAL_METHODS = new Set(['passcode', 'otp', 'passkey']);

/**
 * The authentication level of an approval, from its `amr` (§6.4 vocabulary plus `passkey`):
 * `passkey` (a WebAuthn assertion with user verification) or two distinct counted methods = high;
 * one counted method = low; none = null. `voice` is ignored, so it can never approve money.
 */
export function approvalAssurance(amr: readonly string[] | undefined): AssuranceLevel | null {
  const methods = new Set((amr ?? []).filter((m) => APPROVAL_METHODS.has(m)));
  if (methods.has('passkey') || methods.size >= 2) return 'high';
  return methods.size === 1 ? 'low' : null;
}

const levelRank = (l: string) => ASSURANCE_LEVELS.indexOf(l as AssuranceLevel);

// ---- Creating approvals ------------------------------------------------------------------------

export interface ApprovalInput {
  decision: 'submit' | 'approve' | 'reject';
  txn: Transaction;
  /** The signer's leaf grant (JWS or its hash). */
  grant: string;
  role?: string;
  auth?: ApprovalAuth;
  note?: string;
  display?: string;
  iat?: number;
  /** Default: the transaction's exp. */
  exp?: number;
  jti?: string;
}

/** Signs a maker's submission or an approver's decision over the exact transaction (AP-0005 §3). */
export async function createApproval(input: ApprovalInput, signer: Signer): Promise<string> {
  const txnHash = await transactionHash(input.txn);
  const iat = input.iat ?? nowSeconds();
  const payload: ApprovalPayload = {
    v: VERSION,
    iss: signer.iss,
    iat,
    exp: input.exp ?? input.txn.exp,
    jti: input.jti ?? uuid(),
    decision: input.decision,
    txn: input.txn,
    txn_hash: txnHash,
    grant: await hashRef(input.grant),
    ...(input.role !== undefined ? { role: input.role } : {}),
    ...(input.auth !== undefined ? { auth: input.auth } : {}),
    ...(input.note !== undefined ? { note: input.note } : {}),
    ...(input.display !== undefined ? { display: input.display } : {}),
  };
  return signObject(TYP.approval, payload, signer);
}

// ---- Checking a transaction --------------------------------------------------------------------

export interface CheckTransactionOptions {
  /** The maker's signed submission (decision "submit"). */
  submission: string;
  /** Approvers' signed decisions. */
  approvals?: string[];
  /** Grant chains (leaf first) of the maker and every approver; matched by the hash in each object's `grant`. */
  grants: string[][];
  /** Avow IDs allowed to issue root grants, normally the bank or company itself. Required. */
  trustedRoots: string[];
  resolveKey: KeyResolver;
  now?: number;
  isRevoked?: RevocationChecker;
  /** Remembers used nonces so the same transaction cannot run twice. Stored only when every check passes. */
  replay?: ReplayStore;
}

export interface ApproverInfo {
  id: string;
  role?: string;
  jti: string;
}

export interface CheckTransactionResult {
  ok: boolean;
  code?: AvowErrorCode;
  reason?: string;
  /** With approval_mismatch: the transaction fields that differ. */
  fields?: string[];
  /** Present once the transaction itself is valid. */
  txn_hash?: string;
  action?: string;
  maker?: { id: string; jti: string; grant: string };
  approvers?: ApproverInfo[];
  /** Indexes of the rules in limits.approvals that applied. */
  rules?: number[];
}

interface Verified {
  payload: ApprovalPayload;
}

class Deny extends Error {
  constructor(readonly code: AvowErrorCode, readonly reason: string, readonly fields?: string[]) {
    super(reason);
  }
}

async function verifyApproval(jws: string, label: string, opts: CheckTransactionOptions, now: number): Promise<Verified> {
  let payload: ApprovalPayload;
  try {
    payload = (await verify(jws, { resolveKey: opts.resolveKey, now, expectTyp: TYP.approval, ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) })).payload;
  } catch (err) {
    const e = toAvowError(err);
    throw new Deny(e.code === 'expired' ? 'approval_expired' : e.code, `${label}: ${e.message}`);
  }
  if ((await hash(canonicalJson(payload.txn))) !== payload.txn_hash) {
    throw new Deny('invalid_payload', `${label}: txn_hash does not match its own txn`);
  }
  return { payload };
}

async function chainFor(grantHash: string, chains: string[][]): Promise<string[] | null> {
  for (const c of chains) if (Array.isArray(c) && c.length && (await hash(c[0]!)) === grantHash) return c;
  return null;
}

/**
 * Decides whether a transaction may run (AP-0005 §6). Check order:
 * 1. the transaction is well-formed and not expired;
 * 2. the maker's submission verifies and covers exactly this transaction;
 * 3. the maker's grant chain (from a trusted root) covers the action and max_amount;
 * 4. each approval verifies, covers exactly this transaction, is not a rejection, is not by the
 *    maker, is not a second approval by the same person, and its signer's grant covers
 *    payment.approve[:role] and max_amount;
 * 5. every rule of the maker's limits.approvals that matches the amount has enough approvals in
 *    its roles, each with strong enough and fresh enough authentication;
 * 6. the nonce was not used before.
 * Any presented approval that fails is a denial: approvals are never silently skipped.
 */
export async function checkTransaction(txn: Transaction, opts: CheckTransactionOptions): Promise<CheckTransactionResult> {
  const now = opts.now ?? nowSeconds();
  let txnHash: string | undefined;
  let maker: CheckTransactionResult['maker'];
  const approvers: ApproverInfo[] = [];
  try {
    if (!opts || typeof opts.resolveKey !== 'function') throw new Deny('unknown_key', 'checkTransaction needs resolveKey');
    if (!Array.isArray(opts.trustedRoots) || opts.trustedRoots.length === 0) {
      throw new Deny('untrusted_root', 'checkTransaction needs trustedRoots (the bank or company that issues grants)');
    }
    // 1. Transaction
    try {
      txnHash = await transactionHash(txn);
    } catch (err) {
      throw new Deny('invalid_payload', toAvowError(err).message);
    }
    if (now >= txn.exp) throw new Deny('txn_expired', `the transaction expired ${now - txn.exp}s ago`);

    // 2. Maker's submission
    const sub = (await verifyApproval(opts.submission, 'submission', opts, now)).payload;
    if (sub.decision !== 'submit') throw new Deny('invalid_payload', `submission: decision must be "submit" (got "${sub.decision}")`);
    const subDiff = txnDiff(sub.txn, txn);
    if (subDiff.length) throw new Deny('approval_mismatch', `the transaction differs from what the maker submitted: ${subDiff.join(', ')}`, subDiff);

    // 3. Maker's authority
    const makerChain = await chainFor(sub.grant, opts.grants ?? []);
    if (!makerChain) throw new Deny('chain_empty', `no grant chain was given for the maker's grant ${sub.grant}`);
    const mg = await verifyGrantChain(makerChain, { resolveKey: opts.resolveKey, now, trustedRoots: opts.trustedRoots, ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) });
    if (!mg.ok) throw new Deny(mg.code ?? 'chain_broken', `maker: ${mg.reason}`);
    const makerGrant = mg.effective as GrantPayload;
    if (makerGrant.sub !== sub.iss) throw new Deny('sub_mismatch', `the maker's grant is for ${makerGrant.sub}, but the submission is signed by ${sub.iss}`);
    if (!scopeAllowed(makerGrant.scopes, txn.action)) throw new Deny('scope_denied', `the maker's grant does not include ${txn.action}`);
    const mmax = makerGrant.limits?.max_amount;
    if (mmax) {
      const cap = numberToDecimal(mmax.value);
      if (mmax.currency !== txn.amount.currency) throw new Deny('amount_exceeded', `the maker may move ${mmax.currency}, not ${txn.amount.currency}`);
      if (cap === null) throw new Deny('invalid_payload', `the maker's max_amount ${mmax.value} is not a plain decimal`);
      if (compareAmounts(txn.amount.value, cap) > 0) throw new Deny('amount_exceeded', `${txn.amount.value} ${txn.amount.currency} is above the maker's max_amount ${cap}`);
    }
    maker = { id: sub.iss, jti: sub.jti, grant: sub.grant };

    // 4. Approvals
    const approved: { p: ApprovalPayload }[] = [];
    const seen = new Set<string>();
    for (const [i, jws] of (opts.approvals ?? []).entries()) {
      const label = `approval[${i}]`;
      const a = (await verifyApproval(jws, label, opts, now)).payload;
      if (a.decision === 'submit') throw new Deny('invalid_payload', `${label}: only the maker submits; an approval must say "approve" or "reject"`);
      const diff = txnDiff(a.txn, txn);
      if (diff.length) throw new Deny('approval_mismatch', `${label} by ${a.iss} was given for a different transaction: ${diff.join(', ')} changed`, diff);
      if (a.decision === 'reject') throw new Deny('approval_rejected', `${label}: ${a.iss} rejected this transaction${a.note ? ` (${a.note})` : ''}`);
      if (a.iss === sub.iss) throw new Deny('self_approval', `${label}: the maker ${a.iss} cannot approve their own transaction`);
      if (seen.has(a.iss)) throw new Deny('duplicate_approver', `${label}: ${a.iss} has already approved; each approval must come from a different person`);
      seen.add(a.iss);
      const chain = await chainFor(a.grant, opts.grants ?? []);
      if (!chain) throw new Deny('approver_not_authorised', `${label}: no grant chain was given for ${a.iss}'s grant ${a.grant}`);
      const g = await verifyGrantChain(chain, { resolveKey: opts.resolveKey, now, trustedRoots: opts.trustedRoots, ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) });
      if (!g.ok) throw new Deny('approver_not_authorised', `${label}: ${a.iss}'s grant is not valid (${g.code}: ${g.reason})`);
      const eg = g.effective as GrantPayload;
      if (eg.sub !== a.iss) throw new Deny('approver_not_authorised', `${label}: the grant is for ${eg.sub}, but the approval is signed by ${a.iss}`);
      const needed = a.role ? `${APPROVE_SCOPE}:${a.role}` : APPROVE_SCOPE;
      if (!scopeAllowed(eg.scopes, needed)) throw new Deny('approver_not_authorised', `${label}: ${a.iss}'s grant does not include ${needed}`);
      const amax = eg.limits?.max_amount;
      if (amax) {
        const cap = numberToDecimal(amax.value);
        if (amax.currency !== txn.amount.currency || cap === null || compareAmounts(txn.amount.value, cap) > 0) {
          throw new Deny('approver_limit_exceeded', `${label}: ${a.iss} may approve up to ${amax.value} ${amax.currency}, not ${txn.amount.value} ${txn.amount.currency}`);
        }
      }
      approved.push({ p: a });
      approvers.push({ id: a.iss, ...(a.role ? { role: a.role } : {}), jti: a.jti });
    }

    // 5. Rules
    const rules = makerGrant.limits?.approvals as ApprovalRule[] | undefined | null;
    const applied: number[] = [];
    if (rules !== undefined && rules !== null) {
      try {
        validateApprovalRules(rules);
      } catch (err) {
        throw new Deny('invalid_payload', toAvowError(err).message);
      }
      const amt = txn.amount.value;
      rules.forEach((r, idx) => {
        if (r.currency !== txn.amount.currency) return;
        if (r.over !== undefined && compareAmounts(amt, r.over) <= 0) return;
        if (r.up_to !== undefined && compareAmounts(amt, r.up_to) > 0) return;
        applied.push(idx);
      });
      if (!applied.length) throw new Deny('no_approval_rule', `no approval rule covers ${amt} ${txn.amount.currency}, so the transaction cannot run`);
      for (const idx of applied) {
        const r = rules[idx]!;
        const min = r.min_assurance ?? 'high';
        const maxAge = r.max_auth_age_seconds ?? DEFAULT_APPROVAL_AUTH_MAX_AGE_SECONDS;
        const eligible = approved.filter(({ p }) => !r.roles || (p.role !== undefined && r.roles.includes(p.role)));
        for (const { p } of eligible) {
          if (!p.auth) throw new Deny('auth_required', `the approval by ${p.iss} carries no authentication, but rule ${idx} needs ${min} assurance`);
          const level = approvalAssurance(p.auth.amr);
          if (level === null || levelRank(level) < levelRank(min)) {
            throw new Deny('auth_insufficient', `the approval by ${p.iss} is ${level ?? 'unauthenticated'} (${p.auth.amr.join(', ') || 'no methods'}), but rule ${idx} needs ${min}; voice never counts for money`);
          }
          if (p.auth.auth_at > p.iat + MAX_IAT_SKEW_SECONDS || p.iat - p.auth.auth_at > maxAge) {
            throw new Deny('auth_expired', `the approval by ${p.iss} was signed ${p.iat - p.auth.auth_at}s after its authentication (max ${maxAge}s)`);
          }
        }
        if (eligible.length < r.count) {
          const who = r.roles ? ` in role ${r.roles.join(' or ')}` : '';
          throw new Deny('approval_missing', `rule ${idx} needs ${r.count} approval(s)${who} for ${amt} ${txn.amount.currency}; ${eligible.length} given`);
        }
      }
    }

    // 6. Replay
    if (opts.replay) {
      const prior = await opts.replay.putIfAbsent(`avow:txn:${txn.nonce}`, txnHash, txn.exp, now);
      if (prior !== null) throw new Deny('replay', `the transaction nonce ${txn.nonce} was already used`);
    }
    return { ok: true, txn_hash: txnHash, action: txn.action, maker, approvers, rules: applied };
  } catch (err) {
    const d = err instanceof Deny ? err : new Deny(toAvowError(err).code, toAvowError(err).message);
    return {
      ok: false,
      code: d.code,
      reason: d.reason,
      ...(d.fields ? { fields: d.fields } : {}),
      ...(txnHash ? { txn_hash: txnHash, action: txn.action } : {}),
      ...(maker ? { maker } : {}),
      ...(approvers.length ? { approvers } : {}),
    };
  }
}

// ---- Receipts ----------------------------------------------------------------------------------

export interface TransactionReceiptOptions {
  signer: Signer;
  /** For an allowed transaction: "done" once it ran, "failed" if the bank system refused it. Denials are always "denied". */
  outcome?: 'done' | 'failed';
  /** The previous receipt of the same log. */
  prev?: string;
  evidence?: Evidence[];
  /** A bank reference for the executed payment (not an account number). */
  execution_ref?: string;
  display?: string;
}

/**
 * Signs the receipt for a checked transaction (Core §8, §8.1): `detail` holds txn_hash, the
 * approval jtis and, for a denial, `code` / `reason` (and `fields` on a mismatch). It never holds
 * account numbers or the transaction itself.
 */
export async function createTransactionReceipt(result: CheckTransactionResult, opts: TransactionReceiptOptions): Promise<string> {
  if (!result.txn_hash || !result.action) throw new AvowError('invalid_payload', 'only a check of a well-formed transaction can be receipted');
  const detail: Record<string, unknown> = {
    txn_hash: result.txn_hash,
    ...(result.maker ? { maker: result.maker.id, submission: result.maker.jti } : {}),
    approvals: (result.approvers ?? []).map((a) => a.jti),
  };
  if (!result.ok) {
    detail.code = result.code;
    detail.reason = result.reason;
    if (result.fields) detail.fields = result.fields;
  } else if (opts.execution_ref) {
    detail.execution_ref = opts.execution_ref;
  }
  return createReceipt(
    {
      action: result.action,
      outcome: result.ok ? (opts.outcome ?? 'done') : 'denied',
      ...(result.maker ? { grant: result.maker.grant } : {}),
      detail,
      ...(opts.evidence ? { evidence: opts.evidence } : {}),
      ...(opts.display ? { display: opts.display } : {}),
    } as never,
    opts.signer,
    opts.prev,
  );
}
