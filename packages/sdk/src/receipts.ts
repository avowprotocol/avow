import { TYP } from './constants.js';
import { toAvowError, type AvowErrorCode } from './errors.js';
import { hash } from './hash.js';
import type { KeyResolver, ReceiptPayload } from './types.js';
import { verify } from './verify.js';

export interface ReceiptChainOptions {
  resolveKey: KeyResolver;
  now?: number;
}

export interface ReceiptChainResult {
  ok: boolean;
  /** Index of the first receipt that is invalid or does not follow its predecessor. */
  brokenAt?: number;
  code?: AvowErrorCode;
  reason?: string;
  /** Hash of the last receipt: the log head (§8). */
  head?: string;
}

/**
 * Verifies a run of consecutive receipts from one log (§8): every signature,
 * one `log` signed by its owner (iss == log), `seq` increasing by 1 and each `prev` equal to the hash of the
 * receipt before it. The run may start mid-log; a run starting at seq 1 must
 * have no prev.
 */
export async function verifyReceiptChain(receipts: string[], opts: ReceiptChainOptions): Promise<ReceiptChainResult> {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return { ok: false, brokenAt: 0, code: 'chain_empty', reason: 'no receipts were given' };
  }
  let previous: ReceiptPayload | null = null;
  let previousHash = '';
  for (const [i, jws] of receipts.entries()) {
    let payload: ReceiptPayload;
    try {
      ({ payload } = await verify(jws, { resolveKey: opts.resolveKey, expectTyp: TYP.receipt, ...(opts.now !== undefined ? { now: opts.now } : {}) }));
    } catch (err) {
      const e = toAvowError(err);
      return { ok: false, brokenAt: i, code: e.code, reason: `receipt[${i}]: ${e.message}` };
    }
    if (previous) {
      if (payload.log !== previous.log) {
        return { ok: false, brokenAt: i, code: 'log_mismatch', reason: `receipt[${i}] is in log ${payload.log}, not ${previous.log}` };
      }
      if (payload.seq !== previous.seq + 1) {
        return {
          ok: false,
          brokenAt: i,
          code: 'seq_gap',
          reason: `receipt[${i}] has seq ${payload.seq}, expected ${previous.seq + 1}: a receipt is missing or out of order`,
        };
      }
      if (payload.prev !== previousHash) {
        return {
          ok: false,
          brokenAt: i,
          code: 'prev_mismatch',
          reason: `receipt[${i}].prev does not match the hash of receipt[${i - 1}]: the earlier receipt was changed or replaced`,
        };
      }
    }
    // Only the log owner may write to its log; otherwise any valid key could extend someone else's chain.
    if (payload.iss !== payload.log) {
      return { ok: false, brokenAt: i, code: 'issuer_mismatch', reason: `receipt[${i}] is signed by ${payload.iss}, not by the log owner ${payload.log}` };
    }
    previous = payload;
    previousHash = await hash(jws);
  }
  return { ok: true, head: previousHash };
}
