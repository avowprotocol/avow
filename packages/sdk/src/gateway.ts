/**
 * Gateways, key custody and witnessed receipts: proposal AP-0002 (draft, not yet part of Avow Core).
 *
 * A gateway is a `machine` whose card has `gateway: {channels, mode}`. It signs and records for
 * agents that do not sign Avow objects themselves. An agent whose key the gateway holds says so in
 * its own card (`custody.gateway`); an agent that holds its own key but routes traffic through a
 * gateway lists it in `gateways`. A receipt the gateway signs about such an agent carries
 * `subject`: it proves the gateway saw the action, not that the agent signed it. Verifiers show
 * these as "Wrapped", never "Verified".
 */
import { SIP_GATEWAY_ACTIONS, TYP } from './constants.js';
import { AvowError, toAvowError, type AvowErrorCode } from './errors.js';
import { cardKeyResolver } from './resolvers.js';
import { createReceipt, type ReceiptInput } from './sign.js';
import type { CardPayload, KeyResolver, PartyRef, ReceiptPayload, Signer } from './types.js';
import { verify, type RevocationChecker } from './verify.js';

export type TrustLabel = { label: 'verified' } | { label: 'wrapped'; gateway: string };

/**
 * The label for an agent whose (verified) card you hold (AP-0002 §4): `wrapped` with the gateway's
 * ID when a gateway holds its key (`custody`), otherwise `verified`. Listing gateways in
 * `gateways` does not change the label: the agent still signs for itself.
 */
export function trustLabel(card: CardPayload): TrustLabel {
  const gw = card.custody?.gateway;
  return typeof gw === 'string' && gw ? { label: 'wrapped', gateway: gw } : { label: 'verified' };
}

/** The four public labels (roadmap "One trust layer for every agent", §3). */
export type StatusLabel = 'verified' | 'wrapped' | 'unverified' | 'reported';

export interface StatusInput {
  /** The agent's card, already verified. Absent or null when nothing was found. */
  card?: CardPayload | null;
  /** Its key, card or grant was revoked by its operator. */
  revoked?: boolean;
  /** Its operator pressed Stop. */
  stopped?: boolean;
  /**
   * Enough reports to warn people. What "enough" means (count, time window, response from the
   * company) is the registry's policy, not the SDK's: one report alone should not flip the label.
   */
  reported?: boolean;
}

/**
 * The status anyone sees for an agent, number, domain or tool server. Revoked, stopped and reported
 * win over everything; no card means `unverified` (no proof, which is not the same as bad).
 */
export function statusLabel(input: StatusInput = {}): StatusLabel {
  if (input.revoked || input.stopped || input.reported) return 'reported';
  if (!input.card) return 'unverified';
  return trustLabel(input.card).label;
}

/**
 * Plain wording for each label. "Unverified" never accuses: it only says there is no proof.
 * Apps may translate these; keep the meaning.
 */
export const STATUS_TEXT: Record<StatusLabel, { title: string; meaning: string; advice: string }> = {
  verified: {
    title: 'Verified',
    meaning: 'This agent signs for itself with a valid Avow key that has not been revoked.',
    advice: 'Go ahead, within the purpose shown.',
  },
  wrapped: {
    title: 'Wrapped',
    meaning: 'This agent is covered by an Avow Gateway run by a named company, which signs and records for it.',
    advice: 'Go ahead, within the purpose shown.',
  },
  unverified: {
    title: 'Unverified',
    meaning: 'There is no Avow proof for this. That does not mean it is bad, only that nothing can be checked.',
    advice: 'Be careful. Do not share codes, money or private data.',
  },
  reported: {
    title: 'Reported or revoked',
    meaning: 'People have reported it, or its operator revoked its key or stopped it.',
    advice: 'Stop. Do not continue.',
  },
};

export type WitnessedReceiptInput = ReceiptInput & { subject: string };

/**
 * Signs a witnessed receipt (AP-0002 §3): the gateway (signer) records an action of `subject` that
 * it saw. The receipt goes into the gateway's own log; pass the gateway's previous receipt as
 * `prev` to continue the chain.
 */
export async function createWitnessedReceipt(payload: WitnessedReceiptInput, gatewaySigner: Signer, prev?: string): Promise<string> {
  if (!payload || typeof payload.subject !== 'string' || !payload.subject) {
    throw new AvowError('invalid_payload', 'a witnessed receipt needs "subject": the Avow ID of the agent the gateway acted for');
  }
  if (payload.log !== undefined && payload.log !== gatewaySigner.iss) {
    throw new AvowError('log_mismatch', `a witnessed receipt goes into the gateway's own log (${gatewaySigner.iss}), not ${payload.log}`);
  }
  return createReceipt({ ...payload, log: gatewaySigner.iss }, gatewaySigner, prev);
}

export interface WitnessedReceiptOptions {
  /** Domain keys (e.g. wellKnownResolver()). Both cards are verified with it; never build it from the cards. */
  resolveKey: KeyResolver;
  /** The gateway's card JWS, signed by the gateway's operator. */
  gatewayCard: string;
  /** The subject's card JWS, signed by its operator. */
  subjectCard: string;
  now?: number;
  isRevoked?: RevocationChecker;
}

export type WitnessedReceiptResult =
  | {
      ok: true;
      label: 'wrapped';
      /** The gateway that signed and saw the action. */
      gateway: string;
      /** Who runs the gateway: shown as "Wrapped by <name>". */
      gatewayOperator: PartyRef;
      subject: string;
      receipt: ReceiptPayload;
    }
  | { ok: false; code: AvowErrorCode; reason: string };

/**
 * Verifies a witnessed receipt (AP-0002 §3). Checks, in order: both cards against the domain keys;
 * the receipt's signature (gateway keys from its verified card, or its domain); the receipt is
 * signed by that gateway, in the gateway's own log, and names a `subject`; the gateway card has
 * `gateway`; the subject card is the subject and names this gateway in `custody` or `gateways`
 * (`not_a_gateway` otherwise); a `sip` gateway only witnesses `call.start` and `call.end`
 * (`not_seen_by_gateway` otherwise).
 */
export async function verifyWitnessedReceipt(jws: string, opts: WitnessedReceiptOptions): Promise<WitnessedReceiptResult> {
  const fail = (code: AvowErrorCode, reason: string): WitnessedReceiptResult => ({ ok: false, code, reason });
  try {
    const base = { resolveKey: opts.resolveKey, ...(opts.now !== undefined ? { now: opts.now } : {}), ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) };
    const gw = (await verify(opts.gatewayCard, { ...base, expectTyp: TYP.card })).payload;
    const subj = (await verify(opts.subjectCard, { ...base, expectTyp: TYP.card })).payload;
    const receipt = (await verify(jws, { ...base, resolveKey: cardKeyResolver(gw, opts.resolveKey), expectTyp: TYP.receipt })).payload;

    if (!receipt.subject) return fail('invalid_payload', 'this receipt has no "subject": it is not a witnessed receipt (check it as a normal receipt)');
    if (receipt.iss !== gw.sub) return fail('issuer_mismatch', `the receipt is signed by ${receipt.iss}, not by the gateway ${gw.sub}`);
    if (receipt.log !== receipt.iss) return fail('log_mismatch', `a witnessed receipt must be in the gateway's own log (${receipt.iss}), not ${receipt.log}`);
    if (!gw.gateway) return fail('not_a_gateway', `${gw.sub} is not a gateway: its card has no "gateway"`);
    if (subj.sub !== receipt.subject) return fail('sub_mismatch', `the subject card is for ${subj.sub}, but the receipt is about ${receipt.subject}`);
    const named = subj.custody?.gateway === gw.sub || (subj.gateways ?? []).includes(gw.sub);
    if (!named) return fail('not_a_gateway', `${subj.sub} does not name ${gw.sub} as its gateway (in "custody" or "gateways")`);
    if (gw.gateway.mode === 'sip' && !(SIP_GATEWAY_ACTIONS as readonly string[]).includes(receipt.action)) {
      return fail('not_seen_by_gateway', `a sip gateway only sees ${SIP_GATEWAY_ACTIONS.join(' and ')}, so it cannot witness "${receipt.action}"`);
    }
    return { ok: true, label: 'wrapped', gateway: gw.sub, gatewayOperator: gw.operator, subject: subj.sub, receipt };
  } catch (err) {
    const e = toAvowError(err);
    return fail(e.code, e.message);
  }
}
