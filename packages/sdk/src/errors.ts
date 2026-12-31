/**
 * Stable, machine-readable error codes. They are shared with the conformance
 * vectors, so other implementations can compare results code by code.
 */
export type AvowErrorCode =
  // Parsing and signature (§3.3)
  | 'malformed'
  | 'bad_alg'
  | 'bad_typ'
  | 'missing_kid'
  | 'iss_mismatch'
  | 'unknown_key'
  | 'key_fetch_failed'
  | 'bad_signature'
  | 'bad_version'
  | 'iat_in_future'
  | 'expired'
  | 'missing_exp'
  | 'invalid_payload'
  | 'revoked'
  // Grant chains (§6)
  | 'chain_empty'
  | 'chain_broken'
  | 'chain_incomplete'
  | 'delegation_iss_mismatch'
  | 'delegation_not_allowed'
  | 'scope_widened'
  | 'limit_widened'
  | 'exp_widened'
  | 'untrusted_root'
  | 'sub_mismatch'
  | 'exceeds_card_scopes'
  // Action checks (§7, §9.1)
  | 'missing_header'
  | 'issuer_mismatch'
  | 'intent_mismatch'
  | 'grant_mismatch'
  | 'body_mismatch'
  | 'audience_mismatch'
  | 'scope_denied'
  | 'purpose_not_in_card'
  | 'purpose_not_allowed'
  | 'channel_not_allowed'
  | 'outside_hours'
  | 'country_not_allowed'
  | 'counterparty_not_allowed'
  | 'amount_exceeded'
  | 'principal_mismatch'
  | 'replay'
  | 'duplicate_intent'
  // Receipt chains (§8)
  | 'log_mismatch'
  | 'seq_gap'
  | 'prev_mismatch'
  // Tool descriptions (§4.1)
  | 'tool_not_listed'
  | 'tool_mismatch'
  // Gateways and witnessed receipts (AP-0002, draft)
  | 'not_a_gateway'
  | 'not_seen_by_gateway'
  // Transaction approvals (AP-0005, draft)
  | 'txn_expired'
  | 'approval_missing'
  | 'approval_mismatch'
  | 'approval_rejected'
  | 'approval_expired'
  | 'approver_not_authorised'
  | 'approver_limit_exceeded'
  | 'self_approval'
  | 'duplicate_approver'
  | 'no_approval_rule'
  | 'auth_required'
  | 'auth_insufficient'
  | 'auth_expired';

export class AvowError extends Error {
  readonly code: AvowErrorCode;
  constructor(code: AvowErrorCode, message: string) {
    super(message);
    this.name = 'AvowError';
    this.code = code;
  }
}

export function isAvowError(err: unknown): err is AvowError {
  return err instanceof AvowError;
}

/** Wraps unknown errors so callers always get a code and a readable message. */
export function toAvowError(err: unknown, fallback: AvowErrorCode = 'malformed'): AvowError {
  if (err instanceof AvowError) return err;
  const message = err instanceof Error ? err.message : String(err);
  return new AvowError(fallback, message);
}
