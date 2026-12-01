import type { Basis, CounterpartyType, Outcome } from './constants.js';

export type Jwk = Record<string, unknown>;
export interface JwkSet {
  keys: Jwk[];
}

/** A signing identity: a private Ed25519 JWK, its key ID and the signer's Avow ID. */
export interface Signer {
  privateJwk: Jwk;
  kid: string;
  iss: string;
}

/** Finds the public key for a signer's Avow ID and key ID, or null when unknown. */
export type KeyResolver = (iss: string, kid: string) => Promise<Jwk | null>;

export interface ProtectedHeader {
  alg: 'EdDSA';
  typ: string;
  kid: string;
  iss: string;
  [key: string]: unknown;
}

/** Fields every Avow payload has (§3.3). */
export interface BasePayload {
  v: 'avow/0.1';
  iss: string;
  iat: number;
  exp?: number;
  jti: string;
  display?: string;
}

/** A counterparty reference (§5.2). Either `value` or `hash` is set. */
export interface CounterpartyRef {
  type: CounterpartyType;
  value?: string;
  hash?: string;
}

export interface PartyRef {
  id: string;
  name?: string;
  domain?: string;
}

export interface CardChannel {
  type: string;
  numbers?: string[];
  endpoints?: string[];
  [key: string]: unknown;
}

export interface CardPayload extends BasePayload {
  sub: string;
  kind: 'agent' | 'machine';
  name: string;
  description?: string;
  operator: PartyRef;
  principal?: PartyRef;
  ai: boolean;
  model_disclosure?: string;
  version?: string;
  instructions_hash?: string;
  channels?: CardChannel[];
  purposes: string[];
  max_scopes: string[];
  keys?: JwkSet;
  policy_url?: string;
  contact?: Record<string, string>;
  opt_out?: { say?: string; url?: string };
}

export interface IntentPayload extends BasePayload {
  exp: number;
  to: CounterpartyRef;
  purpose: string;
  purpose_text?: string;
  on_behalf_of?: string;
  basis?: Basis;
  basis_ref?: string;
  channel?: string;
  ref?: string;
  grant?: string;
}

export interface HoursLimit {
  tz: string;
  from: string;
  to: string;
}

export interface AmountLimit {
  value: number;
  currency: string;
}

export interface GrantLimits {
  purposes?: string[] | null;
  channels?: string[] | null;
  hours?: HoursLimit | null;
  countries?: string[] | null;
  max_amount?: AmountLimit | null;
  max_contacts_per_day?: number | null;
  counterparties?: CounterpartyRef[] | null;
  [key: string]: unknown;
}

export interface GrantPayload extends BasePayload {
  exp: number;
  sub: string;
  scopes: string[];
  limits?: GrantLimits;
  confirm?: string[];
  parent?: string | null;
}

export interface EnvelopePayload extends BasePayload {
  exp: number;
  to: CounterpartyRef;
  intent: string;
  grant: string;
  action: string;
  body_hash: string;
  nonce: string;
}

export interface Evidence {
  type: string;
  hash: string;
  [key: string]: unknown;
}

export interface ReceiptPayload extends BasePayload {
  log: string;
  seq: number;
  prev?: string | null;
  envelope?: string;
  intent?: string;
  grant?: string;
  action: string;
  outcome: Outcome;
  confirmed_by?: CounterpartyRef;
  evidence?: Evidence[];
  detail?: Record<string, unknown>;
}

export type AnyPayload = CardPayload | IntentPayload | GrantPayload | EnvelopePayload | ReceiptPayload;

/** Payload input for the create* functions: v, iss, iat and jti are filled in when missing. */
export type PayloadInput<T extends BasePayload> = Omit<T, 'v' | 'iss' | 'iat' | 'jti'> &
  Partial<Pick<T, 'v' | 'iss' | 'iat' | 'jti'>>;

/** Intent input: `exp` is optional and defaults to one hour after `iat`. */
export type IntentInput = Omit<PayloadInput<IntentPayload>, 'exp'> & { exp?: number };

export interface VerifiedObject<P = AnyPayload> {
  header: ProtectedHeader;
  payload: P;
}
