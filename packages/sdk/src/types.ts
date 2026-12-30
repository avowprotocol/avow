import type { AvowVersion, Basis, CounterpartyType, Outcome } from './constants.js';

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
  v: AvowVersion;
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

/**
 * A signed tool description (§4.1): the operator vouches that the tool called
 * `name` (on `server`, when given) has exactly this description and input schema.
 */
export interface CardTool {
  name: string;
  /** toolDescriptionHash() of the tool's name, description and inputSchema. */
  description_hash: string;
  /** Where the tool lives: an MCP server URL or an Avow ID. Optional. */
  server?: string;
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
  /** Tool descriptions the operator signs (§4.1, added in 0.2). */
  tools?: CardTool[];
  /** This machine is an Avow Gateway (AP-0002 §1, draft): it signs and witnesses for agents that do not sign themselves. */
  gateway?: CardGateway;
  /** This agent's signing key is held by a gateway (AP-0002 §2, draft): verifiers show it as Wrapped, not Verified. */
  custody?: { gateway: string };
  /** Gateways this agent routes through while holding its own key (AP-0002 §3, draft). */
  gateways?: string[];
}

/** Channels a gateway can cover (AP-0002 §1). */
export type GatewayChannel = 'voice' | 'whatsapp' | 'sms' | 'email' | 'http' | 'mcp';
/**
 * How a gateway sees traffic (AP-0002 §1): `hook` (the platform reports every step, including tool
 * actions), `proxy` (it sits in the request path) or `sip` (it sees only call start and end).
 */
export type GatewayMode = 'hook' | 'sip' | 'proxy';

export interface CardGateway {
  channels: GatewayChannel[];
  mode: GatewayMode;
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

/** At most `count` contacts to the same person in any `days`-day window (§6.3, added in 0.2). */
export interface PerPersonLimit {
  count: number;
  days: number;
}

export interface GrantLimits {
  purposes?: string[] | null;
  channels?: string[] | null;
  hours?: HoursLimit | null;
  countries?: string[] | null;
  max_amount?: AmountLimit | null;
  max_contacts_per_day?: number | null;
  max_contacts_per_person?: PerPersonLimit | null;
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
  /**
   * The agent or machine this receipt is about, when a gateway (iss) signs it on that party's
   * behalf (AP-0002 §3, draft). Such a receipt is witnessed: it proves the gateway saw the action,
   * not that the subject signed anything.
   */
  subject?: string;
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
