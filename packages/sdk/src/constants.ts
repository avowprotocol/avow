/** The version written into new objects (§3.3). */
export const VERSION = 'avow/0.2';
/** Versions a verifier accepts (§3.4). Objects of every listed version are checked with the 0.2 rules. */
export const SUPPORTED_VERSIONS = ['avow/0.1', 'avow/0.2'] as const;
export type AvowVersion = (typeof SUPPORTED_VERSIONS)[number];

export const TYP = {
  card: 'avow-card+jwt',
  intent: 'avow-intent+jwt',
  grant: 'avow-grant+jwt',
  envelope: 'avow-env+jwt',
  receipt: 'avow-receipt+jwt',
} as const;

export type AvowTyp = (typeof TYP)[keyof typeof TYP];
export type ObjectType = keyof typeof TYP;

export const ALL_TYPS: readonly AvowTyp[] = Object.values(TYP);

/** Purpose codes (§5.3). `political` was added in 0.2. */
export const PURPOSES = [
  'appointment',
  'booking',
  'support',
  'sales_followup',
  'sales_cold',
  'payment_reminder',
  'payment_collection',
  'payment_initiate',
  'verification',
  'notification',
  'survey',
  'recruitment',
  'delivery',
  'claim',
  'emergency',
  'government_service',
  'research',
  'data_exchange',
  'delegation',
  'political',
] as const;
export type Purpose = (typeof PURPOSES)[number];

/**
 * Well-known scopes (§6.1). Scopes are an open set of dotted verbs; this list
 * is for discovery and autocompletion. `data.read` and `data.write` take a
 * `:<resource>` suffix, and any scope may end in `.*`.
 */
export const SCOPES = [
  'message.send',
  'call.place',
  'booking.request',
  'booking.create',
  'callback.schedule',
  'payment.initiate',
  'payment.refund',
  'data.read',
  'data.write',
  'agent.delegate',
  'optout.record',
] as const;
export type KnownScope = (typeof SCOPES)[number];

export const BASES = [
  'request',
  'consent',
  'contract',
  'legal_obligation',
  'vital_interest',
  'legitimate_interest',
] as const;
export type Basis = (typeof BASES)[number];

export const OUTCOMES = ['done', 'denied', 'failed', 'duplicate', 'cancelled'] as const;
export type Outcome = (typeof OUTCOMES)[number];

export const COUNTERPARTY_TYPES = ['tel', 'email', 'whatsapp', 'avow', 'url'] as const;
export type CounterpartyType = (typeof COUNTERPARTY_TYPES)[number];

export const CARD_KINDS = ['agent', 'machine'] as const;

/** Maximum allowed clock skew for `iat` (§3.3 step 4). */
export const MAX_IAT_SKEW_SECONDS = 300;
/** Default and recommended maximum envelope lifetime (§7). */
export const DEFAULT_ENVELOPE_TTL_SECONDS = 300;
/** Default intent lifetime when `exp` is not given. */
export const DEFAULT_INTENT_TTL_SECONDS = 3600;
export const MAX_DISPLAY_LENGTH = 280;
/** The scope a grant needs before it can have a delegated child grant (§6.2). */
export const DELEGATE_SCOPE = 'agent.delegate';

/** Channels an Avow Gateway can cover (AP-0002 §1, draft). */
export const GATEWAY_CHANNELS = ['voice', 'whatsapp', 'sms', 'rcs', 'email', 'http', 'mcp'] as const;
/** How a gateway sees traffic (AP-0002 §1, draft). */
export const GATEWAY_MODES = ['hook', 'sip', 'proxy'] as const;
/** The only actions a `sip`-mode gateway can witness: it sees call start and end, not tool actions (AP-0002 §3). */
export const SIP_GATEWAY_ACTIONS = ['call.start', 'call.end'] as const;
/** Most gateways one card may list in `gateways`. */
export const MAX_CARD_GATEWAYS = 16;
