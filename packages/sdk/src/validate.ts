import {
  BASES,
  CARD_KINDS,
  COUNTERPARTY_TYPES,
  GATEWAY_CHANNELS,
  GATEWAY_MODES,
  MAX_CARD_GATEWAYS,
  MAX_DISPLAY_LENGTH,
  OUTCOMES,
  PURPOSES,
  SUPPORTED_VERSIONS,
  TYP,
  type AvowTyp,
} from './constants.js';
import { AvowError } from './errors.js';
import { isHash } from './hash.js';
import { isAvowId, parseAvowId } from './ids.js';
import { isValidScope } from './scopes.js';
import { parseHours } from './limits.js';

type Obj = Record<string, unknown>;

function fail(path: string, message: string): never {
  throw new AvowError('invalid_payload', `${path} ${message}`);
}

function isObject(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function requireString(p: Obj, key: string, path: string): string {
  const v = p[key];
  if (typeof v !== 'string' || v.length === 0) fail(`${path}.${key}`, 'is required and must be a non-empty string');
  return v;
}

function optionalString(p: Obj, key: string, path: string): void {
  if (p[key] !== undefined && typeof p[key] !== 'string') fail(`${path}.${key}`, 'must be a string');
}

function requireAvowId(p: Obj, key: string, path: string): string {
  const v = p[key];
  if (!isAvowId(v)) fail(`${path}.${key}`, `must be an Avow ID like "avow:example.com:agent:name" (got ${JSON.stringify(v)})`);
  return v;
}

function optionalHash(p: Obj, key: string, path: string, allowNull = false): void {
  const v = p[key];
  if (v === undefined || (allowNull && v === null)) return;
  if (!isHash(v)) fail(`${path}.${key}`, `must be a hash "sha256:<base64url>" (got ${JSON.stringify(v)})`);
}

function requireHash(p: Obj, key: string, path: string): void {
  if (p[key] === undefined) fail(`${path}.${key}`, 'is required');
  optionalHash(p, key, path);
}

function isUnixTime(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function stringArray(v: unknown, path: string, check?: (s: string) => boolean, hint?: string): string[] {
  if (!Array.isArray(v)) fail(path, 'must be an array of strings');
  v.forEach((item, i) => {
    if (typeof item !== 'string') fail(`${path}[${i}]`, 'must be a string');
    if (check && !check(item)) fail(`${path}[${i}]`, `${JSON.stringify(item)} is not valid${hint ? `; ${hint}` : ''}`);
  });
  return v as string[];
}

const isPurpose = (s: string) => (PURPOSES as readonly string[]).includes(s);
const purposeHint = `expected one of: ${PURPOSES.join(', ')}`;
const scopeHint = 'scopes are dotted verbs such as "message.send", "data.read:patients" or "booking.*"';

export function validateCounterparty(v: unknown, path: string): void {
  if (!isObject(v)) fail(path, 'must be an object like {"type": "tel", "value": "+15550100"}');
  if (!(COUNTERPARTY_TYPES as readonly string[]).includes(v.type as string)) {
    fail(`${path}.type`, `must be one of: ${COUNTERPARTY_TYPES.join(', ')}`);
  }
  const hasValue = typeof v.value === 'string' && v.value.length > 0;
  const hasHash = v.hash !== undefined;
  if (hasValue === hasHash) fail(path, 'must have exactly one of "value" or "hash"');
  if (hasHash && !isHash(v.hash)) fail(`${path}.hash`, 'must be a hash "sha256:<base64url>"');
  if (v.type === 'avow' && hasValue && !isAvowId(v.value)) fail(`${path}.value`, 'must be an Avow ID');
}

function validateCommon(p: Obj, path: string, requireExp: boolean): void {
  if (!(SUPPORTED_VERSIONS as readonly unknown[]).includes(p.v)) {
    throw new AvowError('bad_version', `${path}.v must be one of ${SUPPORTED_VERSIONS.map((x) => `"${x}"`).join(', ')} (got ${JSON.stringify(p.v)})`);
  }
  requireAvowId(p, 'iss', path);
  if (!isUnixTime(p.iat)) fail(`${path}.iat`, 'must be a Unix time in seconds (integer)');
  if (p.exp !== undefined && !isUnixTime(p.exp)) fail(`${path}.exp`, 'must be a Unix time in seconds (integer)');
  if (requireExp && p.exp === undefined) throw new AvowError('missing_exp', `${path}.exp is required for this object type`);
  if (p.exp !== undefined && (p.exp as number) <= (p.iat as number)) fail(`${path}.exp`, 'must be later than iat');
  requireString(p, 'jti', path);
  if (p.display !== undefined) {
    if (typeof p.display !== 'string') fail(`${path}.display`, 'must be a string');
    if ([...p.display].length > MAX_DISPLAY_LENGTH) fail(`${path}.display`, `must be at most ${MAX_DISPLAY_LENGTH} characters`);
  }
}

function validateJwkSet(v: unknown, path: string): void {
  if (!isObject(v) || !Array.isArray(v.keys)) fail(path, 'must be a JWK set {"keys": [...]}');
  v.keys.forEach((k: unknown, i: number) => {
    const p = `${path}.keys[${i}]`;
    if (!isObject(k)) fail(p, 'must be a JWK object');
    if (k.kty !== 'OKP' || k.crv !== 'Ed25519' || typeof k.x !== 'string') fail(p, 'must be an Ed25519 public key (kty "OKP", crv "Ed25519")');
    if ('d' in k) fail(p, 'contains a private key ("d"); publish only public keys');
  });
}

export function validateLimits(v: unknown, path: string): void {
  if (!isObject(v)) fail(path, 'must be an object');
  const nullable = (key: string, check: (x: unknown, p: string) => void) => {
    const x = v[key];
    if (x === undefined || x === null) return;
    check(x, `${path}.${key}`);
  };
  nullable('purposes', (x, p) => stringArray(x, p, isPurpose, purposeHint));
  nullable('channels', (x, p) => stringArray(x, p));
  nullable('countries', (x, p) => stringArray(x, p, (s) => /^[A-Z]{2}$/.test(s), 'use ISO 3166-1 alpha-2 codes like "IN"'));
  nullable('hours', (x, p) => {
    if (!isObject(x)) fail(p, 'must be {"tz", "from", "to"}');
    try {
      parseHours(x as never);
    } catch (e) {
      fail(p, (e as Error).message);
    }
  });
  nullable('max_amount', (x, p) => {
    if (!isObject(x) || typeof x.value !== 'number' || x.value < 0 || typeof x.currency !== 'string' || !/^[A-Z]{3}$/.test(x.currency)) {
      fail(p, 'must be {"value": <non-negative number>, "currency": "<ISO 4217 code>"}');
    }
  });
  nullable('max_contacts_per_day', (x, p) => {
    if (typeof x !== 'number' || !Number.isInteger(x) || x < 0) fail(p, 'must be a non-negative integer');
  });
  nullable('max_contacts_per_person', (x, p) => {
    const ok = (n: unknown) => typeof n === 'number' && Number.isInteger(n);
    if (!isObject(x) || !ok(x.count) || (x.count as number) < 0 || !ok(x.days) || (x.days as number) < 1) {
      fail(p, 'must be {"count": <integer >= 0>, "days": <integer >= 1>}, e.g. {"count": 2, "days": 7}');
    }
  });
  nullable('counterparties', (x, p) => {
    if (!Array.isArray(x)) fail(p, 'must be an array of counterparty references');
    x.forEach((c, i) => validateCounterparty(c, `${p}[${i}]`));
  });
}

function validateCard(p: Obj): void {
  const path = 'card';
  validateCommon(p, path, false);
  const sub = requireAvowId(p, 'sub', path);
  if (!(CARD_KINDS as readonly string[]).includes(p.kind as string)) fail(`${path}.kind`, 'must be "agent" or "machine"');
  if (parseAvowId(sub)!.kind !== p.kind) fail(`${path}.sub`, `must be an Avow ID of kind "${String(p.kind)}"`);
  if (parseAvowId(sub)!.domain !== parseAvowId(p.iss)!.domain) {
    fail(`${path}.sub`, 'must be on the same domain as the operator that signs the card (iss)');
  }
  requireString(p, 'name', path);
  optionalString(p, 'description', path);
  if (!isObject(p.operator)) fail(`${path}.operator`, 'is required: {"id": "<operator org Avow ID>", "name": ...}');
  requireAvowId(p.operator, 'id', `${path}.operator`);
  if (p.operator.id !== p.iss) fail(`${path}.operator.id`, 'must equal iss: a card is signed by its operator');
  if (p.principal !== undefined) {
    if (!isObject(p.principal)) fail(`${path}.principal`, 'must be an object');
    requireAvowId(p.principal, 'id', `${path}.principal`);
  }
  if (typeof p.ai !== 'boolean') fail(`${path}.ai`, 'is required and must be a boolean (AI disclosure is mandatory)');
  optionalHash(p, 'instructions_hash', path);
  if (p.channels !== undefined) {
    if (!Array.isArray(p.channels)) fail(`${path}.channels`, 'must be an array');
    p.channels.forEach((c, i) => {
      if (!isObject(c) || typeof c.type !== 'string') fail(`${path}.channels[${i}]`, 'must be an object with a "type"');
    });
  }
  stringArray(p.purposes, `${path}.purposes`, isPurpose, purposeHint);
  stringArray(p.max_scopes, `${path}.max_scopes`, isValidScope, scopeHint);
  if (p.keys !== undefined) validateJwkSet(p.keys, `${path}.keys`);
  if (p.tools !== undefined) validateTools(p.tools, `${path}.tools`);
  validateGatewayFields(p, sub, path);
}

const isMachineId = (v: unknown): v is string => parseAvowId(v)?.kind === 'machine';

/** AP-0002 (draft) card fields: `gateway`, `custody` and `gateways`. All optional. */
function validateGatewayFields(p: Obj, sub: string, path: string): void {
  if (p.gateway !== undefined) {
    const g = p.gateway;
    if (!isObject(g)) fail(`${path}.gateway`, 'must be {"channels": [...], "mode": "hook" | "sip" | "proxy"}');
    if (p.kind !== 'machine') fail(`${path}.gateway`, 'is only allowed on a card of kind "machine": a gateway is a machine');
    const channels = stringArray(g.channels, `${path}.gateway.channels`, (c) => (GATEWAY_CHANNELS as readonly string[]).includes(c), `expected one of: ${GATEWAY_CHANNELS.join(', ')}`);
    if (channels.length === 0) fail(`${path}.gateway.channels`, 'must list at least one channel');
    if (new Set(channels).size !== channels.length) fail(`${path}.gateway.channels`, 'must not repeat a channel');
    if (!(GATEWAY_MODES as readonly string[]).includes(g.mode as string)) fail(`${path}.gateway.mode`, `must be one of: ${GATEWAY_MODES.join(', ')}`);
  }
  if (p.custody !== undefined) {
    if (!isObject(p.custody)) fail(`${path}.custody`, 'must be {"gateway": "<gateway Avow ID>"}');
    if (!isMachineId(p.custody.gateway)) fail(`${path}.custody.gateway`, 'must be the Avow ID of a gateway, kind "machine" (e.g. "avow:example.com:machine:voice-gateway")');
    if (p.custody.gateway === sub) fail(`${path}.custody.gateway`, 'must not be the card itself');
  }
  if (p.gateways !== undefined) {
    const list = stringArray(p.gateways, `${path}.gateways`, isMachineId, 'each must be the Avow ID of a gateway, kind "machine"');
    if (list.length === 0 || list.length > MAX_CARD_GATEWAYS) fail(`${path}.gateways`, `must list 1 to ${MAX_CARD_GATEWAYS} gateways`);
    if (new Set(list).size !== list.length) fail(`${path}.gateways`, 'must not repeat a gateway');
    if (list.includes(sub)) fail(`${path}.gateways`, 'must not list the card itself');
  }
}

function validateTools(v: unknown, path: string): void {
  if (!Array.isArray(v)) fail(path, 'must be an array of {"name", "description_hash", "server"?}');
  v.forEach((t: unknown, i: number) => {
    const p = `${path}[${i}]`;
    if (!isObject(t)) fail(p, 'must be an object');
    requireString(t, 'name', p);
    if (!isHash(t.description_hash)) fail(`${p}.description_hash`, 'must be a hash "sha256:<base64url>" from toolDescriptionHash()');
    if (t.server !== undefined && (typeof t.server !== 'string' || !(isAvowId(t.server) || /^https?:\/\/\S+$/.test(t.server)))) {
      fail(`${p}.server`, 'must be an http(s) URL or an Avow ID');
    }
  });
}

function validateIntent(p: Obj): void {
  const path = 'intent';
  validateCommon(p, path, true);
  validateCounterparty(p.to, `${path}.to`);
  if (!isPurpose(p.purpose as string)) fail(`${path}.purpose`, `${JSON.stringify(p.purpose)} is not a purpose code; ${purposeHint}`);
  optionalString(p, 'purpose_text', path);
  if (p.on_behalf_of !== undefined) requireAvowId(p, 'on_behalf_of', path);
  if (p.basis !== undefined && !(BASES as readonly string[]).includes(p.basis as string)) {
    fail(`${path}.basis`, `must be one of: ${BASES.join(', ')}`);
  }
  optionalString(p, 'basis_ref', path);
  optionalString(p, 'channel', path);
  optionalString(p, 'ref', path);
  optionalHash(p, 'grant', path);
}

function validateGrant(p: Obj): void {
  const path = 'grant';
  validateCommon(p, path, true);
  requireAvowId(p, 'sub', path);
  const scopes = stringArray(p.scopes, `${path}.scopes`, isValidScope, scopeHint);
  if (scopes.length === 0) fail(`${path}.scopes`, 'must list at least one scope');
  if (p.limits !== undefined && p.limits !== null) validateLimits(p.limits, `${path}.limits`);
  if (p.confirm !== undefined) stringArray(p.confirm, `${path}.confirm`, isValidScope, scopeHint);
  optionalHash(p, 'parent', path, true);
}

function validateEnvelope(p: Obj): void {
  const path = 'envelope';
  validateCommon(p, path, true);
  validateCounterparty(p.to, `${path}.to`);
  requireHash(p, 'intent', path);
  requireHash(p, 'grant', path);
  const action = requireString(p, 'action', path);
  if (!isValidScope(action) || action.endsWith('*')) fail(`${path}.action`, `must be a single scope such as "message.send" (got ${JSON.stringify(action)})`);
  requireHash(p, 'body_hash', path);
  requireString(p, 'nonce', path);
}

function validateReceipt(p: Obj): void {
  const path = 'receipt';
  validateCommon(p, path, false);
  requireAvowId(p, 'log', path);
  if (typeof p.seq !== 'number' || !Number.isInteger(p.seq) || p.seq < 1) fail(`${path}.seq`, 'must be an integer >= 1');
  optionalHash(p, 'prev', path, true);
  if (p.seq === 1 && p.prev != null) fail(`${path}.prev`, 'must be absent for the first receipt in a log (seq 1)');
  if ((p.seq as number) > 1 && p.prev == null) fail(`${path}.prev`, 'is required when seq > 1');
  optionalHash(p, 'envelope', path);
  optionalHash(p, 'intent', path);
  optionalHash(p, 'grant', path);
  requireString(p, 'action', path);
  if (!(OUTCOMES as readonly string[]).includes(p.outcome as string)) fail(`${path}.outcome`, `must be one of: ${OUTCOMES.join(', ')}`);
  if (p.confirmed_by !== undefined) validateCounterparty(p.confirmed_by, `${path}.confirmed_by`);
  if (p.evidence !== undefined) {
    if (!Array.isArray(p.evidence)) fail(`${path}.evidence`, 'must be an array');
    p.evidence.forEach((e, i) => {
      if (!isObject(e) || typeof e.type !== 'string' || !isHash(e.hash)) {
        fail(`${path}.evidence[${i}]`, 'must be {"type": "...", "hash": "sha256:..."}; evidence is referenced by hash only');
      }
    });
  }
  if (p.detail !== undefined && !isObject(p.detail)) fail(`${path}.detail`, 'must be an object');
  if (p.subject !== undefined) {
    const subject = requireAvowId(p, 'subject', path);
    const kind = parseAvowId(subject)!.kind;
    if (kind !== 'agent' && kind !== 'machine') fail(`${path}.subject`, 'must be the Avow ID of an agent or machine');
    if (subject === p.iss) fail(`${path}.subject`, 'must differ from iss: a receipt about the signer itself has no subject');
  }
}

const VALIDATORS: Record<AvowTyp, (p: Obj) => void> = {
  [TYP.card]: validateCard,
  [TYP.intent]: validateIntent,
  [TYP.grant]: validateGrant,
  [TYP.envelope]: validateEnvelope,
  [TYP.receipt]: validateReceipt,
  [TYP.approval]: validateApproval,
};

// ---- Transaction approvals (AP-0005, draft) ----------------------------------------------------

/** Canonical decimal amount (AP-0005 §2.1): no sign, no leading zeros, no trailing zeros, at most 6 decimals. */
export const DECIMAL_PATTERN = /^(0|[1-9][0-9]{0,17})(\.[0-9]{0,5}[1-9])?$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const CODE_PATTERN = /^[a-z][a-z0-9_-]{0,39}$/;

function validateParty(v: unknown, path: string): void {
  if (!isObject(v)) fail(path, 'must be {"type", "hash", "name_hint"?, "mask"?}');
  if (typeof v.type !== 'string' || !CODE_PATTERN.test(v.type)) fail(`${path}.type`, 'must be a short lowercase code such as "account", "upi" or "iban"');
  if (!isHash(v.hash)) fail(`${path}.hash`, 'must be a hash "sha256:<base64url>" (partyHash of the identifier)');
  for (const [k, max] of [['name_hint', 140], ['mask', 34]] as const) {
    if (v[k] !== undefined && (typeof v[k] !== 'string' || [...(v[k] as string)].length > max)) fail(`${path}.${k}`, `must be a string of at most ${max} characters`);
  }
}

/** Throws an AvowError (invalid_payload) describing the first problem with a transaction (AP-0005 §2). */
export function validateTransaction(v: unknown, path = 'txn'): void {
  if (!isObject(v)) fail(path, 'must be a JSON object');
  const action = requireString(v, 'action', path);
  if (!isValidScope(action) || action.endsWith('*')) fail(`${path}.action`, `must be a single scope such as "payment.initiate" (got ${JSON.stringify(action)})`);
  const a = v.amount;
  if (!isObject(a) || typeof a.value !== 'string' || !DECIMAL_PATTERN.test(a.value)) {
    fail(`${path}.amount.value`, 'must be a canonical decimal string such as "200000" or "1500.5" (no leading or trailing zeros, at most 6 decimals)');
  }
  if (typeof a.currency !== 'string' || !/^[A-Z]{3}$/.test(a.currency)) fail(`${path}.amount.currency`, 'must be an ISO 4217 code such as "INR"');
  validateParty(v.beneficiary, `${path}.beneficiary`);
  if (v.debit !== undefined) validateParty(v.debit, `${path}.debit`);
  if (typeof v.purpose !== 'string' || !CODE_PATTERN.test(v.purpose)) fail(`${path}.purpose`, 'must be a short lowercase code such as "invoice_payment"');
  if (v.reference !== undefined && (typeof v.reference !== 'string' || [...v.reference].length > 140)) fail(`${path}.reference`, 'must be a string of at most 140 characters');
  if (!isUnixTime(v.exp)) fail(`${path}.exp`, 'must be a Unix time in seconds (integer)');
  if (typeof v.nonce !== 'string' || !NONCE_PATTERN.test(v.nonce)) fail(`${path}.nonce`, 'must be 16-128 random base64url characters');
}

/** Throws an AvowError (invalid_payload) when limits.approvals is not a list of valid rules (AP-0005 §4). */
export function validateApprovalRules(v: unknown, path = 'limits.approvals'): void {
  if (!Array.isArray(v) || v.length === 0) fail(path, 'must be a non-empty array of rules');
  v.forEach((r: unknown, i: number) => {
    const p = `${path}[${i}]`;
    if (!isObject(r)) fail(p, 'must be {"currency", "count", "over"?, "up_to"?, "roles"?, "min_assurance"?, "max_auth_age_seconds"?}');
    if (typeof r.currency !== 'string' || !/^[A-Z]{3}$/.test(r.currency)) fail(`${p}.currency`, 'must be an ISO 4217 code such as "INR"');
    for (const k of ['over', 'up_to'] as const) {
      if (r[k] !== undefined && (typeof r[k] !== 'string' || !DECIMAL_PATTERN.test(r[k] as string))) fail(`${p}.${k}`, 'must be a canonical decimal string such as "100000"');
    }
    if (typeof r.count !== 'number' || !Number.isInteger(r.count) || r.count < 1) fail(`${p}.count`, 'must be an integer >= 1');
    if (r.roles !== undefined) {
      const roles = stringArray(r.roles, `${p}.roles`, (s) => CODE_PATTERN.test(s), 'roles are short lowercase codes such as "director"');
      if (roles.length === 0) fail(`${p}.roles`, 'must not be empty (leave it out to allow any role)');
    }
    if (r.min_assurance !== undefined && !['low', 'medium', 'high'].includes(r.min_assurance as string)) fail(`${p}.min_assurance`, 'must be "low", "medium" or "high"');
    if (r.max_auth_age_seconds !== undefined && (typeof r.max_auth_age_seconds !== 'number' || !Number.isInteger(r.max_auth_age_seconds) || r.max_auth_age_seconds < 1)) {
      fail(`${p}.max_auth_age_seconds`, 'must be a positive integer');
    }
  });
}

function validateApproval(p: Obj): void {
  const path = 'approval';
  validateCommon(p, path, true);
  if (!['submit', 'approve', 'reject'].includes(p.decision as string)) fail(`${path}.decision`, 'must be "submit", "approve" or "reject"');
  validateTransaction(p.txn, `${path}.txn`);
  requireHash(p, 'txn_hash', path);
  requireHash(p, 'grant', path);
  if (p.role !== undefined && (typeof p.role !== 'string' || !CODE_PATTERN.test(p.role))) fail(`${path}.role`, 'must be a short lowercase code such as "director"');
  if (p.note !== undefined && (typeof p.note !== 'string' || [...p.note].length > 280)) fail(`${path}.note`, 'must be a string of at most 280 characters');
  if (p.auth !== undefined) {
    const a = p.auth;
    if (!isObject(a)) fail(`${path}.auth`, 'must be {"amr", "auth_at", "assurance"?, "auth_ref"?, "webauthn"?}');
    const amr = stringArray(a.amr, `${path}.auth.amr`);
    if (new Set(amr).size !== amr.length) fail(`${path}.auth.amr`, 'must not repeat a method');
    if (!isUnixTime(a.auth_at)) fail(`${path}.auth.auth_at`, 'must be a Unix time in seconds (integer)');
    optionalString(a, 'assurance', `${path}.auth`);
    optionalString(a, 'auth_ref', `${path}.auth`);
    if (a.webauthn !== undefined && !isObject(a.webauthn)) fail(`${path}.auth.webauthn`, 'must be an object');
  }
}

/** Throws an AvowError describing the first problem found in the payload. */
export function validatePayload(typ: AvowTyp, payload: unknown): void {
  if (!isObject(payload)) throw new AvowError('invalid_payload', 'payload must be a JSON object');
  VALIDATORS[typ](payload);
}
