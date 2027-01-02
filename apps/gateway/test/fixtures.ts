import { createHash } from 'node:crypto';
import { createCard, createGrant, generateKeyPair, staticResolver, type GrantLimits, type Jwk } from '@avowprotocol/sdk';
import { loadAgent, type LoadedAgent } from '../src/agents.js';
import type { AgentConfig } from '../src/config.js';

export const DOMAIN = 'clinic.example';
export const GATEWAY_ID = `avow:${DOMAIN}:machine:voice-gateway-1`;
export const AGENT_ID = `avow:${DOMAIN}:agent:priya`;
export const OPERATOR_ID = `avow:${DOMAIN}:org:clinic`;
export const TOKEN = 'platform-token-for-tests-0123456789';
export const TOKEN_SHA = createHash('sha256').update(TOKEN).digest('hex');
export const SALT = 'gateway-test-salt-0123456789-0123456789';
export const nowS = () => Math.floor(Date.now() / 1000);

export const agentConfig = (over: Partial<AgentConfig> = {}): AgentConfig => ({
  id: AGENT_ID, card: 'inline', grant: ['inline'], key_file: 'unused', intent_ttl_seconds: 7200, require_code: false,
  rate_limit_per_minute: 1000, say: { en: 'To check this call, visit avowprotocol dot dev and enter {code}.' },
  upstreams: [], mcp_servers: [], slug: 'priya', ...over,
});

export interface World {
  operator: { privateJwk: Jwk; publicJwk: Jwk; kid: string; iss: string };
  agentKey: { privateJwk: Jwk; publicJwk: Jwk; kid: string; iss: string };
  gatewayKey: { privateJwk: Jwk; publicJwk: Jwk; kid: string; iss: string };
  /** Domain keys of clinic.example: operator + gateway keys (what /.well-known/avow/jwks.json would hold). */
  domainKeys: { keys: Jwk[] };
  resolveKey: ReturnType<typeof staticResolver>;
  cardJws: string;
  grantJws: string;
  agent: LoadedAgent;
  load(over?: Partial<AgentConfig>): Promise<LoadedAgent>;
}

export async function world(opts: { limits?: GrantLimits; scopes?: string[]; maxScopes?: string[]; confirm?: string[]; custody?: string | null; purposes?: string[]; grantExp?: number; now?: number; channels?: { type: string; numbers?: string[] }[] } = {}): Promise<World> {
  const o = await generateKeyPair(), a = await generateKeyPair(), g = await generateKeyPair();
  const operator = { ...o, iss: OPERATOR_ID };
  const agentKey = { ...a, iss: AGENT_ID };
  const gatewayKey = { ...g, iss: GATEWAY_ID };
  const domainKeys = { keys: [o.publicJwk, g.publicJwk] };
  const resolveKey = staticResolver({ [DOMAIN]: domainKeys });
  const custody = opts.custody === undefined ? GATEWAY_ID : opts.custody;
  const cardJws = await createCard({
    sub: AGENT_ID, kind: 'agent', name: 'Priya', operator: { id: OPERATOR_ID, name: 'Green Leaf Clinic' }, ai: true,
    channels: opts.channels ?? [{ type: 'voice', numbers: ['+918031904402'] }], purposes: opts.purposes ?? ['appointment', 'support'],
    max_scopes: opts.maxScopes ?? ['call.place', 'message.send', 'booking.create', 'call.transfer', 'optout.record', 'payment.initiate'],
    keys: { keys: [a.publicJwk] },
    ...(custody ? { custody: { gateway: custody } } : {}),
  } as never, operator);
  const t = opts.now ?? nowS();
  const grantJws = await createGrant({
    sub: AGENT_ID, iat: t - 60, exp: opts.grantExp ?? t + 30 * 86400,
    scopes: opts.scopes ?? ['call.place', 'message.send:whatsapp', 'booking.create', 'call.transfer', 'optout.record', 'payment.initiate'],
    ...(opts.limits ? { limits: opts.limits } : {}),
    ...(opts.confirm ? { confirm: opts.confirm } : {}),
  }, operator);
  const load = (over: Partial<AgentConfig> = {}) =>
    loadAgent(agentConfig({ card: cardJws, grant: [grantJws], ...over }), { gatewayId: GATEWAY_ID, signer: agentKey, resolveKey, read: async (ref) => ref, now: t });
  const agent = custody === GATEWAY_ID ? await load() : (null as unknown as LoadedAgent);
  return { operator, agentKey, gatewayKey, domainKeys, resolveKey, cardJws, grantJws, agent, load };
}
