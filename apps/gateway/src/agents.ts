import { readFileSync } from 'node:fs';
import {
  cardKeyResolver, hash, parseAvowId, verify, verifyGrantChain,
  type CardPayload, type GrantPayload, type KeyResolver, type RevocationChecker, type Signer,
} from '@avowprotocol/sdk';
import type { AgentConfig } from './config.js';
import { isJws } from './config.js';

/** One agent as the gateway runs it: verified card and grant, and the agent key the gateway holds for it. */
export interface LoadedAgent {
  id: string;
  config: AgentConfig;
  card: CardPayload;
  cardJws: string;
  /** Grant chain, leaf first, and the leaf with inherited limits and earliest exp. */
  grants: string[];
  grantPayloads: GrantPayload[];
  effective: GrantPayload;
  grantHash: string;
  signer: Signer;
}

export type TextSource = (ref: string) => Promise<string>;

/** Reads a card or grant: the JWS itself, an https:// URL, or a file. */
export function textSource(fetchImpl: typeof fetch = fetch): TextSource {
  return async (ref) => {
    if (isJws(ref)) return ref.trim();
    if (/^https:\/\//.test(ref)) {
      const res = await fetchImpl(ref, { redirect: 'error', signal: AbortSignal.timeout(8000) });
      if (!res.ok) throw new Error(`${ref} answered HTTP ${res.status}`);
      return (await res.text()).trim();
    }
    return readFileSync(ref, 'utf8').trim();
  };
}

export class AgentLoadError extends Error {}

/**
 * Verifies an agent's card and grant chain with the operator's domain keys, and checks the custody rule of AP-0002:
 * the card must say its key is held by this gateway, so verifiers show the agent as "Wrapped", never "Verified".
 */
export async function loadAgent(
  cfg: AgentConfig,
  opts: { gatewayId: string; signer: Signer; resolveKey: KeyResolver; read: TextSource; isRevoked?: RevocationChecker; now?: number },
): Promise<LoadedAgent> {
  const fail = (msg: string): never => { throw new AgentLoadError(`agent ${cfg.id}: ${msg}`); };
  const cardJws = await opts.read(cfg.card);
  let card: CardPayload;
  try {
    ({ payload: card } = await verify(cardJws, { resolveKey: opts.resolveKey, expectTyp: 'avow-card+jwt', ...(opts.now ? { now: opts.now } : {}), ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) }));
  } catch (e) {
    return fail(`the Agent Card does not verify with the operator's domain keys: ${(e as Error).message}`);
  }
  if (card.sub !== cfg.id) fail(`the card is for ${card.sub}, not this agent`);
  if (parseAvowId(card.iss)?.domain !== parseAvowId(cfg.id)?.domain) fail('the card must be signed by the agent\'s own domain');
  const custody = (card as unknown as { custody?: { gateway?: string } }).custody;
  if (custody?.gateway !== opts.gatewayId) fail(`the card must contain "custody": {"gateway": "${opts.gatewayId}"} (AP-0002), so people see this agent as Wrapped by the gateway`);
  // The registry accepts intents signed by a key the card lists: the gateway's copy of the agent key must be one of them.
  if (!(await cardKeyResolver(card)(cfg.id, opts.signer.kid))) fail(`the agent key ${opts.signer.kid} is not in the card's "keys"`);

  const grants: string[] = [];
  for (const g of cfg.grant) grants.push(await opts.read(g));
  const chain = await verifyGrantChain(grants, { resolveKey: opts.resolveKey, card, ...(opts.now ? { now: opts.now } : {}), ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}) });
  if (!chain.ok || !chain.effective || !chain.grants) return fail(`the grant does not verify: ${chain.code}: ${chain.reason}`);

  return {
    id: cfg.id, config: cfg, card, cardJws, grants, grantPayloads: chain.grants, effective: chain.effective,
    grantHash: await hash(grants[0]!), signer: opts.signer,
  };
}
