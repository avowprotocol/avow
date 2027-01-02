import { DELEGATE_SCOPE, TYP } from './constants.js';
import { nowSeconds } from './encoding.js';
import { AvowError, toAvowError, type AvowErrorCode } from './errors.js';
import { hash } from './hash.js';
import { limitsWidening, mergeLimits } from './limits.js';
import { scopeAllowed, scopesNotCovered } from './scopes.js';
import type { CardPayload, GrantLimits, GrantPayload, KeyResolver } from './types.js';
import { verify, type RevocationChecker } from './verify.js';

export interface GrantChainOptions {
  resolveKey: KeyResolver;
  now?: number;
  /** The Agent Card of the grant's subject (the leaf `sub`). Enables the principal/operator and max_scopes checks. */
  card?: CardPayload;
  /** Avow IDs allowed to issue the root grant. Defaults to the card's principal and operator. */
  trustedRoots?: string[];
  isRevoked?: RevocationChecker;
}

export interface GrantChainResult {
  ok: boolean;
  code?: AvowErrorCode;
  reason?: string;
  /** The leaf grant with limits and confirmations inherited down the chain and the earliest exp. */
  effective?: GrantPayload;
  /** Verified grants, leaf first. */
  grants?: GrantPayload[];
}

const fail = (code: AvowErrorCode, reason: string): GrantChainResult => ({ ok: false, code, reason });

/**
 * Verifies a grant and its delegation chain (§6.2), leaf first:
 * every signature and lifetime, parent hashes, iss = parent's sub, the
 * parent holds agent.delegate (or a wildcard covering it), scopes
 * subset, limits not looser, exp not later, and a root issued by the
 * principal or operator. With a card: leaf sub = card sub and scopes within
 * the card's max_scopes.
 */
export async function verifyGrantChain(chain: string[], opts: GrantChainOptions): Promise<GrantChainResult> {
  if (!Array.isArray(chain) || chain.length === 0) return fail('chain_empty', 'no grant was given');
  const now = opts.now ?? nowSeconds();

  const grants: GrantPayload[] = [];
  for (const [i, jws] of chain.entries()) {
    try {
      const { payload } = await verify(jws, {
        resolveKey: opts.resolveKey,
        now,
        expectTyp: TYP.grant,
        ...(opts.isRevoked ? { isRevoked: opts.isRevoked } : {}),
      });
      grants.push(payload);
    } catch (err) {
      const e = toAvowError(err);
      return fail(e.code, `${label(i)}: ${e.message}`);
    }
  }

  // What each grant really allows: an unset limit is inherited from above (§6.3), so merge from the root down.
  const inherited: GrantLimits[] = [];
  for (let j = grants.length - 1, acc: GrantLimits = {}; j >= 0; j--) inherited[j] = acc = mergeLimits(acc, grants[j]!.limits);

  for (let i = 0; i < grants.length; i++) {
    const child = grants[i]!;
    const isLast = i === grants.length - 1;
    if (child.parent == null) {
      if (!isLast) return fail('chain_broken', `${label(i)} has no parent, but more grants follow it in the chain`);
      continue;
    }
    if (isLast) {
      return fail('chain_incomplete', `${label(i)} is delegated (it has a parent), but the parent grant was not provided`);
    }
    const parent = grants[i + 1]!;
    if ((await hash(chain[i + 1]!)) !== child.parent) {
      return fail('chain_broken', `${label(i)}.parent does not match the hash of ${label(i + 1)}`);
    }
    if (child.iss !== parent.sub) {
      return fail('delegation_iss_mismatch', `${label(i)} was issued by ${child.iss}, but its parent was granted to ${parent.sub}`);
    }
    if (!scopeAllowed(parent.scopes, DELEGATE_SCOPE)) {
      return fail('delegation_not_allowed', `${label(i + 1)} does not include ${DELEGATE_SCOPE}, so it cannot be delegated`);
    }
    const extra = scopesNotCovered(child.scopes, parent.scopes);
    if (extra.length) return fail('scope_widened', `${label(i)} adds scopes the parent does not have: ${extra.join(', ')}`);
    const looser = limitsWidening(child.limits ?? {}, inherited[i + 1]!);
    if (looser) return fail('limit_widened', `${label(i)}: ${looser}`);
    if (child.exp > parent.exp) return fail('exp_widened', `${label(i)} expires after its parent`);
  }

  const root = grants[grants.length - 1]!;
  const leaf = grants[0]!;
  const roots = opts.trustedRoots ?? (opts.card ? cardRoots(opts.card) : null);
  if (roots && !roots.includes(root.iss)) {
    return fail('untrusted_root', `the root grant was issued by ${root.iss}, which is not the principal or operator (${roots.join(', ')})`);
  }
  if (opts.card) {
    if (leaf.sub !== opts.card.sub) {
      return fail('sub_mismatch', `the grant is for ${leaf.sub}, but the card describes ${opts.card.sub}`);
    }
    const extra = scopesNotCovered(leaf.scopes, opts.card.max_scopes ?? []);
    if (extra.length) {
      return fail('exceeds_card_scopes', `the grant gives scopes beyond the card's max_scopes: ${extra.join(', ')}`);
    }
  }

  return { ok: true, effective: effectiveGrant(grants), grants };
}

function label(i: number): string {
  return i === 0 ? 'grant[0] (leaf)' : `grant[${i}]`;
}

function cardRoots(card: CardPayload): string[] {
  const ids = [card.principal?.id, card.operator?.id, card.iss].filter((x): x is string => typeof x === 'string');
  return [...new Set(ids)];
}

function effectiveGrant(grants: GrantPayload[]): GrantPayload {
  let limits = {};
  const confirm = new Set<string>();
  for (let i = grants.length - 1; i >= 0; i--) {
    limits = mergeLimits(limits, grants[i]!.limits ?? {});
    for (const s of grants[i]!.confirm ?? []) confirm.add(s);
  }
  const leaf = grants[0]!;
  return {
    ...leaf,
    exp: Math.min(...grants.map((g) => g.exp)),
    limits,
    confirm: [...confirm],
  };
}

/** Throws instead of returning a result. */
export async function assertGrantChain(chain: string[], opts: GrantChainOptions): Promise<GrantPayload> {
  const r = await verifyGrantChain(chain, opts);
  if (!r.ok) throw new AvowError(r.code ?? 'chain_broken', r.reason ?? 'invalid grant chain');
  return r.effective!;
}
