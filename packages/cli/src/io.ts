import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import {
  AvowError,
  cardKeyResolver,
  chainResolvers,
  findKey,
  isAvowId,
  verify,
  wellKnownResolver,
  type CardPayload,
  type Jwk,
  type JwkSet,
  type KeyResolver,
  type Signer,
} from '@avowprotocol/sdk';

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: () => Promise<string>;
  fetch: typeof fetch;
  cwd: string;
}

export class UsageError extends Error {}

export async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/** Reads a file, or stdin for "-". */
export async function readText(io: Io, path: string): Promise<string> {
  if (path === '-') return io.readStdin();
  try {
    return await readFile(resolve(io.cwd, path), 'utf8');
  } catch (err) {
    throw new UsageError(`cannot read ${path}: ${(err as NodeJS.ErrnoException).code === 'ENOENT' ? 'file not found' : (err as Error).message}`);
  }
}

export async function readBytes(io: Io, path: string): Promise<Uint8Array> {
  if (path === '-') return new TextEncoder().encode(await io.readStdin());
  try {
    return new Uint8Array(await readFile(resolve(io.cwd, path)));
  } catch (err) {
    throw new UsageError(`cannot read ${path}: ${(err as Error).message}`);
  }
}

export async function readJson<T = unknown>(io: Io, path: string): Promise<T> {
  const text = await readText(io, path);
  try {
    return JSON.parse(text) as T;
  } catch (err) {
    throw new UsageError(`${path} is not valid JSON: ${(err as Error).message}`);
  }
}

const JWS_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/** A JWS given inline, or a file (or "-") containing one. */
export async function readJws(io: Io, arg: string): Promise<string> {
  if (JWS_PATTERN.test(arg.trim())) return arg.trim();
  return (await readText(io, arg)).trim();
}

/** A list of JWSs: a JSON array, {"receipts"|"grants"|"chain": [...]}, or one JWS per line. */
export async function readJwsList(io: Io, path: string): Promise<string[]> {
  const text = (await readText(io, path)).trim();
  if (text.startsWith('[') || text.startsWith('{')) {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch (err) {
      throw new UsageError(`${path} is not valid JSON: ${(err as Error).message}`);
    }
    const list = Array.isArray(value)
      ? value
      : ((value as Record<string, unknown>).receipts ?? (value as Record<string, unknown>).grants ?? (value as Record<string, unknown>).chain);
    if (!Array.isArray(list) || !list.every((x) => typeof x === 'string')) {
      throw new UsageError(`${path} must be a JSON array of JWS strings`);
    }
    return list.map((x: string) => x.trim());
  }
  return text.split(/[\r\n,]+/).map((l) => l.trim()).filter(Boolean);
}

/** Loads a private JWK written by `avow keygen` as a Signer. */
export async function loadSigner(io: Io, keyPath: string, issOverride?: string): Promise<Signer> {
  const jwk = await readJson<Jwk>(io, keyPath);
  if (typeof jwk.d !== 'string') throw new UsageError(`${keyPath} is not a private key (no "d"). Use the .private.jwk.json file from avow keygen.`);
  const iss = issOverride ?? (jwk.iss as string | undefined);
  if (!isAvowId(iss)) throw new UsageError(`no valid signer Avow ID: pass --iss avow:<domain>:<kind>:<name> (the key file has ${JSON.stringify(jwk.iss)})`);
  if (typeof jwk.kid !== 'string') throw new UsageError(`${keyPath} has no "kid"`);
  return { privateJwk: jwk, kid: jwk.kid, iss };
}

/**
 * Key resolution for verify commands: --jwks (file or URL, repeatable) when
 * given, otherwise each signer's /.well-known/avow/jwks.json. --card files add
 * agent keys, after the card itself verifies.
 */
export async function loadResolver(io: Io, jwks: string[] | undefined, cards: string[] | undefined, now?: number): Promise<{ resolveKey: KeyResolver; cards: CardPayload[] }> {
  let base: KeyResolver;
  if (jwks && jwks.length) {
    const sets: JwkSet[] = [];
    for (const src of jwks) sets.push(await loadJwks(io, src));
    // Keys given explicitly are trusted for any issuer: the user chose them.
    const all = { keys: sets.flatMap((s) => s.keys) };
    base = async (_iss, kid) => findKey(all, kid);
  } else {
    base = wellKnownResolver(io.fetch);
  }
  const verifiedCards: CardPayload[] = [];
  for (const path of cards ?? []) {
    const jws = await readJws(io, path);
    try {
      verifiedCards.push((await verify(jws, { resolveKey: base, expectTyp: 'avow-card+jwt', ...(now !== undefined ? { now } : {}) })).payload);
    } catch (err) {
      const e = err as AvowError;
      throw new AvowError(e.code ?? 'malformed', `card ${path}: ${e.message}`);
    }
  }
  return { resolveKey: chainResolvers(cardKeyResolver(verifiedCards), base), cards: verifiedCards };
}

async function loadJwks(io: Io, src: string): Promise<JwkSet> {
  let value: unknown;
  if (/^https?:\/\//.test(src)) {
    const res = await io.fetch(src);
    if (!res.ok) throw new UsageError(`${src} answered HTTP ${res.status}`);
    value = await res.json();
  } else {
    value = await readJson(io, src);
  }
  const v = value as Record<string, unknown>;
  if (Array.isArray(v.keys)) return v as unknown as JwkSet;
  if (v.kty) return { keys: [v as Jwk] };
  throw new UsageError(`${src} is neither a JWK set nor a JWK`);
}
