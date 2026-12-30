import { describe, expect, it } from 'vitest';
import {
  ALL_TYPS,
  AvowError,
  canonicalJson,
  decode,
  parseAvowId,
  tryVerify,
  validatePayload,
  verifyGrantChain,
  verifyReceiptChain,
} from '../src/index.js';

const ITERATIONS = Math.max(1, Number(process.env.AVOW_FUZZ_ITERATIONS ?? '500') || 500);
const SEED = Number(process.env.AVOW_FUZZ_SEED ?? '20261224') >>> 0;

/** Simple deterministic Mulberry32 PRNG so any crash can be replayed with AVOW_FUZZ_SEED. */
function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/+=\\"\'\n\r\t\0{}[],é😀דּ✓';
const b64url = (s: string) => Buffer.from(s, 'utf8').toString('base64url');
const nullResolver = async () => null;

function randInt(rng: () => number, max: number) {
  return Math.floor(rng() * max);
}

function randString(rng: () => number, maxLen = 96): string {
  const len = randInt(rng, maxLen);
  let out = '';
  for (let i = 0; i < len; i++) out += CHARS[randInt(rng, CHARS.length)]!;
  return out;
}

function randJson(rng: () => number, depth = 0): unknown {
  if (depth >= 3) {
    const pick = randInt(rng, 7);
    if (pick === 0) return null;
    if (pick === 1) return rng() > 0.5;
    if (pick === 2) return randInt(rng, 1_000_000) - 500_000;
    if (pick === 3) return (rng() - 0.5) * 1e9;
    if (pick === 4) return Number.NaN;
    if (pick === 5) return Number.POSITIVE_INFINITY;
    return randString(rng, 32);
  }
  const kind = randInt(rng, 5);
  if (kind === 0) return randJson(rng, 3);
  if (kind === 1) {
    const arr: unknown[] = [];
    const n = randInt(rng, 5);
    for (let i = 0; i < n; i++) arr.push(randJson(rng, depth + 1));
    return arr;
  }
  const obj: Record<string, unknown> = {};
  const n = randInt(rng, 6);
  for (let i = 0; i < n; i++) {
    const key = i === 0 && rng() < 0.15 ? '__proto__' : randString(rng, 16);
    obj[key] = randJson(rng, depth + 1);
  }
  return obj;
}

function randJwsLike(rng: () => number): string {
  const mode = randInt(rng, 4);
  if (mode === 0) return randString(rng, 200);
  if (mode === 1) return `${b64url(randString(rng, 40))}.${b64url(randString(rng, 80))}.${b64url(randString(rng, 64))}`;
  if (mode === 2) {
    const h = JSON.stringify({ alg: randString(rng, 8), typ: ALL_TYPS[randInt(rng, ALL_TYPS.length)], kid: randString(rng, 12), iss: randString(rng, 32) });
    const p = JSON.stringify(randJson(rng, 0));
    return `${b64url(h)}.${b64url(p)}.${b64url(randString(rng, 64))}`;
  }
  return `${randString(rng, 20)}.${randString(rng, 20)}`;
}

describe(`fuzz tests (seed=${SEED}, iterations=${ITERATIONS})`, () => {
  it('decode() only throws AvowError on arbitrary or JWS-like strings', () => {
    const rng = makeRng(SEED);
    for (let i = 0; i < ITERATIONS; i++) {
      const input = randJwsLike(rng);
      try {
        const res = decode(input);
        expect(res).toHaveProperty('header');
        expect(res).toHaveProperty('payload');
      } catch (err) {
        expect(err, `unexpected crash at i=${i} seed=${SEED} input=${JSON.stringify(input)}: ${String(err)}`).toBeInstanceOf(AvowError);
      }
    }
  });

  it('tryVerify() never throws on arbitrary or JWS-like strings', async () => {
    const rng = makeRng(SEED + 1);
    for (let i = 0; i < ITERATIONS; i++) {
      const input = randJwsLike(rng);
      const expectTyp = rng() < 0.5 ? ALL_TYPS[randInt(rng, ALL_TYPS.length)] : undefined;
      const res = await tryVerify(input, { resolveKey: nullResolver, ...(expectTyp ? { expectTyp } : {}) });
      expect(typeof res.ok).toBe('boolean');
    }
  });

  it('validatePayload() only throws AvowError on arbitrary JSON', () => {
    const rng = makeRng(SEED + 2);
    for (let i = 0; i < ITERATIONS; i++) {
      const typ = rng() < 0.8 ? ALL_TYPS[randInt(rng, ALL_TYPS.length)]! : randString(rng, 20);
      const payload = randJson(rng, 0);
      try {
        validatePayload(typ as never, payload);
      } catch (err) {
        expect(err, `unexpected crash at i=${i} seed=${SEED} typ=${JSON.stringify(typ)}: ${String(err)}`).toBeInstanceOf(AvowError);
      }
    }
  });

  it('parseAvowId() never throws on arbitrary strings', () => {
    const rng = makeRng(SEED + 3);
    for (let i = 0; i < ITERATIONS; i++) {
      const id = parseAvowId(randString(rng, 160));
      expect(id === null || (typeof id === 'object' && 'domain' in id)).toBe(true);
    }
  });

  it('verifyGrantChain() and verifyReceiptChain() never throw on malformed arrays', async () => {
    const rng = makeRng(SEED + 4);
    for (let i = 0; i < Math.min(ITERATIONS, 500); i++) {
      const len = randInt(rng, 5);
      const items = Array.from({ length: len }, () => randJwsLike(rng));
      const g = await verifyGrantChain(items, { resolveKey: nullResolver });
      expect(typeof g.ok).toBe('boolean');
      const r = await verifyReceiptChain(items, { resolveKey: nullResolver });
      expect(typeof r.ok).toBe('boolean');
    }
  });

  it('canonicalJson() only throws expected errors on arbitrary JSON', () => {
    const rng = makeRng(SEED + 5);
    for (let i = 0; i < ITERATIONS; i++) {
      const value = randJson(rng, 0);
      try {
        expect(typeof canonicalJson(value)).toBe('string');
      } catch (err) {
        expect(
          err instanceof AvowError || err instanceof TypeError || err instanceof RangeError,
          `unexpected crash at i=${i} seed=${SEED}: ${String(err)}`,
        ).toBe(true);
      }
    }
  });
});
