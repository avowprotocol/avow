import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateKeyPair, publicJwkOf, thumbprint } from '@avowprotocol/sdk';
import {
  DEFAULT_KEY_ROTATION_SECONDS,
  buildRotatedKeyState,
  keyRotationStatus,
  loadRegistryKey,
  loadRegistryKeyState,
  parsePublicJwks,
  parseRevokedKeys,
  revokeKeyFromState,
} from '../src/key.js';

describe('loadRegistryKey', () => {
  it('loads a valid private Ed25519 JWK from REGISTRY_KEY_JWK and keeps the same public key across restarts', async () => {
    const { privateJwk, publicJwk } = await generateKeyPair();
    const env = { NODE_ENV: 'production', REGISTRY_KEY_JWK: JSON.stringify(privateJwk) };

    const first = await loadRegistryKey(env);
    const second = await loadRegistryKey(env);

    expect(publicJwkOf(first)).toEqual(publicJwk);
    expect(publicJwkOf(second)).toEqual(publicJwk);
  });

  it('prefers REGISTRY_KEY_JWK over REGISTRY_KEY_FILE when both are set', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'avow-key-test-'));
    try {
      const fromEnv = await generateKeyPair();
      const fromFile = await generateKeyPair();
      const filePath = join(dir, 'registry-key.json');
      writeFileSync(filePath, JSON.stringify(fromFile.privateJwk), 'utf8');

      const loaded = await loadRegistryKey({
        NODE_ENV: 'production',
        REGISTRY_KEY_JWK: JSON.stringify(fromEnv.privateJwk),
        REGISTRY_KEY_FILE: filePath,
      });

      expect(publicJwkOf(loaded)).toEqual(fromEnv.publicJwk);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('falls back to REGISTRY_KEY_FILE when REGISTRY_KEY_JWK is unset', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'avow-key-test-'));
    try {
      const { privateJwk, publicJwk } = await generateKeyPair();
      const filePath = join(dir, 'registry-key.json');
      writeFileSync(filePath, JSON.stringify(privateJwk), 'utf8');

      const loaded = await loadRegistryKey({ NODE_ENV: 'production', REGISTRY_KEY_FILE: filePath });
      expect(publicJwkOf(loaded)).toEqual(publicJwk);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects malformed JSON in REGISTRY_KEY_JWK without leaking secret text', async () => {
    const secretFragment = 'super-secret-value-not-json';
    await expect(loadRegistryKey({ REGISTRY_KEY_JWK: `{bad:${secretFragment}` }))
      .rejects.toThrow('REGISTRY_KEY_JWK is not valid JSON.');
    await expect(loadRegistryKey({ REGISTRY_KEY_JWK: `{bad:${secretFragment}` }))
      .rejects.not.toThrow(secretFragment);
  });

  it('rejects a public-only JWK (missing "d") and non-Ed25519 JWKs', async () => {
    const { publicJwk } = await generateKeyPair();
    await expect(loadRegistryKey({ REGISTRY_KEY_JWK: JSON.stringify(publicJwk) }))
      .rejects.toThrow('REGISTRY_KEY_JWK must be a private Ed25519 JWK');

    await expect(loadRegistryKey({ REGISTRY_KEY_JWK: JSON.stringify({ kty: 'EC', crv: 'P-256', x: 'a', d: 'b' }) }))
      .rejects.toThrow('REGISTRY_KEY_JWK must be a private Ed25519 JWK');
  });

  it('fails closed in production when neither REGISTRY_KEY_JWK nor REGISTRY_KEY_FILE is set', async () => {
    await expect(loadRegistryKey({ NODE_ENV: 'production' }))
      .rejects.toThrow('REGISTRY_KEY_JWK (or REGISTRY_KEY_FILE) must be set in production.');
    await expect(loadRegistryKey({ NODE_ENV: 'production', REGISTRY_KEY_JWK: '   ' }))
      .rejects.toThrow('REGISTRY_KEY_JWK (or REGISTRY_KEY_FILE) must be set in production.');
  });

  it('generates an ephemeral Ed25519 key outside production when unset', async () => {
    const key = await loadRegistryKey({ NODE_ENV: 'development' });
    expect(key.kty).toBe('OKP');
    expect(key.crv).toBe('Ed25519');
    expect(typeof key.d).toBe('string');
  });
});

describe('key rotation and revoked keys', () => {
  it('parses public-only previous JWKS and strictly rejects private key material ("d")', async () => {
    const { privateJwk, publicJwk } = await generateKeyPair();
    expect(parsePublicJwks(JSON.stringify({ keys: [publicJwk] }), 'REGISTRY_PREVIOUS_JWKS')).toEqual([publicJwk]);

    expect(() => parsePublicJwks(JSON.stringify({ keys: [privateJwk] }), 'REGISTRY_PREVIOUS_JWKS'))
      .toThrow('private field "d" is forbidden');
    expect(() => parsePublicJwks('{bad:secret-leak', 'REGISTRY_PREVIOUS_JWKS'))
      .toThrow('REGISTRY_PREVIOUS_JWKS is not valid JSON.');
    expect(() => parsePublicJwks('{bad:secret-leak', 'REGISTRY_PREVIOUS_JWKS'))
      .not.toThrow('secret-leak');
    expect(() => parsePublicJwks(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', x: 'abc' }] }), 'REGISTRY_PREVIOUS_JWKS'))
      .toThrow('must be a public Ed25519 JWK');
  });

  it('parses and deduplicates revoked key entries while rejecting invalid shapes', () => {
    const parsed = parseRevokedKeys(JSON.stringify([
      { kid: 'old-1', at: 1796049999, reason: '  rotated  ' },
      { kid: 'old-1', at: 1796050000, reason: 'duplicate' },
      { kid: 'old-2', at: 1796050100 },
    ]), 'REGISTRY_REVOKED_KEYS');
    expect(parsed).toEqual([
      { kid: 'old-1', at: 1796049999, reason: 'rotated' },
      { kid: 'old-2', at: 1796050100 },
    ]);

    expect(() => parseRevokedKeys('{"bad":true}', 'REGISTRY_REVOKED_KEYS')).toThrow('must be a JSON array');
    expect(() => parseRevokedKeys('[{"kid":"","at":1}]', 'REGISTRY_REVOKED_KEYS')).toThrow('non-empty string');
    expect(() => parseRevokedKeys('[{"kid":"k1","at":-1}]', 'REGISTRY_REVOKED_KEYS')).toThrow('non-negative integer');
    expect(() => parseRevokedKeys('{bad:revoked-secret', 'REGISTRY_REVOKED_KEYS')).not.toThrow('revoked-secret');
  });

  it('serves active + previous public keys, strips revoked keys from JWKS, and defaults rotation to 90 days', async () => {
    const active = await generateKeyPair();
    const prev = await generateKeyPair();
    const revoked = await generateKeyPair();
    const createdAt = 1_790_000_000;

    const state = await loadRegistryKeyState({
      NODE_ENV: 'production',
      REGISTRY_KEY_JWK: JSON.stringify(active.privateJwk),
      REGISTRY_PREVIOUS_JWKS: JSON.stringify({ keys: [prev.publicJwk, active.publicJwk, revoked.publicJwk] }),
      REGISTRY_REVOKED_KEYS: JSON.stringify([{ kid: revoked.kid, at: createdAt - 10, reason: 'compromised' }]),
      REGISTRY_KEY_CREATED_AT: String(createdAt),
    });

    expect(state.jwks.keys.map((k) => k.kid)).toEqual([active.kid, prev.kid]);
    expect(state.jwks.keys.every((k) => !('d' in k))).toBe(true);
    expect(state.revokedKeys).toEqual([{ kid: revoked.kid, at: createdAt - 10, reason: 'compromised' }]);
    expect(state.rotationIntervalSeconds).toBe(DEFAULT_KEY_ROTATION_SECONDS);
    expect(keyRotationStatus(state, createdAt + 100).rotation_due).toBe(false);
    expect(keyRotationStatus(state, createdAt + DEFAULT_KEY_ROTATION_SECONDS).rotation_due).toBe(true);
  });

  it('fails closed when the active signing key is listed as revoked (by kid or thumbprint)', async () => {
    const active = await generateKeyPair();
    const tp = await thumbprint(active.publicJwk);
    const customActive = { ...active.privateJwk, kid: 'active-custom-label' };

    await expect(loadRegistryKeyState({
      NODE_ENV: 'production',
      REGISTRY_KEY_JWK: JSON.stringify(customActive),
      REGISTRY_REVOKED_KEYS: JSON.stringify([{ kid: 'active-custom-label', at: 1790000000, reason: 'leaked' }]),
    })).rejects.toThrow('Active registry signing key is listed in REGISTRY_REVOKED_KEYS');

    await expect(loadRegistryKeyState({
      NODE_ENV: 'production',
      REGISTRY_KEY_JWK: JSON.stringify(customActive),
      REGISTRY_REVOKED_KEYS: JSON.stringify([{ kid: tp, at: 1790000000, reason: 'leaked' }]),
    })).rejects.toThrow('Active registry signing key is listed in REGISTRY_REVOKED_KEYS');
  });

  it('supports a short rotation interval (e.g. 60 seconds) and rejects invalid values', async () => {
    const active = await generateKeyPair();
    const createdAt = 1_790_000_000;
    const state = await loadRegistryKeyState({
      NODE_ENV: 'production',
      REGISTRY_KEY_JWK: JSON.stringify(active.privateJwk),
      REGISTRY_KEY_CREATED_AT: String(createdAt),
      REGISTRY_KEY_ROTATION_SECONDS: '60',
    });

    expect(keyRotationStatus(state, createdAt + 59).rotation_due).toBe(false);
    expect(keyRotationStatus(state, createdAt + 60).rotation_due).toBe(true);

    await expect(loadRegistryKeyState({
      NODE_ENV: 'production',
      REGISTRY_KEY_JWK: JSON.stringify(active.privateJwk),
      REGISTRY_KEY_ROTATION_SECONDS: '0',
    })).rejects.toThrow('REGISTRY_KEY_ROTATION_SECONDS must be an integer >= 1.');
  });

  it('transitions cleanly through graceful rotation, compromise rotation, and retiring a key as revoked', async () => {
    const k1 = await generateKeyPair();
    const k2 = await generateKeyPair();
    const k3 = await generateKeyPair();

    // Graceful rotation k1 -> k2: k1 stays in previousJwks so old signatures still verify.
    const r1 = await buildRotatedKeyState({
      currentPrivateJwk: k1.privateJwk,
      newPrivateJwk: k2.privateJwk,
      nowSeconds: 1000,
    });
    expect(r1.activeKid).toBe(k2.kid);
    expect(r1.rotatedFromKid).toBe(k1.kid);
    expect(r1.previousJwks.keys.map((k) => k.kid)).toEqual([k1.kid]);
    expect(r1.revokedKeys).toEqual([]);

    // Cannot revoke the currently active key.
    await expect(revokeKeyFromState({
      activePrivateJwk: r1.activePrivateJwk,
      currentPreviousKeys: r1.previousJwks.keys,
      kid: k2.kid,
      nowSeconds: 1060,
      reason: 'test',
    })).rejects.toThrow('Cannot revoke the active signing key');

    // Revoke retired k1 after grace period.
    const retired = await revokeKeyFromState({
      activePrivateJwk: r1.activePrivateJwk,
      currentPreviousKeys: r1.previousJwks.keys,
      currentRevokedKeys: r1.revokedKeys,
      kid: k1.kid,
      nowSeconds: 1060,
      reason: 'grace period ended',
    });
    expect(retired.previousJwks.keys).toEqual([]);
    expect(retired.revokedKeys).toEqual([{ kid: k1.kid, at: 1060, reason: 'grace period ended' }]);

    // Compromise rotation k2 -> k3: k2 goes directly into revokedKeys and is absent from previousJwks.
    const r2 = await buildRotatedKeyState({
      currentPrivateJwk: r1.activePrivateJwk,
      newPrivateJwk: k3.privateJwk,
      currentPreviousKeys: retired.previousJwks.keys,
      currentRevokedKeys: retired.revokedKeys,
      nowSeconds: 1120,
      revokePreviousReason: 'compromised',
    });
    expect(r2.previousJwks.keys).toEqual([]);
    expect(r2.revokedKeys).toEqual([
      { kid: k1.kid, at: 1060, reason: 'grace period ended' },
      { kid: k2.kid, at: 1120, reason: 'compromised' },
    ]);

    // Refuses rotating back to an already-revoked key.
    await expect(buildRotatedKeyState({
      currentPrivateJwk: r2.activePrivateJwk,
      newPrivateJwk: k1.privateJwk,
      currentRevokedKeys: r2.revokedKeys,
      nowSeconds: 1180,
    })).rejects.toThrow('New signing key is already listed as revoked');
  });
});
