import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateKeyPair, publicJwkOf } from '@avowprotocol/sdk';
import { loadRegistryKey } from '../src/key.js';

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
