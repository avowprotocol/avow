import { chmodSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '@avowprotocol/sdk';
import { createKeyFile, decryptKey, encryptKey, loadKey } from '../src/keystore.js';

const PASS = 'correct horse battery staple';

describe('keystore', () => {
  it('encrypts and decrypts a key; the wrong passphrase or a changed file fails', async () => {
    const k = await generateKeyPair();
    const f = encryptKey(k.privateJwk, PASS);
    expect(JSON.stringify(f)).not.toContain(k.privateJwk.d as string);
    expect(decryptKey(f, PASS)).toEqual(k.privateJwk);
    expect(() => decryptKey(f, 'wrong passphrase!!')).toThrow(/decrypt/);
    expect(() => decryptKey({ ...f, kid: 'other' }, PASS)).toThrow();
    const ct = Buffer.from(f.ct, 'base64'); ct[0] ^= 1;
    expect(() => decryptKey({ ...f, ct: ct.toString('base64') }, PASS)).toThrow(/decrypt/);
    expect(() => encryptKey(k.privateJwk, 'short')).toThrow(/12 characters/);
  });

  it('writes key files with mode 600, refuses readable files, prints only the public key', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'avow-gw-'));
    const path = join(dir, 'agent.key.json');
    const pub = await createKeyFile(path, PASS);
    expect(pub).not.toHaveProperty('d');
    const s = loadKey(path, PASS, 'avow:clinic.example:agent:priya');
    expect(s.kid).toBe(pub.kid);
    expect(s.privateJwk.d).toBeTruthy();
    await expect(createKeyFile(path, PASS)).rejects.toThrow(); // never overwrites
    if (process.platform !== 'win32') {
      chmodSync(path, 0o644);
      expect(() => loadKey(path, PASS, 'x')).toThrow(/chmod 600/);
    }
  });
});
