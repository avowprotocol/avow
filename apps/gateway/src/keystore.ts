import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { generateKeyPair, publicJwkOf, type Jwk, type Signer } from '@avowprotocol/sdk';

/**
 * Signing keys at rest (design §4, §12): one Ed25519 private JWK per file, encrypted with AES-256-GCM under a key
 * derived from a passphrase (scrypt). The passphrase comes from the environment, never from the config file.
 *
 * File format (JSON): { "v": 1, "kdf": "scrypt", "n": 32768, "r": 8, "p": 1, "salt": b64, "iv": b64, "ct": b64, "tag": b64,
 *                       "kid": "<thumbprint>", "public": <public JWK> }
 * The public part is kept in clear so operators can publish it without the passphrase.
 */
export interface KeyFile {
  v: 1;
  kdf: 'scrypt';
  n: number;
  r: number;
  p: number;
  salt: string;
  iv: string;
  ct: string;
  tag: string;
  kid: string;
  public: Jwk;
}

const N = 32768, R = 8, P = 1;
const b64 = (b: Buffer) => b.toString('base64');

function derive(passphrase: string, salt: Buffer, n = N, r = R, p = P): Buffer {
  if (!passphrase || passphrase.length < 12) throw new Error('the key passphrase must be at least 12 characters');
  return scryptSync(passphrase, salt, 32, { N: n, r, p, maxmem: 128 * n * r * 2 });
}

export function encryptKey(privateJwk: Jwk, passphrase: string): KeyFile {
  const salt = randomBytes(16), iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', derive(passphrase, salt), iv);
  c.setAAD(Buffer.from(`avow-gateway-key|${privateJwk.kid ?? ''}`));
  const ct = Buffer.concat([c.update(JSON.stringify(privateJwk), 'utf8'), c.final()]);
  return { v: 1, kdf: 'scrypt', n: N, r: R, p: P, salt: b64(salt), iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()), kid: String(privateJwk.kid), public: publicJwkOf(privateJwk) };
}

export function decryptKey(f: KeyFile, passphrase: string): Jwk {
  if (f?.v !== 1 || f.kdf !== 'scrypt') throw new Error('not an Avow gateway key file (v1, scrypt)');
  const d = createDecipheriv('aes-256-gcm', derive(passphrase, Buffer.from(f.salt, 'base64'), f.n, f.r, f.p), Buffer.from(f.iv, 'base64'));
  d.setAAD(Buffer.from(`avow-gateway-key|${f.kid}`));
  d.setAuthTag(Buffer.from(f.tag, 'base64'));
  let jwk: Jwk;
  try {
    jwk = JSON.parse(Buffer.concat([d.update(Buffer.from(f.ct, 'base64')), d.final()]).toString('utf8'));
  } catch {
    throw new Error('could not decrypt the key file: wrong passphrase or the file was changed');
  }
  if (jwk.kid !== f.kid || jwk.x !== f.public.x) throw new Error('key file is inconsistent: public part does not match the private key');
  return jwk;
}

/** Refuses key files that group or others can read or write (same rule as ssh). Skipped on Windows. */
export function assertPrivateFile(path: string): void {
  if (process.platform === 'win32') return;
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) throw new Error(`${path} is readable by other users (mode ${mode.toString(8)}); run: chmod 600 ${path}`);
}

export function loadKey(path: string, passphrase: string, iss: string): Signer & { publicJwk: Jwk } {
  assertPrivateFile(path);
  const f = JSON.parse(readFileSync(path, 'utf8')) as KeyFile;
  const privateJwk = decryptKey(f, passphrase);
  return { privateJwk, kid: f.kid, iss, publicJwk: f.public };
}

/** Creates a new encrypted key file (mode 600) and returns its public JWK, to publish in the operator's jwks.json. */
export async function createKeyFile(path: string, passphrase: string): Promise<Jwk> {
  const k = await generateKeyPair();
  writeFileSync(path, JSON.stringify(encryptKey(k.privateJwk, passphrase), null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  chmodSync(path, 0o600);
  return k.publicJwk;
}
