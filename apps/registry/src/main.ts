import { isFetchableDomain, wellKnownResolver } from '@avowprotocol/sdk';
import { createKeyChangeMailer, loadAlertConfig } from './alerts.js';
import { buildRegistry } from './app.js';
import { keyRotationStatus, loadRegistryKeyState } from './key.js';
import { publicFetch } from './public-fetch.js';
import { memoryStore, type Store } from './store.js';

const env = process.env;
const port = Number(env.PORT ?? 8787);
const host = env.HOST ?? '0.0.0.0';
const publicUrl = (env.PUBLIC_URL ?? `http://localhost:${port}`).replace(/\/$/, '');
// Where the verify page lives, for verify links. Same as PUBLIC_URL in production (one domain);
// locally the website runs on its own port, e.g. VERIFY_URL=http://localhost:4321.
const verifyUrl = (env.VERIFY_URL ?? publicUrl).replace(/\/$/, '');
const salt = env.AVOW_SALT ?? '';
if (env.NODE_ENV === 'production' && salt.length < 32) {
  console.error('AVOW_SALT must be set to a random secret of at least 32 characters in production.');
  process.exit(1);
}

const adminTokenSha256 = (env.ADMIN_TOKEN_SHA256 ?? '').trim().toLowerCase();
if (adminTokenSha256 && !/^[0-9a-f]{64}$/.test(adminTokenSha256)) console.warn('ADMIN_TOKEN_SHA256 must be 64 hex characters (sha256 of the token): the admin dashboard is off.');

const store: Store = env.DATABASE_URL ? await (await import('./pg-store.js')).pgStore(env.DATABASE_URL) : memoryStore();
if (!env.DATABASE_URL) console.warn('No DATABASE_URL: using the in-memory store (data is lost on restart).');

// The registry's own signing key (for level attestations): prefer REGISTRY_KEY_JWK (e.g. from Infisical CLI),
// fall back to REGISTRY_KEY_FILE, and only generate a fresh key per start outside production.
if (!env.REGISTRY_KEY_JWK?.trim() && !env.REGISTRY_KEY_FILE?.trim() && env.NODE_ENV !== 'production') {
  console.warn('No REGISTRY_KEY_JWK or REGISTRY_KEY_FILE: generating an ephemeral signing key (changes on restart).');
}
let keyState;
try {
  keyState = await loadRegistryKeyState(env);
} catch (err) {
  console.error((err as Error).message);
  process.exit(1);
}
const initialRotation = keyRotationStatus(keyState);
if (initialRotation.rotation_due) {
  console.warn(`Registry signing key ${initialRotation.active_kid} is due for rotation (next_rotation_at=${initialRotation.next_rotation_at}).`);
}

const fetchRevocations = async (domain: string) => {
  if (!isFetchableDomain(domain)) throw new Error(`${domain} is not a public DNS name`);
  const res = await publicFetch(`https://${domain}/.well-known/avow/revoked.json`, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`${domain} answered ${res.status}`);
  const body = (await res.json()) as { revoked?: { jti: string; at?: number; reason?: string }[] };
  return Array.isArray(body.revoked) ? body.revoked : [];
};

let alertConfig;
try {
  alertConfig = loadAlertConfig(env);
} catch (err) {
  console.error((err as Error).message);
  process.exit(1);
}
const alertMailer = alertConfig
  ? createKeyChangeMailer({
      ...alertConfig,
      onError: (err, event) => console.error(`Key-change alert failed for ${event.agentId}: ${err}`),
    })
  : null;

const app = buildRegistry({
  store, resolveKey: wellKnownResolver(publicFetch, { cacheSeconds: 300 }), fetchRevocations, publicUrl, verifyUrl, salt: salt || 'dev-salt-not-for-production',
  jwks: keyState.jwks, revokedKeys: keyState.revokedKeys, keyRotation: () => keyRotationStatus(keyState),
  adminTokenSha256: adminTokenSha256 || undefined,
  onKeyChange: alertMailer ? (event) => alertMailer.notify(event) : undefined,
  corsOrigins: (env.CORS_ORIGINS ?? [...new Set([publicUrl, verifyUrl])].join(',')).split(',').map((s) => s.trim()).filter(Boolean), logger: env.LOG !== 'off',
});

// Intents are kept 90 days after they expire, then deleted.
setInterval(() => { store.purgeIntents(Math.floor(Date.now() / 1000) - 90 * 86400).catch(() => undefined); }, 3600_000).unref();
// Remind operators when the active signing key reaches its rotation interval (default: 90 days).
const rotationCheckMs = Math.min(Math.max(Math.floor(keyState.rotationIntervalSeconds / 2), 5), 3600) * 1000;
setInterval(() => {
  const status = keyRotationStatus(keyState);
  if (status.rotation_due) {
    console.warn(`Registry signing key ${status.active_kid} is due for rotation (next_rotation_at=${status.next_rotation_at}).`);
  }
}, rotationCheckMs).unref();

await app.listen({ port, host });
console.log(`Avow registry on ${host}:${port} (public URL ${publicUrl}, verify links ${verifyUrl}/v/…, active key ${initialRotation.active_kid}, jwks keys ${initialRotation.active_keys}, revoked keys ${initialRotation.revoked_keys}, key-change alerts ${alertMailer ? 'on' : 'off'})`);
