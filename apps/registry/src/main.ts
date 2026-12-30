import { readFileSync } from 'node:fs';
import nodemailer from 'nodemailer';
import { generateKeyPair, isFetchableDomain, publicJwkOf, wellKnownResolver } from '@avowprotocol/sdk';
import { buildRegistry } from './app.js';
import type { PortalOtpSender } from './portal.js';
import { portalOtpEmail } from './portal-email.js';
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

// The registry's own signing key (for level attestations). A fresh one per start in development.
const key = env.REGISTRY_KEY_FILE ? JSON.parse(readFileSync(env.REGISTRY_KEY_FILE, 'utf8')) : (await generateKeyPair()).privateJwk;
const jwks = { keys: [publicJwkOf(key)] };

const fetchRevocations = async (domain: string) => {
  if (!isFetchableDomain(domain)) throw new Error(`${domain} is not a public DNS name`);
  const res = await publicFetch(`https://${domain}/.well-known/avow/revoked.json`, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`${domain} answered ${res.status}`);
  const body = (await res.json()) as { revoked?: { jti: string; at?: number; reason?: string }[] };
  return Array.isArray(body.revoked) ? body.revoked : [];
};

const smtpHost = (env.SMTP_HOST ?? '').trim();
const smtpPort = Number(env.SMTP_PORT ?? 587);
const smtpUser = (env.SMTP_USER ?? '').trim();
const smtpPass = env.SMTP_PASS ?? '';
const resendKey = (env.RESEND_API_KEY ?? '').trim();
const portalFrom = (env.PORTAL_FROM_EMAIL ?? smtpUser).trim();

const smtpTransport = smtpHost && smtpUser && smtpPass
  ? nodemailer.createTransport({
      host: smtpHost,
      port: smtpPort,
      secure: smtpPort === 465,
      auth: { user: smtpUser, pass: smtpPass },
      connectionTimeout: 8000,
      socketTimeout: 8000,
    })
  : null;

const sendPortalOtp: PortalOtpSender | undefined = smtpTransport && portalFrom
  ? async ({ email, code, expiresInMinutes }) => {
      const msg = portalOtpEmail({ code, expiresInMinutes, publicUrl });
      await smtpTransport.sendMail({ from: portalFrom, to: email, subject: msg.subject, text: msg.text, html: msg.html });
    }
  : resendKey && portalFrom
    ? async ({ email, code, expiresInMinutes }) => {
        const msg = portalOtpEmail({ code, expiresInMinutes, publicUrl });
        const res = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { authorization: `Bearer ${resendKey}`, 'content-type': 'application/json' },
          body: JSON.stringify({ from: portalFrom, to: [email], subject: msg.subject, text: msg.text, html: msg.html }),
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) throw new Error(`Resend answered ${res.status}`);
      }
    : env.NODE_ENV !== 'production'
      ? async ({ email, code, expiresInMinutes }) => {
          console.log(`[portal dev] OTP for ${email}: ${code} (expires in ${expiresInMinutes}m)`);
        }
      : undefined;

const app = buildRegistry({
  store, resolveKey: wellKnownResolver(publicFetch, { cacheSeconds: 300 }), fetchRevocations, publicUrl, verifyUrl, salt: salt || 'dev-salt-not-for-production', jwks, adminTokenSha256: adminTokenSha256 || undefined,
  sendPortalOtp,
  corsOrigins: (env.CORS_ORIGINS ?? [...new Set([publicUrl, verifyUrl])].join(',')).split(',').map((s) => s.trim()).filter(Boolean), logger: env.LOG !== 'off',
});

// Intents are kept 90 days after they expire, then deleted; expired portal OTPs/sessions are purged hourly.
setInterval(() => {
  const t = Math.floor(Date.now() / 1000);
  store.purgeIntents(t - 90 * 86400).catch(() => undefined);
  store.purgePortalExpired(t).catch(() => undefined);
}, 3600_000).unref();

await app.listen({ port, host });
console.log(`Avow registry on ${host}:${port} (public URL ${publicUrl}, verify links ${verifyUrl}/v/…)`);
