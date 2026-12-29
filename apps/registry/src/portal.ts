import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { newCode } from './codes.js';
import { rateLimiter } from './limits.js';
import { PORTAL_CSP, PORTAL_PAGE } from './portal-page.js';
import type { Store } from './store.js';

export interface PortalOtpMessage {
  email: string;
  code: string;
  expiresInMinutes: number;
}

export type PortalOtpSender = (msg: PortalOtpMessage) => Promise<void>;

export interface PortalRouteOptions {
  store: Store;
  salt: string;
  publicUrl: string;
  now: () => number;
  ipOf: (req: FastifyRequest) => string;
  sendPortalOtp?: PortalOtpSender;
}

const PORTAL_COOKIE = 'avow_portal';
const OTP_TTL_SECONDS = 600;         // 10 minutes
const SESSION_TTL_SECONDS = 7 * 86400; // 7 days
const MAX_OTP_ATTEMPTS = 5;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const email = raw.trim().toLowerCase();
  if (email.length < 5 || email.length > 254 || !EMAIL_RE.test(email)) return null;
  return email;
}

function parseCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) return decodeURIComponent(part.slice(eq + 1).trim());
  }
  return null;
}

export function registerPortalRoutes(app: FastifyInstance, opts: PortalRouteOptions): void {
  const { store, salt, publicUrl, now, ipOf, sendPortalOtp } = opts;
  const isHttps = publicUrl.startsWith('https://');
  const startIpLimit = rateLimiter(10, 900);    // 10 OTP sends per IP per 15 min
  const startEmailLimit = rateLimiter(5, 900);  // 5 OTP sends per email per 15 min
  const verifyIpLimit = rateLimiter(15, 900);   // 15 verify attempts per IP per 15 min

  const hashOtp = (email: string, code: string) =>
    createHash('sha256').update(`${salt}|portal-otp|${email}|${code}`).digest('hex');
  const hashToken = (token: string) =>
    createHash('sha256').update(`${salt}|portal-session|${token}`).digest('hex');

  const noStore = (reply: FastifyReply) =>
    reply
      .header('cache-control', 'no-store')
      .header('x-robots-tag', 'noindex, nofollow')
      .header('x-frame-options', 'DENY');

  const setSessionCookie = (reply: FastifyReply, token: string, maxAge: number) => {
    const attrs = [
      `${PORTAL_COOKIE}=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${maxAge}`,
      ...(isHttps ? ['Secure'] : []),
    ];
    reply.header('set-cookie', attrs.join('; '));
  };

  app.get('/portal', async (_req, reply) => {
    noStore(reply);
    return reply
      .header('content-security-policy', PORTAL_CSP)
      .header('referrer-policy', 'no-referrer')
      .type('text/html; charset=utf-8')
      .send(PORTAL_PAGE);
  });

  app.post('/api/v1/portal/auth/start', async (req, reply) => {
    noStore(reply);
    const t = now();
    if (!startIpLimit(ipOf(req), t)) {
      return reply.header('retry-after', '900').code(429).send({ error: 'too_many_requests', detail: 'Too many code requests. Wait 15 minutes.' });
    }
    const email = normalizeEmail((req.body as { email?: unknown } | null)?.email);
    if (!email) {
      return reply.code(400).send({ error: 'bad_email', detail: 'Enter a valid email address.' });
    }
    if (!startEmailLimit(email, t)) {
      return reply.header('retry-after', '900').code(429).send({ error: 'too_many_requests', detail: 'Too many code requests for this email. Wait 15 minutes.' });
    }
    if (!sendPortalOtp) {
      return reply.code(503).send({ error: 'email_not_configured', detail: 'Email delivery is not configured on this server.' });
    }

    const code = newCode();
    await store.putPortalOtp({
      email,
      codeHash: hashOtp(email, code),
      attempts: 0,
      expiresAt: t + OTP_TTL_SECONDS,
      createdAt: t,
    });
    try {
      await sendPortalOtp({ email, code, expiresInMinutes: OTP_TTL_SECONDS / 60 });
    } catch {
      await store.deletePortalOtp(email);
      return reply.code(502).send({ error: 'email_send_failed', detail: 'Could not send the one-time code. Try again.' });
    }

    return { ok: true, message: 'If that email is valid, a 6-digit code was sent.', expires_in: OTP_TTL_SECONDS };
  });

  app.post('/api/v1/portal/auth/verify', async (req, reply) => {
    noStore(reply);
    const t = now();
    if (!verifyIpLimit(ipOf(req), t)) {
      return reply.header('retry-after', '900').code(429).send({ error: 'too_many_requests', detail: 'Too many attempts. Wait 15 minutes.' });
    }
    const body = (req.body ?? {}) as { email?: unknown; code?: unknown };
    const email = normalizeEmail(body.email);
    const code = typeof body.code === 'string' ? body.code.replace(/\D/g, '') : '';
    if (!email || !/^\d{6}$/.test(code)) {
      return reply.code(400).send({ error: 'bad_request', detail: 'Send a valid email and 6-digit code.' });
    }

    const rec = await store.getPortalOtp(email);
    if (!rec || rec.expiresAt <= t) {
      if (rec) await store.deletePortalOtp(email);
      return reply.code(401).send({ error: 'invalid_code', detail: 'Invalid or expired one-time code.' });
    }
    if (rec.attempts >= MAX_OTP_ATTEMPTS) {
      await store.deletePortalOtp(email);
      return reply.code(429).send({ error: 'too_many_attempts', detail: 'Too many wrong codes. Request a new one.' });
    }

    const expected = Buffer.from(rec.codeHash, 'hex');
    const actual = Buffer.from(hashOtp(email, code), 'hex');
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
      const attempts = await store.incrementPortalOtpAttempts(email);
      if (attempts >= MAX_OTP_ATTEMPTS) await store.deletePortalOtp(email);
      return reply.code(401).send({ error: 'invalid_code', detail: 'Invalid or expired one-time code.' });
    }

    await store.deletePortalOtp(email);
    const user = await store.upsertPortalUser(`usr_${randomUUID()}`, email, t);
    const rawToken = randomBytes(32).toString('base64url');
    await store.putPortalSession({
      tokenHash: hashToken(rawToken),
      userId: user.id,
      expiresAt: t + SESSION_TTL_SECONDS,
      createdAt: t,
    });
    setSessionCookie(reply, rawToken, SESSION_TTL_SECONDS);

    return {
      ok: true,
      user: { id: user.id, email: user.email, created_at: user.createdAt, last_login_at: user.lastLoginAt },
    };
  });

  app.get('/api/v1/portal/me', async (req, reply) => {
    noStore(reply);
    const token = parseCookie(req.headers.cookie, PORTAL_COOKIE);
    if (!token) return reply.code(401).send({ error: 'unauthorized' });
    const found = await store.getPortalSession(hashToken(token), now());
    if (!found) {
      setSessionCookie(reply, '', 0);
      return reply.code(401).send({ error: 'unauthorized' });
    }
    return {
      user: {
        id: found.user.id,
        email: found.user.email,
        created_at: found.user.createdAt,
        last_login_at: found.user.lastLoginAt,
      },
    };
  });

  app.post('/api/v1/portal/logout', async (req, reply) => {
    noStore(reply);
    const token = parseCookie(req.headers.cookie, PORTAL_COOKIE);
    if (token) await store.deletePortalSession(hashToken(token));
    setSessionCookie(reply, '', 0);
    return { ok: true };
  });
}
