import { describe, expect, it } from 'vitest';
import { staticResolver } from '@avowprotocol/sdk';
import { buildRegistry } from '../src/app.js';
import { memoryStore } from '../src/store.js';

function createTestRegistry(opts: { now?: () => number; withSender?: boolean; publicUrl?: string } = {}) {
  const sent: { email: string; code: string }[] = [];
  const store = memoryStore();
  const app = buildRegistry({
    store,
    publicUrl: opts.publicUrl ?? 'https://avowprotocol.dev',
    salt: 'test-salt-0123456789-0123456789-xx',
    resolveKey: staticResolver({}),
    now: opts.now,
    sendPortalOtp: opts.withSender === false ? undefined : async ({ email, code }) => { sent.push({ email, code }); },
  });
  return { app, store, sent };
}

function cookiePairs(setCookie: string | string[] | undefined): string[] {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.map((c) => String(c).split(';')[0] ?? '').filter(Boolean);
}

async function getCsrf(app: ReturnType<typeof buildRegistry>) {
  const r = await app.inject({ url: '/api/v1/portal/csrf' });
  const token = r.json().csrf_token as string;
  const csrfCookie = cookiePairs(r.headers['set-cookie']).find((c) => c.startsWith('avow_portal_csrf='))!;
  return { token, csrfCookie };
}

describe('Developer Portal auth & security (PRJ-059-T-0024 / PRJ-059-T-0027)', () => {
  it('serves /portal with strict CSP, CSRF cookie, and security headers', async () => {
    const { app } = createTestRegistry();
    const r = await app.inject({ url: '/portal' });
    expect(r.statusCode).toBe(200);
    expect(r.headers['content-type']).toContain('text/html');
    expect(r.headers['cache-control']).toBe('no-store');
    expect(r.headers['x-frame-options']).toBe('DENY');
    expect(r.headers['x-content-type-options']).toBe('nosniff');
    expect(r.headers['referrer-policy']).toBe('no-referrer');
    expect(r.headers['permissions-policy']).toContain('camera=()');
    expect(r.headers['cross-origin-opener-policy']).toBe('same-origin');
    expect(r.headers['cross-origin-resource-policy']).toBe('same-origin');
    expect(r.headers['strict-transport-security']).toContain('max-age=31536000');
    expect(r.headers['x-robots-tag']).toBe('noindex, nofollow');
    expect(String(r.headers['content-security-policy'])).toContain("default-src 'none'");
    expect(String(r.headers['content-security-policy'])).toContain("object-src 'none'");
    expect(String(r.headers['content-security-policy'])).toContain("frame-ancestors 'none'");
    expect(String(r.headers['set-cookie'])).toContain('avow_portal_csrf=');
  });

  it('rejects state-changing portal requests with missing/mismatched CSRF or cross-site origin', async () => {
    const { app } = createTestRegistry();
    const { token, csrfCookie } = await getCsrf(app);

    const noCsrf = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/start',
      payload: { email: 'dev@example.com' },
    });
    expect(noCsrf.statusCode).toBe(403);
    expect(noCsrf.json().error).toBe('csrf_invalid');

    const badCsrf = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/start',
      headers: { cookie: csrfCookie, 'x-csrf-token': 'wrong-token' },
      payload: { email: 'dev@example.com' },
    });
    expect(badCsrf.statusCode).toBe(403);
    expect(badCsrf.json().error).toBe('csrf_invalid');

    const badOrigin = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/start',
      headers: { cookie: csrfCookie, 'x-csrf-token': token, origin: 'https://evil.example' },
      payload: { email: 'dev@example.com' },
    });
    expect(badOrigin.statusCode).toBe(403);
    expect(badOrigin.json().error).toBe('csrf_rejected');

    const crossSite = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/logout',
      headers: { cookie: csrfCookie, 'x-csrf-token': token, 'sec-fetch-site': 'cross-site' },
    });
    expect(crossSite.statusCode).toBe(403);
    expect(crossSite.json().error).toBe('csrf_rejected');
  });

  it('rejects bad emails and returns 503 when email sender is unconfigured', async () => {
    const { app } = createTestRegistry({ withSender: false });
    const { token, csrfCookie } = await getCsrf(app);
    const headers = { cookie: csrfCookie, 'x-csrf-token': token };

    const bad = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'not-an-email' } });
    expect(bad.statusCode).toBe(400);

    const unconfigured = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'dev@example.com' } });
    expect(unconfigured.statusCode).toBe(503);
  });

  it('signs up a new user via email + 6-digit OTP, creates a session, and logs out', async () => {
    const { app, sent } = createTestRegistry();
    const { token, csrfCookie } = await getCsrf(app);
    const csrfHeaders = { cookie: csrfCookie, 'x-csrf-token': token };

    const start = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers: csrfHeaders, payload: { email: '  Dev@Example.COM ' } });
    expect(start.statusCode).toBe(200);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.email).toBe('dev@example.com');
    expect(sent[0]!.code).toMatch(/^\d{6}$/);

    const verify = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/verify',
      headers: csrfHeaders,
      payload: { email: 'dev@example.com', code: sent[0]!.code },
    });
    expect(verify.statusCode).toBe(200);
    const firstUser = verify.json().user;
    expect(firstUser.email).toBe('dev@example.com');
    expect(firstUser.id).toMatch(/^usr_/);

    const rawSetCookie = verify.headers['set-cookie'];
    expect(String(rawSetCookie)).toContain('HttpOnly');
    expect(String(rawSetCookie)).toContain('SameSite=Lax');
    expect(String(rawSetCookie)).toContain('Secure');

    const sessionCookie = cookiePairs(rawSetCookie).find((c) => c.startsWith('avow_portal='))!;
    const bothCookies = `${csrfCookie}; ${sessionCookie}`;
    const me = await app.inject({ url: '/api/v1/portal/me', headers: { cookie: bothCookies } });
    expect(me.statusCode).toBe(200);
    expect(me.json().user.id).toBe(firstUser.id);

    // Signing in again reuses the existing user ID
    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers: csrfHeaders, payload: { email: 'dev@example.com' } });
    const verify2 = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/verify',
      headers: csrfHeaders,
      payload: { email: 'dev@example.com', code: sent[1]!.code },
    });
    expect(verify2.statusCode).toBe(200);
    expect(verify2.json().user.id).toBe(firstUser.id);

    // Logout invalidates the session
    const logout = await app.inject({ method: 'POST', url: '/api/v1/portal/logout', headers: { cookie: bothCookies, 'x-csrf-token': token } });
    expect(logout.statusCode).toBe(200);
    const meAfter = await app.inject({ url: '/api/v1/portal/me', headers: { cookie: bothCookies } });
    expect(meAfter.statusCode).toBe(401);
  });

  it('rejects expired OTPs and locks out after 5 wrong attempts', async () => {
    let t = 1_700_000_000;
    const { app, sent } = createTestRegistry({ now: () => t });
    const { token, csrfCookie } = await getCsrf(app);
    const headers = { cookie: csrfCookie, 'x-csrf-token': token };

    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'user@example.com' } });
    const code = sent[0]!.code;
    const wrong = code === '000000' ? '999999' : '000000';

    for (let i = 0; i < 4; i++) {
      const r = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', headers, payload: { email: 'user@example.com', code: wrong } });
      expect(r.statusCode).toBe(401);
    }
    const fifth = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', headers, payload: { email: 'user@example.com', code: wrong } });
    expect(fifth.statusCode).toBe(401);

    const afterLock = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', headers, payload: { email: 'user@example.com', code } });
    expect(afterLock.statusCode).toBe(401);

    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'user@example.com' } });
    t += 601;
    const expired = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', headers, payload: { email: 'user@example.com', code: sent[1]!.code } });
    expect(expired.statusCode).toBe(401);
  });

  it('rate-limits repeated OTP send requests per email', async () => {
    const { app } = createTestRegistry();
    const { token, csrfCookie } = await getCsrf(app);
    const headers = { cookie: csrfCookie, 'x-csrf-token': token };

    for (let i = 0; i < 5; i++) {
      const r = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'flood@example.com' } });
      expect(r.statusCode).toBe(200);
    }
    const blocked = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', headers, payload: { email: 'flood@example.com' } });
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('900');
  });
});
