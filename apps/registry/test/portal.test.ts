import { describe, expect, it } from 'vitest';
import { staticResolver } from '@avowprotocol/sdk';
import { buildRegistry } from '../src/app.js';
import { memoryStore } from '../src/store.js';

function createTestRegistry(opts: { now?: () => number; withSender?: boolean } = {}) {
  const sent: { email: string; code: string }[] = [];
  const store = memoryStore();
  const app = buildRegistry({
    store,
    publicUrl: 'https://avowprotocol.dev',
    salt: 'test-salt-0123456789-0123456789-xx',
    resolveKey: staticResolver({}),
    now: opts.now,
    sendPortalOtp: opts.withSender === false ? undefined : async ({ email, code }) => { sent.push({ email, code }); },
  });
  return { app, store, sent };
}

function cookiePair(setCookie: string | string[] | undefined): string {
  const raw = Array.isArray(setCookie) ? setCookie[0] : setCookie;
  return String(raw ?? '').split(';')[0] ?? '';
}

describe('Developer Portal auth (PRJ-059-T-0024)', () => {
  it('serves /portal with strict CSP and security headers', async () => {
    const { app } = createTestRegistry();
    const r = await app.inject({ url: '/portal' });
    expect(r.statusCode).toBe(200);
    expect(r.headers['content-type']).toContain('text/html');
    expect(r.headers['cache-control']).toBe('no-store');
    expect(r.headers['x-frame-options']).toBe('DENY');
    expect(r.headers['x-robots-tag']).toBe('noindex, nofollow');
    expect(String(r.headers['content-security-policy'])).toContain("default-src 'none'");
  });

  it('rejects bad emails and returns 503 when email sender is unconfigured', async () => {
    const { app } = createTestRegistry({ withSender: false });
    const bad = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'not-an-email' } });
    expect(bad.statusCode).toBe(400);

    const unconfigured = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'dev@example.com' } });
    expect(unconfigured.statusCode).toBe(503);
  });

  it('signs up a new user via email + 6-digit OTP, creates a session, and logs out', async () => {
    const { app, sent } = createTestRegistry();

    const start = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: '  Dev@Example.COM ' } });
    expect(start.statusCode).toBe(200);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.email).toBe('dev@example.com');
    expect(sent[0]!.code).toMatch(/^\d{6}$/);

    const verify = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/verify',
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

    const cookie = cookiePair(rawSetCookie);
    const me = await app.inject({ url: '/api/v1/portal/me', headers: { cookie } });
    expect(me.statusCode).toBe(200);
    expect(me.json().user.id).toBe(firstUser.id);

    // Signing in again reuses the existing user ID
    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'dev@example.com' } });
    const verify2 = await app.inject({
      method: 'POST',
      url: '/api/v1/portal/auth/verify',
      payload: { email: 'dev@example.com', code: sent[1]!.code },
    });
    expect(verify2.statusCode).toBe(200);
    expect(verify2.json().user.id).toBe(firstUser.id);

    // Logout invalidates the session
    const logout = await app.inject({ method: 'POST', url: '/api/v1/portal/logout', headers: { cookie } });
    expect(logout.statusCode).toBe(200);
    const meAfter = await app.inject({ url: '/api/v1/portal/me', headers: { cookie } });
    expect(meAfter.statusCode).toBe(401);
  });

  it('rejects expired OTPs and locks out after 5 wrong attempts', async () => {
    let t = 1_700_000_000;
    const { app, sent } = createTestRegistry({ now: () => t });

    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'user@example.com' } });
    const code = sent[0]!.code;
    const wrong = code === '000000' ? '999999' : '000000';

    for (let i = 0; i < 4; i++) {
      const r = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', payload: { email: 'user@example.com', code: wrong } });
      expect(r.statusCode).toBe(401);
    }
    // 5th wrong attempt deletes the OTP
    const fifth = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', payload: { email: 'user@example.com', code: wrong } });
    expect(fifth.statusCode).toBe(401);

    // Even the right code is now rejected because the OTP was invalidated
    const afterLock = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', payload: { email: 'user@example.com', code } });
    expect(afterLock.statusCode).toBe(401);

    // Request a new OTP, then advance time past 10 minutes
    await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'user@example.com' } });
    t += 601;
    const expired = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/verify', payload: { email: 'user@example.com', code: sent[1]!.code } });
    expect(expired.statusCode).toBe(401);
  });

  it('rate-limits repeated OTP send requests per email', async () => {
    const { app } = createTestRegistry();
    for (let i = 0; i < 5; i++) {
      const r = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'flood@example.com' } });
      expect(r.statusCode).toBe(200);
    }
    const blocked = await app.inject({ method: 'POST', url: '/api/v1/portal/auth/start', payload: { email: 'flood@example.com' } });
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('900');
  });
});
