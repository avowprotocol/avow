import { describe, expect, it } from 'vitest';
import { staticResolver } from '@avowprotocol/sdk';
import { buildRegistry } from '../src/app.js';
import { memoryStore } from '../src/store.js';

// The client IP drives every per-IP rate limit. A client must not be able to pick its own IP by sending
// X-Forwarded-For: with one trusted proxy, only the address that proxy appended (the last one) counts.
function app(trustProxy?: boolean | number | string) {
  const a = buildRegistry({
    store: memoryStore(), publicUrl: 'https://avowprotocol.dev', salt: 'test-salt-0123456789-0123456789-xx',
    resolveKey: staticResolver({}), ...(trustProxy === undefined ? {} : { trustProxy }),
  });
  a.get('/__ip', async (req) => ({ ip: req.ip }));
  return a;
}
const ipOf = async (a: ReturnType<typeof app>, xff: string) =>
  (await a.inject({ method: 'GET', url: '/__ip', headers: { 'x-forwarded-for': xff } })).json().ip as string;

describe('client IP behind a proxy', () => {
  it('by default trusts one proxy: fake addresses a client puts first are ignored', async () => {
    const a = app();
    expect(await ipOf(a, '6.6.6.6, 203.0.113.9')).toBe('203.0.113.9');
    expect(await ipOf(a, '7.7.7.7, 8.8.8.8, 203.0.113.9')).toBe('203.0.113.9');
  });
  it('with 0 hops ignores the header completely', async () => {
    expect(await ipOf(app(0), '6.6.6.6')).toBe('127.0.0.1');
  });
});
