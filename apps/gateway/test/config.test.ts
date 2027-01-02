import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { loadConfig, validateConfig } from '../src/config.js';
import { cleanText, sayLines, spokenCode } from '../src/text.js';

const example = fileURLToPath(new URL('../gateway.example.yaml', import.meta.url));

describe('config', () => {
  it('the example config is valid; relative paths resolve next to the file; defaults apply', () => {
    const c = loadConfig(example);
    expect(c.gateway.id).toBe('avow:connect.sharyx.ai:machine:voice-gateway-che1');
    expect(c.agents[0]!.card).toMatch(/apps\/gateway\/cards\/greenleaf-priya\.jwt$/);
    expect(c.agents[0]).toMatchObject({ intent_ttl_seconds: 7200, require_code: false, default_purpose: 'appointment' });
    expect(c.env).toEqual({ passphrase: 'AVOW_GATEWAY_KEY_PASSPHRASE', salt: 'AVOW_GATEWAY_SALT', database_url: 'DATABASE_URL' });
  });

  it('rejects mistakes with a clear path', () => {
    const base = parse(`
gateway: { id: "avow:a.example:machine:gw", key_file: k }
platforms: [ { name: p, token_sha256: "${'a'.repeat(64)}" } ]
agents: [ { id: "avow:a.example:agent:x", card: c, grant: g, key_file: k } ]`);
    expect(() => validateConfig(base)).not.toThrow();
    expect(() => validateConfig({ ...base, gateway: { ...base.gateway, id: 'avow:a.example:agent:gw' } })).toThrow(/gateway.id/);
    expect(() => validateConfig({ ...base, platforms: [{ name: 'p', token_sha256: 'plain-token' }] })).toThrow(/sha256 of the token/);
    expect(() => validateConfig({ ...base, agents: [...base.agents, ...base.agents] })).toThrow(/listed twice/);
    expect(() => validateConfig({ ...base, agents: [{ ...base.agents[0], say: { en: 'no placeholder' } }] })).toThrow(/\{code\}/);
    expect(() => validateConfig({ ...base, agents: [{ ...base.agents[0], intent_ttl_seconds: 30 * 86400 }] })).toThrow(/intent_ttl_seconds/);
    expect(() => validateConfig({ ...base, registry: { url: 'ftp://x' } })).toThrow(/registry.url/);
  });

  it('text helpers', () => {
    expect(spokenCode('482913')).toBe('4 8 2, 9 1 3');
    expect(sayLines({ en: 'Code {code}.' }, '482913')).toEqual({ en: 'Code 4 8 2, 9 1 3.' });
    expect(sayLines({ en: 'Code {code}.' }, null)).toEqual({});
    expect(cleanText('a\u0000b\u202e c   d')).toBe('a b c d');
    expect(cleanText('x'.repeat(500))).toHaveLength(280);
  });
});
