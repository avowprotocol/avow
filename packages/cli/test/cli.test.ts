import { readFileSync } from 'node:fs';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { run } from '../src/cli.js';
import type { Io } from '../src/io.js';

const conformance = join(import.meta.dirname, '..', '..', '..', 'conformance');
const vectors = (name: string) => JSON.parse(readFileSync(join(conformance, 'vectors', name), 'utf8'));

let dir: string;
let out: string[];
let err: string[];
let stdin = '';
const io = (): Io => ({
  stdout: (t) => out.push(t),
  stderr: (t) => err.push(t),
  readStdin: async () => stdin,
  fetch: (async () => new Response('offline', { status: 503 })) as unknown as typeof fetch,
  cwd: dir,
});
const avow = (...args: string[]) => run(args, io());
const text = () => out.join('\n');

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'avow-cli-'));
  out = [];
  err = [];
  stdin = '';
});

describe('avow keygen', () => {
  it('writes a private (mode 600) and public JWK', async () => {
    expect(await avow('keygen', '--iss', 'avow:example.com:org:example')).toBe(0);
    const priv = JSON.parse(await readFile(join(dir, 'example.private.jwk.json'), 'utf8'));
    const pub = JSON.parse(await readFile(join(dir, 'example.public.jwk.json'), 'utf8'));
    expect(priv).toMatchObject({ kty: 'OKP', crv: 'Ed25519', iss: 'avow:example.com:org:example' });
    expect(pub.d).toBeUndefined();
    expect(pub.kid).toBe(priv.kid);
    // Windows has no Unix file modes: there the private key is protected by the user's folder permissions.
    if (process.platform !== 'win32') expect((await stat(join(dir, 'example.private.jwk.json'))).mode & 0o777).toBe(0o600);
    expect(text()).toContain('https://example.com/.well-known/avow/jwks.json');
    expect(await avow('keygen', '--iss', 'avow:example.com:org:example')).toBe(2);
    expect(err.join()).toContain('already exists');
  });
  it('rejects a bad Avow ID', async () => {
    expect(await avow('keygen', '--iss', 'example.com')).toBe(2);
    expect(err.join()).toContain('not an Avow ID');
  });
});

describe('create and verify', () => {
  async function keys() {
    await avow('keygen', '--iss', 'avow:clinic.example:org:clinic');
    await avow('keygen', '--iss', 'avow:ops.example:org:ops');
    await avow('keygen', '--iss', 'avow:ops.example:agent:mira');
    out = [];
  }
  const json = (name: string, value: unknown) => writeFile(join(dir, name), JSON.stringify(value));

  it('creates and verifies all object types', async () => {
    await keys();
    const miraPub = JSON.parse(await readFile(join(dir, 'mira.public.jwk.json'), 'utf8'));
    await json('card.json', {
      sub: 'avow:ops.example:agent:mira', kind: 'agent', name: 'Mira', ai: true,
      principal: { id: 'avow:clinic.example:org:clinic' },
      purposes: ['appointment'], max_scopes: ['message.send', 'booking.*'], keys: { keys: [miraPub] },
    });
    expect(await avow('card', 'create', '--key', 'ops.private.jwk.json', '--payload', 'card.json', '--out', 'card.jwt')).toBe(0);
    await json('grant.json', { sub: 'avow:ops.example:agent:mira', exp: 4102444800, scopes: ['booking.request'] });
    expect(await avow('grant', 'create', '--key', 'clinic.private.jwk.json', '--payload', 'grant.json', '--out', 'grant.jwt')).toBe(0);
    const grant = (await readFile(join(dir, 'grant.jwt'), 'utf8')).trim();
    await json('intent.json', { to: { type: 'avow', value: 'avow:hospital.example:agent:desk' }, purpose: 'appointment', grant });
    expect(await avow('intent', 'create', '--key', 'mira.private.jwk.json', '--payload', 'intent.json', '--out', 'intent.jwt')).toBe(0);
    const intent = (await readFile(join(dir, 'intent.jwt'), 'utf8')).trim();
    await json('env.json', { to: { type: 'avow', value: 'avow:hospital.example:agent:desk' }, intent, grant, action: 'booking.request' });
    await writeFile(join(dir, 'body.txt'), 'hello');
    expect(await avow('envelope', 'create', '--key', 'mira.private.jwk.json', '--payload', 'env.json', '--body', 'body.txt', '--out', 'env.jwt')).toBe(0);
    await json('r.json', { action: 'booking.request', outcome: 'done' });
    expect(await avow('receipt', 'create', '--key', 'mira.private.jwk.json', '--payload', 'r.json', '--out', 'r1.jwt')).toBe(0);
    expect(await avow('receipt', 'create', '--key', 'mira.private.jwk.json', '--payload', 'r.json', '--prev', 'r1.jwt', '--out', 'r2.jwt')).toBe(0);

    const trust = ['--jwks', 'clinic.public.jwk.json', '--jwks', 'ops.public.jwk.json', '--card', 'card.jwt'];
    for (const f of ['card.jwt', 'grant.jwt', 'intent.jwt', 'env.jwt', 'r1.jwt', 'r2.jwt']) {
      out = [];
      expect(await avow('verify', f, ...trust), `${f}: ${text()} ${err.join()}`).toBe(0);
      expect(text()).toMatch(/^VALID /);
    }
    out = [];
    expect(await avow('verify', 'intent.jwt', '--jwks', 'clinic.public.jwk.json')).toBe(1);
    expect(text()).toContain('INVALID Intent');

    await writeFile(join(dir, 'receipts.txt'), [await readFile(join(dir, 'r1.jwt'), 'utf8'), await readFile(join(dir, 'r2.jwt'), 'utf8')].join(''));
    out = [];
    expect(await avow('chain', 'verify', 'receipts.txt', ...trust)).toBe(0);
    expect(text()).toContain('VALID receipt chain (2 receipts)');

    out = [];
    expect(await avow('grant', 'verify-chain', 'grant.jwt', ...trust)).toBe(0);
    expect(text()).toContain('VALID grant chain');
    expect(text()).not.toContain('note');
  });

  it('explains payload errors', async () => {
    await keys();
    await json('bad.json', { sub: 'avow:ops.example:agent:mira', scopes: ['message.send'] });
    expect(await avow('grant', 'create', '--key', 'clinic.private.jwk.json', '--payload', 'bad.json')).toBe(1);
    expect(err.join()).toMatch(/grant\.exp is required.*\[missing_exp\]/);
    expect(await avow('grant', 'create', '--key', 'clinic.public.jwk.json', '--payload', 'bad.json')).toBe(2);
    expect(err.join()).toContain('not a private key');
  });
});

describe('conformance vectors through the CLI', () => {
  const trust = () => ['--jwks', join(conformance, 'keys', 'jwks', 'voiceops.example.json'), '--jwks', join(conformance, 'keys', 'jwks', 'northwind.example.json'), '--card', 'mira.jwt', '--card', 'sched.jwt'];
  async function setupCards(file: { cards: string[]; now: number }) {
    await writeFile(join(dir, 'mira.jwt'), file.cards[0]!);
    await writeFile(join(dir, 'sched.jwt'), file.cards[1]!);
    return ['--now', String(file.now)];
  }

  it('detects the tampered receipt chain', async () => {
    const file = vectors('receipt-chains.json');
    const now = await setupCards(file);
    for (const v of file.vectors) {
      await writeFile(join(dir, 'chain.json'), JSON.stringify(v.receipts));
      out = [];
      const code = await avow('chain', 'verify', 'chain.json', ...trust(), ...now);
      expect(code, `${v.id}: ${text()}`).toBe(v.expect.ok ? 0 : 1);
      if (!v.expect.ok) expect(text()).toContain(`#${v.expect.broken_at}`);
    }
  });

  it('rejects the widened grant chain', async () => {
    const file = vectors('grant-chains.json');
    const now = await setupCards(file);
    for (const id of ['delegated-valid', 'delegated-scope-widened', 'delegated-without-agent-delegate']) {
      const v = file.vectors.find((x: { id: string }) => x.id === id);
      await writeFile(join(dir, 'grants.json'), JSON.stringify(v.chain));
      out = [];
      expect(await avow('grant', 'verify-chain', 'grants.json', ...trust(), ...now, '--json')).toBe(v.expect.ok ? 0 : 1);
      expect(JSON.parse(text()).error).toBe(v.expect.error);
    }
  });
});

describe('avow tool', () => {
  it('hashes a tool and checks it against the signed card from the vectors', async () => {
    const file = vectors('tools.json');
    await writeFile(join(dir, 'tools-card.jwt'), file.card);
    const trust = ['--jwks', join(conformance, 'keys', 'jwks', 'voiceops.example.json'), '--card', 'tools-card.jwt', '--now', String(file.now)];
    for (const v of file.tool_hashes) {
      await writeFile(join(dir, 'tool.json'), JSON.stringify(v.tool));
      out = [];
      expect(await avow('tool', 'hash', 'tool.json')).toBe(0);
      expect(out[0]).toBe(v.expect);
    }
    for (const v of file.vectors) {
      await writeFile(join(dir, 'tool.json'), JSON.stringify(v.tool));
      out = [];
      expect(await avow('tool', 'check', 'tool.json', '--server', v.server, ...trust, '--json'), v.id).toBe(v.expect.ok ? 0 : 1);
      expect(JSON.parse(text()).error).toBe(v.expect.error);
    }
    out = [];
    await writeFile(join(dir, 'tool.json'), JSON.stringify(file.vectors[0].tool));
    expect(await avow('tool', 'check', 'tool.json', '--server', file.vectors[0].server, ...trust)).toBe(0);
    expect(text()).toContain('VALID tool crm_lookup');
    expect(await avow('tool', 'check', 'tool.json')).toBe(2);
  });
});

describe('avow hash', () => {
  it('hashes files and stdin like the SDK', async () => {
    const file = vectors('hash.json');
    const jwsVector = file.vectors.find((v: { id: string }) => v.id === 'jws');
    await writeFile(join(dir, 'g.jwt'), jwsVector.input + '\n');
    expect(await avow('hash', 'g.jwt')).toBe(0);
    expect(out[0]).toBe(jwsVector.expect);
    stdin = 'hello';
    out = [];
    expect(await avow('hash', '-')).toBe(0);
    expect(out[0]).toBe(file.vectors.find((v: { id: string }) => v.id === 'ascii').expect);
  });
});

describe('usage', () => {
  it('prints help and rejects unknown commands', async () => {
    expect(await avow('--help')).toBe(0);
    expect(text()).toContain('avow keygen');
    expect(await avow('frobnicate')).toBe(2);
    expect(await avow('verify', '--bogus')).toBe(2);
  });
});
