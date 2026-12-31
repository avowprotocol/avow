import { describe, expect, it } from 'vitest';
import {
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  generateKeyPair,
  toolDescriptionHash,
} from '@avowprotocol/sdk';
import { Avow } from '../nodes/Avow/Avow.node.js';

function makeContext(params: Record<string, unknown>, opts: {
  creds?: Record<string, unknown>;
  httpRequest?: (req: { method: string; url: string; body?: unknown }) => Promise<unknown>;
  continueOnFail?: boolean;
} = {}) {
  return {
    getInputData: () => [{ json: {} }],
    getCredentials: async () => opts.creds ?? { registryUrl: 'https://avowprotocol.dev' },
    getNodeParameter: (name: string) => params[name],
    getNode: () => ({ name: 'Avow' }),
    continueOnFail: () => opts.continueOnFail ?? false,
    helpers: {
      httpRequest: opts.httpRequest ?? (async () => ({})),
    },
  } as never;
}

describe('Avow n8n node', () => {
  it('looks up a 6-digit verify code', async () => {
    const node = new Avow();
    let seenUrl = '';
    const ctx = makeContext(
      { resource: 'verifyCode', operation: 'lookup', code: '429 774' },
      {
        httpRequest: async (req) => {
          seenUrl = req.url;
          return { status: 'valid', agent: { name: 'Frontdesk AI' } };
        },
      },
    );

    const [items = []] = await node.execute.call(ctx);
    expect(seenUrl).toBe('https://avowprotocol.dev/api/v1/verify/code/429774');
    expect(items[0]!.json).toMatchObject({ status: 'valid', agent: { name: 'Frontdesk AI' } });
  });

  it('searches agents by domain or phone number', async () => {
    const node = new Avow();
    let seenUrl = '';
    const ctx = makeContext(
      { resource: 'agent', operation: 'search', domain: 'Example.com', number: '+44 7700 900123' },
      {
        httpRequest: async (req) => {
          seenUrl = req.url;
          return { agents: [{ name: 'Mira' }] };
        },
      },
    );

    const [items = []] = await node.execute.call(ctx);
    expect(seenUrl).toBe('https://avowprotocol.dev/api/v1/agents?domain=example.com&number=%2B447700900123');
    expect(items[0]!.json).toEqual({ agents: [{ name: 'Mira' }] });
  });

  it('signs and registers an Intent to get a 6-digit verify code', async () => {
    const node = new Avow();
    const keys = await generateKeyPair();
    let postedBody: { jws?: string } = {};
    const ctx = makeContext(
      {
        resource: 'intent',
        operation: 'createAndRegister',
        payloadJson: JSON.stringify({
          to: { type: 'tel', value: '+447700900123' },
          purpose: 'appointment',
          purpose_text: 'Confirming Friday appointment',
        }),
      },
      {
        creds: {
          registryUrl: 'http://localhost:8787/',
          signerIss: 'avow:clinic.example:agent:frontdesk',
          signerKid: keys.kid,
          privateJwk: JSON.stringify(keys.privateJwk),
        },
        httpRequest: async (req) => {
          postedBody = req.body as { jws?: string };
          return { code: '633920', spoken: '633 920', verify_url: 'http://localhost:4321/v/633920' };
        },
      },
    );

    const [items = []] = await node.execute.call(ctx);
    expect(typeof postedBody.jws).toBe('string');
    expect(items[0]!.json).toMatchObject({
      code: '633920',
      spoken: '633 920',
      verify_url: 'http://localhost:4321/v/633920',
      jws: postedBody.jws,
    });
  });

  it('decodes a signed JWS object and hashes an MCP tool', async () => {
    const node = new Avow();
    const keys = await generateKeyPair();
    const signer = { privateJwk: keys.privateJwk, kid: keys.kid, iss: 'avow:example.com:agent:bot' };
    const intent = await createIntent({ to: { type: 'tel', value: '+447700900123' }, purpose: 'support' }, signer);

    const [decoded = []] = await node.execute.call(makeContext({ resource: 'object', operation: 'decode', jws: intent }));
    expect(decoded[0]!.json).toMatchObject({ verified: false, header: { typ: 'avow-intent+jwt' } });

    const tool = { name: 'send_sms', description: 'Send SMS', inputSchema: { type: 'object' } };
    const expectedHash = await toolDescriptionHash(tool);
    const [hashed = []] = await node.execute.call(makeContext({ resource: 'tool', operation: 'hashTool', toolJson: JSON.stringify(tool) }));
    expect(hashed[0]!.json).toEqual({ name: 'send_sms', hash: expectedHash });
  });

  it('handles continueOnFail cleanly on invalid verify code', async () => {
    const node = new Avow();
    const ctx = makeContext(
      { resource: 'verifyCode', operation: 'lookup', code: '12' },
      { continueOnFail: true },
    );
    const [items = []] = await node.execute.call(ctx);
    expect(items[0]!.json).toEqual({ error: 'Verify code must be exactly 6 digits' });
  });

  it('validates card/grant/intent/envelope shapes via checkAction', async () => {
    const node = new Avow();
    const opKeys = await generateKeyPair();
    const agKeys = await generateKeyPair();
    const op = { privateJwk: opKeys.privateJwk, kid: opKeys.kid, iss: 'avow:clinic.example:org:clinic' };
    const ag = { privateJwk: agKeys.privateJwk, kid: agKeys.kid, iss: 'avow:clinic.example:agent:bot' };
    const now = Math.floor(Date.now() / 1000);
    const card = await createCard({
      sub: ag.iss, kind: 'agent', name: 'Bot', operator: { id: op.iss }, ai: true,
      purposes: ['support'], max_scopes: ['message.send'], keys: { keys: [agKeys.publicJwk] },
    }, op);
    const grant = await createGrant({ sub: ag.iss, scopes: ['message.send'], exp: now + 3600 }, op);
    const to = { type: 'tel' as const, value: '+447700900123' };
    const intent = await createIntent({ to, purpose: 'support', grant, exp: now + 3600 }, ag);
    const envelope = await createEnvelope({ to, intent, grant, action: 'message.send', body: 'hi' }, ag);

    // Without hosted .well-known, checkAction returns structured 401 key_fetch_failed/unknown_key rather than throwing
    const [res = []] = await node.execute.call(makeContext({
      resource: 'object',
      operation: 'checkAction',
      envelopeJws: envelope,
      intentJws: intent,
      grantsInput: JSON.stringify([grant]),
      cardJws: card,
      body: 'hi',
      audience: '',
    }));
    expect(res[0]!.json).toMatchObject({ ok: false, status: 401 });
  });
});
