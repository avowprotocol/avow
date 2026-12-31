import net from 'node:net';
import { describe, expect, it } from 'vitest';
import { createCard, generateKeyPair, staticResolver, thumbprint, type Jwk } from '@avowprotocol/sdk';
import {
  createKeyChangeMailer,
  formatKeyChangeEmail,
  isValidEmail,
  loadAlertConfig,
  sanitizeHeaderValue,
  sendSmtpMail,
  type EmailMessage,
  type KeyChangeEvent,
} from '../src/alerts.js';
import { buildRegistry } from '../src/app.js';
import { memoryStore } from '../src/store.js';

const post = (app: any, url: string, payload: unknown) => app.inject({ method: 'POST', url, payload });

async function makeCard(
  operator: { privateJwk: Jwk; publicJwk: Jwk; kid: string; iss: string },
  sub: string,
  over: Record<string, unknown> = {},
) {
  return createCard({
    sub,
    kind: 'agent',
    name: 'Mira',
    operator: { id: operator.iss, name: 'VoiceOps' },
    ai: true,
    purposes: ['appointment'],
    max_scopes: ['message.send'],
    ...over,
  }, operator);
}

interface MockSmtpMessage {
  mailFrom: string;
  rcptTo: string[];
  raw: string;
  commands: string[];
}

async function startMockSmtpServer(opts: { advertiseStartTls?: boolean } = {}) {
  const messages: MockSmtpMessage[] = [];
  const server = net.createServer((socket) => {
    let buffer = '';
    let inData = false;
    let mailFrom = '';
    let rcptTo: string[] = [];
    let commands: string[] = [];
    let dataLines: string[] = [];

    socket.on('error', () => undefined);
    socket.write('220 mock.smtp.test ESMTP ready\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      while (true) {
        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);

        if (inData) {
          if (line === '.') {
            inData = false;
            const unstuffed = dataLines.map((l) => (l.startsWith('..') ? l.slice(1) : l));
            messages.push({ mailFrom, rcptTo, raw: unstuffed.join('\r\n'), commands });
            dataLines = [];
            socket.write('250 2.0.0 Ok: queued\r\n');
          } else {
            dataLines.push(line);
          }
          continue;
        }

        commands.push(line);
        const upper = line.toUpperCase();
        if (upper.startsWith('EHLO ')) {
          socket.write('250-mock.smtp.test\r\n');
          if (opts.advertiseStartTls) socket.write('250-STARTTLS\r\n');
          socket.write('250 OK\r\n');
        } else if (upper.startsWith('MAIL FROM:')) {
          mailFrom = line.slice(10);
          rcptTo = [];
          socket.write('250 Ok\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          rcptTo.push(line.slice(8));
          socket.write('250 Ok\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 Bye\r\n');
          socket.end();
        } else {
          socket.write('500 Unknown command\r\n');
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as net.AddressInfo;
  return {
    host: '127.0.0.1',
    port: addr.port,
    messages,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('key-change alerts', () => {
  it('detects operator key rotation (including same kid), agent key changes, and L0 -> L1 takeover while ignoring harmless updates', async () => {
    const l0Owner = await generateKeyPair();
    const attacker = await generateKeyPair();
    const opKey1 = await generateKeyPair();
    const opKey2Base = await generateKeyPair();
    // Same kid label as opKey1, different cryptographic key material.
    const opKey2SameKid = {
      ...opKey2Base,
      kid: opKey1.kid,
      publicJwk: { ...opKey2Base.publicJwk, kid: opKey1.kid },
      privateJwk: { ...opKey2Base.privateJwk, kid: opKey1.kid },
    };
    const agentKey1 = await generateKeyPair();
    const agentKey2Base = await generateKeyPair();
    const agentKey2SameKid = {
      ...agentKey2Base,
      kid: agentKey1.kid,
      publicJwk: { ...agentKey2Base.publicJwk, kid: agentKey1.kid },
      privateJwk: { ...agentKey2Base.privateJwk, kid: agentKey1.kid },
    };

    const domainKeys: Jwk[] = [opKey1.publicJwk];
    const events: KeyChangeEvent[] = [];
    const store = memoryStore();
    const app = buildRegistry({
      store,
      publicUrl: 'https://avowprotocol.dev',
      salt: 'test-salt-0123456789-0123456789-xx',
      resolveKey: staticResolver({ 'voiceops.example': { keys: domainKeys } }),
      onKeyChange: (ev) => { events.push(ev); },
      now: () => 1800000000,
    });

    const id = 'avow:voiceops.example:agent:mira';
    const iss = 'avow:voiceops.example:org:voiceops';

    // 1. Initial L0 registration: no alert.
    const l0Card1 = await makeCard({ ...l0Owner, iss }, id, {
      keys: { keys: [agentKey1.publicJwk] },
      contact: { email: 'unverified@victim.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l0Card1, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(201);
    expect(events).toHaveLength(0);

    // 2. Same operator key and same agent key (name change only): no alert.
    const l0CardSame = await makeCard({ ...l0Owner, iss }, id, {
      name: 'Mira Updated',
      keys: { keys: [agentKey1.publicJwk] },
      contact: { email: 'unverified@victim.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l0CardSame, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(200);
    expect(events).toHaveLength(0);

    // 3. Blocked L0 hijack attempt (409 key_mismatch): no alert.
    const hijack = await makeCard({ ...attacker, iss }, id, { keys: { keys: [agentKey2SameKid.publicJwk] } });
    expect((await post(app, '/api/v1/cards', { jws: hijack, jwks: { keys: [attacker.publicJwk] } })).statusCode).toBe(409);
    expect(events).toHaveLength(0);

    // 4. L0 agent key replacement with same kid label: alerts owner, NEVER unverified L0 contact.email.
    const l0AgentRotated = await makeCard({ ...l0Owner, iss }, id, {
      keys: { keys: [agentKey2SameKid.publicJwk] },
      contact: { email: 'unverified@victim.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l0AgentRotated, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(200);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      agentId: id,
      previousLevel: 'L0',
      newLevel: 'L0',
      operatorKeyChanged: false,
      agentKeysChanged: true,
      addedAgentKeys: [await thumbprint(agentKey2SameKid.publicJwk)],
      removedAgentKeys: [await thumbprint(agentKey1.publicJwk)],
      notifyContactEmail: null,
    });

    // 5. Reordering agent keys without changing set: no alert.
    const l0TwoKeysA = await makeCard({ ...l0Owner, iss }, id, { keys: { keys: [agentKey1.publicJwk, agentKey2SameKid.publicJwk] } });
    expect((await post(app, '/api/v1/cards', { jws: l0TwoKeysA, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(200);
    expect(events).toHaveLength(2);
    const l0TwoKeysB = await makeCard({ ...l0Owner, iss }, id, { keys: { keys: [agentKey2SameKid.publicJwk, agentKey1.publicJwk] } });
    expect((await post(app, '/api/v1/cards', { jws: l0TwoKeysB, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(200);
    expect(events).toHaveLength(2);

    // 6. L0 -> L1 domain takeover: alerts with operator key change and still omits unverified L0 contact.email.
    const l1Card1 = await makeCard({ ...opKey1, iss }, id, {
      keys: { keys: [agentKey2SameKid.publicJwk, agentKey1.publicJwk] },
      contact: { email: 'security@voiceops.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l1Card1 })).statusCode).toBe(200);
    expect(events).toHaveLength(3);
    expect(events[2]).toMatchObject({
      previousLevel: 'L0',
      newLevel: 'L1',
      operatorKeyChanged: true,
      previousOperatorKey: await thumbprint(l0Owner.publicJwk),
      newOperatorKey: await thumbprint(opKey1.publicJwk),
      agentKeysChanged: false,
      notifyContactEmail: null,
    });

    // 7. Blocked L1 -> L0 downgrade: no alert.
    expect((await post(app, '/api/v1/cards', { jws: l0Card1, jwks: { keys: [l0Owner.publicJwk] } })).statusCode).toBe(409);
    expect(events).toHaveLength(3);

    // 8. L1 operator key rotation reusing the SAME kid label, AND attacker replaces contact.email:
    //    detected via captured thumbprint, and alert targets the PREVIOUS verified contact.email!
    domainKeys.splice(0, domainKeys.length, opKey2SameKid.publicJwk);
    const l1Rotated = await makeCard({ ...opKey2SameKid, iss }, id, {
      keys: { keys: [agentKey2SameKid.publicJwk, agentKey1.publicJwk] },
      contact: { email: 'attacker@evil.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l1Rotated })).statusCode).toBe(200);
    expect(events).toHaveLength(4);
    expect(events[3]).toMatchObject({
      previousLevel: 'L1',
      newLevel: 'L1',
      operatorKeyChanged: true,
      previousOperatorKey: await thumbprint(opKey1.publicJwk),
      newOperatorKey: await thumbprint(opKey2SameKid.publicJwk),
      agentKeysChanged: false,
      notifyContactEmail: 'security@voiceops.example',
    });

    // 9. Removing all agent keys fires an alert.
    const l1NoAgentKeys = await makeCard({ ...opKey2SameKid, iss }, id, {
      contact: { email: 'attacker@evil.example' },
    });
    expect((await post(app, '/api/v1/cards', { jws: l1NoAgentKeys })).statusCode).toBe(200);
    expect(events).toHaveLength(5);
    expect(events[4]?.agentKeysChanged).toBe(true);
    expect(events[4]?.addedAgentKeys).toEqual([]);
    expect(events[4]?.removedAgentKeys).toHaveLength(2);
  });

  it('never breaks card updates when onKeyChange throws/rejects, and sends no alert when putCard fails', async () => {
    const op = await generateKeyPair();
    const agent1 = await generateKeyPair();
    const agent2 = await generateKeyPair();
    const store = memoryStore();
    const events: KeyChangeEvent[] = [];
    const app = buildRegistry({
      store,
      publicUrl: 'https://avowprotocol.dev',
      salt: 'test-salt-0123456789-0123456789-xx',
      resolveKey: staticResolver({ 'ops.example': { keys: [op.publicJwk] } }),
      onKeyChange: async (ev) => {
        events.push(ev);
        throw new Error('smtp exploded');
      },
    });
    const iss = 'avow:ops.example:org:ops';
    const id = 'avow:ops.example:agent:bot';
    expect((await post(app, '/api/v1/cards', { jws: await makeCard({ ...op, iss }, id, { keys: { keys: [agent1.publicJwk] } }) })).statusCode).toBe(201);
    expect((await post(app, '/api/v1/cards', { jws: await makeCard({ ...op, iss }, id, { keys: { keys: [agent2.publicJwk] } }) })).statusCode).toBe(200);
    expect(events).toHaveLength(1);

    // If storing the card fails, no alert is emitted.
    const realPut = store.putCard;
    store.putCard = async () => { throw new Error('db down'); };
    const failed = await post(app, '/api/v1/cards', { jws: await makeCard({ ...op, iss }, id, { keys: { keys: [agent1.publicJwk] } }) });
    expect(failed.statusCode).toBe(500);
    expect(events).toHaveLength(1);
    store.putCard = realPut;
  });

  it('handles legacy L1 records with null ownerKey and custom kid without false alerts, then pins thumbprint', async () => {
    const op1Base = await generateKeyPair();
    const op2Base = await generateKeyPair();
    const op1 = { ...op1Base, kid: 'ops-main', publicJwk: { ...op1Base.publicJwk, kid: 'ops-main' }, privateJwk: { ...op1Base.privateJwk, kid: 'ops-main' } };
    const op2 = { ...op2Base, kid: 'ops-main', publicJwk: { ...op2Base.publicJwk, kid: 'ops-main' }, privateJwk: { ...op2Base.privateJwk, kid: 'ops-main' } };
    const keys: Jwk[] = [op1.publicJwk];
    const events: KeyChangeEvent[] = [];
    const store = memoryStore();
    const app = buildRegistry({
      store,
      publicUrl: 'https://avowprotocol.dev',
      salt: 'test-salt-0123456789-0123456789-xx',
      resolveKey: staticResolver({ 'ops.example': { keys } }),
      onKeyChange: (ev) => { events.push(ev); },
    });
    const iss = 'avow:ops.example:org:ops';
    const id = 'avow:ops.example:agent:legacy-l1';
    const jws1 = await makeCard({ ...op1, iss }, id);
    await store.putCard({
      id, domain: 'ops.example', jws: jws1, payload: JSON.parse(Buffer.from(jws1.split('.')[1]!, 'base64url').toString()),
      level: 'L1', numbers: [], revoked: false, updatedAt: 1700000000, createdAt: 1700000000, ownerKey: null,
    });

    // First update with the same custom kid: no false alarm, pins thumbprint.
    expect((await post(app, '/api/v1/cards', { jws: await makeCard({ ...op1, iss }, id, { name: 'Renamed' }) })).statusCode).toBe(200);
    expect(events).toHaveLength(0);
    expect((await store.getCard(id))?.ownerKey).toBe(await thumbprint(op1.publicJwk));

    // Subsequent swap reusing the exact same custom kid IS detected!
    keys.splice(0, keys.length, op2.publicJwk);
    expect((await post(app, '/api/v1/cards', { jws: await makeCard({ ...op2, iss }, id) })).statusCode).toBe(200);
    expect(events).toHaveLength(1);
    expect(events[0]?.operatorKeyChanged).toBe(true);
  });

  it('sends separate envelopes for owner and verified contact, retries failures, rate-limits external contacts, and sanitizes headers', async () => {
    const sent: EmailMessage[] = [];
    let failOnce = true;
    const errors: string[] = [];
    const clock = 1800000000;
    const mailer = createKeyChangeMailer({
      host: 'smtp.example.com',
      port: 587,
      security: 'starttls',
      sender: 'alerts@avowprotocol.dev',
      to: ['owner@avowprotocol.dev', 'OWNER@avowprotocol.dev'],
      retryBaseMs: 10,
      maxRetries: 2,
      contactLimitPerHour: 2,
      now: () => clock,
      onError: (e) => errors.push(e),
      send: async (msg) => {
        if (failOnce) {
          failOnce = false;
          throw new Error('temporary 421');
        }
        sent.push(msg);
      },
    });

    const baseEvent: KeyChangeEvent = {
      agentId: 'avow:ops.example:agent:bot\r\nBcc: evil@attacker.example',
      domain: 'ops.example',
      previousLevel: 'L1',
      newLevel: 'L1',
      previousOperatorId: 'avow:ops.example:org:ops',
      newOperatorId: 'avow:ops.example:org:ops',
      operatorKeyChanged: true,
      previousOperatorKid: 'old\r\nkid',
      previousOperatorKey: 'thumb-old',
      newOperatorKid: 'new-kid',
      newOperatorKey: 'thumb-new',
      agentKeysChanged: false,
      addedAgentKeys: [],
      removedAgentKeys: [],
      notifyContactEmail: 'sec@ops.example',
      cardUrl: 'https://avowprotocol.dev/api/v1/cards/x',
      at: 1800000000,
    };

    mailer.notify(baseEvent);
    mailer.notify(baseEvent);
    mailer.notify(baseEvent); // 3rd alert to sec@ops.example is rate-limited; owner still receives it.
    await mailer.drain();

    expect(errors).toEqual(['Error: temporary 421']);
    expect(mailer.lastError).toBeNull();
    // 3 alerts to owner + 2 rate-limited alerts to sec@ops.example = 5 separate envelopes.
    expect(sent).toHaveLength(5);
    const ownerMsgs = sent.filter((m) => m.to.includes('owner@avowprotocol.dev'));
    const contactMsgs = sent.filter((m) => m.to.includes('sec@ops.example'));
    expect(ownerMsgs).toHaveLength(3);
    expect(contactMsgs).toHaveLength(2);
    // Deduplicated owner list, and owner address never leaked into contact envelope.
    for (const m of ownerMsgs) expect(m.to).toEqual(['owner@avowprotocol.dev']);
    for (const m of contactMsgs) expect(m.to).toEqual(['sec@ops.example']);
    // CRLF stripped from subject and body lines.
    expect(sent[0]!.subject).not.toMatch(/[\r\n]/);
    expect(sent[0]!.subject).toContain('avow:ops.example:agent:bot Bcc: evil@attacker.example');
    expect(sanitizeHeaderValue('a\r\nb\x00c')).toBe('a b c');
    expect(isValidEmail('owner@avowprotocol.dev')).toBe(true);
    expect(isValidEmail('bad\r\n@avowprotocol.dev')).toBe(false);
    expect(isValidEmail('Owner <owner@avowprotocol.dev>')).toBe(false);
    expect(formatKeyChangeEmail(baseEvent, 'alerts@avowprotocol.dev', ['owner@avowprotocol.dev']).body).not.toContain('old\r\nkid');
  });

  it('validates AVOW_SMTP_* configuration strictly and fails closed on partial or insecure settings', () => {
    expect(loadAlertConfig({})).toBeNull();
    expect(() => loadAlertConfig({ AVOW_SMTP_TO: 'owner@avowprotocol.dev' })).toThrow(/AVOW_SMTP_HOST/);
    expect(() => loadAlertConfig({ AVOW_SMTP_HOST: 'smtp.example.com' })).toThrow(/AVOW_SMTP_FROM/);
    expect(() => loadAlertConfig({ AVOW_SMTP_HOST: 'smtp.example.com', AVOW_SMTP_FROM: 'a@b.dev' })).toThrow(/AVOW_SMTP_TO/);
    expect(() => loadAlertConfig({
      AVOW_SMTP_HOST: 'smtp.example.com',
      AVOW_SMTP_FROM: 'a@b.dev',
      AVOW_SMTP_TO: 'owner@b.dev',
      AVOW_SMTP_SECURITY: 'none',
      AVOW_SMTP_USER: 'u',
      AVOW_SMTP_PASSWORD: 'p',
    })).toThrow(/without TLS/);
    expect(() => loadAlertConfig({
      AVOW_SMTP_HOST: 'smtp.example.com',
      AVOW_SMTP_FROM: 'a@b.dev',
      AVOW_SMTP_TO: 'not-an-email',
    })).toThrow(/invalid email/);
    expect(() => loadAlertConfig({
      AVOW_SMTP_HOST: 'smtp.example.com',
      AVOW_SMTP_PORT: '99999',
      AVOW_SMTP_FROM: 'a@b.dev',
      AVOW_SMTP_TO: 'owner@b.dev',
    })).toThrow(/AVOW_SMTP_PORT/);
    expect(loadAlertConfig({
      AVOW_SMTP_HOST: 'smtp.example.com',
      AVOW_SMTP_FROM: 'alerts@avowprotocol.dev',
      AVOW_SMTP_TO: 'owner@avowprotocol.dev, OWNER@avowprotocol.dev',
      AVOW_SMTP_SECURITY: 'ssl',
    })).toMatchObject({
      host: 'smtp.example.com',
      port: 465,
      security: 'ssl',
      sender: 'alerts@avowprotocol.dev',
      to: ['owner@avowprotocol.dev'],
    });
  });

  it('delivers real SMTP email over TCP with dot-stuffing, refuses STARTTLS downgrade, and works end-to-end with the registry', async () => {
    const smtp = await startMockSmtpServer({ advertiseStartTls: false });
    try {
      // Refuses silent downgrade when STARTTLS is required but not advertised.
      await expect(sendSmtpMail({
        host: smtp.host,
        port: smtp.port,
        security: 'starttls',
        sender: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
      }, {
        from: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
        subject: 'Downgrade test',
        body: 'Should never send',
      })).rejects.toThrow(/STARTTLS/);
      expect(smtp.messages).toHaveLength(0);

      // Refuses sending credentials without TLS even when called directly.
      await expect(sendSmtpMail({
        host: smtp.host,
        port: smtp.port,
        security: 'none',
        username: 'smtp-user',
        password: 'smtp-secret-value',
        sender: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
      }, {
        from: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
        subject: 'Plaintext auth test',
        body: 'Should never send',
      })).rejects.toThrow(/without TLS/);
      expect(smtp.messages).toHaveLength(0);

      // Dot-stuffing check (line starting with "." must arrive intact).
      await sendSmtpMail({
        host: smtp.host,
        port: smtp.port,
        security: 'none',
        sender: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
      }, {
        from: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
        subject: 'Dot test',
        body: 'line 1\n.leading dot\n..double dot',
      });
      expect(smtp.messages).toHaveLength(1);
      expect(smtp.messages[0]!.raw).toContain('\r\n.leading dot\r\n..double dot');
      expect(smtp.messages[0]!.raw).toContain('Auto-Submitted: auto-generated');

      // End-to-end: L0 register -> L0 agent key change -> L0->L1 takeover over real TCP SMTP.
      smtp.messages.length = 0;
      const mailer = createKeyChangeMailer({
        host: smtp.host,
        port: smtp.port,
        security: 'none',
        sender: 'alerts@avowprotocol.dev',
        to: ['owner@avowprotocol.dev'],
        maxRetries: 0,
      });
      const l0Op = await generateKeyPair();
      const l1Op = await generateKeyPair();
      const agentA = await generateKeyPair();
      const agentB = await generateKeyPair();
      const iss = 'avow:voiceops.example:org:voiceops';
      const id = 'avow:voiceops.example:agent:mira';
      const app = buildRegistry({
        store: memoryStore(),
        publicUrl: 'https://avowprotocol.dev',
        salt: 'test-salt-0123456789-0123456789-xx',
        resolveKey: staticResolver({ 'voiceops.example': { keys: [l1Op.publicJwk] } }),
        onKeyChange: (ev) => mailer.notify(ev),
      });

      expect((await post(app, '/api/v1/cards', {
        jws: await makeCard({ ...l0Op, iss }, id, { keys: { keys: [agentA.publicJwk] } }),
        jwks: { keys: [l0Op.publicJwk] },
      })).statusCode).toBe(201);
      expect((await post(app, '/api/v1/cards', {
        jws: await makeCard({ ...l0Op, iss }, id, { keys: { keys: [agentB.publicJwk] } }),
        jwks: { keys: [l0Op.publicJwk] },
      })).statusCode).toBe(200);
      expect((await post(app, '/api/v1/cards', {
        jws: await makeCard({ ...l1Op, iss }, id, { keys: { keys: [agentB.publicJwk] } }),
      })).statusCode).toBe(200);

      await mailer.drain();
      expect(mailer.lastError).toBeNull();
      expect(smtp.messages).toHaveLength(2);
      expect(smtp.messages[0]!.rcptTo).toEqual(['<owner@avowprotocol.dev>']);
      expect(smtp.messages[0]!.raw).toContain('Agent public keys: CHANGED');
      expect(smtp.messages[1]!.rcptTo).toEqual(['<owner@avowprotocol.dev>']);
      expect(smtp.messages[1]!.raw).toContain('Assurance level: L0 -> L1');
      expect(smtp.messages[1]!.raw).toContain('Operator signing key: CHANGED');
    } finally {
      await smtp.close();
    }
  });
});
