import { describe, expect, it } from 'vitest';
import {
  checkAction,
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  createReceipt,
  generateKeyPair,
  memoryReplayStore,
  staticResolver,
  verifyReceiptChain,
} from '../src/index.js';

describe('10-minute JS quickstart', () => {
  it('signs, verifies, rejects tampering/replay, and records a receipt', async () => {
    const now = Math.floor(Date.now() / 1000);
    const opKeys = await generateKeyPair();
    const agentKeys = await generateKeyPair();

    const operator = { privateJwk: opKeys.privateJwk, kid: opKeys.kid, iss: 'avow:clinic.example:org:clinic' };
    const agent = { privateJwk: agentKeys.privateJwk, kid: agentKeys.kid, iss: 'avow:clinic.example:agent:frontdesk' };

    const card = await createCard({
      sub: agent.iss,
      kind: 'agent',
      name: 'Frontdesk AI',
      operator: { id: operator.iss, name: 'Example Clinic' },
      principal: { id: operator.iss, name: 'Example Clinic' },
      ai: true,
      channels: [{ type: 'sms', numbers: ['+447700900001'] }],
      purposes: ['appointment'],
      max_scopes: ['message.send', 'call.place'],
      keys: { keys: [agentKeys.publicJwk] },
    }, operator);

    const grant = await createGrant({
      sub: agent.iss,
      scopes: ['message.send'],
      limits: { purposes: ['appointment'], channels: ['sms'] },
      exp: now + 3600,
    }, operator);

    const to = { type: 'tel' as const, value: '+447700900123' };
    const intent = await createIntent({
      to,
      purpose: 'appointment',
      purpose_text: 'Confirming your dental appointment on Friday.',
      on_behalf_of: operator.iss,
      basis: 'contract',
      channel: 'sms',
      ref: 'appt-4411',
      grant,
      exp: now + 3600,
    }, agent);

    const body = 'Hi! Confirming your dental appointment on Friday at 10:00.';
    const envelope = await createEnvelope({ to, intent, grant, action: 'message.send', body }, agent);

    const resolveKey = staticResolver({ 'clinic.example': { keys: [opKeys.publicJwk] } });
    const seen = memoryReplayStore();

    // Tampered body must be rejected before consuming replay state
    const tampered = await checkAction({ envelope, intent, grants: [grant], card, body: 'Tampered', resolveKey, seen });
    expect(tampered).toMatchObject({ ok: false, status: 401, code: 'body_mismatch' });

    // Valid request passes
    const result = await checkAction({ envelope, intent, grants: [grant], card, body, resolveKey, seen });
    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(result.card?.name).toBe('Frontdesk AI');
    expect(result.intent?.purpose).toBe('appointment');

    // Replayed envelope is rejected
    const replay = await checkAction({ envelope, intent, grants: [grant], card, body, resolveKey, seen });
    expect(replay).toMatchObject({ ok: false, status: 401, code: 'replay' });

    // Signed receipt verifies cleanly
    const receipt = await createReceipt({
      log: agent.iss,
      envelope,
      intent,
      grant,
      action: 'message.send',
      outcome: 'done',
    }, agent);
    const chain = await verifyReceiptChain([receipt], {
      resolveKey: staticResolver({ 'clinic.example': { keys: [opKeys.publicJwk] }, [agent.iss]: { keys: [agentKeys.publicJwk] } }),
    });
    expect(chain.ok).toBe(true);
  });
});
