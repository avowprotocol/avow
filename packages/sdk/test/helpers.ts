import {
  createCard,
  createGrant,
  generateKeyPair,
  staticResolver,
  type CardPayload,
  type GrantPayload,
  type PayloadInput,
  type Signer,
} from '../src/index.js';

export const NOW = 1796113800; // 2026-12-01 14:00 in Asia/Kolkata

export async function makeSigner(iss: string): Promise<Signer & { publicJwk: Record<string, unknown> }> {
  const { privateJwk, publicJwk, kid } = await generateKeyPair();
  return { privateJwk, publicJwk, kid, iss };
}

export const IDS = {
  operator: 'avow:ops.example:org:ops',
  principal: 'avow:clinic.example:org:clinic',
  agent: 'avow:ops.example:agent:mira',
  helper: 'avow:ops.example:agent:helper',
  receiver: 'avow:hospital.example:agent:frontdesk',
};

/** A small world: operator, principal, two agents with cards, and a root grant. */
export async function world(opts: { grant?: Partial<PayloadInput<GrantPayload>>; card?: Partial<CardPayload> } = {}) {
  const operator = await makeSigner(IDS.operator);
  const principal = await makeSigner(IDS.principal);
  const agent = await makeSigner(IDS.agent);
  const helper = await makeSigner(IDS.helper);
  const resolveKey = staticResolver({
    'ops.example': [operator.publicJwk],
    'clinic.example': [principal.publicJwk],
  });
  const cardFor = (sub: string, key: Record<string, unknown>) =>
    createCard(
      {
        iat: NOW - 86400,
        sub,
        kind: 'agent',
        name: sub.split(':').pop()!,
        operator: { id: IDS.operator, name: 'Ops' },
        principal: { id: IDS.principal, name: 'Clinic' },
        ai: true,
        channels: [{ type: 'voice' }, { type: 'whatsapp' }, { type: 'https' }],
        purposes: ['appointment', 'sales_followup', 'support'],
        max_scopes: ['message.send', 'booking.*', 'agent.delegate', 'payment.initiate'],
        keys: { keys: [key] },
        ...opts.card,
      },
      operator,
    );
  const card = await cardFor(IDS.agent, agent.publicJwk);
  const helperCard = await cardFor(IDS.helper, helper.publicJwk);
  const rootGrant = await createGrant(
    {
      iat: NOW - 86400,
      exp: NOW + 86400,
      sub: IDS.agent,
      scopes: ['message.send', 'booking.*', 'agent.delegate'],
      limits: {
        purposes: ['appointment', 'sales_followup'],
        channels: ['voice', 'https'],
        hours: { tz: 'Asia/Kolkata', from: '09:00', to: '21:00' },
        countries: ['IN'],
      },
      confirm: ['booking.create'],
      parent: null,
      ...opts.grant,
    },
    principal,
  );
  return { operator, principal, agent, helper, resolveKey, card, helperCard, rootGrant };
}
