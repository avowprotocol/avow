// Shared setup for the guard tests (mirrors make() in packages/python/tests/test_guard.py).
import {
  ActionGuard,
  ReceiptLog,
  createCard,
  createGrant,
  staticResolver,
  type Approval,
  type GuardAction,
  type GuardEvent,
  type PayloadInput,
  type GrantPayload,
} from '../src/index.js';
import { NOW, makeSigner } from './helpers.js';

export const AGENT = 'avow:ops.example:agent:clerk';
const OPERATOR = 'avow:ops.example:org:ops';
const PRINCIPAL = 'avow:clinic.example:org:clinic';

export class Clock {
  constructor(public t = NOW) {}
  now = () => this.t;
}

export interface MakeOpts {
  grant?: Partial<PayloadInput<GrantPayload>>;
  approver?: (a: GuardAction, d: unknown) => Approval | Promise<Approval>;
  receipts?: ReceiptLog;
  clock?: Clock;
  maxScopes?: string[];
}

export async function make(opts: MakeOpts = {}) {
  const op = await makeSigner(OPERATOR);
  const pr = await makeSigner(PRINCIPAL);
  const ag = await makeSigner(AGENT);
  const resolveKey = staticResolver({ 'ops.example': [op.publicJwk], 'clinic.example': [pr.publicJwk] });
  const card = await createCard(
    {
      iat: NOW - 86400,
      sub: AGENT,
      kind: 'agent',
      name: 'Clerk',
      operator: { id: OPERATOR, name: 'Ops' },
      principal: { id: PRINCIPAL, name: 'Clinic' },
      ai: true,
      channels: [{ type: 'https' }],
      purposes: ['support'],
      max_scopes: opts.maxScopes ?? ['browser.*', 'app.*', 'file.*', 'payment.initiate', 'shell.run'],
      keys: { keys: [ag.publicJwk] },
    },
    op,
  );
  const g = {
    iat: NOW - 3600,
    exp: NOW + 86400,
    sub: AGENT,
    scopes: ['browser.navigate:crm.example.com', 'browser.click', 'browser.type', 'browser.submit', 'payment.initiate', 'file.*'],
    limits: {
      hours: { tz: 'Asia/Kolkata', from: '09:00', to: '21:00' },
      max_amount: { value: 5000, currency: 'INR' },
      deny: ['file.delete'],
      max_actions_per_minute: 5,
      max_actions_per_day: 10,
    },
    confirm: ['payment.initiate'],
    parent: null,
    ...(opts.grant ?? {}),
  } as PayloadInput<GrantPayload>;
  const grant = await createGrant(g, pr);
  const events: GuardEvent[] = [];
  const clock = opts.clock ?? new Clock();
  const guard = await ActionGuard.create({
    grants: [grant],
    card,
    signer: { privateJwk: ag.privateJwk, kid: ag.kid, iss: ag.iss },
    resolveKey,
    ...(opts.receipts ? { receipts: opts.receipts } : {}),
    ...(opts.approver ? { approver: opts.approver } : {}),
    onEvent: (e) => events.push(e),
    clock: clock.now,
  });
  const resolveAll = staticResolver({ 'ops.example': [op.publicJwk, ag.publicJwk], 'clinic.example': [pr.publicJwk] });
  return { guard, events, resolveAll, clock };
}

