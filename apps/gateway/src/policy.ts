import {
  countriesOf, contactAllowed, hashRef, scopeAllowed, scopeCovers, withinHours,
  type AmountLimit, type CounterpartyRef, type RevocationChecker,
} from '@avowprotocol/sdk';
import type { LoadedAgent } from './agents.js';

/**
 * The checks of design §5, in a fixed order. Stop always wins; then revocation, expiry, scope and the 0.2 limits.
 * Reason codes reuse the SDK's codes, plus the gateway's own: stopped, opted_out, limit_exceeded, approval_required,
 * revocation_unavailable.
 */
export type Reason =
  | 'stopped' | 'revoked' | 'revocation_unavailable' | 'expired' | 'scope_denied' | 'purpose_not_in_card' | 'purpose_not_allowed'
  | 'channel_not_allowed' | 'outside_hours' | 'country_not_allowed' | 'counterparty_not_allowed' | 'opted_out' | 'limit_exceeded'
  | 'amount_exceeded' | 'approval_required' | 'no_route';

export type Decision = { result: 'allow' } | { result: 'deny'; reason: Reason; display: string };

export const REASON_TEXT: Record<Reason, string> = {
  stopped: 'This agent was stopped by its operator.',
  revoked: 'This agent\'s card or permission was revoked.',
  revocation_unavailable: 'The revocation list could not be checked, so nothing is allowed for now.',
  expired: 'This agent\'s permission has expired.',
  scope_denied: 'This agent is not allowed to do that.',
  purpose_not_in_card: 'This purpose is not listed for this agent.',
  purpose_not_allowed: 'This purpose is not allowed by the agent\'s permission.',
  channel_not_allowed: 'This channel is not allowed by the agent\'s permission.',
  outside_hours: 'It is outside the hours the agent may contact people.',
  country_not_allowed: 'The agent may not contact numbers in this country.',
  counterparty_not_allowed: 'The agent may not contact this person.',
  opted_out: 'This person asked not to be contacted.',
  limit_exceeded: 'The agent has reached its contact limit.',
  amount_exceeded: 'The amount is above the agent\'s limit.',
  no_route: 'This request is not one the gateway is set up to allow for this agent.',
  approval_required: 'This needs a person\'s approval, which is not available on calls or messages yet.',
};

const deny = (reason: Reason): Decision => ({ result: 'deny', reason, display: REASON_TEXT[reason] });

export interface PolicyState {
  now: number;
  isStopped(agent: string): Promise<boolean>;
  isRevoked: RevocationChecker;
}

/** Checks every call and action share: Stop, revocation of the card and every grant, expiry. */
async function common(agent: LoadedAgent, st: PolicyState): Promise<Decision | null> {
  if (await st.isStopped(agent.id)) return deny('stopped');
  try {
    if (await st.isRevoked(agent.card.iss, agent.card.jti)) return deny('revoked');
    for (const g of agent.grantPayloads) if (await st.isRevoked(g.iss, g.jti)) return deny('revoked');
  } catch {
    return deny('revocation_unavailable'); // fail closed (design §9)
  }
  if (agent.effective.exp <= st.now || (agent.card.exp !== undefined && agent.card.exp <= st.now)) return deny('expired');
  if (agent.effective.limits?.hours && !withinHours(st.now, agent.effective.limits.hours)) return deny('outside_hours');
  return null;
}

export interface CallCheck {
  to: string;
  purpose: string;
  direction: 'outbound' | 'inbound';
  personHash: string;
}

export interface CallState extends PolicyState {
  isOptedOut(person: string, agent: string): Promise<boolean>;
  countContacts(agent: string, since: number): Promise<number>;
  personContacts(agent: string, person: string, since: number): Promise<number[]>;
}

/** Start of the current day in the grant's time zone (UTC when the grant sets no hours). */
export function dayStart(now: number, tz = 'UTC'): number {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now * 1000));
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value ?? 0);
  return now - (get('hour') * 3600 + get('minute') * 60 + get('second'));
}

async function counterpartyListed(list: CounterpartyRef[], to: string): Promise<boolean> {
  const h = await hashRef(to);
  return list.some((r) => (r.type === 'tel' || r.type === 'whatsapp') && (r.value === to || r.hash === h));
}

export async function checkCall(agent: LoadedAgent, c: CallCheck, st: CallState): Promise<Decision> {
  const first = await common(agent, st);
  if (first) return first;
  const l = agent.effective.limits ?? {};
  if (!scopeAllowed(agent.effective.scopes, 'call.place')) return deny('scope_denied');
  if (!agent.card.purposes.includes(c.purpose)) return deny('purpose_not_in_card');
  if (l.purposes && !l.purposes.includes(c.purpose)) return deny('purpose_not_allowed');
  if (l.channels && !l.channels.includes('voice')) return deny('channel_not_allowed');
  if (l.countries) {
    const cs = countriesOf({ type: 'tel', value: c.to });
    if (!cs || !cs.some((x) => l.countries!.includes(x))) return deny('country_not_allowed');
  }
  if (l.counterparties && !(await counterpartyListed(l.counterparties, c.to))) return deny('counterparty_not_allowed');
  if (c.direction === 'outbound') {
    if (await st.isOptedOut(c.personHash, agent.id)) return deny('opted_out');
    if (typeof l.max_contacts_per_day === 'number') {
      const since = dayStart(st.now, l.hours?.tz) - 1;
      if ((await st.countContacts(agent.id, since)) >= l.max_contacts_per_day) return deny('limit_exceeded');
    }
    if (l.max_contacts_per_person) {
      const since = st.now - l.max_contacts_per_person.days * 86400;
      if (!contactAllowed(await st.personContacts(agent.id, c.personHash, since), l.max_contacts_per_person, st.now)) return deny('limit_exceeded');
    }
  }
  return { result: 'allow' };
}

export interface ActionCheck {
  /** Scope, e.g. "message.send:whatsapp" or "booking.create". */
  action: string;
  amount?: AmountLimit | null;
}

/** For "message.send:<channel>" and similar, the channel the action uses. */
export function channelOf(action: string): string | null {
  const [name, resource] = action.split(':');
  return name === 'message.send' && resource ? resource : null;
}

export async function checkAction(agent: LoadedAgent, a: ActionCheck, st: PolicyState): Promise<Decision> {
  const first = await common(agent, st);
  if (first) return first;
  const l = agent.effective.limits ?? {};
  if (!scopeAllowed(agent.effective.scopes, a.action)) return deny('scope_denied');
  const ch = channelOf(a.action);
  if (ch && l.channels && !l.channels.includes(ch)) return deny('channel_not_allowed');
  if (a.amount) {
    const max = l.max_amount;
    if (max && (a.amount.currency !== max.currency || a.amount.value > max.value)) return deny('amount_exceeded');
  }
  // A person must approve these; there is no approver on a live call yet (design §5: pilot denies instead).
  if ((agent.effective.confirm ?? []).some((s) => scopeCovers(s, a.action))) return deny('approval_required');
  return { result: 'allow' };
}

export interface RequestCheck extends ActionCheck {
  /** Purpose of the intent the gateway will sign. */
  purpose: string;
  /** Channel the intent names (absent: none). */
  channel?: string;
  /** Who receives the request: the upstream's base URL or the MCP server URL. */
  to: CounterpartyRef;
}

/**
 * Proxy mode (docs/gateway/proxy-design.md §3): the action checks, plus what the receiving API will check on the
 * intent the gateway signs (purpose in card and grant, channel, counterparties), so a request that the API would
 * refuse is refused here before anything is sent.
 */
export async function checkRequest(agent: LoadedAgent, r: RequestCheck, st: PolicyState): Promise<Decision> {
  const d = await checkAction(agent, r, st);
  if (d.result === 'deny') return d;
  const l = agent.effective.limits ?? {};
  if (!agent.card.purposes.includes(r.purpose)) return deny('purpose_not_in_card');
  if (l.purposes && !l.purposes.includes(r.purpose)) return deny('purpose_not_allowed');
  if (r.channel !== undefined) {
    if (agent.card.channels && !agent.card.channels.some((c) => c.type === r.channel)) return deny('channel_not_allowed');
    if (l.channels && !l.channels.includes(r.channel)) return deny('channel_not_allowed');
  } else if (l.channels) {
    return deny('channel_not_allowed');
  }
  if (l.counterparties && !l.counterparties.some((c) => c.type === r.to.type && c.value === r.to.value)) return deny('counterparty_not_allowed');
  return { result: 'allow' };
}

export interface MessageCheck {
  /** sms, whatsapp, rcs or email. */
  channel: string;
  /** The receiver as the intent names it: tel / whatsapp (E.164) or email. */
  to: CounterpartyRef;
  purpose: string;
  personHash: string;
  /** messages.channels of the agent's gateway config (empty: messages are off for this agent). */
  enabledChannels: readonly string[];
}

/**
 * Messaging (docs/gateway/messaging-design.md §3): the call checks with the message channel and scope
 * message.send:<channel>, plus what a receiver checks on the intent (card channels). Counters and opt-outs are the
 * ones calls use, so a call and a message to one person count together.
 */
export async function checkMessage(agent: LoadedAgent, m: MessageCheck, st: CallState): Promise<Decision> {
  const first = await common(agent, st);
  if (first) return first;
  const l = agent.effective.limits ?? {};
  if (!m.enabledChannels.includes(m.channel)) return deny('channel_not_allowed');
  const action = `message.send:${m.channel}`;
  if (!scopeAllowed(agent.effective.scopes, action)) return deny('scope_denied');
  if (!agent.card.purposes.includes(m.purpose)) return deny('purpose_not_in_card');
  if (l.purposes && !l.purposes.includes(m.purpose)) return deny('purpose_not_allowed');
  if (agent.card.channels && !agent.card.channels.some((c) => c.type === m.channel)) return deny('channel_not_allowed');
  if (l.channels && !l.channels.includes(m.channel)) return deny('channel_not_allowed');
  if (l.countries && m.to.type !== 'email') {
    const cs = countriesOf(m.to);
    if (!cs || !cs.some((x) => l.countries!.includes(x))) return deny('country_not_allowed');
  }
  if (l.counterparties) {
    const ok = m.to.type === 'email'
      ? await (async () => { const h = await hashRef(m.to.value!); return l.counterparties!.some((r) => r.type === 'email' && (r.value?.toLowerCase() === m.to.value || r.hash === h)); })()
      : await counterpartyListed(l.counterparties, m.to.value!);
    if (!ok) return deny('counterparty_not_allowed');
  }
  if (await st.isOptedOut(m.personHash, agent.id)) return deny('opted_out');
  if (typeof l.max_contacts_per_day === 'number') {
    const since = dayStart(st.now, l.hours?.tz) - 1;
    if ((await st.countContacts(agent.id, since)) >= l.max_contacts_per_day) return deny('limit_exceeded');
  }
  if (l.max_contacts_per_person) {
    const since = st.now - l.max_contacts_per_person.days * 86400;
    if (!contactAllowed(await st.personContacts(agent.id, m.personHash, since), l.max_contacts_per_person, st.now)) return deny('limit_exceeded');
  }
  if ((agent.effective.confirm ?? []).some((s) => scopeCovers(s, action))) return deny('approval_required');
  return { result: 'allow' };
}
