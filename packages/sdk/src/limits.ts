import { callingCodeCountries } from './countries.js';
import type { AmountLimit, CounterpartyRef, GrantLimits, HoursLimit, PerPersonLimit } from './types.js';

const DAY = 24 * 60;

function parseClock(text: unknown, allow24: boolean): number {
  const m = typeof text === 'string' ? /^([01]\d|2[0-4]):([0-5]\d)$/.exec(text) : null;
  if (!m) throw new Error(`time ${JSON.stringify(text)} must be "HH:MM" (24-hour)`);
  const minutes = Number(m[1]) * 60 + Number(m[2]);
  if (minutes > DAY || (minutes === DAY && !allow24)) throw new Error(`time ${JSON.stringify(text)} is out of range`);
  return minutes;
}

/** Validates an hours limit and returns its window in minutes after local midnight. */
export function parseHours(h: HoursLimit): { tz: string; from: number; to: number } {
  if (typeof h.tz !== 'string') throw new Error('tz must be an IANA time zone such as "Asia/Kolkata"');
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: h.tz });
  } catch {
    throw new Error(`tz ${JSON.stringify(h.tz)} is not a known IANA time zone`);
  }
  const from = parseClock(h.from, false);
  const to = parseClock(h.to, true);
  if (from === to) throw new Error('"from" and "to" must differ');
  return { tz: h.tz, from, to };
}

/** Minute-of-day mask; a window with from > to wraps past midnight. */
function mask(h: HoursLimit): boolean[] {
  const { from, to } = parseHours(h);
  const m = new Array<boolean>(DAY);
  for (let i = 0; i < DAY; i++) m[i] = from < to ? i >= from && i < to : i >= from || i < to;
  return m;
}

/** Local minute of day for a Unix time in a time zone. */
export function localMinutes(unixSeconds: number, tz: string): number {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: tz,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(new Date(unixSeconds * 1000));
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? NaN);
  return (get('hour') % 24) * 60 + get('minute');
}

/** Is `now` inside the window? `from` is inclusive, `to` is exclusive. */
export function withinHours(unixSeconds: number, h: HoursLimit): boolean {
  return mask(h)[localMinutes(unixSeconds, h.tz)] === true;
}

function hoursNarrower(child: HoursLimit, parent: HoursLimit): string | null {
  if (child.tz !== parent.tz) {
    return `hours use time zone ${child.tz} but the parent uses ${parent.tz}; a delegated grant must use the same time zone`;
  }
  const c = mask(child);
  const p = mask(parent);
  return c.every((on, i) => !on || p[i]) ? null : `hours ${child.from}-${child.to} are outside the parent's ${parent.from}-${parent.to}`;
}

function refKey(r: CounterpartyRef): string {
  return `${r.type}|${r.value ?? ''}|${r.hash ?? ''}`;
}

const isSet = <T>(v: T | null | undefined): v is T => v !== undefined && v !== null;

function listNarrower(name: string, child: readonly string[], parent: readonly string[]): string | null {
  const extra = child.filter((x) => !parent.includes(x));
  return extra.length ? `${name} adds ${extra.map((x) => JSON.stringify(x)).join(', ')} not allowed by the parent` : null;
}

function amountNarrower(child: AmountLimit, parent: AmountLimit): string | null {
  if (child.currency !== parent.currency) return `max_amount currency ${child.currency} differs from the parent's ${parent.currency}`;
  return child.value > parent.value ? `max_amount ${child.value} is higher than the parent's ${parent.value}` : null;
}

function perPersonNarrower(child: PerPersonLimit, parent: PerPersonLimit): string | null {
  if (child.count > parent.count) return `max_contacts_per_person count ${child.count} is higher than the parent's ${parent.count}`;
  if (child.days < parent.days) return `max_contacts_per_person days ${child.days} is shorter than the parent's ${parent.days}`;
  return null;
}

/**
 * Checks that every limit in `child` is at least as strict as in `parent` (§6.3).
 * A limit the child leaves out is inherited from the parent (see mergeLimits),
 * so omission never widens. `null` means unrestricted, so a child may not set
 * null where the parent restricts. Returns a reason when a limit is looser.
 */
export function limitsWidening(child: GrantLimits = {}, parent: GrantLimits = {}): string | null {
  for (const key of new Set([...Object.keys(child), ...Object.keys(parent)])) {
    const c = child[key];
    const p = parent[key];
    if (c === null && isSet(p)) return `limit "${key}" is null (unrestricted), but the parent restricts it`;
    if (!isSet(c) || !isSet(p)) continue; // child unset: inherits; parent unset: unrestricted
    let reason: string | null;
    switch (key) {
      case 'purposes':
      case 'channels':
      case 'countries':
        reason = listNarrower(key, c as string[], p as string[]);
        break;
      case 'counterparties':
        reason = listNarrower(key, (c as CounterpartyRef[]).map(refKey), (p as CounterpartyRef[]).map(refKey));
        break;
      case 'hours':
        reason = hoursNarrower(c as HoursLimit, p as HoursLimit);
        break;
      case 'max_amount':
        reason = amountNarrower(c as AmountLimit, p as AmountLimit);
        break;
      case 'max_contacts_per_day':
        reason = (c as number) > (p as number) ? `max_contacts_per_day ${String(c)} is higher than the parent's ${String(p)}` : null;
        break;
      case 'max_contacts_per_person':
        reason = perPersonNarrower(c as PerPersonLimit, p as PerPersonLimit);
        break;
      default:
        // Limits this version does not understand cannot be compared, so they must not change.
        reason = JSON.stringify(c) === JSON.stringify(p) ? null : `limit "${key}" differs from the parent and cannot be compared`;
    }
    if (reason) return reason;
  }
  return null;
}

/**
 * Effective limits of a delegated grant: the child's limits, inheriting any
 * the child leaves unset. Unset (null) limits are left out of the result.
 */
export function mergeLimits(parent: GrantLimits = {}, child: GrantLimits = {}): GrantLimits {
  const out: GrantLimits = {};
  for (const source of [parent, child]) {
    for (const [key, value] of Object.entries(source)) if (isSet(value)) out[key] = value;
  }
  return out;
}

/**
 * Stateful check for `max_contacts_per_person` (§6.3), run by the party that
 * keeps the contact history (the sender's platform, optionally a registry).
 * `history` holds the Unix times of earlier contacts with this one person.
 * Returns true when one more contact at `now` stays within the limit: fewer
 * than `count` earlier contacts in the window (now - days * 86400, now].
 * A null or missing limit allows the contact.
 */
export function contactAllowed(history: readonly number[], limit: PerPersonLimit | null | undefined, now: number): boolean {
  if (!limit) return true;
  const since = now - limit.days * 86400;
  return history.filter((t) => t > since && t <= now).length < limit.count;
}

/** Country candidates for a counterparty, from its phone number. Null when unknown. */
export function countriesOf(to: CounterpartyRef): string[] | null {
  if ((to.type !== 'tel' && to.type !== 'whatsapp') || !to.value) return null;
  return callingCodeCountries(to.value);
}

export function sameCounterparty(a: CounterpartyRef, b: CounterpartyRef): boolean {
  return refKey(a) === refKey(b);
}
