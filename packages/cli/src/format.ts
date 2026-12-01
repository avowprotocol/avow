import { decode, type ProtectedHeader } from '@avowprotocol/sdk';

const KIND: Record<string, string> = {
  'avow-card+jwt': 'Agent Card',
  'avow-intent+jwt': 'Intent',
  'avow-grant+jwt': 'Grant',
  'avow-env+jwt': 'Envelope',
  'avow-receipt+jwt': 'Receipt',
};

export const kindOf = (typ: unknown) => KIND[String(typ)] ?? String(typ);

export function when(unix: unknown, now: number): string {
  if (typeof unix !== 'number') return '-';
  const iso = new Date(unix * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const d = unix - now;
  const abs = Math.abs(d);
  const span = abs < 120 ? `${abs}s` : abs < 7200 ? `${Math.round(abs / 60)} min` : abs < 172800 ? `${Math.round(abs / 3600)} h` : `${Math.round(abs / 86400)} days`;
  return `${iso} (${d >= 0 ? `in ${span}` : `${span} ago`})`;
}

export function row(label: string, value: unknown): string {
  return `  ${label.padEnd(10)} ${typeof value === 'string' ? value : JSON.stringify(value)}`;
}

/** Human summary of an object's most useful fields. */
export function summary(header: ProtectedHeader, payload: Record<string, unknown>, now: number): string[] {
  const lines = [row('issuer', payload.iss), row('key', header.kid), row('issued', when(payload.iat, now))];
  if (payload.exp !== undefined) lines.push(row('expires', when(payload.exp, now)));
  const pick = (label: string, key: string) => payload[key] !== undefined && lines.push(row(label, payload[key]));
  switch (header.typ) {
    case 'avow-card+jwt':
      pick('subject', 'sub');
      pick('name', 'name');
      pick('ai', 'ai');
      if (payload.principal) lines.push(row('principal', (payload.principal as { id: string }).id));
      pick('purposes', 'purposes');
      pick('max scopes', 'max_scopes');
      if (Array.isArray(payload.tools)) lines.push(row('tools', (payload.tools as { name: string }[]).map((t) => t.name)));
      break;
    case 'avow-intent+jwt':
      pick('to', 'to');
      pick('purpose', 'purpose');
      pick('for', 'on_behalf_of');
      pick('basis', 'basis');
      pick('ref', 'ref');
      break;
    case 'avow-grant+jwt':
      pick('subject', 'sub');
      pick('scopes', 'scopes');
      pick('limits', 'limits');
      pick('parent', 'parent');
      break;
    case 'avow-env+jwt':
      pick('to', 'to');
      pick('action', 'action');
      pick('body hash', 'body_hash');
      break;
    case 'avow-receipt+jwt':
      pick('log', 'log');
      pick('seq', 'seq');
      pick('action', 'action');
      pick('outcome', 'outcome');
      break;
  }
  pick('says', 'display');
  return lines;
}

export function safeDecode(jws: string): ReturnType<typeof decode> | null {
  try {
    return decode(jws);
  } catch {
    return null;
  }
}
