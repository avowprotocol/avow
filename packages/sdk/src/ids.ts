export type AvowIdKind = 'agent' | 'machine' | 'org' | 'human';

export interface AvowId {
  domain: string;
  kind: AvowIdKind;
  name: string;
}

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const ID_PATTERN = new RegExp(
  `^avow:(${LABEL}(?:\\.${LABEL})*):(agent|machine|org|human):([a-z0-9][a-z0-9._-]{0,62})$`,
);

/** Parses `avow:<domain>:<kind>:<name>` (§3.1). Returns null when invalid. */
export function parseAvowId(id: unknown): AvowId | null {
  if (typeof id !== 'string' || id.length > 400) return null;
  const m = ID_PATTERN.exec(id);
  if (!m) return null;
  const domain = m[1]!;
  if (domain.length > 253) return null;
  return { domain, kind: m[2] as AvowIdKind, name: m[3]! };
}

export function isAvowId(id: unknown): id is string {
  return parseAvowId(id) !== null;
}

export function formatAvowId(id: AvowId): string {
  return `avow:${id.domain}:${id.kind}:${id.name}`;
}
