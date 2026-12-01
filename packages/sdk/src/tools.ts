import type { AvowErrorCode } from './errors.js';
import { hash } from './hash.js';
import type { CardPayload, CardTool } from './types.js';

/**
 * Canonical JSON in the style of RFC 8785 (JCS): object members sorted by
 * their names as UTF-16 code units, no whitespace, strings and numbers written
 * as ECMAScript JSON.stringify writes them. Members whose value is
 * `undefined` are left out. Throws on values JSON cannot carry (NaN,
 * Infinity, bigint, functions, lone surrogates).
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError(`canonical JSON cannot represent ${String(value)}`);
      return JSON.stringify(value);
    case 'string':
      if (/\p{Surrogate}/u.test(value)) throw new TypeError('canonical JSON cannot represent a string with a lone surrogate');
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value
          .map((item, i) => {
            if (item === undefined) throw new TypeError(`canonical JSON: array item ${i} is undefined`);
            return canonicalJson(item);
          })
          .join(',')}]`;
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort();
      return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
    }
    default:
      throw new TypeError(`canonical JSON cannot represent a ${typeof value}`);
  }
}

/** A tool as an MCP server lists it in `tools/list` (only these fields are hashed). */
export interface ToolDescription {
  name: string;
  description?: string;
  inputSchema?: unknown;
  [key: string]: unknown;
}

/**
 * The Avow hash of a tool description (§4.1): sha256 over the canonical JSON
 * of `{"description", "inputSchema", "name"}`. A missing description is the
 * empty string and a missing inputSchema is `{}`. Other fields are not covered.
 */
export async function toolDescriptionHash(tool: ToolDescription): Promise<string> {
  if (!tool || typeof tool.name !== 'string' || tool.name.length === 0) throw new TypeError('tool.name must be a non-empty string');
  if (tool.description !== undefined && typeof tool.description !== 'string') throw new TypeError('tool.description must be a string');
  return hash(
    canonicalJson({
      name: tool.name,
      description: tool.description ?? '',
      inputSchema: tool.inputSchema ?? {},
    }),
  );
}

export interface CheckToolResult {
  ok: boolean;
  code?: AvowErrorCode;
  reason?: string;
  /** The card entry that matched. */
  entry?: CardTool;
}

/**
 * Checks a tool description (for example one item of an MCP `tools/list`
 * result) against the tools the operator signed in a VERIFIED Agent Card
 * (§4.1). Pass `server` (the MCP server URL or Avow ID the tool came from) so
 * entries pinned to another server do not match. Returns ok only when an entry
 * with the same name has the same description hash. Never throws.
 */
export async function checkTool(card: Pick<CardPayload, 'tools'>, tool: ToolDescription, opts: { server?: string } = {}): Promise<CheckToolResult> {
  let actual: string;
  try {
    actual = await toolDescriptionHash(tool);
  } catch (err) {
    return { ok: false, code: 'tool_mismatch', reason: `the tool cannot be hashed: ${(err as Error).message}` };
  }
  const candidates = (card.tools ?? []).filter(
    (t) => t.name === tool.name && (t.server === undefined || opts.server === undefined || t.server === opts.server),
  );
  if (candidates.length === 0) {
    return { ok: false, code: 'tool_not_listed', reason: `the card does not list a tool named ${JSON.stringify(tool.name)}${opts.server ? ` on ${opts.server}` : ''}` };
  }
  const entry = candidates.find((t) => t.description_hash === actual);
  if (!entry) {
    return {
      ok: false,
      code: 'tool_mismatch',
      reason: `the description of tool ${JSON.stringify(tool.name)} differs from the one the operator signed (hash ${actual}); it may have been changed or poisoned`,
    };
  }
  return { ok: true, entry };
}
