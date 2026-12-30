import { readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { isAvowId, parseAvowId, type JwkSet } from '@avowprotocol/sdk';
import { parse } from 'yaml';

/** The gateway's one config file (gateway.yaml). Secrets (key passphrase, salt, platform tokens) never live in it. */
export interface AgentConfig {
  /** The agent's Avow ID. */
  id: string;
  /** The operator-signed Agent Card: a file path, an https:// URL, or the JWS itself. It must name this gateway in `custody`. */
  card: string;
  /** The Grant chain, leaf first: file paths, URLs or JWS strings. */
  grant: string[];
  /** Encrypted key file of the agent's signing key (held by the gateway on the operator's behalf). */
  key_file: string;
  /** How long a verify code stays valid after dialling (default 7200 s, at most 7 days). */
  intent_ttl_seconds: number;
  /** Gateway unreachable is the platform's side; here: registry down → still allow without a code (default) or deny. */
  require_code: boolean;
  /** Checks and results per minute for this agent (design §12). */
  rate_limit_per_minute: number;
  /** Line the agent says, per language. `{code}` becomes the spoken code, e.g. "4 8 2, 9 1 3". */
  say: Record<string, string>;
  /** Purpose used when the platform sends none. */
  default_purpose?: string;
}

export interface PlatformConfig {
  name: string;
  /** Hex SHA-256 of the platform's bearer token. */
  token_sha256: string;
}

export interface GatewayConfig {
  gateway: { id: string; name: string; key_file: string };
  listen: { host: string; port: number };
  registry: { url: string; timeout_ms: number; log_head_minutes: number };
  /** Optional fixed JWK sets per operator domain. Without them keys come from https://<domain>/.well-known/avow/jwks.json. */
  operator_keys: Record<string, JwkSet>;
  /** Names of environment variables holding secrets. */
  env: { passphrase: string; salt: string; database_url: string };
  platforms: PlatformConfig[];
  retention_days: { calls: number; receipts: number };
  agents: AgentConfig[];
}

const SAY_DEFAULT = { en: 'To check this call is genuine, visit avowprotocol dot dev and enter {code}.' };

class ConfigError extends Error {}
const fail = (path: string, msg: string): never => { throw new ConfigError(`gateway config: ${path} ${msg}`); };
const obj = (v: unknown, path: string): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : fail(path, 'must be a mapping');
const str = (v: unknown, path: string): string => (typeof v === 'string' && v.trim() ? v.trim() : fail(path, 'must be a non-empty string'));
const optStr = (v: unknown, path: string): string | undefined => (v === undefined || v === null ? undefined : str(v, path));
const num = (v: unknown, path: string, def: number, min: number, max: number): number => {
  if (v === undefined || v === null) return def;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) fail(path, `must be a number from ${min} to ${max}`);
  return v as number;
};
const bool = (v: unknown, path: string, def: boolean): boolean => (v === undefined || v === null ? def : typeof v === 'boolean' ? v : fail(path, 'must be true or false'));

/** Validates a parsed config. `baseDir` resolves relative file paths (the config file's folder). */
export function validateConfig(raw: unknown, baseDir = process.cwd()): GatewayConfig {
  const r = obj(raw, '(root)');
  const file = (v: string) => (/^https:\/\//.test(v) || isJws(v) || isAbsolute(v) ? v : resolve(baseDir, v));

  const g = obj(r.gateway, 'gateway');
  const gatewayId = str(g.id, 'gateway.id');
  const gid = parseAvowId(gatewayId);
  if (!gid || gid.kind !== 'machine') fail('gateway.id', 'must be an Avow machine ID, e.g. avow:example.com:machine:voice-gateway-1');

  const listen = obj(r.listen ?? {}, 'listen');
  const reg = obj(r.registry ?? {}, 'registry');
  const registryUrl = str(reg.url ?? 'https://avowprotocol.dev', 'registry.url').replace(/\/$/, '');
  if (!/^https?:\/\//.test(registryUrl)) fail('registry.url', 'must start with https://');

  const operatorKeys: Record<string, JwkSet> = {};
  for (const [domain, set] of Object.entries(obj(r.operator_keys ?? {}, 'operator_keys'))) {
    const keys = obj(set, `operator_keys.${domain}`).keys;
    if (!Array.isArray(keys) || !keys.length) fail(`operator_keys.${domain}.keys`, 'must be a non-empty list of public JWKs');
    operatorKeys[domain.toLowerCase()] = { keys: keys as JwkSet['keys'] };
  }

  const env = obj(r.env ?? {}, 'env');
  const platformsRaw = r.platforms;
  if (!Array.isArray(platformsRaw) || !platformsRaw.length) fail('platforms', 'must list at least one platform with token_sha256');
  const platforms = (platformsRaw as unknown[]).map((p, i) => {
    const o = obj(p, `platforms[${i}]`);
    if (typeof o.token_sha256 === 'number') fail(`platforms[${i}].token_sha256`, 'must be in quotes (YAML read it as a number)');
    const h = str(o.token_sha256, `platforms[${i}].token_sha256`).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(h)) fail(`platforms[${i}].token_sha256`, 'must be 64 hex characters (sha256 of the token, not the token)');
    return { name: str(o.name, `platforms[${i}].name`), token_sha256: h };
  });

  const ret = obj(r.retention_days ?? {}, 'retention_days');
  const agentsRaw = r.agents;
  if (!Array.isArray(agentsRaw) || !agentsRaw.length) fail('agents', 'must list at least one agent');
  const seen = new Set<string>();
  const agents = (agentsRaw as unknown[]).map((a, i): AgentConfig => {
    const p = `agents[${i}]`;
    const o = obj(a, p);
    const id = str(o.id, `${p}.id`);
    if (!isAvowId(id) || parseAvowId(id)!.kind !== 'agent') fail(`${p}.id`, 'must be an Avow agent ID');
    if (seen.has(id)) fail(`${p}.id`, 'is listed twice');
    seen.add(id);
    const grants = Array.isArray(o.grant) ? o.grant : [o.grant];
    const say = o.say === undefined ? SAY_DEFAULT : obj(o.say, `${p}.say`);
    for (const [lang, t] of Object.entries(say)) {
      if (typeof t !== 'string' || !t.includes('{code}')) fail(`${p}.say.${lang}`, 'must be text containing {code}');
      if ((t as string).length > 400) fail(`${p}.say.${lang}`, 'is too long (400 characters at most)');
    }
    return {
      id,
      card: file(str(o.card, `${p}.card`)),
      grant: grants.map((x, j) => file(str(x, `${p}.grant[${j}]`))),
      key_file: file(str(o.key_file, `${p}.key_file`)),
      intent_ttl_seconds: num(o.intent_ttl_seconds, `${p}.intent_ttl_seconds`, 7200, 300, 7 * 86400),
      require_code: bool(o.require_code, `${p}.require_code`, false),
      rate_limit_per_minute: num(o.rate_limit_per_minute, `${p}.rate_limit_per_minute`, 120, 1, 100_000),
      say: say as Record<string, string>,
      ...(optStr(o.default_purpose, `${p}.default_purpose`) ? { default_purpose: optStr(o.default_purpose, `${p}.default_purpose`) } : {}),
    };
  });

  return {
    gateway: { id: gatewayId, name: str(g.name ?? gatewayId, 'gateway.name'), key_file: file(str(g.key_file, 'gateway.key_file')) },
    listen: { host: str(listen.host ?? '127.0.0.1', 'listen.host'), port: num(listen.port, 'listen.port', 8790, 1, 65535) },
    registry: { url: registryUrl, timeout_ms: num(reg.timeout_ms, 'registry.timeout_ms', 1000, 100, 30_000), log_head_minutes: num(reg.log_head_minutes, 'registry.log_head_minutes', 10, 1, 1440) },
    operator_keys: operatorKeys,
    env: {
      passphrase: str(env.passphrase ?? 'AVOW_GATEWAY_KEY_PASSPHRASE', 'env.passphrase'),
      salt: str(env.salt ?? 'AVOW_GATEWAY_SALT', 'env.salt'),
      database_url: str(env.database_url ?? 'DATABASE_URL', 'env.database_url'),
    },
    platforms,
    retention_days: { calls: num(ret.calls, 'retention_days.calls', 90, 1, 3650), receipts: num(ret.receipts, 'retention_days.receipts', 365, 1, 36500) },
    agents,
  };
}

export function loadConfig(path: string): GatewayConfig {
  return validateConfig(parse(readFileSync(path, 'utf8')), dirname(resolve(path)));
}

export function isJws(v: string): boolean {
  return /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v.trim());
}
