import { readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { isAvowId, isValidScope, parseAvowId, type JwkSet } from '@avowprotocol/sdk';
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
  /** Proxy mode: hex SHA-256 of the agent's own bearer token for /proxy and /mcp. */
  proxy_token_sha256?: string;
  /** Proxy mode: the APIs this agent may call through the gateway. */
  upstreams: UpstreamConfig[];
  /** Proxy mode: the MCP servers (Streamable HTTP) this agent may call through the gateway. */
  mcp_servers: McpServerConfig[];
  /** The path segment that names the agent in /proxy/<slug>/… and /mcp/<slug>/… (default: the name part of its ID). */
  slug: string;
  /** Messaging and email (docs/gateway/messaging-design.md). Absent: the agent sends no messages through the gateway. */
  messages?: MessagesConfig;
}

export const MESSAGE_CHANNELS = ['sms', 'whatsapp', 'email', 'rcs'] as const;
export type MessageChannel = (typeof MESSAGE_CHANNELS)[number];

export interface MessagesConfig {
  /** Channels the gateway lets this agent use (the Grant and Card must allow them too). */
  channels: MessageChannel[];
  /** Line to put in each message, per language. `{url}` becomes the verify link, `{code}` the 6 digits. */
  verify_line: Record<string, string>;
  email: { from_domains: string[]; sign_headers: boolean };
  /** Extra opt-out words per language (English words always count). */
  stop_words: Record<string, string[]>;
}

export interface RouteConfig {
  /** HTTP method, or "*" for any. */
  method: string;
  /** Path pattern below base_url: ":name" and "*" match one segment, "**" the rest. */
  path: string;
  /** The scope exercised, e.g. "payment.initiate" or "data.read:crm". */
  action: string;
  /** Where the amount is in a JSON body (RFC 6901 pointer), checked against limits.max_amount. */
  amount_from?: { pointer: string; currency: string };
}

interface ForwardCommon {
  name: string;
  /** Purpose of the intents signed for this upstream (default: the agent's default_purpose, else the card's first). */
  purpose?: string;
  /** Headers added to every forwarded request: header name → name of the environment variable holding its value. */
  inject_headers: Record<string, string>;
  timeout_ms: number;
  max_body_bytes: number;
  max_response_bytes: number;
  /** Only for local tests: allow an http:// upstream. */
  allow_insecure_http: boolean;
}

export interface UpstreamConfig extends ForwardCommon {
  base_url: string;
  routes: RouteConfig[];
  /** Action for requests no route matches; without it they are denied (no_route). */
  default_action?: string;
}

export interface McpServerConfig extends ForwardCommon {
  url: string;
  /** Tool name → action. Tools not listed become tool.<name>. */
  tools: Record<string, string>;
  /** Remove tools the grant does not allow from tools/list answers (default true). */
  filter_tools: boolean;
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

const VERIFY_LINE_DEFAULT = { en: 'Check this message is genuine: {url}' };
const DOMAIN_NAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function messagesConfig(v: unknown, p: string): MessagesConfig | undefined {
  if (v === undefined || v === null) return undefined;
  const o = obj(v, p);
  const channels = list(o.channels, `${p}.channels`).map((c, i) => {
    if (typeof c !== 'string' || !(MESSAGE_CHANNELS as readonly string[]).includes(c)) fail(`${p}.channels[${i}]`, `must be one of: ${MESSAGE_CHANNELS.join(', ')}`);
    return c as MessageChannel;
  });
  if (!channels.length) fail(`${p}.channels`, 'must list at least one channel');
  if (new Set(channels).size !== channels.length) fail(`${p}.channels`, 'must not repeat a channel');
  const lines = o.verify_line === undefined ? VERIFY_LINE_DEFAULT : obj(o.verify_line, `${p}.verify_line`);
  for (const [lang, t] of Object.entries(lines)) {
    if (typeof t !== 'string' || !(t.includes('{url}') || t.includes('{code}'))) fail(`${p}.verify_line.${lang}`, 'must be text containing {url} or {code}');
    if ((t as string).length > 300) fail(`${p}.verify_line.${lang}`, 'is too long (300 characters at most)');
  }
  const e = obj(o.email ?? {}, `${p}.email`);
  const fromDomains = list(e.from_domains, `${p}.email.from_domains`).map((d, i) => {
    const s = str(d, `${p}.email.from_domains[${i}]`).toLowerCase();
    if (!DOMAIN_NAME.test(s)) fail(`${p}.email.from_domains[${i}]`, 'must be a domain name such as clinic.example');
    return s;
  });
  if (channels.includes('email') && !fromDomains.length) fail(`${p}.email.from_domains`, 'must list the sender domains when the email channel is on');
  const stop: Record<string, string[]> = {};
  for (const [lang, words] of Object.entries(obj(o.stop_words ?? {}, `${p}.stop_words`))) {
    stop[lang] = list(words, `${p}.stop_words.${lang}`).map((w, i) => str(w, `${p}.stop_words.${lang}[${i}]`).slice(0, 40));
  }
  return { channels, verify_line: lines as Record<string, string>, email: { from_domains: fromDomains, sign_headers: bool(e.sign_headers, `${p}.email.sign_headers`, true) }, stop_words: stop };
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
  const platformsRaw = r.platforms ?? [];
  if (!Array.isArray(platformsRaw)) fail('platforms', 'must be a list');
  const platforms = (platformsRaw as unknown[]).map((p, i) => {
    const o = obj(p, `platforms[${i}]`);
    return { name: str(o.name, `platforms[${i}].name`), token_sha256: sha256Hex(o.token_sha256, `platforms[${i}].token_sha256`) };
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
      ...(o.proxy_token_sha256 !== undefined ? { proxy_token_sha256: sha256Hex(o.proxy_token_sha256, `${p}.proxy_token_sha256`) } : {}),
      upstreams: list(o.upstreams, `${p}.upstreams`).map((u, j) => upstream(u, `${p}.upstreams[${j}]`)),
      mcp_servers: list(o.mcp_servers, `${p}.mcp_servers`).map((m, j) => mcpServer(m, `${p}.mcp_servers[${j}]`)),
      slug: slugOf(o.slug, id, `${p}.slug`),
      ...(o.messages !== undefined && o.messages !== null ? { messages: messagesConfig(o.messages, `${p}.messages`)! } : {}),
    };
  });
  const slugs = new Set<string>();
  for (const [i, a] of agents.entries()) {
    if (slugs.has(a.slug)) fail(`agents[${i}].slug`, `"${a.slug}" is used by two agents; set a different slug`);
    slugs.add(a.slug);
    const names = [...a.upstreams.map((u) => u.name), ...a.mcp_servers.map((m) => m.name)];
    if (new Set(a.upstreams.map((u) => u.name)).size !== a.upstreams.length) fail(`agents[${i}].upstreams`, 'names must be unique');
    if (new Set(a.mcp_servers.map((m) => m.name)).size !== a.mcp_servers.length) fail(`agents[${i}].mcp_servers`, 'names must be unique');
    if ((a.upstreams.length || a.mcp_servers.length) && !a.proxy_token_sha256) fail(`agents[${i}].proxy_token_sha256`, `is required when the agent has upstreams or mcp_servers (${names.join(', ')})`);
  }
  if (!platforms.length && !agents.some((a) => a.proxy_token_sha256)) fail('platforms', 'must list at least one platform with token_sha256 (or give agents a proxy_token_sha256 for proxy mode)');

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

function sha256Hex(v: unknown, path: string): string {
  if (typeof v === 'number') fail(path, 'must be in quotes (YAML read it as a number)');
  const h = str(v, path).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) fail(path, 'must be 64 hex characters (sha256 of the token, not the token)');
  return h;
}

const list = (v: unknown, path: string): unknown[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v : fail(path, 'must be a list'));
const NAME = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Headers the gateway sets or removes itself; config may not inject them. */
const RESERVED_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'avow-envelope', 'avow-intent', 'avow-grant', 'avow-receipt']);

function slugOf(v: unknown, id: string, path: string): string {
  const s = v === undefined || v === null ? parseAvowId(id)!.name : str(v, path);
  if (!NAME.test(s)) fail(path, 'must be lower-case letters, digits, "-" or "_" (it is used in URLs)');
  return s;
}

function action(v: unknown, path: string): string {
  const a = str(v, path);
  if (!isValidScope(a) || a.includes('*')) fail(path, 'must be one scope such as "payment.initiate" or "data.read:crm"');
  return a;
}

function forwardCommon(o: Record<string, unknown>, p: string, url: string): ForwardCommon {
  const name = str(o.name, `${p}.name`);
  if (!NAME.test(name)) fail(`${p}.name`, 'must be lower-case letters, digits, "-" or "_" (it is used in URLs)');
  const insecure = bool(o.allow_insecure_http, `${p}.allow_insecure_http`, false);
  let u: URL;
  try { u = new URL(url); } catch { return fail(`${p}`, 'has an invalid URL'); }
  if (u.protocol !== 'https:' && !(insecure && u.protocol === 'http:')) fail(p, 'URL must start with https://');
  if (u.username || u.password) fail(p, 'URL must not contain a user name or password (use inject_headers)');
  if (u.search || u.hash) fail(p, 'URL must not contain a query or fragment');
  const inject: Record<string, string> = {};
  for (const [h, env] of Object.entries(obj(o.inject_headers ?? {}, `${p}.inject_headers`))) {
    if (!HEADER_NAME.test(h) || RESERVED_HEADERS.has(h.toLowerCase())) fail(`${p}.inject_headers.${h}`, 'is not a header the gateway may set');
    if (typeof env !== 'string' || !ENV_NAME.test(env)) fail(`${p}.inject_headers.${h}`, 'must name an environment variable (the value itself never goes in this file)');
    inject[h] = env as string;
  }
  const purpose = optStr(o.purpose, `${p}.purpose`);
  return {
    name, ...(purpose ? { purpose } : {}), inject_headers: inject,
    timeout_ms: num(o.timeout_ms, `${p}.timeout_ms`, 30_000, 100, 300_000),
    max_body_bytes: num(o.max_body_bytes, `${p}.max_body_bytes`, 1024 * 1024, 1, 50 * 1024 * 1024),
    max_response_bytes: num(o.max_response_bytes, `${p}.max_response_bytes`, 10 * 1024 * 1024, 1, 500 * 1024 * 1024),
    allow_insecure_http: insecure,
  };
}

function upstream(v: unknown, p: string): UpstreamConfig {
  const o = obj(v, p);
  const base = str(o.base_url, `${p}.base_url`).replace(/\/+$/, '');
  const common = forwardCommon(o, p, base);
  const routes = list(o.routes, `${p}.routes`).map((rv, k): RouteConfig => {
    const rp = `${p}.routes[${k}]`;
    const r = obj(rv, rp);
    const method = str(r.method ?? '*', `${rp}.method`).toUpperCase();
    if (method !== '*' && !/^[A-Z]+$/.test(method)) fail(`${rp}.method`, 'must be an HTTP method or "*"');
    const path = str(r.path, `${rp}.path`);
    if (!path.startsWith('/') || path.includes('..') || /[?#\\]/.test(path)) fail(`${rp}.path`, 'must start with "/" and contain no "..", "?", "#" or "\\"');
    const route: RouteConfig = { method, path, action: action(r.action, `${rp}.action`) };
    if (r.amount_from !== undefined) {
      const a = obj(r.amount_from, `${rp}.amount_from`);
      const pointer = str(a.pointer, `${rp}.amount_from.pointer`);
      if (!pointer.startsWith('/')) fail(`${rp}.amount_from.pointer`, 'must be a JSON pointer such as "/amount"');
      const currency = str(a.currency, `${rp}.amount_from.currency`);
      if (!/^[A-Z]{3}$/.test(currency)) fail(`${rp}.amount_from.currency`, 'must be a 3-letter currency code');
      route.amount_from = { pointer, currency };
    }
    return route;
  });
  const def = o.default_action === undefined ? undefined : action(o.default_action, `${p}.default_action`);
  if (!routes.length && !def) fail(p, 'needs routes or a default_action');
  return { ...common, base_url: base, routes, ...(def ? { default_action: def } : {}) };
}

function mcpServer(v: unknown, p: string): McpServerConfig {
  const o = obj(v, p);
  const url = str(o.url, `${p}.url`);
  const common = forwardCommon(o, p, url);
  const tools: Record<string, string> = {};
  for (const [t, a] of Object.entries(obj(o.tools ?? {}, `${p}.tools`))) tools[t] = action(a, `${p}.tools.${t}`);
  return { ...common, url, tools, filter_tools: bool(o.filter_tools, `${p}.filter_tools`, true) };
}

export function loadConfig(path: string): GatewayConfig {
  return validateConfig(parse(readFileSync(path, 'utf8')), dirname(resolve(path)));
}

export function isJws(v: string): boolean {
  return /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v.trim());
}
