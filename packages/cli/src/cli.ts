import { chmod, mkdir, writeFile, access } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  AvowError,
  checkTool,
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  createReceipt,
  decode,
  generateKeyPair,
  hash,
  isAvowError,
  parseAvowId,
  toolDescriptionHash,
  verify,
  verifyGrantChain,
  verifyReceiptChain,
  type EnvelopeInput,
  type Signer,
  type ToolDescription,
} from '@avowprotocol/sdk';
import { kindOf, row, safeDecode, summary, when } from './format.js';
import { UsageError, loadResolver, loadSigner, readBytes, readJson, readJws, readJwsList, readStdin, type Io } from './io.js';

const HELP = `avow - create and verify Avow trust objects (Avow Core 0.2)

Usage:
  avow keygen --iss <avow id> [--out <dir>] [--force]
  avow card create     --key <private.jwk.json> --payload <json file> [--out <file>]
  avow intent create   --key <private.jwk.json> --payload <json file> [--out <file>]
  avow grant create    --key <private.jwk.json> --payload <json file> [--out <file>]
  avow receipt create  --key <private.jwk.json> --payload <json file> [--prev <receipt file>] [--out <file>]
  avow envelope create --key <private.jwk.json> --payload <json file> [--body <file>] [--out <file>]
  avow verify <jws | file | -> [--jwks <file|url>] [--card <file>] [--typ <typ>]
  avow chain verify <receipts file> [--jwks <file|url>] [--card <file>]
  avow grant verify-chain <grants file> [--jwks <file|url>] [--card <file>]
  avow tool hash <tool json file | ->
  avow tool check <tool json file | -> --card <file> [--server <url or id>] [--jwks <file|url>]
  avow hash <file | ->
  avow decode <jws | file | ->

Options:
  --iss <id>     signer Avow ID (keygen; overrides the "iss" stored in the key file)
  --jwks <src>   public keys to trust (JWK set or JWK, file or URL; repeatable).
                 Without it, keys come from https://<domain>/.well-known/avow/jwks.json
  --card <file>  an Agent Card whose keys verify agent-signed objects (repeatable)
  --server <s>   tool check: the MCP server URL or Avow ID the tool came from
  --now <unix>   verify as of this time
  --json         machine-readable output
  -h, --help     show this help

Payload files are JSON. v, iss, iat and jti are filled in for you.
A tool file is one MCP tool: {"name", "description", "inputSchema"}.
Lists of JWSs are a JSON array or one JWS per line, leaf/oldest first.
Docs: https://avowprotocol.dev`;

export function defaultIo(): Io {
  return {
    stdout: (t) => process.stdout.write(t + '\n'),
    stderr: (t) => process.stderr.write(t + '\n'),
    readStdin,
    fetch: globalThis.fetch,
    cwd: process.cwd(),
  };
}

type Values = {
  iss?: string; out?: string; force?: boolean; key?: string; payload?: string; prev?: string; body?: string;
  jwks?: string[]; card?: string[]; typ?: string; now?: string; json?: boolean; help?: boolean; server?: string;
};

/** Runs the CLI and returns the exit code: 0 ok, 1 invalid/failed, 2 usage error. */
export async function run(argv: string[], io: Io = defaultIo()): Promise<number> {
  let values: Values;
  let positionals: string[];
  try {
    ({ values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        iss: { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' }, key: { type: 'string' },
        payload: { type: 'string' }, prev: { type: 'string' }, body: { type: 'string' },
        jwks: { type: 'string', multiple: true }, card: { type: 'string', multiple: true },
        typ: { type: 'string' }, now: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
        server: { type: 'string' },
      },
    }) as { values: Values; positionals: string[] });
  } catch (err) {
    io.stderr(`Error: ${(err as Error).message}\nRun "avow --help" for usage.`);
    return 2;
  }
  if (values.help || positionals.length === 0) {
    io.stdout(HELP);
    return positionals.length === 0 && !values.help ? 2 : 0;
  }

  const now = values.now !== undefined ? Number(values.now) : undefined;
  if (now !== undefined && !Number.isInteger(now)) {
    io.stderr('Error: --now must be a Unix time in seconds');
    return 2;
  }
  const ctx: Ctx = { io, values, now };
  const [cmd, sub, ...rest] = positionals;
  try {
    switch (cmd) {
      case 'keygen': return await keygen(ctx);
      case 'card': case 'intent': case 'receipt': case 'envelope':
        if (sub !== 'create') throw new UsageError(`unknown command "${cmd} ${sub ?? ''}". Did you mean "avow ${cmd} create"?`);
        return await create(ctx, cmd);
      case 'grant':
        if (sub === 'create') return await create(ctx, 'grant');
        if (sub === 'verify-chain') return await grantChain(ctx, rest[0]);
        throw new UsageError('use "avow grant create" or "avow grant verify-chain <file>"');
      case 'verify': return await verifyCmd(ctx, sub);
      case 'chain':
        if (sub !== 'verify') throw new UsageError('use "avow chain verify <receipts file>"');
        return await receiptChain(ctx, rest[0]);
      case 'tool':
        if (sub === 'hash') return await toolHash(ctx, rest[0]);
        if (sub === 'check') return await toolCheck(ctx, rest[0]);
        throw new UsageError('use "avow tool hash <file>" or "avow tool check <file> --card <card>"');
      case 'hash': return await hashCmd(ctx, sub);
      case 'decode': return await decodeCmd(ctx, sub);
      default: throw new UsageError(`unknown command "${cmd}"`);
    }
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr(`Error: ${err.message}\nRun "avow --help" for usage.`);
      return 2;
    }
    if (isAvowError(err)) {
      io.stderr(`Error: ${err.message} [${err.code}]`);
      return 1;
    }
    io.stderr(`Error: ${(err as Error).message}`);
    return 1;
  }
}

interface Ctx { io: Io; values: Values; now: number | undefined }

const nowOf = (ctx: Ctx) => ctx.now ?? Math.floor(Date.now() / 1000);
const required = (value: string | undefined, flag: string): string => {
  if (!value) throw new UsageError(`${flag} is required`);
  return value;
};

async function keygen({ io, values }: Ctx): Promise<number> {
  const iss = required(values.iss, '--iss');
  const id = parseAvowId(iss);
  if (!id) throw new UsageError(`"${iss}" is not an Avow ID. Expected avow:<domain>:<kind>:<name>, e.g. avow:example.com:org:example`);
  const dir = resolve(io.cwd, values.out ?? '.');
  const base = `${id.name}`;
  const privatePath = join(dir, `${base}.private.jwk.json`);
  const publicPath = join(dir, `${base}.public.jwk.json`);
  if (!values.force) {
    for (const p of [privatePath, publicPath]) {
      if (await access(p).then(() => true, () => false)) throw new UsageError(`${p} already exists (use --force to overwrite)`);
    }
  }
  const { privateJwk, publicJwk, kid } = await generateKeyPair();
  await mkdir(dir, { recursive: true });
  await writeFile(privatePath, JSON.stringify({ ...privateJwk, iss }, null, 2) + '\n', { mode: 0o600 });
  await chmod(privatePath, 0o600);
  await writeFile(publicPath, JSON.stringify(publicJwk, null, 2) + '\n');
  if (values.json) {
    io.stdout(JSON.stringify({ iss, kid, private: privatePath, public: publicPath }));
    return 0;
  }
  io.stdout(`Created an Ed25519 key for ${iss}
  kid      ${kid}
  private  ${privatePath}   (keep secret; mode 600)
  public   ${publicPath}

Publish the public key in your JWK set at
  https://${id.domain}/.well-known/avow/jwks.json
as {"keys": [ <contents of ${base}.public.jwk.json> ]}${id.kind === 'agent' || id.kind === 'machine' ? `
or list it under "keys" in the Agent Card for ${iss}.` : ''}`);
  return 0;
}

async function create(ctx: Ctx, type: 'card' | 'intent' | 'grant' | 'receipt' | 'envelope'): Promise<number> {
  const { io, values } = ctx;
  const signer: Signer = await loadSigner(io, required(values.key, '--key'), values.iss);
  const payload = await readJson<Record<string, unknown>>(io, required(values.payload, '--payload'));
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) throw new UsageError('the payload must be a JSON object');
  let jws: string;
  switch (type) {
    case 'card': jws = await createCard(payload as never, signer); break;
    case 'intent': jws = await createIntent(payload as never, signer); break;
    case 'grant': jws = await createGrant(payload as never, signer); break;
    case 'receipt': jws = await createReceipt(payload as never, signer, values.prev ? await readJws(io, values.prev) : undefined); break;
    case 'envelope': {
      const body = values.body ? await readBytes(io, values.body) : undefined;
      jws = await createEnvelope({ ...(payload as unknown as EnvelopeInput), ...(body ? { body } : {}) }, signer);
      break;
    }
  }
  if (values.out) {
    await writeFile(resolve(io.cwd, values.out), jws + '\n');
    io.stderr(`Signed ${kindOf(decode(jws).header.typ)} written to ${values.out} (hash ${await hash(jws)})`);
  } else {
    io.stdout(jws);
  }
  return 0;
}

async function verifyCmd(ctx: Ctx, arg: string | undefined): Promise<number> {
  const { io, values } = ctx;
  const jws = await readJws(io, required(arg, 'a JWS, file or "-"'));
  const now = nowOf(ctx);
  const { resolveKey } = await loadResolver(io, values.jwks, values.card, ctx.now);
  try {
    const { header, payload } = await verify(jws, { resolveKey, now, ...(values.typ ? { expectTyp: values.typ } : {}) });
    if (values.json) {
      io.stdout(JSON.stringify({ valid: true, hash: await hash(jws), header, payload }));
    } else {
      io.stdout([`VALID ${kindOf(header.typ)}`, ...summary(header, payload as never, now), row('hash', await hash(jws))].join('\n'));
    }
    return 0;
  } catch (err) {
    const e = isAvowError(err) ? err : new AvowError('malformed', (err as Error).message);
    const decoded = safeDecode(jws);
    if (values.json) {
      io.stdout(JSON.stringify({ valid: false, error: e.code, reason: e.message }));
    } else {
      io.stdout(`INVALID ${decoded ? kindOf(decoded.header.typ) : 'object'}\n  reason     ${e.message}\n  code       ${e.code}`);
    }
    return 1;
  }
}

async function grantChain(ctx: Ctx, file: string | undefined): Promise<number> {
  const { io, values } = ctx;
  const chain = await readJwsList(io, required(file, 'a grants file'));
  const { resolveKey, cards } = await loadResolver(io, values.jwks, values.card, ctx.now);
  const leafSub = safeDecode(chain[0] ?? '')?.payload as { sub?: string } | undefined;
  const card = cards.find((c) => c.sub === leafSub?.sub);
  const r = await verifyGrantChain(chain, { resolveKey, now: nowOf(ctx), ...(card ? { card } : {}) });
  if (values.json) {
    io.stdout(JSON.stringify({ ok: r.ok, error: r.code, reason: r.reason, effective: r.effective }));
    return r.ok ? 0 : 1;
  }
  if (!r.ok) {
    io.stdout(`INVALID grant chain (${chain.length} grant${chain.length === 1 ? '' : 's'})\n  reason     ${r.reason}\n  code       ${r.code}`);
    return 1;
  }
  const e = r.effective!;
  const lines = [
    `VALID grant chain (${chain.length} grant${chain.length === 1 ? '' : 's'}, leaf first)`,
    ...r.grants!.map((g, i) => row(i === 0 ? 'leaf' : `parent ${i}`, `${g.iss} -> ${g.sub}`)),
    row('scopes', e.scopes),
    row('limits', e.limits),
    row('expires', when(e.exp, nowOf(ctx))),
  ];
  if (!card) lines.push('  note       no --card for the leaf subject: principal/operator and max_scopes were not checked');
  io.stdout(lines.join('\n'));
  return 0;
}

async function receiptChain(ctx: Ctx, file: string | undefined): Promise<number> {
  const { io, values } = ctx;
  const receipts = await readJwsList(io, required(file, 'a receipts file'));
  const { resolveKey } = await loadResolver(io, values.jwks, values.card, ctx.now);
  const r = await verifyReceiptChain(receipts, { resolveKey, ...(ctx.now !== undefined ? { now: ctx.now } : {}) });
  if (values.json) {
    io.stdout(JSON.stringify({ ok: r.ok, brokenAt: r.brokenAt, error: r.code, reason: r.reason, head: r.head }));
    return r.ok ? 0 : 1;
  }
  if (!r.ok) {
    io.stdout(`BROKEN receipt chain at receipt #${r.brokenAt} (0-based)\n  reason     ${r.reason}\n  code       ${r.code}`);
    return 1;
  }
  const first = safeDecode(receipts[0]!)?.payload as { log?: string; seq?: number } | undefined;
  const last = safeDecode(receipts[receipts.length - 1]!)?.payload as { seq?: number } | undefined;
  io.stdout([
    `VALID receipt chain (${receipts.length} receipt${receipts.length === 1 ? '' : 's'})`,
    row('log', first?.log),
    row('seq', `${first?.seq} to ${last?.seq}`),
    row('head', r.head),
  ].join('\n'));
  return 0;
}

async function readTool(ctx: Ctx, file: string | undefined): Promise<ToolDescription> {
  const tool = await readJson<ToolDescription>(ctx.io, required(file, 'a tool JSON file or "-"'));
  if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string') throw new UsageError('a tool file is a JSON object with "name", "description" and "inputSchema"');
  return tool;
}

async function toolHash(ctx: Ctx, file: string | undefined): Promise<number> {
  const tool = await readTool(ctx, file);
  const h = await toolDescriptionHash(tool);
  ctx.io.stdout(ctx.values.json ? JSON.stringify({ name: tool.name, description_hash: h }) : h);
  return 0;
}

async function toolCheck(ctx: Ctx, file: string | undefined): Promise<number> {
  const { io, values } = ctx;
  const tool = await readTool(ctx, file);
  if (!values.card?.length) throw new UsageError('--card is required: the Agent Card that signs the tool descriptions');
  // loadResolver verifies every --card with its operator's keys.
  const { cards } = await loadResolver(io, values.jwks, values.card, ctx.now);
  let result = { ok: false, code: 'tool_not_listed', reason: 'no card lists this tool' } as Awaited<ReturnType<typeof checkTool>>;
  for (const card of cards) {
    result = await checkTool(card, tool, values.server ? { server: values.server } : {});
    if (result.ok) break;
  }
  if (values.json) {
    io.stdout(JSON.stringify({ ok: result.ok, error: result.code, reason: result.reason }));
  } else if (result.ok) {
    io.stdout(`VALID tool ${tool.name}\n${row('hash', result.entry?.description_hash)}${result.entry?.server ? `\n${row('server', result.entry.server)}` : ''}`);
  } else {
    io.stdout(`INVALID tool ${tool.name}\n  reason     ${result.reason}\n  code       ${result.code}`);
  }
  return result.ok ? 0 : 1;
}

async function hashCmd(ctx: Ctx, arg: string | undefined): Promise<number> {
  const path = required(arg, 'a file or "-"');
  // A JWS is hashed as its compact serialization, so trim the trailing newline files usually have.
  const bytes = await readBytes(ctx.io, path);
  const text = new TextDecoder().decode(bytes);
  const isJws = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\s*$/.test(text);
  ctx.io.stdout(await hash(isJws ? text.trim() : bytes));
  return 0;
}

async function decodeCmd(ctx: Ctx, arg: string | undefined): Promise<number> {
  const jws = await readJws(ctx.io, required(arg, 'a JWS, file or "-"'));
  const { header, payload } = decode(jws);
  if (!ctx.values.json) ctx.io.stderr('Decoded WITHOUT verifying the signature. Use "avow verify" before trusting it.');
  ctx.io.stdout(JSON.stringify({ header, payload }, null, 2));
  return 0;
}

