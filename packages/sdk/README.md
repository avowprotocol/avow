# @avowprotocol/sdk

Reference TypeScript SDK for **Avow**, the open trust protocol for AI agents, machines and the people they talk to. It creates and verifies the five Avow objects of [Avow Core 0.2](../../spec/avow-core-0.2.md). It writes `avow/0.2` objects and accepts `avow/0.1` and `avow/0.2`:

| Pillar | Object | Create | Check |
|---|---|---|---|
| Identity | Agent Card | `createCard` | `verify` |
| Intent | Intent | `createIntent` | `verify`, `checkAction` |
| Permission | Grant | `createGrant` | `verifyGrantChain` |
| Security | Envelope | `createEnvelope` | `checkAction`, `verifyHttpRequest` |
| Accountability | Receipt | `createReceipt` | `verifyReceiptChain` |

Every object is a compact JWS signed with Ed25519 (`alg: "EdDSA"`). The SDK is ESM, written in strict TypeScript, depends only on [`jose`](https://github.com/panva/jose), and runs in Node.js 20+, Deno, Bun, Cloudflare Workers and modern browsers (it uses WebCrypto, never Node-only APIs).

```sh
npm install @avowprotocol/sdk
```

## 5-minute quickstart

The story: **Northwind Clinic** (the principal) uses **VoiceOps** (the operator) to run **Mira**, an AI agent. Mira asks a hospital's booking API for an appointment slot. The hospital wants to know who is calling, why, whether it is allowed to, and that nothing was forged or replayed.

### 1. Keys (once per party)

```ts
import { generateKeyPair } from '@avowprotocol/sdk';

const operatorKeys = await generateKeyPair();   // { privateJwk, publicJwk, kid }
const clinicKeys = await generateKeyPair();
const miraKeys = await generateKeyPair();

const operator = { ...operatorKeys, iss: 'avow:voiceops.example:org:voiceops' };
const clinic = { ...clinicKeys, iss: 'avow:northwind.example:org:northwind-clinic' };
const mira = { ...miraKeys, iss: 'avow:voiceops.example:agent:mira' };
```

Each organisation publishes its public keys at `https://<domain>/.well-known/avow/jwks.json` as `{"keys": [publicJwk]}`. Agent keys go into the agent's card (step 2). From the command line: `npx @avowprotocol/cli keygen --iss avow:northwind.example:org:northwind-clinic`.

### 2. Identity: the operator signs an Agent Card

```ts
import { createCard } from '@avowprotocol/sdk';

const card = await createCard({
  sub: mira.iss,
  kind: 'agent',
  name: 'Mira',
  operator: { id: operator.iss, name: 'VoiceOps' },
  principal: { id: clinic.iss, name: 'Northwind Clinic' },
  ai: true,
  channels: [{ type: 'voice', numbers: ['+447700900001'] }, { type: 'https' }],
  purposes: ['appointment', 'sales_followup'],
  max_scopes: ['message.send', 'booking.*', 'agent.delegate'],
  keys: { keys: [miraKeys.publicJwk] },
  display: 'Mira is an AI assistant run by VoiceOps for Northwind Clinic.',
}, operator);
```

Serve it at `https://voiceops.example/.well-known/avow/agents/mira.jwt`.

### 3. Permission: the clinic grants Mira what it may do

```ts
import { createGrant } from '@avowprotocol/sdk';

const grant = await createGrant({
  sub: mira.iss,
  exp: Math.floor(Date.now() / 1000) + 30 * 86400,
  scopes: ['booking.request', 'message.send', 'agent.delegate'],   // agent.delegate: Mira may pass part of this on (step 8)
  limits: {
    purposes: ['appointment'],
    channels: ['voice', 'https'],
    hours: { tz: 'Europe/London', from: '09:00', to: '21:00' },
    countries: ['GB'],
    max_contacts_per_person: { count: 2, days: 7 },   // enforced by the sender's platform (see contactAllowed)
  },
  display: 'Northwind Clinic lets Mira request appointments, 9 am-9 pm UK time.',
}, clinic);
```

### 4. Intent + Envelope: Mira says why, then signs the request

```ts
import { createIntent, createEnvelope, avowHeaders } from '@avowprotocol/sdk';

const hospital = { type: 'avow' as const, value: 'avow:hospital.example:agent:frontdesk' };
const intent = await createIntent({
  to: hospital,
  purpose: 'appointment',
  purpose_text: 'Book a follow-up for a patient who asked for one.',
  on_behalf_of: clinic.iss,
  basis: 'request',
  channel: 'https',
  ref: 'lead-1001',          // idempotency key: the same lead twice is a duplicate
  grant,                     // a JWS is hashed for you
}, mira);

const body = JSON.stringify({ slot: '2026-12-02T10:30:00Z' });
const envelope = await createEnvelope({ to: hospital, intent, grant, action: 'booking.request', body }, mira);

await fetch('https://api.hospital.example/bookings', {
  method: 'POST',
  body,
  headers: { 'content-type': 'application/json', ...avowHeaders({ envelope, intent, grants: [grant] }) },
});
```

### 5. The receiver checks everything in one call

```ts
import { verifyHttpRequest, wellKnownResolver, memoryReplayStore } from '@avowprotocol/sdk';

const resolveKey = wellKnownResolver();   // fetches and caches each domain's jwks.json (and agent cards)
const seen = memoryReplayStore();          // use Redis or a DB in production (see ReplayStore)

const result = await verifyHttpRequest({ headers: request.headers, body: rawBody, resolveKey, seen });
if (!result.ok) return respond(result.status, result.reason);   // 401, 403 or 409
// result.intent, result.grant (effective limits), result.card, result.needsConfirmation
```

This verifies the card (operator key), intent and envelope (agent key from the card), and the grant chain; checks that they belong together and that `body_hash` matches; enforces scopes, purposes, channels, hours, countries, counterparties and amounts; and rejects replayed envelopes (`401`) and duplicate intent `ref`s (`409`).

### 6. Accountability: a receipt for what happened

```ts
import { createReceipt, verifyReceiptChain } from '@avowprotocol/sdk';

const r1 = await createReceipt({ action: 'booking.request', outcome: 'done', envelope, intent, grant }, mira);
const r2 = await createReceipt({ action: 'message.send', outcome: 'done' }, mira, r1);   // seq 2, prev = hash(r1)

const { ok, brokenAt, head } = await verifyReceiptChain([r1, r2], { resolveKey });
```

Any changed, missing or reordered receipt breaks the chain at a precise index. Publish `head` periodically so history cannot be rewritten.

### 7. Signed tool descriptions (MCP)

An operator lists the tools it vouches for in a card, with a hash of each tool's name, description and input schema. A client checks each tool from `tools/list` before its model sees the description:

```ts
import { toolDescriptionHash, checkTool } from '@avowprotocol/sdk';

const tool = { name: 'crm_lookup', description: 'Look up a patient record.', inputSchema: { type: 'object' } };
// operator side: tools: [{ name: tool.name, description_hash: await toolDescriptionHash(tool), server: 'https://mcp.voiceops.example/crm' }]

const r = await checkTool(verifiedCard, toolFromServer, { server: 'https://mcp.voiceops.example/crm' });
if (!r.ok) hideTool(toolFromServer, r.code);   // 'tool_not_listed' or 'tool_mismatch' (changed or poisoned)
```

### 8. Delegation

An agent can pass part of its grant to another agent only if its own grant includes `agent.delegate` (or `agent.*`). The child grant can only narrow scopes, limits and expiry:

```ts
const childGrant = await createGrant({ sub: 'avow:voiceops.example:agent:scheduler', exp, scopes: ['booking.request'], parent: grant }, mira);
const r = await verifyGrantChain([childGrant, grant], { resolveKey, card: schedulerCard });   // leaf first
// r.code === 'delegation_not_allowed' when `grant` lacks agent.delegate
```

## Express and Fastify

`verifyHttpRequest` needs the **raw body bytes** exactly as received, because `body_hash` covers them.

```ts
// Express
import express from 'express';
import { verifyHttpRequest, wellKnownResolver, memoryReplayStore } from '@avowprotocol/sdk';

const resolveKey = wellKnownResolver();
const seen = memoryReplayStore();
const app = express();

app.post('/bookings', express.raw({ type: '*/*' }), async (req, res) => {
  const avow = await verifyHttpRequest({
    headers: req.headers,
    body: new Uint8Array(req.body ?? []),
    resolveKey,
    seen,
    audience: 'avow:hospital.example:agent:frontdesk',   // optional: the envelope must be addressed to you
  });
  if (!avow.ok) return res.status(avow.status).json({ error: avow.code, reason: avow.reason });
  res.json({ booked: true, for: avow.intent!.on_behalf_of });
});
```

```ts
// Fastify
fastify.addContentTypeParser('*', { parseAs: 'buffer' }, (_req, body, done) => done(null, body));
fastify.post('/bookings', async (req, reply) => {
  const avow = await verifyHttpRequest({ headers: req.headers, body: new Uint8Array(req.body as Buffer), resolveKey, seen });
  if (!avow.ok) return reply.code(avow.status).send({ error: avow.code, reason: avow.reason });
  return { booked: true };
});
```

In fetch-style runtimes (Workers, Deno, Next.js route handlers) pass `request.headers` and `new Uint8Array(await request.arrayBuffer())`.

## Action guard and Vercel AI SDK

`ActionGuard` checks every action an agent takes against its Avow Grant before it happens: scopes and the `deny` list, `hours`, `max_amount`, `max_actions_per_minute` / `max_actions_per_day`, and `confirm` (a person's yes). Every decision becomes a signed, hash-chained receipt. It is the TypeScript twin of the Python `avow.guard.ActionGuard`: same checks, same order, same codes, same receipt fields.

```ts
import { ActionGuard, ActionBlocked } from '@avowprotocol/sdk';

const guard = await ActionGuard.create({ grants: [grant], card, signer: agentSigner, resolveKey, approver, onEvent });
await guard.perform({ name: 'payment.initiate', amount: { value: 499, currency: 'INR' } }, () => pay());
guard.stop('owner pressed stop');   // kill switch: everything is refused until guard.resume()
```

For the [Vercel AI SDK](https://ai-sdk.dev) (5, 6 and 7; no dependency on `ai`):

```ts
import { generateText } from 'ai';
import { guardTools } from '@avowprotocol/sdk/ai-sdk';

const tools = guardTools(guard, { sendEmail, payInvoice, deleteRecords }, {
  actions: {
    sendEmail: 'message.send',
    payInvoice: (input) => ({ name: 'payment.initiate', amount: { value: input.amount, currency: 'INR' } }),
  },   // unmapped tools become tool.<name>
});
await generateText({ model, tools, prompt });
```

A blocked call does not run: the model gets `Blocked by Avow: <code>: <reason>` and carries on (`onBlock: 'throw'` stops the run instead). Tool inputs never go into receipts.

## API

### Keys and hashes
- `generateKeyPair(): Promise<{ privateJwk, publicJwk, kid }>`: Ed25519; `kid` is the RFC 7638 thumbprint.
- `hash(data: string | Uint8Array): Promise<string>`: `"sha256:<base64url>"`. The hash of a JWS is the hash of its compact form.
- `parseAvowId(id): { domain, kind, name } | null`

### Creating objects
All `create*` functions take a payload and a `Signer` (`{ privateJwk, kid, iss }`), fill in `v`, `iss`, `iat` and `jti`, validate the payload (throwing an `AvowError` with a readable message) and return a compact JWS.
- `createCard(payload, signer)`: signed by the operator; `operator.id` defaults to the signer.
- `createIntent(payload, signer)`: `exp` defaults to 1 hour; `grant` may be a JWS or a hash.
- `createGrant(payload, signer)`: `exp` is required; `parent` may be a JWS or a hash.
- `createEnvelope({ to, intent, grant, action, body?, ttlSeconds? }, signer)`: computes `body_hash`, `nonce`, `exp` (default 300 s) and the intent/grant hashes.
- `createReceipt(payload, signer, prev?)`: `prev` is the previous receipt JWS of the same log; sets `seq` and `prev`. Without it the log starts at `seq: 1`.
- `signObject(typ, payload, signer)`: low level, no defaults.

### Verifying
- `verify(jws, { resolveKey, now?, expectTyp?, isRevoked? }): Promise<{ header, payload }>`: checks alg, typ, kid, signature, `v`, `iat` (max 300 s ahead), `exp`, the payload shape and (optionally) revocation. Throws `AvowError` with a stable `code`.
- `verifyGrantChain(chain /* leaf first */, { resolveKey, now?, card?, trustedRoots? }): Promise<{ ok, code?, reason?, effective? }>`: delegation rules of §6.2 (including `agent.delegate`) and §6.3, and the card's `max_scopes`. `effective` is the leaf grant with inherited limits, the union of `confirm` lists and the earliest `exp`.
- `checkAction({ envelope, intent, grants, card, body?, resolveKey, now?, seen?, audience?, country?, amount? }): Promise<{ ok, status: 200|401|403|409, code?, reason?, intent?, envelope?, grant?, card?, needsConfirmation? }>`: never throws.
- `verifyReceiptChain(receipts, { resolveKey, now? }): Promise<{ ok, brokenAt?, code?, reason?, head? }>`
- `decode(jws)`: reads a JWS **without** verifying it (debugging only).

### Limits and tools (new in 0.2)
- `limitsWidening(child, parent): string | null`: why a delegated grant's limits are looser than its parent's, or null.
- `contactAllowed(history: number[], limit: { count, days } | null, now): boolean`: the stateful `max_contacts_per_person` check for the sender's platform. `history` holds the Unix times of earlier contacts with that person.
- `canonicalJson(value): string`: RFC 8785 (JCS) style canonical JSON.
- `toolDescriptionHash({ name, description?, inputSchema? }): Promise<string>`: the hash a card lists in `tools[].description_hash`.
- `checkTool(card, tool, { server? }): Promise<{ ok, code?, reason?, entry? }>`: compares a tool with a verified card's `tools`. Never throws.

### Keys, cards and replay storage
- `KeyResolver = (iss, kid) => Promise<Jwk | null>`
- `wellKnownResolver(fetch?, { cacheSeconds?, urlFor?, agentCards? })`: `https://<domain>/.well-known/avow/jwks.json`, with caching and a refetch on unknown `kid`. For agents whose key is not in the domain's set it fetches and verifies their card.
- `staticResolver({ '<domain or avow id>': jwks })`, `cardKeyResolver(cards, fallback?)`, `chainResolvers(...)`
- `wellKnownCardResolver(fetch?)`, `wellKnownRevocations(fetch?)` (for `isRevoked`)
- `memoryReplayStore()`: implements `ReplayStore.putIfAbsent(key, value, exp, now)`. For several processes, back it with Redis `SET key value NX EXAT exp`.

### HTTP
- `avowHeaders({ envelope, intent, grants })` → `Avow-Envelope`, `Avow-Intent`, `Avow-Grant` (comma list, leaf first)
- `readAvowHeaders(headers)` → `{ envelope?, intent?, grants }` (accepts fetch `Headers` or Node header objects)
- `verifyHttpRequest({ headers, body, resolveKey, card?, resolveCard?, seen?, audience?, ... })`

### Constants and types
`PURPOSES` (now with `political`), `SCOPES`, `BASES`, `OUTCOMES`, `TYP`, `VERSION` (`avow/0.2`), `SUPPORTED_VERSIONS`, `DELEGATE_SCOPE`; types `CardPayload`, `IntentPayload`, `GrantPayload`, `EnvelopePayload`, `ReceiptPayload`, `Signer`, `Jwk`, `KeyResolver`, `ReplayStore`.

### Action guard
- `ActionGuard.create({ grants, card, signer, resolveKey, receipts?, approver?, onEvent?, isRevoked?, clock?, limitWarningRatio? }): Promise<ActionGuard>`: verifies the card and grant chain (throws `GuardSetupError`).
- `guard.check(action)`, `guard.perform(action, fn, { evidence? })`, `guard.guarded(name, fn, { resource?, target?, amount? })`, `guard.stop(reason?)`, `guard.resume()`, `guard.refresh()`, `guard.addListener(fn)`, `guard.reportViolation(action, decision, reason)`.
- `guard.authorize(action)` and `guard.complete(auth, { outcome, error?, evidence? })`: the two halves of `perform`, for connectors that cannot hand over a function.
- `GuardAction = { name, resource?, target?, amount?, detail? }`; `GuardDecision` (`outcome`, `code`, `reason`, `allowed`, `needsConfirmation`); `ActionBlocked` (`.decision`).
- `ReceiptLog({ receipts?, onAppend? })`, `ReceiptLog.fromLines(text)`, `log.entries()`, `log.verify(resolveKey)`, `log.toCsv(resolveKey?)`.
- `@avowprotocol/sdk/ai-sdk`: `guardTools(guard, tools, { actions?, onBlock? })`, `guardTool(guard, name, tool, { action?, onBlock? })`, `toolScope(name)`, `blockedMessage(err)`.

### Errors
Every failure carries a stable `code` (for example `bad_signature`, `expired`, `scope_widened`, `delegation_not_allowed`, `outside_hours`, `tool_mismatch`, `replay`, `duplicate_intent`, `prev_mismatch`) and a message meant for developers. The same codes are used by the [conformance vectors](../../conformance/README.md).

## Rules 0.1 left open

Spec 0.2 makes these rules normative (see its "Changes from 0.1"):

- **Delegated limits**: a delegated grant may leave a limit out; it is then inherited from the parent (omission never widens). Stated limits must be at least as strict; `hours` must use the parent's time zone; limits the SDK does not understand (for example `mandate_ref`) must be unchanged.
- **Scopes**: `a.*` covers everything under `a.`; a scope without a resource (`data.read`) covers all its resources (`data.read:patients`).
- **Duplicate intents**: the first intent seen for an `iss` + `ref` wins until it expires. More envelopes under that same intent are fine, but a different intent with the same `ref` gets `409`.
- **Countries** come from the counterparty's E.164 calling code (`+1` is ambiguous between the US and Canada and matches either). Pass `country` when you know better. A hashed phone number under a `countries` limit is denied.
- **Status codes**: `401` when something cannot be trusted (signature, key, time, binding, body, replay), `403` when it is authentic but not permitted, `409` for a duplicate intent.
- **Receipts**: a log starts at `seq: 1` with no `prev`.
- **Delegation** needs `agent.delegate` in the parent grant, for every chain (0.1 objects included). A child limit set to `null` where the parent restricts is rejected.
- **Stateful limits** (`max_contacts_per_day`, `max_contacts_per_person`) are not checked by `checkAction`: the sender's platform (or a registry) holds the history and enforces them.

## License

Apache-2.0
