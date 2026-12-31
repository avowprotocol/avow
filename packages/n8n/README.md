# n8n-nodes-avow

n8n community node for the [Avow](https://avowprotocol.dev) trust protocol.

Let n8n workflows verify AI agent calls, look up 6-digit verify codes, search registered agents, sign Avow objects (`Card`, `Intent`, `Grant`, `Envelope`, `Receipt`), and check MCP tool descriptions.

## Installation (n8n Community Nodes)

1. In n8n, open **Settings → Community Nodes**.
2. Click **Install**.
3. Enter `n8n-nodes-avow` and confirm.

## Credentials (`Avow API`)

* **Registry URL:** Base URL of the Avow registry (defaults to `https://avowprotocol.dev`).
* **Signer Avow ID, Key ID (`kid`), Private Ed25519 JWK:** Optional—only needed when signing objects (`Intent`, `Card`, `Grant`, `Envelope`, `Receipt`). Read-only verification and code lookups work without keys.

## Supported Operations

* **Verify Code → Lookup 6-Digit Code:** Check a 6-digit Avow code from an AI call or message.
* **Agent → Search Agents / Get Agent Card:** Search registered agents by domain or E.164 phone number, or fetch a card by Avow ID.
* **Intent → Create & Get 6-Digit Code / Sign Intent Only:** Sign an Intent and register it with the registry to receive `{ code, spoken, verify_url }` before placing an outbound call or message.
* **Object (JWS) → Verify / Check Action / Decode / Sign:** Verify any Avow JWS, run `checkAction`, decode tokens, or sign Cards, Grants, Envelopes, and Receipts.
* **MCP Tool → Check MCP Tool / Hash MCP Tool:** Verify an MCP tool description against an Agent Card or compute its `toolDescriptionHash`.

## Publishing to npm (n8n Community Nodes)

```bash
npm run build -w n8n-nodes-avow
npm test -w n8n-nodes-avow
cd packages/n8n
npm publish --access public
```
