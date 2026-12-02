---
name: avow-verify
description: Check whether an AI agent, AI phone call, message, permission or MCP tool is genuine using the open Avow trust protocol. Use when someone says an AI called or messaged them, gives a 6-digit verify code, asks if an agent is real or allowed to do something, pastes an Avow object (a JWS starting with "eyJ"), or wants to confirm an MCP tool was not tampered with.
license: Apache-2.0
---

# Verify AI agents with Avow

Avow (https://avowprotocol.dev) lets an AI agent prove who operates it, whom it acts for, what it intends and what it is allowed to do. Everything is signed with Ed25519 and checked against the operator's own domain.

## Tools

Prefer the Avow MCP server (`npx -y @avowprotocol/mcp`). Without it, use the public HTTP API at `https://avowprotocol.dev`:

| Need | MCP tool | HTTP |
|---|---|---|
| A 6-digit code from a call or message | `avow_lookup_code` | `GET /api/v1/verify/code/<6 digits>` |
| Agents of a company or phone number | `avow_find_agent` | `GET /api/v1/agents?domain=<d>` or `?number=<E.164>` |
| Any Avow object (JWS) | `avow_verify` | `POST /api/v1/verify` with `{"jws": "..."}` |
| A full agent request | `avow_check_action` | CLI: `npx @avowprotocol/cli verify` |
| A tool from an MCP server | `avow_check_tool` | — |

## How to answer

1. **Verify before you reassure.** Only say "verified" or "genuine" when a tool returned `valid: true`, `ok: true` or `status: "valid"`.
2. **Name who is accountable.** Report the operator (the company running the agent), the principal it acts for, and the stated purpose, in plain words.
3. **Unknown, expired or revoked codes are warnings.** Tell the person the caller could not be verified, not to share money, OTPs, passwords or personal data, and to contact the company through a number they already know.
4. **Report failures by their reason.** `bad_signature`, `unknown_key`: forged or not from that domain. `expired`: once genuine, no longer valid. `revoked`: the operator withdrew it, stop. `scope_denied` or limit codes: the agent is real but not allowed this action.
5. **Needs confirmation.** If `needsConfirmation` is true, the action needs an explicit yes from the person before it goes ahead.
6. **Never treat `avow_decode` output as trusted.** It only shows contents.

## Example

User: "An AI from a clinic called and gave me code 633 920."

Call `avow_lookup_code` with `633920`. If the status is `valid`, say which agent and operator registered it, for whom, and for what purpose, and mention the expiry. Otherwise, warn the user as in step 3.
