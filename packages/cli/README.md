# @avowprotocol/cli

Command-line tool for [Avow](../../spec/avow-core-0.2.md): make keys, sign Agent Cards, Intents, Grants, Envelopes and Receipts, and verify them.

```sh
npx @avowprotocol/cli --help

avow keygen --iss avow:clinic.example:org:clinic          # clinic.private.jwk.json + clinic.public.jwk.json
avow grant create --key clinic.private.jwk.json --payload grant.json --out grant.jwt
avow verify grant.jwt --jwks clinic.public.jwk.json      # or no --jwks: fetched from /.well-known/avow/jwks.json
avow grant verify-chain chain.json --card scheduler-card.jwt
avow chain verify receipts.txt --card mira-card.jwt
avow tool hash tool.json                                  # description_hash for a card's tools list
avow tool check tool.json --card crm-tools.jwt --server https://mcp.example/crm
avow hash grant.jwt
```

Exit codes: `0` valid, `1` invalid or failed, `2` usage error. Add `--json` for machine-readable output.

Apache-2.0
