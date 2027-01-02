# TEST ONLY keys

**These private keys are public. Never use them for anything real.**

They sign the conformance vectors in `../vectors/`. Each `*.private.jwk.json` has a `_comment` member saying so; ignore that member when importing the key.

| Key | Signs as | Public key published in |
|---|---|---|
| `operator` | `avow:voiceops.example:org:voiceops` | `jwks/voiceops.example.json` |
| `principal` | `avow:northwind.example:org:northwind-clinic` | `jwks/northwind.example.json` |
| `rogue` | `avow:rogue.example:org:rogue` | `jwks/rogue.example.json` |
| `mira` | `avow:voiceops.example:agent:mira` | Mira's Agent Card only |
| `scheduler` | `avow:voiceops.example:agent:scheduler` | Scheduler's Agent Card only |
| `attacker` | (claims to be Mira) | nowhere |
| `gateway` | `avow:voiceops.example:machine:voice-gateway` | the gateway's Agent Card only (AP-0002 vectors) |

`jwks/<domain>.json` is exactly what `https://<domain>/.well-known/avow/jwks.json` would serve.
