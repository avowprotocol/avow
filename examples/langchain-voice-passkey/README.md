# Avow + LangChain: Verify Agents & Require a Voice Passkey

Example notebook demonstrating the Avow LangChain plugin (`avow.integrations.langchain`) aligned with **AP-0004**:

- **Verify peer agents** (`verify_agent_tool`) before trusting an incoming request (Card, Intent, Envelope, Grant chain, replay protection).
- **Require a Voice Passkey** on sensitive LangChain tools (`VoicePasskeyRequirement`, `VoicePasskeyProof`, `guard_tools`) — checks `amr` (`voice`, `passcode`, `otp`), recomputed assurance (`low` / `medium` / `high`), freshness (`max_age_seconds`), and single-use `auth_ref` replay protection.
- **Verify signed receipts** — every allowed and blocked call records non-secret evidence (`amr`, `assurance`, `auth_ref`, `auth_at`) in a hash-chained Ed25519 receipt log.

## Run locally

No OpenAI API key and no staging server are required.

```bash
pip install -e "./packages/python[langchain]" jupyter
jupyter notebook examples/langchain-voice-passkey/demo.ipynb
```

## Production note

This notebook uses a **mock** Voice Passkey proof provider (`current["proof"]`) for local testing. In production, supply `get_passkey_proof` from your verified Voice Passkey service so proofs are bound to the live call, never store raw PINs/OTPs/audio, and capture DTMF keypad digits outside the LLM and call transcripts.
