# Voice Passkey Client Examples (Python & TypeScript)

Simple examples demonstrating `VoicePasskeyClient` (`enrol`, `status`, `verify`, `revoke`) and **AP-0004** proof validation in both SDKs.

No server URL is hardcoded. Set `VOICE_PASSKEY_BASE_URL` (and optionally `VOICE_PASSKEY_API_KEY`) to connect to any compatible Voice Passkey service or staging endpoint. If unset, each script runs against a local in-memory mock server on `127.0.0.1`.

## Python

```bash
python examples/voice-passkey-client/demo.py
```

With a staging/custom server:

```bash
VOICE_PASSKEY_BASE_URL="https://your-service.example" VOICE_PASSKEY_API_KEY="..." python examples/voice-passkey-client/demo.py
```

## TypeScript / Node.js

```bash
npm run build --workspace=@avowprotocol/sdk
node examples/voice-passkey-client/demo.mjs
```

With a staging/custom server:

```bash
VOICE_PASSKEY_BASE_URL="https://your-service.example" VOICE_PASSKEY_API_KEY="..." node examples/voice-passkey-client/demo.mjs
```
