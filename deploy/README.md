# Deploying the public Avow platform

One small Ubuntu server (2 vCPU / 4 GB RAM is plenty to start).

1. Install Docker: `curl -fsSL https://get.docker.com | sh`
2. Point DNS: `A avowprotocol.dev → <server IP>` and `A www.avowprotocol.dev → <server IP>`.
3. Clone the repository, then on the server:
   ```sh
   cd avow && npm ci && npm run build
   cd deploy && cp .env.example .env    # fill in AVOW_SALT and POSTGRES_PASSWORD (openssl rand -base64 48)
   node ../packages/cli/dist/bin.js keygen --iss avow:avowprotocol.dev:org:registry   # writes registry.private.jwk.json + registry.public.jwk.json
   mv registry.private.jwk.json registry-key.json && chmod 600 registry-key.json   # keep private, back it up
   docker compose up -d --build
   ```
4. Caddy obtains HTTPS certificates automatically. Check `https://avowprotocol.dev/health`.

Backups: `docker compose exec db pg_dump -U avow avow > avow-$(date +%F).sql` (daily via cron).

## Staging: signing key in Infisical

Staging loads the registry's private Ed25519 JWK from Infisical via the `infisical` CLI instead of storing a key file on disk (production still uses the `registry-key.json` Docker secret in `docker-compose.yml` until migrated).

1. Store the staging private JWK JSON in Infisical under the secret name `REGISTRY_KEY_JWK` (staging environment only; never reuse the production key).
2. Remove any `REGISTRY_KEY_FILE` entry from the staging service environment, then start the registry through the Infisical CLI so `REGISTRY_KEY_JWK` is injected into memory only:
   ```sh
   infisical run --env=staging -- node server/dist/main.mjs
   ```
   With `NODE_ENV=production`, startup fails closed if neither `REGISTRY_KEY_JWK` nor `REGISTRY_KEY_FILE` is provided.
3. Verify before deleting the old key file:
   - Record the current public key `kid`/`x` from `https://<staging-host>/.well-known/avow/jwks.json`.
   - Delete the old `registry-key.json` from the staging server disk.
   - Restart the staging registry service and confirm it starts cleanly and serves the **same** public key at `/.well-known/avow/jwks.json`.

## Key rotation every 90 days and revoked-key publishing

Rotate the registry signing key every 90 days (`REGISTRY_KEY_ROTATION_SECONDS` defaults to `7776000`). Run `scripts/rotate-registry-key.mjs` from a built repository checkout (`npm run build -w @avowprotocol/registry`). Never commit generated key files; store rotated private keys only in Infisical / secret storage and delete local temp copies.

### 1. Graceful 90-day rotation (old signatures keep verifying)

1. Export the current active key temporarily (mode `0600`) plus any existing `REGISTRY_PREVIOUS_JWKS` / `REGISTRY_REVOKED_KEYS`, then run:
   ```sh
   node scripts/rotate-registry-key.mjs \
     --current-key /tmp/current-key.jwk.json \
     --out-dir /tmp/avow-rotated
   ```
   (Pass `--previous-jwks` and `--revoked-keys` if you already have them, and `--rotation-seconds 60` only for a local/staging short-interval test.)
2. Update the environment secrets:
   - **Infisical (staging / migrated production):**
     - `REGISTRY_KEY_JWK` ← contents of `/tmp/avow-rotated/active-key.private.jwk.json`
     - `REGISTRY_PREVIOUS_JWKS` ← contents of `/tmp/avow-rotated/previous-jwks.json`
     - `REGISTRY_REVOKED_KEYS` ← contents of `/tmp/avow-rotated/revoked-keys.json`
     - `REGISTRY_KEY_CREATED_AT` ← `active_key_created_at` from `/tmp/avow-rotated/rotation-meta.json`
   - **Docker Compose (`REGISTRY_KEY_FILE`):** replace `./registry-key.json` (`chmod 600`) with `active-key.private.jwk.json` and put `REGISTRY_PREVIOUS_JWKS`, `REGISTRY_REVOKED_KEYS`, and `REGISTRY_KEY_CREATED_AT` in `deploy/.env`.
3. Restart the registry service and delete `/tmp/current-key.jwk.json` and `/tmp/avow-rotated`.
4. Verify:
   - `GET /health` shows the new `key_rotation.active_kid`, `rotation_due: false`, and updated `next_rotation_at`.
   - `GET /.well-known/avow/jwks.json` includes **both** the new active key and the previous public key (and zero `"d"` fields).
   - A JWS signed before the rotation with the previous key still verifies against `/.well-known/avow/jwks.json`.

### 2. Revoking a retired or compromised key

- **After the overlap window ends**, revoke the retired `kid` (drops it from `previous-jwks.json` and appends it to `revoked-keys.json`):
  ```sh
  node scripts/rotate-registry-key.mjs \
    --current-key /tmp/active-key.jwk.json \
    --previous-jwks /tmp/previous-jwks.json \
    --revoked-keys /tmp/revoked-keys.json \
    --revoke-kid <old-kid> \
    --revoke-reason "retired after 90-day rotation" \
    --out-dir /tmp/avow-revoked
  ```
- **On compromise**, rotate immediately with `--revoke-previous "compromised"` so the old key is excluded from `jwks.json` and listed in `revoked-keys.json` right away.
- Update `REGISTRY_PREVIOUS_JWKS` and `REGISTRY_REVOKED_KEYS` (and `REGISTRY_KEY_JWK` / `REGISTRY_KEY_CREATED_AT` on compromise), restart, and confirm `GET /.well-known/avow/revoked.json` lists the revoked `kid` under `revoked_keys` while keeping `revoked: []` untouched.
