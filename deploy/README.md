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
