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
