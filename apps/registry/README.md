# Avow registry

The open-source registry and verify service for [Avow](../../README.md). Anyone can run one, and avowprotocol.dev runs the public instance. Design and API: [DESIGN.md](DESIGN.md).

```sh
npm install && npm run build          # from the repository root
PORT=8787 node apps/registry/dist/main.js   # in-memory store; set DATABASE_URL for Postgres
npm test -w @avowprotocol/registry
```

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres URL; tables are created on start. Without it, an in-memory store is used. |
| `PUBLIC_URL` | Base URL of the verify page, used in verify links |
| `AVOW_SALT` | Secret (32+ characters) used to hash phone numbers and IPs. **Required in production.** |
| `CORS_ORIGINS` | Comma-separated origins allowed to call the API from browsers |
| `REGISTRY_KEY_FILE` | The registry's private JWK (for level attestations); generated per start if absent |

Production: see [`deploy/`](../../deploy).
