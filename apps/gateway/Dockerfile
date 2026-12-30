# Avow Gateway. Build from the repository root:  docker build -f apps/gateway/Dockerfile -t avow-gateway .
# Run:  docker run --rm -p 127.0.0.1:8790:8790 -v /etc/avow-gateway:/config:ro \
#         -e AVOW_GATEWAY_KEY_PASSPHRASE -e AVOW_GATEWAY_SALT -e DATABASE_URL avow-gateway
# The config must set listen.host: 0.0.0.0 inside the container; publish the port on a private address only.
FROM node:20-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/sdk/package.json packages/sdk/
COPY apps/gateway/package.json apps/gateway/
RUN npm ci --workspace @avowprotocol/sdk --workspace @avowprotocol/gateway --include-workspace-root=false
COPY packages/sdk packages/sdk
COPY apps/gateway apps/gateway
RUN npm run build -w @avowprotocol/sdk && npm run build -w @avowprotocol/gateway \
 && npm prune --omit=dev --workspace @avowprotocol/sdk --workspace @avowprotocol/gateway

FROM node:20-slim
ENV NODE_ENV=production LOG=on
WORKDIR /app
COPY --from=build /src/node_modules node_modules
COPY --from=build /src/packages/sdk/package.json packages/sdk/package.json
COPY --from=build /src/packages/sdk/dist packages/sdk/dist
COPY --from=build /src/apps/gateway/package.json apps/gateway/package.json
COPY --from=build /src/apps/gateway/dist apps/gateway/dist
COPY --from=build /src/apps/gateway/src/schema.sql apps/gateway/src/schema.sql
USER node
EXPOSE 8790
HEALTHCHECK CMD node -e "fetch('http://127.0.0.1:8790/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "apps/gateway/dist/cli.js", "run", "/config/gateway.yaml"]
