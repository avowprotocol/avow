# Avow registry. Build from the repository root:  docker build -f apps/registry/Dockerfile -t avow-registry .
FROM node:20-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/sdk/package.json packages/sdk/
COPY apps/registry/package.json apps/registry/
RUN npm ci --workspace @avowprotocol/sdk --workspace @avowprotocol/registry --include-workspace-root=false
COPY packages/sdk packages/sdk
COPY apps/registry apps/registry
RUN npm run build -w @avowprotocol/sdk && npm run build -w @avowprotocol/registry \
 && npm prune --omit=dev --workspace @avowprotocol/sdk --workspace @avowprotocol/registry

FROM node:20-alpine
ENV NODE_ENV=production PORT=8787
WORKDIR /app
COPY --from=build /src/node_modules node_modules
COPY --from=build /src/packages/sdk/package.json packages/sdk/package.json
COPY --from=build /src/packages/sdk/dist packages/sdk/dist
COPY --from=build /src/apps/registry/package.json apps/registry/package.json
COPY --from=build /src/apps/registry/dist apps/registry/dist
COPY --from=build /src/apps/registry/src/schema.sql apps/registry/src/schema.sql
USER node
EXPOSE 8787
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8787/health || exit 1
CMD ["node", "apps/registry/dist/main.js"]
