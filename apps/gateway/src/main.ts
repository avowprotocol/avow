import { chainResolvers, staticResolver, wellKnownResolver, wellKnownRevocations, type KeyResolver } from '@avowprotocol/sdk';
import { loadAgent, textSource } from './agents.js';
import { buildGateway, type Gateway } from './app.js';
import { loadConfig, type GatewayConfig } from './config.js';
import { loadKey } from './keystore.js';
import { registryClient } from './registry-client.js';
import { memoryStore, type Store } from './store.js';

/** Starts a gateway from gateway.yaml. Secrets come from the environment variables the config names. */
export async function startGateway(configPath: string, env: NodeJS.ProcessEnv = process.env): Promise<{ app: Gateway; config: GatewayConfig }> {
  const config = loadConfig(configPath);
  const passphrase = env[config.env.passphrase] ?? '';
  const salt = env[config.env.salt] ?? '';
  if (!passphrase) throw new Error(`set ${config.env.passphrase} to the key passphrase`);
  if (salt.length < 32) throw new Error(`set ${config.env.salt} to a random secret of at least 32 characters`);

  const gatewaySigner = loadKey(config.gateway.key_file, passphrase, config.gateway.id);
  const resolveKey: KeyResolver = Object.keys(config.operator_keys).length
    ? chainResolvers(staticResolver(config.operator_keys), wellKnownResolver(undefined, { cacheSeconds: 300 }))
    : wellKnownResolver(undefined, { cacheSeconds: 300 });
  const isRevoked = wellKnownRevocations(undefined, { cacheSeconds: 300 });
  const read = textSource();

  const agents = [];
  for (const a of config.agents) {
    agents.push(await loadAgent(a, { gatewayId: config.gateway.id, signer: loadKey(a.key_file, passphrase, a.id), resolveKey, read, isRevoked }));
  }

  const dbUrl = env[config.env.database_url];
  const store: Store = dbUrl ? await (await import('./pg-store.js')).pgStore(dbUrl) : memoryStore();
  if (!dbUrl) console.warn(`No ${config.env.database_url}: using the in-memory store (calls, counters and receipts are lost on restart). Use Postgres for anything real.`);

  const app = buildGateway({
    gatewayId: config.gateway.id, gatewayName: config.gateway.name, gatewaySigner, agents, store,
    registry: registryClient(config.registry.url, { timeoutMs: config.registry.timeout_ms }),
    salt, platformTokens: config.platforms.map((p) => p.token_sha256), isRevoked,
    logHeadMinutes: config.registry.log_head_minutes, logger: env.LOG !== 'off', env,
  });

  // Retention (design §11): calls and counters for `calls` days (at least the longest per-person window), receipts for `receipts` days.
  const longestWindow = Math.max(0, ...agents.map((a) => a.effective.limits?.max_contacts_per_person?.days ?? 0));
  const purge = () => {
    const t = Math.floor(Date.now() / 1000);
    store.purge(t - Math.max(config.retention_days.calls, longestWindow, 1) * 86400, t - config.retention_days.receipts * 86400).catch((e) => app.log.warn({ err: e.message }, 'purge failed'));
  };
  const timer = setInterval(purge, 3600_000);
  timer.unref();
  app.addHook('onClose', async () => { clearInterval(timer); await store.close?.(); });

  await app.listen({ host: config.listen.host, port: config.listen.port });
  for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => { app.close().finally(() => process.exit(0)); });
  return { app, config };
}
