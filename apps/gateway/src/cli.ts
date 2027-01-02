#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto';
import { createKeyFile } from './keystore.js';

const USAGE = `avow-gateway: Avow Gateway (hook mode)

  avow-gateway run [gateway.yaml]        start the gateway (default ./gateway.yaml)
  avow-gateway keygen <file>             create an encrypted Ed25519 key file (mode 600) and print its public JWK
  avow-gateway token                     create a platform bearer token and print it with its sha256 for the config

The key passphrase is read from AVOW_GATEWAY_KEY_PASSPHRASE (or the variable named in env.passphrase of the config).`;

async function main(argv: string[]) {
  const [cmd, arg] = argv;
  switch (cmd) {
    case 'run': {
      const { startGateway } = await import('./main.js');
      const { config } = await startGateway(arg ?? 'gateway.yaml');
      console.log(`Avow gateway ${config.gateway.id} on ${config.listen.host}:${config.listen.port} with ${config.agents.length} agent(s)`);
      return;
    }
    case 'keygen': {
      if (!arg) throw new Error('usage: avow-gateway keygen <file>');
      const pass = process.env.AVOW_GATEWAY_KEY_PASSPHRASE ?? '';
      const pub = await createKeyFile(arg, pass);
      console.log(JSON.stringify(pub, null, 2));
      console.error(`Wrote ${arg}. Publish the public key above in https://<your domain>/.well-known/avow/jwks.json and, for an agent key, in the Agent Card's "keys".`);
      return;
    }
    case 'token': {
      const token = randomBytes(32).toString('base64url');
      console.log(`token (give to the platform, keep secret): ${token}`);
      console.log(`token_sha256 (put in gateway.yaml):       ${createHash('sha256').update(token).digest('hex')}`);
      return;
    }
    default:
      console.log(USAGE);
      if (cmd && cmd !== 'help' && cmd !== '--help') process.exitCode = 1;
  }
}

main(process.argv.slice(2)).catch((e) => { console.error((e as Error).message); process.exit(1); });
