#!/usr/bin/env node
/**
 * Registry signing key rotation and revoked-key publishing helper.
 *
 * Writes updated key material to --out-dir (active private key with mode 0600)
 * and prints ONLY non-secret public metadata to stdout.
 *
 * Usage:
 *   # Graceful rotation (keeps old public key in previous-jwks.json so old signatures still verify)
 *   node scripts/rotate-registry-key.mjs --current-key ./current.jwk.json --out-dir ./rotated
 *
 *   # Compromise rotation (removes old key from JWKS and lists it in revoked-keys.json)
 *   node scripts/rotate-registry-key.mjs --current-key ./current.jwk.json --out-dir ./rotated --revoke-previous "compromised"
 *
 *   # Revoke a retired (non-active) key after overlap window ends
 *   node scripts/rotate-registry-key.mjs --current-key ./active.jwk.json --previous-jwks ./previous-jwks.json \
 *     --revoked-keys ./revoked-keys.json --revoke-kid <kid> --revoke-reason "retired after 90-day rotation" --out-dir ./revoked
 */
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKeyPair } from '@avowprotocol/sdk';
import {
  buildRotatedKeyState,
  DEFAULT_KEY_ROTATION_SECONDS,
  parsePrivateJwk,
  parsePublicJwks,
  parseRevokedKeys,
  revokeKeyFromState,
} from '../apps/registry/dist/key.js';

const ALLOWED_FLAGS = new Set([
  'current-key',
  'previous-jwks',
  'revoked-keys',
  'rotation-seconds',
  'revoke-previous',
  'revoke-kid',
  'revoke-reason',
  'out-dir',
]);

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      out.help = true;
      continue;
    }
    if (!arg.startsWith('--')) throw new Error(`Unexpected argument: ${arg}`);
    const key = arg.slice(2);
    if (!ALLOWED_FLAGS.has(key)) throw new Error(`Unknown flag: --${key}`);
    if (key in out) throw new Error(`Duplicate flag: --${key}`);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith('--')) throw new Error(`Missing value for --${key}`);
    out[key] = val;
    i++;
  }
  return out;
}

function readOptionalFile(path) {
  if (!path) return undefined;
  return readFileSync(path, 'utf8');
}

function usage() {
  console.log([
    'Usage:',
    '  node scripts/rotate-registry-key.mjs --current-key <path> --out-dir <dir> [options]',
    '',
    'Options:',
    '  --current-key <path>       Current active private Ed25519 JWK (or set REGISTRY_KEY_JWK)',
    '  --previous-jwks <path>     Existing previous public JWK Set JSON file',
    '  --revoked-keys <path>      Existing revoked keys JSON array file',
    '  --rotation-seconds <n>     Rotation interval in seconds (default: 7776000 = 90 days)',
    '  --revoke-previous <reason> Immediately revoke the previous key during rotation',
    '  --revoke-kid <kid>         Revoke a retired (non-active) key without rotating',
    '  --revoke-reason <reason>   Reason recorded with --revoke-kid',
    '  --out-dir <dir>            Output directory for rotated files',
  ].join('\n'));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    usage();
    return;
  }

  const outDir = args['out-dir'];
  if (!outDir) throw new Error('--out-dir is required.');

  if (args['revoke-kid'] && args['revoke-previous']) {
    throw new Error('--revoke-kid and --revoke-previous cannot be combined.');
  }
  if (args['revoke-kid'] && args['rotation-seconds']) {
    throw new Error('--rotation-seconds cannot be used with --revoke-kid.');
  }
  if (!args['revoke-kid'] && args['revoke-reason']) {
    throw new Error('--revoke-reason can only be used with --revoke-kid (use --revoke-previous when rotating).');
  }

  const currentRaw = args['current-key']
    ? readFileSync(args['current-key'], 'utf8')
    : process.env.REGISTRY_KEY_JWK?.trim();
  if (!currentRaw) throw new Error('Provide --current-key <path> or REGISTRY_KEY_JWK.');
  const currentSource = args['current-key'] ? 'current-key file' : 'REGISTRY_KEY_JWK';
  const currentPrivateJwk = parsePrivateJwk(currentRaw, currentSource);

  const prevRaw = readOptionalFile(args['previous-jwks']);
  const currentPreviousKeys = prevRaw ? parsePublicJwks(prevRaw, 'previous-jwks file') : [];

  const revokedRaw = readOptionalFile(args['revoked-keys']);
  const currentRevokedKeys = revokedRaw ? parseRevokedKeys(revokedRaw, 'revoked-keys file') : [];

  const rotationSecondsRaw = args['rotation-seconds'];
  const rotationIntervalSeconds = rotationSecondsRaw !== undefined
    ? Number(rotationSecondsRaw)
    : DEFAULT_KEY_ROTATION_SECONDS;
  if (!Number.isSafeInteger(rotationIntervalSeconds) || rotationIntervalSeconds < 1) {
    throw new Error('--rotation-seconds must be a positive integer.');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  mkdirSync(outDir, { recursive: true, mode: 0o700 });

  if (args['revoke-kid']) {
    const updated = await revokeKeyFromState({
      activePrivateJwk: currentPrivateJwk,
      currentPreviousKeys,
      currentRevokedKeys,
      kid: args['revoke-kid'],
      nowSeconds,
      reason: args['revoke-reason'],
    });
    const foundInPrevious = updated.previousJwks.keys.length < currentPreviousKeys.length;
    const prevPath = join(outDir, 'previous-jwks.json');
    const revPath = join(outDir, 'revoked-keys.json');
    writeFileSync(prevPath, JSON.stringify(updated.previousJwks, null, 2) + '\n', { mode: 0o644 });
    writeFileSync(revPath, JSON.stringify(updated.revokedKeys, null, 2) + '\n', { mode: 0o644 });
    console.log(JSON.stringify({
      action: 'revoke_key',
      revoked_kid: args['revoke-kid'],
      found_in_previous_jwks: foundInPrevious,
      at: nowSeconds,
      previous_jwks_count: updated.previousJwks.keys.length,
      revoked_keys_count: updated.revokedKeys.length,
      files: { previous_jwks: prevPath, revoked_keys: revPath },
    }, null, 2));
    return;
  }

  const generated = await generateKeyPair();
  const rotated = await buildRotatedKeyState({
    currentPrivateJwk,
    newPrivateJwk: generated.privateJwk,
    currentPreviousKeys,
    currentRevokedKeys,
    nowSeconds,
    revokePreviousReason: args['revoke-previous'],
  });

  const nextRotationAt = rotated.activeKeyCreatedAt + rotationIntervalSeconds;
  const activeKeyPath = join(outDir, 'active-key.private.jwk.json');
  const prevPath = join(outDir, 'previous-jwks.json');
  const revPath = join(outDir, 'revoked-keys.json');
  const metaPath = join(outDir, 'rotation-meta.json');

  const meta = {
    action: 'rotate_key',
    active_kid: rotated.activeKid,
    rotated_from_kid: rotated.rotatedFromKid,
    previous_key_revoked: Boolean(args['revoke-previous']),
    previous_jwks_count: rotated.previousJwks.keys.length,
    revoked_keys_count: rotated.revokedKeys.length,
    active_key_created_at: rotated.activeKeyCreatedAt,
    rotation_interval_seconds: rotationIntervalSeconds,
    next_rotation_at: nextRotationAt,
  };

  writeFileSync(activeKeyPath, JSON.stringify(rotated.activePrivateJwk, null, 2) + '\n', { mode: 0o600 });
  chmodSync(activeKeyPath, 0o600);
  writeFileSync(prevPath, JSON.stringify(rotated.previousJwks, null, 2) + '\n', { mode: 0o644 });
  writeFileSync(revPath, JSON.stringify(rotated.revokedKeys, null, 2) + '\n', { mode: 0o644 });
  writeFileSync(metaPath, JSON.stringify(meta, null, 2) + '\n', { mode: 0o644 });

  console.log(JSON.stringify({
    ...meta,
    files: {
      active_key_private: activeKeyPath,
      previous_jwks: prevPath,
      revoked_keys: revPath,
      meta: metaPath,
    },
  }, null, 2));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
