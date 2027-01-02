#!/usr/bin/env node
// Automatic blog writer for avowprotocol.dev. See README.md.
//   node tools/blogwriter/index.js run --out <postsDir> --state <stateFile> [--dry-run] [--max-candidates N] [--existing <dir>]...
// Exit codes: 0 published or nothing suitable today, 1 error, 2 bad usage, 3 rejected by the checks (not published).
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from './lib/writer.js';

const here = dirname(fileURLToPath(import.meta.url));
const usage = 'usage: node tools/blogwriter/index.js run --out <postsDir> --state <stateFile> [--dry-run] [--max-candidates N] [--existing <dir>]...';

export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  if (cmd !== 'run') throw new Error(usage);
  const o = { dryRun: false, maxCandidates: 8, existingDirs: [] };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const val = () => {
      const v = rest[++i];
      if (v === undefined) throw new Error(`${a} needs a value\n${usage}`);
      return v;
    };
    if (a === '--out') o.out = resolve(val());
    else if (a === '--state') o.statePath = resolve(val());
    else if (a === '--dry-run') o.dryRun = true;
    else if (a === '--max-candidates') o.maxCandidates = Math.max(1, Number(val()) || 8);
    else if (a === '--existing') o.existingDirs.push(resolve(val()));
    else throw new Error(`unknown option ${a}\n${usage}`);
  }
  if (!o.out || !o.statePath) throw new Error(usage);
  if (!o.existingDirs.length) o.existingDirs.push(resolve(here, '../../apps/website/src/blog'));
  return o;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('blogwriter/index.js')) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exit(2);
  }
  const log = (m) => console.error(`[blogwriter ${new Date().toISOString()}] ${m}`);
  try {
    const r = await run({ ...opts, fetch: globalThis.fetch, env: process.env, log });
    if (r.dryRun || (opts.dryRun && r.text)) process.stdout.write(r.text);
    if (r.status === 'rejected') process.exit(3);
    process.exit(0);
  } catch (e) {
    log(`ERROR ${e.message}`);
    process.exit(1);
  }
}
