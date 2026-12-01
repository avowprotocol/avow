// Check the built site: every internal link and #anchor resolves, every page has
// a title, description, canonical URL, one <h1> and a main landmark.
//   npm run check
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, resolve, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

const dist = resolve(dirname(fileURLToPath(import.meta.url)), "../dist");
const files = [];
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith(".html")) files.push(p);
  }
})(dist);

const ids = new Map();
for (const f of files) {
  const html = readFileSync(f, "utf8");
  ids.set(f, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
}

function resolvePath(urlPath) {
  const p = join(dist, urlPath);
  if (existsSync(p) && statSync(p).isFile()) return p;
  if (existsSync(join(p, "index.html"))) return join(p, "index.html");
  return null;
}

const errors = [];
for (const f of files) {
  const html = readFileSync(f, "utf8");
  const rel = "/" + relative(dist, f);
  if (!/<title>[^<]+<\/title>/.test(html)) errors.push(`${rel}: missing <title>`);
  if (!/<meta name="description" content="[^"]+"/.test(html)) errors.push(`${rel}: missing description`);
  if (!/<link rel="canonical"/.test(html)) errors.push(`${rel}: missing canonical`);
  if ((html.match(/<h1[\s>]/g) || []).length !== 1) errors.push(`${rel}: expected exactly one <h1>`);
  if (!/<main id="main"/.test(html)) errors.push(`${rel}: missing <main>`);
  const dupIds = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]).filter((v, i, a) => a.indexOf(v) !== i);
  if (dupIds.length) errors.push(`${rel}: duplicate ids ${[...new Set(dupIds)].join(", ")}`);
  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const url = m[1];
    if (/^(https?:|mailto:|tel:|data:)/.test(url)) continue;
    const [pathPart, hash] = url.split("#");
    const target = pathPart ? resolvePath(pathPart.split("?")[0]) : f;
    if (!target) {
      errors.push(`${rel}: broken link ${url}`);
      continue;
    }
    if (hash && target.endsWith(".html") && !ids.get(target)?.has(decodeURIComponent(hash))) {
      errors.push(`${rel}: missing anchor ${url}`);
    }
  }
}

if (errors.length) {
  console.error(errors.join("\n"));
  console.error(`\n${errors.length} problem(s) in ${files.length} pages`);
  process.exit(1);
}
console.log(`OK: ${files.length} pages, all internal links and anchors resolve`);
