// Local static server for dist/.
//   npm run preview          serve the existing build (builds first if dist/ is missing)
//   npm run dev              build, serve, and rebuild when src/, public/ or the spec change
// Options: --port 4321 (or PORT env), --host 127.0.0.1
// Mirrors the rewrites a production host needs: /v/<code> -> /v/index.html, 404.html for misses.
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { existsSync, watch } from "node:fs";
import { join, normalize, extname, resolve, dirname, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "./build.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const dist = join(root, "dist");
const args = process.argv.slice(2);
const arg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};
const watchMode = args.includes("--watch");
const port = Number(arg("--port", process.env.PORT || 4321));
const host = arg("--host", "127.0.0.1");

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".xml": "application/xml; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".webmanifest": "application/manifest+json",
};

if (watchMode || !existsSync(join(dist, "index.html"))) await build();

if (watchMode) {
  let timer = null;
  const rebuild = (what) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      build({ quiet: true })
        .then(() => console.log(`rebuilt (${what})`))
        .catch((e) => console.error("build failed:", e.message));
    }, 120);
  };
  for (const d of ["src", "public"]) watch(join(root, d), { recursive: true }, (_, f) => rebuild(f));
  const specDir = resolve(root, "../../spec");
  if (existsSync(specDir)) watch(specDir, { recursive: true }, (_, f) => rebuild(f));
}

async function tryFile(p) {
  try {
    const s = await stat(p);
    if (s.isDirectory()) return tryFile(join(p, "index.html"));
    return p;
  } catch {
    return null;
  }
}

createServer(async (req, res) => {
  try {
    let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (/^\/v\/[^/]+\/?$/.test(path)) path = "/v/"; // verify deep links
    if (path === "/verify") path = "/verify/";
    const target = normalize(join(dist, path));
    if (target !== dist && !target.startsWith(dist + sep)) {
      res.writeHead(400).end("Bad path");
      return;
    }
    let file = await tryFile(target);
    let status = 200;
    if (!file && !extname(path) && !path.endsWith("/")) {
      // /spec -> /spec/
      if (await tryFile(target + sep)) {
        res.writeHead(301, { location: path + "/" }).end();
        return;
      }
    }
    if (!file) {
      file = join(dist, "404.html");
      status = 404;
    }
    const body = await readFile(file);
    res.writeHead(status, {
      "content-type": types[extname(file)] || "application/octet-stream",
      "cache-control": "no-cache",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
    });
    res.end(req.method === "HEAD" ? undefined : body);
  } catch (e) {
    res.writeHead(500).end("Server error");
  }
}).listen(port, host, () => {
  console.log(`Avow website on http://${host}:${port}/${watchMode ? "  (watching for changes)" : ""}`);
});
