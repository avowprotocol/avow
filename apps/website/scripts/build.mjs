// Build the Avow website into dist/.
//   npm run build
// Environment:
//   AVOW_SITE_URL  canonical origin for links, OG tags and sitemap (default https://avowprotocol.dev)
//   AVOW_API_BASE  registry API base for the verify page (default: same origin)
import { readFileSync, writeFileSync, mkdirSync, rmSync, cpSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const dist = join(root, "dist");
const specRel = "spec/avow-core-0.2.md";
const specFile = resolve(root, "../..", specRel);

export async function build({ quiet = false } = {}) {
  const started = Date.now();
  // Fresh imports each time so `npm run dev` picks up edits.
  const bust = `?t=${started}`;
  const imp = (p) => import(new URL(p, import.meta.url).href + bust);
  const { config, page, esc } = await imp("../src/layout.mjs");
  const home = (await imp("../src/pages/home.mjs")).default;
  const how = (await imp("../src/pages/how.mjs")).default;
  const useCases = (await imp("../src/pages/usecases.mjs")).default;
  const developers = (await imp("../src/pages/developers.mjs")).default;
  const spec = (await imp("../src/pages/spec.mjs")).default;
  const verify = (await imp("../src/pages/verify.mjs")).default;
  const community = (await imp("../src/pages/community.mjs")).default;
  const about = (await imp("../src/pages/about.mjs")).default;

  const readJson = (p) => JSON.parse(readFileSync(join(root, p), "utf8"));
  const usecases = readJson("src/data/usecases.json");
  const regulations = readJson("src/data/regulations.json");
  if (!existsSync(specFile)) throw new Error(`Spec not found at ${specFile}`);
  const specSource = readFileSync(specFile, "utf8");

  rmSync(dist, { recursive: true, force: true });
  mkdirSync(dist, { recursive: true });
  cpSync(join(root, "public"), dist, { recursive: true });

  const pages = [
    ["/", home({ useCaseCount: usecases.length })],
    ["/how-it-works/", how()],
    ["/use-cases/", useCases({ usecases, regulations })],
    ["/developers/", developers()],
    ["/spec/", spec({ specSource, specPath: specRel })],
    ["/verify/", verify("/verify/")],
    ["/v/", verify("/v/")],
    ["/community/", community()],
    ["/about/", about()],
  ];

  for (const [path, html] of pages) {
    const dir = join(dist, path);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "index.html"), html);
  }

  // 404
  writeFileSync(
    join(dist, "404.html"),
    page({
      path: "/404.html",
      current: "",
      title: "Page not found",
      description: "This page does not exist.",
      body: `<div class="wrap notfound"><p class="eyebrow">404</p><h1>Nothing signed here.</h1><p class="lead" style="margin-inline:auto">This page doesn't exist. If you were checking a call, go to the <a href="/v/">verify page</a>.</p><div class="btn-row" style="justify-content:center"><a class="btn btn-primary" href="/">Home</a><a class="btn" href="/spec/">Spec</a></div></div>`,
    })
  );

  // sitemap.xml and robots.txt (the /v/ alias of /verify/ is left out of the sitemap)
  const urls = pages.map(([p]) => p).filter((p) => p !== "/v/");
  writeFileSync(
    join(dist, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
      .map((p) => `  <url><loc>${esc(config.siteUrl + p)}</loc><lastmod>${config.buildDate}</lastmod></url>`)
      .join("\n")}\n</urlset>\n`
  );
  writeFileSync(join(dist, "robots.txt"), `User-agent: *\nAllow: /\n\nSitemap: ${config.siteUrl}/sitemap.xml\n`);

  if (!quiet) {
    console.log(
      `Built ${pages.length + 1} pages to ${dist} in ${Date.now() - started} ms ` +
        `(site ${config.siteUrl}, verify API ${config.apiBase || "same origin"}, ${usecases.length} use cases)`
    );
  }
  return { dist, specFile };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  build().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
