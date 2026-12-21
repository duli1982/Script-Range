/**
 * Post-build step: write Cloudflare's `_headers` file next to the prerendered
 * page, with a CSP that allows exactly the inline scripts the build emitted.
 *
 * Run after `vite build` (see the `build` script in package.json). Fails the
 * build if the page or its assets directory is missing, so a deploy can never
 * go out without security headers.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderHeadersFile } from "../src/lib/security-headers.ts";

/** Where @cloudflare/vite-plugin puts the static assets (Build Output v1). */
export const ASSETS_DIR = ".cloudflare/output/v1/workers/default/assets";

/** CSP source hashes ("sha256-…") for every inline <script> in the page. */
export function inlineScriptHashes(html: string): string[] {
  const hashes: string[] = [];
  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = match[1] ?? "";
    const body = match[2] ?? "";
    if (/\bsrc\s*=/i.test(attrs) || body.length === 0) continue;
    const hash = `sha256-${createHash("sha256").update(body, "utf8").digest("base64")}`;
    if (!hashes.includes(hash)) hashes.push(hash);
  }
  return hashes;
}

/**
 * True if a bundle was built in development mode (React's dev JSX runtime).
 * Happens when NODE_ENV=development is set in the shell during `vite build`.
 */
export function isDevelopmentBundle(code: string): boolean {
  return code.includes("jsxDEV");
}

export function writeHeaders(root: string): { file: string; hashes: string[] } {
  const assets = join(root, ASSETS_DIR);
  const page = join(assets, "index.html");
  if (!existsSync(page)) {
    throw new Error(`write-headers: ${page} not found. Run "vite build" first.`);
  }
  const bundles = join(assets, "assets");
  const devFiles = readdirSync(bundles).filter(
    (name) => name.endsWith(".js") && isDevelopmentBundle(readFileSync(join(bundles, name), "utf8")),
  );
  if (devFiles.length > 0) {
    throw new Error(
      `write-headers: development build detected (${devFiles.join(", ")}). ` +
        `Unset NODE_ENV or set NODE_ENV=production, then rebuild. Refusing to ship it.`,
    );
  }
  const hashes = inlineScriptHashes(readFileSync(page, "utf8"));
  const file = join(assets, "_headers");
  writeFileSync(file, renderHeadersFile(hashes));
  return { file, hashes };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { file, hashes } = writeHeaders(process.cwd());
  console.log(`write-headers: wrote ${file} (${hashes.length} inline script hash(es))`);
}
