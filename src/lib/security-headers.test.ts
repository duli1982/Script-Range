import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { inlineScriptHashes } from "../../scripts/write-headers.ts";
import {
  BASE_HEADERS,
  pageCsp,
  renderHeadersFile,
  SANDBOX_CSP,
  withSecurityHeaders,
} from "./security-headers.ts";

const sha = (text: string) => `sha256-${createHash("sha256").update(text).digest("base64")}`;

describe("security headers", () => {
  it("hashes inline scripts only, once each", () => {
    const html = [
      `<script data-x="">self.a=1</script>`,
      `<script type="module" src="/assets/app.js"></script>`,
      `<script>document.currentScript.remove()</script>`,
      `<script>self.a=1</script>`,
      `<script></script>`,
    ].join("");
    assert.deepEqual(inlineScriptHashes(html), [sha("self.a=1"), sha("document.currentScript.remove()")]);
  });

  it("gives the page a CSP with no inline or eval escape hatch", () => {
    const csp = pageCsp(["sha256-abc"]);
    assert.match(csp, /script-src 'self' 'sha256-abc'(;|$)/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|\*/);
    for (const directive of ["frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"]) {
      assert.ok(csp.includes(directive), directive);
    }
  });

  it("keeps the sandbox worker off the network", () => {
    assert.match(SANDBOX_CSP, /default-src 'none'/);
    assert.doesNotMatch(SANDBOX_CSP, /connect-src|https?:/);
  });

  it("never sends two CSPs to the same path", () => {
    const file = renderHeadersFile(["sha256-abc"]);
    const blocks = file.split("\n\n").filter((block) => !block.startsWith("#"));
    const withCsp = blocks.filter((block) => block.includes("Content-Security-Policy"));
    const patterns = withCsp.map((block) => block.split("\n")[0]);
    assert.deepEqual(patterns, ["/", "/index.html", "/assets/*"]);
    const catchAll = blocks.find((block) => block.startsWith("/*\n"));
    assert.ok(catchAll && !catchAll.includes("Content-Security-Policy"), "/* must not carry a CSP");
    assert.ok(file.includes("'sha256-abc'"));
  });

  it("adds every header to Worker responses", () => {
    const response = withSecurityHeaders(new Response("x", { status: 404 }));
    assert.equal(response.status, 404);
    for (const name of Object.keys(BASE_HEADERS)) assert.ok(response.headers.get(name), name);
    assert.match(response.headers.get("Content-Security-Policy") ?? "", /default-src 'none'/);
  });
});
