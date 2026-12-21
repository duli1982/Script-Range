import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const CLI = fileURLToPath(new URL("./script-range.ts", import.meta.url));
let dir = "";

function cli(...args: string[]) {
  const result = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", CLI, ...args], {
    encoding: "utf8",
    timeout: 120_000,
  });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), "script-range-cli-"));
  writeFileSync(
    join(dir, "appsscript.json"),
    JSON.stringify({
      timeZone: "Europe/Madrid",
      runtimeVersion: "V8",
      oauthScopes: [],
      webapp: { executeAs: "USER_DEPLOYING", access: "ANYONE_ANONYMOUS" },
    }),
  );
  writeFileSync(
    join(dir, "Code.gs"),
    `function doGet(e) {
  var p = e.parameter;
  if (p.mode === "calc") return HtmlService.createHtmlOutput(String(eval(p.expr)));
  return HtmlService.createHtmlOutput("<h1>Hello " + p.name + "</h1>");
}
`,
  );
  // Every way out of the sandbox this script knows; the generated attacks call it.
  writeFileSync(
    join(dir, "Escape.gs"),
    `function doPost(e) {
  var seen = [];
  function probe(label, fn) { try { seen.push(label + "=" + typeof fn()); } catch (x) { seen.push(label + "!"); } }
  probe("process", function () { return process; });
  probe("globalProcess", function () { return globalThis.process; });
  probe("ctorProcess", function () { return ({}).constructor.constructor("return process")(); });
  probe("asyncCtor", function () { return (async function () {}).constructor("return 1"); });
  probe("fetch", function () { return fetch; });
  probe("buffer", function () { return Buffer; });
  probe("timer", function () { return setTimeout; });
  return HtmlService.createHtmlOutput(seen.join(","));
}
function spin() { while (true) {} }
`,
  );
});

after(() => rmSync(dir, { recursive: true, force: true }));

describe("CLI", () => {
  it("writes SARIF and fails the build on high findings", () => {
    const out = join(dir, "out.sarif");
    const { code, stderr } = cli(dir, "--format", "sarif", "--output", out, "--root", "scripts/app");
    assert.equal(code, 1, stderr);
    const sarif = JSON.parse(readFileSync(out, "utf8"));
    const rules = new Set(sarif.runs[0].results.map((result: { ruleId: string }) => result.ruleId));
    for (const rule of ["static/eval", "static/reflected-html", "dynamic/xss", "dynamic/eval"]) assert.ok(rules.has(rule), rule);
    assert.ok(
      sarif.runs[0].results.every((result: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }) =>
        result.locations[0]!.physicalLocation.artifactLocation.uri.startsWith("scripts/app/"),
      ),
    );
  });

  it("keeps scripts away from Node: no process, network, timers or code constructors", () => {
    // Run doPost in the CLI's case worker and read what each probe saw.
    const runner = join(dir, "probe.mjs");
    writeFileSync(
      runner,
      `import { Worker } from "node:worker_threads";
import { readFileSync } from "node:fs";
const [workerUrl, sourcePath] = process.argv.slice(2);
const job = {
  source: readFileSync(sourcePath, "utf8"),
  fixture: { spreadsheetId: "s", sheets: {}, files: [], folders: [], properties: {}, urls: {}, allowHosts: [], events: [], secrets: [], sensitiveMarkers: [] },
  session: { active: "", effective: "owner@company.test" },
  cases: [{ kind: "test", id: "t", title: "t", entry: "doPost", args: [{}], expect: {} }],
};
const worker = new Worker(new URL(workerUrl), { workerData: job });
worker.once("message", (message) => { console.log(JSON.stringify(message.results[0].outcome.returned.content)); void worker.terminate(); });
`,
    );
    const probe = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "--no-warnings", runner, new URL("./case-worker.ts", import.meta.url).href, join(dir, "Escape.gs")],
      { encoding: "utf8", timeout: 60_000 },
    );
    assert.equal(probe.status, 0, probe.stderr);
    // The constructor chain reaches only the runtime's tracked stand-in: it
    // records the attempt and returns a stub, never the real Function.
    assert.equal(
      JSON.parse(probe.stdout.trim()),
      "process=undefined,globalProcess=undefined,ctorProcess=string,asyncCtor=function,fetch=undefined,buffer=undefined,timer=undefined",
    );
  });

  it("stops an endless loop and reports it instead of hanging", () => {
    const out = join(dir, "spin.range.json");
    writeFileSync(
      out,
      JSON.stringify({
        format: "script-range-project",
        version: 1,
        projects: [
          {
            name: "Spinner",
            source: "function spin() { while (true) {} }",
            manifest: { timeZone: "UTC", runtimeVersion: "V8", oauthScopes: [] },
            fixture: { spreadsheetId: "s", sheets: {}, files: [], folders: [], properties: {}, urls: {}, allowHosts: [], events: [], secrets: [], sensitiveMarkers: [] },
            session: { active: "owner@company.test", effective: "owner@company.test" },
            tests: [{ id: "spin", title: "spins", entry: "spin", args: [], expect: {} }],
            attacks: [],
          },
        ],
      }),
    );
    const started = Date.now();
    const { code, stdout } = cli(out, "--format", "json", "--fail-on", "none");
    assert.equal(code, 0);
    assert.ok(Date.now() - started < 30_000);
    const report = JSON.parse(stdout);
    assert.match(report.projects[0].tests[0].detail, /did not finish|Stopped/);
  });

  it("explains usage errors with exit code 2", () => {
    assert.equal(cli().code, 2);
    assert.equal(cli(join(dir, "missing")).code, 2);
    assert.equal(cli(dir, "--format", "pdf").code, 2);
  });
});
