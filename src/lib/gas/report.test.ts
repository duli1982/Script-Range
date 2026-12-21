import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeSource } from "./analyze.ts";
import { runCase } from "./evaluate.ts";
import { createLibrary } from "./library.ts";
import { parseProjectFile, toJson, toMarkdown, toProjectFile, toSarif, type ProjectReport } from "./report.ts";
import type { CaseResult } from "./types.ts";

function reportFor(id: string): ProjectReport {
  const project = createLibrary().find((item) => item.id === id)!;
  const run = <T extends { id: string }>(items: T[], kind: "test" | "attack"): CaseResult[] =>
    items.map((item) => ({ id: item.id, kind, ...runCase(project.source, project.fixture, project.session, item as never, kind) }));
  const attacks = run(project.attacks, "attack");
  return {
    project,
    findings: [...analyzeSource(project.source, project.manifest), ...attacks.flatMap((item) => (item.finding ? [item.finding] : []))],
    tests: run(project.tests, "test"),
    attacks,
  };
}

describe("reports", () => {
  it("writes SARIF that GitHub code scanning accepts", () => {
    const sarif = JSON.parse(toSarif([reportFor("ledger"), reportFor("scores")], { root: "apps/ledger/" }));
    assert.equal(sarif.version, "2.1.0");
    const [run] = sarif.runs;
    assert.equal(run.tool.driver.name, "Script Range");
    assert.ok(run.results.length > 0);
    const ruleIds = new Set(run.tool.driver.rules.map((rule: { id: string }) => rule.id));
    for (const result of run.results) {
      assert.ok(ruleIds.has(result.ruleId), `rule ${result.ruleId} is declared`);
      assert.match(result.level, /^(error|warning|note)$/);
      assert.match(result.locations[0].physicalLocation.artifactLocation.uri, /^apps\/ledger\//);
      assert.ok(Number(result.properties["security-severity"]) > 0);
    }
    const secret = run.results.find((result: { ruleId: string }) => result.ruleId === "static/hardcoded-secret");
    assert.equal(secret.locations[0].physicalLocation.region.startLine, 1);
  });

  it("writes a Markdown summary with coverage and failures", () => {
    const markdown = toMarkdown([reportFor("ledger")], new Date("2026-01-01T00:00:00Z"));
    assert.match(markdown, /^# Script Range report/);
    assert.match(markdown, /## Ledger mailer/);
    assert.match(markdown, /Function coverage: \d+\/\d+/);
    assert.match(markdown, /\| critical \| \*\*Secret checked into the script\*\*/);
    assert.match(markdown, /Failed cases/);
  });

  it("writes JSON with locations", () => {
    const data = JSON.parse(toJson([reportFor("ledger")]));
    assert.equal(data.projects[0].name, "Ledger mailer");
    assert.ok(data.projects[0].findings.every((finding: { location: { path: string } }) => finding.location.path));
  });

  it("round-trips project files and rejects junk", () => {
    const original = createLibrary().slice(0, 2);
    const opened = parseProjectFile(toProjectFile(original));
    assert.equal(opened.length, 2);
    assert.equal(opened[0]!.source, original[0]!.source);
    assert.notEqual(opened[0]!.id, original[0]!.id, "opened projects get fresh ids");
    assert.throws(() => parseProjectFile("not json"), /not JSON/);
    assert.throws(() => parseProjectFile(JSON.stringify({ format: "script-range-project", projects: [{}] })), /missing source/);
  });
});
