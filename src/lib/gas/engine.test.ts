import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeSource, listFunctions } from "./analyze.ts";
import { runCase } from "./evaluate.ts";
import { createLibrary } from "./library.ts";

describe("script range", () => {
  const projects = createLibrary();

  it("passes every seeded unit test", () => {
    for (const project of projects) {
      for (const test of project.tests) {
        const result = runCase(project.source, project.fixture, project.session, test, "test");
        // Results cross a worker boundary: they must survive postMessage.
        assert.doesNotThrow(() => structuredClone(result));
        assert.equal(result.pass, true, `${project.id}/${test.id}: ${result.detail}`);
      }
    }
  });

  it("exploits the vulnerable attacks and defends the control", () => {
    for (const project of projects) {
      for (const attack of project.attacks) {
        const result = runCase(project.source, project.fixture, project.session, attack, "attack");
        assert.doesNotThrow(() => structuredClone(result));
        const shouldHold = attack.id.startsWith("defended-");
        assert.equal(
          result.pass,
          shouldHold,
          `${project.id}/${attack.id}: ${result.detail}`,
        );
      }
    }
  });

  it("keeps the custom-function control free of high findings", () => {
    const scores = projects.find((project) => project.id === "scores");
    assert.ok(scores);
    const findings = analyzeSource(scores.source, scores.manifest);
    assert.equal(
      findings.some((item) => item.severity === "critical" || item.severity === "high"),
      false,
      findings.map((item) => item.title).join(", "),
    );
  });

  it("flags the anonymous owner web app and lists functions", () => {
    const ledger = projects.find((project) => project.id === "ledger");
    assert.ok(ledger);
    const findings = analyzeSource(ledger.source, ledger.manifest);
    assert.ok(findings.some((item) => item.rule === "webapp-as-owner"));
    assert.ok(findings.some((item) => item.rule === "hardcoded-secret"));
    const names = listFunctions(ledger.source);
    assert.ok(names.includes("sendDueReminders"));
    assert.ok(names.includes("queueFromWeb"));
  });
});
