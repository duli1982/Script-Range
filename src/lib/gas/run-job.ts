import { generateAttacks } from "./autopwn.ts";
import { runCase } from "./evaluate.ts";
import { htmlFilesOf } from "./import-folder.ts";
import type { AttackCase, CaseResult, Fixture, Outcome, Project, SessionIdentity, TestCase } from "./types.ts";

/** An outcome for a case that never produced one (timed out, sandbox died). */
export function emptyOutcome(error: string): Outcome {
  return {
    ok: false,
    returned: null,
    error,
    trace: [],
    logs: [],
    sheets: {},
    properties: {},
    emails: [],
    fetches: [],
    shares: [],
    events: [],
    files: [],
    evalCalls: 0,
    evalCodes: [],
    mutated: false,
    triggers: [],
    unsupported: [],
    called: [],
    trashed: [],
  };
}

/**
 * A case the sandbox could not finish. It never counts as passing: a test did
 * not prove its expectation, and an attack was not shown to be refused.
 */
export function failedResult(item: JobCase, detail: string): CaseResult {
  return { id: item.id, kind: item.kind, pass: false, detail, outcome: emptyOutcome(detail) };
}

export type JobCase =
  | ({ kind: "test" } & TestCase)
  | ({ kind: "attack" } & AttackCase);

export type Job = {
  source: string;
  fixture: Fixture;
  session: SessionIdentity;
  cases: JobCase[];
  htmlFiles?: Record<string, string>;
};

/**
 * The cases one run executes. Pentest runs add the auto-generated attacks
 * (see autopwn.ts) after the hand-written ones.
 */
export function casesFor(project: Project, mode: "tests" | "attacks" | "all"): JobCase[] {
  const tests: JobCase[] =
    mode === "attacks" ? [] : project.tests.map((test) => ({ ...test, kind: "test" as const }));
  const attacks: JobCase[] =
    mode === "tests"
      ? []
      : [...project.attacks, ...generateAttacks(project, htmlFilesOf(project.files) ?? {})].map((attack) => ({
          ...attack,
          kind: "attack" as const,
        }));
  return [...tests, ...attacks];
}

export function runJob(job: Job): CaseResult[] {
  return job.cases.map((item) => {
    const result = runCase(job.source, job.fixture, job.session, item, item.kind, job.htmlFiles);
    return {
      id: item.id,
      kind: item.kind,
      pass: result.pass,
      detail: result.detail,
      finding: result.finding,
      outcome: result.outcome,
    };
  });
}
