import type { AttackCase, CaseResult, Fixture, Project, SessionIdentity, TestCase } from "./types.ts";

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

export function casesFor(project: Project, mode: "tests" | "attacks" | "all"): JobCase[] {
  const tests: JobCase[] =
    mode === "attacks" ? [] : project.tests.map((test) => ({ ...test, kind: "test" as const }));
  const attacks: JobCase[] =
    mode === "tests" ? [] : project.attacks.map((attack) => ({ ...attack, kind: "attack" as const }));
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
