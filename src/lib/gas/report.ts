/**
 * Reports for one or more scanned projects, shared by the web app (download
 * buttons) and the CLI: Markdown for people, JSON for tools, SARIF 2.1.0 for
 * GitHub code scanning.
 */
import { listFunctions } from "./analyze.ts";
import { locateLine } from "./import-folder.ts";
import type { CaseResult, Finding, Project, Severity } from "./types.ts";

export type ProjectReport = {
  project: Project;
  findings: Finding[];
  tests: CaseResult[];
  attacks: CaseResult[];
};

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/**
 * One finding per pentest rule: generated attacks often prove the same hole
 * through several fields or requests. Static findings are kept per line.
 */
export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    const key = finding.source === "dynamic" ? `dynamic|${finding.rule}` : `${finding.id}|${finding.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Where a finding points:the original file and line when the project was imported from files. */
export function findingLocation(project: Project, finding: Finding): { path: string; line?: number } {
  const fallback = project.files?.find((file) => file.kind === "script")?.path ?? `${slug(project.name)}.gs`;
  if (!finding.line) return { path: fallback };
  return locateLine(project.files, finding.line) ?? { path: fallback, line: finding.line };
}

export function coverageOf(report: ProjectReport): { ran: string[]; missed: string[] } {
  const all = listFunctions(report.project.source);
  const ran = new Set([...report.tests, ...report.attacks].flatMap((result) => result.outcome.called ?? []));
  return { ran: all.filter((name) => ran.has(name)), missed: all.filter((name) => !ran.has(name)) };
}

function slug(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "script";
}

function cell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");
}

export function toMarkdown(reports: ProjectReport[], generatedAt = new Date()): string {
  const lines: string[] = ["# Script Range report", "", `Generated ${generatedAt.toISOString()}.`, ""];
  const all = reports.flatMap((report) => report.findings);
  const counts = (["critical", "high", "medium", "low"] as Severity[])
    .map((severity) => `${all.filter((finding) => finding.severity === severity).length} ${severity}`)
    .join(" · ");
  lines.push(`**${reports.length} project(s) · ${all.length} finding(s):** ${counts}`, "");
  for (const report of reports) {
    const { project } = report;
    const held = report.attacks.filter((result) => result.pass).length;
    const passed = report.tests.filter((result) => result.pass).length;
    const coverage = coverageOf(report);
    const total = coverage.ran.length + coverage.missed.length;
    lines.push(`## ${project.name}`, "");
    if (project.summary) lines.push(project.summary, "");
    const webapp = project.manifest.webapp;
    lines.push(
      `- Web app: ${webapp ? `${webapp.access}, runs as ${webapp.executeAs === "USER_DEPLOYING" ? "the owner" : "the caller"}` : "not deployed"}`,
      `- Tests: ${report.tests.length ? `${passed}/${report.tests.length} passed` : "none run"}`,
      `- Attacks: ${report.attacks.length ? `${held}/${report.attacks.length} held` : "none run"}`,
      `- Function coverage: ${total ? `${coverage.ran.length}/${total}` : "n/a"}${coverage.missed.length ? ` (never ran: ${coverage.missed.join(", ")})` : ""}`,
      "",
    );
    const findings = [...report.findings].sort((a, b) => RANK[a.severity] - RANK[b.severity]);
    if (findings.length === 0) {
      lines.push("No findings.", "");
      continue;
    }
    lines.push("| Severity | Finding | Where | Fix |", "| --- | --- | --- | --- |");
    for (const finding of findings) {
      const at = findingLocation(project, finding);
      const where = finding.source === "dynamic" ? "pentest" : at.line ? `${at.path}:${at.line}` : at.path;
      lines.push(`| ${finding.severity} | **${cell(finding.title)}** — ${cell(finding.detail)} | ${cell(where)} | ${cell(finding.fix)} |`);
    }
    lines.push("");
    const failed = [...report.tests, ...report.attacks].filter((result) => !result.pass);
    if (failed.length > 0) {
      lines.push("<details><summary>Failed cases</summary>", "");
      for (const result of failed) lines.push(`- \`${result.id}\` (${result.kind}): ${cell(result.detail)}`);
      lines.push("", "</details>", "");
    }
  }
  return lines.join("\n");
}

export function toJson(reports: ProjectReport[], generatedAt = new Date()): string {
  return JSON.stringify(
    {
      tool: "script-range",
      generatedAt: generatedAt.toISOString(),
      projects: reports.map((report) => ({
        name: report.project.name,
        findings: report.findings.map((finding) => ({ ...finding, location: findingLocation(report.project, finding) })),
        tests: report.tests.map(({ id, pass, detail }) => ({ id, pass, detail })),
        attacks: report.attacks.map(({ id, pass, detail }) => ({ id, pass, detail })),
        coverage: coverageOf(report),
      })),
    },
    null,
    2,
  );
}

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub's security-severity scale (0–10) drives its Critical/High/Medium/Low labels. */
const SECURITY_SEVERITY: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0" };

/**
 * SARIF 2.1.0. `root` is prefixed to file paths so GitHub can place the
 * results on the right files (the scanned folder, relative to the repo root).
 */
export function toSarif(reports: ProjectReport[], options: { root?: string; version?: string } = {}): string {
  const root = (options.root ?? "").replace(/\\/g, "/").replace(/^\.\/?/, "").replace(/\/?$/, "/").replace(/^\/$/, "");
  const rules = new Map<string, { finding: Finding }>();
  const results: unknown[] = [];
  for (const report of reports) {
    for (const finding of report.findings) {
      const ruleId = `${finding.source}/${finding.rule}`;
      const prior = rules.get(ruleId);
      if (!prior || RANK[finding.severity] < RANK[prior.finding.severity]) rules.set(ruleId, { finding });
      const at = findingLocation(report.project, finding);
      results.push({
        ruleId,
        level: SARIF_LEVEL[finding.severity],
        message: { text: `${finding.title}. ${finding.detail}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `${root}${at.path}` },
              ...(at.line ? { region: { startLine: at.line } } : {}),
            },
          },
        ],
        partialFingerprints: { scriptRange: `${report.project.name}|${ruleId}|${finding.title}|${at.path}` },
        properties: { "security-severity": SECURITY_SEVERITY[finding.severity], project: report.project.name },
      });
    }
  }
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Script Range",
              informationUri: "https://github.com/duli1982/Script-Range",
              version: options.version ?? "0.0.0",
              rules: [...rules].map(([id, { finding }]) => ({
                id,
                name: finding.rule,
                shortDescription: { text: finding.title },
                help: { text: finding.fix },
                defaultConfiguration: { level: SARIF_LEVEL[finding.severity] },
                properties: {
                  "security-severity": SECURITY_SEVERITY[finding.severity],
                  tags: ["security", "apps-script", finding.source === "dynamic" ? "pentest" : "static"],
                },
              })),
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

/** A project file for sharing or backup; round-trips through parseProjectFile. */
export function toProjectFile(projects: Project[]): string {
  return JSON.stringify({ format: "script-range-project", version: 1, projects }, null, 2);
}

export function parseProjectFile(text: string): Project[] {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("That file is not JSON.");
  }
  const record = data as { format?: string; projects?: unknown; source?: unknown };
  const list = record.format === "script-range-project" ? record.projects : typeof record.source === "string" ? [data] : null;
  if (!Array.isArray(list) || list.length === 0) throw new Error("No Script Range projects in that file.");
  return list.map((item, index) => {
    const project = item as Partial<Project>;
    if (typeof project.source !== "string" || !project.manifest || !project.fixture || !project.session) {
      throw new Error(`Project ${index + 1} is missing source, manifest, fixture or session.`);
    }
    return {
      ...project,
      id: `${slug(project.name ?? "imported")}-${Math.random().toString(36).slice(2, 7)}`,
      name: project.name ?? "Imported project",
      summary: project.summary ?? "",
      tests: Array.isArray(project.tests) ? project.tests : [],
      attacks: Array.isArray(project.attacks) ? project.attacks : [],
    } as Project;
  });
}
