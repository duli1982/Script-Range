#!/usr/bin/env node
/**
 * Script Range CLI: scan Apps Script projects in CI.
 *
 *   node cli/script-range.ts <path>... [--format sarif|markdown|json] [--output file]
 *                            [--fail-on critical|high|medium|low|none] [--root dir] [--static-only]
 *
 * <path> is a clasp-style folder (appsscript.json + .gs/.js/.html, found at any
 * depth) or a .range.json project file exported from the web app. Every case
 * (tests, hand-written attacks, generated attacks) runs in its own locked-down
 * worker thread with a deadline. Exit code 1 when a finding is at or above
 * --fail-on (default: high), 2 on usage or input errors.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { basename, join, relative, resolve } from "node:path";
import { Worker } from "node:worker_threads";
import { analyzeSource } from "../src/lib/gas/analyze.ts";
import { htmlFilesOf, isRangeFile, projectsFromTree, type ImportedText } from "../src/lib/gas/import-folder.ts";
import { dedupeFindings, parseProjectFile, toJson, toMarkdown, toSarif, type ProjectReport } from "../src/lib/gas/report.ts";
import { casesFor, failedResult, type Job, type JobCase } from "../src/lib/gas/run-job.ts";
import { TIME_BUDGET_MS } from "../src/lib/gas/runtime.ts";
import type { CaseResult, Project, Severity } from "../src/lib/gas/types.ts";

const CASE_TIMEOUT_MS = TIME_BUDGET_MS + 1500;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SKIP_DIRS = new Set(["node_modules", ".git", ".cloudflare", "dist", ".wrangler"]);

type Options = {
  paths: string[];
  format: "sarif" | "markdown" | "json";
  output?: string;
  failOn: Severity | "none";
  root?: string;
  staticOnly: boolean;
};

class UsageError extends Error {}

function parseArgs(argv: string[]): Options {
  const options: Options = { paths: [], format: "markdown", failOn: "high", staticOnly: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const value = () => {
      const next = argv[++i];
      if (next === undefined) throw new UsageError(`${arg} needs a value`);
      return next;
    };
    if (arg === "--format") {
      const format = value();
      if (format !== "sarif" && format !== "markdown" && format !== "json") throw new UsageError(`unknown format ${format}`);
      options.format = format;
    } else if (arg === "--output" || arg === "-o") options.output = value();
    else if (arg === "--fail-on") {
      const level = value();
      if (level !== "none" && !SEVERITIES.includes(level as Severity)) throw new UsageError(`unknown severity ${level}`);
      options.failOn = level as Severity | "none";
    } else if (arg === "--root") options.root = value();
    else if (arg === "--static-only") options.staticOnly = true;
    else if (arg === "--help" || arg === "-h") throw new UsageError("");
    else if (arg.startsWith("-")) throw new UsageError(`unknown option ${arg}`);
    else options.paths.push(arg);
  }
  if (options.paths.length === 0) throw new UsageError("give at least one folder or .range.json file");
  return options;
}

function walkFolder(dir: string, base: string, out: ImportedText[]) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name) || name.startsWith(".")) continue;
    const full = join(dir, name);
    const stat = statSync(full);
    if (stat.isDirectory()) walkFolder(full, base, out);
    else {
      const path = relative(base, full).replace(/\\/g, "/");
      if (isRangeFile(path) && stat.size < 2_000_000) out.push({ path, text: readFileSync(full, "utf8") });
    }
  }
}

function load(path: string): Project[] {
  const full = resolve(path);
  const stat = statSync(full, { throwIfNoEntry: false });
  if (!stat) throw new UsageError(`${path} does not exist`);
  if (stat.isFile()) return parseProjectFile(readFileSync(full, "utf8"));
  const entries: ImportedText[] = [];
  walkFolder(full, full, entries);
  const projects = projectsFromTree(entries, basename(full));
  if (projects.length === 0) throw new UsageError(`${path} has no .gs or .js files`);
  return projects;
}

function runCaseInWorker(job: Job): Promise<CaseResult> {
  const item = job.cases[0]!;
  return new Promise((done) => {
    const worker = new Worker(new URL("./case-worker.ts", import.meta.url), { workerData: job });
    const finish = (result: CaseResult) => {
      clearTimeout(timer);
      void worker.terminate();
      done(result);
    };
    const timer = setTimeout(
      () => finish(failedResult(item, `Stopped: did not finish within ${CASE_TIMEOUT_MS} ms (endless loop?)`)),
      CASE_TIMEOUT_MS,
    );
    worker.once("message", (message: { ok: boolean; results?: CaseResult[]; error?: string }) => {
      finish(message.ok && message.results?.[0] ? message.results[0] : failedResult(item, `Sandbox error: ${message.error ?? "no result"}`));
    });
    worker.once("error", (error) => finish(failedResult(item, `Sandbox error: ${error.message}`)));
  });
}

async function pool<T, R>(items: T[], size: number, task: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(size, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await task(items[index]!);
      }
    }),
  );
  return results;
}

async function scan(project: Project, staticOnly: boolean): Promise<ProjectReport> {
  const htmlFiles = htmlFilesOf(project.files);
  const staticFindings = analyzeSource(project.source, project.manifest, htmlFiles ?? {});
  if (staticOnly) return { project, findings: staticFindings, tests: [], attacks: [] };
  const cases: JobCase[] = casesFor(project, "all");
  const results = await pool(cases, Math.max(2, availableParallelism() - 1), (item) =>
    runCaseInWorker({ source: project.source, fixture: project.fixture, session: project.session, cases: [item], htmlFiles }),
  );
  const tests = results.filter((result) => result.kind === "test");
  const attacks = results.filter((result) => result.kind === "attack");
  const dynamic = attacks.flatMap((result) => (result.finding ? [result.finding] : []));
  return { project, findings: dedupeFindings([...staticFindings, ...dynamic]), tests, attacks };
}

async function main(): Promise<number> {
  let options: Options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    if (error instanceof UsageError) {
      if (error.message) process.stderr.write(`script-range: ${error.message}\n\n`);
      process.stderr.write(
        "usage: script-range <folder|file.range.json>... [--format sarif|markdown|json] [--output file]\n" +
          "                    [--fail-on critical|high|medium|low|none] [--root dir] [--static-only]\n",
      );
      return 2;
    }
    throw error;
  }

  let projects: Project[];
  try {
    projects = options.paths.flatMap(load);
  } catch (error) {
    process.stderr.write(`script-range: ${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }

  const reports: ProjectReport[] = [];
  for (const project of projects) {
    const started = Date.now();
    const report = await scan(project, options.staticOnly);
    reports.push(report);
    const held = report.attacks.filter((result) => result.pass).length;
    process.stderr.write(
      `${project.name}: ${report.findings.length} finding(s)` +
        (options.staticOnly ? "" : `, attacks held ${held}/${report.attacks.length}`) +
        ` (${Date.now() - started} ms)\n`,
    );
  }

  const root = options.root ?? (options.paths.length === 1 && statSync(options.paths[0]!).isDirectory() ? options.paths[0] : "");
  const text =
    options.format === "sarif" ? toSarif(reports, { root }) : options.format === "json" ? toJson(reports) : toMarkdown(reports);
  if (options.output) writeFileSync(options.output, text);
  else process.stdout.write(`${text}\n`);

  if (options.failOn === "none") return 0;
  const threshold = SEVERITIES.indexOf(options.failOn);
  const blocking = reports.flatMap((report) => report.findings).filter((finding) => SEVERITIES.indexOf(finding.severity) <= threshold);
  if (blocking.length > 0) {
    process.stderr.write(`script-range: ${blocking.length} finding(s) at ${options.failOn} or above\n`);
    return 1;
  }
  return 0;
}

process.exitCode = await main();
