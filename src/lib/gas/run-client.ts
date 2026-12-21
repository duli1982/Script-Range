import { TIME_BUDGET_MS } from "./runtime.ts";
import { failedResult, type Job, type JobCase } from "./run-job.ts";
import type { CaseResult } from "./types.ts";

type WorkerReply = { ok: true; results: CaseResult[] } | { ok: false; error: string };

/** The slice of the Worker API this module uses, so tests can fake it. */
export type SandboxWorker = {
  onmessage: ((event: MessageEvent<WorkerReply>) => void) | null;
  onerror: ((event: unknown) => void) | null;
  postMessage(message: Job): void;
  terminate(): void;
};

export type RunOptions = {
  /** Builds one isolated worker. Defaults to the real sandbox worker. */
  createWorker?: () => SandboxWorker;
  /** How long one case may run before its worker is killed. */
  timeoutMs?: number;
  /** How many case workers run at the same time. */
  concurrency?: number;
};

/** A bit longer than the runtime's own clock, so its clean error wins if it can. */
export const CASE_TIMEOUT_MS = TIME_BUDGET_MS + 1_000;
const DEFAULT_CONCURRENCY = 4;

function defaultWorker(): SandboxWorker {
  // Kept literal so Vite bundles the worker file.
  return new Worker(new URL("./sandbox.worker.ts", import.meta.url), {
    type: "module",
  }) as unknown as SandboxWorker;
}

/**
 * Run every case of a job, each in its own throwaway Web Worker.
 *
 * Untrusted script code never runs on the page: if a worker cannot start,
 * errors, or hangs (`while (true) {}`), that one case is reported as failed and
 * the worker is terminated. One hung case no longer takes the others with it.
 */
export async function runJobSafe(job: Job, options: RunOptions = {}): Promise<CaseResult[]> {
  const createWorker =
    options.createWorker ?? (typeof Worker === "undefined" ? undefined : defaultWorker);
  if (!createWorker) {
    return job.cases.map((item) =>
      failedResult(item, "Sandbox unavailable: this browser cannot start Web Workers"),
    );
  }
  const timeoutMs = options.timeoutMs ?? CASE_TIMEOUT_MS;
  const concurrency = Math.max(1, options.concurrency ?? DEFAULT_CONCURRENCY);

  const results: CaseResult[] = new Array(job.cases.length);
  let next = 0;
  async function lane() {
    while (next < job.cases.length) {
      const index = next;
      next += 1;
      const item = job.cases[index]!;
      results[index] = await runCaseInWorker(job, item, createWorker!, timeoutMs);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, job.cases.length) }, lane));
  return results;
}

function runCaseInWorker(
  job: Job,
  item: JobCase,
  createWorker: () => SandboxWorker,
  timeoutMs: number,
): Promise<CaseResult> {
  return new Promise((resolve) => {
    let worker: SandboxWorker;
    try {
      worker = createWorker();
    } catch (error) {
      resolve(failedResult(item, `Sandbox failed to start: ${messageOf(error)}`));
      return;
    }
    let settled = false;
    const finish = (result: CaseResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate();
      resolve(result);
    };
    const timer = setTimeout(() => {
      finish(
        failedResult(
          item,
          `Stopped after ${timeoutMs} ms: the code never finished (possible infinite loop)`,
        ),
      );
    }, timeoutMs);
    worker.onmessage = (event) => {
      const reply = event.data;
      if (!reply.ok) {
        finish(failedResult(item, `Sandbox error: ${reply.error}`));
        return;
      }
      const result = reply.results.find((candidate) => candidate.id === item.id);
      finish(result ?? failedResult(item, "Sandbox returned no result for this case"));
    };
    worker.onerror = () => finish(failedResult(item, "Sandbox failed to start"));
    worker.postMessage({ ...job, cases: [item] });
  });
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
