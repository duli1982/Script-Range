import { runJob, type Job } from "./run-job.ts";
import type { CaseResult } from "./types.ts";

type WorkerReply = { ok: true; results: CaseResult[] } | { ok: false; error: string };

export async function runJobSafe(job: Job): Promise<CaseResult[]> {
  if (typeof Worker === "undefined") return runJob(job);
  try {
    return await runInWorker(job);
  } catch {
    return runJob(job);
  }
}

function runInWorker(job: Job): Promise<CaseResult[]> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./sandbox.worker.ts", import.meta.url), { type: "module" });
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new Error("Sandbox timed out"));
    }, 4000);
    worker.onmessage = (event: MessageEvent<WorkerReply>) => {
      clearTimeout(timer);
      worker.terminate();
      if (!event.data.ok) {
        reject(new Error(event.data.error));
        return;
      }
      resolve(event.data.results);
    };
    worker.onerror = () => {
      clearTimeout(timer);
      worker.terminate();
      reject(new Error("Sandbox failed to start"));
    };
    worker.postMessage(job);
  });
}
