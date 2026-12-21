import { runJob, type Job } from "./run-job.ts";

self.onmessage = (event: MessageEvent<Job>) => {
  try {
    const results = runJob(event.data);
    self.postMessage({ ok: true as const, results });
  } catch (error) {
    self.postMessage({
      ok: false as const,
      error: error instanceof Error ? error.message : String(error),
    });
  }
};
