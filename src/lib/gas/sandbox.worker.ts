import { runJob, type Job } from "./run-job.ts";
import { lockdown } from "./sandbox-lockdown.ts";

// Imports are evaluated first, so the runtime has already captured the real
// Function constructor it compiles scripts with. Everything after this line
// sees a scope with no network, no storage and no postMessage.
const { reply } = lockdown(self);

self.onmessage = (event: MessageEvent<Job>) => {
  try {
    const results = runJob(event.data);
    reply({ ok: true as const, results });
  } catch (error) {
    reply({
      ok: false as const,
      error: error instanceof Error ? error.message : String(error),
    });
  }
};
