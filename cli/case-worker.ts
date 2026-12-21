/**
 * One sandboxed case, in a Node worker thread: the CLI's counterpart to
 * src/lib/gas/sandbox.worker.ts. The worker is single-use and killed by the
 * parent if it runs past its deadline.
 *
 * Before any user code runs, the browser lockdown is applied (no fetch,
 * timers, eval, Function constructors, postMessage) plus Node's own ways
 * out: `process` (process.getBuiltinModule("child_process") is a shell),
 * Buffer, setImmediate. The reply channel is captured first.
 */
import { parentPort, workerData } from "node:worker_threads";
import { lockdown } from "../src/lib/gas/sandbox-lockdown.ts";
import { runJob, type Job } from "../src/lib/gas/run-job.ts";

const port = parentPort;
if (!port) throw new Error("case-worker must run as a worker thread");
const send = port.postMessage.bind(port);
const job = workerData as Job;

/** Node globals a GAS script never needs and that reach the host. */
const NODE_BLOCKED = ["process", "Buffer", "setImmediate", "clearImmediate", "require", "module", "global"] as const;

lockdown(globalThis);
for (const name of NODE_BLOCKED) {
  try {
    Object.defineProperty(globalThis, name, { value: undefined, writable: false, configurable: false });
  } catch {
    try {
      delete (globalThis as Record<string, unknown>)[name];
    } catch {
      /* not present */
    }
  }
}

try {
  send({ ok: true, results: runJob(job) });
} catch (error) {
  send({ ok: false, error: error instanceof Error ? error.message : String(error) });
}
