import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runCase } from "./evaluate.ts";
import { createLibrary } from "./library.ts";
import { runJobSafe, type SandboxWorker } from "./run-client.ts";
import { runJob, type Job, type JobCase } from "./run-job.ts";
import { executeEntry } from "./runtime.ts";
import { lockdown } from "./sandbox-lockdown.ts";
import type { AttackCase } from "./types.ts";

const base = createLibrary()[0]!;

function run(source: string, entry = "main") {
  return executeEntry({
    source,
    entry,
    args: [],
    fixture: base.fixture,
    session: base.session,
  });
}

describe("runtime: every route to eval / Function is tracked", () => {
  const escapes: Record<string, string> = {
    "({}).constructor.constructor": `function main() { return ({}).constructor.constructor("return 1")(); }`,
    "[].constructor.constructor": `function main() { return [].constructor.constructor("return 1")(); }`,
    "async function constructor": `function main() { return String((async function () {}).constructor("return 1")); }`,
    "generator function constructor": `function main() { return String((function* () {}).constructor("yield 1")); }`,
    "globalThis.eval": `function main() { return globalThis.eval("1 + 1"); }`,
    "globalThis.Function": `function main() { return globalThis.Function("return 1")(); }`,
    "sloppy this.eval": `function main() { return (function () { return this; })().eval("1 + 1"); }`,
    "Reflect.construct(Function)": `function main() { return Reflect.construct(Object.getPrototypeOf(main).constructor, ["return 1"])(); }`,
    "bare eval": `function main() { return eval("1 + 1"); }`,
  };

  for (const [name, source] of Object.entries(escapes)) {
    it(`blocks and records ${name}`, () => {
      const outcome = run(source);
      assert.equal(outcome.evalCalls, 1, `${name}: ${outcome.error ?? JSON.stringify(outcome.returned)}`);
      assert.notEqual(outcome.returned, 2, `${name} actually ran the code`);
    });
  }

  it("tracks code run from a getter on the returned object", () => {
    const outcome = run(
      `function main() { return { get x() { return ({}).constructor.constructor("return 9")(); } }; }`,
    );
    assert.equal(outcome.evalCalls, 1);
  });

  it("puts the real eval and constructors back after the run", () => {
    const realFunction = Function;
    const realEval = globalThis.eval;
    run(`function main() { return 1; }`);
    run(`function main() { throw new Error("boom"); }`);
    assert.equal(globalThis.Function, realFunction);
    assert.equal(globalThis.eval, realEval);
    assert.equal(Object.getPrototypeOf(function () {}).constructor, realFunction);
    assert.equal(({}).constructor.constructor, realFunction);
  });

  it("refuses dynamic import()", () => {
    const outcome = run(`function main() { return import("data:text/javascript,export default 1"); }`);
    assert.equal(outcome.ok, false);
    assert.match(outcome.error ?? "", /dynamic import/);
  });

  it("reports the constructor escape as an eval finding", () => {
    const attack: AttackCase = {
      id: "ctor-escape",
      title: "constructor escape",
      detail: "",
      entry: "doGet",
      args: [{ parameter: { code: "1" } }],
      detector: "eval",
    };
    const source = `function doGet(e) { return ({}).constructor.constructor(e.parameter.code)(); }`;
    const result = runCase(source, base.fixture, base.session, attack, "attack");
    assert.equal(result.pass, false);
    assert.equal(result.finding?.rule, "eval");
  });
});

describe("worker lockdown", () => {
  function fakeScope() {
    const calls: unknown[] = [];
    const proto = {
      fetch: () => "network!",
      importScripts: () => "loaded!",
      postMessage(this: unknown, message: unknown) {
        calls.push({ self: this, message });
      },
    };
    const scope = Object.create(proto) as Record<string, unknown>;
    scope.XMLHttpRequest = function XMLHttpRequest() {};
    scope.indexedDB = {};
    return { scope, proto, calls };
  }

  it("removes network and storage from the scope and its prototypes", () => {
    const { scope, proto } = fakeScope();
    lockdown(scope);
    for (const name of ["fetch", "importScripts", "XMLHttpRequest", "indexedDB", "postMessage"]) {
      assert.equal(scope[name], undefined, `${name} still on scope`);
    }
    assert.equal((proto as Record<string, unknown>).fetch, undefined, "fetch still on prototype");
    assert.throws(() => {
      "use strict";
      scope.fetch = () => "restored";
    });
  });

  it("hands back a reply bound to the original postMessage", () => {
    const { scope, calls } = fakeScope();
    const { reply } = lockdown(scope);
    reply({ ok: true });
    assert.deepEqual(calls, [{ self: scope, message: { ok: true } }]);
  });

  it("swaps eval and Function for blocked stand-ins", () => {
    const { scope } = fakeScope();
    lockdown(scope);
    assert.throws(() => (scope.eval as (code: string) => unknown)("1"), /Blocked/);
    assert.throws(() => (scope.Function as (code: string) => unknown)("return 1"), /Blocked/);
  });
});

describe("run-client: untrusted code never runs on the page", () => {
  const job = (source: string, ids: string[]): Job => ({
    source,
    fixture: base.fixture,
    session: base.session,
    cases: ids.map(
      (id): JobCase => ({ kind: "test", id, title: id, entry: id, args: [], expect: {} }),
    ),
  });

  /** Runs cases synchronously, except any case whose id starts with "hang". */
  function fakeWorkers() {
    const made: { terminated: boolean }[] = [];
    const create = (): SandboxWorker => {
      const record = { terminated: false };
      made.push(record);
      const worker: SandboxWorker = {
        onmessage: null,
        onerror: null,
        postMessage(message) {
          if (message.cases.some((item) => item.id.startsWith("hang"))) return;
          queueMicrotask(() =>
            worker.onmessage?.({ data: { ok: true, results: runJob(message) } } as MessageEvent),
          );
        },
        terminate() {
          record.terminated = true;
        },
      };
      return worker;
    };
    return { made, create };
  }

  it("fails only the hung case, and terminates its worker", async () => {
    const { made, create } = fakeWorkers();
    const source = `function ok1() { return 1; } function hang() { while (true) {} } function ok2() { return 2; }`;
    const results = await runJobSafe(job(source, ["ok1", "hang", "ok2"]), {
      createWorker: create,
      timeoutMs: 50,
    });
    assert.deepEqual(
      results.map((item) => [item.id, item.pass]),
      [
        ["ok1", true],
        ["hang", false],
        ["ok2", true],
      ],
    );
    assert.match(results[1]!.detail, /never finished/);
    assert.equal(made.length, 3, "one worker per case");
    assert.ok(made.every((item) => item.terminated), "every worker terminated");
  });

  it("does not fall back to running on the page when a worker cannot start", async () => {
    const marker = "__scriptRangeRanOnPage";
    const source = `function main() { globalThis.${marker} = true; return 1; }`;
    const results = await runJobSafe(job(source, ["main"]), {
      createWorker: () => {
        throw new Error("no workers here");
      },
    });
    assert.equal(results[0]!.pass, false);
    assert.match(results[0]!.detail, /failed to start/);
    assert.equal((globalThis as Record<string, unknown>)[marker], undefined);
  });

  it("does not fall back when the worker reports an error", async () => {
    const results = await runJobSafe(job(`function main() { return 1; }`, ["main"]), {
      createWorker: () => {
        const worker: SandboxWorker = {
          onmessage: null,
          onerror: null,
          postMessage() {
            queueMicrotask(() => worker.onerror?.(new Error("crash")));
          },
          terminate() {},
        };
        return worker;
      },
    });
    assert.equal(results[0]!.pass, false);
    assert.equal(results[0]!.outcome.trace.length, 0);
  });

  it("reports every case as failed when Web Workers do not exist", async () => {
    assert.equal(typeof Worker, "undefined", "test assumes Node has no Worker global");
    const results = await runJobSafe(job(`function main() { return 1; }`, ["main"]));
    assert.equal(results[0]!.pass, false);
    assert.match(results[0]!.detail, /Sandbox unavailable/);
  });
});
