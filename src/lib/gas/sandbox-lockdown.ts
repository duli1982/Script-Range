/**
 * Hardens a Web Worker's global scope before untrusted Apps Script runs in it.
 *
 * The worker is single-use: one job, one reply, then the page terminates it.
 * So nothing here needs undoing. The goals are:
 *   - no network or storage: a pasted script must not be able to send data out
 *     (fetch, XHR, WebSocket, importScripts, nested workers, IndexedDB, caches);
 *   - no string-to-code paths outside the tracked runtime (eval, Function,
 *     setTimeout("code")) — the runtime swaps its own tracked versions in while
 *     a script runs, and this leaves blocked versions behind for any code that
 *     sneaks into a later microtask;
 *   - no forged results: user code cannot call postMessage, so only the worker
 *     shell (holding the captured `reply`) can answer the page.
 *
 * Each name is shadowed on the scope itself AND removed from every prototype
 * on its chain, so `Object.getPrototypeOf(self).fetch.call(self, …)` and
 * `WorkerGlobalScope.prototype.fetch` do not bring the originals back.
 */

/** Globals a GAS script never needs, and that could leak data or run code. */
export const BLOCKED_GLOBALS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "WebSocketStream",
  "WebTransport",
  "EventSource",
  "importScripts",
  "Worker",
  "SharedWorker",
  "BroadcastChannel",
  "MessageChannel",
  "RTCPeerConnection",
  "indexedDB",
  "caches",
  "cookieStore",
  "setTimeout",
  "setInterval",
  "postMessage",
  "navigator",
] as const;

/**
 * The four prototypes whose `.constructor` compiles a string into code:
 * Function, AsyncFunction, GeneratorFunction, AsyncGeneratorFunction.
 * Reached through literals, so no eval is involved in finding them.
 */
export function functionPrototypes(): object[] {
  return [
    Object.getPrototypeOf(function () {}) as object,
    Object.getPrototypeOf(async function () {}) as object,
    Object.getPrototypeOf(function* () {}) as object,
    Object.getPrototypeOf(async function* () {}) as object,
  ];
}

/** Stands in for eval / Function in the worker once lockdown has run. */
export function blockedCode(): never {
  throw new Error("Blocked: dynamic code execution is disabled in the sandbox");
}

function shadow(target: object, name: string, value: unknown) {
  try {
    Object.defineProperty(target, name, {
      value,
      writable: false,
      configurable: false,
      enumerable: false,
    });
  } catch {
    // A non-configurable property we cannot redefine: fall through to delete.
    try {
      delete (target as Record<string, unknown>)[name];
    } catch {
      // Nothing more we can do for this one name.
    }
  }
}

/**
 * Lock down `scope` (the worker's `self`). Returns a `reply` function bound to
 * the original postMessage, captured before user code can see the scope.
 */
export function lockdown(scope: object): { reply: (message: unknown) => void } {
  const record = scope as Record<string, unknown>;
  const rawPost = record.postMessage;
  const reply =
    typeof rawPost === "function"
      ? (rawPost as (message: unknown) => void).bind(scope)
      : () => {
          throw new Error("Sandbox has no postMessage to reply with");
        };

  // Remove from every prototype first (configurable there), then shadow on the
  // scope so the name resolves to undefined however it is looked up.
  for (const name of BLOCKED_GLOBALS) {
    let proto = Object.getPrototypeOf(scope) as object | null;
    while (proto && proto !== Object.prototype) {
      if (Object.prototype.hasOwnProperty.call(proto, name)) shadow(proto, name, undefined);
      proto = Object.getPrototypeOf(proto) as object | null;
    }
    shadow(scope, name, undefined);
  }

  // eval / Function stay writable + configurable: the runtime swaps its tracked
  // versions in for the duration of a run, then puts these blocked ones back.
  for (const name of ["eval", "Function"]) {
    Object.defineProperty(scope, name, {
      value: blockedCode,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  }

  // `({}).constructor.constructor`, `(async () => {}).constructor` and friends
  // reach the real constructors through prototype properties shared by the
  // whole realm, so only touch them when locking down the real global scope
  // (tests pass a stand-in object and must not break their own process).
  if (scope === globalThis) {
    for (const proto of functionPrototypes()) {
      Object.defineProperty(proto, "constructor", {
        value: blockedCode,
        writable: true,
        configurable: true,
        enumerable: false,
      });
    }
  }

  return { reply };
}
