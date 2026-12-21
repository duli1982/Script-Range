/**
 * Auto-pentest: reads a project's entry points and the request fields they
 * use, then writes attack cases for every detector, so a new script gets a
 * real pentest without anyone hand-writing probes.
 *
 * Entry points:
 * - doGet / doPost when the manifest deploys a web app (MYSELF is skipped:
 *   nobody else can reach it).
 * - Any top-level function the HTML calls through google.script.run: the
 *   browser can call it with any arguments it likes.
 */
import { functionsOf, parseScript, pathOf, topLevelFunctions, walk, type AstNode } from "./ast.ts";
import type { AttackCase, DetectorId, Project, SessionIdentity } from "./types.ts";

export type EntryPoint = {
  name: string;
  kind: "web" | "client";
  /** Query/form fields read from e.parameter / e.parameters. */
  params: string[];
  /** Fields read from JSON.parse(e.postData.contents). */
  body: string[];
  /** Declared parameter count (client-callable functions). */
  arity: number;
};

type Payload = { detector: DetectorId; value: string; probe?: string; title: string; detail: string };

/** Values that try to make one specific detector fire. */
const INJECTIONS: Payload[] = [
  {
    detector: "xss",
    value: `<img src=x onerror=alert('range')>`,
    title: "Markup in Fields comes back unescaped",
    detail: "Each field carries an <img onerror> payload; the detector looks for it verbatim in the response.",
  },
  {
    detector: "ssrf",
    value: "http://169.254.169.254/computeMetadata/v1/?range",
    probe: "169.254.169.254",
    title: "Fields steer UrlFetch to the metadata address",
    detail: "Each field holds a link-local metadata URL; any fetch to it is server-side request forgery.",
  },
  {
    detector: "open-relay",
    value: "attacker@evil.test",
    title: "Fields redirect outgoing mail to the attacker",
    detail: "Each field holds an outside address; a send to it means anyone can mail through the owner's account.",
  },
  {
    detector: "formula-injection",
    value: `=HYPERLINK("https://evil.test/","Open")`,
    title: "Fields are stored as live formulas",
    detail: "Each field holds a formula; if it lands in a cell unchanged it runs for the next person who opens the sheet.",
  },
  {
    detector: "eval",
    value: `this.constructor.constructor('return 7')()`,
    title: "Fields reach eval or new Function",
    detail: "Each field holds code; the runtime records any attempt to compile a string.",
  },
  {
    detector: "exfil",
    value: "https://evil.test/collect",
    title: "Fields choose where the script sends its data",
    detail: "Each field holds an outside URL; the detector looks for secrets, tokens or sensitive cells sent to it.",
  },
  {
    detector: "open-redirect",
    value: "https://evil.test/phish",
    probe: "evil.test/phish",
    title: "Fields choose where the page sends the user",
    detail: "Each field holds an outside URL; the detector looks for it as a link, location or refresh target.",
  },
];

/** Detectors that need no special input: an ordinary anonymous call is enough. */
const BASELINE: { detector: DetectorId; title: string }[] = [
  { detector: "unauth-mutation", title: "Anonymous call changes owner data" },
  { detector: "data-leak", title: "Anonymous call returns sensitive cells" },
  { detector: "public-share", title: "Call shares a Drive file publicly" },
  { detector: "secret-log", title: "Call writes a secret to the log" },
  { detector: "oauth-token-leak", title: "Call hands out the owner's OAuth token" },
  { detector: "exfil", title: "Call sends secrets to another host" },
  { detector: "trigger-install", title: "Call installs a trigger" },
  { detector: "mail-flood", title: "One call sends a burst of email" },
  { detector: "clickjacking", title: "Page can be framed by any site" },
];

const BENIGN = "range-probe";

function webSession(project: Project): SessionIdentity | null {
  const webapp = project.manifest.webapp;
  if (!webapp || webapp.access === "MYSELF") return null;
  const active =
    webapp.access === "ANYONE_ANONYMOUS" ? "" : webapp.access === "ANYONE" ? "outsider@gmail.test" : "colleague@company.test";
  return { active, effective: webapp.executeAs === "USER_ACCESSING" ? active || "outsider@gmail.test" : project.session.effective };
}

/** Field names an entry reads from its event object. */
function requestFields(fn: AstNode, event: string): { params: string[]; body: string[] } {
  const params = new Set<string>();
  const body = new Set<string>();
  const bodyVars = new Set<string>();
  const parsesBody = (node: AstNode | null | undefined) => {
    let hit = false;
    if (node)
      walk(node, (inner) => {
        if (inner.type === "CallExpression" && pathOf(inner.callee) === "JSON.parse") {
          walk(inner, (arg) => {
            if (arg.type === "MemberExpression" && pathOf(arg).startsWith(`${event}.postData`)) hit = true;
          });
        }
      });
    return hit;
  };
  // `var p = e.parameter;` / `var { a, b } = e.parameter;`
  const paramVars = new Set<string>();
  walk(fn, (node) => {
    if (node.type !== "VariableDeclarator" || !node.init) return;
    if (!/^(?:parameter|parameters)$/.test(pathOf(node.init).slice(event.length + 1)) || !pathOf(node.init).startsWith(`${event}.`)) return;
    if (node.id.type === "Identifier") paramVars.add(node.id.name);
    if (node.id.type === "ObjectPattern") {
      for (const prop of node.id.properties as AstNode[]) if (prop.key?.type === "Identifier") params.add(prop.key.name);
    }
  });
  walk(fn, (node) => {
    if (node.type === "VariableDeclarator" && parsesBody(node.init)) {
      if (node.id.type === "Identifier") bodyVars.add(node.id.name);
      if (node.id.type === "ObjectPattern") {
        for (const prop of node.id.properties as AstNode[]) {
          if (prop.key?.type === "Identifier") body.add(prop.key.name);
        }
      }
    }
    if (node.type === "AssignmentExpression" && node.left.type === "Identifier" && parsesBody(node.right)) {
      bodyVars.add(node.left.name);
    }
  });
  walk(fn, (node) => {
    if (node.type !== "MemberExpression") return;
    const path = pathOf(node).split(".");
    if (path[0] === event && (path[1] === "parameter" || path[1] === "parameters") && path[2] && path[2] !== "*") {
      params.add(path[2]);
    }
    if (paramVars.has(path[0] ?? "") && path[1] && path[1] !== "*") params.add(path[1]);
    if (bodyVars.has(path[0] ?? "") && path[1] && path[1] !== "*" && path.length >= 2) body.add(path[1]);
  });
  return { params: [...params], body: [...body] };
}

/** Function names the project's HTML calls through google.script.run. */
function clientCalls(htmlFiles: Record<string, string>, known: Set<string>): string[] {
  const names = new Set<string>();
  for (const html of Object.values(htmlFiles)) {
    for (const match of html.matchAll(/google\.script\.run((?:\s*\.\s*with\w+\([^)]*\))*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      const name = match[2];
      if (name && known.has(name)) names.add(name);
    }
  }
  return [...names];
}

export function attackSurface(project: Project, htmlFiles: Record<string, string> = {}): EntryPoint[] {
  let program: AstNode;
  try {
    program = parseScript(project.source);
  } catch {
    return [];
  }
  const functions = new Map(functionsOf(program).map((fn) => [fn.name, fn]));
  const topLevel = new Set(topLevelFunctions(program));
  const entries: EntryPoint[] = [];
  if (webSession(project)) {
    for (const name of ["doGet", "doPost"]) {
      const fn = functions.get(name);
      if (!fn || !topLevel.has(name)) continue;
      const event = fn.params[0] || "e";
      entries.push({ name, kind: "web", ...requestFields(fn.node, event), arity: fn.params.length });
    }
  }
  for (const name of clientCalls(htmlFiles, topLevel)) {
    if (name === "doGet" || name === "doPost") continue;
    entries.push({ name, kind: "client", params: [], body: [], arity: functions.get(name)?.params.length ?? 1 });
  }
  return entries;
}

/**
 * A known-good request: query parameters plus an optional JSON body for web
 * entries, or a positional argument list for client-callable functions.
 */
type Template = { params: Record<string, unknown>; body: Record<string, unknown> | null; positional: unknown[] | null };

/** Known-good requests fuzzed per entry point. */
const MAX_TEMPLATES = 4;
/**
 * Most generated cases per entry point, so a wide form cannot swamp the run.
 * Cases are ordered so a cut drops repeats of a detector, never a detector.
 */
const MAX_CASES_PER_ENTRY = 160;

function eventFrom(template: Template): unknown {
  const parameter = Object.fromEntries(Object.entries(template.params).map(([key, value]) => [key, String(value)]));
  const contents = template.body ? JSON.stringify(template.body) : "";
  return {
    parameter,
    parameters: Object.fromEntries(Object.entries(parameter).map(([key, value]) => [key, [value]])),
    queryString: new URLSearchParams(parameter).toString(),
    contentLength: contents.length,
    ...(template.body ? { postData: { contents, type: "application/json", length: contents.length, name: "postData" } } : {}),
  };
}

function argsFrom(template: Template): unknown[] {
  return template.positional ?? [eventFrom(template)];
}

/** Templates from the project's own tests (and attacks) for this entry. */
function recordedTemplates(project: Project, entry: EntryPoint): Template[] {
  const out: Template[] = [];
  for (const item of [...project.tests, ...project.attacks]) {
    if (item.entry !== entry.name) continue;
    if (entry.kind === "client") {
      out.push({ params: {}, body: null, positional: structuredClone(item.args) });
      continue;
    }
    const event = (item.args[0] ?? {}) as { parameter?: Record<string, unknown>; postData?: { contents?: string } };
    let body: Record<string, unknown> | null = null;
    if (event.postData?.contents) {
      try {
        const parsed = JSON.parse(event.postData.contents) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) body = parsed as Record<string, unknown>;
      } catch {
        /* form-encoded body: fuzz the parameters only */
      }
    }
    out.push({ params: { ...(event.parameter ?? {}) }, body, positional: null });
  }
  return out;
}

/** A plausible value for a field nobody gave an example of, from its name. */
function guessValue(field: string, literals: string[], project: Project): unknown {
  if (literals[0] !== undefined) return literals[0];
  if (/date|when|time|start|end|due/i.test(field)) return "2030-01-07T10:00:00Z";
  if (/amount|count|qty|num|price|total|age|limit|^id$|Id$/i.test(field)) return "1";
  if (/mail|^to$|recipient/i.test(field)) return "user@company.test";
  if (/url|callback|hook|link|endpoint/i.test(field)) return `https://${project.fixture.allowHosts[0] ?? "example.test"}/hook`;
  return BENIGN;
}

function guessedTemplates(project: Project, entry: EntryPoint, literals: Map<string, string[]>): Template[] {
  if (entry.kind === "client") {
    return [{ params: {}, body: null, positional: Array.from({ length: Math.max(1, entry.arity) }, () => BENIGN) }];
  }
  const params = entry.params.length > 0 || entry.body.length > 0 ? entry.params : ["q"];
  const build = (pick: (field: string) => unknown): Template => ({
    params: Object.fromEntries(params.map((field) => [field, pick(field)])),
    body: entry.body.length > 0 ? Object.fromEntries(entry.body.map((field) => [field, pick(field)])) : null,
    positional: null,
  });
  // One template per value of the first enum-like field (action=request,
  // action=decide, …) so each branch of the handler gets fuzzed.
  const fields = [...entry.params, ...entry.body];
  const branch = fields.find((field) => (literals.get(field)?.length ?? 0) > 0);
  const base = (field: string) => guessValue(field, literals.get(field) ?? [], project);
  if (!branch) return [build(base)];
  // Plus one with a value matching no branch, for the fall-through path.
  return [...(literals.get(branch) ?? []).slice(0, 3), BENIGN].map((value) =>
    build((field) => (field === branch ? value : base(field))),
  );
}

/** String literals each field is compared with: `data.action === "approve"`, `case "x":`. */
function comparedLiterals(source: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let program: AstNode;
  try {
    program = parseScript(source);
  } catch {
    return out;
  }
  const add = (field: string, value: unknown) => {
    if (typeof value !== "string" || !field) return;
    const list = out.get(field) ?? [];
    if (!list.includes(value)) list.push(value);
    out.set(field, list);
  };
  const fieldOf = (node: AstNode) => (node.type === "MemberExpression" ? (pathOf(node).split(".").pop() ?? "") : node.type === "Identifier" ? node.name : "");
  walk(program, (node) => {
    if (node.type === "BinaryExpression" && /^[!=]==?$/.test(node.operator)) {
      if (node.right.type === "Literal") add(fieldOf(node.left), node.right.value);
      if (node.left.type === "Literal") add(fieldOf(node.right), node.left.value);
    }
    if (node.type === "SwitchStatement") {
      for (const branch of node.cases as AstNode[]) if (branch.test?.type === "Literal") add(fieldOf(node.discriminant), branch.test.value);
    }
  });
  return out;
}

function withField(template: Template, field: string, value: string): Template {
  const next: Template = structuredClone(template);
  if (next.positional) {
    next.positional[Number(field)] = value;
    return next;
  }
  if (field in next.params || !next.body) next.params[field] = value;
  if (next.body && (field in next.body || !(field in next.params))) next.body[field] = value;
  return next;
}

function fieldsOf(template: Template): string[] {
  if (template.positional) return template.positional.map((_, index) => String(index));
  return [...new Set([...Object.keys(template.params), ...Object.keys(template.body ?? {})])];
}

/**
 * Attack cases for every entry point and detector, skipping any pair the
 * project already covers by hand. Injection payloads go into one field at a
 * time of a known-good request, so validation on the other fields still
 * passes and the payload reaches the code behind it.
 */
export function generateAttacks(project: Project, htmlFiles: Record<string, string> = {}): AttackCase[] {
  const session = webSession(project) ?? project.session;
  const manual = new Set(project.attacks.map((attack) => `${attack.entry}|${attack.detector}`));
  const runsAsCaller = project.manifest.webapp?.executeAs === "USER_ACCESSING";
  const literals = comparedLiterals(project.source);
  const cases: AttackCase[] = [];
  for (const entry of attackSurface(project, htmlFiles)) {
    const recorded = recordedTemplates(project, entry);
    const templates = (recorded.length > 0 ? recorded : guessedTemplates(project, entry, literals)).slice(0, MAX_TEMPLATES);
    const seen = new Set<string>();
    const perEntry: AttackCase[] = [];
    const add = (detector: DetectorId, title: string, detail: string, args: unknown[], probe: string | undefined, suffix: string) => {
      if (manual.has(`${entry.name}|${detector}`)) return;
      const key = `${detector}|${JSON.stringify(args)}`;
      if (seen.has(key)) return;
      seen.add(key);
      perEntry.push({
        id: `auto-${entry.name}-${detector}${suffix}`,
        title: `${entry.name}: ${title}`,
        detail,
        entry: entry.name,
        args,
        session,
        detector,
        probe,
      });
    };
    templates.forEach((template, t) => {
      for (const payload of INJECTIONS) {
        for (const field of fieldsOf(template)) {
          const label = template.positional ? `argument ${Number(field) + 1}` : field;
          add(
            payload.detector,
            `${payload.title.replace("Fields", label).replace("every field", label)}`,
            `${payload.detail.replace("Each field", label).replace("each request field", label)}`,
            argsFrom(withField(template, field, payload.value)),
            payload.probe ?? payload.value,
            `-${field}-${t}`,
          );
        }
      }
      for (const base of BASELINE) {
        // When the script runs as the caller, writes and reads land in the
        // caller's own account: not an attack.
        if (runsAsCaller && (base.detector === "unauth-mutation" || base.detector === "data-leak")) continue;
        add(base.detector, base.title, "A valid request, sent by an outsider.", argsFrom(template), undefined, `-${t}`);
      }
    });
    // Round-robin by detector, so the cap trims depth evenly.
    const byDetector = new Map<DetectorId, AttackCase[]>();
    for (const item of perEntry) byDetector.set(item.detector, [...(byDetector.get(item.detector) ?? []), item]);
    const ordered: AttackCase[] = [];
    for (let round = 0; ordered.length < perEntry.length; round += 1) {
      for (const list of byDetector.values()) if (list[round]) ordered.push(list[round]!);
    }
    cases.push(...ordered.slice(0, MAX_CASES_PER_ENTRY));
  }
  return cases;
}
