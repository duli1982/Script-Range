import type { Finding, Manifest, Severity } from "./types.ts";
import {
  calleeName,
  FUNCTION_TYPES,
  functionsOf,
  lineOf,
  parseScript,
  pathOf,
  stringValue,
  topLevelFunctions,
  walk,
  type AstNode,
  type FunctionInfo,
} from "./ast.ts";
import { rawPrints } from "./templates.ts";

function finding(
  rule: string,
  severity: Severity,
  title: string,
  detail: string,
  fix: string,
  line?: number,
): Finding {
  return {
    id: `static-${rule}-${line ?? 0}`,
    rule,
    severity,
    title,
    detail,
    fix,
    line,
    source: "static",
  };
}

/** Known credential formats. Lookbehind keeps "task-list…" from matching "sk-". */
const SECRET_VALUE =
  /(?<![\w-])(?:(?:SG\.|sk_live_|rk_live_|sk-|AIza|xox[abpr]-|ya29\.|ghp_|gho_|github_pat_|glpat-)[\w.-]{8,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/;
/** Names that hold credentials. */
const SECRET_NAME = /api_?key|apikey|secret|token|passw(?:or)?d|credential|private_?key|auth_?key|signing_?key/i;
const PLACEHOLDER = /^(?:your|xxx|todo|changeme|replace|example|<)/i;
/** Calls whose result is no longer attacker-shaped HTML. */
const SANITIZER = /esc|sanitiz|encode|clean|purify|^(?:Number|parseInt|parseFloat|Boolean)$/i;

/** "Bearer abc…" is one credential, not a sentence. */
function looksLikeCredential(value: string): boolean {
  return value.length >= 8 && !PLACEHOLDER.test(value) && !/\s/.test(value.replace(/^(?:Bearer|Basic|Token)\s+/i, ""));
}

/** `x.constructor.constructor`, whatever `x` is (`({})`, `[]`, `"".sub`). */
function isConstructorChain(node: AstNode): boolean {
  const name = (member: AstNode) =>
    member.type === "MemberExpression" &&
    ((!member.computed && member.property.name === "constructor") || stringValue(member.property) === "constructor");
  return name(node) && name(node.object);
}
/** Members of the web-app event object that carry request data. */
const REQUEST_SEGMENT = /(^|\.)(parameter|parameters|postData|queryString)(\.|$)/;
const LOG_CALL = /^(?:Logger\.log|console\.(?:log|info|warn|error))$/;

type Ctx = {
  source: string;
  lines: string[];
  program: AstNode;
  functions: FunctionInfo[];
  found: Finding[];
  /** Variables (any scope) initialized with something secret. */
  secretVars: Set<string>;
  /** Identifiers bound once to a string literal (treated as constants). */
  constants: Map<string, string>;
};

function code(ctx: Ctx, line: number | undefined): string {
  return line ? (ctx.lines[line - 1] ?? "").trim() : "";
}

/** Literal strings and constant-bound names, minus anything reassigned later. */
function collectConstants(program: AstNode): Map<string, string> {
  const constants = new Map<string, string>();
  const reassigned = new Set<string>();
  walk(program, (node) => {
    if (node.type === "VariableDeclarator" && node.id.type === "Identifier") {
      const value = stringValue(node.init);
      if (value !== null) constants.set(node.id.name, value);
    }
    if (node.type === "AssignmentExpression" && node.left.type === "Identifier") reassigned.add(node.left.name);
  });
  for (const name of reassigned) constants.delete(name);
  return constants;
}

/** True if `expr` evaluates to a URL whose origin is fixed in the source. */
function fixedOrigin(expr: AstNode | null | undefined, ctx: Ctx): boolean {
  if (!expr) return false;
  const origin = /^https?:\/\/[^/\s?#]+(?:[/?#]|$)/i;
  const text = stringValue(expr);
  if (text !== null) return true;
  // A template literal or concatenation is fixed only if the host and the
  // slash after it are literal: `https://api.x.com/${id}` yes, `https://${h}` no.
  if (expr.type === "TemplateLiteral") return origin.test(expr.quasis[0]?.value.cooked ?? "") && /[/?#]/.test((expr.quasis[0]?.value.cooked ?? "").replace(/^https?:\/\//i, ""));
  if (expr.type === "Identifier") return ctx.constants.has(expr.name);
  if (expr.type === "BinaryExpression" && expr.operator === "+") {
    let left = expr;
    while (left.type === "BinaryExpression" && left.operator === "+") left = left.left;
    const start = stringValue(left) ?? (left.type === "Identifier" ? ctx.constants.get(left.name) : undefined);
    return typeof start === "string" && /^https?:\/\/[^/\s?#]+[/?#]/i.test(start);
  }
  return false;
}

/**
 * Lightweight intra-function taint: which variables carry data from `isSource`.
 * Flows through declarations, assignments (including +=), and member reads
 * of tainted roots. Sanitizer calls stop the flow.
 */
function taintOf(fn: AstNode, isSource: (node: AstNode) => boolean) {
  const tainted = new Set<string>();
  const reaches = (expr: AstNode | null | undefined): boolean => {
    if (!expr) return false;
    let hit = false;
    walk(expr, (node) => {
      if (hit) return false;
      if (node.type === "CallExpression" && SANITIZER.test(calleeName(node))) return false;
      if (FUNCTION_TYPES.has(node.type) && node !== expr) return false;
      if (isSource(node)) {
        hit = true;
        return false;
      }
      if (node.type === "Identifier" && tainted.has(node.name)) {
        hit = true;
        return false;
      }
      return true;
    });
    return hit;
  };
  // Two passes so loops and late declarations settle.
  for (let pass = 0; pass < 2; pass += 1) {
    walk(fn, (node) => {
      if (node.type === "VariableDeclarator" && node.init && reaches(node.init)) {
        if (node.id.type === "Identifier") tainted.add(node.id.name);
        if (node.id.type === "ObjectPattern") {
          for (const prop of node.id.properties as AstNode[]) {
            if (prop.value?.type === "Identifier") tainted.add(prop.value.name);
          }
        }
      }
      if (node.type === "AssignmentExpression" && node.left.type === "Identifier" && reaches(node.right)) {
        tainted.add(node.left.name);
      }
    });
  }
  return { tainted, reaches };
}

/** Variables holding a credential: secret literals, tokens, secret properties. */
function collectSecretVars(program: AstNode): Set<string> {
  const vars = new Set<string>();
  walk(program, (node) => {
    if (node.type !== "VariableDeclarator" || node.id.type !== "Identifier" || !node.init) return;
    const value = stringValue(node.init);
    const name = node.id.name as string;
    if (value !== null && (SECRET_VALUE.test(value) || (SECRET_NAME.test(name) && looksLikeCredential(value)))) {
      vars.add(name);
    }
    if (
      node.init.type === "CallExpression" &&
      (isTokenSource(node.init) ||
        (calleeName(node.init) === "getProperty" && SECRET_NAME.test(stringValue(node.init.arguments[0]) ?? "")))
    ) {
      vars.add(name);
    }
  });
  return vars;
}

const isRequestSource =(node: AstNode) => node.type === "MemberExpression" && REQUEST_SEGMENT.test(pathOf(node));
const isTokenSource = (node: AstNode) =>
  node.type === "CallExpression" && /^(getOAuthToken|getIdentityToken)$/.test(calleeName(node));

function lineRules(ctx: Ctx) {
  const reported = new Set<string>();
  const once = (rule: string, line: number | undefined) => {
    const key = `${rule}:${line}`;
    if (reported.has(key)) return false;
    reported.add(key);
    return true;
  };

  walk(ctx.program, (node) => {
    // Hard-coded credentials: by format anywhere, or by name with a literal value.
    const text = stringValue(node);
    if (node.type === "Literal" && text !== null && SECRET_VALUE.test(text) && once("hardcoded-secret", lineOf(node))) {
      ctx.found.push(
        finding(
          "hardcoded-secret",
          "critical",
          "Secret checked into the script",
          code(ctx, lineOf(node)),
          "Move the value to Script Properties (or Secret Manager) and read it at runtime. Rotate this key — it is already in source history.",
          lineOf(node),
        ),
      );
    }
    let named: { name: string; value: AstNode | null } | null = null;
    if (node.type === "VariableDeclarator" && node.id.type === "Identifier") named = { name: node.id.name, value: node.init };
    if (node.type === "Property" && !node.computed) named = { name: node.key.name ?? String(node.key.value), value: node.value };
    if (node.type === "AssignmentExpression") named = { name: pathOf(node.left).split(".").pop() ?? "", value: node.right };
    if (named) {
      const value = stringValue(named.value);
      if (value !== null && (SECRET_VALUE.test(value) || (SECRET_NAME.test(named.name) && looksLikeCredential(value)))) {
        if (!SECRET_VALUE.test(value) && once("hardcoded-secret", lineOf(node))) {
          ctx.found.push(
            finding(
              "hardcoded-secret",
              "critical",
              "Secret checked into the script",
              code(ctx, lineOf(node)),
              "Move the value to Script Properties and rotate it.",
              lineOf(node),
            ),
          );
        }
      }
    }

    // Dynamic code execution.
    const path = pathOf(node);
    if (
      ((node.type === "CallExpression" || node.type === "NewExpression") &&
        (/^(?:eval|Function)$/.test(pathOf(node.callee)) ||
          /\.(?:eval)$/.test(pathOf(node.callee)) ||
          (/^(?:setTimeout|setInterval)$/.test(pathOf(node.callee)) && stringValue(node.arguments[0]) !== null))) ||
      isConstructorChain(node)
    ) {
      if (once("eval", lineOf(node))) {
        ctx.found.push(
          finding(
            "eval",
            "critical",
            "Dynamic code execution",
            code(ctx, lineOf(node)),
            "Remove eval and new Function. They turn a request parameter into code running as the script owner.",
            lineOf(node),
          ),
        );
      }
    }

    // Public sharing.
    if (
      (node.type === "MemberExpression" && /(?:^|\.)Access\.ANYONE(?:_WITH_LINK)?$/.test(path)) ||
      (node.type === "CallExpression" &&
        calleeName(node) === "setSharing" &&
        /^ANYONE(?:_WITH_LINK)?$/.test(stringValue(node.arguments[0]) ?? ""))
    ) {
      if (once("public-share", lineOf(node))) {
        ctx.found.push(
          finding(
            "public-share",
            "critical",
            "Drive file shared with anyone",
            code(ctx, lineOf(node)),
            "Use DOMAIN or a named group. Anonymous web apps that call setSharing publish the owner's files.",
            lineOf(node),
          ),
        );
      }
    }

    // Clickjacking.
    if (node.type === "MemberExpression" && /XFrameOptionsMode\.ALLOWALL$/.test(path) && once("clickjacking", lineOf(node))) {
      ctx.found.push(
        finding(
          "clickjacking",
          "medium",
          "Page can be framed by any site",
          code(ctx, lineOf(node)),
          "Drop setXFrameOptionsMode(ALLOWALL) unless the page must be embedded. Any site can frame it and trick the signed-in user into clicking its buttons.",
          lineOf(node),
        ),
      );
    }

    if (node.type !== "CallExpression") return;
    const callee = pathOf(node.callee);

    // Outbound requests to a target that is not fixed in source.
    if (/(?:^|\.)UrlFetchApp\.fetch$/.test(callee) && !fixedOrigin(node.arguments[0], ctx) && once("ssrf", lineOf(node))) {
      ctx.found.push(
        finding(
          "ssrf",
          "high",
          "UrlFetch target is not fixed in the code",
          code(ctx, lineOf(node)),
          "Allowlist the host. A web app that fetches e.parameter or a sheet cell is a server-side request forgery against the owner's network identity.",
          lineOf(node),
        ),
      );
    }

    // Secrets passed to the log.
    if (LOG_CALL.test(callee)) {
      const leaks = (node.arguments as AstNode[]).some((arg) => {
        let hit = false;
        walk(arg, (inner) => {
          if (hit) return false;
          if (inner.type === "Identifier" && (ctx.secretVars.has(inner.name) || SECRET_NAME.test(inner.name))) hit = true;
          if (inner.type === "MemberExpression" && !inner.computed && SECRET_NAME.test(inner.property.name ?? "")) hit = true;
          if (isTokenSource(inner)) hit = true;
          const value = stringValue(inner);
          if (inner.type === "Literal" && value && SECRET_VALUE.test(value)) hit = true;
          return !hit;
        });
        return hit;
      });
      if (leaks && once("secret-log", lineOf(node))) {
        ctx.found.push(
          finding(
            "secret-log",
            "high",
            "Secret written to Logger",
            code(ctx, lineOf(node)),
            "Log a request id, not the credential. Anyone who can open executions can read Logger.log.",
            lineOf(node),
          ),
        );
      }
    }
  });
}

function functionRules(ctx: Ctx, htmlFiles: Record<string, string>) {
  const byName = new Map(ctx.functions.map((fn) => [fn.name, fn]));
  const reachable = (root: string): AstNode[] => {
    const seen = new Set<string>();
    const out: AstNode[] = [];
    const visit = (name: string) => {
      const fn = byName.get(name);
      if (!fn || seen.has(name)) return;
      seen.add(name);
      out.push(fn.node);
      walk(fn.node, (node) => {
        if (node.type === "CallExpression" && node.callee.type === "Identifier") visit(node.callee.name);
      });
    };
    visit(root);
    return out;
  };
  const calls = (nodes: AstNode[], test: (path: string, node: AstNode) => boolean) => {
    let hit: AstNode | null = null;
    for (const fn of nodes) {
      walk(fn, (node) => {
        if (hit) return false;
        if (node.type === "CallExpression" && test(pathOf(node.callee), node)) hit = node;
        return true;
      });
    }
    return hit as AstNode | null;
  };

  for (const fn of ctx.functions) {
    // Request data reaching HTML, directly or through a template variable.
    const { reaches } = taintOf(fn.node, isRequestSource);
    const templates = new Map<string, string>();
    walk(fn.node, (node) => {
      if (
        node.type === "VariableDeclarator" &&
        node.id.type === "Identifier" &&
        node.init?.type === "CallExpression" &&
        calleeName(node.init) === "createTemplateFromFile"
      ) {
        templates.set(node.id.name, stringValue(node.init.arguments[0]) ?? "");
      }
    });
    walk(fn.node, (node) => {
      if (node.type === "CallExpression" && /^(?:createHtmlOutput|append|createTemplate)$/.test(calleeName(node))) {
        if ((node.arguments as AstNode[]).some((arg) => reaches(arg))) {
          ctx.found.push(
            finding(
              "reflected-html",
              "high",
              `${fn.name} reflects request data into HTML`,
              code(ctx, lineOf(node)),
              "Escape <, >, &, quotes, or render a static HtmlService file and pass values through a templated <?= ?>. Use appendUntrusted() instead of append().",
              lineOf(node),
            ),
          );
        }
      }
      if (
        node.type === "AssignmentExpression" &&
        node.left.type === "MemberExpression" &&
        node.left.object.type === "Identifier" &&
        templates.has(node.left.object.name) &&
        reaches(node.right)
      ) {
        const file = templates.get(node.left.object.name) ?? "";
        const variable = node.left.property.name ?? String(node.left.property.value);
        const html = htmlFiles[file] ?? htmlFiles[`${file}.html`];
        const raw = html ? rawPrints(html).find((print) => new RegExp(`\\b${variable}\\b`).test(print.code)) : undefined;
        if (raw) {
          ctx.found.push(
            finding(
              "reflected-html",
              "high",
              `${fn.name} force-prints request data in ${file}.html`,
              `${code(ctx, lineOf(node))}  →  <?!= ${raw.code} ?> (${file}.html line ${raw.line})`,
              "Print request data with <?= ?>, which escapes it. Keep <?!= ?> for trusted markup such as include().",
              lineOf(node),
            ),
          );
        }
      }
      return true;
    });

    // The owner's OAuth token leaving the script.
    const token = taintOf(fn.node, isTokenSource);
    const isWebEntry = fn.name === "doGet" || fn.name === "doPost";
    walk(fn.node, (node) => {
      const exposes =
        (node.type === "CallExpression" &&
          (/^(?:createTextOutput|createHtmlOutput|append|setContent|sendEmail)$/.test(calleeName(node)) ||
            LOG_CALL.test(pathOf(node.callee))) &&
          (node.arguments as AstNode[]).some((arg) => token.reaches(arg))) ||
        (isWebEntry && node.type === "ReturnStatement" && token.reaches(node.argument));
      if (exposes) {
        ctx.found.push(
          finding(
            "oauth-token-exposure",
            "critical",
            `${fn.name} exposes the owner's OAuth token`,
            code(ctx, lineOf(node)),
            "Never return, log or email ScriptApp.getOAuthToken(). Anyone holding it acts as the script owner with every scope on the manifest.",
            lineOf(node),
          ),
        );
      }
      return true;
    });
  }

  for (const entry of ["doGet", "doPost"]) {
    if (!byName.has(entry)) continue;
    const nodes = reachable(entry);
    const exportCall = calls(nodes, (path) => /ContentService\.createTextOutput$/.test(path));
    const readCall = calls(nodes, (path) => /\.(?:getDataRange|getValues|getDisplayValues)$/.test(path));
    if (exportCall && readCall) {
      ctx.found.push(
        finding(
          "data-dump",
          "high",
          `${entry} exports sheet data`,
          "The web-app entry reads a range and returns it through ContentService.",
          "Require a shared secret before export, and project only the columns a caller should see.",
          byName.get(entry)?.line,
        ),
      );
    }
    const trigger = calls(nodes, (path) => /ScriptApp\.newTrigger$/.test(path));
    if (trigger) {
      ctx.found.push(
        finding(
          "trigger-from-web",
          "medium",
          `${entry} can install triggers`,
          code(ctx, lineOf(trigger)),
          "Install triggers from the editor or an admin-only menu. A web request that creates triggers lets callers schedule code that runs as the owner.",
          lineOf(trigger),
        ),
      );
    }
  }
}

function projectRules(ctx: Ctx) {
  let firstSet: AstNode | null = null;
  let firstActiveUser: AstNode | null = null;
  let usesProperties = false;
  let usesLock = false;
  walk(ctx.program, (node) => {
    const path = pathOf(node);
    if (node.type === "CallExpression" && /^setPropert(?:y|ies)$/.test(calleeName(node))) firstSet ??= node;
    if (node.type === "CallExpression" && /Session\.getActiveUser$/.test(pathOf(node.callee))) firstActiveUser ??= node;
    if (node.type === "MemberExpression" && path.startsWith("PropertiesService.")) usesProperties = true;
    if (node.type === "MemberExpression" && path.startsWith("LockService.")) usesLock = true;
  });
  if (firstSet && usesProperties && !usesLock) {
    ctx.found.push(
      finding(
        "missing-lock",
        "medium",
        "Properties read-modify-write without a lock",
        "Script Properties are shared across executions. Two triggers can drop each other's updates.",
        "Take LockService.getScriptLock(), waitLock, update, then releaseLock in a finally block.",
        lineOf(firstSet),
      ),
    );
  }
  if (firstActiveUser) {
    ctx.found.push(
      finding(
        "active-user",
        "medium",
        "Authorization uses getActiveUser()",
        "On a web app deployed as anyone, getActiveUser().getEmail() is an empty string. getEffectiveUser() is the owner. Checking the active user looks like auth and fails open or closed by accident.",
        "For anyone-access apps, require a secret or verify a Google ID token yourself. Do not treat a blank email as anonymous-and-safe.",
        lineOf(firstActiveUser),
      ),
    );
  }
}

function manifestRules(manifest: Manifest, found: Finding[]) {
  const access = manifest.webapp?.access;
  const executeAs = manifest.webapp?.executeAs;
  if ((access === "ANYONE" || access === "ANYONE_ANONYMOUS") && executeAs === "USER_DEPLOYING") {
    found.push(
      finding(
        "webapp-as-owner",
        "critical",
        "Web app runs as you, and anyone can call it",
        `access ${access}, executeAs ${executeAs}. Every doGet/doPost runs with the owner's Sheets, Drive, and Gmail scopes.`,
        "Execute as USER_ACCESSING with DOMAIN (or tighter), or keep USER_DEPLOYING and require a verified shared secret on every entry point. Remove scopes you do not use.",
      ),
    );
  }

  const scopes = manifest.oauthScopes;
  const fullDrive = scopes.some((scope) => scope === "https://www.googleapis.com/auth/drive");
  const fullMail = scopes.some((scope) => scope === "https://mail.google.com/");
  const network = scopes.some((scope) => scope.includes("script.external_request"));
  const sheets = scopes.some((scope) => scope.includes("spreadsheets"));
  const gmail = scopes.some((scope) => scope.includes("gmail"));
  if (fullDrive || fullMail) {
    found.push(
      finding(
        "broad-scope",
        "high",
        "OAuth scope covers an entire product",
        scopes.filter((scope) => scope.endsWith("/auth/drive") || scope === "https://mail.google.com/").join(", "),
        "Swap in the narrowest scope that still works: drive.file, spreadsheets.currentonly, gmail.send.",
      ),
    );
  } else if (network && (sheets || gmail) && (access === "ANYONE" || access === "ANYONE_ANONYMOUS")) {
    found.push(
      finding(
        "broad-scope",
        "medium",
        "Anonymous web app holds data and network scopes",
        scopes.join(", "),
        "An anonymous caller who finds a bug inherits every scope on this manifest. Drop script.external_request unless a fixed host needs it.",
      ),
    );
  }
}

function htmlRules(htmlFiles: Record<string, string>, found: Finding[]) {
  const seen = new Set<string>();
  for (const [name, html] of Object.entries(htmlFiles)) {
    // htmlFilesOf maps each file under several keys; report each file once.
    if (seen.has(html)) continue;
    seen.add(html);
    const file = name.endsWith(".html") ? name : `${name}.html`;
    for (const print of rawPrints(html)) {
      found.push(
        finding(
          "template-raw-print",
          "medium",
          `Force-printed scriptlet in ${file}`,
          `<?!= ${print.code} ?> (${file} line ${print.line}) prints its value without escaping.`,
          "Use <?= ?> for anything that is not trusted markup. Reserve <?!= ?> for include() of your own files.",
        ),
      );
    }
  }
}

export function listFunctions(source: string): string[] {
  try {
    return topLevelFunctions(parseScript(source));
  } catch {
    const names: string[] = [];
    for (const match of source.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
      if (match[1] && !names.includes(match[1])) names.push(match[1]);
    }
    return names;
  }
}

export function analyzeSource(source: string, manifest: Manifest, htmlFiles: Record<string, string> = {}): Finding[] {
  const found: Finding[] = [];
  let program: AstNode;
  try {
    program = parseScript(source);
  } catch (error) {
    const loc = (error as { loc?: { line: number } }).loc;
    found.push(
      finding(
        "syntax-error",
        "medium",
        "Script does not parse",
        error instanceof Error ? error.message : String(error),
        "Fix the syntax error; the code rules could not run on this script.",
        loc?.line,
      ),
    );
    manifestRules(manifest, found);
    htmlRules(htmlFiles, found);
    return found;
  }
  const ctx: Ctx = {
    source,
    lines: source.split("\n"),
    program,
    functions: functionsOf(program),
    found,
    secretVars: collectSecretVars(program),
    constants: collectConstants(program),
  };
  lineRules(ctx);
  functionRules(ctx, htmlFiles);
  projectRules(ctx);
  manifestRules(manifest, found);
  htmlRules(htmlFiles, found);
  return dedupe(found);
}

function dedupe(found: Finding[]): Finding[] {
  const seen = new Set<string>();
  return found.filter((item) => {
    const key = `${item.rule}|${item.line ?? ""}|${item.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
