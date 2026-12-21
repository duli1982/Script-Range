import type { Finding, Manifest, Severity } from "./types.ts";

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

function lineOf(source: string, index: number): number {
  return source.slice(0, index).split("\n").length;
}

function functionsOf(source: string): { name: string; body: string; start: number }[] {
  const out: { name: string; body: string; start: number }[] = [];
  const re = /function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/g;
  for (const match of source.matchAll(re)) {
    const start = match.index ?? 0;
    const open = start + match[0].length - 1;
    let depth = 0;
    let end = open;
    for (let i = open; i < source.length; i += 1) {
      if (source[i] === "{") depth += 1;
      else if (source[i] === "}") {
        depth -= 1;
        if (depth === 0) {
          end = i;
          break;
        }
      }
    }
    out.push({ name: match[1] ?? "anonymous", body: source.slice(start, end + 1), start });
  }
  return out;
}

export function listFunctions(source: string): string[] {
  const names: string[] = [];
  const re = /function\s+([A-Za-z_$][\w$]*)\s*\(/g;
  for (const match of source.matchAll(re)) {
    if (match[1] && !names.includes(match[1])) names.push(match[1]);
  }
  return names;
}

export function analyzeSource(source: string, manifest: Manifest): Finding[] {
  const found: Finding[] = [];
  const lines = source.split("\n");

  lines.forEach((line, index) => {
    const lineNo = index + 1;
    const code = line.replace(/\/\/.*$/, "");
    if (/(?:SG\.|sk-|sk_live_|AIza|xoxb-|ya29\.|ghp_)["']/.test(line) || /["'](?:SG\.|sk-|sk_live_|AIza|xoxb-|ya29\.|ghp_)/.test(line)) {
      found.push(
        finding(
          "hardcoded-secret",
          "critical",
          "Secret checked into the script",
          code.trim(),
          "Move the value to Script Properties (or Secret Manager) and read it at runtime. Rotate this key — it is already in source history.",
          lineNo,
        ),
      );
    } else if (/\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*["'][^"']{8,}["']/i.test(code)) {
      found.push(
        finding(
          "hardcoded-secret",
          "critical",
          "Secret checked into the script",
          code.trim(),
          "Move the value to Script Properties and rotate it.",
          lineNo,
        ),
      );
    }

    if (/(^|[^.\w])eval\s*\(/.test(code) || /new\s+Function\s*\(/.test(code)) {
      found.push(
        finding(
          "eval",
          "critical",
          "Dynamic code execution",
          code.trim(),
          "Remove eval and new Function. They turn a request parameter into code running as the script owner.",
          lineNo,
        ),
      );
    }

    if (/Access\s*\.\s*ANYONE(_WITH_LINK)?/.test(code)) {
      found.push(
        finding(
          "public-share",
          "critical",
          "Drive file shared with anyone",
          code.trim(),
          "Use DOMAIN or a named group. Anonymous web apps that call setSharing publish the owner's files.",
          lineNo,
        ),
      );
    }

    if (/UrlFetchApp\.fetch\s*\(\s*[^"']/.test(code)) {
      found.push(
        finding(
          "ssrf",
          "high",
          "UrlFetch target is not a literal",
          code.trim(),
          "Allowlist the host. A web app that fetches e.parameter or a sheet cell is a server-side request forgery against the owner's network identity.",
          lineNo,
        ),
      );
    }

    if (/(Logger|console)\.(log|info|warn|error)\s*\(/.test(code) && /token|secret|password|api[_-]?key|authorization/i.test(code)) {
      found.push(
        finding(
          "secret-log",
          "high",
          "Secret written to Logger",
          code.trim(),
          "Log a request id, not the credential. Anyone who can open executions can read Logger.log.",
          lineNo,
        ),
      );
    }
  });

  const fns = functionsOf(source);
  const reachable = (root: string, seen = new Set<string>()): string => {
    const fn = fns.find((item) => item.name === root);
    if (!fn || seen.has(root)) return "";
    seen.add(root);
    let text = fn.body;
    for (const other of fns) {
      if (other.name !== root && new RegExp(`\\b${other.name}\\s*\\(`).test(fn.body)) {
        text += `\n${reachable(other.name, seen)}`;
      }
    }
    return text;
  };

  for (const fn of fns) {
    const usesParam = /parameter/.test(fn.body);
    const buildsHtml = /createHtmlOutput/.test(fn.body);
    const concatenates = /\+/.test(fn.body);
    if (usesParam && buildsHtml && concatenates) {
      found.push(
        finding(
          "reflected-html",
          "high",
          `${fn.name} reflects request data into HTML`,
          "A parameter is concatenated into markup returned by HtmlService.",
          "Escape <, >, &, quotes, or render a static HtmlService file and pass values through a templated <?= ?> that you force-escape. Set an X-Frame-Options mode you mean.",
          lineOf(source, fn.start),
        ),
      );
    }
    if (
      (fn.name === "doGet" || fn.name === "doPost") &&
      /ContentService/.test(reachable(fn.name)) &&
      /getDataRange|getValues/.test(reachable(fn.name))
    ) {
      found.push(
        finding(
          "data-dump",
          "high",
          `${fn.name} exports sheet data`,
          "The web-app entry reads a range and returns it through ContentService.",
          "Require a shared secret before export, and project only the columns a caller should see.",
          lineOf(source, fn.start),
        ),
      );
    }
  }

  if (/setProperty\s*\(/.test(source) && /PropertiesService/.test(source) && !/LockService/.test(source)) {
    const line = lines.findIndex((line) => /setProperty\s*\(/.test(line));
    found.push(
      finding(
        "missing-lock",
        "medium",
        "Properties read-modify-write without a lock",
        "Script Properties are shared across executions. Two triggers can drop each other's updates.",
        "Take LockService.getScriptLock(), waitLock, update, then releaseLock in a finally block.",
        line >= 0 ? line + 1 : undefined,
      ),
    );
  }

  if (/getActiveUser\s*\(/.test(source)) {
    const line = lines.findIndex((line) => /getActiveUser\s*\(/.test(line));
    found.push(
      finding(
        "active-user",
        "medium",
        "Authorization uses getActiveUser()",
        "On a web app deployed as anyone, getActiveUser().getEmail() is an empty string. getEffectiveUser() is the owner. Checking the active user looks like auth and fails open or closed by accident.",
        "For anyone-access apps, require a secret or verify a Google ID token yourself. Do not treat a blank email as anonymous-and-safe.",
        line >= 0 ? line + 1 : undefined,
      ),
    );
  }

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

  return found;
}
