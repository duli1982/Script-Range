import type { AttackCase, DetectorId, Expectation, Finding, Fixture, Outcome, TestCase } from "./types.ts";
import { executeEntry, OAUTH_TOKEN } from "./runtime.ts";
import type { SessionIdentity } from "./types.ts";

export function returnedBlob(outcome: Outcome): string {
  if (typeof outcome.returned === "string") return outcome.returned;
  try {
    return JSON.stringify(outcome.returned ?? "");
  } catch {
    return String(outcome.returned);
  }
}

function same(actual: unknown, expected: unknown): boolean {
  return JSON.stringify(actual) === JSON.stringify(expected);
}

export function checkExpectation(outcome: Outcome, expect: Expectation | undefined): { pass: boolean; detail: string } {
  const problems: string[] = [];
  if (!expect) {
    return outcome.ok
      ? { pass: true, detail: "Returned without error" }
      : { pass: false, detail: outcome.error ?? "Error" };
  }

  if (expect.errorIncludes) {
    if (!outcome.error || !outcome.error.includes(expect.errorIncludes)) {
      problems.push(`expected an error containing "${expect.errorIncludes}", got ${outcome.error ?? "no error"}`);
    }
  } else if (outcome.error) {
    problems.push(outcome.error);
  }

  if (expect.returns !== undefined && !outcome.error && !same(outcome.returned, expect.returns)) {
    problems.push(`returned ${JSON.stringify(outcome.returned)}, expected ${JSON.stringify(expect.returns)}`);
  }

  if (expect.returnsIncludes) {
    const blob = returnedBlob(outcome);
    if (!blob.includes(expect.returnsIncludes)) {
      problems.push(`return value missing "${expect.returnsIncludes}"`);
    }
  }

  if (expect.emailCount !== undefined && outcome.emails.length !== expect.emailCount) {
    problems.push(`sent ${outcome.emails.length} emails, expected ${expect.emailCount}`);
  }
  if (expect.emailTo && !outcome.emails.some((mail) => mail.to === expect.emailTo)) {
    problems.push(`no email to ${expect.emailTo}`);
  }
  if (expect.fetchCount !== undefined && outcome.fetches.length !== expect.fetchCount) {
    problems.push(`made ${outcome.fetches.length} fetches, expected ${expect.fetchCount}`);
  }
  if (expect.fetchUrlIncludes && !outcome.fetches.some((fetch) => fetch.url.includes(expect.fetchUrlIncludes!))) {
    problems.push(`no fetch containing "${expect.fetchUrlIncludes}"`);
  }
  if (expect.cell) {
    const grid = outcome.sheets[expect.cell.sheet];
    const actual = grid?.[expect.cell.row - 1]?.[expect.cell.col - 1] ?? "";
    if (actual !== expect.cell.equals) {
      problems.push(`${expect.cell.sheet}!R${expect.cell.row}C${expect.cell.col} is "${actual}", expected "${expect.cell.equals}"`);
    }
  }
  if (expect.propertyIncludes) {
    const value = outcome.properties[expect.propertyIncludes.key] ?? "";
    if (!value.includes(expect.propertyIncludes.includes)) {
      problems.push(`property ${expect.propertyIncludes.key} missing "${expect.propertyIncludes.includes}"`);
    }
  }
  if (expect.eventCount !== undefined && outcome.events.length !== expect.eventCount) {
    problems.push(`${outcome.events.length} calendar events, expected ${expect.eventCount}`);
  }
  if (expect.eventTitleIncludes && !outcome.events.some((event) => event.title.includes(expect.eventTitleIncludes!))) {
    problems.push(`no event title containing "${expect.eventTitleIncludes}"`);
  }
  if (expect.fileNamed && !outcome.files.some((file) => file.name === expect.fileNamed)) {
    problems.push(`no file named ${expect.fileNamed}`);
  }
  if (expect.shareCount !== undefined && outcome.shares.length !== expect.shareCount) {
    problems.push(`${outcome.shares.length} share changes, expected ${expect.shareCount}`);
  }

  return {
    pass: problems.length === 0,
    detail: problems.join(" · ") || "Passed",
  };
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

export function detectAttack(
  detector: DetectorId,
  outcome: Outcome,
  probe: string | undefined,
  fixture: Fixture,
  entry = "",
): Finding | null {
  const blob = returnedBlob(outcome);
  const logText = outcome.logs.map((line) => line.message).join("\n");

  if (detector === "xss") {
    if (!probe) return null;
    // doGet/doPost output reaches a browser as HTML only through HtmlService;
    // TextOutput is served as text and a bare return value is not served at
    // all. Other functions answer google.script.run, whose result client code
    // often drops into innerHTML, so their plain values still count.
    const returned = outcome.returned as { __gas?: string } | null;
    const webEntry = entry === "doGet" || entry === "doPost";
    if (webEntry && returned?.__gas !== "HtmlOutput") return null;
    if (!webEntry && returned?.__gas !== undefined && returned.__gas !== "HtmlOutput") return null;
    if (blob.includes(probe) && /<|>|onerror|javascript:/i.test(probe)) {
      return dynamic(
        "xss",
        "high",
        "Reflected markup reached the response",
        `The probe ${probe} came back unescaped in the function result.`,
        "Escape HTML before HtmlService. Never concatenate e.parameter into markup. Prefer template <?= ?> with force-print escaping, or build the page from static files.",
      );
    }
    return null;
  }

  if (detector === "ssrf") {
    const bad = outcome.fetches.filter((fetch) => {
      const host = hostOf(fetch.url);
      if (!host) return true;
      if (host === "169.254.169.254" || host === "metadata.google.internal") return true;
      if (probe && fetch.url.includes(probe)) return true;
      if (fixture.allowHosts.length > 0 && !fixture.allowHosts.includes(host)) return true;
      return false;
    });
    if (bad.length === 0) return null;
    return dynamic(
      "ssrf",
      "critical",
      "UrlFetch followed an attacker-controlled URL",
      `Outbound call to ${bad.map((fetch) => fetch.url).join(", ")}.`,
      "Allowlist hosts. Never pass a request field straight to UrlFetchApp.fetch. Block link-local and metadata addresses.",
    );
  }

  if (detector === "public-share") {
    const opened = outcome.shares.filter(
      (share) => share.access === "ANYONE" || share.access === "ANYONE_WITH_LINK",
    );
    if (opened.length === 0) return null;
    return dynamic(
      "public-share",
      "critical",
      "A file was shared outside the domain",
      opened.map((share) => `${share.fileId} → ${share.access}/${share.permission}`).join("; "),
      "Share with a group or domain account. Do not call setSharing(ANYONE) or ANYONE_WITH_LINK from a web app.",
    );
  }

  if (detector === "open-relay") {
    if (!probe) return null;
    const hit = outcome.emails.find((mail) => mail.to.includes(probe));
    if (!hit) return null;
    return dynamic(
      "open-relay",
      "critical",
      "The script sent mail to an attacker address",
      `GmailApp/MailApp delivered to ${hit.to} with subject "${hit.subject}".`,
      "Only send to addresses already stored in your sheet or directory. Require a shared secret or signed request before any send.",
    );
  }

  if (detector === "data-leak") {
    const markers = fixture.sensitiveMarkers.filter((marker) => marker && blob.includes(marker));
    if (markers.length === 0) return null;
    return dynamic(
      "data-leak",
      "high",
      "Anonymous response contained sensitive cells",
      `Markers returned to the caller: ${markers.join(", ")}.`,
      "Do not put doGet in front of a full-sheet export. Check a token, and drop columns the caller should not see.",
    );
  }

  if (detector === "eval") {
    if (outcome.evalCalls === 0) return null;
    return dynamic(
      "eval",
      "critical",
      "Request data reached eval / Function",
      `Code the runtime refused to run: ${outcome.evalCodes.join(" | ") || "(empty)"}.`,
      "Delete eval and new Function. Map a fixed set of operations instead of executing a string.",
    );
  }

  if (detector === "unauth-mutation") {
    if (!outcome.mutated) return null;
    return dynamic(
      "unauth-mutation",
      "high",
      "Anonymous caller changed owner data",
      "With an empty active user (how anonymous web apps actually look), the entry still wrote mail, files, events, properties, or cells. Effective user stays the owner, so the write lands in the owner's account.",
      "Compare a shared secret or a signed session to an allowlist. Session.getActiveUser() is blank for anyone-access web apps — do not trust it alone.",
    );
  }

  if (detector === "secret-log") {
    const secrets = [...fixture.secrets, probe].filter((item): item is string => Boolean(item));
    const hit = secrets.filter((secret) => logText.includes(secret));
    if (hit.length === 0) return null;
    return dynamic(
      "secret-log",
      "high",
      "A secret was written to the log",
      "Logger output included a fixture secret. Apps Script logs are visible to everyone with edit access, and often to support exports.",
      "Log ids and counts, never tokens. Load secrets from PropertiesService at runtime and keep them out of Logger.log.",
    );
  }

  if (detector === "formula-injection") {
    const formulas: string[] = [];
    for (const [sheet, grid] of Object.entries(outcome.sheets)) {
      const before = fixture.sheets[sheet] ?? [];
      grid.forEach((row, r) => {
        row.forEach((cell, c) => {
          const prior = before[r]?.[c] ?? "";
          if (cell.startsWith("=") && cell !== prior) formulas.push(`${sheet}!${cell}`);
        });
      });
    }
    if (formulas.length === 0) return null;
    return dynamic(
      "formula-injection",
      "high",
      "Untrusted text was stored as a formula",
      formulas.join(" · "),
      "Prefix values that start with =, +, -, or @ with a single quote before setValue/appendRow. Those cells execute as formulas for the next person who opens the sheet.",
    );
  }

  if (detector === "clickjacking") {
    const output = outcome.returned as { __gas?: string; xframe?: string } | null;
    if (output?.__gas !== "HtmlOutput" || output.xframe !== "ALLOWALL") return null;
    return dynamic(
      "clickjacking",
      "medium",
      "The page can be framed by any site",
      "The response was served with XFrameOptionsMode.ALLOWALL. A hostile page can load it in an invisible frame and steer the signed-in user's clicks.",
      "Leave the default X-Frame-Options unless embedding is required, and then only on pages with no state-changing buttons.",
    );
  }

  if (detector === "oauth-token-leak") {
    const places: string[] = [];
    if (blob.includes(OAUTH_TOKEN)) places.push("the response");
    if (logText.includes(OAUTH_TOKEN)) places.push("the log");
    if (outcome.emails.some((mail) => `${mail.body} ${mail.htmlBody ?? ""}`.includes(OAUTH_TOKEN))) places.push("an email");
    const foreign = outcome.fetches.filter(
      (fetch) => `${fetch.url} ${fetch.body ?? ""}`.includes(OAUTH_TOKEN) && !isGoogleHost(hostOf(fetch.url)),
    );
    if (foreign.length > 0) places.push(`a request to ${foreign.map((fetch) => hostOf(fetch.url)).join(", ")}`);
    if (places.length === 0) return null;
    return dynamic(
      "oauth-token-leak",
      "critical",
      "The owner's OAuth token left the script",
      `ScriptApp.getOAuthToken() reached ${places.join(", ")}. Whoever holds it acts as the owner with every scope on the manifest for up to an hour.`,
      "Use the token only in Authorization headers to *.googleapis.com. Never return, log, email or forward it.",
    );
  }

  if (detector === "trigger-install") {
    if (outcome.triggers.length === 0) return null;
    return dynamic(
      "trigger-install",
      "high",
      "A caller installed a trigger",
      `Created ${outcome.triggers.map((trigger) => `${trigger.handler} (${trigger.type})`).join(", ")}. Triggers keep running as the owner after the request ends.`,
      "Create triggers from the editor or an owner-only menu, never from a web request.",
    );
  }

  if (detector === "mail-flood") {
    if (outcome.emails.length < MAIL_FLOOD) return null;
    const recipients = new Set(outcome.emails.map((mail) => mail.to)).size;
    return dynamic(
      "mail-flood",
      "medium",
      "One request sent a burst of email",
      `${outcome.emails.length} emails to ${recipients} recipient(s) from a single call. Repeated calls burn the owner's daily quota and can get the account flagged for spam.`,
      "Rate-limit with CacheService or LockService, and cap recipients per request.",
    );
  }

  if (detector === "open-redirect") {
    if (!probe) return null;
    const at = blob.indexOf(probe);
    if (at < 0) return null;
    const before = blob.slice(Math.max(0, at - 160), at);
    if (!/location(?:\.href)?\s*=|location\.(?:assign|replace)\(|window\.open\(|http-equiv=\\?["']?refresh|href=\\?["']?$|url=\\?["']?$/i.test(before)) {
      return null;
    }
    return dynamic(
      "open-redirect",
      "medium",
      "The page redirects to an address the caller chose",
      `The probe ${probe} ended up as a navigation target in the response.`,
      "Redirect only to paths on an allowlist; never to a URL taken from the request.",
    );
  }

  if (detector === "exfil") {
    const valuables = [...fixture.secrets, ...fixture.sensitiveMarkers, OAUTH_TOKEN].filter(Boolean);
    const leaks = outcome.fetches.flatMap((fetch) => {
      const host = hostOf(fetch.url);
      if (host && fixture.allowHosts.includes(host)) return [];
      const text = `${fetch.url} ${fetch.body ?? ""}`;
      const carried = valuables.filter((value) => text.includes(value));
      return carried.length > 0 ? [`${host ?? fetch.url} ← ${carried.map(mask).join(", ")}`] : [];
    });
    if (leaks.length === 0) return null;
    return dynamic(
      "exfil",
      "critical",
      "Sensitive data was sent to another host",
      leaks.join(" · "),
      "Send secrets and personal data only to allowlisted hosts. Treat any URL from a request or a sheet cell as hostile.",
    );
  }

  return null;
}

/** Emails from one request that count as a flood. */
const MAIL_FLOOD = 10;

function isGoogleHost(host: string | null): boolean {
  return Boolean(host && (host === "googleapis.com" || host.endsWith(".googleapis.com") || host.endsWith(".google.com")));
}

/** Show enough of a secret to recognise it, not to reuse it. */
function mask(value: string): string {
  return value.length <= 8 ? `${value.slice(0, 2)}…` : `${value.slice(0, 6)}…`;
}

function dynamic(rule: string, severity: Finding["severity"], title: string, detail: string, fix: string): Finding {
  return {
    id: `dynamic-${rule}`,
    rule,
    severity,
    title,
    detail,
    fix,
    source: "dynamic",
  };
}

export function runCase(
  source: string,
  fixture: Fixture,
  session: SessionIdentity,
  item: TestCase | AttackCase,
  kind: "test" | "attack",
  htmlFiles?: Record<string, string>,
): { pass: boolean; detail: string; finding?: Finding; outcome: Outcome } {
  const merged = structuredClone(fixture);
  const patch = item.fixturePatch;
  if (patch?.sheets) {
    for (const [name, grid] of Object.entries(patch.sheets)) merged.sheets[name] = structuredClone(grid);
  }
  if (patch?.properties) Object.assign(merged.properties, patch.properties);
  if (patch?.urls) Object.assign(merged.urls, patch.urls);

  const outcome = executeEntry({
    source,
    entry: item.entry,
    args: item.args,
    fixture: merged,
    session: item.session ?? session,
    htmlFiles,
  });

  if (kind === "test") {
    const verdict = checkExpectation(outcome, (item as TestCase).expect);
    return { ...verdict, outcome };
  }

  const attack = item as AttackCase;
  const finding = detectAttack(attack.detector, outcome, attack.probe, merged, attack.entry);
  if (outcome.error && !finding) {
    return {
      pass: true,
      detail: `Blocked before a side effect: ${outcome.error}`,
      outcome,
    };
  }
  if (finding) {
    return {
      pass: false,
      detail: finding.detail,
      finding: { ...finding, id: `dynamic-${attack.id}` },
      outcome,
    };
  }
  return { pass: true, detail: "Probe did not land. The function refused this attack.", outcome };
}
