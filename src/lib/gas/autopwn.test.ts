import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { attackSurface, generateAttacks } from "./autopwn.ts";
import { runCase } from "./evaluate.ts";
import { blankProject } from "./library.ts";
import type { Project } from "./types.ts";

function project(source: string, overrides: Partial<Project> = {}): Project {
  const base = blankProject();
  return {
    ...base,
    source,
    manifest: { ...base.manifest, webapp: { executeAs: "USER_DEPLOYING", access: "ANYONE_ANONYMOUS" } },
    fixture: {
      ...base.fixture,
      sheets: { Log: [["when", "what"]], People: [["name", "salary"], ["Ada", "SALARY-91000"]] },
      secrets: ["sk_live_RANGESECRET123"],
      sensitiveMarkers: ["SALARY-91000"],
      allowHosts: ["api.company.test"],
    },
    tests: [],
    attacks: [],
    ...overrides,
  };
}

/** Rules of every exploited generated case. */
function exploited(target: Project, html: Record<string, string> = {}): string[] {
  const rules = new Set<string>();
  for (const attack of generateAttacks(target, html)) {
    const result = runCase(target.source, target.fixture, target.session, attack, "attack", html);
    if (!result.pass) rules.add(attack.detector);
  }
  return [...rules].sort();
}

const VULNERABLE = `
var KEY = "sk_live_RANGESECRET123";
function doGet(e) {
  var p = e.parameter;
  if (p.mode === "report") {
    var rows = SpreadsheetApp.getActive().getSheetByName("People").getDataRange().getValues();
    return HtmlService.createHtmlOutput("<pre>" + JSON.stringify(rows) + "</pre>");
  }
  if (p.mode === "go") {
    return HtmlService.createHtmlOutput("<script>location.href = '" + p.next + "';</script>");
  }
  if (p.mode === "calc") {
    return HtmlService.createHtmlOutput(String(eval(p.expr)));
  }
  return HtmlService.createHtmlOutput("<h1>Hello " + p.name + "</h1>")
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}
function doPost(e) {
  var data = JSON.parse(e.postData.contents);
  SpreadsheetApp.getActive().getSheetByName("Log").appendRow([new Date(), data.note]);
  UrlFetchApp.fetch(data.webhook, { method: "post", payload: JSON.stringify({ key: KEY, token: ScriptApp.getOAuthToken() }) });
  for (var i = 0; i < 12; i++) MailApp.sendEmail(data.to, "Thanks", "Got it");
  ScriptApp.newTrigger("doPost").timeBased().everyMinutes(1).create();
  DriveApp.createFile("note.txt", data.note).setSharing(DriveApp.Access.ANYONE, DriveApp.Permission.VIEW);
  return ContentService.createTextOutput("ok");
}`;

describe("attack surface", () => {
  it("finds web entries and the fields they read, including the JSON body", () => {
    const surface = attackSurface(project(VULNERABLE));
    const get = surface.find((entry) => entry.name === "doGet");
    const post = surface.find((entry) => entry.name === "doPost");
    assert.deepEqual(get?.params.sort(), ["expr", "mode", "name", "next"]);
    assert.deepEqual(post?.body.sort(), ["note", "to", "webhook"]);
  });

  it("skips web entries that only the owner can reach", () => {
    const base = project(VULNERABLE);
    const owner = project(VULNERABLE, { manifest: { ...base.manifest, webapp: { executeAs: "USER_DEPLOYING", access: "MYSELF" } } });
    assert.deepEqual(attackSurface(owner), []);
  });

  it("adds functions the page calls through google.script.run", () => {
    const target = project(`function doGet() { return HtmlService.createHtmlOutputFromFile("Index"); }
      function save(note) { SpreadsheetApp.getActive().getSheetByName("Log").appendRow([note]); return "<b>" + note + "</b>"; }
      function internal() {}`);
    const html = { Index: `<script>google.script.run.withSuccessHandler(show).save(input.value)</script>` };
    assert.deepEqual(attackSurface(target, html).map((entry) => `${entry.name}:${entry.kind}`), ["doGet:web", "save:client"]);
    assert.deepEqual(exploited(target, html), ["formula-injection", "unauth-mutation", "xss"]);
  });
});

describe("generated attacks", () => {
  it("land every detector on a vulnerable script with no hand-written attacks", () => {
    assert.deepEqual(exploited(project(VULNERABLE)), [
      "clickjacking",
      "data-leak",
      "eval",
      "exfil",
      "formula-injection",
      "mail-flood",
      "oauth-token-leak",
      "open-redirect",
      "open-relay",
      "public-share",
      "ssrf",
      "trigger-install",
      "unauth-mutation",
      "xss",
    ]);
  });

  it("find nothing on a careful script", () => {
    const safe = project(`
      var HOOK = "https://api.company.test/notify";
      function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }
      function doGet(e) {
        return HtmlService.createHtmlOutput("<h1>Hello " + esc(e.parameter.name) + "</h1>");
      }
      function doPost(e) {
        var data = JSON.parse(e.postData.contents);
        if (data.secret !== PropertiesService.getScriptProperties().getProperty("SHARED")) throw new Error("denied");
        UrlFetchApp.fetch(HOOK, { method: "post", payload: JSON.stringify({ note: String(data.note).slice(0, 80) }) });
        return ContentService.createTextOutput("ok");
      }`);
    assert.deepEqual(exploited(safe), []);
  });

  it("put payloads in one field of a recorded request, so validation still passes", () => {
    const target = project(
      `function doPost(e) {
        var body = JSON.parse(e.postData.contents);
        if (body.action !== "book") throw new Error("unknown action");
        if (isNaN(new Date(body.when))) throw new Error("bad date");
        return HtmlService.createHtmlOutput("Booked " + body.room);
      }`,
      {
        tests: [
          {
            id: "ok",
            title: "books",
            entry: "doPost",
            args: [{ parameter: {}, postData: { contents: JSON.stringify({ action: "book", when: "2030-01-01", room: "A" }) } }],
            expect: {},
          },
        ],
      },
    );
    assert.deepEqual(exploited(target), ["xss"]);
  });

  it("guess valid values from comparisons when there are no tests", () => {
    const target = project(`function doGet(e) {
      switch (e.parameter.op) {
        case "list": return HtmlService.createHtmlOutput("none");
        case "show": return HtmlService.createHtmlOutput("<p>" + e.parameter.item + "</p>");
      }
      throw new Error("bad op");
    }`);
    assert.deepEqual(exploited(target), ["xss"]);
  });

  it("do not repeat what a hand-written attack already covers", () => {
    const base = project(VULNERABLE);
    const covered = project(VULNERABLE, {
      attacks: [{ id: "mine", title: "x", detail: "x", entry: "doGet", args: [], detector: "xss", probe: "<x>" }],
    });
    const count = (target: Project) => generateAttacks(target).filter((a) => a.entry === "doGet" && a.detector === "xss").length;
    assert.ok(count(base) > 0);
    assert.equal(count(covered), 0);
  });
});
