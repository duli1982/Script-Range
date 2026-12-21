import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeSource, listFunctions } from "./analyze.ts";
import type { Manifest } from "./types.ts";

const manifest: Manifest = { timeZone: "Europe/Madrid", runtimeVersion: "V8", oauthScopes: [] };
const rules = (source: string, html: Record<string, string> = {}) =>
  analyzeSource(source, manifest, html).map((finding) => finding.rule);

describe("static analyzer: no false alarms from text", () => {
  it("ignores eval, sharing and fetch mentioned in comments and strings", () => {
    const source = `
      // eval("x") and DriveApp.Access.ANYONE are dangerous; UrlFetchApp.fetch(url) too
      /* new Function("a") */
      function help() { return "never call eval( or UrlFetchApp.fetch(e.parameter.url)"; }`;
    assert.deepEqual(rules(source), []);
  });

  it("does not flag HTML built only from constants", () => {
    const source = `function doGet(e) {
      var count = Number(e.parameter.count) + 1;
      return HtmlService.createHtmlOutput("<p>" + "static" + "</p>" + count);
    }`;
    assert.deepEqual(rules(source), []);
  });

  it("does not flag escaped request data", () => {
    const source = `function esc(s) { return String(s).replace(/</g, "&lt;"); }
      function doGet(e) { return HtmlService.createHtmlOutput("<p>" + esc(e.parameter.note) + "</p>"); }`;
    assert.ok(!rules(source).includes("reflected-html"));
  });

  it("accepts fetches to a fixed host, with a variable path", () => {
    const source = `var BASE = "https://api.example.com/v1/";
      function a(id) { return UrlFetchApp.fetch(BASE + id); }
      function b(id) { return UrlFetchApp.fetch(\`https://api.example.com/items/\${id}\`); }
      function c() { return UrlFetchApp.fetch("https://api.example.com/x"); }`;
    assert.deepEqual(rules(source), []);
  });

  it("does not take 'task-list' for an sk- key", () => {
    assert.deepEqual(rules(`var label = "task-list-for-the-week";`), []);
  });
});

describe("static analyzer: real problems", () => {
  it("follows request data through variables into HTML", () => {
    const source = `function doGet(e) {
      var note = e.parameter.note;
      var html = "<h1>Hi</h1>";
      html += "<p>" + note + "</p>";
      return HtmlService.createHtmlOutput(html);
    }`;
    const found = analyzeSource(source, manifest);
    const hit = found.find((item) => item.rule === "reflected-html");
    assert.ok(hit);
    assert.equal(hit.line, 5);
  });

  it("catches request data force-printed through a template", () => {
    const source = `function doGet(e) {
      var t = HtmlService.createTemplateFromFile("Page");
      t.note = e.parameter.note;
      return t.evaluate();
    }`;
    const found = analyzeSource(source, manifest, { Page: "<p><?!= note ?></p><?!= include('Css') ?>" });
    assert.ok(found.some((item) => item.rule === "reflected-html" && /Page\.html/.test(item.title)));
    // include() is the normal idiom and is not reported.
    assert.equal(found.filter((item) => item.rule === "template-raw-print").length, 1);
  });

  it("finds eval through the constructor chain and string timers", () => {
    assert.ok(rules(`function f(c) { return ({}).constructor.constructor(c)(); }`).includes("eval"));
    assert.ok(rules(`function f() { setTimeout("go()", 1); }`).includes("eval"));
  });

  it("flags secrets by name and by format, and logging them", () => {
    const source = `var CRM_TOKEN = "Bearer abcdef123456";
      var key = "AKIAABCDEFGHIJKLMNOP";
      function run() { Logger.log("using " + CRM_TOKEN); }`;
    const found = rules(source);
    assert.equal(found.filter((rule) => rule === "hardcoded-secret").length, 2);
    assert.ok(found.includes("secret-log"));
  });

  it("flags the owner's OAuth token leaving a web app", () => {
    const source = `function doGet() { var t = ScriptApp.getOAuthToken(); return ContentService.createTextOutput(t); }`;
    assert.ok(rules(source).includes("oauth-token-exposure"));
  });

  it("does not flag the token used as an Authorization header", () => {
    const source = `function call() {
      return UrlFetchApp.fetch("https://www.googleapis.com/drive/v3/files", { headers: { Authorization: "Bearer " + ScriptApp.getOAuthToken() } });
    }`;
    assert.ok(!rules(source).includes("oauth-token-exposure"));
  });

  it("flags clickjacking and triggers installed from a web request", () => {
    const source = `function doGet() {
      schedule();
      return HtmlService.createHtmlOutput("x").setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
    }
    function schedule() { ScriptApp.newTrigger("job").timeBased().everyHours(1).create(); }`;
    const found = rules(source);
    assert.ok(found.includes("clickjacking"));
    assert.ok(found.includes("trigger-from-web"));
  });

  it("reports a syntax error instead of guessing", () => {
    const found = analyzeSource("function broken( {", manifest);
    assert.equal(found[0]?.rule, "syntax-error");
  });
});

describe("listFunctions", () => {
  it("lists only top-level functions", () => {
    assert.deepEqual(
      listFunctions(`function a() { function inner() {} } var b = function () {}; const c = () => 1; // function d() {}`),
      ["a", "b", "c"],
    );
  });
});
