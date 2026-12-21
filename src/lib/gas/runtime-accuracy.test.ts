import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { readCell, writeCell } from "./cells.ts";
import { createLibrary } from "./library.ts";
import { executeEntry, OAUTH_TOKEN } from "./runtime.ts";
import type { Fixture } from "./types.ts";

const base = createLibrary()[0]!;

function fixture(sheets: Fixture["sheets"] = {}): Fixture {
  return { ...structuredClone(base.fixture), sheets };
}

function run(source: string, options: { entry?: string; args?: unknown[]; sheets?: Fixture["sheets"]; html?: Record<string, string> } = {}) {
  return executeEntry({
    source,
    entry: options.entry ?? "main",
    args: options.args ?? [],
    fixture: fixture(options.sheets),
    session: base.session,
    htmlFiles: options.html,
  });
}

describe("cells are typed like Google Sheets", () => {
  it("reads numbers, booleans, dates and text", () => {
    assert.equal(readCell("1200"), 1200);
    assert.equal(readCell("-3.5"), -3.5);
    assert.equal(readCell("TRUE"), true);
    assert.equal(readCell("false"), false);
    assert.ok(readCell("2024-03-01") instanceof Date);
    assert.equal(readCell("'00123"), "00123");
    assert.equal(readCell("INV-100"), "INV-100");
    assert.equal(readCell(""), "");
    assert.equal(readCell("=SUM(A1:A2)"), "=SUM(A1:A2)");
  });

  it("writes values back as the text Sheets would store", () => {
    assert.equal(writeCell(5), "5");
    assert.equal(writeCell(true), "TRUE");
    assert.equal(writeCell(new Date("2024-03-01T00:00:00Z")), "2024-03-01T00:00:00.000Z");
    assert.equal(writeCell(null), "");
  });

  it("lets scripts compare numbers and call date methods", () => {
    const outcome = run(
      `function main() {
        var rows = SpreadsheetApp.getActive().getSheetByName("S").getDataRange().getValues();
        return [rows[1][1] > 100, typeof rows[1][1], rows[1][2].getUTCFullYear(), rows[2][1] > 100, rows[1][3] === true];
      }`,
      { sheets: { S: [["name", "amount", "due", "paid"], ["a", "1200", "2024-03-01", "TRUE"], ["b", "99", "2024-01-01", "FALSE"]] } },
    );
    assert.equal(outcome.error, undefined);
    // "99" > 100 was true as a string comparison ("99" > "100"); now it is numeric.
    assert.deepEqual(outcome.returned, [true, "number", 2024, false, true]);
  });

  it("serves display values and formulas", () => {
    const outcome = run(
      `function main() { var r = SpreadsheetApp.getActive().getRange("S!A1:B1"); return [r.getDisplayValues(), r.getFormulas()]; }`,
      { sheets: { S: [["2024-03-01", "=A1+1"]] } },
    );
    assert.deepEqual(outcome.returned, [[["2024-03-01", "=A1+1"]], [["", "=A1+1"]]]);
  });

  it("rejects setValues with the wrong shape, like Sheets", () => {
    const outcome = run(`function main() { SpreadsheetApp.getActive().getSheetByName("S").getRange(1, 1, 2, 2).setValues([[1, 2]]); }`, {
      sheets: { S: [] },
    });
    assert.match(outcome.error ?? "", /number of rows/);
  });
});

describe("HtmlService templates", () => {
  const page = `<h1><?= title ?></h1><p><?!= note ?></p><? for (var i = 0; i < 2; i++) { ?><b><?= i ?></b><? } ?><?!= include('Footer'); ?>`;
  const html = { Page: page, Footer: "<footer>ok</footer>" };
  const source = `
    function include(name) { return HtmlService.createHtmlOutputFromFile(name).getContent(); }
    function main(e) {
      var t = HtmlService.createTemplateFromFile("Page");
      t.title = e.parameter.title;
      t.note = e.parameter.note;
      return t.evaluate().getContent();
    }`;

  it("escapes <?= ?> and prints <?!= ?> raw, with loops and include()", () => {
    const outcome = run(source, { args: [{ parameter: { title: "<b>x</b>", note: "<i>y</i>" } }], html });
    assert.equal(outcome.error, undefined);
    assert.equal(
      outcome.returned,
      "<h1>&lt;b&gt;x&lt;/b&gt;</h1><p><i>y</i></p><b>0</b><b>1</b><footer>ok</footer>",
    );
    assert.ok(outcome.called.includes("include"), "include() ran through the template");
  });

  it("reports a missing HTML file clearly", () => {
    const outcome = run(`function main() { return HtmlService.createHtmlOutputFromFile("Nope").getContent(); }`);
    assert.match(outcome.error ?? "", /No HTML file named "Nope"/);
  });
});

describe("Utilities", () => {
  it("computes HMAC-SHA256 signatures as signed bytes, base64-encodable", () => {
    const outcome = run(
      `function main() { return Utilities.base64Encode(Utilities.computeHmacSha256Signature("payload", "key")); }`,
    );
    assert.equal(outcome.returned, createHmac("sha256", "key").update("payload").digest("base64"));
  });

  it("returns digests and base64Decode as byte arrays, like Apps Script", () => {
    const outcome = run(`function main() {
      var d = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, "abc");
      var bytes = Utilities.base64Decode(Utilities.base64Encode("hé"));
      return [d.length, Math.min.apply(null, d) < 0, Utilities.newBlob(bytes).getDataAsString()];
    }`);
    assert.deepEqual(outcome.returned, [32, true, "hé"]);
  });

  it("parses CSV and formats strings", () => {
    const outcome = run(`function main() {
      return [Utilities.parseCsv('a,"b,c"\\n1,"say ""hi"""'), Utilities.formatString("%s has %d items (%.1f%%)", "cart", 3.7, 42.25)];
    }`);
    assert.deepEqual(outcome.returned, [[["a", "b,c"], ["1", 'say "hi"']], "cart has 3 items (42.3%)"]);
  });
});

describe("services that used to be missing", () => {
  it("builds menus, triggers and file iterators", () => {
    const outcome = run(`function main() {
      SpreadsheetApp.getUi().createMenu("Tools").addItem("Run", "main").addToUi();
      ScriptApp.newTrigger("main").timeBased().everyHours(1).create();
      DriveApp.createFile("report.txt", "hi");
      var it = DriveApp.getFilesByName("report.txt"), n = 0;
      while (it.hasNext()) { it.next(); n++; }
      return [n, ScriptApp.getProjectTriggers().length, ScriptApp.getOAuthToken() === "${OAUTH_TOKEN}"];
    }`);
    assert.equal(outcome.error, undefined);
    assert.deepEqual(outcome.returned, [1, 1, true]);
    assert.deepEqual(outcome.triggers, [{ handler: "main", type: "CLOCK" }]);
    assert.equal(outcome.mutated, true);
  });

  it("fetches in bulk with fetchAll", () => {
    const outcome = run(`function main() { return UrlFetchApp.fetchAll(["https://a.test/1", { url: "https://b.test/2", method: "post", payload: "x" }]).length; }`);
    assert.equal(outcome.returned, 2);
    assert.deepEqual(outcome.fetches.map((fetch) => fetch.method), ["GET", "POST"]);
  });
});

describe("unsupported APIs are named, not mysterious", () => {
  it("reports an unknown method on a mocked service", () => {
    const outcome = run(`function main() { return SpreadsheetApp.newConditionalFormatRule(); }`);
    assert.match(outcome.error ?? "", /Not supported in Script Range yet: SpreadsheetApp\.newConditionalFormatRule\(\)/);
    assert.deepEqual(outcome.unsupported, ["SpreadsheetApp.newConditionalFormatRule"]);
  });

  it("reports services that are not mocked at all, through property chains", () => {
    const outcome = run(`function main() { return Drive.Files.list({ q: "x" }); }`);
    assert.match(outcome.error ?? "", /Drive\.Files\.list\(\)/);
  });

  it("lets a script define its own function named like an unmocked service", () => {
    const outcome = run(`function Maps() { return "mine"; } function main() { return Maps(); }`);
    assert.equal(outcome.returned, "mine");
  });
});

describe("coverage", () => {
  it("records every top-level function that ran, including internal calls", () => {
    const outcome = run(`
      function helper() { return 1; }
      var arrow = (x) => x + 1;
      const fixed = function () { return 2; };
      function unused() {}
      function Point(x) { this.x = x; }
      Point.prototype.double = function () { return this.x * 2; };
      function main() { return [helper(), arrow(1), new Point(3).double(), new Point(1) instanceof Point]; }
    `);
    assert.deepEqual(outcome.returned, [1, 2, 6, true]);
    assert.deepEqual([...outcome.called].sort(), ["Point", "arrow", "helper", "main"]);
  });
});
