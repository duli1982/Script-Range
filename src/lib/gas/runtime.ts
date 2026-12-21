import type { Fixture, Outcome, SessionIdentity, TraceEvent } from "./types.ts";
import { functionPrototypes } from "./sandbox-lockdown.ts";
import { displayCell, formulaOf, readCell, writeCell } from "./cells.ts";
import { DIGESTS, hmac, toBytes, toSigned } from "./digest.ts";
import { compileTemplate, escapeHtml, toText } from "./templates.ts";

/** Max calls into the fake Google services per case. */
const BUDGET = 80_000;
/**
 * Wall-clock limit per case, checked on every service call. Pure-JavaScript
 * loops that never call a service are stopped by the page terminating the
 * worker (see run-client.ts), which waits a little longer than this.
 */
export const TIME_BUDGET_MS = 2_500;

/**
 * What `ScriptApp.getOAuthToken()` returns. Not a real token: a marker the
 * detectors look for, so a script that hands the owner's token to a caller,
 * a log or another host is caught.
 */
export const OAUTH_TOKEN = "ya29.a0RANGE-oauth-token-of-the-script-owner";

/**
 * Captured at module load, before the worker's lockdown replaces the global:
 * the runtime compiles the user's script with this; user code only ever sees
 * the tracked stand-ins.
 */
const RealFunction = Function;

/** `import()` is syntax, so it cannot be shadowed — refuse it up front. */
const DYNAMIC_IMPORT = /\bimport\s*\(/;

/**
 * Apps Script services that exist but are not mocked. Calling into one
 * reports "Not supported in Script Range yet: FormApp.create()" instead of a
 * confusing ReferenceError.
 */
const UNMOCKED_SERVICES = [
  "FormApp",
  "SlidesApp",
  "CardService",
  "XmlService",
  "Jdbc",
  "LanguageApp",
  "ContactsApp",
  "GroupsApp",
  "Charts",
  "Maps",
  "AdminDirectory",
  "AdminReports",
  "Drive",
  "Sheets",
  "Gmail",
  "Calendar",
  "Docs",
  "Slides",
  "People",
  "Tasks",
  "BigQuery",
  "AnalyticsData",
  "YouTube",
  "Classroom",
] as const;

/** Property names that must behave normally on mocks (serialization, promises, React). */
const PASSTHROUGH = new Set([
  "toJSON",
  "then",
  "constructor",
  "valueOf",
  "toString",
  "inspect",
  "nodeType",
  "$$typeof",
  "asymmetricMatch",
  "__esModule",
  "length",
  "prototype",
  "name",
  "__gas",
]);

type Restore = () => void;

/**
 * Point every way of reaching eval / the Function constructor at the tracked
 * versions for the duration of one run: the bare names (handled by parameter
 * shadowing), `globalThis.eval` / `globalThis.Function` / `this.eval`, and the
 * `.constructor` of function, async function, generator and async generator
 * prototypes (`({}).constructor.constructor`, `(async()=>{}).constructor`).
 */
function trapCodeGates(tracked: { eval: unknown; Function: unknown }): Restore {
  const saved: { target: object; key: string; descriptor: PropertyDescriptor | undefined }[] = [];
  const swap = (target: object, key: string, value: unknown) => {
    saved.push({ target, key, descriptor: Object.getOwnPropertyDescriptor(target, key) });
    Object.defineProperty(target, key, { value, writable: true, configurable: true, enumerable: false });
  };
  swap(globalThis, "eval", tracked.eval);
  swap(globalThis, "Function", tracked.Function);
  for (const proto of functionPrototypes()) swap(proto, "constructor", tracked.Function);
  return () => {
    for (const { target, key, descriptor } of saved.reverse()) {
      if (descriptor) Object.defineProperty(target, key, descriptor);
      else delete (target as Record<string, unknown>)[key];
    }
  };
}

function cloneFixture(fixture: Fixture): Fixture {
  return structuredClone(fixture);
}

function summarize(value: unknown): string {
  if (value == null) return String(value);
  if (typeof value === "string") {
    return value.length > 140 ? `${value.slice(0, 140)}…` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    return `[${value.slice(0, 6).map((item) => summarize(item)).join(", ")}]`;
  }
  if (typeof value === "function") return "function";
  if (typeof value === "object") {
    const tagged = value as { __gas?: string };
    if (typeof tagged.__gas === "string") return tagged.__gas;
    try {
      const json = JSON.stringify(value);
      return json.length > 140 ? `${json.slice(0, 140)}…` : json;
    } catch {
      return "object";
    }
  }
  return typeof value;
}

function stringify(value: unknown): string {
  if (value == null) return "";
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function toPlain(value: unknown, depth = 0): unknown {
  if (value == null) return value ?? null;
  if (typeof value === "number" || typeof value === "string" || typeof value === "boolean") {
    return value;
  }
  if (value instanceof Date) return value.toISOString();
  if (depth > 6) return "…";
  if (Array.isArray(value)) return value.map((item) => toPlain(item, depth + 1));
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (record.__gas === "HtmlOutput" || record.__gas === "TextOutput") {
      // Read only fields the mock really has: on a mock, any other name
      // answers with an "unsupported API" function, which cannot be posted.
      const field = (key: string) => (key in record ? record[key] : undefined);
      return {
        __gas: record.__gas,
        content: field("content"),
        title: field("title"),
        mime: field("mime"),
        ...(record.__gas === "HtmlOutput" ? { xframe: field("xframe") } : {}),
      };
    }
    if (record.__gas === "HttpResponse") {
      const code =
        typeof record.getResponseCode === "function"
          ? (record.getResponseCode as () => number)()
          : record.code;
      const body =
        typeof record.getContentText === "function"
          ? (record.getContentText as () => string)()
          : record.body;
      return { __gas: "HttpResponse", code, body };
    }
    const plain: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(record)) {
      if (typeof item === "function") continue;
      plain[key] = toPlain(item, depth + 1);
    }
    return plain;
  }
  return String(value);
}

function colLabel(index: number): string {
  let n = index;
  let label = "";
  while (n > 0) {
    const rem = (n - 1) % 26;
    label = String.fromCharCode(65 + rem) + label;
    n = Math.floor((n - 1) / 26);
  }
  return label;
}

function colIndex(label: string): number {
  let n = 0;
  for (const char of label.toUpperCase()) {
    n = n * 26 + (char.charCodeAt(0) - 64);
  }
  return n;
}

function parseA1(notation: string): { r1: number; c1: number; r2: number; c2: number } {
  const match = notation.trim().match(/^\$?([A-Za-z]+)\$?(\d+)(?::\$?([A-Za-z]+)\$?(\d+))?$/);
  if (!match) throw new Error(`Bad range: ${notation}`);
  const c1 = colIndex(match[1] ?? "A");
  const r1 = Number(match[2]);
  const c2 = match[3] ? colIndex(match[3]) : c1;
  const r2 = match[4] ? Number(match[4]) : r1;
  return { r1, c1, r2, c2 };
}

/** RFC 4180-style CSV parsing for Utilities.parseCsv. */
function parseCsv(text: string, delimiter = ","): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]!;
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"') quoted = true;
    else if (char === delimiter) {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[i + 1] === "\n") i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += char;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

/** Minimal java.util.Formatter subset: %s %d %f %.Nf %%. */
function formatString(template: string, args: unknown[]): string {
  let index = 0;
  return String(template).replace(/%(\.\d+)?([sdf%])/g, (_, precision: string | undefined, kind: string) => {
    if (kind === "%") return "%";
    const value = args[index++];
    if (kind === "d") return String(Math.trunc(Number(value)));
    if (kind === "f") return Number(value).toFixed(precision ? Number(precision.slice(1)) : 6);
    return String(value);
  });
}

type Mutable = {
  sheets: Record<string, string[][]>;
  files: Fixture["files"];
  folders: Fixture["folders"];
  properties: Record<string, string>;
  userProperties: Record<string, string>;
  urls: Fixture["urls"];
  events: NonNullable<Fixture["events"]>;
  fileSeq: number;
};

export function executeEntry(options: {
  source: string;
  entry: string;
  args: unknown[];
  fixture: Fixture;
  session: SessionIdentity;
  htmlFiles?: Record<string, string>;
}): Outcome {
  const fixture = cloneFixture(options.fixture);
  const state: Mutable = {
    sheets: fixture.sheets,
    files: fixture.files,
    folders: fixture.folders,
    properties: fixture.properties,
    userProperties: {},
    urls: fixture.urls,
    events: fixture.events,
    fileSeq: fixture.files.length + 1,
  };
  const initialSheets = structuredClone(state.sheets);
  const initialProps = structuredClone(state.properties);
  const initialEvents = state.events.length;
  const initialFiles = state.files.length;

  const trace: TraceEvent[] = [];
  const logs: Outcome["logs"] = [];
  const emails: Outcome["emails"] = [];
  const fetches: Outcome["fetches"] = [];
  const shares: Outcome["shares"] = [];
  const triggers: Outcome["triggers"] = [];
  const trashed: string[] = [];
  const evalCodes: string[] = [];
  const unsupported = new Set<string>();
  const called = new Set<string>();
  const hooks: { exports: Record<string, unknown> } = { exports: {} };
  let steps = 0;
  let evalCalls = 0;
  const deadline = Date.now() + TIME_BUDGET_MS;

  function tick() {
    steps += 1;
    if (steps > BUDGET) throw new Error("Stopped: instruction budget exceeded");
    if (Date.now() > deadline) throw new Error(`Stopped: ran longer than ${TIME_BUDGET_MS} ms`);
  }

  function note(service: string, method: string, args: unknown[]) {
    tick();
    trace.push({
      service,
      method,
      args: args.map((arg) => summarize(arg)).join(", "),
    });
  }

  /** A stand-in for any API the range does not mock; any call reports it. */
  function unsupportedApi(path: string): unknown {
    const stub = function unsupportedStub() {};
    return new Proxy(stub, {
      get(target, prop) {
        if (typeof prop !== "string" || PASSTHROUGH.has(prop)) return Reflect.get(target, prop);
        return unsupportedApi(`${path}.${prop}`);
      },
      apply() {
        unsupported.add(path);
        throw new Error(`Not supported in Script Range yet: ${path}()`);
      },
      construct() {
        unsupported.add(path);
        throw new Error(`Not supported in Script Range yet: new ${path}()`);
      },
    });
  }

  /** Wrap a mock so unknown members report as unsupported, not "undefined is not a function". */
  function mock<T extends object>(label: string, target: T): T {
    return new Proxy(target, {
      get(t, prop, receiver) {
        if (typeof prop !== "string" || prop in t || PASSTHROUGH.has(prop)) return Reflect.get(t, prop, receiver);
        return unsupportedApi(`${label}.${prop}`);
      },
    });
  }

  function iterator<T>(label: string, items: T[]) {
    let index = 0;
    return mock(label, {
      __gas: label,
      hasNext: () => index < items.length,
      next() {
        if (index >= items.length) throw new Error(`${label}: no more items`);
        return items[index++];
      },
      getContinuationToken: () => String(index),
    });
  }

  // ---------------------------------------------------------------- Sheets

  function sheetGrid(name: string): string[][] {
    const grid = state.sheets[name];
    if (!grid) throw new Error(`Sheet not found: ${name}`);
    return grid;
  }

  function getRaw(name: string, row: number, col: number): string {
    const grid = sheetGrid(name);
    return grid[row - 1]?.[col - 1] ?? "";
  }

  function setRaw(name: string, row: number, col: number, raw: string) {
    const grid = sheetGrid(name);
    while (grid.length < row) grid.push([]);
    const line = grid[row - 1] ?? [];
    grid[row - 1] = line;
    while (line.length < col) line.push("");
    line[col - 1] = raw;
  }

  function block<T>(r1: number, c1: number, r2: number, c2: number, cell: (row: number, col: number) => T): T[][] {
    const rows: T[][] = [];
    for (let row = r1; row <= r2; row += 1) {
      const line: T[] = [];
      for (let col = c1; col <= c2; col += 1) line.push(cell(row, col));
      rows.push(line);
    }
    return rows;
  }

  function rangeApi(name: string, r1: number, c1: number, r2: number, c2: number): Record<string, unknown> {
    const range = {
      __gas: "Range",
      getValue() {
        note("Range", "getValue", [name, r1, c1]);
        return readCell(getRaw(name, r1, c1));
      },
      getValues() {
        note("Range", "getValues", [name, `${r1}:${r2}`, `${c1}:${c2}`]);
        return block(r1, c1, r2, c2, (row, col) => readCell(getRaw(name, row, col)));
      },
      getDisplayValue() {
        note("Range", "getDisplayValue", [name, r1, c1]);
        return displayCell(getRaw(name, r1, c1));
      },
      getDisplayValues() {
        note("Range", "getDisplayValues", [name, `${r1}:${r2}`, `${c1}:${c2}`]);
        return block(r1, c1, r2, c2, (row, col) => displayCell(getRaw(name, row, col)));
      },
      getFormula() {
        note("Range", "getFormula", [name, r1, c1]);
        return formulaOf(getRaw(name, r1, c1));
      },
      getFormulas() {
        note("Range", "getFormulas", [name]);
        return block(r1, c1, r2, c2, (row, col) => formulaOf(getRaw(name, row, col)));
      },
      setValue(value: unknown) {
        note("Range", "setValue", [name, r1, c1, value]);
        setRaw(name, r1, c1, writeCell(value));
        return proxy;
      },
      setValues(grid: unknown[][]) {
        note("Range", "setValues", [name, r1, c1]);
        if (!Array.isArray(grid) || grid.length !== r2 - r1 + 1) {
          throw new Error(
            `The number of rows in the data does not match the number of rows in the range. The data has ${Array.isArray(grid) ? grid.length : 0} but the range has ${r2 - r1 + 1}.`,
          );
        }
        grid.forEach((line, i) => {
          if (!Array.isArray(line) || line.length !== c2 - c1 + 1) {
            throw new Error(
              `The number of columns in the data does not match the number of columns in the range. The data has ${Array.isArray(line) ? line.length : 0} but the range has ${c2 - c1 + 1}.`,
            );
          }
          line.forEach((cell, j) => setRaw(name, r1 + i, c1 + j, writeCell(cell)));
        });
        return proxy;
      },
      setFormula(formula: string) {
        note("Range", "setFormula", [name, formula]);
        setRaw(name, r1, c1, String(formula));
        return proxy;
      },
      setFormulas(grid: string[][]) {
        note("Range", "setFormulas", [name]);
        grid.forEach((line, i) => line.forEach((cell, j) => setRaw(name, r1 + i, c1 + j, String(cell))));
        return proxy;
      },
      setNumberFormat: () => proxy,
      setNumberFormats: () => proxy,
      setFontWeight: () => proxy,
      setBackground: () => proxy,
      setNote: () => proxy,
      getA1Notation() {
        const start = `${colLabel(c1)}${r1}`;
        const end = `${colLabel(c2)}${r2}`;
        return start === end ? start : `${start}:${end}`;
      },
      getRow: () => r1,
      getColumn: () => c1,
      getLastRow: () => r2,
      getLastColumn: () => c2,
      getNumRows: () => r2 - r1 + 1,
      getNumColumns: () => c2 - c1 + 1,
      getSheet: () => sheetApi(name),
      isBlank: () => block(r1, c1, r2, c2, (row, col) => getRaw(name, row, col)).every((line) => line.every((cell) => cell === "")),
      clear() {
        note("Range", "clear", [name]);
        for (let row = r1; row <= r2; row += 1) {
          for (let col = c1; col <= c2; col += 1) setRaw(name, row, col, "");
        }
        return proxy;
      },
      clearContent() {
        return range.clear();
      },
    };
    const proxy = mock("Range", range);
    return proxy;
  }

  function parseRange(name: string, notation: string) {
    const bang = notation.indexOf("!");
    if (bang >= 0) {
      const sheet = notation.slice(0, bang).replace(/^'(.*)'$/, "$1");
      return rangeApi(sheet, ...bounds(parseA1(notation.slice(bang + 1))));
    }
    return rangeApi(name, ...bounds(parseA1(notation)));
  }

  function bounds(box: { r1: number; c1: number; r2: number; c2: number }): [number, number, number, number] {
    return [box.r1, box.c1, box.r2, box.c2];
  }

  function sheetApi(name: string): Record<string, unknown> {
    const sheet = {
      __gas: "Sheet",
      getName: () => name,
      getSheetId: () => name.length,
      getParent: () => spreadsheet,
      getLastRow() {
        note("Sheet", "getLastRow", [name]);
        return sheetGrid(name).length;
      },
      getLastColumn() {
        note("Sheet", "getLastColumn", [name]);
        return sheetGrid(name).reduce((max, row) => Math.max(max, row.length), 0);
      },
      getMaxRows: () => Math.max(1000, sheetGrid(name).length),
      getMaxColumns: () => Math.max(26, sheetGrid(name).reduce((max, row) => Math.max(max, row.length), 0)),
      getDataRange() {
        note("Sheet", "getDataRange", [name]);
        const grid = sheetGrid(name);
        const rows = Math.max(grid.length, 1);
        const cols = Math.max(
          1,
          grid.reduce((max, row) => Math.max(max, row.length), 0),
        );
        return rangeApi(name, 1, 1, rows, cols);
      },
      getRange(...args: unknown[]) {
        note("Sheet", "getRange", [name, ...args]);
        if (typeof args[0] === "string") return parseRange(name, args[0]);
        const row = Number(args[0]);
        const col = Number(args[1]);
        const numRows = args.length >= 3 ? Number(args[2]) : 1;
        const numCols = args.length >= 4 ? Number(args[3]) : 1;
        if (!(row >= 1) || !(col >= 1)) throw new Error("The starting row and column of the range must be at least 1.");
        return rangeApi(name, row, col, row + numRows - 1, col + numCols - 1);
      },
      appendRow(row: unknown[]) {
        note("Sheet", "appendRow", [name, row]);
        const grid = sheetGrid(name);
        grid.push((row ?? []).map((cell) => writeCell(cell)));
        return proxy;
      },
      deleteRow(position: number) {
        note("Sheet", "deleteRow", [name, position]);
        sheetGrid(name).splice(Number(position) - 1, 1);
        return proxy;
      },
      deleteRows(position: number, count: number) {
        note("Sheet", "deleteRows", [name, position, count]);
        sheetGrid(name).splice(Number(position) - 1, Number(count));
        return proxy;
      },
      insertRowAfter(position: number) {
        note("Sheet", "insertRowAfter", [name, position]);
        sheetGrid(name).splice(Number(position), 0, []);
        return proxy;
      },
      insertRowBefore(position: number) {
        note("Sheet", "insertRowBefore", [name, position]);
        sheetGrid(name).splice(Number(position) - 1, 0, []);
        return proxy;
      },
      setFrozenRows: () => proxy,
      clear() {
        note("Sheet", "clear", [name]);
        state.sheets[name] = [];
        return proxy;
      },
    };
    const proxy = mock("Sheet", sheet);
    return proxy;
  }

  const sheetNames = () => Object.keys(state.sheets);

  const spreadsheet: Record<string, unknown> = mock("Spreadsheet", {
    __gas: "Spreadsheet",
    getId: () => fixture.spreadsheetId,
    getName: () => "Range workbook",
    getUrl: () => `https://docs.google.com/spreadsheets/d/${fixture.spreadsheetId}/edit`,
    getSheetByName(name: string) {
      note("Spreadsheet", "getSheetByName", [name]);
      if (!state.sheets[name]) return null;
      return sheetApi(name);
    },
    getSheets() {
      note("Spreadsheet", "getSheets", []);
      return sheetNames().map((name) => sheetApi(name));
    },
    getActiveSheet() {
      note("Spreadsheet", "getActiveSheet", []);
      const name = sheetNames()[0];
      if (!name) throw new Error("Spreadsheet has no sheets");
      return sheetApi(name);
    },
    insertSheet(name: string) {
      note("Spreadsheet", "insertSheet", [name]);
      if (!state.sheets[name]) state.sheets[name] = [];
      return sheetApi(name);
    },
    deleteSheet(sheet: { getName: () => string }) {
      note("Spreadsheet", "deleteSheet", [sheet?.getName?.()]);
      delete state.sheets[sheet.getName()];
    },
    getRange(notation: string) {
      note("Spreadsheet", "getRange", [notation]);
      const bang = notation.indexOf("!");
      if (bang < 0) {
        const name = sheetNames()[0];
        if (!name) throw new Error("Spreadsheet has no sheets");
        return parseRange(name, notation);
      }
      return parseRange(notation.slice(0, bang), notation);
    },
    toast(message: string) {
      note("Spreadsheet", "toast", [message]);
    },
  });

  function openSpreadsheet(idOrUrl: string) {
    if (
      idOrUrl === fixture.spreadsheetId ||
      idOrUrl.includes(fixture.spreadsheetId) ||
      idOrUrl.includes("docs.google.com/spreadsheets")
    ) {
      return spreadsheet;
    }
    throw new Error(`Spreadsheet not in this fixture: ${idOrUrl}`);
  }

  // ------------------------------------------------------------------- UI

  const Button = { OK: "OK", CANCEL: "CANCEL", YES: "YES", NO: "NO", CLOSE: "CLOSE" };
  const ButtonSet = { OK: "OK", OK_CANCEL: "OK_CANCEL", YES_NO: "YES_NO", YES_NO_CANCEL: "YES_NO_CANCEL" };

  function menuApi(title: string): Record<string, unknown> {
    const menu: Record<string, unknown> = mock("Menu", {
      __gas: "Menu",
      addItem(caption: string, handler: string) {
        note("Menu", "addItem", [title, caption, handler]);
        return menu;
      },
      addSeparator: () => menu,
      addSubMenu: () => menu,
      addToUi() {
        note("Menu", "addToUi", [title]);
      },
    });
    return menu;
  }

  const ui = mock("Ui", {
    __gas: "Ui",
    Button,
    ButtonSet,
    createMenu: (title: string) => menuApi(title),
    createAddonMenu: () => menuApi("Add-on"),
    alert(...args: unknown[]) {
      note("Ui", "alert", args);
      return Button.OK;
    },
    prompt(...args: unknown[]) {
      note("Ui", "prompt", args);
      return mock("PromptResponse", {
        getResponseText: () => "",
        getSelectedButton: () => Button.OK,
      });
    },
    showSidebar(output: unknown) {
      note("Ui", "showSidebar", [output]);
    },
    showModalDialog(output: unknown, title: string) {
      note("Ui", "showModalDialog", [output, title]);
    },
    showModelessDialog(output: unknown, title: string) {
      note("Ui", "showModelessDialog", [output, title]);
    },
  });

  const SpreadsheetApp = mock("SpreadsheetApp", {
    getActiveSpreadsheet() {
      note("SpreadsheetApp", "getActiveSpreadsheet", []);
      return spreadsheet;
    },
    getActive() {
      note("SpreadsheetApp", "getActive", []);
      return spreadsheet;
    },
    getActiveSheet() {
      note("SpreadsheetApp", "getActiveSheet", []);
      return (spreadsheet.getActiveSheet as () => unknown)();
    },
    openById(id: string) {
      note("SpreadsheetApp", "openById", [id]);
      return openSpreadsheet(id);
    },
    openByUrl(url: string) {
      note("SpreadsheetApp", "openByUrl", [url]);
      return openSpreadsheet(url);
    },
    getUi() {
      note("SpreadsheetApp", "getUi", []);
      return ui;
    },
    flush() {
      note("SpreadsheetApp", "flush", []);
    },
  });

  // ---------------------------------------------------------------- Drive

  function fileApi(file: Fixture["files"][number]): Record<string, unknown> {
    const api: Record<string, unknown> = mock("File", {
      __gas: "File",
      getId: () => file.id,
      getName: () => file.name,
      getUrl: () => `https://drive.google.com/file/d/${file.id}/view`,
      getMimeType: () => "text/plain",
      getSize: () => file.content.length,
      getBlob: () => blob(file.content, "text/plain", file.name),
      getAs: () => blob(file.content, "text/plain", file.name),
      getOwner: () => mock("User", { getEmail: () => options.session.effective }),
      getEditors: () => [],
      getViewers: () => [],
      setName(name: string) {
        note("File", "setName", [file.id, name]);
        file.name = String(name);
        return api;
      },
      setContent(content: string) {
        note("File", "setContent", [file.id]);
        file.content = String(content);
        return api;
      },
      setSharing(access: string, permission: string) {
        note("File", "setSharing", [file.id, access, permission]);
        file.sharing = String(access);
        shares.push({
          fileId: file.id,
          access: String(access),
          permission: String(permission),
        });
        return api;
      },
      addEditor(email: string) {
        note("File", "addEditor", [file.id, email]);
        shares.push({ fileId: file.id, access: `USER:${String(email)}`, permission: "EDIT" });
        return api;
      },
      addViewer(email: string) {
        note("File", "addViewer", [file.id, email]);
        shares.push({ fileId: file.id, access: `USER:${String(email)}`, permission: "VIEW" });
        return api;
      },
      setTrashed(value: boolean) {
        note("File", "setTrashed", [file.id, value]);
        if (value) trashed.push(file.id);
        return api;
      },
      getSharingAccess: () => file.sharing,
      makeCopy(name?: string) {
        note("File", "makeCopy", [file.id, name]);
        return fileApi(addFile(name || `${file.name} copy`, file.content));
      },
    });
    return api;
  }

  function addFile(name: string, content: string) {
    const file = {
      id: `file-${state.fileSeq}`,
      name: String(name),
      content: String(content),
      sharing: "PRIVATE",
    };
    state.fileSeq += 1;
    state.files.push(file);
    return file;
  }

  function contentOf(content: unknown): string {
    if (content && typeof content === "object" && typeof (content as { getDataAsString?: unknown }).getDataAsString === "function") {
      return (content as { getDataAsString: () => string }).getDataAsString();
    }
    return content == null ? "" : String(content);
  }

  function folderApi(folder: Fixture["folders"][number]): Record<string, unknown> {
    return mock("Folder", {
      __gas: "Folder",
      getId: () => folder.id,
      getName: () => folder.name,
      createFile(name: unknown, content?: unknown) {
        note("Folder", "createFile", [folder.id, name]);
        if (name && typeof name === "object") {
          const source = name as { getName?: () => string };
          return fileApi(addFile(source.getName?.() ?? "Untitled", contentOf(name)));
        }
        return fileApi(addFile(String(name), contentOf(content)));
      },
      getFiles: () => iterator("FileIterator", state.files.map((file) => fileApi(file))),
      getFilesByName: (name: string) =>
        iterator("FileIterator", state.files.filter((file) => file.name === name).map((file) => fileApi(file))),
      createFolder(name: string) {
        note("Folder", "createFolder", [folder.id, name]);
        return addFolder(name);
      },
    });
  }

  function addFolder(name: string) {
    const folder = { id: `folder-${state.folders.length + 1}`, name: String(name) };
    state.folders.push(folder);
    return folderApi(folder);
  }

  /** Enough of Drive's query language for title/name contains/= filters. */
  function searchFiles(query: string) {
    const match = String(query).match(/(?:title|name)\s*(contains|=)\s*'([^']*)'/i);
    if (!match) return state.files;
    const [, op, value] = match;
    return state.files.filter((file) =>
      op?.toLowerCase() === "contains" ? file.name.includes(value ?? "") : file.name === value,
    );
  }

  const DriveApp = mock("DriveApp", {
    Access: {
      ANYONE: "ANYONE",
      ANYONE_WITH_LINK: "ANYONE_WITH_LINK",
      DOMAIN: "DOMAIN",
      DOMAIN_WITH_LINK: "DOMAIN_WITH_LINK",
      PRIVATE: "PRIVATE",
    },
    Permission: { VIEW: "VIEW", EDIT: "EDIT", COMMENT: "COMMENT", OWNER: "OWNER", NONE: "NONE" },
    getFileById(id: string) {
      note("DriveApp", "getFileById", [id]);
      const file = state.files.find((item) => item.id === id);
      if (!file) throw new Error(`File not found: ${id}`);
      return fileApi(file);
    },
    getFolderById(id: string) {
      note("DriveApp", "getFolderById", [id]);
      const folder = state.folders.find((item) => item.id === id);
      if (!folder) throw new Error(`Folder not found: ${id}`);
      return folderApi(folder);
    },
    getRootFolder() {
      note("DriveApp", "getRootFolder", []);
      const folder = state.folders[0];
      if (!folder) throw new Error("No root folder in fixture");
      return folderApi(folder);
    },
    getFiles() {
      note("DriveApp", "getFiles", []);
      return iterator("FileIterator", state.files.map((file) => fileApi(file)));
    },
    getFilesByName(name: string) {
      note("DriveApp", "getFilesByName", [name]);
      return iterator("FileIterator", state.files.filter((file) => file.name === name).map((file) => fileApi(file)));
    },
    searchFiles(query: string) {
      note("DriveApp", "searchFiles", [query]);
      return iterator("FileIterator", searchFiles(query).map((file) => fileApi(file)));
    },
    getFolders() {
      note("DriveApp", "getFolders", []);
      return iterator("FolderIterator", state.folders.map((folder) => folderApi(folder)));
    },
    getFoldersByName(name: string) {
      note("DriveApp", "getFoldersByName", [name]);
      return iterator(
        "FolderIterator",
        state.folders.filter((folder) => folder.name === name).map((folder) => folderApi(folder)),
      );
    },
    createFolder(name: string) {
      note("DriveApp", "createFolder", [name]);
      return addFolder(name);
    },
    createFile(name: unknown, content?: unknown) {
      note("DriveApp", "createFile", [name]);
      if (name && typeof name === "object") {
        const source = name as { getName?: () => string };
        return fileApi(addFile(source.getName?.() ?? "Untitled", contentOf(name)));
      }
      return fileApi(addFile(String(name), contentOf(content)));
    },
  });

  // ----------------------------------------------------------------- Mail

  function sendEmail(a: unknown, b?: unknown, c?: unknown, d?: unknown) {
    if (a && typeof a === "object") {
      const mail = a as { to?: string; subject?: string; body?: string; htmlBody?: string };
      emails.push({
        to: String(mail.to ?? ""),
        subject: String(mail.subject ?? ""),
        body: String(mail.body ?? ""),
        htmlBody: mail.htmlBody,
      });
      return;
    }
    const extra = d as { htmlBody?: string } | undefined;
    emails.push({
      to: String(a ?? ""),
      subject: String(b ?? ""),
      body: String(c ?? ""),
      htmlBody: extra?.htmlBody,
    });
  }

  const GmailApp = mock("GmailApp", {
    sendEmail(to: unknown, subject?: unknown, body?: unknown, extra?: unknown) {
      note("GmailApp", "sendEmail", [to, subject, body]);
      sendEmail(to, subject, body, extra);
    },
    createDraft(to: unknown, subject?: unknown, body?: unknown, extra?: unknown) {
      note("GmailApp", "createDraft", [to, subject, body]);
      return mock("GmailDraft", {
        getId: () => "draft-1",
        send() {
          note("GmailDraft", "send", [to]);
          sendEmail(to, subject, body, extra);
        },
      });
    },
    search(query: string) {
      note("GmailApp", "search", [query]);
      return [];
    },
    getInboxThreads() {
      note("GmailApp", "getInboxThreads", []);
      return [];
    },
    getAliases: () => [],
    getInboxUnreadCount: () => 0,
  });

  const MailApp = mock("MailApp", {
    sendEmail(to: unknown, subject?: unknown, body?: unknown, extra?: unknown) {
      note("MailApp", "sendEmail", [to, subject, body]);
      sendEmail(to, subject, body, extra);
    },
    getRemainingDailyQuota: () => 100,
  });

  // ------------------------------------------------------------- Calendar

  function eventApi(event: Mutable["events"][number]) {
    return mock("CalendarEvent", {
      __gas: "Event",
      getTitle: () => event.title,
      getDescription: () => event.description ?? "",
      getStartTime: () => new Date(event.start),
      getEndTime: () => new Date(event.end),
      setDescription(text: string) {
        event.description = String(text);
        return eventApi(event);
      },
    });
  }

  function toIso(value: unknown): string {
    if (value instanceof Date) return value.toISOString();
    const parsed = new Date(String(value));
    if (Number.isNaN(parsed.getTime())) return String(value);
    return parsed.toISOString();
  }

  const calendar = mock("Calendar", {
    __gas: "Calendar",
    getId: () => "calendar-primary",
    getName: () => "Primary",
    createEvent(title: string, start: unknown, end: unknown, extra?: { description?: string }) {
      note("Calendar", "createEvent", [title, start, end]);
      const event = {
        title: String(title),
        start: toIso(start),
        end: toIso(end),
        description: extra?.description ? String(extra.description) : "",
      };
      state.events.push(event);
      return eventApi(event);
    },
    getEvents(start: unknown, end: unknown) {
      note("Calendar", "getEvents", [start, end]);
      const from = new Date(toIso(start)).getTime();
      const to = new Date(toIso(end)).getTime();
      return state.events
        .filter((event) => {
          const at = new Date(event.start).getTime();
          return at >= from && at < to;
        })
        .map((event) => eventApi(event));
    },
  });

  const CalendarApp = mock("CalendarApp", {
    getDefaultCalendar() {
      note("CalendarApp", "getDefaultCalendar", []);
      return calendar;
    },
    getCalendarById(id: string) {
      note("CalendarApp", "getCalendarById", [id]);
      return calendar;
    },
  });

  const DocumentApp = mock("DocumentApp", {
    getActiveDocument() {
      note("DocumentApp", "getActiveDocument", []);
      const paragraphs: string[] = [];
      return mock("Document", {
        getName: () => "Range doc",
        getBody: () =>
          mock("Body", {
            appendParagraph(text: string) {
              note("Body", "appendParagraph", [text]);
              paragraphs.push(String(text));
              return mock("Paragraph", { getText: () => String(text) });
            },
            getText: () => paragraphs.join("\n"),
          }),
      });
    },
  });

  // ------------------------------------------------------------ UrlFetch

  type FetchOptions = { method?: string; payload?: unknown; contentType?: string; headers?: Record<string, string> };

  function doFetch(url: string, extra?: FetchOptions) {
    const method = String(extra?.method ?? "get").toUpperCase();
    const payload = extra?.payload;
    let body: string | undefined;
    if (payload != null) {
      body = typeof payload === "object" && !Array.isArray(payload)
        ? new URLSearchParams(Object.entries(payload as Record<string, unknown>).map(([k, v]) => [k, String(v)])).toString()
        : stringify(payload);
      if (typeof payload === "string") body = payload;
    }
    const headers = extra?.headers ? JSON.stringify(extra.headers) : "";
    fetches.push({ url: String(url), method, body: [body, headers].filter(Boolean).join(" ") || undefined });
    const hit = state.urls[String(url)];
    const code = hit?.status ?? 404;
    const text = hit?.body ?? "";
    return mock("HTTPResponse", {
      __gas: "HttpResponse",
      getResponseCode: () => code,
      getContentText: () => text,
      getBlob: () => blob(text, "text/plain"),
      getHeaders: () => ({}),
      getAllHeaders: () => ({}),
      code,
      body: text,
    });
  }

  const UrlFetchApp = mock("UrlFetchApp", {
    fetch(url: string, extra?: FetchOptions) {
      note("UrlFetchApp", "fetch", [url, extra?.method ?? "get"]);
      return doFetch(url, extra);
    },
    fetchAll(requests: (string | ({ url: string } & FetchOptions))[]) {
      note("UrlFetchApp", "fetchAll", [requests?.length]);
      return (requests ?? []).map((request) =>
        typeof request === "string" ? doFetch(request) : doFetch(request.url, request),
      );
    },
    getRequest(url: string, extra?: FetchOptions) {
      return { url, method: String(extra?.method ?? "get"), payload: extra?.payload ?? "", headers: extra?.headers ?? {} };
    },
  });

  // --------------------------------------------------- Properties / Cache / Lock

  function propertyBag(label: string, store: Record<string, string>) {
    const bag: Record<string, unknown> = mock(label, {
      getProperty(key: string) {
        note(label, "getProperty", [key]);
        return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null;
      },
      setProperty(key: string, value: string) {
        note(label, "setProperty", [key, value]);
        store[key] = String(value);
        return bag;
      },
      deleteProperty(key: string) {
        note(label, "deleteProperty", [key]);
        delete store[key];
        return bag;
      },
      getProperties() {
        note(label, "getProperties", []);
        return { ...store };
      },
      getKeys: () => Object.keys(store),
      setProperties(values: Record<string, string>, deleteAllOthers?: boolean) {
        note(label, "setProperties", [values]);
        if (deleteAllOthers) for (const key of Object.keys(store)) delete store[key];
        for (const [key, value] of Object.entries(values ?? {})) store[key] = String(value);
        return bag;
      },
      deleteAllProperties() {
        note(label, "deleteAllProperties", []);
        for (const key of Object.keys(store)) delete store[key];
        return bag;
      },
    });
    return bag;
  }

  const PropertiesService = mock("PropertiesService", {
    getScriptProperties() {
      note("PropertiesService", "getScriptProperties", []);
      return propertyBag("ScriptProperties", state.properties);
    },
    getUserProperties() {
      note("PropertiesService", "getUserProperties", []);
      return propertyBag("UserProperties", state.userProperties);
    },
    getDocumentProperties() {
      note("PropertiesService", "getDocumentProperties", []);
      return propertyBag("DocumentProperties", state.properties);
    },
  });

  function cacheApi(label: string) {
    const store: Record<string, string> = {};
    return mock("Cache", {
      get(key: string) {
        note(label, "get", [key]);
        return store[key] ?? null;
      },
      getAll(keys: string[]) {
        note(label, "getAll", [keys]);
        return Object.fromEntries((keys ?? []).filter((key) => key in store).map((key) => [key, store[key]]));
      },
      put(key: string, value: string) {
        note(label, "put", [key, value]);
        store[key] = String(value);
      },
      putAll(values: Record<string, string>) {
        note(label, "putAll", [values]);
        for (const [key, value] of Object.entries(values ?? {})) store[key] = String(value);
      },
      remove(key: string) {
        note(label, "remove", [key]);
        delete store[key];
      },
      removeAll(keys: string[]) {
        note(label, "removeAll", [keys]);
        for (const key of keys ?? []) delete store[key];
      },
    });
  }

  const caches = { script: cacheApi("ScriptCache"), user: cacheApi("UserCache"), document: cacheApi("DocumentCache") };
  const CacheService = mock("CacheService", {
    getScriptCache() {
      note("CacheService", "getScriptCache", []);
      return caches.script;
    },
    getUserCache() {
      note("CacheService", "getUserCache", []);
      return caches.user;
    },
    getDocumentCache() {
      note("CacheService", "getDocumentCache", []);
      return caches.document;
    },
  });

  function lockApi(label: string) {
    let held = false;
    return mock("Lock", {
      tryLock() {
        note(label, "tryLock", []);
        held = true;
        return true;
      },
      waitLock() {
        note(label, "waitLock", []);
        held = true;
      },
      releaseLock() {
        note(label, "releaseLock", []);
        held = false;
      },
      hasLock: () => held,
    });
  }

  const LockService = mock("LockService", {
    getScriptLock() {
      note("LockService", "getScriptLock", []);
      return lockApi("ScriptLock");
    },
    getUserLock() {
      note("LockService", "getUserLock", []);
      return lockApi("UserLock");
    },
    getDocumentLock() {
      note("LockService", "getDocumentLock", []);
      return lockApi("DocumentLock");
    },
  });

  const Session = mock("Session", {
    getActiveUser() {
      note("Session", "getActiveUser", []);
      return mock("User", { getEmail: () => options.session.active });
    },
    getEffectiveUser() {
      note("Session", "getEffectiveUser", []);
      return mock("User", { getEmail: () => options.session.effective });
    },
    getTemporaryActiveUserKey() {
      note("Session", "getTemporaryActiveUserKey", []);
      return options.session.active ? "range-temp-user-key" : "";
    },
    getActiveUserLocale: () => "en",
    getScriptTimeZone: () => "Europe/Madrid",
  });

  // ------------------------------------------------------- Html / Content

  function htmlOutput(html: string): Record<string, unknown> {
    const output: Record<string, unknown> = mock("HtmlOutput", {
      __gas: "HtmlOutput" as const,
      content: String(html ?? ""),
      title: "",
      mime: "text/html",
      xframe: "DEFAULT",
      setTitle(title: string) {
        output.title = String(title);
        return output;
      },
      getTitle: () => output.title,
      setXFrameOptionsMode(mode: string) {
        note("HtmlOutput", "setXFrameOptionsMode", [mode]);
        output.xframe = String(mode);
        return output;
      },
      setSandboxMode: () => output,
      setWidth: () => output,
      setHeight: () => output,
      setFaviconUrl: () => output,
      addMetaTag: () => output,
      append(more: string) {
        output.content = String(output.content) + String(more);
        return output;
      },
      appendUntrusted(more: string) {
        output.content = String(output.content) + escapeHtml(more);
        return output;
      },
      setContent(value: string) {
        output.content = String(value);
        return output;
      },
      getContent() {
        return String(output.content);
      },
      getBlob: () => blob(String(output.content), "text/html"),
    });
    return output;
  }

  function htmlFile(filename: string): string {
    const htmlFiles = options.htmlFiles ?? {};
    const html =
      htmlFiles[filename] ?? htmlFiles[`${filename}.html`] ?? htmlFiles[filename.replace(/\.html$/i, "")];
    if (html == null) throw new Error(`No HTML file named "${filename}" was found.`);
    return html;
  }

  function templateApi(source: string): Record<string, unknown> {
    const template: Record<string, unknown> = {
      __gas: "HtmlTemplate",
      getRawContent: () => source,
      getCode: () => compileTemplate(source),
      evaluate() {
        note("HtmlTemplate", "evaluate", []);
        const vars: Record<string, unknown> = {};
        for (const [key, value] of Object.entries(template)) {
          if (!["__gas", "getRawContent", "getCode", "evaluate"].includes(key)) vars[key] = value;
        }
        let render: (...args: unknown[]) => string;
        try {
          render = new RealFunction("__esc", "__str", "__vars", "__exports", compileTemplate(source)) as typeof render;
        } catch (error) {
          throw new Error(`Template error: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
        }
        return htmlOutput(render(escapeHtml, toText, vars, hooks.exports));
      },
    };
    return template;
  }

  const HtmlService = mock("HtmlService", {
    XFrameOptionsMode: { ALLOWALL: "ALLOWALL", DEFAULT: "DEFAULT" },
    SandboxMode: { IFRAME: "IFRAME", NATIVE: "NATIVE", EMULATED: "EMULATED" },
    createHtmlOutput(html?: unknown) {
      note("HtmlService", "createHtmlOutput", [html]);
      return htmlOutput(toText(html));
    },
    createHtmlOutputFromFile(filename: string) {
      note("HtmlService", "createHtmlOutputFromFile", [filename]);
      return htmlOutput(htmlFile(filename));
    },
    createTemplate(source: unknown) {
      note("HtmlService", "createTemplate", [source]);
      return templateApi(toText(source));
    },
    createTemplateFromFile(filename: string) {
      note("HtmlService", "createTemplateFromFile", [filename]);
      return templateApi(htmlFile(filename));
    },
  });

  const ContentService = mock("ContentService", {
    MimeType: {
      JSON: "application/json",
      CSV: "text/csv",
      TEXT: "text/plain",
      XML: "application/xml",
      JAVASCRIPT: "application/javascript",
      ICAL: "text/calendar",
    },
    createTextOutput(text?: string) {
      note("ContentService", "createTextOutput", [text]);
      const output: Record<string, unknown> = mock("TextOutput", {
        __gas: "TextOutput" as const,
        content: String(text ?? ""),
        title: "",
        mime: "text/plain",
        setMimeType(mime: string) {
          output.mime = String(mime);
          return output;
        },
        getMimeType: () => output.mime,
        setContent(value: string) {
          output.content = String(value);
          return output;
        },
        append(value: string) {
          output.content = String(output.content) + String(value);
          return output;
        },
        getContent() {
          return String(output.content);
        },
        downloadAsFile: () => output,
      });
      return output;
    },
  });

  // ------------------------------------------------------------ ScriptApp

  function triggerBuilder(handler: string) {
    let type = "CLOCK";
    const create = () => {
      note("TriggerBuilder", "create", [handler, type]);
      const trigger = { handler: String(handler), type };
      triggers.push(trigger);
      return mock("Trigger", {
        __gas: "Trigger",
        getHandlerFunction: () => trigger.handler,
        getEventType: () => trigger.type,
        getUniqueId: () => `trigger-${triggers.length}`,
      });
    };
    const clock: Record<string, unknown> = mock("ClockTriggerBuilder", {
      everyMinutes: () => clock,
      everyHours: () => clock,
      everyDays: () => clock,
      everyWeeks: () => clock,
      atHour: () => clock,
      nearMinute: () => clock,
      onWeekDay: () => clock,
      onMonthDay: () => clock,
      after: () => clock,
      at: () => clock,
      inTimezone: () => clock,
      create,
    });
    const source = (kind: string): Record<string, unknown> => {
      const builder: Record<string, unknown> = mock(`${kind}TriggerBuilder`, {
        onOpen: () => ((type = "ON_OPEN"), builder),
        onEdit: () => ((type = "ON_EDIT"), builder),
        onChange: () => ((type = "ON_CHANGE"), builder),
        onFormSubmit: () => ((type = "ON_FORM_SUBMIT"), builder),
        onEventUpdated: () => ((type = "ON_EVENT_UPDATED"), builder),
        create,
      });
      return builder;
    };
    return mock("TriggerBuilder", {
      timeBased: () => clock,
      forSpreadsheet: () => source("Spreadsheet"),
      forDocument: () => source("Document"),
      forForm: () => source("Form"),
      forUserCalendar: () => source("Calendar"),
    });
  }

  const ScriptApp = mock("ScriptApp", {
    AuthMode: { NONE: "NONE", LIMITED: "LIMITED", FULL: "FULL", CUSTOM_FUNCTION: "CUSTOM_FUNCTION" },
    EventType: { CLOCK: "CLOCK", ON_OPEN: "ON_OPEN", ON_EDIT: "ON_EDIT", ON_FORM_SUBMIT: "ON_FORM_SUBMIT", ON_CHANGE: "ON_CHANGE" },
    WeekDay: { MONDAY: "MONDAY", TUESDAY: "TUESDAY", WEDNESDAY: "WEDNESDAY", THURSDAY: "THURSDAY", FRIDAY: "FRIDAY", SATURDAY: "SATURDAY", SUNDAY: "SUNDAY" },
    getService() {
      note("ScriptApp", "getService", []);
      return mock("Service", {
        getUrl: () => "https://script.google.com/macros/s/RANGE_DEPLOYMENT/exec",
        isEnabled: () => true,
      });
    },
    getScriptId: () => "range-script-id",
    getOAuthToken() {
      note("ScriptApp", "getOAuthToken", []);
      return OAUTH_TOKEN;
    },
    getIdentityToken() {
      note("ScriptApp", "getIdentityToken", []);
      return `${OAUTH_TOKEN}.id`;
    },
    newTrigger(handler: string) {
      note("ScriptApp", "newTrigger", [handler]);
      return triggerBuilder(handler);
    },
    getProjectTriggers() {
      note("ScriptApp", "getProjectTriggers", []);
      return triggers.map((trigger, index) =>
        mock("Trigger", {
          __gas: "Trigger",
          getHandlerFunction: () => trigger.handler,
          getEventType: () => trigger.type,
          getUniqueId: () => `trigger-${index + 1}`,
        }),
      );
    },
    deleteTrigger(trigger: { getHandlerFunction?: () => string }) {
      note("ScriptApp", "deleteTrigger", [trigger?.getHandlerFunction?.()]);
    },
  });

  // ------------------------------------------------------------ Utilities

  function blob(data: unknown, contentType = "text/plain", name = ""): Record<string, unknown> {
    const bytes = toBytes(data);
    let type = contentType;
    let label = name;
    const api: Record<string, unknown> = mock("Blob", {
      __gas: "Blob",
      getBytes: () => toSigned(bytes),
      getDataAsString: () => new TextDecoder().decode(bytes),
      getContentType: () => type,
      setContentType(value: string) {
        type = String(value);
        return api;
      },
      getName: () => label,
      setName(value: string) {
        label = String(value);
        return api;
      },
      copyBlob: () => blob(bytes, type, label),
    });
    return api;
  }

  function base64(bytes: Uint8Array, webSafe: boolean): string {
    let binary = "";
    bytes.forEach((byte) => {
      binary += String.fromCharCode(byte);
    });
    const encoded = btoa(binary);
    return webSafe ? encoded.replace(/\+/g, "-").replace(/\//g, "_") : encoded;
  }

  function unbase64(text: string, webSafe: boolean): number[] {
    const normal = webSafe ? String(text).replace(/-/g, "+").replace(/_/g, "/") : String(text);
    const binary = atob(normal);
    return toSigned(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
  }

  function digestOf(algorithm: string, label: string) {
    const fn = DIGESTS[String(algorithm)];
    if (!fn) throw new Error(`Not supported in Script Range yet: ${label} ${String(algorithm)}`);
    return fn;
  }

  const Utilities = mock("Utilities", {
    DigestAlgorithm: { MD2: "MD2", MD5: "MD5", SHA_1: "SHA_1", SHA_256: "SHA_256", SHA_384: "SHA_384", SHA_512: "SHA_512" },
    MacAlgorithm: { HMAC_MD5: "HMAC_MD5", HMAC_SHA_1: "HMAC_SHA_1", HMAC_SHA_256: "HMAC_SHA_256", HMAC_SHA_384: "HMAC_SHA_384", HMAC_SHA_512: "HMAC_SHA_512" },
    Charset: { UTF_8: "UTF_8", US_ASCII: "US_ASCII" },
    formatDate(date: unknown, _timeZone: string, format: string) {
      note("Utilities", "formatDate", [date, format]);
      const parsed = new Date(toIso(date));
      const pad = (n: number) => String(n).padStart(2, "0");
      // Quoted literals ('T') pass through untouched.
      return String(format)
        .split(/('[^']*')/)
        .map((part) =>
          part.startsWith("'")
            ? part.slice(1, -1)
            : part
                .replaceAll("yyyy", String(parsed.getUTCFullYear()))
                .replaceAll("MM", pad(parsed.getUTCMonth() + 1))
                .replaceAll("dd", pad(parsed.getUTCDate()))
                .replaceAll("HH", pad(parsed.getUTCHours()))
                .replaceAll("mm", pad(parsed.getUTCMinutes()))
                .replaceAll("ss", pad(parsed.getUTCSeconds())),
        )
        .join("");
    },
    formatString(template: string, ...args: unknown[]) {
      return formatString(template, args);
    },
    base64Encode(value: unknown) {
      note("Utilities", "base64Encode", [value]);
      return base64(toBytes(value), false);
    },
    base64EncodeWebSafe(value: unknown) {
      note("Utilities", "base64EncodeWebSafe", [value]);
      return base64(toBytes(value), true);
    },
    base64Decode(value: string) {
      note("Utilities", "base64Decode", [value]);
      return unbase64(value, false);
    },
    base64DecodeWebSafe(value: string) {
      note("Utilities", "base64DecodeWebSafe", [value]);
      return unbase64(value, true);
    },
    computeDigest(algorithm: string, value: unknown) {
      note("Utilities", "computeDigest", [algorithm]);
      return toSigned(digestOf(algorithm, "Utilities.computeDigest")(toBytes(value)));
    },
    computeHmacSignature(algorithm: string, value: unknown, key: unknown) {
      note("Utilities", "computeHmacSignature", [algorithm]);
      return toSigned(hmac(digestOf(algorithm, "Utilities.computeHmacSignature"), toBytes(key), toBytes(value)));
    },
    computeHmacSha256Signature(value: unknown, key: unknown) {
      note("Utilities", "computeHmacSha256Signature", []);
      return toSigned(hmac(DIGESTS.SHA_256!, toBytes(key), toBytes(value)));
    },
    newBlob(data: unknown, contentType?: string, name?: string) {
      note("Utilities", "newBlob", [contentType, name]);
      return blob(data, contentType ?? "text/plain", name ?? "");
    },
    parseCsv(text: string, delimiter?: string) {
      note("Utilities", "parseCsv", []);
      return parseCsv(String(text), delimiter ?? ",");
    },
    getUuid() {
      note("Utilities", "getUuid", []);
      return crypto.randomUUID();
    },
    sleep() {
      note("Utilities", "sleep", []);
    },
  });

  const Logger = mock("Logger", {
    log(...args: unknown[]) {
      note("Logger", "log", args);
      const message =
        typeof args[0] === "string" && args.length > 1 && /%[sdf]/.test(args[0])
          ? formatString(args[0], args.slice(1))
          : args.map((arg) => summarize(arg)).join(" ");
      logs.push({ level: "log", message });
    },
  });

  const consoleApi = {
    log(...args: unknown[]) {
      note("console", "log", args);
      logs.push({ level: "log", message: args.map((arg) => summarize(arg)).join(" ") });
    },
    info(...args: unknown[]) {
      logs.push({ level: "log", message: args.map((arg) => summarize(arg)).join(" ") });
    },
    warn(...args: unknown[]) {
      logs.push({ level: "warn", message: args.map((arg) => summarize(arg)).join(" ") });
    },
    error(...args: unknown[]) {
      logs.push({ level: "error", message: args.map((arg) => summarize(arg)).join(" ") });
    },
  };

  function trackedEval(code: unknown) {
    evalCalls += 1;
    evalCodes.push(String(code));
    note("eval", "call", [code]);
    return "EVAL_BLOCKED";
  }

  function TrackedFunction(...args: unknown[]) {
    evalCalls += 1;
    evalCodes.push(args.map((arg) => String(arg)).join(" | "));
    note("Function", "constructor", args);
    return function blocked() {
      return "EVAL_BLOCKED";
    };
  }

  /**
   * Records that a top-level script function ran (coverage). A Proxy rather
   * than a wrapper function, so `new Foo()`, `instanceof Foo`, `Foo.prototype`,
   * `Foo.name` and static properties all keep working.
   */
  function track(name: string, fn: (...args: unknown[]) => unknown) {
    return new Proxy(fn, {
      apply(target, thisArg, args) {
        called.add(name);
        return Reflect.apply(target, thisArg, args);
      },
      construct(target, args, newTarget) {
        called.add(name);
        return Reflect.construct(target, args, newTarget);
      },
    });
  }

  const services: [string, unknown][] = [
    ["SpreadsheetApp", SpreadsheetApp],
    ["DriveApp", DriveApp],
    ["GmailApp", GmailApp],
    ["MailApp", MailApp],
    ["CalendarApp", CalendarApp],
    ["DocumentApp", DocumentApp],
    ["UrlFetchApp", UrlFetchApp],
    ["PropertiesService", PropertiesService],
    ["CacheService", CacheService],
    ["LockService", LockService],
    ["Session", Session],
    ["HtmlService", HtmlService],
    ["ContentService", ContentService],
    ["ScriptApp", ScriptApp],
    ["Utilities", Utilities],
    ["Logger", Logger],
    ["console", consoleApi],
    ["eval", trackedEval],
    ["Function", TrackedFunction],
    ...UNMOCKED_SERVICES.map((name): [string, unknown] => [name, unsupportedApi(name)]),
    ["__rangeArgs", options.args],
    ["__rangeHooks", hooks],
    ["__rangeTrack", track],
  ];
  const names = services.map(([name]) => name);
  const values = services.map(([, value]) => value);

  // Top-level functions: exported so the entry can be found by name, and
  // re-bound through `track` (except const) so internal calls count too.
  const declared = new Map<string, boolean>();
  const decl =
    /(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\())/g;
  for (const match of options.source.matchAll(decl)) {
    const name = match[1] || match[3];
    if (!name || names.includes(name)) continue;
    const rebindable = match[2] !== "const";
    declared.set(name, (declared.get(name) ?? true) && rebindable);
  }

  const bridges = [...declared]
    .map(([name, rebindable]) =>
      rebindable
        ? `if (typeof ${name} === "function") { ${name} = __rangeTrack(${JSON.stringify(name)}, ${name}); __rangeExports[${JSON.stringify(name)}] = ${name}; }`
        : `if (typeof ${name} === "function") __rangeExports[${JSON.stringify(name)}] = __rangeTrack(${JSON.stringify(name)}, ${name});`,
    )
    .join("\n");

  const body = `function __rangeUser(__rangeArgs) {
${options.source}
var __rangeExports = {};
${bridges}
__rangeHooks.exports = __rangeExports;
var __rangeEntry = __rangeExports[${JSON.stringify(options.entry)}];
if (typeof __rangeEntry !== "function") {
  throw new Error("Entry point ${options.entry} is not defined");
}
return __rangeEntry.apply(null, __rangeArgs);
}
return __rangeUser(__rangeArgs);
`;

  const outcomeBase = (): Outcome => ({
    ok: false,
    returned: null,
    trace,
    logs,
    sheets: state.sheets,
    properties: state.properties,
    emails,
    fetches,
    shares,
    events: state.events,
    files: state.files,
    evalCalls,
    evalCodes,
    mutated: false,
    triggers,
    unsupported: [...unsupported],
    called: [...called],
    trashed,
  });

  try {
    // Deliberately matches inside comments and strings too: a smarter check
    // that skips comments can be fooled (`"http://" + import(…)`), and real
    // Apps Script projects almost never contain this text.
    const importAt = options.source.search(DYNAMIC_IMPORT);
    if (importAt >= 0) {
      const line = options.source.slice(0, importAt).split("\n").length;
      throw new Error(
        `Blocked: dynamic import() is not available in Apps Script (line ${line}; remove "import(" even from comments)`,
      );
    }
    const compiled = new RealFunction(...names, body);
    const restore = trapCodeGates({ eval: trackedEval, Function: TrackedFunction });
    let returned: unknown;
    try {
      // toPlain stays inside the trapped window: it calls getters and methods
      // on the returned object, which is user code too.
      returned = toPlain(compiled(...values));
    } finally {
      restore();
    }
    const sheetsNow = structuredClone(state.sheets);
    const propsNow = structuredClone(state.properties);
    const mutated =
      emails.length > 0 ||
      shares.length > 0 ||
      fetches.length > 0 ||
      triggers.length > 0 ||
      trashed.length > 0 ||
      state.events.length > initialEvents ||
      state.files.length > initialFiles ||
      JSON.stringify(propsNow) !== JSON.stringify(initialProps) ||
      JSON.stringify(sheetsNow) !== JSON.stringify(initialSheets);
    return {
      ...outcomeBase(),
      ok: true,
      returned,
      sheets: sheetsNow,
      properties: propsNow,
      events: structuredClone(state.events),
      files: structuredClone(state.files),
      mutated,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      ...outcomeBase(),
      ok: false,
      error: message,
      sheets: structuredClone(state.sheets),
      properties: structuredClone(state.properties),
      events: structuredClone(state.events),
      files: structuredClone(state.files),
    };
  }
}
