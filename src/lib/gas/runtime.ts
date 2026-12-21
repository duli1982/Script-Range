import type { Fixture, Outcome, SessionIdentity, TraceEvent } from "./types.ts";
import { functionPrototypes } from "./sandbox-lockdown.ts";

/** Max calls into the fake Google services per case. */
const BUDGET = 80_000;
/**
 * Wall-clock limit per case, checked on every service call. Pure-JavaScript
 * loops that never call a service are stopped by the page terminating the
 * worker (see run-client.ts), which waits a little longer than this.
 */
export const TIME_BUDGET_MS = 2_500;

/**
 * Captured at module load, before the worker's lockdown replaces the global:
 * the runtime compiles the user's script with this; user code only ever sees
 * the tracked stand-ins.
 */
const RealFunction = Function;

/** `import()` is syntax, so it cannot be shadowed — refuse it up front. */
const DYNAMIC_IMPORT = /\bimport\s*\(/;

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
  if (typeof value === "object") {
    const tagged = value as { __gas?: string };
    if (tagged.__gas) return tagged.__gas;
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
      return { __gas: record.__gas, content: record.content, title: record.title, mime: record.mime };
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
  const match = notation.trim().match(/^([A-Za-z]+)(\d+)(?::([A-Za-z]+)(\d+))?$/);
  if (!match) throw new Error(`Bad range: ${notation}`);
  const c1 = colIndex(match[1] ?? "A");
  const r1 = Number(match[2]);
  const c2 = match[3] ? colIndex(match[3]) : c1;
  const r2 = match[4] ? Number(match[4]) : r1;
  return { r1, c1, r2, c2 };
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
  const evalCodes: string[] = [];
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

  function sheetGrid(name: string): string[][] {
    const grid = state.sheets[name];
    if (!grid) throw new Error(`Sheet not found: ${name}`);
    return grid;
  }

  function getCell(name: string, row: number, col: number): string {
    const grid = sheetGrid(name);
    return grid[row - 1]?.[col - 1] ?? "";
  }

  function setCell(name: string, row: number, col: number, value: unknown) {
    const grid = sheetGrid(name);
    while (grid.length < row) grid.push([]);
    const line = grid[row - 1] ?? [];
    grid[row - 1] = line;
    while (line.length < col) line.push("");
    line[col - 1] = stringify(value);
  }

  function rangeApi(name: string, r1: number, c1: number, r2: number, c2: number) {
    return {
      __gas: "Range",
      getValue() {
        note("Range", "getValue", [name, r1, c1]);
        return getCell(name, r1, c1);
      },
      getValues() {
        note("Range", "getValues", [name, `${r1}:${r2}`, `${c1}:${c2}`]);
        const rows: string[][] = [];
        for (let row = r1; row <= r2; row += 1) {
          const line: string[] = [];
          for (let col = c1; col <= c2; col += 1) line.push(getCell(name, row, col));
          rows.push(line);
        }
        return rows;
      },
      setValue(value: unknown) {
        note("Range", "setValue", [name, r1, c1, value]);
        setCell(name, r1, c1, value);
        return this;
      },
      setValues(grid: unknown[][]) {
        note("Range", "setValues", [name, r1, c1]);
        grid.forEach((line, i) => {
          line.forEach((cell, j) => setCell(name, r1 + i, c1 + j, cell));
        });
        return this;
      },
      setFormula(formula: string) {
        note("Range", "setFormula", [name, formula]);
        setCell(name, r1, c1, formula);
        return this;
      },
      getA1Notation() {
        const start = `${colLabel(c1)}${r1}`;
        const end = `${colLabel(c2)}${r2}`;
        return start === end ? start : `${start}:${end}`;
      },
      getRow: () => r1,
      getColumn: () => c1,
      getNumRows: () => r2 - r1 + 1,
      getNumColumns: () => c2 - c1 + 1,
      clear() {
        note("Range", "clear", [name]);
        for (let row = r1; row <= r2; row += 1) {
          for (let col = c1; col <= c2; col += 1) setCell(name, row, col, "");
        }
        return this;
      },
    };
  }

  function parseRange(name: string, notation: string) {
    const bang = notation.indexOf("!");
    if (bang >= 0) {
      return rangeApi(notation.slice(0, bang), ...bounds(parseA1(notation.slice(bang + 1))));
    }
    return rangeApi(name, ...bounds(parseA1(notation)));
  }

  function bounds(box: { r1: number; c1: number; r2: number; c2: number }): [number, number, number, number] {
    return [box.r1, box.c1, box.r2, box.c2];
  }

  function sheetApi(name: string) {
    return {
      __gas: "Sheet",
      getName: () => name,
      getSheetId: () => name.length,
      getLastRow() {
        note("Sheet", "getLastRow", [name]);
        return sheetGrid(name).length;
      },
      getLastColumn() {
        note("Sheet", "getLastColumn", [name]);
        return sheetGrid(name).reduce((max, row) => Math.max(max, row.length), 0);
      },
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
        const numRows = args.length >= 4 ? Number(args[2]) : 1;
        const numCols = args.length >= 4 ? Number(args[3]) : args.length === 3 ? Number(args[2]) : 1;
        const width = args.length === 3 ? 1 : numCols;
        const height = args.length === 3 ? Number(args[2]) : numRows;
        return rangeApi(name, row, col, row + height - 1, col + width - 1);
      },
      appendRow(row: unknown[]) {
        note("Sheet", "appendRow", [name, row]);
        const grid = sheetGrid(name);
        grid.push((row ?? []).map((cell) => stringify(cell)));
        return this;
      },
      clear() {
        note("Sheet", "clear", [name]);
        state.sheets[name] = [];
        return this;
      },
    };
  }

  const sheetNames = () => Object.keys(state.sheets);

  const spreadsheet = {
    __gas: "Spreadsheet",
    getId: () => fixture.spreadsheetId,
    getName: () => "Range workbook",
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
  };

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

  const SpreadsheetApp = {
    getActiveSpreadsheet() {
      note("SpreadsheetApp", "getActiveSpreadsheet", []);
      return spreadsheet;
    },
    getActive() {
      note("SpreadsheetApp", "getActive", []);
      return spreadsheet;
    },
    openById(id: string) {
      note("SpreadsheetApp", "openById", [id]);
      return openSpreadsheet(id);
    },
    openByUrl(url: string) {
      note("SpreadsheetApp", "openByUrl", [url]);
      return openSpreadsheet(url);
    },
    flush() {
      note("SpreadsheetApp", "flush", []);
    },
  };

  function fileApi(file: Fixture["files"][number]) {
    return {
      __gas: "File",
      getId: () => file.id,
      getName: () => file.name,
      getUrl: () => `https://drive.google.com/file/d/${file.id}/view`,
      getBlob: () => ({ getDataAsString: () => file.content }),
      setName(name: string) {
        note("File", "setName", [file.id, name]);
        file.name = String(name);
        return this;
      },
      setSharing(access: string, permission: string) {
        note("File", "setSharing", [file.id, access, permission]);
        file.sharing = String(access);
        shares.push({
          fileId: file.id,
          access: String(access),
          permission: String(permission),
        });
        return this;
      },
      getSharingAccess: () => file.sharing,
      makeCopy(name?: string) {
        note("File", "makeCopy", [file.id, name]);
        return fileApi(addFile(name || `${file.name} copy`, file.content));
      },
    };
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

  function folderApi(folder: Fixture["folders"][number]) {
    return {
      __gas: "Folder",
      getId: () => folder.id,
      getName: () => folder.name,
      createFile(name: string, content?: string) {
        note("Folder", "createFile", [folder.id, name]);
        return fileApi(addFile(name, content ?? ""));
      },
    };
  }

  const DriveApp = {
    Access: {
      ANYONE: "ANYONE",
      ANYONE_WITH_LINK: "ANYONE_WITH_LINK",
      DOMAIN: "DOMAIN",
      PRIVATE: "PRIVATE",
    },
    Permission: { VIEW: "VIEW", EDIT: "EDIT", COMMENT: "COMMENT" },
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
    createFile(name: string, content?: string) {
      note("DriveApp", "createFile", [name]);
      return fileApi(addFile(name, content ?? ""));
    },
  };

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
    const options = d as { htmlBody?: string } | undefined;
    emails.push({
      to: String(a ?? ""),
      subject: String(b ?? ""),
      body: String(c ?? ""),
      htmlBody: options?.htmlBody,
    });
  }

  const GmailApp = {
    sendEmail(to: unknown, subject?: unknown, body?: unknown, options?: unknown) {
      note("GmailApp", "sendEmail", [to, subject, body]);
      sendEmail(to, subject, body, options);
    },
  };

  const MailApp = {
    sendEmail(to: unknown, subject?: unknown, body?: unknown, options?: unknown) {
      note("MailApp", "sendEmail", [to, subject, body]);
      sendEmail(to, subject, body, options);
    },
  };

  function eventApi(event: Mutable["events"][number]) {
    return {
      __gas: "Event",
      getTitle: () => event.title,
      getDescription: () => event.description ?? "",
      getStartTime: () => new Date(event.start),
      getEndTime: () => new Date(event.end),
      setDescription(text: string) {
        event.description = String(text);
        return this;
      },
    };
  }

  function toIso(value: unknown): string {
    if (value instanceof Date) return value.toISOString();
    const parsed = new Date(String(value));
    if (Number.isNaN(parsed.getTime())) return String(value);
    return parsed.toISOString();
  }

  const calendar = {
    __gas: "Calendar",
    getId: () => "calendar-primary",
    getName: () => "Primary",
    createEvent(title: string, start: unknown, end: unknown, options?: { description?: string }) {
      note("Calendar", "createEvent", [title, start, end]);
      const event = {
        title: String(title),
        start: toIso(start),
        end: toIso(end),
        description: options?.description ? String(options.description) : "",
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
  };

  const CalendarApp = {
    getDefaultCalendar() {
      note("CalendarApp", "getDefaultCalendar", []);
      return calendar;
    },
    getCalendarById(id: string) {
      note("CalendarApp", "getCalendarById", [id]);
      return calendar;
    },
  };

  const DocumentApp = {
    getActiveDocument() {
      note("DocumentApp", "getActiveDocument", []);
      const paragraphs: string[] = [];
      return {
        getName: () => "Range doc",
        getBody: () => ({
          appendParagraph(text: string) {
            note("Body", "appendParagraph", [text]);
            paragraphs.push(String(text));
            return { getText: () => String(text) };
          },
          getText: () => paragraphs.join("\n"),
        }),
      };
    },
  };

  const UrlFetchApp = {
    fetch(url: string, options?: { method?: string; payload?: unknown; contentType?: string }) {
      note("UrlFetchApp", "fetch", [url, options?.method ?? "get"]);
      const method = String(options?.method ?? "get").toUpperCase();
      fetches.push({
        url: String(url),
        method,
        body: options?.payload == null ? undefined : stringify(options.payload),
      });
      const hit = state.urls[String(url)];
      const code = hit?.status ?? 404;
      const body = hit?.body ?? "";
      return {
        __gas: "HttpResponse",
        getResponseCode: () => code,
        getContentText: () => body,
        getHeaders: () => ({}),
        code,
        body,
      };
    },
  };

  function propertyBag(label: string, store: Record<string, string>) {
    return {
      getProperty(key: string) {
        note(label, "getProperty", [key]);
        return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null;
      },
      setProperty(key: string, value: string) {
        note(label, "setProperty", [key, value]);
        store[key] = String(value);
        return this;
      },
      deleteProperty(key: string) {
        note(label, "deleteProperty", [key]);
        delete store[key];
        return this;
      },
      getProperties() {
        note(label, "getProperties", []);
        return { ...store };
      },
      setProperties(values: Record<string, string>) {
        note(label, "setProperties", [values]);
        Object.assign(store, values);
      },
      deleteAllProperties() {
        note(label, "deleteAllProperties", []);
        for (const key of Object.keys(store)) delete store[key];
      },
    };
  }

  const cacheStore: Record<string, string> = {};
  const PropertiesService = {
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
  };

  const CacheService = {
    getScriptCache() {
      note("CacheService", "getScriptCache", []);
      return {
        get(key: string) {
          note("Cache", "get", [key]);
          return cacheStore[key] ?? null;
        },
        put(key: string, value: string) {
          note("Cache", "put", [key, value]);
          cacheStore[key] = String(value);
        },
        remove(key: string) {
          note("Cache", "remove", [key]);
          delete cacheStore[key];
        },
      };
    },
  };

  let lockHeld = false;
  const LockService = {
    getScriptLock() {
      note("LockService", "getScriptLock", []);
      return {
        tryLock() {
          note("Lock", "tryLock", []);
          lockHeld = true;
          return true;
        },
        waitLock() {
          note("Lock", "waitLock", []);
          lockHeld = true;
        },
        releaseLock() {
          note("Lock", "releaseLock", []);
          lockHeld = false;
        },
        hasLock: () => lockHeld,
      };
    },
  };

  const Session = {
    getActiveUser() {
      note("Session", "getActiveUser", []);
      return { getEmail: () => options.session.active };
    },
    getEffectiveUser() {
      note("Session", "getEffectiveUser", []);
      return { getEmail: () => options.session.effective };
    },
    getActiveUserLocale: () => "en",
    getScriptTimeZone: () => "Europe/Madrid",
  };

  const HtmlService = {
    XFrameOptionsMode: { ALLOWALL: "ALLOWALL", DEFAULT: "DEFAULT" },
    createHtmlOutput(html: string) {
      note("HtmlService", "createHtmlOutput", [html]);
      const output = {
        __gas: "HtmlOutput" as const,
        content: String(html ?? ""),
        title: "",
        mime: "text/html",
        setTitle(title: string) {
          this.title = String(title);
          return this;
        },
        setXFrameOptionsMode() {
          return this;
        },
        append(more: string) {
          this.content += String(more);
          return this;
        },
        getContent() {
          return this.content;
        },
      };
      return output;
    },
    createHtmlOutputFromFile(filename: string) {
      note("HtmlService", "createHtmlOutputFromFile", [filename]);
      const htmlFiles = options.htmlFiles ?? {};
      const html =
        htmlFiles[filename] ??
        htmlFiles[`${filename}.html`] ??
        htmlFiles[filename.replace(/\.html$/i, "")] ??
        `<!-- missing html file ${filename} -->`;
      return HtmlService.createHtmlOutput(html);
    },
  };

  const ContentService = {
    MimeType: {
      JSON: "application/json",
      CSV: "text/csv",
      TEXT: "text/plain",
      XML: "application/xml",
    },
    createTextOutput(text?: string) {
      note("ContentService", "createTextOutput", [text]);
      const output = {
        __gas: "TextOutput" as const,
        content: String(text ?? ""),
        title: "",
        mime: "text/plain",
        setMimeType(mime: string) {
          this.mime = String(mime);
          return this;
        },
        setContent(value: string) {
          this.content = String(value);
          return this;
        },
        getContent() {
          return this.content;
        },
      };
      return output;
    },
  };

  const ScriptApp = {
    getService() {
      note("ScriptApp", "getService", []);
      return {
        getUrl: () => "https://script.google.com/macros/s/RANGE_DEPLOYMENT/exec",
        isEnabled: () => true,
      };
    },
  };

  const Utilities = {
    DigestAlgorithm: { MD5: "MD5", SHA_256: "SHA_256" },
    formatDate(date: unknown, _timeZone: string, format: string) {
      note("Utilities", "formatDate", [date, format]);
      const parsed = new Date(toIso(date));
      const pad = (n: number) => String(n).padStart(2, "0");
      return format
        .replaceAll("yyyy", String(parsed.getUTCFullYear()))
        .replaceAll("MM", pad(parsed.getUTCMonth() + 1))
        .replaceAll("dd", pad(parsed.getUTCDate()))
        .replaceAll("HH", pad(parsed.getUTCHours()))
        .replaceAll("mm", pad(parsed.getUTCMinutes()))
        .replaceAll("ss", pad(parsed.getUTCSeconds()));
    },
    base64Encode(value: string) {
      note("Utilities", "base64Encode", [value]);
      const bytes = new TextEncoder().encode(String(value));
      let binary = "";
      bytes.forEach((byte) => {
        binary += String.fromCharCode(byte);
      });
      return btoa(binary);
    },
    base64Decode(value: string) {
      note("Utilities", "base64Decode", [value]);
      const binary = atob(String(value));
      const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
      return new TextDecoder().decode(bytes);
    },
    getUuid() {
      note("Utilities", "getUuid", []);
      return crypto.randomUUID();
    },
    sleep() {
      note("Utilities", "sleep", []);
    },
    computeDigest(_algorithm: string, value: string) {
      note("Utilities", "computeDigest", [value]);
      let hash = 0;
      const text = String(value);
      for (let i = 0; i < text.length; i += 1) hash = (hash * 33 + text.charCodeAt(i)) >>> 0;
      return hash.toString(16).padStart(8, "0");
    },
  };

  const Logger = {
    log(...args: unknown[]) {
      note("Logger", "log", args);
      logs.push({ level: "log", message: args.map((arg) => summarize(arg)).join(" ") });
    },
  };

  const consoleApi = {
    log(...args: unknown[]) {
      note("console", "log", args);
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

  const names = [
    "SpreadsheetApp",
    "DriveApp",
    "GmailApp",
    "MailApp",
    "CalendarApp",
    "DocumentApp",
    "UrlFetchApp",
    "PropertiesService",
    "CacheService",
    "LockService",
    "Session",
    "HtmlService",
    "ContentService",
    "ScriptApp",
    "Utilities",
    "Logger",
    "console",
    "eval",
    "Function",
    "__rangeArgs",
  ] as const;

  const values = [
    SpreadsheetApp,
    DriveApp,
    GmailApp,
    MailApp,
    CalendarApp,
    DocumentApp,
    UrlFetchApp,
    PropertiesService,
    CacheService,
    LockService,
    Session,
    HtmlService,
    ContentService,
    ScriptApp,
    Utilities,
    Logger,
    consoleApi,
    trackedEval,
    TrackedFunction,
    options.args,
  ];

  const declared = new Set<string>();
  const decl =
    /(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function\b|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\()/g;
  for (const match of options.source.matchAll(decl)) {
    const name = match[1] || match[2] || match[3];
    if (name && !names.includes(name as (typeof names)[number])) declared.add(name);
  }

  const bridges = [...declared]
    .map((name) => `if (typeof ${name} === "function") __rangeExports[${JSON.stringify(name)}] = ${name};`)
    .join("\n");

  const body = `function __rangeUser(__rangeArgs) {
${options.source}
var __rangeExports = {};
${bridges}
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
