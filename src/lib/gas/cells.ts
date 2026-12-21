/**
 * Cell typing, the way Google Sheets does it.
 *
 * Fixtures store every cell as the text a person would type into Sheets
 * ("1200", "TRUE", "2024-03-01", "'00123"). Sheets parses typed text into a
 * typed value, so `getValues()` returns numbers, booleans and Dates — not
 * strings. Scripts depend on that (`if (row[2] > 100)`, `row[4].getTime()`),
 * so the runtime converts on read with `readCell` and back to text on write
 * with `writeCell`.
 */

export type CellValue = string | number | boolean | Date;

const NUMBER = /^[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?$/;
const ISO_DATE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

/** Typed value of a stored cell, as `Range.getValue()` would return it. */
export function readCell(raw: string): CellValue {
  if (raw === "") return "";
  // A leading apostrophe forces text in Sheets and is not part of the value.
  if (raw.startsWith("'")) return raw.slice(1);
  if (raw.startsWith("=")) return raw; // Formulas are not evaluated in the range.
  const trimmed = raw.trim();
  if (/^true$/i.test(trimmed)) return true;
  if (/^false$/i.test(trimmed)) return false;
  if (NUMBER.test(trimmed)) {
    const number = Number(trimmed);
    if (Number.isFinite(number)) return number;
  }
  if (ISO_DATE.test(trimmed)) {
    const date = new Date(trimmed.replace(" ", "T"));
    if (!Number.isNaN(date.getTime())) return date;
  }
  return raw;
}

/** Text to store for a value written with setValue / setValues / appendRow. */
export function writeCell(value: unknown): string {
  if (value == null) return "";
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? "" : value.toISOString();
  if (typeof value === "boolean") return value ? "TRUE" : "FALSE";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "#NUM!";
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

/** What the cell shows, as `Range.getDisplayValue()` returns it (always text). */
export function displayCell(raw: string): string {
  const value = readCell(raw);
  if (value instanceof Date) {
    const iso = value.toISOString();
    return /T00:00:00\.000Z$/.test(iso) ? iso.slice(0, 10) : iso.replace("T", " ").slice(0, 19);
  }
  if (typeof value === "boolean") return value ? "TRUE" : "FALSE";
  return String(value);
}

/** The cell's formula, or "" — `Range.getFormula()`. */
export function formulaOf(raw: string): string {
  return raw.startsWith("=") ? raw : "";
}
