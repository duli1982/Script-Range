/**
 * HtmlService templates: `<? code ?>`, `<?= printed ?>` and `<?!= force-printed ?>`.
 *
 * `<?= x ?>` HTML-escapes its value; `<?!= x ?>` prints it raw. Force-printing
 * request data is one of the most common XSS bugs in Apps Script web apps, so
 * the range has to render templates the same way to catch it.
 */

export type Scriptlet =
  | { kind: "text"; text: string }
  | { kind: "code"; code: string; line: number }
  | { kind: "print" | "raw"; code: string; line: number };

/** Split template source into text and scriptlets. */
export function parseTemplate(source: string): Scriptlet[] {
  const parts: Scriptlet[] = [];
  let cursor = 0;
  while (cursor < source.length) {
    const open = source.indexOf("<?", cursor);
    if (open === -1) {
      parts.push({ kind: "text", text: source.slice(cursor) });
      break;
    }
    if (open > cursor) parts.push({ kind: "text", text: source.slice(cursor, open) });
    const close = source.indexOf("?>", open + 2);
    if (close === -1) throw new Error("Template error: a <? scriptlet is never closed with ?>");
    const line = source.slice(0, open).split("\n").length;
    let inner = source.slice(open + 2, close);
    let kind: "code" | "print" | "raw" = "code";
    if (inner.startsWith("!=")) {
      kind = "raw";
      inner = inner.slice(2);
    } else if (inner.startsWith("=")) {
      kind = "print";
      inner = inner.slice(1);
    }
    // Apps Script tolerates a trailing semicolon in printing scriptlets.
    const code = kind === "code" ? inner : inner.trim().replace(/;+\s*$/, "");
    parts.push(kind === "code" ? { kind: "code", code, line } : { kind, code, line });
    cursor = close + 2;
  }
  return parts;
}

/** Body of a function `(__esc, __str, __vars, __exports) => string`. */
export function compileTemplate(source: string): string {
  const lines = ["var __out = [];", "with (__exports) { with (__vars) {"];
  for (const part of parseTemplate(source)) {
    if (part.kind === "text") lines.push(`__out.push(${JSON.stringify(part.text)});`);
    else if (part.kind === "print") lines.push(`__out.push(__esc(${part.code}));`);
    else if (part.kind === "raw") lines.push(`__out.push(__str(${part.code}));`);
    else lines.push(part.code);
  }
  lines.push("} }", 'return __out.join("");');
  return lines.join("\n");
}

export function escapeHtml(value: unknown): string {
  return toText(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function toText(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "object") {
    const output = value as { __gas?: string; getContent?: () => string };
    if ((output.__gas === "HtmlOutput" || output.__gas === "TextOutput") && typeof output.getContent === "function") {
      return output.getContent();
    }
  }
  return String(value);
}

/** Force-printing scriptlets in HTML source, except the usual include() idiom. */
export function rawPrints(source: string): { code: string; line: number }[] {
  try {
    const raws: { code: string; line: number }[] = [];
    for (const part of parseTemplate(source)) {
      if (part.kind === "raw" && !/^include\s*\(/.test(part.code)) raws.push({ code: part.code, line: part.line });
    }
    return raws;
  } catch {
    return [];
  }
}
