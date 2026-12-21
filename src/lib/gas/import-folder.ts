import type { ExecuteAs, Manifest, Project, ScriptFile, WebAppAccess } from "./types.ts";

export type ImportedText = {
  path: string;
  text: string;
};

const ACCESSES: WebAppAccess[] = ["MYSELF", "DOMAIN", "ANYONE", "ANYONE_ANONYMOUS"];
const EXECUTORS: ExecuteAs[] = ["USER_DEPLOYING", "USER_ACCESSING"];

function normalize(source: string): string {
  return source.replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\n$/, "");
}

export function bundleScripts(files: ScriptFile[]): string {
  return files
    .filter((file) => file.kind === "script")
    .map((file) => normalize(file.source))
    .join("\n");
}

export function locateLine(
  files: ScriptFile[] | undefined,
  line: number,
): { path: string; line: number } | null {
  if (!files?.length || line < 1) return null;
  let cursor = 1;
  for (const file of files) {
    if (file.kind !== "script") continue;
    const count = normalize(file.source).split("\n").length;
    if (line <= cursor + count - 1) return { path: file.path, line: line - cursor + 1 };
    cursor += count;
  }
  return null;
}

export function htmlFilesOf(files: ScriptFile[] | undefined): Record<string, string> | undefined {
  const html = (files ?? []).filter((file) => file.kind === "html");
  if (html.length === 0) return undefined;
  const map: Record<string, string> = {};
  for (const file of html) {
    const base = file.path.split("/").pop() ?? file.path;
    map[file.path] = file.source;
    map[base] = file.source;
    map[base.replace(/\.html$/i, "")] = file.source;
  }
  return map;
}

function baseName(path: string): string {
  return path.split("/").pop() ?? path;
}

function dirName(path: string): string {
  const index = path.lastIndexOf("/");
  return index === -1 ? "" : path.slice(0, index);
}

function isManifest(path: string): boolean {
  return baseName(path).toLowerCase() === "appsscript.json";
}

function kindFor(path: string): ScriptFile["kind"] | null {
  const lower = path.toLowerCase();
  if (lower.endsWith(".html")) return "html";
  if (lower.endsWith(".gs") || lower.endsWith(".js")) return "script";
  return null;
}

export function isRangeFile(path: string): boolean {
  const lower = path.replace(/\\/g, "/").toLowerCase();
  if (lower.includes("/node_modules/") || lower.includes("/.git/") || lower.startsWith(".")) return false;
  return isManifest(lower) || kindFor(lower) !== null;
}

function manifestFrom(text: string | undefined): Manifest {
  const fallback: Manifest = {
    timeZone: "Etc/UTC",
    runtimeVersion: "V8",
    oauthScopes: [],
  };
  if (!text) return fallback;
  try {
    const data = JSON.parse(text) as {
      timeZone?: string;
      oauthScopes?: unknown;
      webapp?: { executeAs?: string; access?: string };
    };
    const access = data.webapp?.access;
    const executeAs = data.webapp?.executeAs;
    const webapp =
      ACCESSES.includes(access as WebAppAccess) && EXECUTORS.includes(executeAs as ExecuteAs)
        ? { access: access as WebAppAccess, executeAs: executeAs as ExecuteAs }
        : undefined;
    return {
      timeZone: data.timeZone || "Etc/UTC",
      runtimeVersion: "V8",
      oauthScopes: Array.isArray(data.oauthScopes) ? data.oauthScopes.filter((scope) => typeof scope === "string") : [],
      webapp,
    };
  } catch {
    return fallback;
  }
}

function projectFrom(name: string, entries: ImportedText[]): Project | null {
  const files: ScriptFile[] = entries
    .filter((entry) => kindFor(entry.path))
    .map((entry) => ({
      path: entry.path,
      kind: kindFor(entry.path) as ScriptFile["kind"],
      source: entry.text,
    }))
    .sort((a, b) => a.path.localeCompare(b.path));
  const scripts = files.filter((file) => file.kind === "script");
  if (scripts.length === 0) return null;
  const manifestText = entries.find((entry) => isManifest(entry.path))?.text;
  const htmlCount = files.filter((file) => file.kind === "html").length;
  return {
    id: `import-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "script"}-${Math.random().toString(36).slice(2, 6)}`,
    name,
    summary: `${scripts.length} script file${scripts.length === 1 ? "" : "s"}${htmlCount ? `, ${htmlCount} HTML` : ""}. Same global scope as Apps Script.`,
    source: bundleScripts(files),
    files,
    manifest: manifestFrom(manifestText),
    fixture: {
      spreadsheetId: "spreadsheet-1",
      sheets: { Sheet1: [] },
      files: [],
      folders: [{ id: "folder-root", name: "My Drive" }],
      properties: {},
      urls: {},
      allowHosts: [],
      events: [],
      secrets: [],
      sensitiveMarkers: [],
    },
    session: { active: "automation@company.test", effective: "owner@company.test" },
    tests: [],
    attacks: [],
  };
}

export function projectsFromTree(entries: ImportedText[], folderName = "Imported project"): Project[] {
  const cleaned = entries
    .map((entry) => ({ ...entry, path: entry.path.replace(/\\/g, "/").replace(/^\.?\//, "") }))
    .filter((entry) => isRangeFile(entry.path));
  const manifests = cleaned.filter((entry) => isManifest(entry.path));
  if (manifests.length === 0) {
    const project = projectFrom(folderName, cleaned);
    return project ? [project] : [];
  }

  const groups = new Map<string, ImportedText[]>();
  const loose: ImportedText[] = [];
  for (const entry of cleaned) {
    let best: ImportedText | undefined;
    let bestLen = -1;
    for (const manifest of manifests) {
      const dir = dirName(manifest.path);
      const matches = dir === "" || entry.path === manifest.path || entry.path.startsWith(`${dir}/`);
      if (!matches || dir.length < bestLen) continue;
      best = manifest;
      bestLen = dir.length;
    }
    if (!best) {
      loose.push(entry);
      continue;
    }
    const list = groups.get(best.path) ?? [];
    list.push(entry);
    groups.set(best.path, list);
  }

  const projects: Project[] = [];
  for (const [manifestPath, group] of groups) {
    const dir = dirName(manifestPath);
    const name = dir ? (dir.split("/").pop() ?? folderName) : folderName;
    const project = projectFrom(name, group);
    if (project) projects.push(project);
  }
  if (loose.length > 0) {
    const project = projectFrom(`${folderName} files`, loose);
    if (project) projects.push(project);
  }
  return projects;
}
