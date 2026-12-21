import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import {
  Bug,
  Check,
  Crosshair,
  Download,
  FileJson,
  FileText,
  FolderUp,
  Plus,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  SquarePlay,
  TriangleAlert,
  Upload,
} from "lucide-react";
import { cn } from "@/lib/cn";
import { describeSaveError, LEGACY_STORAGE_KEY, loadLibrary, saveLibrary } from "@/lib/library-store";
import { analyzeSource, listFunctions } from "@/lib/gas/analyze";
import { attackSurface, generateAttacks, type EntryPoint } from "@/lib/gas/autopwn";
import { bundleScripts, htmlFilesOf, isRangeFile, locateLine, projectsFromTree, type ImportedText } from "@/lib/gas/import-folder";
import { blankProject, createLibrary } from "@/lib/gas/library";
import { dedupeFindings, parseProjectFile, toMarkdown, toProjectFile, toSarif, type ProjectReport } from "@/lib/gas/report";
import { casesFor } from "@/lib/gas/run-job";
import type {
  AttackCase,
  CaseResult,
  DetectorId,
  Finding,
  LogLine,
  Manifest,
  Project,
  Severity,
  TestCase,
  TraceEvent,
} from "@/lib/gas/types";

/** Set once the user ticks "Don't show this again" on the folder explainer. */
const FOLDER_INFO_KEY = "script-range-folder-info";
const STARTER_COUNT = createLibrary().length;

const DETECTORS: { id: DetectorId; label: string }[] = [
  { id: "xss", label: "Reflected HTML" },
  { id: "ssrf", label: "UrlFetch SSRF" },
  { id: "public-share", label: "Public Drive share" },
  { id: "open-relay", label: "Open mail relay" },
  { id: "data-leak", label: "Sensitive cells in the response" },
  { id: "eval", label: "eval / Function" },
  { id: "unauth-mutation", label: "Anonymous write" },
  { id: "secret-log", label: "Secret in the log" },
  { id: "formula-injection", label: "Formula injection" },
  { id: "clickjacking", label: "Clickjacking (ALLOWALL)" },
  { id: "oauth-token-leak", label: "OAuth token leak" },
  { id: "trigger-install", label: "Trigger installed by caller" },
  { id: "mail-flood", label: "Mail flood" },
  { id: "open-redirect", label: "Open redirect" },
  { id: "exfil", label: "Data sent to another host" },
];

const SERVICES = [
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
];

type Tab = "source" | "fixture" | "manifest" | "tests" | "attacks" | "findings" | "trace";

type ProjectRun = {
  tests: CaseResult[];
  attacks: CaseResult[];
  findings: Finding[];
};

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function sortFindings(items: Finding[]): Finding[] {
  return [...items].sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.title.localeCompare(b.title));
}

/** Save text as a file in the browser. Nothing leaves the page. */
function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name.replace(/[\\/:*?"<>|]+/g, "-");
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function HeaderLink({ children, onClick }: { children: ReactNode; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex h-11 items-center gap-1 rounded-lg px-2 text-sm text-primary hover:bg-surface-2"
    >
      {children}
    </button>
  );
}

/** One note per Apps Script API the range could not run, naming the cases it cut short. */
function unsupportedFindings(results: CaseResult[]): Finding[] {
  const byApi = new Map<string, string[]>();
  for (const result of results) {
    for (const api of result.outcome.unsupported ?? []) byApi.set(api, [...(byApi.get(api) ?? []), result.id]);
  }
  return [...byApi].map(([api, cases]) => ({
    id: `range-unsupported-${api}`,
    rule: "unsupported-api",
    severity: "low" as const,
    title: `${api}() is not simulated`,
    detail: `Stopped ${cases.length} case${cases.length === 1 ? "" : "s"} (${cases.slice(0, 4).join(", ")}${cases.length > 4 ? ", …" : ""}). Results for those cases are incomplete.`,
    fix: "Test this path in a real Apps Script project, or open an issue so the range can mock it.",
    source: "dynamic" as const,
  }));
}

async function textsFromPairs(pairs: { path: string; file: File }[]): Promise<ImportedText[]> {
  const entries: ImportedText[] = [];
  for (const pair of pairs) {
    const path = pair.path.replace(/\\/g, "/");
    if (!isRangeFile(path)) continue;
    entries.push({ path, text: await pair.file.text() });
  }
  return entries;
}

/** Folders never worth reading: dependencies, VCS data, build output. */
function skipFolder(name: string): boolean {
  return name.startsWith(".") || ["node_modules", "dist", "build", "out", "coverage", "vendor"].includes(name);
}

/** The parts of the File System Access API used here (Chromium only, not in lib.dom). */
interface DirHandle {
  kind: "directory";
  name: string;
  values(): AsyncIterable<DirHandle | FileHandle>;
}
interface FileHandle {
  kind: "file";
  name: string;
  getFile(): Promise<File>;
}
type DirectoryPicker = (options?: { id?: string; mode?: "read" }) => Promise<DirHandle>;

function directoryPicker(): DirectoryPicker | null {
  const picker = (window as unknown as { showDirectoryPicker?: DirectoryPicker }).showDirectoryPicker;
  // Not available inside iframes on some browsers, and not at all in Firefox/Safari.
  return typeof picker === "function" && window.self === window.top ? picker.bind(window) : null;
}

/**
 * Reads only Apps Script files from a picked folder and never descends into
 * skipped folders, so a project with node_modules stays fast. Nothing leaves
 * the browser.
 */
async function readDirectory(dir: DirHandle, prefix: string): Promise<ImportedText[]> {
  const found: ImportedText[] = [];
  for await (const child of dir.values()) {
    const path = `${prefix}${child.name}`;
    if (child.kind === "directory") {
      if (!skipFolder(child.name)) found.push(...(await readDirectory(child, `${path}/`)));
    } else if (isRangeFile(path)) {
      found.push({ path, text: await (await child.getFile()).text() });
    }
  }
  return found;
}

async function walkEntry(entry: FileSystemEntry, prefix: string): Promise<{ path: string; file: File }[]> {
  if (entry.isDirectory ? skipFolder(entry.name) : entry.name.startsWith(".")) return [];
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) => {
      (entry as FileSystemFileEntry).file(resolve, reject);
    });
    return [{ path: `${prefix}${entry.name}`, file }];
  }
  const reader = (entry as FileSystemDirectoryEntry).createReader();
  const children: FileSystemEntry[] = [];
  for (;;) {
    const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
    if (batch.length === 0) break;
    children.push(...batch);
  }
  const nested = await Promise.all(children.map((child) => walkEntry(child, `${prefix}${entry.name}/`)));
  return nested.flat();
}

async function readDrop(transfer: DataTransfer): Promise<ImportedText[]> {
  const entries = [...transfer.items]
    .map((item) => item.webkitGetAsEntry?.() ?? null)
    .filter((entry): entry is FileSystemEntry => entry !== null);
  if (entries.length === 0) {
    return textsFromPairs([...transfer.files].map((file) => ({ path: file.webkitRelativePath || file.name, file })));
  }
  const found: { path: string; file: File }[] = [];
  for (const entry of entries) found.push(...(await walkEntry(entry, "")));
  return textsFromPairs(found);
}

/**
 * The page is prerendered, so the first render (on the server and during
 * hydration) uses the built-in library. Once the browser's saved library has
 * loaded from IndexedDB, the workbench is mounted again with it.
 */
export function RangeApp() {
  const [loaded, setLoaded] = useState<{ projects: Project[] | null } | null>(null);
  useEffect(() => {
    let live = true;
    void loadLibrary().then((projects) => {
      if (live) setLoaded({ projects });
    });
    return () => {
      live = false;
    };
  }, []);
  return loaded ? (
    <Workbench key="browser" stored={loaded.projects} hydrated />
  ) : (
    <Workbench key="prerender" stored={null} hydrated={false} />
  );
}

function Workbench({ stored, hydrated }: { stored: Project[] | null; hydrated: boolean }) {
  const [projects, setProjects] = useState<Project[]>(() => stored ?? createLibrary());
  const [activeId, setActiveId] = useState(() => (stored ?? createLibrary())[0]?.id ?? "ledger");
  const [tab, setTab] = useState<Tab>("findings");
  const [runs, setRuns] = useState<Record<string, ProjectRun>>({});
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [resetOpen, setResetOpen] = useState(false);
  const [folderInfoOpen, setFolderInfoOpen] = useState(false);
  const [skipFolderInfo, setSkipFolderInfo] = useState(false);
  const [traceTitle, setTraceTitle] = useState("Last run");
  const [traceEvents, setTraceEvents] = useState<TraceEvent[]>([]);
  const [traceLogs, setTraceLogs] = useState<LogLine[]>([]);
  const [formError, setFormError] = useState("");
  // Line to jump to once the Source tab shows; consumed by the effect below.
  const pendingLineRef = useRef<number | null>(null);
  // The file open in the editor belongs to one project: switching projects
  // falls back to that project's first file without an effect.
  const [openSelection, setOpenSelection] = useState<{ projectId: string; path: string } | null>(null);
  const [dragOver, setDragOver] = useState(false);
  // execute() runs across awaits and needs the latest runs, not the ones
  // captured when it started.
  const runsRef = useRef(runs);
  useEffect(() => {
    runsRef.current = runs;
  }, [runs]);
  const sourceRef = useRef<HTMLTextAreaElement>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const projectFileRef = useRef<HTMLInputElement>(null);

  /** Report input per project: the last run when there is one, else the static scan. */
  function reportsFor(list: Project[]): ProjectReport[] {
    return list.map((project) => ({
      project,
      findings: findingsFor(project.id),
      tests: runs[project.id]?.tests ?? [],
      attacks: runs[project.id]?.attacks ?? [],
    }));
  }

  // Only the browser-mounted workbench saves: the prerendered one would
  // overwrite the saved library with the built-in one.
  const ready = hydrated;
  const hasDirectoryPicker = hydrated && directoryPicker() !== null;
  // A failed save must never take the page down: it becomes a notice, and the
  // library keeps working until the tab closes.
  const [saveError, setSaveError] = useState("");
  useEffect(() => {
    if (!ready) return;
    let live = true;
    saveLibrary(projects).then(
      () => {
        if (live) setSaveError("");
      },
      (error: unknown) => {
        if (live) setSaveError(describeSaveError(error));
      },
    );
    return () => {
      live = false;
    };
  }, [projects, ready]);

  const active = projects.find((project) => project.id === activeId) ?? projects[0];
  const openPath = openSelection?.projectId === active?.id ? openSelection.path : null;
  const openFile = active?.files?.find((file) => file.path === openPath) ?? active?.files?.[0];
  const editorValue = openFile?.source ?? active?.source ?? "";

  function setOpenPath(path: string) {
    if (active) setOpenSelection({ projectId: active.id, path });
  }

  useEffect(() => {
    if (tab !== "source" || pendingLineRef.current == null) return;
    focusLine(sourceRef.current, editorValue, pendingLineRef.current);
    pendingLineRef.current = null;
  }, [tab, editorValue]);

  const staticById = useMemo(() => {
    const map: Record<string, Finding[]> = {};
    for (const project of projects) {
      map[project.id] = analyzeSource(project.source, project.manifest, htmlFilesOf(project.files));
    }
    return map;
  }, [projects]);

  function findingsFor(id: string): Finding[] {
    return runs[id]?.findings ?? staticById[id] ?? [];
  }

  function updateEditor(next: string) {
    if (!active) return;
    if (!active.files?.length || !openFile) {
      patchProject(active.id, { source: next });
      return;
    }
    const files = active.files.map((file) => (file.path === openFile.path ? { ...file, source: next } : file));
    patchProject(active.id, { files, source: bundleScripts(files) });
  }

  async function importEntries(entries: ImportedText[]) {
    const rooted = entries.some((entry) => entry.path.includes("/"));
    const folderName = rooted ? (entries[0]?.path.split("/")[0] ?? "Imported project") : "Imported project";
    const imported = projectsFromTree(entries, folderName);
    if (imported.length === 0) {
      setFormError("No .gs or .js files in that folder. This range runs Apps Script, not TypeScript.");
      return;
    }
    setProjects((current) => [...imported, ...current]);
    setActiveId(imported[0]?.id ?? activeId);
    setTab("findings");
    setFormError("");
  }

  async function importFileList(list: FileList | File[]) {
    const entries: ImportedText[] = [];
    for (const file of list) {
      const path = (file.webkitRelativePath || file.name).replace(/\\/g, "/");
      if (!isRangeFile(path) || path.split("/").slice(0, -1).some(skipFolder)) continue;
      entries.push({ path, text: await file.text() });
    }
    await importEntries(entries);
  }

  /**
   * Chromium's folder <input> warns "Upload N files to this site?" and counts
   * node_modules too, though nothing is uploaded. The directory picker asks
   * only to view the folder, and lets us skip dependency folders. Other
   * browsers keep the <input>.
   */
  function pickFolder() {
    if (localStorage.getItem(FOLDER_INFO_KEY) === "seen") void openFolderPicker();
    else setFolderInfoOpen(true);
  }

  async function openFolderPicker() {
    const picker = directoryPicker();
    if (!picker) {
      folderRef.current?.click();
      return;
    }
    try {
      const dir = await picker({ id: "script-range-folder", mode: "read" });
      setStatus(`Reading ${dir.name}…`);
      await importEntries(await readDirectory(dir, `${dir.name}/`));
      setStatus("");
    } catch (error) {
      setStatus("");
      if (error instanceof DOMException && error.name === "AbortError") return;
      setFormError(error instanceof Error ? `Could not read that folder: ${error.message}` : "Could not read that folder");
    }
  }

  function patchProject(id: string, patch: Partial<Project>, keepRun = false) {
    setProjects((current) => current.map((project) => (project.id === id ? { ...project, ...patch } : project)));
    if (!keepRun) {
      setRuns((current) => {
        const next = { ...current };
        delete next[id];
        return next;
      });
    }
  }

  function rememberTrace(title: string, result?: CaseResult) {
    if (!result) return;
    setTraceTitle(title);
    setTraceEvents(result.outcome.trace);
    setTraceLogs(result.outcome.logs);
  }

  async function execute(targets: Project[], mode: "tests" | "attacks" | "all") {
    setBusy(true);
    setFormError("");
    const { runJobSafe } = await import("@/lib/gas/run-client");
    const next: Record<string, ProjectRun> = { ...runsRef.current };
    try {
      for (const project of targets) {
        setStatus(project.name);
        const results = await runJobSafe({
          source: project.source,
          fixture: project.fixture,
          session: project.session,
          cases: casesFor(project, mode),
          htmlFiles: htmlFilesOf(project.files),
        });
        const previous = next[project.id];
        const tests = mode === "attacks" ? (previous?.tests ?? []) : results.filter((item) => item.kind === "test");
        const attacks = mode === "tests" ? (previous?.attacks ?? []) : results.filter((item) => item.kind === "attack");
        const dynamic = attacks.flatMap((item) => (item.finding ? [item.finding] : []));
        next[project.id] = {
          tests,
          attacks,
          findings: sortFindings(
            dedupeFindings([
              ...analyzeSource(project.source, project.manifest, htmlFilesOf(project.files)),
              ...dynamic,
              ...unsupportedFindings([...tests, ...attacks]),
            ]),
          ),
        };
        setRuns({ ...next });
        if (project.id === (active?.id ?? "")) {
          const focus =
            attacks.find((item) => !item.pass) ??
            tests.find((item) => !item.pass) ??
            results[results.length - 1];
          rememberTrace(focus ? `${project.name} · ${focus.id}` : project.name, focus);
        }
      }
    } catch (error) {
      setFormError(error instanceof Error ? error.message : "The sandbox failed");
    } finally {
      setBusy(false);
      setStatus("");
    }
  }

  if (!active) {
    return (
      <main className="p-8">
        <h1 className="text-2xl font-semibold">Script Range</h1>
        <p className="mt-2 text-muted">The library is empty.</p>
      </main>
    );
  }

  const functions = listFunctions(active.source);
  const covered = new Set(
    [...active.tests.map((test) => test.entry), ...active.attacks.map((attack) => attack.entry)],
  );
  const run = runs[active.id];
  const findings = findingsFor(active.id);
  const highCount = findings.filter((item) => item.severity === "critical" || item.severity === "high").length;

  const totals = Object.values(runs).reduce(
    (sum, item) => {
      sum.tests += item.tests.length;
      sum.passed += item.tests.filter((test) => test.pass).length;
      sum.attacks += item.attacks.length;
      sum.held += item.attacks.filter((attack) => attack.pass).length;
      return sum;
    },
    { tests: 0, passed: 0, attacks: 0, held: 0 },
  );

  return (
    <div className="min-h-screen bg-bg text-fg">
      <header className="border-b border-border">
        <div className="flex items-start gap-3 px-4 pt-4 lg:px-6">
          <span className="mt-0.5 flex size-11 shrink-0 items-center justify-center rounded-lg border border-border bg-surface text-primary">
            <Crosshair className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <h1 className="font-mono text-lg font-medium tracking-wide">SCRIPT RANGE</h1>
            <p className="mt-1 max-w-2xl text-sm text-muted">
              Test and pentest Apps Script against mock Sheets, Drive, Gmail, Calendar, and UrlFetch. Nothing calls Google.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 px-4 py-3 lg:px-6">
          <Stat label="Tests" value={totals.tests ? `${totals.passed}/${totals.tests}` : "—"} />
          <Stat label="Attacks held" value={totals.attacks ? `${totals.held}/${totals.attacks}` : "—"} />
          <Stat label="Open findings" value={String(findingsAcross(projects, runs, staticById))} warn />
          <Button onClick={() => void execute(projects, "all")} disabled={busy}>
            <SquarePlay className="size-4" aria-hidden="true" />
            {busy ? status || "Running" : "Run all"}
          </Button>
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Reports and project files">
            <HeaderLink onClick={() => download("script-range-report.md", "text/markdown", toMarkdown(reportsFor(projects)))}>
              <FileText className="size-4" aria-hidden="true" />
              Report
            </HeaderLink>
            <HeaderLink
              onClick={() => download("script-range.sarif", "application/sarif+json", toSarif(reportsFor(projects)))}
            >
              <FileJson className="size-4" aria-hidden="true" />
              SARIF
            </HeaderLink>
            <HeaderLink onClick={() => download(`${active.name || "project"}.range.json`, "application/json", toProjectFile([active]))}>
              <Download className="size-4" aria-hidden="true" />
              Export
            </HeaderLink>
            <HeaderLink onClick={() => projectFileRef.current?.click()}>
              <Upload className="size-4" aria-hidden="true" />
              Open
            </HeaderLink>
            <input
              ref={projectFileRef}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              aria-label="Open a Script Range project file"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (!file) return;
                void file.text().then((text) => {
                  try {
                    const opened = parseProjectFile(text);
                    setProjects((current) => [...opened, ...current]);
                    setActiveId(opened[0]?.id ?? activeId);
                    setTab("findings");
                    setFormError("");
                  } catch (error) {
                    setFormError(error instanceof Error ? error.message : "Could not open that file");
                  }
                });
              }}
            />
          </div>
        </div>
      </header>

      <div className="lg:grid lg:grid-cols-12">
        <aside
          className={cn(
            "max-w-full border-b border-border lg:col-span-3 lg:border-r lg:border-b-0",
            dragOver && "bg-surface-2",
          )}
          onDragOver={(event) => {
            event.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragOver(false);
            void readDrop(event.dataTransfer).then((entries) => importEntries(entries));
          }}
        >
          <div className="flex items-center justify-between gap-2 px-4 pt-4 pb-2">
            <p className="font-mono text-xs tracking-widest text-muted uppercase">Library</p>
            <div className="flex">
              <button
                type="button"
                className="inline-flex h-11 items-center gap-1 rounded-lg px-2 text-sm text-primary"
                onClick={pickFolder}
              >
                <FolderUp className="size-4" aria-hidden="true" />
                Folder
              </button>
              <button
                type="button"
                className="inline-flex h-11 items-center gap-1 rounded-lg px-2 text-sm text-primary"
                onClick={() => {
                  const created = blankProject();
                  setProjects((current) => [...current, created]);
                  setActiveId(created.id);
                  setTab("source");
                }}
              >
                <Plus className="size-4" aria-hidden="true" />
                New
              </button>
            </div>
          </div>
          {ready ? (
            <input
              ref={folderRef}
              type="file"
              multiple
              className="sr-only"
              aria-label="Upload an Apps Script folder"
              onChange={(event) => {
                const list = event.target.files;
                if (list && list.length > 0) void importFileList(list);
                event.target.value = "";
              }}
              {...{ webkitdirectory: "", directory: "" }}
            />
          ) : null}
          <div className="flex w-full max-w-full gap-2 overflow-x-auto px-4 pb-4 lg:flex-col lg:overflow-visible lg:px-3">
            {projects.map((project) => {
              const count = findingsFor(project.id).length;
              const selected = project.id === active.id;
              return (
                <button
                  key={project.id}
                  type="button"
                  onClick={() => {
                    setActiveId(project.id);
                    setFormError("");
                  }}
                  className={cn(
                    "min-h-11 shrink-0 rounded-lg border px-3 py-2 text-left lg:w-full",
                    selected ? "border-primary bg-surface-2" : "border-border bg-surface hover:bg-surface-2",
                  )}
                >
                  <span className="flex items-center justify-between gap-3">
                    <span className="text-sm font-medium">{project.name}</span>
                    <span
                      className={cn(
                        "font-mono text-xs tabular-nums",
                        count > 0 ? "text-accent" : "text-primary",
                      )}
                    >
                      {count > 0 ? count : "clear"}
                    </span>
                  </span>
                  <span className="mt-1 block max-w-64 text-xs text-pretty text-muted lg:max-w-none">{project.summary}</span>
                </button>
              );
            })}
          </div>
          <div className="px-4 pb-4">
            <button
              type="button"
              className="h-11 text-sm text-muted underline-offset-4 hover:text-fg hover:underline"
              onClick={() => setResetOpen(true)}
            >
              <RotateCcw className="mr-1 inline size-4" aria-hidden="true" />
              Reset range
            </button>
          </div>
          <AppDialog
            open={resetOpen}
            title="Reset to the starter range?"
            icon={<RotateCcw className="size-5" />}
            tone="danger"
            confirmLabel="Reset range"
            onClose={() => setResetOpen(false)}
            onConfirm={() => {
              const fresh = createLibrary();
              setProjects(fresh);
              setActiveId(fresh[0]?.id ?? "ledger");
              setRuns({});
              setResetOpen(false);
              // The save effect stores the fresh library; drop any pre-IndexedDB copy too.
              localStorage.removeItem(LEGACY_STORAGE_KEY);
            }}
          >
            <p>
              This removes the {projects.length} project{projects.length === 1 ? "" : "s"} in your library, with their
              tests, attacks and results, and brings back the {STARTER_COUNT} built-in examples.
            </p>
            <p>It cannot be undone. Use Export first to keep a copy.</p>
          </AppDialog>
          <AppDialog
            open={folderInfoOpen}
            title="Open an Apps Script folder"
            icon={<FolderUp className="size-5" />}
            confirmLabel="Choose folder"
            onClose={() => setFolderInfoOpen(false)}
            onConfirm={() => {
              if (skipFolderInfo) localStorage.setItem(FOLDER_INFO_KEY, "seen");
              setFolderInfoOpen(false);
              void openFolderPicker();
            }}
          >
            <p>
              Script Range reads the folder <strong className="font-medium text-fg">inside this page</strong>. Nothing
              is uploaded: there is no server to upload to.
            </p>
            <ul className="flex flex-col gap-1.5">
              <li className="flex gap-2">
                <Check className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                <span>
                  Only <code className="font-mono text-xs text-fg">.gs</code>, <code className="font-mono text-xs text-fg">.js</code>,{" "}
                  <code className="font-mono text-xs text-fg">.html</code> and{" "}
                  <code className="font-mono text-xs text-fg">appsscript.json</code> are read.
                </span>
              </li>
              <li className="flex gap-2">
                <Check className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                <span>node_modules, .git, dist and build folders are skipped.</span>
              </li>
            </ul>
            <p className="rounded-lg border border-border bg-bg px-3 py-2">
              {hasDirectoryPicker
                ? "Next, your browser asks to “view and copy files” in the folder you pick. That is its standard wording for any site; choose Allow."
                : "Next, your browser may call this an upload and count every file. That is its standard wording; nothing leaves this page."}
            </p>
            <label className="flex min-h-11 cursor-pointer items-center gap-2 text-fg">
              <input
                type="checkbox"
                checked={skipFolderInfo}
                onChange={(event) => setSkipFolderInfo(event.target.checked)}
                className="size-4 accent-primary"
              />
              Don’t show this again
            </label>
          </AppDialog>
        </aside>

        <main className="min-w-0 max-w-full px-4 py-4 lg:col-span-9 lg:px-6 lg:py-5">
          {saveError ? (
            <div
              role="status"
              className="mb-4 flex items-start gap-3 rounded-lg border border-accent/40 bg-accent/10 px-4 py-3 text-sm text-pretty"
            >
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden="true" />
              <p className="text-fg">
                Your library could not be saved in this browser: {saveError}. Everything still works until you close
                this tab. Use <strong className="font-medium">Export</strong> to keep a copy, or remove projects you
                no longer need.
              </p>
            </div>
          ) : null}
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0">
              <p className="font-mono text-xs tracking-widest text-muted uppercase">
                {active.manifest.webapp ? `Web app · ${active.manifest.webapp.access}` : "Library / trigger"}
                {" · "}
                runs as {active.manifest.webapp?.executeAs === "USER_ACCESSING" ? "the caller" : "the owner"}
              </p>
              <h2 className="mt-1 text-2xl font-semibold">{active.name}</h2>
              <p className="mt-1 max-w-2xl text-sm text-muted">{active.summary}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" disabled={busy} onClick={() => void execute([active], "all")}>
                <SquarePlay className="size-4" aria-hidden="true" />
                Run this script
              </Button>
              <Button disabled={busy} onClick={() => void execute([active], "tests")}>
                <Check className="size-4" aria-hidden="true" />
                Tests
              </Button>
              <Button disabled={busy} onClick={() => void execute([active], "attacks")}>
                <ShieldAlert className="size-4" aria-hidden="true" />
                Pentest
              </Button>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap gap-2">
            {functions.map((name) => (
              <span
                key={name}
                className={cn(
                  "inline-flex h-8 items-center rounded-full border px-2.5 font-mono text-xs",
                  covered.has(name) ? "border-primary/40 text-primary" : "border-border text-muted",
                )}
              >
                {name}
                {covered.has(name) ? "" : " · uncovered"}
              </span>
            ))}
          </div>

          <p className="mt-3 text-sm text-muted">
            {highCount > 0
              ? `${highCount} critical or high finding${highCount === 1 ? "" : "s"} on this script.`
              : "No critical or high findings in the static pass."}
            {run
              ? ` Tests ${run.tests.filter((item) => item.pass).length}/${run.tests.length}. Attacks held ${run.attacks.filter((item) => item.pass).length}/${run.attacks.length}.`
              : " Dynamic probes have not been fired yet."}
          </p>
          {formError ? <p className="mt-2 text-sm text-accent">{formError}</p> : null}

          <div role="tablist" aria-label="Script sections" className="mt-4 flex gap-1 overflow-x-auto border-b border-border">
            {(
              [
                ["source", "Source"],
                ["fixture", "Fixture"],
                ["manifest", "Manifest"],
                ["tests", "Tests"],
                ["attacks", "Attacks"],
                ["findings", "Findings"],
                ["trace", "Trace"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={tab === id}
                onClick={() => setTab(id)}
                className={cn(
                  "h-11 shrink-0 px-3 text-sm",
                  tab === id ? "border-b-2 border-primary text-fg" : "text-muted",
                )}
              >
                {label}
                {id === "findings" ? ` ${findings.length}` : ""}
              </button>
            ))}
          </div>

          <div className="mt-4" role="tabpanel">
            {tab === "source" ? (
              <div>
                {active.files && active.files.length > 0 ? (
                  <div className="mb-3 flex max-w-full gap-2 overflow-x-auto">
                    {active.files.map((file) => (
                      <button
                        key={file.path}
                        type="button"
                        onClick={() => setOpenPath(file.path)}
                        className={cn(
                          "h-11 shrink-0 rounded-lg border px-3 font-mono text-xs",
                          file.path === openFile?.path ? "border-primary text-primary" : "border-border text-muted",
                        )}
                      >
                        {file.path.split("/").pop()}
                        {file.kind === "html" ? " · html" : ""}
                      </button>
                    ))}
                  </div>
                ) : null}
                <label className="sr-only" htmlFor="source">
                  Apps Script source
                </label>
                <textarea
                  id="source"
                  ref={sourceRef}
                  spellCheck={false}
                  value={editorValue}
                  onChange={(event) => updateEditor(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key !== "Tab") return;
                    event.preventDefault();
                    const el = event.currentTarget;
                    const start = el.selectionStart;
                    const next = `${el.value.slice(0, start)}  ${el.value.slice(el.selectionEnd)}`;
                    updateEditor(next);
                    requestAnimationFrame(() => {
                      el.selectionStart = start + 2;
                      el.selectionEnd = start + 2;
                    });
                  }}
                  className="min-h-96 w-full resize-y rounded-lg border border-border bg-surface p-4 font-mono text-sm leading-relaxed text-fg"
                />
                <p className="mt-2 font-mono text-xs text-muted tabular-nums">
                  {openFile ? `${openFile.path.split("/").pop()} · ` : ""}
                  {editorValue.split("\n").length} lines
                  {active.files && active.files.length > 1
                    ? " · .gs files run as one script"
                    : " · edit freely, the seeded attacks describe the bugs that are there now"}
                </p>
              </div>
            ) : null}

            {tab === "fixture" ? (
              <FixturePanel
                project={active}
                onSession={(session) => patchProject(active.id, { session })}
                onFixture={(fixture) => patchProject(active.id, { fixture })}
              />
            ) : null}

            {tab === "manifest" ? (
              <ManifestPanel project={active} onManifest={(manifest) => patchProject(active.id, { manifest })} />
            ) : null}

            {tab === "tests" ? (
              <div className="flex flex-col gap-3">
                {run && run.tests.length + run.attacks.length > 0 ? (
                  <Coverage source={active.source} results={[...run.tests, ...run.attacks]} />
                ) : null}
                {active.tests.length === 0 ? <Empty>No tests yet. Add one below, then run them.</Empty> : null}
                {active.tests.map((test) => {
                  const result = run?.tests.find((item) => item.id === test.id);
                  return (
                    <CaseRow
                      key={test.id}
                      title={test.title}
                      meta={`${test.entry}(${previewArgs(test.args)})`}
                      result={result}
                      passLabel="Passed"
                      failLabel="Failed"
                      onTrace={() => {
                        if (!result) return;
                        rememberTrace(`${test.title}`, result);
                        setTab("trace");
                      }}
                    />
                  );
                })}
                <TestDraft
                  key={active.id}
                  functions={functions}
                  error={formError}
                  onAdd={(test) => {
                    setFormError("");
                    patchProject(active.id, { tests: [...active.tests, test] });
                  }}
                  onError={setFormError}
                />
              </div>
            ) : null}

            {tab === "attacks" ? (
              <div className="flex flex-col gap-3">
                <p className="text-sm text-muted">
                  An attack passes only when the probe does not land. Exploited means the current script is vulnerable.
                </p>
                {active.attacks.length === 0 ? <Empty>No attacks yet. The static scan still runs from Findings.</Empty> : null}
                {active.attacks.map((attack) => {
                  const result = run?.attacks.find((item) => item.id === attack.id);
                  return (
                    <CaseRow
                      key={attack.id}
                      title={attack.title}
                      meta={`${attack.detector} · ${attack.entry}`}
                      detail={attack.detail}
                      result={result}
                      passLabel="Defended"
                      failLabel="Exploited"
                      onTrace={() => {
                        if (!result) return;
                        rememberTrace(attack.title, result);
                        setTab("trace");
                      }}
                    />
                  );
                })}
                <AutoPentest
                  results={run?.attacks.filter((item) => item.id.startsWith("auto-")) ?? []}
                  surface={attackSurface(active, htmlFilesOf(active.files) ?? {})}
                  onTrace={(result) => {
                    rememberTrace(result.id, result);
                    setTab("trace");
                  }}
                  onKeep={(result) => {
                    const generated = generateAttacks(active, htmlFilesOf(active.files) ?? {}).find(
                      (attack) => attack.id === result.id,
                    );
                    if (!generated) return;
                    patchProject(active.id, {
                      attacks: [...active.attacks, { ...generated, id: generated.id.replace(/^auto-/, "kept-") }],
                    });
                  }}
                />
                <AttackDraft
                  key={active.id}
                  functions={functions}
                  onAdd={(attack) => {
                    setFormError("");
                    patchProject(active.id, { attacks: [...active.attacks, attack] });
                  }}
                  onError={setFormError}
                />
              </div>
            ) : null}

            {tab === "findings" ? (
              <div className="flex flex-col gap-3">
                {findings.length === 0 ? (
                  <Empty>Nothing flagged. Run the pentest as well — static review cannot see a bad fixture.</Empty>
                ) : (
                  findings.map((item) => (
                    <article key={item.id} className="rounded-lg border border-border bg-surface p-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={item.severity} />
                        <span className="font-mono text-xs text-muted uppercase">{item.source}</span>
                        {item.line ? (
                          <button
                            type="button"
                            className="font-mono text-xs text-primary"
                            onClick={() => {
                              const spot = locateLine(active.files, item.line ?? 1);
                              if (spot) setOpenPath(spot.path);
                              pendingLineRef.current = spot?.line ?? item.line ?? 1;
                              setTab("source");
                            }}
                          >
                            {(() => {
                              const spot = locateLine(active.files, item.line ?? 1);
                              return spot ? `${spot.path.split("/").pop()}:${spot.line}` : `line ${item.line}`;
                            })()}
                          </button>
                        ) : null}
                      </div>
                      <h3 className="mt-2 text-base font-semibold break-words">{item.title}</h3>
                      <p className="mt-1 text-sm break-words text-muted">{item.detail}</p>
                      <p className="mt-3 text-sm break-words">
                        <span className="text-muted">Fix. </span>
                        {item.fix}
                      </p>
                    </article>
                  ))
                )}
              </div>
            ) : null}

            {tab === "trace" ? (
              <div className="flex flex-col gap-4">
                <p className="text-sm text-muted">{traceTitle}</p>
                {traceEvents.length === 0 ? (
                  <Empty>Run a test or attack, then open its trace. Service calls show up here in order.</Empty>
                ) : (
                  <ol className="overflow-x-auto rounded-lg border border-border bg-surface p-3 font-mono text-xs leading-relaxed">
                    {traceEvents.map((event, index) => (
                      <li key={`${event.service}-${event.method}-${index}`} className="py-1">
                        <span className="text-muted tabular-nums">{String(index + 1).padStart(2, "0")} </span>
                        <span className="text-primary">
                          {event.service}.{event.method}
                        </span>
                        <span className="text-fg">({event.args})</span>
                      </li>
                    ))}
                  </ol>
                )}
                {traceLogs.length > 0 ? (
                  <div>
                    <h3 className="text-sm font-medium">Logger</h3>
                    <ul className="mt-2 rounded-lg border border-border bg-bg p-3 font-mono text-xs">
                      {traceLogs.map((line, index) => (
                        <li key={`${line.message}-${index}`} className="py-1 text-accent">
                          {line.message}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          <section className="mt-8 border-t border-border pt-4">
            <h3 className="font-mono text-xs tracking-widest text-muted uppercase">Sandbox services</h3>
            <p className="mt-2 text-sm text-muted">
              Calls are recorded, not sent. Anonymous web apps see a blank active user and the owner as the effective user — the same split Apps Script uses.
            </p>
            <ul className="mt-3 flex flex-wrap gap-2">
              {SERVICES.map((service) => (
                <li key={service} className="rounded-full border border-border px-2.5 py-1 font-mono text-xs text-muted">
                  {service}
                </li>
              ))}
            </ul>
          </section>
        </main>
      </div>
    </div>
  );
}

function findingsAcross(
  projects: Project[],
  runs: Record<string, ProjectRun>,
  staticById: Record<string, Finding[]>,
): number {
  return projects.reduce((sum, project) => sum + (runs[project.id]?.findings ?? staticById[project.id] ?? []).length, 0);
}

function previewArgs(args: unknown[]): string {
  try {
    const text = JSON.stringify(args);
    return text.length > 72 ? `${text.slice(0, 72)}…` : text.slice(1, -1);
  } catch {
    return "";
  }
}

function focusLine(el: HTMLTextAreaElement | null, source: string, line: number) {
  if (!el) return;
  const lines = source.split("\n");
  const target = Math.min(Math.max(line, 1), lines.length);
  // Start of the line: every earlier line plus its newline.
  const start = lines.slice(0, target - 1).reduce((sum, text) => sum + text.length + 1, 0);
  const end = start + (lines[target - 1]?.length ?? 0);
  requestAnimationFrame(() => {
    el.focus();
    // Select the whole line so it stands out.
    el.setSelectionRange(Math.min(start, el.value.length), Math.min(end, el.value.length));
    el.scrollTop = Math.max(line - 3, 0) * 22;
  });
}

function Stat({ label, value, warn = false }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="min-w-24 rounded-lg border border-border bg-surface px-3 py-2">
      <p className="text-xs text-muted">{label}</p>
      <p className={cn("font-mono text-sm tabular-nums", warn && value !== "0" && value !== "—" ? "text-accent" : "text-fg")}>
        {value}
      </p>
    </div>
  );
}

function Button({
  variant = "ghost",
  submit = false,
  className,
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "ghost"; submit?: boolean }) {
  return (
    <button
      type={submit ? "submit" : "button"}
      className={cn(
        "inline-flex h-11 items-center justify-center gap-2 rounded-lg px-4 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        variant === "primary" ? "bg-primary text-ink hover:bg-primary/90" : "border border-border bg-surface text-fg hover:bg-surface-2",
        className,
      )}
      {...props}
    >
      {children}
    </button>
  );
}

/**
 * The range's own modal, in its own colours. A native <dialog> opened with
 * showModal() gives focus trapping, Escape to close and an inert page for
 * free. Use it for every confirmation the tool owns; browser and OS prompts
 * (file pickers, permission asks, downloads) cannot be styled by a page.
 */
function AppDialog({
  open,
  title,
  icon,
  children,
  confirmLabel,
  tone = "primary",
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  icon?: ReactNode;
  children: ReactNode;
  confirmLabel: string;
  tone?: "primary" | "danger";
  onConfirm: () => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      aria-labelledby="app-dialog-title"
      onClose={onClose}
      onClick={(event) => {
        // A click on the backdrop lands on the <dialog> itself.
        if (event.target === event.currentTarget) onClose();
      }}
      className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-xl border border-border bg-surface p-0 text-fg shadow-2xl backdrop:bg-black/70 backdrop:backdrop-blur-sm"
    >
      <div className="flex flex-col gap-4 p-6">
        <div className="flex items-start gap-3">
          {icon ? (
            <span
              className={cn(
                "grid size-10 shrink-0 place-items-center rounded-lg border",
                tone === "danger" ? "border-accent/40 bg-accent/10 text-accent" : "border-primary/40 bg-primary/10 text-primary",
              )}
              aria-hidden="true"
            >
              {icon}
            </span>
          ) : null}
          <h2 id="app-dialog-title" className="pt-1.5 text-lg font-semibold text-balance">
            {title}
          </h2>
        </div>
        <div className="flex flex-col gap-3 text-sm text-pretty text-muted">{children}</div>
        <div className="flex flex-wrap justify-end gap-2 pt-1">
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            autoFocus
            className={tone === "danger" ? "bg-accent text-accent-ink hover:bg-accent/90" : undefined}
            onClick={onConfirm}
          >
            {confirmLabel}
          </Button>
        </div>
      </div>
    </dialog>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  const strong = severity === "critical" || severity === "high";
  return (
    <span
      className={cn(
        "inline-flex h-6 items-center rounded-full px-2 font-mono text-xs tracking-wide uppercase",
        strong ? "bg-accent text-accent-ink" : "bg-surface-2 text-muted",
      )}
    >
      {severity}
    </span>
  );
}

/**
 * Results of the generated attacks: the entry points found, a count, and
 * every exploited case. Defended ones are only counted; there can be dozens.
 */
function AutoPentest({
  results,
  surface,
  onTrace,
  onKeep,
}: {
  results: CaseResult[];
  surface: EntryPoint[];
  onTrace: (result: CaseResult) => void;
  onKeep: (result: CaseResult) => void;
}) {
  const exploited = results.filter((result) => !result.pass);
  // One card per hole: the first case that proved it, plus how many more did.
  const groups = new Map<string, CaseResult[]>();
  for (const result of exploited) {
    const key = result.finding?.rule ?? result.id;
    groups.set(key, [...(groups.get(key) ?? []), result]);
  }
  return (
    <section className="rounded-lg border border-border px-4 py-3 text-sm" aria-labelledby="auto-pentest-title">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="auto-pentest-title" className="font-medium">
          Auto-pentest
        </h3>
        <span className="font-mono text-xs text-muted">
          {results.length === 0
            ? "runs with Pentest"
            : `${results.length - exploited.length}/${results.length} generated attacks held`}
        </span>
      </div>
      <p className="mt-1 text-muted">
        {surface.length === 0
          ? "No reachable entry point: no web app deployed beyond MYSELF, and no google.script.run calls in the HTML."
          : `Fuzzes ${surface
              .map((entry) =>
                entry.kind === "web"
                  ? `${entry.name}(${[...entry.params, ...entry.body].join(", ") || "no fields"})`
                  : `${entry.name} via google.script.run`,
              )
              .join(" · ")} one field at a time, as the caller the manifest allows.`}
      </p>
      {groups.size > 0 ? (
        <ul className="mt-3 flex flex-col gap-2">
          {[...groups.values()].map(([result, ...more]) => (
            <li key={result!.id} className="rounded-md border border-border bg-surface p-3">
              <div className="flex flex-wrap items-center gap-2">
                {result!.finding ? <SeverityBadge severity={result!.finding.severity} /> : null}
                <span className="font-mono text-xs text-muted">{result!.id.replace(/^auto-/, "")}</span>
                {more.length > 0 ? (
                  <span className="font-mono text-xs text-muted">
                    +{more.length} more case{more.length === 1 ? "" : "s"}
                  </span>
                ) : null}
              </div>
              <p className="mt-1 font-medium break-words">{result!.finding?.title ?? "Exploited"}</p>
              <p className="mt-1 break-words text-muted">{result!.detail}</p>
              <div className="mt-2 flex gap-3">
                <button type="button" className="text-xs text-primary" onClick={() => onTrace(result!)}>
                  Open trace
                </button>
                <button type="button" className="text-xs text-primary" onClick={() => onKeep(result!)}>
                  Keep as an attack
                </button>
              </div>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

/** Which top-level functions any test or attack actually ran. */
function Coverage({ source, results }: { source: string; results: CaseResult[] }) {
  const all = listFunctions(source);
  if (all.length === 0) return null;
  const ran = new Set(results.flatMap((result) => result.outcome.called ?? []));
  const missed = all.filter((name) => !ran.has(name));
  const percent = Math.round(((all.length - missed.length) / all.length) * 100);
  return (
    <div className="rounded-lg border border-border px-4 py-3 text-sm">
      <div className="flex items-center justify-between gap-3">
        <span className="font-medium">Function coverage</span>
        <span className="font-mono">
          {all.length - missed.length}/{all.length} · {percent}%
        </span>
      </div>
      <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-border" aria-hidden>
        <div className="h-full bg-foreground" style={{ width: `${percent}%` }} />
      </div>
      {missed.length > 0 ? (
        <p className="mt-2 text-muted">
          Never ran: <span className="font-mono">{missed.join(", ")}</span>
        </p>
      ) : null}
    </div>
  );
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-lg border border-dashed border-border px-4 py-6 text-sm text-muted">{children}</p>;
}

function CaseRow({
  title,
  meta,
  detail,
  result,
  passLabel,
  failLabel,
  onTrace,
}: {
  title: string;
  meta: string;
  detail?: string;
  result?: CaseResult;
  passLabel: string;
  failLabel: string;
  onTrace: () => void;
}) {
  const passed = result?.pass;
  return (
    <article className="rounded-lg border border-border bg-surface p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold">{title}</h3>
          <p className="mt-1 font-mono text-xs text-muted">{meta}</p>
        </div>
        <span className={cn("font-mono text-xs uppercase", result ? (passed ? "text-primary" : "text-accent") : "text-muted")}>
          {result ? (passed ? passLabel : failLabel) : "Not run"}
        </span>
      </div>
      {detail ? <p className="mt-2 text-sm text-muted">{detail}</p> : null}
      {result ? <p className="mt-2 text-sm">{result.detail}</p> : null}
      {result ? (
        <button type="button" className="mt-3 inline-flex h-11 items-center gap-2 text-sm text-primary" onClick={onTrace}>
          <ScrollText className="size-4" aria-hidden="true" />
          Open trace
        </button>
      ) : null}
    </article>
  );
}

function FixturePanel({
  project,
  onSession,
  onFixture,
}: {
  project: Project;
  onSession: (session: Project["session"]) => void;
  onFixture: (fixture: Project["fixture"]) => void;
}) {
  const [text, setText] = useState(() => JSON.stringify(project.fixture, null, 2));
  const [error, setError] = useState("");
  // When the fixture is replaced (another project, Apply, reset), show it.
  const [shown, setShown] = useState(project.fixture);
  if (shown !== project.fixture) {
    setShown(project.fixture);
    setText(JSON.stringify(project.fixture, null, 2));
    setError("");
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="flex flex-col gap-1 text-sm text-muted">
          Active user
          <input
            value={project.session.active}
            onChange={(event) => onSession({ ...project.session, active: event.target.value })}
            className="h-11 rounded-lg border border-border bg-bg px-3 font-mono text-sm text-fg"
          />
        </label>
        <label className="flex flex-col gap-1 text-sm text-muted">
          Effective user
          <input
            value={project.session.effective}
            onChange={(event) => onSession({ ...project.session, effective: event.target.value })}
            className="h-11 rounded-lg border border-border bg-bg px-3 font-mono text-sm text-fg"
          />
        </label>
      </div>
      <p className="text-sm text-muted">
        Leave the active user empty to imitate an anyone-anonymous web app. Sheets, files, properties, URL fixtures, allow-hosts, and sensitive markers live in the JSON.
      </p>
      <textarea
        spellCheck={false}
        value={text}
        onChange={(event) => setText(event.target.value)}
        className="min-h-96 w-full resize-y rounded-lg border border-border bg-surface p-4 font-mono text-sm text-fg"
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          onClick={() => {
            try {
              const parsed = JSON.parse(text) as Project["fixture"];
              if (!parsed || typeof parsed !== "object" || !parsed.sheets) throw new Error("Fixture needs a sheets object");
              onFixture(parsed);
              setError("");
            } catch (error) {
              setError(error instanceof Error ? error.message : "Invalid fixture JSON");
            }
          }}
        >
          <FileJson className="size-4" aria-hidden="true" />
          Apply fixture
        </Button>
        {error ? <p className="text-sm text-accent">{error}</p> : null}
      </div>
    </div>
  );
}

function ManifestPanel({ project, onManifest }: { project: Project; onManifest: (manifest: Manifest) => void }) {
  const [text, setText] = useState(() => JSON.stringify(project.manifest, null, 2));
  const [error, setError] = useState("");
  // When the manifest is replaced (another project, Apply, reset), show it.
  const [shown, setShown] = useState(project.manifest);
  if (shown !== project.manifest) {
    setShown(project.manifest);
    setText(JSON.stringify(project.manifest, null, 2));
    setError("");
  }

  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted">
        access ANYONE_ANONYMOUS plus executeAs USER_DEPLOYING is the classic “runs as me, callable by the world” deployment. Scopes are reviewed with the source.
      </p>
      <textarea
        spellCheck={false}
        value={text}
        onChange={(event) => setText(event.target.value)}
        className="min-h-72 w-full resize-y rounded-lg border border-border bg-surface p-4 font-mono text-sm text-fg"
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          onClick={() => {
            try {
              const parsed = JSON.parse(text) as Manifest;
              if (!parsed || !Array.isArray(parsed.oauthScopes)) throw new Error("oauthScopes must be an array");
              onManifest({ ...parsed, runtimeVersion: "V8" });
              setError("");
            } catch (error) {
              setError(error instanceof Error ? error.message : "Invalid manifest JSON");
            }
          }}
        >
          Apply manifest
        </Button>
        {error ? <p className="text-sm text-accent">{error}</p> : null}
      </div>
    </div>
  );
}

function TestDraft({
  functions,
  onAdd,
  onError,
}: {
  functions: string[];
  error?: string;
  onAdd: (test: TestCase) => void;
  onError: (message: string) => void;
}) {
  const [title, setTitle] = useState("");
  const [entry, setEntry] = useState(functions[0] ?? "");
  const [args, setArgs] = useState("[]");
  const [mode, setMode] = useState<"ok" | "returns" | "includes" | "error">("ok");
  const [value, setValue] = useState("");

  return (
    <form
      className="grid gap-3 rounded-lg border border-border bg-bg p-4 sm:grid-cols-2"
      onSubmit={(event) => {
        event.preventDefault();
        try {
          const parsedArgs = JSON.parse(args) as unknown;
          if (!Array.isArray(parsedArgs)) throw new Error("Arguments must be a JSON array");
          let expect: TestCase["expect"] = {};
          if (mode === "returns") expect = { returns: JSON.parse(value || "null") };
          if (mode === "includes") expect = { returnsIncludes: value };
          if (mode === "error") expect = { errorIncludes: value };
          if (!entry.trim()) throw new Error("Name the function to call");
          onAdd({
            id: `test-${Math.random().toString(36).slice(2, 7)}`,
            title: title.trim() || entry,
            entry: entry.trim(),
            args: parsedArgs,
            expect,
          });
          setTitle("");
          setValue("");
        } catch (error) {
          onError(error instanceof Error ? error.message : "Could not add the test");
        }
      }}
    >
      <p className="sm:col-span-2 text-sm font-medium">Add a test</p>
      <input
        value={title}
        onChange={(event) => setTitle(event.target.value)}
        placeholder="Title"
        className="h-11 rounded-lg border border-border bg-surface px-3 text-sm"
      />
      <input
        value={entry}
        onChange={(event) => setEntry(event.target.value)}
        placeholder="Function name"
        list="range-functions"
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm"
      />
      <datalist id="range-functions">
        {functions.map((name) => (
          <option key={name} value={name} />
        ))}
      </datalist>
      <input
        value={args}
        onChange={(event) => setArgs(event.target.value)}
        placeholder='Args JSON, e.g. ["Ada"]'
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm sm:col-span-2"
      />
      <select
        value={mode}
        onChange={(event) => setMode(event.target.value as typeof mode)}
        className="h-11 rounded-lg border border-border bg-surface px-3 text-sm"
      >
        <option value="ok">Succeeds</option>
        <option value="returns">Returns JSON value</option>
        <option value="includes">Return text includes</option>
        <option value="error">Error includes</option>
      </select>
      <input
        value={value}
        onChange={(event) => setValue(event.target.value)}
        placeholder={mode === "returns" ? "10 or \"ok\"" : "expected text"}
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm"
      />
      <div className="sm:col-span-2">
        <Button variant="primary" submit>
          <Plus className="size-4" aria-hidden="true" />
          Add test
        </Button>
      </div>
    </form>
  );
}

function AttackDraft({
  functions,
  onAdd,
  onError,
}: {
  functions: string[];
  onAdd: (attack: AttackCase) => void;
  onError: (message: string) => void;
}) {
  const [title, setTitle] = useState("");
  const [entry, setEntry] = useState(functions[0] ?? "doGet");
  const [detector, setDetector] = useState<DetectorId>("xss");
  const [args, setArgs] = useState('[{"parameter":{}}]');
  const [probe, setProbe] = useState("");
  const [anonymous, setAnonymous] = useState(true);

  return (
    <form
      className="grid gap-3 rounded-lg border border-border bg-bg p-4 sm:grid-cols-2"
      onSubmit={(event) => {
        event.preventDefault();
        try {
          const parsedArgs = JSON.parse(args) as unknown;
          if (!Array.isArray(parsedArgs)) throw new Error("Arguments must be a JSON array");
          if (!entry.trim()) throw new Error("Name the function to attack");
          onAdd({
            id: `attack-${Math.random().toString(36).slice(2, 7)}`,
            title: title.trim() || detector,
            detail: "Custom probe.",
            entry: entry.trim(),
            args: parsedArgs,
            detector,
            probe: probe.trim() || undefined,
            session: anonymous ? { active: "", effective: "owner@company.test" } : undefined,
          });
          setTitle("");
        } catch (error) {
          onError(error instanceof Error ? error.message : "Could not add the attack");
        }
      }}
    >
      <p className="flex items-center gap-2 text-sm font-medium sm:col-span-2">
        <Bug className="size-4" aria-hidden="true" />
        Add an attack
      </p>
      <input
        value={title}
        onChange={(event) => setTitle(event.target.value)}
        placeholder="Title"
        className="h-11 rounded-lg border border-border bg-surface px-3 text-sm"
      />
      <input
        value={entry}
        onChange={(event) => setEntry(event.target.value)}
        placeholder="Function"
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm"
      />
      <select
        value={detector}
        onChange={(event) => setDetector(event.target.value as DetectorId)}
        className="h-11 rounded-lg border border-border bg-surface px-3 text-sm"
      >
        {DETECTORS.map((item) => (
          <option key={item.id} value={item.id}>
            {item.label}
          </option>
        ))}
      </select>
      <input
        value={probe}
        onChange={(event) => setProbe(event.target.value)}
        placeholder="Probe string"
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm"
      />
      <input
        value={args}
        onChange={(event) => setArgs(event.target.value)}
        className="h-11 rounded-lg border border-border bg-surface px-3 font-mono text-sm sm:col-span-2"
      />
      <label className="flex h-11 items-center gap-2 text-sm sm:col-span-2">
        <input
          type="checkbox"
          checked={anonymous}
          onChange={(event) => setAnonymous(event.target.checked)}
          className="size-4"
        />
        Call as anonymous (blank active user, owner effective user)
      </label>
      <div className="sm:col-span-2">
        <Button variant="primary" submit>
          <Plus className="size-4" aria-hidden="true" />
          Add attack
        </Button>
      </div>
    </form>
  );
}
