import type { Project } from "@/lib/gas/types";

/**
 * Keeps the user's library in IndexedDB. localStorage holds about 5 MB per
 * site, which one imported project with HTML files can fill; IndexedDB allows
 * far more. Browser only.
 */

const DB_NAME = "script-range";
const STORE = "library";
const KEY = "projects";
/** Where versions before IndexedDB kept the library; moved over on first load. */
export const LEGACY_STORAGE_KEY = "script-range-v1";

function isLibrary(value: unknown): value is Project[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    typeof (value[0] as Partial<Project> | undefined)?.source === "string"
  );
}

let opening: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  opening ??= new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Could not open the browser database"));
    request.onblocked = () => reject(new Error("The browser database is blocked by another tab"));
  }).catch((error: unknown) => {
    opening = null; // let a later call try again
    throw error;
  });
  return opening;
}

function run<T>(mode: IDBTransactionMode, act: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const request = act(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = () => reject(tx.error ?? request.error ?? new Error("Browser database error"));
        tx.onabort = () => reject(tx.error ?? new Error("Browser database write was aborted"));
      }),
  );
}

/** The saved library, or null when there is none (or it cannot be read). */
export async function loadLibrary(): Promise<Project[] | null> {
  try {
    const saved: unknown = await run("readonly", (store) => store.get(KEY));
    if (isLibrary(saved)) return saved;
  } catch {
    /* fall through to the legacy copy */
  }
  try {
    const raw = localStorage.getItem(LEGACY_STORAGE_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (!isLibrary(parsed)) return null;
    await saveLibrary(parsed);
    localStorage.removeItem(LEGACY_STORAGE_KEY);
    return parsed;
  } catch {
    return null;
  }
}

/** Saves the whole library. Rejects (never throws synchronously) when the browser refuses. */
export async function saveLibrary(projects: Project[]): Promise<void> {
  await run("readwrite", (store) => store.put(projects, KEY));
}

/** Readable reason for a failed save, for the notice in the page. */
export function describeSaveError(error: unknown): string {
  const name = error instanceof DOMException ? error.name : "";
  if (name === "QuotaExceededError") return "the browser is out of storage space for this site";
  if (error instanceof Error && error.message) return error.message;
  return "the browser refused to store it";
}
