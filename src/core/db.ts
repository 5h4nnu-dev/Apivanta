import type { Endpoint, Finding, TrafficEntry } from "./models";

const DB_NAME = "apivanta";
const DB_VERSION = 3;

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  const promise = new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("traffic")) {
        const store = db.createObjectStore("traffic", { keyPath: "id" });
        store.createIndex("tabId", "tabId");
        store.createIndex("ts", "ts");
      }
      if (!db.objectStoreNames.contains("endpoints")) {
        const store = db.createObjectStore("endpoints", { keyPath: "id" });
        store.createIndex("firstSeen", "firstSeen");
        store.createIndex("lastSeen", "lastSeen");
      } else {
        const store = req.transaction?.objectStore("endpoints");
        if (store && !store.indexNames.contains("lastSeen")) {
          store.createIndex("lastSeen", "lastSeen");
        }
      }
      if (!db.objectStoreNames.contains("findings")) {
        const f = db.createObjectStore("findings", { keyPath: "id" });
        f.createIndex("endpointId", "endpointId");
        f.createIndex("ts", "ts");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  // Do not cache a rejected open forever — allow a later call to retry.
  dbPromise = promise.catch((err) => {
    dbPromise = null;
    throw err;
  });
  return dbPromise;
}

function tx<T>(
  store: string,
  mode: IDBTransactionMode,
  fn: (s: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const t = db.transaction(store, mode);
        let result: T;
        t.oncomplete = () => resolve(result);
        t.onabort = () => reject(t.error ?? new Error("Transaction aborted"));
        t.onerror = () => reject(t.error ?? new Error("Transaction error"));
        const req = fn(t.objectStore(store));
        req.onsuccess = () => {
          result = req.result;
        };
        req.onerror = () => reject(req.error);
      }),
  );
}

function deleteOlderThan(store: string, index: string, cutoff: number): Promise<number> {
  return openDb().then(
    (db) =>
      new Promise<number>((resolve, reject) => {
        const t = db.transaction(store, "readwrite");
        let count = 0;
        t.oncomplete = () => resolve(count);
        t.onabort = () => reject(t.error ?? new Error("Transaction aborted"));
        t.onerror = () => reject(t.error ?? new Error("Transaction error"));
        const s = t.objectStore(store);
        const idx = s.index(index);
        const range = IDBKeyRange.upperBound(cutoff, true);
        const req = idx.openCursor(range);
        req.onsuccess = () => {
          const cursor = req.result;
          if (cursor) {
            count++;
            cursor.delete();
            cursor.continue();
          }
        };
        req.onerror = () => reject(req.error);
      }),
  );
}

export const db = {
  putTraffic: (e: TrafficEntry) => tx("traffic", "readwrite", (s) => s.put(e)),
  getAllTraffic: () => tx<TrafficEntry[]>("traffic", "readonly", (s) => s.getAll()),
  clearTraffic: () => tx("traffic", "readwrite", (s) => s.clear()),
  deleteTrafficOlderThan: (cutoffMs: number) => deleteOlderThan("traffic", "ts", cutoffMs),

  putEndpoint: (e: Endpoint) => tx("endpoints", "readwrite", (s) => s.put(e)),
  getAllEndpoints: () => tx<Endpoint[]>("endpoints", "readonly", (s) => s.getAll()),
  clearEndpoints: () => tx("endpoints", "readwrite", (s) => s.clear()),
  deleteEndpointsOlderThan: (cutoffMs: number) => deleteOlderThan("endpoints", "lastSeen", cutoffMs),

  putFinding: (f: Finding) => tx("findings", "readwrite", (s) => s.put(f)),
  getAllFindings: () => tx<Finding[]>("findings", "readonly", (s) => s.getAll()),
  clearFindings: () => tx("findings", "readwrite", (s) => s.clear()),
  deleteFindingsOlderThan: (cutoffMs: number) => deleteOlderThan("findings", "ts", cutoffMs),

  clearAll: async () => {
    await Promise.all([db.clearTraffic(), db.clearEndpoints(), db.clearFindings()]);
  },

  /** Delete all data older than retentionDays. Returns count of deleted items per store. */
  enforceRetention: async (retentionDays: number) => {
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    const [traffic, endpoints, findings] = await Promise.all([
      db.deleteTrafficOlderThan(cutoff),
      db.deleteEndpointsOlderThan(cutoff),
      db.deleteFindingsOlderThan(cutoff),
    ]);
    return { traffic, endpoints, findings };
  },
};
