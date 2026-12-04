import { CouchDbStore } from "./couchdb-store.js";
import { SqliteStore } from "./sqlite-store.js";

/**
 * Create the configured storage backend for Lite (sqlite) or Standard (couchdb) mode.
 * @param {{
 *   driver?: "sqlite" | "couchdb",
 *   dataDir: string,
 *   couchdbUrl?: string,
 *   couchdbUser?: string,
 *   couchdbPassword?: string,
 *   couchdbDb?: string,
 *   now?: () => number,
 * }} options
 */
export function createStore(options) {
  const driver = options.driver ?? "sqlite";
  if (driver === "couchdb") {
    if (!options.couchdbUrl) {
      throw new Error("COUCHDB_URL is required when SYNORA_DB_DRIVER=couchdb");
    }
    return new CouchDbStore({
      url: options.couchdbUrl,
      user: options.couchdbUser,
      password: options.couchdbPassword,
      dbName: options.couchdbDb,
      now: options.now,
    });
  }
  return new SqliteStore({
    dataDir: options.dataDir,
    now: options.now,
  });
}
