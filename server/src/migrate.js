import path from "node:path";
import { sha256Hex } from "./crypto.js";
import { CouchDbStore } from "./store/couchdb-store.js";
import { SqliteStore } from "./store/sqlite-store.js";

/**
 * Migrate all vaults, devices, pairing records, file metadata, cursors, and content blobs
 * from sourceStore to targetStore and verify complete record-level + hash integrity.
 * @param {SqliteStore | CouchDbStore} sourceStore
 * @param {SqliteStore | CouchDbStore} targetStore
 */
export async function migrateStoreData(sourceStore, targetStore) {
  await sourceStore.init();
  await targetStore.init();

  const source = await sourceStore.exportSnapshot();
  await targetStore.importSnapshot(source);
  const verified = await targetStore.exportSnapshot();

  const verifyCollection = (label, srcItems, dstItems, keyFn) => {
    const dstMap = new Map(dstItems.map((item) => [keyFn(item), item]));
    for (const item of srcItems) {
      const key = keyFn(item);
      const targetItem = dstMap.get(key);
      if (!targetItem) {
        throw new Error(`Migration verification failed: missing ${label} record ${key}`);
      }
      if (JSON.stringify(item) !== JSON.stringify(targetItem)) {
        throw new Error(`Migration verification failed: mismatched ${label} record ${key}`);
      }
    }
  };

  verifyCollection("vault", source.vaults, verified.vaults, (v) => v.id);
  verifyCollection("cursor", source.cursors ?? [], verified.cursors ?? [], (c) => c.vaultId);
  verifyCollection("device", source.devices, verified.devices, (d) => d.id);
  verifyCollection("pairing", source.pairings, verified.pairings, (p) => p.id);
  verifyCollection("file", source.files ?? [], verified.files ?? [], (f) => f.fileId);
  verifyCollection(
    "audit",
    source.auditEvents ?? [],
    verified.auditEvents ?? [],
    (a) => a.id,
  );
  verifyCollection(
    "key_envelope",
    source.keyEnvelopes ?? [],
    verified.keyEnvelopes ?? [],
    (e) => e.id,
  );
  verifyCollection(
    "oauth_client",
    source.oauthClients ?? [],
    verified.oauthClients ?? [],
    (c) => c.id,
  );
  verifyCollection(
    "oauth_approval_session",
    source.oauthApprovalSessions ?? [],
    verified.oauthApprovalSessions ?? [],
    (s) => s.id,
  );
  verifyCollection(
    "oauth_authorization",
    source.oauthAuthorizations ?? [],
    verified.oauthAuthorizations ?? [],
    (a) => a.id,
  );
  verifyCollection(
    "oauth_auth_code",
    source.oauthAuthCodes ?? [],
    verified.oauthAuthCodes ?? [],
    (c) => c.codeHash,
  );
  verifyCollection(
    "oauth_token",
    source.oauthTokens ?? [],
    verified.oauthTokens ?? [],
    (t) => t.tokenHash,
  );
  verifyCollection(
    "ai_audit",
    source.aiAuditEvents ?? [],
    verified.aiAuditEvents ?? [],
    (a) => a.id,
  );
  verifyCollection(
    "ai_device_capability",
    source.aiDeviceCapabilities ?? [],
    verified.aiDeviceCapabilities ?? [],
    (c) => c.deviceId,
  );
  verifyCollection(
    "ai_command",
    source.aiCommands ?? [],
    verified.aiCommands ?? [],
    (c) => c.id,
  );

  const dstBlobs = new Map(
    (verified.blobs ?? []).map((b) => [`${b.vaultId}:${b.sha256}`, b.data]),
  );
  for (const blob of source.blobs ?? []) {
    const key = `${blob.vaultId}:${blob.sha256}`;
    const targetBytes = dstBlobs.get(key);
    if (!targetBytes || sha256Hex(targetBytes) !== blob.sha256) {
      throw new Error(`Migration verification failed: blob integrity mismatch for ${key}`);
    }
  }

  return {
    vaults: source.vaults.length,
    devices: source.devices.length,
    pairings: source.pairings.length,
    files: (source.files ?? []).length,
    blobs: (source.blobs ?? []).length,
    auditEvents: (source.auditEvents ?? []).length,
  };
}

const isCli =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  path.basename(process.argv[1]) === "migrate.js";

if (isCli) {
  const dataDir = process.env.SYNORA_LITE_DATA_DIR || process.env.SYNORA_DATA_DIR || "/app/lite-data";
  const couchdbUrl = process.env.COUCHDB_URL || "http://couchdb:5984";
  const couchdbUser = process.env.COUCHDB_USER || "";
  const couchdbPassword = process.env.COUCHDB_PASSWORD || "";
  const couchdbDb = process.env.COUCHDB_DB || "synora_meta";

  const source = new SqliteStore({ dataDir });
  const target = new CouchDbStore({
    url: couchdbUrl,
    user: couchdbUser,
    password: couchdbPassword,
    dbName: couchdbDb,
  });

  try {
    const summary = await migrateStoreData(source, target);
    console.log(
      `Migration verified: ${summary.vaults} vaults, ${summary.devices} devices, ${summary.pairings} pairings, ${summary.files} files, ${summary.blobs} blobs migrated to CouchDB.`,
    );
  } finally {
    await source.close();
    await target.close();
  }
}
