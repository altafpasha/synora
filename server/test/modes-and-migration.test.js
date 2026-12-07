import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import WebSocket from "ws";
import { buildApp } from "../src/app.js";
import { migrateStoreData } from "../src/migrate.js";
import { CouchDbStore } from "../src/store/couchdb-store.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/**
 * Minimal in-memory CouchDB REST test double supporting DB creation,
 * document GET/PUT with _rev conflict checking, and _all_docs range queries.
 */
async function startMockCouchDb() {
  /** @type {Map<string, Map<string, any>>} */
  const dbs = new Map();

  const readJsonBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        if (chunks.length === 0) return resolve(null);
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch (error) {
          reject(error);
        }
      });
      req.on("error", reject);
    });

  const readBinaryBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => resolve(Buffer.concat(chunks)));
      req.on("error", reject);
    });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);

    const send = (status, payload) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };

    if (url.pathname === "/_up") {
      return send(200, { status: "ok" });
    }

    if (parts.length === 1) {
      const dbName = parts[0];
      if (req.method === "PUT") {
        if (dbs.has(dbName)) {
          return send(412, { error: "file_exists" });
        }
        dbs.set(dbName, new Map());
        return send(201, { ok: true });
      }
      if (req.method === "GET") {
        if (!dbs.has(dbName)) return send(404, { error: "not_found" });
        return send(200, { db_name: dbName, doc_count: dbs.get(dbName).size });
      }
    }

    if (parts.length === 2) {
      const [dbName, docId] = parts;
      const db = dbs.get(dbName);
      if (!db) return send(404, { error: "not_found" });

      if (docId === "_all_docs" && req.method === "GET") {
        const startRaw = url.searchParams.get("startkey");
        const endRaw = url.searchParams.get("endkey");
        const startKey = startRaw ? JSON.parse(startRaw) : "";
        const endKey = endRaw ? JSON.parse(endRaw) : "\ufff0";

        const rows = Array.from(db.entries())
          .filter(([id]) => id >= startKey && id <= endKey)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([id, doc]) => ({ id, key: id, value: { rev: doc._rev }, doc: { ...doc } }));

        return send(200, { total_rows: rows.length, rows });
      }

      if (req.method === "GET") {
        const doc = db.get(docId);
        if (!doc) return send(404, { error: "not_found" });
        return send(200, { ...doc });
      }

      if (req.method === "PUT") {
        const body = await readJsonBody(req);
        const existing = db.get(docId);
        if (existing && body._rev !== existing._rev) {
          return send(409, { error: "conflict" });
        }
        const revNum = existing ? Number(existing._rev.split("-")[0]) + 1 : 1;
        const nextDoc = { ...body, _id: docId, _rev: `${revNum}-mock` };
        db.set(docId, nextDoc);
        return send(201, { ok: true, id: docId, rev: nextDoc._rev });
      }

      if (req.method === "DELETE") {
        const existing = db.get(docId);
        if (!existing) return send(404, { error: "not_found" });
        db.delete(docId);
        return send(200, { ok: true });
      }
    }

    if (parts.length === 3) {
      const [dbName, docId, attName] = parts;
      const db = dbs.get(dbName);
      if (!db) return send(404, { error: "not_found" });
      const doc = db.get(docId);

      if (req.method === "PUT") {
        const bytes = await readBinaryBody(req);
        if (!doc) return send(404, { error: "not_found" });
        const revParam = url.searchParams.get("rev");
        if (revParam !== doc._rev) return send(409, { error: "conflict" });
        const revNum = Number(doc._rev.split("-")[0]) + 1;
        const attachments = { ...(doc._attachments ?? {}), [attName]: { data: bytes } };
        const nextDoc = { ...doc, _rev: `${revNum}-mock`, _attachments: attachments };
        db.set(docId, nextDoc);
        return send(201, { ok: true, id: docId, rev: nextDoc._rev });
      }

      if (req.method === "GET") {
        const att = doc?._attachments?.[attName];
        if (!att) return send(404, { error: "not_found" });
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(att.data);
        return;
      }
    }

    return send(404, { error: "not_found" });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = /** @type {import("node:net").AddressInfo} */ (server.address());
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

describe("Synora deployment modes, WebSocket, and Lite -> Standard migration", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("supports Standard Mode (CouchDB) with identical plugin-facing API responses", async () => {
    const couch = await startMockCouchDb();
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-std-"));
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir,
      dbDriver: "couchdb",
      couchdbUrl: couch.url,
      couchdbUser: "synora",
      couchdbPassword: "secret",
      logger: false,
    });
    cleanups.push(async () => {
      await app.close();
      await couch.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const health = await app.inject({ method: "GET", url: "/health" });
    assert.equal(health.statusCode, 200);
    const healthJson = health.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.service, "Synora");
    assert.equal(typeof healthJson.version, "string");
    assert.equal(healthJson.apiVersion, 2);
    assert.ok(healthJson.features.includes("pairing_validate"));
    assert.ok(healthJson.features.includes("device_keys"));

    const caps = await app.inject({ method: "GET", url: "/api/capabilities" });
    assert.equal(caps.statusCode, 200);
    assert.equal(caps.json().apiVersion, 2);
    assert.ok(caps.json().features.includes("pairing_validate"));

    const vaultRes = await app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: "Standard Vault", deviceName: "Workstation", platform: "desktop" },
    });
    assert.equal(vaultRes.statusCode, 201);
    const created = vaultRes.json();

    const pairStart = await app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(pairStart.statusCode, 201);

    const pairVal = await app.inject({
      method: "POST",
      url: "/api/pair/validate",
      payload: { pairingCode: pairStart.json().pairingCode },
    });
    assert.equal(pairVal.statusCode, 200);
    assert.equal(pairVal.json().valid, true);
    assert.equal(pairVal.json().vault.name, "Standard Vault");

    const pairDone = await app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: pairStart.json().pairingCode, deviceName: "Phone", platform: "ios" },
    });
    assert.equal(pairDone.statusCode, 201);

    // Reusing consumed code must return 409
    const pairReuse = await app.inject({
      method: "POST",
      url: "/api/pair/validate",
      payload: { pairingCode: pairStart.json().pairingCode },
    });
    assert.equal(pairReuse.statusCode, 409);

    // Verify GET /api/devices/keys works in CouchDB Standard Mode
    const getKeys = await app.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${pairDone.json().deviceToken}` },
    });
    assert.equal(getKeys.statusCode, 200);
    assert.equal(getKeys.json().devices.length, 2);

    const status = await app.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${pairDone.json().deviceToken}` },
    });
    assert.equal(status.statusCode, 200);
    assert.equal(status.json().vault.name, "Standard Vault");
    assert.equal(status.json().syncEnabled, true);
  });

  it("authenticates WebSocket connections and disconnects revoked devices", async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-ws-"));
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir,
      dbDriver: "sqlite",
      logger: false,
    });
    const address = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(dataDir, { recursive: true, force: true });
    });

    const created = (
      await app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "WS Vault", deviceName: "Laptop", platform: "desktop" },
      })
    ).json();

    const start = (
      await app.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${created.deviceToken}` },
      })
    ).json();

    const phone = (
      await app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode: start.pairingCode, deviceName: "Phone", platform: "android" },
      })
    ).json();

    const wsUrl = address.replace("http://", "ws://") + "/ws";
    const ws = new WebSocket(wsUrl);

    const messages = [];
    await new Promise((resolve, reject) => {
      ws.on("open", () => {
        ws.send(JSON.stringify({ type: "auth", token: phone.deviceToken }));
      });
      ws.on("message", (buf) => {
        const msg = JSON.parse(buf.toString("utf8"));
        messages.push(msg);
        if (msg.type === "welcome") {
          ws.send(JSON.stringify({ type: "ping" }));
        } else if (msg.type === "pong") {
          resolve();
        }
      });
      ws.on("error", reject);
    });

    assert.equal(messages[0].type, "welcome");
    assert.equal(messages[0].vaultId, created.vault.id);
    assert.equal(messages[1].type, "pong");

    const closeCodePromise = new Promise((resolve) => {
      ws.on("close", (code) => resolve(code));
    });

    const revokeRes = await app.inject({
      method: "POST",
      url: `/api/devices/${phone.device.id}/revoke`,
      headers: { authorization: `Bearer ${created.deviceToken}` },
    });
    assert.equal(revokeRes.statusCode, 200);
    assert.equal(await closeCodePromise, 4001);
  });

  it("migrates Lite SQLite data to Standard CouchDB while preserving tokens, revocations, and pairing state", async () => {
    const liteDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-mig-lite-"));
    const couch = await startMockCouchDb();
    let liteApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: liteDir,
      dbDriver: "sqlite",
      logger: false,
    });

    let stdApp = null;
    cleanups.push(async () => {
      if (stdApp) await stdApp.close();
      await couch.close();
      await fs.rm(liteDir, { recursive: true, force: true });
    });

    // Populate Lite Mode with vault, 2 devices (1 revoked), 1 used code, 1 active unused code.
    const laptop = (
      await liteApp.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Migrated Vault", deviceName: "Laptop", platform: "desktop" },
      })
    ).json();

    const usedStart = (
      await liteApp.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${laptop.deviceToken}` },
      })
    ).json();

    const tablet = (
      await liteApp.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode: usedStart.pairingCode, deviceName: "Tablet", platform: "ios" },
      })
    ).json();

    await liteApp.inject({
      method: "POST",
      url: `/api/devices/${tablet.device.id}/revoke`,
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
    });

    const activeStart = (
      await liteApp.inject({
        method: "POST",
        url: "/api/pair/start",
        headers: { authorization: `Bearer ${laptop.deviceToken}` },
      })
    ).json();

    // Also add a synced note in Lite Mode before upgrading.
    const noteBytes = Buffer.from("# Migrated Note\nPreserved across mode switch.\n", "utf8");
    const { sha256Hex } = await import("../src/crypto.js");
    const noteHash = sha256Hex(noteBytes);
    await liteApp.inject({
      method: "PUT",
      url: `/api/sync/blobs/${noteHash}`,
      headers: {
        authorization: `Bearer ${laptop.deviceToken}`,
        "content-type": "application/octet-stream",
      },
      payload: noteBytes,
    });
    await liteApp.inject({
      method: "POST",
      url: "/api/sync/commit",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
      payload: {
        op: "upsert",
        path: "Migrated.md",
        expectedRevision: 0,
        contentHash: noteHash,
        size: noteBytes.byteLength,
        mtimeMs: 1733330000000,
      },
    });

    await liteApp.close();

    // Migrate SQLite -> CouchDB and verify integrity.
    const sourceStore = new SqliteStore({ dataDir: liteDir });
    const targetStore = new CouchDbStore({
      url: couch.url,
      user: "synora",
      password: "secret",
    });

    const summary = await migrateStoreData(sourceStore, targetStore);
    assert.equal(await sourceStore.getSchemaVersion(), 3);
    assert.equal(await targetStore.getSchemaVersion(), 3);
    await sourceStore.close();
    await targetStore.close();

    assert.equal(summary.vaults, 1);
    assert.equal(summary.devices, 2);
    assert.equal(summary.pairings, 2);
    assert.equal(summary.files, 1);
    assert.equal(summary.blobs, 1);
    assert.ok(summary.auditEvents >= 4);

    // Start Standard Mode against the migrated CouchDB.
    stdApp = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: liteDir,
      dbDriver: "couchdb",
      couchdbUrl: couch.url,
      couchdbUser: "synora",
      couchdbPassword: "secret",
      logger: false,
    });

    // Verify synced file and blob survived Lite -> Standard migration.
    const changesRes = await stdApp.inject({
      method: "GET",
      url: "/api/sync/changes?since=0",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
    });
    assert.equal(changesRes.statusCode, 200);
    assert.equal(changesRes.json().changes.length, 1);
    assert.equal(changesRes.json().changes[0].path, "Migrated.md");

    const blobRes = await stdApp.inject({
      method: "GET",
      url: `/api/sync/blobs/${noteHash}`,
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
    });
    assert.equal(blobRes.statusCode, 200);
    assert.equal(blobRes.rawPayload.toString("utf8"), noteBytes.toString("utf8"));

    // Laptop's existing deviceToken continues working seamlessly without re-pairing.
    const laptopStatus = await stdApp.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
    });
    assert.equal(laptopStatus.statusCode, 200);
    assert.equal(laptopStatus.json().vault.name, "Migrated Vault");

    // Revoked tablet stays revoked.
    const tabletStatus = await stdApp.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${tablet.deviceToken}` },
    });
    assert.equal(tabletStatus.statusCode, 401);
    assert.equal(tabletStatus.json().error, "device_revoked");

    // Previously used pairing code cannot be replayed after migration.
    const replayAttempt = await stdApp.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: usedStart.pairingCode, deviceName: "Replay", platform: "android" },
    });
    assert.equal(replayAttempt.statusCode, 409);

    // Unused pairing code created before upgrade still works once on Standard Mode.
    const freshPair = await stdApp.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: activeStart.pairingCode, deviceName: "Android", platform: "android" },
    });
    assert.equal(freshPair.statusCode, 201);
    assert.equal(freshPair.json().vault.id, laptop.vault.id);

    // Verify /api/devices/keys (POST + GET) and key replacement guard work on CouchDB Standard Mode too
    const stdMlKem = "std_mlkem_".padEnd(1580, "C");
    const stdX25519 = "std_x25519_".padEnd(44, "D");
    const crypto = await import("node:crypto");
    const stdFp = crypto
      .createHash("sha256")
      .update(`synora-device-fp-v2|${stdMlKem}|${stdX25519}`)
      .digest("hex");
    const stdKeys = {
      suite: "ml-kem-768+x25519",
      mlKem768Pub: stdMlKem,
      x25519Pub: stdX25519,
      fingerprint: stdFp,
    };

    const stdPostKeys = await stdApp.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
      payload: { publicKeys: stdKeys },
    });
    assert.equal(stdPostKeys.statusCode, 200);
    assert.equal(stdPostKeys.json().device.publicKeys.fingerprint, stdFp);

    const stdGetKeys = await stdApp.inject({
      method: "GET",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
    });
    assert.equal(stdGetKeys.statusCode, 200);
    assert.equal(stdGetKeys.json().publicKeys.fingerprint, stdFp);

    const otherMlKem = "other_mlkem_".padEnd(1580, "E");
    const otherX25519 = "other_x25519_".padEnd(44, "F");
    const otherFp = crypto
      .createHash("sha256")
      .update(`synora-device-fp-v2|${otherMlKem}|${otherX25519}`)
      .digest("hex");
    const stdSwapAttempt = await stdApp.inject({
      method: "POST",
      url: "/api/devices/keys",
      headers: { authorization: `Bearer ${laptop.deviceToken}` },
      payload: {
        publicKeys: {
          suite: "ml-kem-768+x25519",
          mlKem768Pub: otherMlKem,
          x25519Pub: otherX25519,
          fingerprint: otherFp,
        },
      },
    });
    assert.equal(stdSwapAttempt.statusCode, 409);
    assert.equal(stdSwapAttempt.json().error, "device_keys_already_registered");
  });

  it("upgrades legacy pre-M7 SQLite database schema to v3 while retaining vaults, devices, and files", async () => {
    const { DatabaseSync } = await import("node:sqlite");
    const legacyDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-legacy-db-"));
    cleanups.push(async () => fs.rm(legacyDir, { recursive: true, force: true }));

    // Simulate an older installation DB before e2ee_json, public_keys_json, key_verified_at, encrypted_meta, or schema_migrations
    const rawDb = new DatabaseSync(path.join(legacyDir, "synora.db"));
    rawDb.exec(`
      CREATE TABLE vaults (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE devices (id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, name TEXT NOT NULL, platform TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, revoked_at TEXT);
      CREATE TABLE pairings (id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, created_by_device_id TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT, used_by_device_id TEXT, revoked_at TEXT);
      CREATE TABLE vault_cursors (vault_id TEXT PRIMARY KEY, last_seq INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE files (file_id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, path TEXT NOT NULL, revision INTEGER NOT NULL, seq INTEGER NOT NULL, content_hash TEXT, size INTEGER NOT NULL DEFAULT 0, mtime_ms INTEGER NOT NULL DEFAULT 0, deleted_at TEXT, updated_at TEXT NOT NULL, updated_by_device_id TEXT NOT NULL);
      CREATE TABLE audit_events (id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, event_type TEXT NOT NULL, actor_device_id TEXT, target_id TEXT, detail TEXT, created_at TEXT NOT NULL);
    `);
    rawDb
      .prepare(`INSERT INTO vaults (id, name, created_at) VALUES (?, ?, ?)`)
      .run("v-legacy", "Legacy Vault", "2026-01-01T00:00:00.000Z");
    const { sha256Hex } = await import("../src/crypto.js");
    const legacyToken = "syn_dev_legacy_token_preserved";
    rawDb
      .prepare(
        `INSERT INTO devices (id, vault_id, name, platform, token_hash, created_at, last_seen_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        "d-legacy",
        "v-legacy",
        "Old Mac",
        "desktop",
        sha256Hex(legacyToken),
        "2026-01-01T00:00:00.000Z",
        "2026-01-01T00:00:00.000Z",
      );
    rawDb.prepare(`INSERT INTO vault_cursors (vault_id, last_seq) VALUES (?, ?)`).run("v-legacy", 1);
    rawDb
      .prepare(
        `INSERT INTO files (file_id, vault_id, path, revision, seq, content_hash, size, mtime_ms, deleted_at, updated_at, updated_by_device_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
      )
      .run(
        "f-legacy",
        "v-legacy",
        "Notes/Welcome.md",
        1,
        1,
        "a".repeat(64),
        12,
        1700000000000,
        "2026-01-01T00:00:00.000Z",
        "d-legacy",
      );
    rawDb.close();

    const upgradedStore = new SqliteStore({ dataDir: legacyDir });
    const app = await buildApp({ apiKey: TEST_API_KEY, store: upgradedStore, logger: false });
    cleanups.push(async () => app.close());

    assert.equal(await upgradedStore.getSchemaVersion(), 3);

    // Existing legacy device token continues working after schema migration
    const statusRes = await app.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${legacyToken}` },
    });
    assert.equal(statusRes.statusCode, 200);
    assert.equal(statusRes.json().vault.name, "Legacy Vault");

    // Existing file metadata stays intact and pairing validation + device key routes work immediately
    const changesRes = await app.inject({
      method: "GET",
      url: "/api/sync/changes?since=0",
      headers: { authorization: `Bearer ${legacyToken}` },
    });
    assert.equal(changesRes.statusCode, 200);
    assert.equal(changesRes.json().changes.length, 1);
    assert.equal(changesRes.json().changes[0].path, "Notes/Welcome.md");

    const startRes = await app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${legacyToken}` },
      payload: {},
    });
    assert.equal(startRes.statusCode, 201);

    const valRes = await app.inject({
      method: "POST",
      url: "/api/pair/validate",
      payload: { pairingCode: startRes.json().pairingCode },
    });
    assert.equal(valRes.statusCode, 200);
    assert.equal(valRes.json().valid, true);
  });
});
