import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { VaultSyncEngine } from "../../plugin/src/sync/engine.ts";
import { getDefaultExcludePatterns } from "../../plugin/src/sync/filters.ts";
import { buildApp } from "../src/app.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/**
 * Real filesystem-backed VaultAdapter using two independent directories on disk.
 */
class FsVaultAdapter {
  constructor(rootDir) {
    this.rootDir = rootDir;
  }

  async listFiles() {
    const out = [];
    const walk = async (dir) => {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(abs);
        } else if (entry.isFile()) {
          const stat = await fs.stat(abs);
          const rel = path.relative(this.rootDir, abs).split(path.sep).join("/");
          out.push({ path: rel, size: stat.size, mtimeMs: stat.mtimeMs });
        }
      }
    };
    await walk(this.rootDir);
    return out;
  }

  async exists(relPath) {
    try {
      await fs.access(path.join(this.rootDir, relPath));
      return true;
    } catch {
      return false;
    }
  }

  async readFile(relPath) {
    const abs = path.join(this.rootDir, relPath);
    try {
      const [buf, stat] = await Promise.all([fs.readFile(abs), fs.stat(abs)]);
      return {
        bytes: buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        size: stat.size,
        mtimeMs: stat.mtimeMs,
      };
    } catch (error) {
      if (error && error.code === "ENOENT") return null;
      throw error;
    }
  }

  async writeFile(relPath, bytes) {
    const abs = path.join(this.rootDir, relPath);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, Buffer.from(bytes));
    const stat = await fs.stat(abs);
    return { size: stat.size, mtimeMs: stat.mtimeMs };
  }

  async deleteFile(relPath) {
    const abs = path.join(this.rootDir, relPath);
    await fs.rm(abs, { force: true });
  }
}

function createHttpTransport(baseUrl, token, isOfflineFn) {
  const headers = { Authorization: `Bearer ${token}` };

  return {
    async getChanges(sinceSeq, limit = 200) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/changes?since=${sinceSeq}&limit=${limit}`, {
        headers,
      });
      if (!res.ok) throw new Error(`getChanges failed (${res.status})`);
      return res.json();
    },
    async uploadBlob(sha256, bytes) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, {
        method: "PUT",
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        body: Buffer.from(bytes),
      });
      if (!res.ok) throw new Error(`uploadBlob failed (${res.status})`);
    },
    async downloadBlob(sha256) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, { headers });
      if (!res.ok) throw new Error(`downloadBlob failed (${res.status})`);
      return res.arrayBuffer();
    },
    async commitMutation(payload) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/commit`, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      if (res.ok) {
        return { status: res.status, ok: true, convergent: json.convergent, file: json.file };
      }
      return {
        status: res.status,
        ok: false,
        serverRecord: json.serverRecord ?? null,
        error: json.error,
        message: json.message,
      };
    },
  };
}

function makeState() {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: getDefaultExcludePatterns(".obsidian"),
    lastSyncAt: null,
    lastConflictCount: 0,
    lastSyncError: null,
  };
}

describe("Real-world two-vault E2E sync over HTTP + server restart", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("syncs test page.md bidirectionally between two vaults, survives server restart, and reconciles offline conflicts", async () => {
    const serverDataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-srv-"));
    const vaultADir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-va-"));
    const vaultBDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-e2e-vb-"));

    let app = await buildApp({ apiKey: TEST_API_KEY, dataDir: serverDataDir, logger: false });
    let baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    let offline = false;

    cleanups.push(async () => {
      await app.close();
      await fs.rm(serverDataDir, { recursive: true, force: true });
      await fs.rm(vaultADir, { recursive: true, force: true });
      await fs.rm(vaultBDir, { recursive: true, force: true });
    });

    // Provision vault on Device A (Laptop) and pair Device B (Android).
    const createRes = await fetch(`${baseUrl}/api/vaults`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TEST_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ vaultName: "sec_brain", deviceName: "Laptop", platform: "desktop" }),
    });
    assert.equal(createRes.status, 201);
    const devA = await createRes.json();

    const pairStart = await (
      await fetch(`${baseUrl}/api/pair/start`, {
        method: "POST",
        headers: { Authorization: `Bearer ${devA.deviceToken}` },
      })
    ).json();

    const devB = await (
      await fetch(`${baseUrl}/api/pair/complete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pairingCode: pairStart.pairingCode,
          deviceName: "Android",
          platform: "android",
        }),
      })
    ).json();

    const stateA = makeState();
    const stateB = makeState();
    const vaultA = new FsVaultAdapter(vaultADir);
    const vaultB = new FsVaultAdapter(vaultBDir);

    const makeEngineA = () =>
      new VaultSyncEngine({
        vault: vaultA,
        transport: createHttpTransport(baseUrl, devA.deviceToken, () => offline),
        state: stateA,
        deviceName: "Laptop",
        onPersistState: async () => {},
      });
    const makeEngineB = () =>
      new VaultSyncEngine({
        vault: vaultB,
        transport: createHttpTransport(baseUrl, devB.deviceToken, () => offline),
        state: stateB,
        deviceName: "Android",
        onPersistState: async () => {},
      });

    let engineA = makeEngineA();
    let engineB = makeEngineB();

    // Device A: create test page.md with "Hello from laptop" and sync.
    await fs.writeFile(path.join(vaultADir, "test page.md"), "Hello from laptop", "utf8");
    const pushA = await engineA.syncNow();
    assert.equal(pushA.uploaded, 1);

    // Device B: sync and verify test page.md appears on disk with exact content.
    const pullB = await engineB.syncNow();
    assert.equal(pullB.downloaded, 1);
    const contentOnB = await fs.readFile(path.join(vaultBDir, "test page.md"), "utf8");
    assert.equal(contentOnB, "Hello from laptop");

    // Reverse test: Device B appends "Hello from Android", syncs -> Device A gets update.
    await fs.writeFile(
      path.join(vaultBDir, "test page.md"),
      "Hello from laptop\nHello from Android",
      "utf8",
    );
    const pushB = await engineB.syncNow();
    assert.equal(pushB.uploaded, 1);

    const pullA = await engineA.syncNow();
    assert.equal(pullA.downloaded, 1);
    const contentOnA = await fs.readFile(path.join(vaultADir, "test page.md"), "utf8");
    assert.equal(contentOnA, "Hello from laptop\nHello from Android");

    // Server restart recovery test (#8): Device A edits while server is restarting.
    await app.close();
    await fs.writeFile(
      path.join(vaultADir, "restart-check.md"),
      "Queued across server restart",
      "utf8",
    );
    // Sync attempt while server is down should queue and fail cleanly without dropping op.
    await assert.rejects(() => engineA.syncNow());
    assert.equal(stateA.pendingQueue.length, 1);

    // Restart server on same dataDir and recover.
    app = await buildApp({ apiKey: TEST_API_KEY, dataDir: serverDataDir, logger: false });
    baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    engineA = makeEngineA();
    engineB = makeEngineB();

    const afterRestart = await engineA.syncNow();
    assert.equal(afterRestart.uploaded, 1);
    assert.equal(stateA.pendingQueue.length, 0);
    await engineB.syncNow();
    assert.equal(
      await fs.readFile(path.join(vaultBDir, "restart-check.md"), "utf8"),
      "Queued across server restart",
    );

    // Disconnect network, make conflicting changes on both devices, reconnect, reconcile safely.
    offline = true;
    await fs.writeFile(path.join(vaultADir, "test page.md"), "Offline laptop version", "utf8");
    await fs.writeFile(path.join(vaultBDir, "test page.md"), "Offline android version", "utf8");
    await assert.rejects(() => engineA.syncNow());
    await assert.rejects(() => engineB.syncNow());

    offline = false;
    await engineA.syncNow();
    const conflictB = await engineB.syncNow();
    assert.equal(conflictB.conflicts, 1);
    assert.equal(
      await fs.readFile(path.join(vaultBDir, "test page.md"), "utf8"),
      "Offline laptop version",
    );

    const filesB = await fs.readdir(vaultBDir);
    const conflictCopy = filesB.find((name) => name.includes(".conflict-"));
    assert.ok(conflictCopy);
    assert.equal(
      await fs.readFile(path.join(vaultBDir, conflictCopy), "utf8"),
      "Offline android version",
    );

    // Device A pulls conflict copy so both vaults hold both versions.
    await engineA.syncNow();
    assert.equal(
      await fs.readFile(path.join(vaultADir, conflictCopy), "utf8"),
      "Offline android version",
    );
  });
});
