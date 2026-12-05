import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createE2eeVaultConfig,
  createVaultCryptoAdapter,
  importMasterKey,
  unlockE2eeWithPassphrase,
} from "../src/sync/crypto.ts";
import { VaultSyncEngine } from "../src/sync/engine.ts";
import { getDefaultExcludePatterns } from "../src/sync/filters.ts";
import type {
  ChangesResponse,
  CommitResult,
  RemoteChangeRecord,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
} from "../src/sync/types.ts";

class TestVault implements VaultAdapter {
  files = new Map<string, { bytes: ArrayBuffer; size: number; mtimeMs: number }>();
  clock = 1733340000000;

  async listFiles() {
    return Array.from(this.files.entries()).map(([path, entry]) => ({
      path,
      size: entry.size,
      mtimeMs: entry.mtimeMs,
    }));
  }

  async exists(path: string) {
    return this.files.has(path);
  }

  async readFile(path: string) {
    const entry = this.files.get(path);
    return entry ? { ...entry } : null;
  }

  async writeFile(path: string, bytes: ArrayBuffer) {
    this.clock += 1000;
    const entry = { bytes: bytes.slice(0), size: bytes.byteLength, mtimeMs: this.clock };
    this.files.set(path, entry);
    return { size: entry.size, mtimeMs: entry.mtimeMs };
  }

  async deleteFile(path: string) {
    this.files.delete(path);
  }

  setText(path: string, text: string) {
    const encoded = new TextEncoder().encode(text);
    this.clock += 1000;
    this.files.set(path, { bytes: encoded.buffer, size: encoded.byteLength, mtimeMs: this.clock });
  }

  getText(path: string): string | null {
    const entry = this.files.get(path);
    return entry ? new TextDecoder().decode(entry.bytes) : null;
  }
}

class TestEncryptedServer {
  seq = 0;
  nextId = 1;
  blobs = new Map<string, ArrayBuffer>();
  files = new Map<string, RemoteChangeRecord>();

  transportFor(deviceId: string): SyncTransport {
    return {
      getChanges: async (sinceSeq: number): Promise<ChangesResponse> => {
        const changes = Array.from(this.files.values())
          .filter((f) => f.seq > sinceSeq)
          .sort((a, b) => a.seq - b.seq);
        return {
          vaultId: "vlt_e2ee",
          since: sinceSeq,
          latestSeq: this.seq,
          hasMore: false,
          changes,
        };
      },
      uploadBlob: async (sha256: string, bytes: ArrayBuffer) => {
        this.blobs.set(sha256, bytes.slice(0));
      },
      downloadBlob: async (sha256: string) => {
        const b = this.blobs.get(sha256);
        if (!b) throw new Error(`Missing blob ${sha256}`);
        return b.slice(0);
      },
      commitMutation: async (payload): Promise<CommitResult> => {
        const byId = payload.fileId ? this.files.get(payload.fileId) : undefined;
        const byPath = Array.from(this.files.values()).find(
          (f) => f.path === payload.path && f.deletedAt === null,
        );

        if (payload.op === "upsert") {
          if (payload.expectedRevision === 0) {
            if (byPath) {
              return { status: 409, ok: false, error: "conflict", serverRecord: byPath };
            }
            this.seq += 1;
            const fileId = `fil_${this.nextId++}`;
            const rec: RemoteChangeRecord = {
              fileId,
              vaultId: "vlt_e2ee",
              path: payload.path,
              revision: 1,
              seq: this.seq,
              contentHash: payload.contentHash!,
              size: payload.size ?? 0,
              mtimeMs: payload.mtimeMs ?? 0,
              encryptedMeta: payload.encryptedMeta ?? null,
              deletedAt: null,
              updatedAt: new Date().toISOString(),
              updatedByDeviceId: deviceId,
            };
            this.files.set(fileId, rec);
            return { status: 201, ok: true, file: rec };
          }

          const target = byId ?? byPath;
          if (!target || target.revision !== payload.expectedRevision) {
            return { status: 409, ok: false, error: "conflict", serverRecord: target ?? null };
          }
          this.seq += 1;
          const updated: RemoteChangeRecord = {
            ...target,
            path: payload.path,
            revision: target.revision + 1,
            seq: this.seq,
            contentHash: payload.contentHash!,
            size: payload.size ?? 0,
            mtimeMs: payload.mtimeMs ?? 0,
            encryptedMeta: payload.encryptedMeta ?? null,
            deletedAt: null,
            updatedAt: new Date().toISOString(),
            updatedByDeviceId: deviceId,
          };
          this.files.set(updated.fileId, updated);
          return { status: 201, ok: true, file: updated };
        }

        const target = byId ?? byPath;
        if (!target) return { status: 404, ok: false, error: "file_not_found" };
        if (target.revision !== payload.expectedRevision) {
          return { status: 409, ok: false, error: "conflict", serverRecord: target };
        }
        this.seq += 1;
        const tomb: RemoteChangeRecord = {
          ...target,
          revision: target.revision + 1,
          seq: this.seq,
          contentHash: null,
          size: 0,
          encryptedMeta: null,
          deletedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          updatedByDeviceId: deviceId,
        };
        this.files.set(tomb.fileId, tomb);
        return { status: 201, ok: true, file: tomb };
      },
    };
  }
}

function emptyState(): SyncStateSnapshot {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: getDefaultExcludePatterns(".obsidian"),
    lastSyncAt: null,
    lastConflictCount: 0,
  };
}

describe("Synora E2EE sync", () => {
  it("verifies passphrase unlock and rejects wrong passphrases", async () => {
    const created = await createE2eeVaultConfig("correct-horse-battery", 100_000);
    assert.equal(created.config.enabled, true);
    assert.equal(created.config.kdf, "pbkdf2-sha256");

    const unlocked = await unlockE2eeWithPassphrase("correct-horse-battery", created.config);
    assert.equal(unlocked.masterKeyB64, created.masterKeyB64);

    await assert.rejects(
      () => unlockE2eeWithPassphrase("wrong-passphrase", created.config),
      /Incorrect vault encryption passphrase/,
    );
  });

  it("syncs notes end-to-end encrypted without leaking plaintext paths or contents to server", async () => {
    const server = new TestEncryptedServer();
    const vaultA = new TestVault();
    const vaultB = new TestVault();

    const created = await createE2eeVaultConfig("super-secret-passphrase", 100_000);
    const unlockedB = await unlockE2eeWithPassphrase("super-secret-passphrase", created.config);
    const restoredB = await importMasterKey(unlockedB.masterKeyB64);

    const engineA = new VaultSyncEngine({
      vault: vaultA,
      transport: server.transportFor("dev_a"),
      state: emptyState(),
      deviceName: "Laptop",
      cryptoProvider: createVaultCryptoAdapter(created.keys),
      onPersistState: async () => {},
      now: () => new Date("2026-12-05T00:15:00.000Z"),
    });
    const engineB = new VaultSyncEngine({
      vault: vaultB,
      transport: server.transportFor("dev_b"),
      state: emptyState(),
      deviceName: "Phone",
      cryptoProvider: createVaultCryptoAdapter(restoredB),
      onPersistState: async () => {},
      now: () => new Date("2026-12-05T00:16:00.000Z"),
    });

    const secretText = "Top secret journal entry #42";
    vaultA.setText("Private/SecretJournal.md", secretText);
    await engineA.syncNow();

    // Server must contain zero plaintext filenames or contents!
    assert.equal(server.files.size, 1);
    const storedRecord = Array.from(server.files.values())[0];
    assert.ok(storedRecord.path.startsWith("e2ee/"));
    assert.equal(storedRecord.path.includes("SecretJournal"), false);
    assert.ok(storedRecord.encryptedMeta);
    assert.equal(storedRecord.encryptedMeta.includes("SecretJournal"), false);

    const storedBlob = server.blobs.get(storedRecord.contentHash!)!;
    const rawBlobText = new TextDecoder().decode(storedBlob);
    assert.ok(rawBlobText.startsWith("SYN1"));
    assert.equal(rawBlobText.includes("Top secret journal"), false);

    // Device B pulls and decrypts transparently.
    await engineB.syncNow();
    assert.equal(vaultB.getText("Private/SecretJournal.md"), secretText);

    // Offline concurrent E2EE edits preserve conflict copy safely.
    vaultA.setText("Private/SecretJournal.md", "Laptop encrypted revision");
    vaultB.setText("Private/SecretJournal.md", "Phone encrypted revision");

    await engineA.syncNow();
    const resB = await engineB.syncNow();
    assert.equal(resB.conflicts, 1);
    assert.equal(vaultB.getText("Private/SecretJournal.md"), "Laptop encrypted revision");
    const conflictPath = Array.from(vaultB.files.keys()).find((p) => p.includes(".conflict-"));
    assert.ok(conflictPath);
    assert.equal(vaultB.getText(conflictPath), "Phone encrypted revision");
  });
});
