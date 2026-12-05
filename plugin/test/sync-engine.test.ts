import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createConflictCopyPath,
  getDefaultExcludePatterns,
  isPathExcluded,
  sha256HexBrowser,
} from "../src/sync/filters.ts";
import { VaultSyncEngine } from "../src/sync/engine.ts";
import { enqueueDeleteOp, enqueueRenameOp, enqueueUpsertOp } from "../src/sync/queue.ts";
import type {
  ChangesResponse,
  CommitResult,
  RemoteChangeRecord,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
} from "../src/sync/types.ts";

class InMemoryVault implements VaultAdapter {
  files = new Map<string, { bytes: ArrayBuffer; size: number; mtimeMs: number }>();
  clock = 1733330000000;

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

class InMemoryServerHub {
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
          vaultId: "vlt_1",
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
              if (byPath.contentHash === payload.contentHash) {
                return { status: 200, ok: true, file: byPath };
              }
              return { status: 409, ok: false, error: "conflict", serverRecord: byPath };
            }
            this.seq += 1;
            const fileId = `fil_${this.nextId++}`;
            const rec: RemoteChangeRecord = {
              fileId,
              vaultId: "vlt_1",
              path: payload.path,
              revision: 1,
              seq: this.seq,
              contentHash: payload.contentHash!,
              size: payload.size ?? 0,
              mtimeMs: payload.mtimeMs ?? 0,
              deletedAt: null,
              updatedAt: new Date().toISOString(),
              updatedByDeviceId: deviceId,
            };
            this.files.set(fileId, rec);
            return { status: 201, ok: true, file: rec };
          }

          const target = byId ?? byPath;
          if (!target) {
            return { status: 409, ok: false, error: "conflict", serverRecord: null };
          }
          if (target.revision !== payload.expectedRevision) {
            return { status: 409, ok: false, error: "conflict", serverRecord: target };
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

function makeEmptyState(): SyncStateSnapshot {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: getDefaultExcludePatterns(".obsidian"),
    lastSyncAt: null,
    lastConflictCount: 0,
  };
}

describe("Synora plugin sync core", () => {
  it("excludes .obsidian and hidden system paths by default and formats conflict copies safely", async () => {
    assert.equal(isPathExcluded(".obsidian/plugins/synora/data.json", getDefaultExcludePatterns(".obsidian")), true);
    assert.equal(
      isPathExcluded(".obsidian-work/plugins/synora/data.json", getDefaultExcludePatterns(".obsidian-work")),
      true,
    );
    assert.equal(isPathExcluded(".git/HEAD"), true);
    assert.equal(isPathExcluded("Notes/.DS_Store"), true);
    assert.equal(isPathExcluded("Notes/Daily.md"), false);

    const conflict = createConflictCopyPath(
      "Notes/Daily.md",
      "Pixel 9",
      new Date("2026-12-04T23:55:00.000Z"),
    );
    assert.equal(conflict, "Notes/Daily.conflict-20261204-235500-pixel-9.md");

    const hash = await sha256HexBrowser(new TextEncoder().encode("hello"));
    assert.equal(hash.length, 64);

    let q = enqueueUpsertOp([], { path: "Draft.md" });
    assert.equal(q.length, 1);
    q = enqueueDeleteOp(q, { path: "Draft.md" });
    assert.equal(q.length, 0);

    const synced = {
      fileId: "fil_1",
      path: "Old.md",
      revision: 2,
      contentHash: hash,
      size: 5,
      mtimeMs: 1,
    };
    q = enqueueRenameOp([], { oldPath: "Old.md", newPath: "New.md", trackedOld: synced });
    assert.equal(q[0].fileId, "fil_1");
    assert.equal(q[0].expectedRevision, 2);
  });

  it("synchronizes two devices bidirectionally and preserves conflict copies instead of overwriting", async () => {
    const server = new InMemoryServerHub();
    const vaultA = new InMemoryVault();
    const vaultB = new InMemoryVault();

    const engineA = new VaultSyncEngine({
      vault: vaultA,
      transport: server.transportFor("dev_a"),
      state: makeEmptyState(),
      deviceName: "Laptop",
      onPersistState: async () => {},
      now: () => new Date("2026-12-04T23:55:00.000Z"),
    });
    const engineB = new VaultSyncEngine({
      vault: vaultB,
      transport: server.transportFor("dev_b"),
      state: makeEmptyState(),
      deviceName: "Phone",
      onPersistState: async () => {},
      now: () => new Date("2026-12-04T23:56:00.000Z"),
    });

    // Device A creates a note and an excluded .obsidian file.
    vaultA.setText("Notes/Plan.md", "Initial plan");
    vaultA.setText(".obsidian/workspace.json", "{}");

    const s1 = await engineA.syncNow();
    assert.equal(s1.uploaded, 1);
    assert.equal(server.files.size, 1);

    // Device B pulls Plan.md (never receives .obsidian).
    const s2 = await engineB.syncNow();
    assert.equal(s2.downloaded, 1);
    assert.equal(vaultB.getText("Notes/Plan.md"), "Initial plan");
    assert.equal(vaultB.getText(".obsidian/workspace.json"), null);

    // Both devices go offline and edit Notes/Plan.md concurrently!
    vaultA.setText("Notes/Plan.md", "Laptop offline edit");
    vaultB.setText("Notes/Plan.md", "Phone offline edit");

    await engineA.syncNow();
    const conflictRun = await engineB.syncNow();

    assert.equal(conflictRun.conflicts, 1);
    // Remote edit from A is at Notes/Plan.md, and B's offline edit is preserved as a conflict copy!
    assert.equal(vaultB.getText("Notes/Plan.md"), "Laptop offline edit");
    const conflictFile = Array.from(vaultB.files.keys()).find((p) => p.includes(".conflict-"));
    assert.ok(conflictFile);
    assert.equal(vaultB.getText(conflictFile), "Phone offline edit");

    // Device A pulls and receives Phone's preserved conflict copy too.
    await engineA.syncNow();
    assert.equal(vaultA.getText(conflictFile), "Phone offline edit");
  });

  it("syncs binary attachments, handles remote delete vs local edit safely, and guards remote writes", async () => {
    const server = new InMemoryServerHub();
    const vaultA = new InMemoryVault();
    const vaultB = new InMemoryVault();
    const remoteWritesB: string[] = [];

    const engineA = new VaultSyncEngine({
      vault: vaultA,
      transport: server.transportFor("dev_a"),
      state: makeEmptyState(),
      deviceName: "Laptop",
      onPersistState: async () => {},
      now: () => new Date("2026-12-04T23:57:00.000Z"),
    });
    const engineB = new VaultSyncEngine({
      vault: vaultB,
      transport: server.transportFor("dev_b"),
      state: makeEmptyState(),
      deviceName: "Phone",
      onPersistState: async () => {},
      onRemoteWriteStart: (p) => remoteWritesB.push(`start:${p}`),
      onRemoteWriteEnd: (p) => remoteWritesB.push(`end:${p}`),
      now: () => new Date("2026-12-04T23:58:00.000Z"),
    });

    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);
    await vaultA.writeFile("Assets/photo.png", png.buffer);
    vaultA.setText("DeleteClean.md", "Will be deleted cleanly");
    vaultA.setText("DeleteEdited.md", "Original shared text");

    await engineA.syncNow();
    await engineB.syncNow();

    const pulledPng = await vaultB.readFile("Assets/photo.png");
    assert.ok(pulledPng);
    assert.deepEqual(new Uint8Array(pulledPng.bytes), png);
    assert.ok(remoteWritesB.includes("start:Assets/photo.png"));
    assert.ok(remoteWritesB.includes("end:Assets/photo.png"));

    // A deletes both notes; B edits DeleteEdited.md offline before syncing.
    await vaultA.deleteFile("DeleteClean.md");
    await vaultA.deleteFile("DeleteEdited.md");
    vaultB.setText("DeleteEdited.md", "Local unsaved edit worth keeping");

    await engineA.syncNow();
    const resB = await engineB.syncNow();

    assert.equal(vaultB.getText("DeleteClean.md"), null);
    assert.equal(resB.conflicts, 1);
    const preserved = Array.from(vaultB.files.keys()).find((p) =>
      p.startsWith("DeleteEdited.conflict-"),
    );
    assert.ok(preserved);
    assert.equal(vaultB.getText(preserved), "Local unsaved edit worth keeping");
  });
});
