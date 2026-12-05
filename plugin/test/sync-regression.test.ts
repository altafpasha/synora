import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DiagnosticLogger } from "../src/sync/diagnostics.ts";
import { VaultSyncEngine } from "../src/sync/engine.ts";
import { getDefaultExcludePatterns, sha256HexBrowser } from "../src/sync/filters.ts";
import { enqueueDeleteOp, enqueueRenameOp, enqueueUpsertOp } from "../src/sync/queue.ts";
import type {
  ChangesResponse,
  CommitResult,
  RemoteChangeRecord,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
} from "../src/sync/types.ts";

class DiskLikeVault implements VaultAdapter {
  files = new Map<string, { bytes: ArrayBuffer; size: number; mtimeMs: number }>();
  clock = 1733350000000;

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

  setText(path: string, text: string, fixedMtimeMs?: number) {
    const encoded = new TextEncoder().encode(text);
    this.clock += 1000;
    this.files.set(path, {
      bytes: encoded.buffer,
      size: encoded.byteLength,
      mtimeMs: fixedMtimeMs ?? this.clock,
    });
  }

  getText(path: string): string | null {
    const entry = this.files.get(path);
    return entry ? new TextDecoder().decode(entry.bytes) : null;
  }
}

class ControlledServer {
  seq = 0;
  nextId = 1;
  offline = false;
  blobs = new Map<string, ArrayBuffer>();
  files = new Map<string, RemoteChangeRecord>();
  onUploadStart?: (path: string) => void;

  transportFor(deviceId: string): SyncTransport {
    return {
      getChanges: async (sinceSeq: number): Promise<ChangesResponse> => {
        if (this.offline) throw new Error("Network unreachable");
        const changes = Array.from(this.files.values())
          .filter((f) => f.seq > sinceSeq)
          .sort((a, b) => a.seq - b.seq);
        return {
          vaultId: "vlt_reg",
          since: sinceSeq,
          latestSeq: this.seq,
          hasMore: false,
          changes,
        };
      },
      uploadBlob: async (sha256: string, bytes: ArrayBuffer) => {
        if (this.offline) throw new Error("Network unreachable");
        this.blobs.set(sha256, bytes.slice(0));
      },
      downloadBlob: async (sha256: string) => {
        if (this.offline) throw new Error("Network unreachable");
        const b = this.blobs.get(sha256);
        if (!b) throw new Error(`Missing blob ${sha256}`);
        return b.slice(0);
      },
      commitMutation: async (payload): Promise<CommitResult> => {
        this.onUploadStart?.(payload.path);
        if (this.offline) throw new Error("Network unreachable");

        const byId = payload.fileId ? this.files.get(payload.fileId) : undefined;
        const byPath = Array.from(this.files.values()).find(
          (f) => f.path === payload.path && f.deletedAt === null,
        );

        if (payload.op === "upsert") {
          if (payload.expectedRevision === 0) {
            if (byPath) {
              if (byPath.contentHash === payload.contentHash) {
                return { status: 200, ok: true, convergent: true, file: byPath };
              }
              return { status: 409, ok: false, error: "conflict", serverRecord: byPath };
            }
            this.seq += 1;
            const fileId = `fil_${this.nextId++}`;
            const rec: RemoteChangeRecord = {
              fileId,
              vaultId: "vlt_reg",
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

function makeState(): SyncStateSnapshot {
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

describe("Synora mandatory sync regression suite", () => {
  it("handles create, same-size/same-mtime modify, rename, delete, fresh device pull, and accurate counts", async () => {
    const server = new ControlledServer();
    const vaultA = new DiskLikeVault();
    const vaultB = new DiskLikeVault();
    const diagA = new DiagnosticLogger();

    const engineA = new VaultSyncEngine({
      vault: vaultA,
      transport: server.transportFor("dev_a"),
      state: makeState(),
      deviceName: "Laptop",
      diagnostics: diagA,
      onPersistState: async () => {},
    });
    const engineB = new VaultSyncEngine({
      vault: vaultB,
      transport: server.transportFor("dev_b"),
      state: makeState(),
      deviceName: "Android",
      onPersistState: async () => {},
    });

    // 1. Create a new note (0 bytes first, then populated).
    vaultA.setText("test page.md", "");
    const createEmpty = await engineA.syncNow();
    assert.equal(createEmpty.uploaded, 1);
    assert.equal(createEmpty.downloaded, 0);

    // Populate with fixed mtime to verify hash-based detection even if mtime/size match later.
    vaultA.setText("test page.md", "AAAA", 1733350010000);
    const firstWrite = await engineA.syncNow();
    assert.equal(firstWrite.uploaded, 1);

    // 2. Modify with IDENTICAL size (4 bytes) and IDENTICAL mtimeMs -> must still detect via hash!
    vaultA.setText("test page.md", "BBBB", 1733350010000);
    const sameStatEdit = await engineA.syncNow();
    assert.equal(sameStatEdit.uploaded, 1);

    // Already up to date check.
    const upToDate = await engineA.syncNow();
    assert.equal(upToDate.uploaded, 0);
    assert.equal(upToDate.downloaded, 0);
    assert.equal(upToDate.conflicts, 0);
    assert.equal(upToDate.phase, "up_to_date");

    // 5. Connect a fresh device and download existing notes.
    const freshPull = await engineB.syncNow();
    assert.equal(freshPull.downloaded, 1);
    assert.equal(freshPull.uploaded, 0);
    assert.equal(vaultB.getText("test page.md"), "BBBB");

    // 4. Rename on Device B and verify both devices agree.
    const trackedB = engineB.state.syncedFiles["test page.md"];
    await vaultB.deleteFile("test page.md");
    vaultB.setText("renamed page.md", "BBBB");
    engineB.state.pendingQueue = enqueueRenameOp(engineB.state.pendingQueue, {
      oldPath: "test page.md",
      newPath: "renamed page.md",
      trackedOld: trackedB,
    });
    const renamePush = await engineB.syncNow();
    assert.equal(renamePush.uploaded, 1);

    const renamePull = await engineA.syncNow();
    assert.equal(renamePull.downloaded, 1);
    assert.equal(vaultA.getText("test page.md"), null);
    assert.equal(vaultA.getText("renamed page.md"), "BBBB");

    // 3. Delete on Device A and verify deletion propagates cleanly.
    await vaultA.deleteFile("renamed page.md");
    engineA.state.pendingQueue = enqueueDeleteOp(engineA.state.pendingQueue, {
      path: "renamed page.md",
      tracked: engineA.state.syncedFiles["renamed page.md"],
    });
    const delPush = await engineA.syncNow();
    assert.equal(delPush.uploaded, 1);

    const delPull = await engineB.syncNow();
    assert.equal(delPull.downloaded, 1);
    assert.equal(vaultB.getText("renamed page.md"), null);
    assert.ok(diagA.getEntries().length > 0);
  });

  it("retries failed uploads cleanly, deduplicates duplicate events, and preserves concurrent in-flight edits", async () => {
    const server = new ControlledServer();
    const vault = new DiskLikeVault();
    const state = makeState();

    const engine = new VaultSyncEngine({
      vault,
      transport: server.transportFor("dev_a"),
      state,
      deviceName: "Mac",
      onPersistState: async () => {},
    });

    vault.setText("Note.md", "First version");
    const hash1 = await sha256HexBrowser(new TextEncoder().encode("First version"));

    // 9. Duplicate queue insertions with identical hash do not duplicate queue items or server files.
    state.pendingQueue = enqueueUpsertOp(state.pendingQueue, { path: "Note.md", contentHash: hash1 });
    state.pendingQueue = enqueueUpsertOp(state.pendingQueue, { path: "Note.md", contentHash: hash1 });
    assert.equal(state.pendingQueue.length, 1);

    // Simulate upload failure while commit runs (pull succeeds or queue fails).
    // First pull succeeds, then offline triggers during push:
    let failNextCommit = true;
    const baseTransport = server.transportFor("dev_a");
    const flakyEngine = new VaultSyncEngine({
      vault,
      transport: {
        ...baseTransport,
        commitMutation: async (payload) => {
          if (failNextCommit) {
            failNextCommit = false;
            throw new Error("Simulated transient 502");
          }
          return baseTransport.commitMutation(payload);
        },
      },
      state,
      deviceName: "Mac",
      onPersistState: async () => {},
    });

    const failedRun = await flakyEngine.syncNow();
    assert.equal(failedRun.errors, 1);
    assert.equal(failedRun.phase, "failed");
    assert.equal(state.pendingQueue.length, 1);
    assert.equal(state.pendingQueue[0].retryCount, 1);
    assert.equal(state.pendingQueue[0].status, "failed");
    assert.match(state.pendingQueue[0].lastError!, /502/);

    // Next sync retries and succeeds.
    const recoveredRun = await flakyEngine.syncNow();
    assert.equal(recoveredRun.errors, 0);
    assert.equal(recoveredRun.uploaded, 1);
    assert.equal(state.pendingQueue.length, 0);

    // Concurrent edit while an upload commit is in flight must NOT be lost!
    vault.setText("Note.md", "Second version");
    state.pendingQueue = enqueueUpsertOp(state.pendingQueue, {
      path: "Note.md",
      tracked: state.syncedFiles["Note.md"],
    });

    let injectedConcurrentEdit = false;
    server.onUploadStart = (p) => {
      if (p === "Note.md" && !injectedConcurrentEdit) {
        injectedConcurrentEdit = true;
        vault.setText("Note.md", "Third version typed mid-upload");
        state.pendingQueue = enqueueUpsertOp(state.pendingQueue, {
          path: "Note.md",
          tracked: state.syncedFiles["Note.md"],
        });
      }
    };

    const concurrentRun = await engine.syncNow();
    assert.equal(concurrentRun.conflicts, 0);
    assert.equal(concurrentRun.uploaded, 2);
    assert.equal(state.pendingQueue.length, 0);

    const latestRecord = Array.from(server.files.values())[0];
    const latestBlob = server.blobs.get(latestRecord.contentHash!)!;
    assert.equal(new TextDecoder().decode(latestBlob), "Third version typed mid-upload");
  });
});
