import {
  createConflictCopyPath,
  isPathExcluded,
  sha256HexBrowser,
} from "./filters.ts";
import { enqueueDeleteOp, enqueueUpsertOp } from "./queue.ts";
import type {
  LocalSyncRecord,
  PendingSyncOp,
  RemoteChangeRecord,
  SyncStateSnapshot,
  SyncTransport,
  VaultAdapter,
  VaultCryptoAdapter,
} from "./types";

export interface SyncRunSummary {
  pulled: number;
  pushed: number;
  conflicts: number;
  errors: number;
}

export interface VaultSyncEngineOptions {
  vault: VaultAdapter;
  transport: SyncTransport;
  state: SyncStateSnapshot;
  deviceName: string;
  cryptoProvider?: VaultCryptoAdapter | null;
  onPersistState: (state: SyncStateSnapshot) => Promise<void>;
  onRemoteWriteStart?: (path: string) => void;
  onRemoteWriteEnd?: (path: string) => void;
  onNotice?: (message: string) => void;
  now?: () => Date;
}

/**
 * Bidirectional incremental vault sync engine with offline queue,
 * remote-write loop prevention, optional end-to-end encryption, and non-destructive conflict copies.
 */
export class VaultSyncEngine {
  private readonly vault: VaultAdapter;
  private readonly transport: SyncTransport;
  readonly state: SyncStateSnapshot;
  private readonly deviceName: string;
  private readonly cryptoProvider: VaultCryptoAdapter | null;
  private readonly onPersistState: (state: SyncStateSnapshot) => Promise<void>;
  private readonly onRemoteWriteStart?: (path: string) => void;
  private readonly onRemoteWriteEnd?: (path: string) => void;
  private readonly onNotice?: (message: string) => void;
  private readonly now: () => Date;

  private activeSync: Promise<SyncRunSummary> | null = null;
  private rerunRequested = false;

  constructor(options: VaultSyncEngineOptions) {
    this.vault = options.vault;
    this.transport = options.transport;
    this.state = options.state;
    this.deviceName = options.deviceName;
    this.cryptoProvider = options.cryptoProvider ?? null;
    this.onPersistState = options.onPersistState;
    this.onRemoteWriteStart = options.onRemoteWriteStart;
    this.onRemoteWriteEnd = options.onRemoteWriteEnd;
    this.onNotice = options.onNotice;
    this.now = options.now ?? (() => new Date());
  }

  async syncNow(): Promise<SyncRunSummary> {
    if (this.activeSync) {
      this.rerunRequested = true;
      return this.activeSync;
    }

    const execute = async (): Promise<SyncRunSummary> => {
      const totals: SyncRunSummary = { pulled: 0, pushed: 0, conflicts: 0, errors: 0 };
      do {
        this.rerunRequested = false;
        const pass = await this.runSinglePass();
        totals.pulled += pass.pulled;
        totals.pushed += pass.pushed;
        totals.conflicts += pass.conflicts;
        totals.errors += pass.errors;
      } while (this.rerunRequested);
      return totals;
    };

    this.activeSync = execute().finally(() => {
      this.activeSync = null;
    });
    return this.activeSync;
  }

  private async runSinglePass(): Promise<SyncRunSummary> {
    const summary: SyncRunSummary = { pulled: 0, pushed: 0, conflicts: 0, errors: 0 };

    await this.reconcileLocalFiles();

    const pullResult = await this.pullRemoteChanges();
    summary.pulled += pullResult.pulled;
    summary.conflicts += pullResult.conflicts;

    const pushResult = await this.flushPendingQueue();
    summary.pushed += pushResult.pushed;
    summary.conflicts += pushResult.conflicts;
    summary.errors += pushResult.errors;

    this.state.lastSyncAt = this.now().toISOString();
    this.state.lastConflictCount = summary.conflicts;
    await this.onPersistState(this.state);

    if (summary.conflicts > 0) {
      this.onNotice?.(
        `Synora saved ${summary.conflicts} conflict ${summary.conflicts === 1 ? "copy" : "copies"} so no notes were overwritten.`,
      );
    }

    return summary;
  }

  /**
   * Detect files created, modified, or deleted while Obsidian was offline or closed.
   */
  async reconcileLocalFiles(): Promise<void> {
    const diskFiles = await this.vault.listFiles();
    const diskByPath = new Map(diskFiles.map((f) => [f.path, f]));
    const queuedPaths = new Set(this.state.pendingQueue.map((op) => op.path));
    const queuedOldPaths = new Set(
      this.state.pendingQueue.map((op) => op.oldPath).filter((p): p is string => Boolean(p)),
    );

    let changed = false;

    for (const file of diskFiles) {
      if (isPathExcluded(file.path, this.state.excludePatterns)) continue;
      if (queuedPaths.has(file.path)) continue;

      const tracked = this.state.syncedFiles[file.path];
      if (!tracked) {
        this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
          path: file.path,
          nowIso: this.now().toISOString(),
        });
        changed = true;
        continue;
      }

      if (file.size !== tracked.size || Math.trunc(file.mtimeMs) !== Math.trunc(tracked.mtimeMs)) {
        const read = await this.vault.readFile(file.path);
        if (!read) continue;
        const hash = await sha256HexBrowser(read.bytes);
        if (hash !== tracked.contentHash) {
          this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
            path: file.path,
            tracked,
            nowIso: this.now().toISOString(),
          });
          changed = true;
        } else {
          tracked.size = read.size;
          tracked.mtimeMs = read.mtimeMs;
          changed = true;
        }
      }
    }

    for (const [trackedPath, tracked] of Object.entries(this.state.syncedFiles)) {
      if (isPathExcluded(trackedPath, this.state.excludePatterns)) continue;
      if (diskByPath.has(trackedPath)) continue;
      if (queuedPaths.has(trackedPath) || queuedOldPaths.has(trackedPath)) continue;

      this.state.pendingQueue = enqueueDeleteOp(this.state.pendingQueue, {
        path: trackedPath,
        tracked,
        nowIso: this.now().toISOString(),
      });
      changed = true;
    }

    if (changed) {
      await this.onPersistState(this.state);
    }
  }

  private async pullRemoteChanges(): Promise<{ pulled: number; conflicts: number }> {
    let pulled = 0;
    let conflicts = 0;

    while (true) {
      const response = await this.transport.getChanges(this.state.lastSeq, 200);
      for (const change of response.changes) {
        const outcome = await this.applyRemoteChange(change);
        if (outcome.applied) pulled += 1;
        if (outcome.conflict) conflicts += 1;
        this.state.lastSeq = Math.max(this.state.lastSeq, change.seq);
      }

      if (response.latestSeq > this.state.lastSeq && !response.hasMore) {
        this.state.lastSeq = response.latestSeq;
      }

      await this.onPersistState(this.state);
      if (!response.hasMore) break;
    }

    return { pulled, conflicts };
  }

  private findTrackedByFileId(fileId: string): LocalSyncRecord | null {
    for (const rec of Object.values(this.state.syncedFiles)) {
      if (rec.fileId === fileId) return rec;
    }
    return null;
  }

  private async saveConflictCopy(originalPath: string, localBytes: ArrayBuffer): Promise<string> {
    const existing = new Set((await this.vault.listFiles()).map((f) => f.path));
    const conflictPath = createConflictCopyPath(originalPath, this.deviceName, this.now(), existing);
    await this.writeRemoteSafe(conflictPath, localBytes);
    this.state.pendingQueue = enqueueUpsertOp(this.state.pendingQueue, {
      path: conflictPath,
      nowIso: this.now().toISOString(),
    });
    return conflictPath;
  }

  private async writeRemoteSafe(filePath: string, bytes: ArrayBuffer): Promise<{ size: number; mtimeMs: number }> {
    this.onRemoteWriteStart?.(filePath);
    try {
      return await this.vault.writeFile(filePath, bytes);
    } finally {
      this.onRemoteWriteEnd?.(filePath);
    }
  }

  private async deleteRemoteSafe(filePath: string): Promise<void> {
    this.onRemoteWriteStart?.(filePath);
    try {
      await this.vault.deleteFile(filePath);
    } finally {
      this.onRemoteWriteEnd?.(filePath);
    }
  }

  private async decodeRemoteChange(
    change: RemoteChangeRecord,
  ): Promise<{ plainPath: string; targetHash: string } | null> {
    if (this.cryptoProvider) {
      if (!change.encryptedMeta) {
        throw new Error("Encrypted vault received unencrypted file metadata.");
      }
      const meta = await this.cryptoProvider.decryptMeta(change.encryptedMeta);
      return { plainPath: meta.path, targetHash: meta.plaintextHash };
    }
    if (!change.contentHash) return null;
    return { plainPath: change.path, targetHash: change.contentHash };
  }

  private async downloadRemotePlainBytes(change: RemoteChangeRecord): Promise<ArrayBuffer> {
    if (!change.contentHash) {
      throw new Error("Remote file change has no contentHash.");
    }
    const raw = await this.transport.downloadBlob(change.contentHash);
    if (this.cryptoProvider) {
      return this.cryptoProvider.decryptBytes(raw);
    }
    return raw;
  }

  private async applyRemoteChange(
    change: RemoteChangeRecord,
  ): Promise<{ applied: boolean; conflict: boolean }> {
    const trackedById = this.findTrackedByFileId(change.fileId);

    // Remote deletion tombstone.
    if (change.deletedAt !== null) {
      const targetPath = trackedById?.path ?? (this.cryptoProvider ? null : change.path);
      if (!targetPath || isPathExcluded(targetPath, this.state.excludePatterns)) {
        return { applied: false, conflict: false };
      }
      const tracked = trackedById ?? this.state.syncedFiles[targetPath];
      if (tracked && tracked.fileId === change.fileId && change.revision <= tracked.revision) {
        return { applied: false, conflict: false };
      }

      const local = await this.vault.readFile(targetPath);
      if (local) {
        const localHash = await sha256HexBrowser(local.bytes);
        if (tracked && localHash === tracked.contentHash) {
          await this.deleteRemoteSafe(targetPath);
          delete this.state.syncedFiles[targetPath];
          this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
          return { applied: true, conflict: false };
        }
        await this.saveConflictCopy(targetPath, local.bytes);
        await this.deleteRemoteSafe(targetPath);
        delete this.state.syncedFiles[targetPath];
        this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
        return { applied: true, conflict: true };
      }

      if (tracked) {
        delete this.state.syncedFiles[tracked.path];
      }
      this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== targetPath);
      return { applied: false, conflict: false };
    }

    const decoded = await this.decodeRemoteChange(change);
    if (!decoded) return { applied: false, conflict: false };
    const { plainPath, targetHash } = decoded;

    if (isPathExcluded(plainPath, this.state.excludePatterns)) {
      return { applied: false, conflict: false };
    }

    const trackedAtPath = this.state.syncedFiles[plainPath];
    const alreadyKnown = trackedById ?? trackedAtPath;
    if (alreadyKnown && alreadyKnown.fileId === change.fileId && change.revision <= alreadyKnown.revision) {
      return { applied: false, conflict: false };
    }

    let hadConflict = false;
    if (trackedById && trackedById.path !== plainPath) {
      const oldLocal = await this.vault.readFile(trackedById.path);
      if (oldLocal) {
        const oldHash = await sha256HexBrowser(oldLocal.bytes);
        if (oldHash !== trackedById.contentHash) {
          await this.saveConflictCopy(trackedById.path, oldLocal.bytes);
          hadConflict = true;
        }
        await this.deleteRemoteSafe(trackedById.path);
      }
      delete this.state.syncedFiles[trackedById.path];
      this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== trackedById.path);
    }

    const existingLocal = await this.vault.readFile(plainPath);
    if (existingLocal) {
      const localHash = await sha256HexBrowser(existingLocal.bytes);
      if (localHash === targetHash) {
        this.state.syncedFiles[plainPath] = {
          fileId: change.fileId,
          path: plainPath,
          revision: change.revision,
          contentHash: targetHash,
          size: existingLocal.size,
          mtimeMs: existingLocal.mtimeMs,
        };
        this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== plainPath);
        return { applied: false, conflict: hadConflict };
      }

      const baseline = trackedAtPath ?? trackedById;
      const isCleanLocal = baseline && localHash === baseline.contentHash;
      if (!isCleanLocal) {
        await this.saveConflictCopy(plainPath, existingLocal.bytes);
        hadConflict = true;
      }
    }

    const remotePlainBytes = await this.downloadRemotePlainBytes(change);
    const actualPlainHash = await sha256HexBrowser(remotePlainBytes);
    if (actualPlainHash !== targetHash) {
      throw new Error(`Decrypted content integrity check failed for ${plainPath}.`);
    }
    const stat = await this.writeRemoteSafe(plainPath, remotePlainBytes);
    this.state.syncedFiles[plainPath] = {
      fileId: change.fileId,
      path: plainPath,
      revision: change.revision,
      contentHash: targetHash,
      size: stat.size,
      mtimeMs: stat.mtimeMs,
    };
    this.state.pendingQueue = this.state.pendingQueue.filter((op) => op.path !== plainPath);
    return { applied: true, conflict: hadConflict };
  }

  private async flushPendingQueue(): Promise<{ pushed: number; conflicts: number; errors: number }> {
    let pushed = 0;
    let conflicts = 0;
    let errors = 0;

    let index = 0;
    while (index < this.state.pendingQueue.length) {
      const op: PendingSyncOp = this.state.pendingQueue[index];
      if (isPathExcluded(op.path, this.state.excludePatterns)) {
        this.state.pendingQueue.splice(index, 1);
        continue;
      }

      if (op.op === "upsert") {
        const local = await this.vault.readFile(op.path);
        if (!local) {
          this.state.pendingQueue.splice(index, 1);
          continue;
        }

        const plainHash = await sha256HexBrowser(local.bytes);
        let uploadBytes = local.bytes;
        let uploadHash = plainHash;
        let commitPath = op.path;
        let encryptedMeta: string | null = null;

        if (this.cryptoProvider) {
          uploadBytes = await this.cryptoProvider.encryptBytes(local.bytes);
          uploadHash = await sha256HexBrowser(uploadBytes);
          commitPath = await this.cryptoProvider.blindPath(op.path);
          encryptedMeta = await this.cryptoProvider.encryptMeta({
            path: op.path,
            size: local.size,
            mtimeMs: local.mtimeMs,
            plaintextHash: plainHash,
          });
        }

        await this.transport.uploadBlob(uploadHash, uploadBytes);
        const commit = await this.transport.commitMutation({
          op: "upsert",
          fileId: op.fileId,
          path: commitPath,
          expectedRevision: op.expectedRevision,
          contentHash: uploadHash,
          size: uploadBytes.byteLength,
          mtimeMs: local.mtimeMs,
          encryptedMeta,
        });

        if (commit.ok && commit.file) {
          if (op.oldPath && op.oldPath !== op.path) {
            delete this.state.syncedFiles[op.oldPath];
          }
          this.state.syncedFiles[op.path] = {
            fileId: commit.file.fileId,
            path: op.path,
            revision: commit.file.revision,
            contentHash: plainHash,
            size: local.size,
            mtimeMs: local.mtimeMs,
          };
          this.state.pendingQueue.splice(index, 1);
          pushed += 1;
          continue;
        }

        if (commit.status === 409) {
          conflicts += 1;
          await this.resolvePushConflict(op, local.bytes, commit.serverRecord ?? null);
          this.state.pendingQueue.splice(index, 1);
          continue;
        }

        errors += 1;
        index += 1;
        continue;
      }

      const deletePath = this.cryptoProvider
        ? await this.cryptoProvider.blindPath(op.path)
        : op.path;

      const commit = await this.transport.commitMutation({
        op: "delete",
        fileId: op.fileId,
        path: deletePath,
        expectedRevision: op.expectedRevision,
      });

      if (commit.ok || commit.status === 404) {
        delete this.state.syncedFiles[op.path];
        this.state.pendingQueue.splice(index, 1);
        pushed += 1;
        continue;
      }

      if (commit.status === 409) {
        conflicts += 1;
        this.state.pendingQueue.splice(index, 1);
        if (commit.serverRecord && !commit.serverRecord.deletedAt && commit.serverRecord.contentHash) {
          const decoded = await this.decodeRemoteChange(commit.serverRecord);
          if (decoded) {
            const remotePlainBytes = await this.downloadRemotePlainBytes(commit.serverRecord);
            const stat = await this.writeRemoteSafe(decoded.plainPath, remotePlainBytes);
            this.state.syncedFiles[decoded.plainPath] = {
              fileId: commit.serverRecord.fileId,
              path: decoded.plainPath,
              revision: commit.serverRecord.revision,
              contentHash: decoded.targetHash,
              size: stat.size,
              mtimeMs: stat.mtimeMs,
            };
          }
        }
        continue;
      }

      errors += 1;
      index += 1;
    }

    return { pushed, conflicts, errors };
  }

  private async resolvePushConflict(
    op: PendingSyncOp,
    localBytes: ArrayBuffer,
    serverRecord: RemoteChangeRecord | null,
  ): Promise<void> {
    await this.saveConflictCopy(op.path, localBytes);
    if (serverRecord && !serverRecord.deletedAt && serverRecord.contentHash) {
      const decoded = await this.decodeRemoteChange(serverRecord);
      if (decoded) {
        const remotePlainBytes = await this.downloadRemotePlainBytes(serverRecord);
        const stat = await this.writeRemoteSafe(decoded.plainPath, remotePlainBytes);
        this.state.syncedFiles[decoded.plainPath] = {
          fileId: serverRecord.fileId,
          path: decoded.plainPath,
          revision: serverRecord.revision,
          contentHash: decoded.targetHash,
          size: stat.size,
          mtimeMs: stat.mtimeMs,
        };
        if (op.oldPath && op.oldPath !== decoded.plainPath) {
          delete this.state.syncedFiles[op.oldPath];
        }
        return;
      }
    }

    await this.deleteRemoteSafe(op.path);
    delete this.state.syncedFiles[op.path];
  }
}
