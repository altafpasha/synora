export interface LocalSyncRecord {
  fileId: string;
  path: string;
  revision: number;
  contentHash: string;
  size: number;
  mtimeMs: number;
}

export type PendingOpStatus = "pending" | "processing" | "failed";

export interface PendingSyncOp {
  id: string;
  op: "upsert" | "delete";
  path: string;
  oldPath?: string;
  fileId?: string;
  contentHash?: string;
  expectedRevision: number;
  retryCount: number;
  status: PendingOpStatus;
  lastError: string | null;
  queuedAt: string;
}

export type SyncPhase =
  | "connected"
  | "scanning"
  | "uploading"
  | "downloading"
  | "up_to_date"
  | "offline"
  | "failed"
  | "conflict";

export interface RemoteChangeRecord {
  fileId: string;
  vaultId: string;
  path: string;
  revision: number;
  seq: number;
  contentHash: string | null;
  size: number;
  mtimeMs: number;
  encryptedMeta?: string | null;
  deletedAt: string | null;
  updatedAt: string;
  updatedByDeviceId: string;
}

export interface DecryptedFileMeta {
  path: string;
  size: number;
  mtimeMs: number;
  plaintextHash: string;
}

export interface VaultCryptoAdapter {
  blindPath(plainPath: string): Promise<string>;
  encryptBytes(plainBytes: ArrayBuffer): Promise<ArrayBuffer>;
  decryptBytes(cipherBytes: ArrayBuffer): Promise<ArrayBuffer>;
  encryptMeta(meta: DecryptedFileMeta): Promise<string>;
  decryptMeta(encryptedMeta: string): Promise<DecryptedFileMeta>;
}

export interface ChangesResponse {
  vaultId: string;
  since: number;
  latestSeq: number;
  hasMore: boolean;
  changes: RemoteChangeRecord[];
}

export interface CommitResult {
  status: number;
  ok: boolean;
  convergent?: boolean;
  file?: RemoteChangeRecord;
  serverRecord?: RemoteChangeRecord | null;
  error?: string;
  message?: string;
}

export interface SyncStateSnapshot {
  lastSeq: number;
  syncedFiles: Record<string, LocalSyncRecord>;
  pendingQueue: PendingSyncOp[];
  excludePatterns: string[];
  lastSyncAt: string | null;
  lastConflictCount: number;
  lastSyncError?: string | null;
}

export interface VaultFileStat {
  path: string;
  size: number;
  mtimeMs: number;
}

export interface VaultAdapter {
  listFiles(): Promise<VaultFileStat[]>;
  exists(path: string): Promise<boolean>;
  readFile(path: string): Promise<{ bytes: ArrayBuffer; size: number; mtimeMs: number } | null>;
  writeFile(path: string, bytes: ArrayBuffer): Promise<{ size: number; mtimeMs: number }>;
  deleteFile(path: string): Promise<void>;
}

export interface SyncTransport {
  getChanges(sinceSeq: number, limit?: number): Promise<ChangesResponse>;
  uploadBlob(sha256: string, bytes: ArrayBuffer): Promise<void>;
  downloadBlob(sha256: string): Promise<ArrayBuffer>;
  commitMutation(payload: {
    op: "upsert" | "delete";
    fileId?: string;
    path: string;
    expectedRevision: number;
    contentHash?: string;
    size?: number;
    mtimeMs?: number;
    encryptedMeta?: string | null;
  }): Promise<CommitResult>;
}
