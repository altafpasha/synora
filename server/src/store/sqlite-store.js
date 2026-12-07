import fs from "node:fs/promises";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const PRUNE_USED_AFTER_MS = 24 * 60 * 60 * 1000;

/**
 * SQLite-backed store for Synora Lite Mode using Node.js built-in node:sqlite.
 * Metadata lives in SQLite; content-addressed file blobs live in <dataDir>/blobs/<vaultId>/<hash>.
 */
export class SqliteStore {
  /**
   * @param {{ dataDir: string, dbFileName?: string, now?: () => number }} options
   */
  constructor(options) {
    this.dataDir = options.dataDir;
    this.dbPath = path.join(this.dataDir, options.dbFileName ?? "synora.db");
    this.blobsDir = path.join(this.dataDir, "blobs");
    this.now = options.now ?? (() => Date.now());
    /** @type {DatabaseSync | null} */
    this.db = null;
    this.lockTail = Promise.resolve();
  }

  async init() {
    await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    await fs.mkdir(this.blobsDir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS vaults (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        e2ee_json TEXT
      );

      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        platform TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        revoked_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_devices_vault_id ON devices(vault_id);
      CREATE INDEX IF NOT EXISTS idx_devices_token_hash ON devices(token_hash);

      CREATE TABLE IF NOT EXISTS pairings (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        created_by_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT,
        used_by_device_id TEXT,
        revoked_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_pairings_code_hash ON pairings(code_hash);
      CREATE INDEX IF NOT EXISTS idx_pairings_creator ON pairings(created_by_device_id);

      CREATE TABLE IF NOT EXISTS vault_cursors (
        vault_id TEXT PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
        last_seq INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS files (
        file_id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        path TEXT NOT NULL,
        revision INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        content_hash TEXT,
        size INTEGER NOT NULL DEFAULT 0,
        mtime_ms INTEGER NOT NULL DEFAULT 0,
        encrypted_meta TEXT,
        deleted_at TEXT,
        updated_at TEXT NOT NULL,
        updated_by_device_id TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_files_vault_seq ON files(vault_id, seq);
      CREATE INDEX IF NOT EXISTS idx_files_vault_path ON files(vault_id, path);

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        actor_device_id TEXT,
        target_id TEXT,
        detail TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_vault_created ON audit_events(vault_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS key_envelopes (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        recipient_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        sender_device_id TEXT NOT NULL,
        suite TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        kem_ciphertext TEXT NOT NULL,
        x25519_ephemeral_pub TEXT NOT NULL,
        wrapped_key TEXT NOT NULL,
        sender_fingerprint TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_key_envelopes_recipient ON key_envelopes(vault_id, recipient_device_id, epoch DESC);

      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    this.applyMigrations();

    try {
      await fs.chmod(this.dbPath, 0o600);
    } catch {
      // Ignore chmod failures on filesystems that do not support POSIX modes.
    }
  }

  /** @private */
  applyMigrations() {
    const db = this.requireDb();
    const recordMigration = db.prepare(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
    );
    const nowIso = new Date(this.now()).toISOString();

    recordMigration.run(1, "initial_core_schema", nowIso);

    // Ensure existing pre-M7/pre-PQC databases gain new nullable columns cleanly without touching rows.
    this.ensureColumn("vaults", "e2ee_json", "TEXT");
    this.ensureColumn("files", "encrypted_meta", "TEXT");
    this.ensureColumn("devices", "public_keys_json", "TEXT");
    this.ensureColumn("devices", "key_verified_at", "TEXT");
    recordMigration.run(2, "e2ee_pqc_columns_and_envelopes", nowIso);

    db.exec(`
      CREATE INDEX IF NOT EXISTS idx_pairings_vault_expires ON pairings(vault_id, expires_at);
    `);
    recordMigration.run(3, "pairing_validation_and_recovery_indexes", nowIso);
  }

  async getSchemaVersion() {
    const row = this.requireDb()
      .prepare(`SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations`)
      .get();
    return Number(row?.version ?? 0);
  }

  /** @private */
  ensureColumn(table, column, sqlType) {
    const db = this.requireDb();
    const cols = db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === column)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${sqlType}`);
    }
  }

  /**
   * @template T
   * @param {() => Promise<T> | T} fn
   * @returns {Promise<T>}
   */
  withLock(fn) {
    const next = this.lockTail.then(() => fn());
    this.lockTail = next.catch(() => undefined);
    return next;
  }

  async ping() {
    this.requireDb().prepare("SELECT 1").get();
  }

  async close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  /** @private */
  requireDb() {
    if (!this.db) {
      throw new Error("SqliteStore has not been initialized.");
    }
    return this.db;
  }

  /** @private */
  blobPath(vaultId, sha256) {
    return path.join(this.blobsDir, vaultId, sha256);
  }

  /** @private */
  mapVault(row) {
    if (!row) return null;
    let e2ee = null;
    if (typeof row.e2ee_json === "string" && row.e2ee_json) {
      try {
        e2ee = JSON.parse(row.e2ee_json);
      } catch {
        e2ee = null;
      }
    }
    return {
      id: row.id,
      name: row.name,
      createdAt: row.created_at,
      e2ee,
    };
  }

  /** @private */
  mapDevice(row) {
    if (!row) return null;
    let publicKeys = null;
    if (typeof row.public_keys_json === "string" && row.public_keys_json) {
      try {
        publicKeys = JSON.parse(row.public_keys_json);
      } catch {
        publicKeys = null;
      }
    }
    return {
      id: row.id,
      vaultId: row.vault_id,
      name: row.name,
      platform: row.platform,
      tokenHash: row.token_hash,
      createdAt: row.created_at,
      lastSeenAt: row.last_seen_at,
      revokedAt: row.revoked_at ?? null,
      publicKeys,
      keyVerifiedAt: row.key_verified_at ?? null,
    };
  }

  /** @private */
  mapKeyEnvelope(row) {
    if (!row) return null;
    return {
      id: row.id,
      vaultId: row.vault_id,
      recipientDeviceId: row.recipient_device_id,
      senderDeviceId: row.sender_device_id,
      suite: row.suite,
      epoch: row.epoch,
      kemCiphertextB64: row.kem_ciphertext,
      x25519EphemeralPubB64: row.x25519_ephemeral_pub,
      wrappedKeyB64: row.wrapped_key,
      senderFingerprint: row.sender_fingerprint,
      createdAt: row.created_at,
    };
  }

  /** @private */
  mapPairing(row) {
    if (!row) return null;
    return {
      id: row.id,
      vaultId: row.vault_id,
      createdByDeviceId: row.created_by_device_id,
      codeHash: row.code_hash,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      usedAt: row.used_at ?? null,
      usedByDeviceId: row.used_by_device_id ?? null,
      revokedAt: row.revoked_at ?? null,
    };
  }

  /** @private */
  mapFile(row) {
    if (!row) return null;
    return {
      fileId: row.file_id,
      vaultId: row.vault_id,
      path: row.path,
      revision: row.revision,
      seq: row.seq,
      contentHash: row.content_hash ?? null,
      size: row.size,
      mtimeMs: row.mtime_ms,
      encryptedMeta: row.encrypted_meta ?? null,
      deletedAt: row.deleted_at ?? null,
      updatedAt: row.updated_at,
      updatedByDeviceId: row.updated_by_device_id,
    };
  }

  /** @private */
  mapAudit(row) {
    if (!row) return null;
    return {
      id: row.id,
      vaultId: row.vault_id,
      eventType: row.event_type,
      actorDeviceId: row.actor_device_id ?? null,
      targetId: row.target_id ?? null,
      detail: row.detail ?? null,
      createdAt: row.created_at,
    };
  }

  async createVaultWithDevice(vault, device) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        db.prepare("INSERT INTO vaults (id, name, created_at, e2ee_json) VALUES (?, ?, ?, ?)").run(
          vault.id,
          vault.name,
          vault.createdAt,
          vault.e2ee ? JSON.stringify(vault.e2ee) : null,
        );
        db.prepare("INSERT INTO vault_cursors (vault_id, last_seq) VALUES (?, 0)").run(vault.id);
        db.prepare(
          `INSERT INTO devices (
            id, vault_id, name, platform, token_hash, created_at, last_seen_at, revoked_at, public_keys_json, key_verified_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          device.id,
          device.vaultId,
          device.name,
          device.platform,
          device.tokenHash,
          device.createdAt,
          device.lastSeenAt,
          device.revokedAt,
          device.publicKeys ? JSON.stringify(device.publicKeys) : null,
          device.keyVerifiedAt ?? null,
        );
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async setVaultE2ee(vaultId, e2eeConfig) {
    return this.withLock(() => {
      const db = this.requireDb();
      const vault = this.mapVault(db.prepare("SELECT * FROM vaults WHERE id = ?").get(vaultId));
      if (!vault) return { ok: false, reason: "not_found" };
      if (vault.e2ee) return { ok: false, reason: "already_enabled", vault };

      db.prepare("UPDATE vaults SET e2ee_json = ? WHERE id = ?").run(
        JSON.stringify(e2eeConfig),
        vaultId,
      );
      const updated = this.mapVault(db.prepare("SELECT * FROM vaults WHERE id = ?").get(vaultId));
      return { ok: true, vault: updated };
    });
  }

  async updateVaultE2eeConfig(vaultId, e2eeConfig, envelopes = [], verifiedAt = null) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const vault = this.mapVault(db.prepare("SELECT * FROM vaults WHERE id = ?").get(vaultId));
        if (!vault) {
          db.exec("ROLLBACK");
          return { ok: false, reason: "not_found" };
        }
        db.prepare("UPDATE vaults SET e2ee_json = ? WHERE id = ?").run(
          JSON.stringify(e2eeConfig),
          vaultId,
        );
        if (envelopes.length > 0) {
          this.upsertEnvelopesTx(db, vaultId, envelopes, verifiedAt);
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      const updated = this.mapVault(db.prepare("SELECT * FROM vaults WHERE id = ?").get(vaultId));
      return { ok: true, vault: updated };
    });
  }

  async updateDeviceKeys(deviceId, publicKeys) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.prepare("UPDATE devices SET public_keys_json = ? WHERE id = ?").run(
        publicKeys ? JSON.stringify(publicKeys) : null,
        deviceId,
      );
      return this.mapDevice(db.prepare("SELECT * FROM devices WHERE id = ?").get(deviceId));
    });
  }

  async markDeviceKeyVerified(deviceId, verifiedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.prepare("UPDATE devices SET key_verified_at = COALESCE(key_verified_at, ?) WHERE id = ?").run(
        verifiedAt,
        deviceId,
      );
      return this.mapDevice(db.prepare("SELECT * FROM devices WHERE id = ?").get(deviceId));
    });
  }

  /** @private */
  upsertEnvelopesTx(db, vaultId, envelopes, verifiedAtForRecipients) {
    const stmt = db.prepare(
      `INSERT OR REPLACE INTO key_envelopes (
        id, vault_id, recipient_device_id, sender_device_id, suite, epoch, kem_ciphertext, x25519_ephemeral_pub, wrapped_key, sender_fingerprint, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const verifyStmt = db.prepare(
      "UPDATE devices SET key_verified_at = COALESCE(key_verified_at, ?) WHERE id = ? AND vault_id = ? AND revoked_at IS NULL",
    );
    for (const env of envelopes) {
      stmt.run(
        env.id,
        vaultId,
        env.recipientDeviceId,
        env.senderDeviceId,
        env.suite,
        env.epoch,
        env.kemCiphertextB64,
        env.x25519EphemeralPubB64,
        env.wrappedKeyB64,
        env.senderFingerprint,
        env.createdAt,
      );
      if (verifiedAtForRecipients) {
        verifyStmt.run(verifiedAtForRecipients, env.recipientDeviceId, vaultId);
      }
    }
  }

  async saveKeyEnvelopes(vaultId, envelopes, verifiedAtForRecipients = null) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        this.upsertEnvelopesTx(db, vaultId, envelopes, verifiedAtForRecipients);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async listKeyEnvelopesForDevice(vaultId, recipientDeviceId) {
    const rows = this.requireDb()
      .prepare(
        "SELECT * FROM key_envelopes WHERE vault_id = ? AND recipient_device_id = ? ORDER BY epoch DESC, created_at DESC",
      )
      .all(vaultId, recipientDeviceId);
    return rows.map((row) => this.mapKeyEnvelope(row));
  }

  async getVaultById(vaultId) {
    const row = this.requireDb().prepare("SELECT * FROM vaults WHERE id = ?").get(vaultId);
    return this.mapVault(row);
  }

  async listVaults() {
    const rows = this.requireDb().prepare("SELECT * FROM vaults ORDER BY created_at ASC").all();
    return rows.map((row) => this.mapVault(row));
  }

  async getDeviceById(deviceId) {
    const row = this.requireDb().prepare("SELECT * FROM devices WHERE id = ?").get(deviceId);
    return this.mapDevice(row);
  }

  async getDeviceByTokenHash(tokenHash) {
    const row = this.requireDb().prepare("SELECT * FROM devices WHERE token_hash = ?").get(tokenHash);
    return this.mapDevice(row);
  }

  async listDevicesForVault(vaultId) {
    const rows = this.requireDb()
      .prepare("SELECT * FROM devices WHERE vault_id = ? ORDER BY created_at ASC")
      .all(vaultId);
    return rows.map((row) => this.mapDevice(row));
  }

  async updateDeviceLastSeen(deviceId, lastSeenAt) {
    return this.withLock(() => {
      this.requireDb()
        .prepare("UPDATE devices SET last_seen_at = ? WHERE id = ?")
        .run(lastSeenAt, deviceId);
    });
  }

  async revokeDeviceAndPairings(deviceId, revokedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        db.prepare("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").run(
          revokedAt,
          deviceId,
        );
        db.prepare(
          "UPDATE pairings SET revoked_at = ? WHERE created_by_device_id = ? AND used_at IS NULL AND revoked_at IS NULL",
        ).run(revokedAt, deviceId);
        db.prepare("DELETE FROM key_envelopes WHERE recipient_device_id = ?").run(deviceId);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      const row = db.prepare("SELECT * FROM devices WHERE id = ?").get(deviceId);
      return this.mapDevice(row);
    });
  }

  async createPairing(pairing) {
    return this.withLock(() => {
      const db = this.requireDb();
      this.pruneOldPairings(db);
      db.prepare(
        `INSERT INTO pairings (
          id, vault_id, created_by_device_id, code_hash, created_at, expires_at, used_at, used_by_device_id, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        pairing.id,
        pairing.vaultId,
        pairing.createdByDeviceId,
        pairing.codeHash,
        pairing.createdAt,
        pairing.expiresAt,
        pairing.usedAt,
        pairing.usedByDeviceId,
        pairing.revokedAt,
      );
    });
  }

  /** @private */
  checkPairingUnlocked(db, codeHash, nowMs) {
    const pairingRow = db.prepare("SELECT * FROM pairings WHERE code_hash = ?").get(codeHash);
    const pairing = this.mapPairing(pairingRow);
    if (!pairing) {
      return { ok: false, reason: "not_found" };
    }
    if (pairing.usedAt !== null) {
      return { ok: false, reason: "used", vaultId: pairing.vaultId, pairingId: pairing.id };
    }
    const creator = this.mapDevice(
      db.prepare("SELECT * FROM devices WHERE id = ?").get(pairing.createdByDeviceId),
    );
    if (pairing.revokedAt !== null || !creator || creator.revokedAt !== null) {
      return { ok: false, reason: "revoked", vaultId: pairing.vaultId, pairingId: pairing.id };
    }
    if (nowMs >= Date.parse(pairing.expiresAt)) {
      return { ok: false, reason: "expired", vaultId: pairing.vaultId, pairingId: pairing.id };
    }
    const vault = this.mapVault(
      db.prepare("SELECT * FROM vaults WHERE id = ?").get(pairing.vaultId),
    );
    if (!vault) {
      return { ok: false, reason: "vault_not_found" };
    }
    return { ok: true, pairing, vault };
  }

  async validatePairing({ codeHash, nowMs }) {
    return this.withLock(() => {
      const db = this.requireDb();
      return this.checkPairingUnlocked(db, codeHash, nowMs);
    });
  }

  async redeemPairing({ codeHash, nowMs, createDevice }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const checked = this.checkPairingUnlocked(db, codeHash, nowMs);
        if (!checked.ok) {
          db.exec("ROLLBACK");
          return checked;
        }
        const { pairing, vault } = checked;

        const device = createDevice(vault);
        db.prepare(
          `INSERT INTO devices (
            id, vault_id, name, platform, token_hash, created_at, last_seen_at, revoked_at, public_keys_json, key_verified_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          device.id,
          device.vaultId,
          device.name,
          device.platform,
          device.tokenHash,
          device.createdAt,
          device.lastSeenAt,
          device.revokedAt,
          device.publicKeys ? JSON.stringify(device.publicKeys) : null,
          device.keyVerifiedAt ?? null,
        );
        db.prepare("UPDATE pairings SET used_at = ?, used_by_device_id = ? WHERE id = ?").run(
          device.createdAt,
          device.id,
          pairing.id,
        );

        this.pruneOldPairings(db);
        db.exec("COMMIT");
        return { ok: true, vault, device, pairingId: pairing.id };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async appendAuditEvent(event) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO audit_events (id, vault_id, event_type, actor_device_id, target_id, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          event.id,
          event.vaultId,
          event.eventType,
          event.actorDeviceId ?? null,
          event.targetId ?? null,
          event.detail ?? null,
          event.createdAt,
        );
    });
  }

  async listAuditEvents(vaultId, limit = 50) {
    const rows = this.requireDb()
      .prepare("SELECT * FROM audit_events WHERE vault_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?")
      .all(vaultId, limit);
    return rows.map((row) => this.mapAudit(row));
  }

  async putBlob(vaultId, sha256, buffer) {
    const dir = path.join(this.blobsDir, vaultId);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const target = this.blobPath(vaultId, sha256);
    try {
      await fs.access(target);
      return { created: false };
    } catch {
      const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
      await fs.writeFile(tmp, buffer, { mode: 0o600 });
      await fs.rename(tmp, target);
      return { created: true };
    }
  }

  async hasBlob(vaultId, sha256) {
    try {
      await fs.access(this.blobPath(vaultId, sha256));
      return true;
    } catch {
      return false;
    }
  }

  async getBlob(vaultId, sha256) {
    try {
      return await fs.readFile(this.blobPath(vaultId, sha256));
    } catch (error) {
      if (error && error.code === "ENOENT") return null;
      throw error;
    }
  }

  async listChanges(vaultId, sinceSeq, limit) {
    const db = this.requireDb();
    const cursorRow = db.prepare("SELECT last_seq FROM vault_cursors WHERE vault_id = ?").get(vaultId);
    const latestSeq = cursorRow ? cursorRow.last_seq : 0;

    const rows = db
      .prepare("SELECT * FROM files WHERE vault_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?")
      .all(vaultId, sinceSeq, limit + 1);

    const hasMore = rows.length > limit;
    const sliced = hasMore ? rows.slice(0, limit) : rows;
    return {
      latestSeq,
      hasMore,
      changes: sliced.map((row) => this.mapFile(row)),
    };
  }

  async commitFileMutation(params) {
    const {
      vaultId,
      deviceId,
      op,
      fileId,
      path: targetPath,
      expectedRevision,
      contentHash,
      size,
      mtimeMs,
      encryptedMeta,
      nowIso,
      newFileId,
    } = params;

    if (op === "upsert" && !(await this.hasBlob(vaultId, contentHash))) {
      return { ok: false, reason: "blob_missing" };
    }

    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const cursorRow = db
          .prepare("SELECT last_seq FROM vault_cursors WHERE vault_id = ?")
          .get(vaultId);
        const currentSeq = cursorRow ? cursorRow.last_seq : 0;

        const byId = fileId
          ? this.mapFile(
              db
                .prepare("SELECT * FROM files WHERE file_id = ? AND vault_id = ?")
                .get(fileId, vaultId),
            )
          : null;
        const byPathRows = db
          .prepare("SELECT * FROM files WHERE vault_id = ? AND path = ? ORDER BY seq DESC")
          .all(vaultId, targetPath)
          .map((row) => this.mapFile(row));
        const activeAtPath = byPathRows.find((r) => r.deletedAt === null) ?? null;
        const latestAtPath = byPathRows[0] ?? null;

        const nextSeq = currentSeq + 1;

        if (op === "upsert") {
          if (expectedRevision === 0) {
            if (byId && byId.deletedAt === null) {
              if (byId.contentHash === contentHash && byId.path === targetPath) {
                db.exec("COMMIT");
                return { ok: true, file: byId, convergent: true };
              }
              db.exec("ROLLBACK");
              return { ok: false, reason: "conflict", serverRecord: byId };
            }
            if (activeAtPath) {
              if (activeAtPath.contentHash === contentHash) {
                db.exec("COMMIT");
                return { ok: true, file: activeAtPath, convergent: true };
              }
              db.exec("ROLLBACK");
              return { ok: false, reason: "conflict", serverRecord: activeAtPath };
            }

            const baseRevision = latestAtPath ? latestAtPath.revision : 0;
            const resolvedId = latestAtPath ? latestAtPath.fileId : newFileId;
            const record = {
              fileId: resolvedId,
              vaultId,
              path: targetPath,
              revision: baseRevision + 1,
              seq: nextSeq,
              contentHash,
              size,
              mtimeMs,
              encryptedMeta: encryptedMeta ?? null,
              deletedAt: null,
              updatedAt: nowIso,
              updatedByDeviceId: deviceId,
            };

            db.prepare(
              `INSERT OR REPLACE INTO files (
                file_id, vault_id, path, revision, seq, content_hash, size, mtime_ms, encrypted_meta, deleted_at, updated_at, updated_by_device_id
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
            ).run(
              record.fileId,
              record.vaultId,
              record.path,
              record.revision,
              record.seq,
              record.contentHash,
              record.size,
              record.mtimeMs,
              record.encryptedMeta,
              record.updatedAt,
              record.updatedByDeviceId,
            );
            db.prepare(
              "INSERT OR REPLACE INTO vault_cursors (vault_id, last_seq) VALUES (?, ?)",
            ).run(vaultId, nextSeq);
            db.exec("COMMIT");
            return { ok: true, file: record };
          }

          const target = byId ?? latestAtPath;
          if (!target) {
            db.exec("ROLLBACK");
            return { ok: false, reason: "conflict", serverRecord: null };
          }
          if (target.revision !== expectedRevision) {
            if (
              target.deletedAt === null &&
              target.contentHash === contentHash &&
              target.path === targetPath
            ) {
              db.exec("COMMIT");
              return { ok: true, file: target, convergent: true };
            }
            db.exec("ROLLBACK");
            return { ok: false, reason: "conflict", serverRecord: target };
          }
          if (activeAtPath && activeAtPath.fileId !== target.fileId) {
            db.exec("ROLLBACK");
            return { ok: false, reason: "conflict", serverRecord: activeAtPath };
          }
          for (const stale of byPathRows) {
            if (stale.fileId !== target.fileId && stale.deletedAt !== null) {
              db.prepare("DELETE FROM files WHERE file_id = ?").run(stale.fileId);
            }
          }

          const updated = {
            fileId: target.fileId,
            vaultId,
            path: targetPath,
            revision: target.revision + 1,
            seq: nextSeq,
            contentHash,
            size,
            mtimeMs,
            encryptedMeta: encryptedMeta ?? null,
            deletedAt: null,
            updatedAt: nowIso,
            updatedByDeviceId: deviceId,
          };

          db.prepare(
            `UPDATE files
             SET path = ?, revision = ?, seq = ?, content_hash = ?, size = ?, mtime_ms = ?, encrypted_meta = ?, deleted_at = NULL, updated_at = ?, updated_by_device_id = ?
             WHERE file_id = ?`,
          ).run(
            updated.path,
            updated.revision,
            updated.seq,
            updated.contentHash,
            updated.size,
            updated.mtimeMs,
            updated.encryptedMeta,
            updated.updatedAt,
            updated.updatedByDeviceId,
            updated.fileId,
          );
          db.prepare(
            "INSERT OR REPLACE INTO vault_cursors (vault_id, last_seq) VALUES (?, ?)",
          ).run(vaultId, nextSeq);
          db.exec("COMMIT");
          return { ok: true, file: updated };
        }

        const target = byId ?? latestAtPath;
        if (!target) {
          db.exec("ROLLBACK");
          return { ok: false, reason: "not_found" };
        }
        if (target.deletedAt !== null) {
          db.exec("COMMIT");
          return { ok: true, file: target, convergent: true };
        }
        if (expectedRevision > 0 && target.revision !== expectedRevision) {
          db.exec("ROLLBACK");
          return { ok: false, reason: "conflict", serverRecord: target };
        }

        const tombstone = {
          fileId: target.fileId,
          vaultId,
          path: target.path,
          revision: target.revision + 1,
          seq: nextSeq,
          contentHash: null,
          size: 0,
          mtimeMs: 0,
          encryptedMeta: null,
          deletedAt: nowIso,
          updatedAt: nowIso,
          updatedByDeviceId: deviceId,
        };

        db.prepare(
          `UPDATE files
           SET revision = ?, seq = ?, content_hash = NULL, size = 0, mtime_ms = 0, encrypted_meta = NULL, deleted_at = ?, updated_at = ?, updated_by_device_id = ?
           WHERE file_id = ?`,
        ).run(
          tombstone.revision,
          tombstone.seq,
          tombstone.deletedAt,
          tombstone.updatedAt,
          tombstone.updatedByDeviceId,
          tombstone.fileId,
        );
        db.prepare(
          "INSERT OR REPLACE INTO vault_cursors (vault_id, last_seq) VALUES (?, ?)",
        ).run(vaultId, nextSeq);
        db.exec("COMMIT");
        return { ok: true, file: tombstone };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  /** @private */
  pruneOldPairings(db) {
    const cutoffIso = new Date(this.now() - PRUNE_USED_AFTER_MS).toISOString();
    db.prepare("DELETE FROM pairings WHERE (used_at IS NOT NULL AND used_at < ?) OR expires_at < ?").run(
      cutoffIso,
      cutoffIso,
    );
  }

  async exportSnapshot() {
    const db = this.requireDb();
    const vaults = db.prepare("SELECT * FROM vaults ORDER BY created_at ASC").all().map((r) => this.mapVault(r));
    const devices = db.prepare("SELECT * FROM devices ORDER BY created_at ASC").all().map((r) => this.mapDevice(r));
    const pairings = db.prepare("SELECT * FROM pairings ORDER BY created_at ASC").all().map((r) => this.mapPairing(r));
    const files = db.prepare("SELECT * FROM files ORDER BY seq ASC").all().map((r) => this.mapFile(r));
    const auditEvents = db
      .prepare("SELECT * FROM audit_events ORDER BY created_at ASC, rowid ASC")
      .all()
      .map((r) => this.mapAudit(r));
    const keyEnvelopes = db
      .prepare("SELECT * FROM key_envelopes ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapKeyEnvelope(r));
    const cursors = db
      .prepare("SELECT vault_id, last_seq FROM vault_cursors ORDER BY vault_id ASC")
      .all()
      .map((r) => ({ vaultId: r.vault_id, lastSeq: r.last_seq }));

    const blobs = [];
    for (const vault of vaults) {
      const vaultBlobDir = path.join(this.blobsDir, vault.id);
      let entries = [];
      try {
        entries = await fs.readdir(vaultBlobDir);
      } catch {
        entries = [];
      }
      entries.sort();
      for (const sha256 of entries) {
        if (!/^[a-f0-9]{64}$/.test(sha256)) continue;
        const data = await fs.readFile(path.join(vaultBlobDir, sha256));
        blobs.push({ vaultId: vault.id, sha256, data });
      }
    }

    return { vaults, devices, pairings, files, auditEvents, keyEnvelopes, cursors, blobs };
  }

  async importSnapshot(snapshot) {
    for (const blob of snapshot.blobs ?? []) {
      await this.putBlob(blob.vaultId, blob.sha256, blob.data);
    }

    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const insertVault = db.prepare(
          "INSERT OR REPLACE INTO vaults (id, name, created_at, e2ee_json) VALUES (?, ?, ?, ?)",
        );
        for (const vault of snapshot.vaults) {
          insertVault.run(
            vault.id,
            vault.name,
            vault.createdAt,
            vault.e2ee ? JSON.stringify(vault.e2ee) : null,
          );
        }

        const insertCursor = db.prepare(
          "INSERT OR REPLACE INTO vault_cursors (vault_id, last_seq) VALUES (?, ?)",
        );
        for (const cursor of snapshot.cursors ?? []) {
          insertCursor.run(cursor.vaultId, cursor.lastSeq);
        }

        const insertDevice = db.prepare(
          `INSERT OR REPLACE INTO devices (
            id, vault_id, name, platform, token_hash, created_at, last_seen_at, revoked_at, public_keys_json, key_verified_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const device of snapshot.devices) {
          insertDevice.run(
            device.id,
            device.vaultId,
            device.name,
            device.platform,
            device.tokenHash,
            device.createdAt,
            device.lastSeenAt,
            device.revokedAt ?? null,
            device.publicKeys ? JSON.stringify(device.publicKeys) : null,
            device.keyVerifiedAt ?? null,
          );
        }

        const insertPairing = db.prepare(
          `INSERT OR REPLACE INTO pairings (
            id, vault_id, created_by_device_id, code_hash, created_at, expires_at, used_at, used_by_device_id, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const pairing of snapshot.pairings) {
          insertPairing.run(
            pairing.id,
            pairing.vaultId,
            pairing.createdByDeviceId,
            pairing.codeHash,
            pairing.createdAt,
            pairing.expiresAt,
            pairing.usedAt ?? null,
            pairing.usedByDeviceId ?? null,
            pairing.revokedAt ?? null,
          );
        }

        const insertFile = db.prepare(
          `INSERT OR REPLACE INTO files (
            file_id, vault_id, path, revision, seq, content_hash, size, mtime_ms, encrypted_meta, deleted_at, updated_at, updated_by_device_id
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const file of snapshot.files ?? []) {
          insertFile.run(
            file.fileId,
            file.vaultId,
            file.path,
            file.revision,
            file.seq,
            file.contentHash ?? null,
            file.size ?? 0,
            file.mtimeMs ?? 0,
            file.encryptedMeta ?? null,
            file.deletedAt ?? null,
            file.updatedAt,
            file.updatedByDeviceId,
          );
        }

        const insertAudit = db.prepare(
          `INSERT OR REPLACE INTO audit_events (id, vault_id, event_type, actor_device_id, target_id, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const ev of snapshot.auditEvents ?? []) {
          insertAudit.run(
            ev.id,
            ev.vaultId,
            ev.eventType,
            ev.actorDeviceId ?? null,
            ev.targetId ?? null,
            ev.detail ?? null,
            ev.createdAt,
          );
        }

        const insertEnv = db.prepare(
          `INSERT OR REPLACE INTO key_envelopes (
            id, vault_id, recipient_device_id, sender_device_id, suite, epoch, kem_ciphertext, x25519_ephemeral_pub, wrapped_key, sender_fingerprint, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const env of snapshot.keyEnvelopes ?? []) {
          insertEnv.run(
            env.id,
            env.vaultId,
            env.recipientDeviceId,
            env.senderDeviceId,
            env.suite,
            env.epoch,
            env.kemCiphertextB64,
            env.x25519EphemeralPubB64,
            env.wrappedKeyB64,
            env.senderFingerprint,
            env.createdAt,
          );
        }

        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }
}
