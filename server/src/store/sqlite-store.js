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

    db.exec(`
      CREATE TABLE IF NOT EXISTS oauth_clients (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,
        redirect_uris_json TEXT NOT NULL,
        token_endpoint_auth_method TEXT NOT NULL,
        client_secret_hash TEXT,
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oauth_approval_sessions (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        created_by_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL UNIQUE,
        provider TEXT NOT NULL,
        allowed_scopes_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT,
        revoked_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_oauth_approval_code ON oauth_approval_sessions(code_hash);

      CREATE TABLE IF NOT EXISTS oauth_authorizations (
        id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        vault_ids_json TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        granted_by_device_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        revoked_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_oauth_authz_client ON oauth_authorizations(client_id);

      CREATE TABLE IF NOT EXISTS oauth_auth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        authorization_id TEXT NOT NULL REFERENCES oauth_authorizations(id) ON DELETE CASCADE,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        vault_ids_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oauth_tokens (
        token_hash TEXT PRIMARY KEY,
        token_type TEXT NOT NULL,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        authorization_id TEXT NOT NULL REFERENCES oauth_authorizations(id) ON DELETE CASCADE,
        scopes_json TEXT NOT NULL,
        vault_ids_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        rotated_at TEXT,
        revoked_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id);
      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_authz ON oauth_tokens(authorization_id);
      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);

      CREATE TABLE IF NOT EXISTS ai_audit_events (
        id TEXT PRIMARY KEY,
        vault_id TEXT,
        client_id TEXT,
        event_type TEXT NOT NULL,
        actor_device_id TEXT,
        command_id TEXT,
        detail TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_ai_audit_vault_created ON ai_audit_events(vault_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ai_audit_client_created ON ai_audit_events(client_id, created_at DESC);
    `);
    recordMigration.run(4, "ai_connect_oauth_and_audit", nowIso);

    db.exec(`
      CREATE TABLE IF NOT EXISTS ai_device_capabilities (
        device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        ai_enabled INTEGER NOT NULL DEFAULT 0,
        e2ee_unlocked INTEGER NOT NULL DEFAULT 0,
        allow_writes INTEGER NOT NULL DEFAULT 0,
        foreground INTEGER NOT NULL DEFAULT 0,
        online INTEGER NOT NULL DEFAULT 0,
        platform TEXT NOT NULL DEFAULT 'unknown',
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_ai_dev_caps_vault ON ai_device_capabilities(vault_id);

      CREATE TABLE IF NOT EXISTS ai_commands (
        id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        authorization_id TEXT NOT NULL,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        target_device_id TEXT,
        claimed_by_device_id TEXT,
        operation TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        status TEXT NOT NULL,
        result_summary_json TEXT,
        error_code TEXT,
        error_message TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(client_id, idempotency_key)
      );

      CREATE INDEX IF NOT EXISTS idx_ai_commands_vault_status ON ai_commands(vault_id, status);
      CREATE INDEX IF NOT EXISTS idx_ai_commands_client ON ai_commands(client_id, created_at DESC);
    `);
    recordMigration.run(5, "ai_commands_and_device_capabilities", nowIso);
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

  /** @private */
  parseJsonArray(raw) {
    if (typeof raw !== "string" || !raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  /** @private */
  mapOAuthClient(row) {
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      provider: row.provider,
      redirectUris: this.parseJsonArray(row.redirect_uris_json),
      tokenEndpointAuthMethod: row.token_endpoint_auth_method,
      clientSecretHash: row.client_secret_hash ?? null,
      createdAt: row.created_at,
      revokedAt: row.revoked_at ?? null,
    };
  }

  /** @private */
  mapOAuthApprovalSession(row) {
    if (!row) return null;
    return {
      id: row.id,
      vaultId: row.vault_id,
      createdByDeviceId: row.created_by_device_id,
      codeHash: row.code_hash,
      provider: row.provider,
      allowedScopes: this.parseJsonArray(row.allowed_scopes_json),
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      usedAt: row.used_at ?? null,
      revokedAt: row.revoked_at ?? null,
    };
  }

  /** @private */
  mapOAuthAuthorization(row) {
    if (!row) return null;
    return {
      id: row.id,
      clientId: row.client_id,
      vaultIds: this.parseJsonArray(row.vault_ids_json),
      scopes: this.parseJsonArray(row.scopes_json),
      grantedByDeviceId: row.granted_by_device_id ?? null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      revokedAt: row.revoked_at ?? null,
    };
  }

  /** @private */
  mapOAuthAuthCode(row) {
    if (!row) return null;
    return {
      codeHash: row.code_hash,
      clientId: row.client_id,
      authorizationId: row.authorization_id,
      redirectUri: row.redirect_uri,
      codeChallenge: row.code_challenge,
      codeChallengeMethod: row.code_challenge_method,
      scopes: this.parseJsonArray(row.scopes_json),
      vaultIds: this.parseJsonArray(row.vault_ids_json),
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      usedAt: row.used_at ?? null,
    };
  }

  /** @private */
  mapOAuthToken(row) {
    if (!row) return null;
    return {
      tokenHash: row.token_hash,
      tokenType: row.token_type,
      familyId: row.family_id,
      clientId: row.client_id,
      authorizationId: row.authorization_id,
      scopes: this.parseJsonArray(row.scopes_json),
      vaultIds: this.parseJsonArray(row.vault_ids_json),
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      rotatedAt: row.rotated_at ?? null,
      revokedAt: row.revoked_at ?? null,
    };
  }

  /** @private */
  mapAiAudit(row) {
    if (!row) return null;
    return {
      id: row.id,
      vaultId: row.vault_id ?? null,
      clientId: row.client_id ?? null,
      eventType: row.event_type,
      actorDeviceId: row.actor_device_id ?? null,
      commandId: row.command_id ?? null,
      detail: row.detail ?? null,
      createdAt: row.created_at,
    };
  }

  /** @private */
  parseJsonObject(raw) {
    if (typeof raw !== "string" || !raw) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  }

  /** @private */
  mapAiDeviceCapability(row) {
    if (!row) return null;
    return {
      deviceId: row.device_id,
      vaultId: row.vault_id,
      aiEnabled: Boolean(row.ai_enabled),
      e2eeUnlocked: Boolean(row.e2ee_unlocked),
      allowWrites: Boolean(row.allow_writes),
      foreground: Boolean(row.foreground),
      online: Boolean(row.online),
      platform: row.platform,
      updatedAt: row.updated_at,
    };
  }

  /** @private */
  mapAiCommand(row) {
    if (!row) return null;
    return {
      id: row.id,
      clientId: row.client_id,
      authorizationId: row.authorization_id,
      vaultId: row.vault_id,
      targetDeviceId: row.target_device_id ?? null,
      claimedByDeviceId: row.claimed_by_device_id ?? null,
      operation: row.operation,
      payload: this.parseJsonObject(row.payload_json) ?? {},
      idempotencyKey: row.idempotency_key,
      status: row.status,
      resultSummary: this.parseJsonObject(row.result_summary_json),
      errorCode: row.error_code ?? null,
      errorMessage: row.error_message ?? null,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      updatedAt: row.updated_at,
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
        db.prepare(
          "UPDATE oauth_approval_sessions SET revoked_at = ? WHERE created_by_device_id = ? AND used_at IS NULL AND revoked_at IS NULL",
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

  // --- OAuth 2.1 & AI Connect Storage ---

  async createOAuthClient(client) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO oauth_clients (
            id, name, provider, redirect_uris_json, token_endpoint_auth_method, client_secret_hash, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          client.id,
          client.name,
          client.provider,
          JSON.stringify(client.redirectUris),
          client.tokenEndpointAuthMethod,
          client.clientSecretHash ?? null,
          client.createdAt,
          client.revokedAt ?? null,
        );
      return client;
    });
  }

  async getOAuthClientById(clientId) {
    const row = this.requireDb()
      .prepare("SELECT * FROM oauth_clients WHERE id = ?")
      .get(clientId);
    return this.mapOAuthClient(row);
  }

  async listOAuthClients() {
    const rows = this.requireDb()
      .prepare("SELECT * FROM oauth_clients ORDER BY created_at DESC")
      .all();
    return rows.map((row) => this.mapOAuthClient(row));
  }

  async createOAuthApprovalSession(session) {
    return this.withLock(() => {
      const db = this.requireDb();
      const cutoffIso = new Date(this.now() - PRUNE_USED_AFTER_MS).toISOString();
      db.prepare(
        "DELETE FROM oauth_approval_sessions WHERE (used_at IS NOT NULL AND used_at < ?) OR expires_at < ?",
      ).run(cutoffIso, cutoffIso);
      db.prepare(
        `INSERT INTO oauth_approval_sessions (
          id, vault_id, created_by_device_id, code_hash, provider, allowed_scopes_json, created_at, expires_at, used_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        session.id,
        session.vaultId,
        session.createdByDeviceId,
        session.codeHash,
        session.provider,
        JSON.stringify(session.allowedScopes),
        session.createdAt,
        session.expiresAt,
        session.usedAt ?? null,
        session.revokedAt ?? null,
      );
      return session;
    });
  }

  async redeemOAuthApprovalSession({ codeHash, nowMs }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const row = db
          .prepare("SELECT * FROM oauth_approval_sessions WHERE code_hash = ?")
          .get(codeHash);
        const session = this.mapOAuthApprovalSession(row);
        if (!session) {
          db.exec("COMMIT");
          return { ok: false, reason: "not_found" };
        }
        if (session.revokedAt !== null) {
          db.exec("COMMIT");
          return { ok: false, reason: "revoked" };
        }
        if (session.usedAt !== null) {
          db.exec("COMMIT");
          return { ok: false, reason: "used" };
        }
        if (nowMs >= Date.parse(session.expiresAt)) {
          db.exec("COMMIT");
          return { ok: false, reason: "expired" };
        }
        const device = this.mapDevice(
          db.prepare("SELECT * FROM devices WHERE id = ?").get(session.createdByDeviceId),
        );
        if (!device || device.revokedAt !== null) {
          db.exec("COMMIT");
          return { ok: false, reason: "revoked" };
        }
        const vault = this.mapVault(
          db.prepare("SELECT * FROM vaults WHERE id = ?").get(session.vaultId),
        );
        if (!vault) {
          db.exec("COMMIT");
          return { ok: false, reason: "vault_not_found" };
        }

        const usedAt = new Date(nowMs).toISOString();
        db.prepare("UPDATE oauth_approval_sessions SET used_at = ? WHERE id = ?").run(
          usedAt,
          session.id,
        );
        db.exec("COMMIT");
        return { ok: true, session: { ...session, usedAt }, vault };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async createOAuthAuthorization(authz) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO oauth_authorizations (
            id, client_id, vault_ids_json, scopes_json, granted_by_device_id, created_at, updated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          authz.id,
          authz.clientId,
          JSON.stringify(authz.vaultIds),
          JSON.stringify(authz.scopes),
          authz.grantedByDeviceId ?? null,
          authz.createdAt,
          authz.updatedAt,
          authz.revokedAt ?? null,
        );
      return authz;
    });
  }

  async getOAuthAuthorizationById(authorizationId) {
    const row = this.requireDb()
      .prepare("SELECT * FROM oauth_authorizations WHERE id = ?")
      .get(authorizationId);
    return this.mapOAuthAuthorization(row);
  }

  async listOAuthAuthorizationsForVault(vaultId) {
    const rows = this.requireDb()
      .prepare("SELECT * FROM oauth_authorizations ORDER BY created_at DESC")
      .all();
    return rows
      .map((row) => this.mapOAuthAuthorization(row))
      .filter((authz) => authz && authz.vaultIds.includes(vaultId));
  }

  async updateOAuthAuthorizationScopes(authorizationId, scopes, updatedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const existing = this.mapOAuthAuthorization(
          db.prepare("SELECT * FROM oauth_authorizations WHERE id = ?").get(authorizationId),
        );
        if (!existing || existing.revokedAt !== null) {
          db.exec("COMMIT");
          return null;
        }
        db.prepare(
          "UPDATE oauth_authorizations SET scopes_json = ?, updated_at = ? WHERE id = ?",
        ).run(JSON.stringify(scopes), updatedAt, authorizationId);
        // Revoke active tokens so stale scope grants cannot continue to be used.
        db.prepare(
          "UPDATE oauth_tokens SET revoked_at = ? WHERE authorization_id = ? AND revoked_at IS NULL",
        ).run(updatedAt, authorizationId);
        const updated = this.mapOAuthAuthorization(
          db.prepare("SELECT * FROM oauth_authorizations WHERE id = ?").get(authorizationId),
        );
        db.exec("COMMIT");
        return updated;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async revokeOAuthAuthorization(authorizationId, revokedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const existing = this.mapOAuthAuthorization(
          db.prepare("SELECT * FROM oauth_authorizations WHERE id = ?").get(authorizationId),
        );
        if (!existing) {
          db.exec("COMMIT");
          return null;
        }
        db.prepare(
          "UPDATE oauth_authorizations SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE id = ?",
        ).run(revokedAt, revokedAt, authorizationId);
        db.prepare(
          "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE authorization_id = ?",
        ).run(revokedAt, authorizationId);
        const updated = this.mapOAuthAuthorization(
          db.prepare("SELECT * FROM oauth_authorizations WHERE id = ?").get(authorizationId),
        );
        db.exec("COMMIT");
        return updated;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async revokeOAuthClientAndGrants(clientId, revokedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const existing = this.mapOAuthClient(
          db.prepare("SELECT * FROM oauth_clients WHERE id = ?").get(clientId),
        );
        if (!existing) {
          db.exec("COMMIT");
          return null;
        }
        db.prepare(
          "UPDATE oauth_clients SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?",
        ).run(revokedAt, clientId);
        db.prepare(
          "UPDATE oauth_authorizations SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE client_id = ?",
        ).run(revokedAt, revokedAt, clientId);
        db.prepare(
          "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE client_id = ?",
        ).run(revokedAt, clientId);
        const updated = this.mapOAuthClient(
          db.prepare("SELECT * FROM oauth_clients WHERE id = ?").get(clientId),
        );
        db.exec("COMMIT");
        return updated;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async createOAuthAuthCode(record) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO oauth_auth_codes (
            code_hash, client_id, authorization_id, redirect_uri, code_challenge, code_challenge_method, scopes_json, vault_ids_json, created_at, expires_at, used_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          record.codeHash,
          record.clientId,
          record.authorizationId,
          record.redirectUri,
          record.codeChallenge,
          record.codeChallengeMethod,
          JSON.stringify(record.scopes),
          JSON.stringify(record.vaultIds),
          record.createdAt,
          record.expiresAt,
          record.usedAt ?? null,
        );
      return record;
    });
  }

  async redeemOAuthAuthCode({ codeHash, clientId, redirectUri, nowMs }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const record = this.mapOAuthAuthCode(
          db.prepare("SELECT * FROM oauth_auth_codes WHERE code_hash = ?").get(codeHash),
        );
        if (!record) {
          db.exec("COMMIT");
          return { ok: false, reason: "not_found" };
        }
        if (record.usedAt !== null) {
          const revokedAt = new Date(nowMs).toISOString();
          db.prepare(
            "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE authorization_id = ?",
          ).run(revokedAt, record.authorizationId);
          db.exec("COMMIT");
          return { ok: false, reason: "used", authorizationId: record.authorizationId };
        }
        if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
          db.exec("COMMIT");
          return { ok: false, reason: "mismatch" };
        }
        if (nowMs >= Date.parse(record.expiresAt)) {
          db.exec("COMMIT");
          return { ok: false, reason: "expired" };
        }
        const usedAt = new Date(nowMs).toISOString();
        db.prepare("UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ?").run(
          usedAt,
          codeHash,
        );
        db.exec("COMMIT");
        return { ok: true, code: { ...record, usedAt } };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async createOAuthTokenPair({ accessToken, refreshToken }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const stmt = db.prepare(
          `INSERT INTO oauth_tokens (
            token_hash, token_type, family_id, client_id, authorization_id, scopes_json, vault_ids_json, created_at, expires_at, rotated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const tok of [accessToken, refreshToken]) {
          stmt.run(
            tok.tokenHash,
            tok.tokenType,
            tok.familyId,
            tok.clientId,
            tok.authorizationId,
            JSON.stringify(tok.scopes),
            JSON.stringify(tok.vaultIds),
            tok.createdAt,
            tok.expiresAt,
            tok.rotatedAt ?? null,
            tok.revokedAt ?? null,
          );
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async getOAuthTokenByHash(tokenHash) {
    const row = this.requireDb()
      .prepare("SELECT * FROM oauth_tokens WHERE token_hash = ?")
      .get(tokenHash);
    return this.mapOAuthToken(row);
  }

  async rotateOAuthRefreshToken({ refreshTokenHash, newAccessToken, newRefreshToken, nowMs }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const token = this.mapOAuthToken(
          db.prepare("SELECT * FROM oauth_tokens WHERE token_hash = ?").get(refreshTokenHash),
        );
        if (!token) {
          db.exec("COMMIT");
          return { ok: false, reason: "not_found" };
        }
        if (token.tokenType !== "refresh") {
          db.exec("COMMIT");
          return { ok: false, reason: "invalid_type" };
        }
        const nowIso = new Date(nowMs).toISOString();
        if (token.rotatedAt !== null || token.revokedAt !== null) {
          db.prepare(
            "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
          ).run(nowIso, token.familyId);
          db.prepare(
            "UPDATE oauth_authorizations SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE id = ?",
          ).run(nowIso, nowIso, token.authorizationId);
          db.exec("COMMIT");
          return {
            ok: false,
            reason: "token_reuse_detected",
            familyId: token.familyId,
            clientId: token.clientId,
            authorizationId: token.authorizationId,
            vaultIds: token.vaultIds,
          };
        }
        if (nowMs >= Date.parse(token.expiresAt)) {
          db.exec("COMMIT");
          return { ok: false, reason: "expired" };
        }

        const client = this.mapOAuthClient(
          db.prepare("SELECT * FROM oauth_clients WHERE id = ?").get(token.clientId),
        );
        const authz = this.mapOAuthAuthorization(
          db.prepare("SELECT * FROM oauth_authorizations WHERE id = ?").get(token.authorizationId),
        );
        if (!client || client.revokedAt !== null || !authz || authz.revokedAt !== null) {
          db.exec("COMMIT");
          return { ok: false, reason: "revoked" };
        }

        db.prepare("UPDATE oauth_tokens SET rotated_at = ? WHERE token_hash = ?").run(
          nowIso,
          refreshTokenHash,
        );
        const stmt = db.prepare(
          `INSERT INTO oauth_tokens (
            token_hash, token_type, family_id, client_id, authorization_id, scopes_json, vault_ids_json, created_at, expires_at, rotated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const tok of [newAccessToken, newRefreshToken]) {
          stmt.run(
            tok.tokenHash,
            tok.tokenType,
            tok.familyId,
            tok.clientId,
            tok.authorizationId,
            JSON.stringify(tok.scopes),
            JSON.stringify(tok.vaultIds),
            tok.createdAt,
            tok.expiresAt,
            tok.rotatedAt ?? null,
            tok.revokedAt ?? null,
          );
        }
        db.exec("COMMIT");
        return { ok: true, authorization: authz, client };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async revokeOAuthToken({ tokenHash, clientId = null, revokedAt }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const token = this.mapOAuthToken(
          db.prepare("SELECT * FROM oauth_tokens WHERE token_hash = ?").get(tokenHash),
        );
        if (!token || (clientId && token.clientId !== clientId)) {
          db.exec("COMMIT");
          return false;
        }
        if (token.tokenType === "refresh") {
          db.prepare(
            "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
          ).run(revokedAt, token.familyId);
        } else {
          db.prepare(
            "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE token_hash = ?",
          ).run(revokedAt, tokenHash);
        }
        db.exec("COMMIT");
        return true;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async appendAiAuditEvent(event) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO ai_audit_events (
            id, vault_id, client_id, event_type, actor_device_id, command_id, detail, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          event.id,
          event.vaultId ?? null,
          event.clientId ?? null,
          event.eventType,
          event.actorDeviceId ?? null,
          event.commandId ?? null,
          event.detail ?? null,
          event.createdAt,
        );
    });
  }

  async listAiAuditEvents({ vaultId = null, clientId = null, limit = 50 } = {}) {
    const db = this.requireDb();
    let rows;
    if (vaultId && clientId) {
      rows = db
        .prepare(
          "SELECT * FROM ai_audit_events WHERE vault_id = ? AND client_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        )
        .all(vaultId, clientId, limit);
    } else if (vaultId) {
      rows = db
        .prepare(
          "SELECT * FROM ai_audit_events WHERE vault_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        )
        .all(vaultId, limit);
    } else if (clientId) {
      rows = db
        .prepare(
          "SELECT * FROM ai_audit_events WHERE client_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
        )
        .all(clientId, limit);
    } else {
      rows = db
        .prepare("SELECT * FROM ai_audit_events ORDER BY created_at DESC, rowid DESC LIMIT ?")
        .all(limit);
    }
    return rows.map((row) => this.mapAiAudit(row));
  }

  // --- AI Device Capabilities & Command Queue ---

  async upsertAiDeviceCapability(cap) {
    return this.withLock(() => {
      this.requireDb()
        .prepare(
          `INSERT INTO ai_device_capabilities (
            device_id, vault_id, ai_enabled, e2ee_unlocked, allow_writes, foreground, online, platform, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(device_id) DO UPDATE SET
            vault_id = excluded.vault_id,
            ai_enabled = excluded.ai_enabled,
            e2ee_unlocked = excluded.e2ee_unlocked,
            allow_writes = excluded.allow_writes,
            foreground = excluded.foreground,
            online = excluded.online,
            platform = excluded.platform,
            updated_at = excluded.updated_at`,
        )
        .run(
          cap.deviceId,
          cap.vaultId,
          cap.aiEnabled ? 1 : 0,
          cap.e2eeUnlocked ? 1 : 0,
          cap.allowWrites ? 1 : 0,
          cap.foreground ? 1 : 0,
          cap.online ? 1 : 0,
          cap.platform || "unknown",
          cap.updatedAt,
        );
      return this.mapAiDeviceCapability(
        this.requireDb()
          .prepare("SELECT * FROM ai_device_capabilities WHERE device_id = ?")
          .get(cap.deviceId),
      );
    });
  }

  async setAiDeviceOffline(deviceId, updatedAt) {
    return this.withLock(() => {
      this.requireDb()
        .prepare("UPDATE ai_device_capabilities SET online = 0, updated_at = ? WHERE device_id = ?")
        .run(updatedAt, deviceId);
    });
  }

  async listAiDeviceCapabilitiesForVault(vaultId) {
    const rows = this.requireDb()
      .prepare("SELECT * FROM ai_device_capabilities WHERE vault_id = ? ORDER BY updated_at DESC")
      .all(vaultId);
    return rows.map((row) => this.mapAiDeviceCapability(row));
  }

  async createOrGetAiCommand(command) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const existing = this.mapAiCommand(
          db
            .prepare("SELECT * FROM ai_commands WHERE client_id = ? AND idempotency_key = ?")
            .get(command.clientId, command.idempotencyKey),
        );
        if (existing) {
          db.exec("COMMIT");
          return { created: false, command: existing };
        }
        db.prepare(
          `INSERT INTO ai_commands (
            id, client_id, authorization_id, vault_id, target_device_id, claimed_by_device_id,
            operation, payload_json, idempotency_key, status, result_summary_json,
            error_code, error_message, created_at, expires_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          command.id,
          command.clientId,
          command.authorizationId,
          command.vaultId,
          command.targetDeviceId ?? null,
          command.claimedByDeviceId ?? null,
          command.operation,
          JSON.stringify(command.payload ?? {}),
          command.idempotencyKey,
          command.status,
          command.resultSummary ? JSON.stringify(command.resultSummary) : null,
          command.errorCode ?? null,
          command.errorMessage ?? null,
          command.createdAt,
          command.expiresAt,
          command.updatedAt,
        );
        const inserted = this.mapAiCommand(
          db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(command.id),
        );
        db.exec("COMMIT");
        return { created: true, command: inserted };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async getAiCommandById(commandId) {
    const row = this.requireDb()
      .prepare("SELECT * FROM ai_commands WHERE id = ?")
      .get(commandId);
    return this.mapAiCommand(row);
  }

  async listAiCommandsForVault(vaultId, limit = 50) {
    const rows = this.requireDb()
      .prepare("SELECT * FROM ai_commands WHERE vault_id = ? ORDER BY created_at DESC LIMIT ?")
      .all(vaultId, limit);
    return rows.map((row) => this.mapAiCommand(row));
  }

  async listPendingAiCommandsForVault(vaultId, nowMs) {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.requireDb()
      .prepare(
        `SELECT * FROM ai_commands
         WHERE vault_id = ? AND status IN ('queued', 'dispatched') AND expires_at > ?
         ORDER BY created_at ASC`,
      )
      .all(vaultId, nowIso);
    return rows.map((row) => this.mapAiCommand(row));
  }

  async markAiCommandDispatched(commandId, targetDeviceId, updatedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.prepare(
        `UPDATE ai_commands
         SET status = CASE WHEN status = 'queued' THEN 'dispatched' ELSE status END,
             target_device_id = COALESCE(target_device_id, ?),
             updated_at = ?
         WHERE id = ? AND status IN ('queued', 'dispatched')`,
      ).run(targetDeviceId, updatedAt, commandId);
      return this.mapAiCommand(db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(commandId));
    });
  }

  async claimAiCommand({ commandId, deviceId, nowMs }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const cmd = this.mapAiCommand(
          db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(commandId),
        );
        if (!cmd) {
          db.exec("COMMIT");
          return { ok: false, reason: "not_found" };
        }
        const nowIso = new Date(nowMs).toISOString();
        if (nowMs >= Date.parse(cmd.expiresAt)) {
          if (cmd.status === "queued" || cmd.status === "dispatched") {
            db.prepare(
              "UPDATE ai_commands SET status = 'timed_out', error_code = 'expired', updated_at = ? WHERE id = ?",
            ).run(nowIso, commandId);
          }
          db.exec("COMMIT");
          return { ok: false, reason: "expired" };
        }
        if (cmd.status === "cancelled") {
          db.exec("COMMIT");
          return { ok: false, reason: "cancelled" };
        }
        if (cmd.claimedByDeviceId && cmd.claimedByDeviceId !== deviceId) {
          db.exec("COMMIT");
          return { ok: false, reason: "already_claimed" };
        }
        if (cmd.status !== "queued" && cmd.status !== "dispatched" && !(cmd.status === "executing" && cmd.claimedByDeviceId === deviceId)) {
          db.exec("COMMIT");
          return { ok: false, reason: "invalid_state", status: cmd.status };
        }

        db.prepare(
          `UPDATE ai_commands
           SET status = 'executing', claimed_by_device_id = ?, updated_at = ?
           WHERE id = ?`,
        ).run(deviceId, nowIso, commandId);
        const updated = this.mapAiCommand(
          db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(commandId),
        );
        db.exec("COMMIT");
        return { ok: true, command: updated };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async finishAiCommand({ commandId, deviceId = null, status, resultSummary = null, errorCode = null, errorMessage = null, updatedAt }) {
    return this.withLock(() => {
      const db = this.requireDb();
      db.exec("BEGIN IMMEDIATE");
      try {
        const cmd = this.mapAiCommand(
          db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(commandId),
        );
        if (!cmd) {
          db.exec("COMMIT");
          return { ok: false, reason: "not_found" };
        }
        if (
          cmd.status === "succeeded" ||
          cmd.status === "failed" ||
          cmd.status === "timed_out" ||
          cmd.status === "cancelled"
        ) {
          db.exec("COMMIT");
          return { ok: false, reason: "already_terminal", command: cmd };
        }
        if (deviceId && cmd.claimedByDeviceId && cmd.claimedByDeviceId !== deviceId) {
          db.exec("COMMIT");
          return { ok: false, reason: "wrong_device" };
        }

        db.prepare(
          `UPDATE ai_commands
           SET status = ?,
               claimed_by_device_id = COALESCE(claimed_by_device_id, ?),
               result_summary_json = ?,
               error_code = ?,
               error_message = ?,
               updated_at = ?
           WHERE id = ?`,
        ).run(
          status,
          deviceId,
          resultSummary ? JSON.stringify(resultSummary) : null,
          errorCode,
          errorMessage,
          updatedAt,
          commandId,
        );
        const updated = this.mapAiCommand(
          db.prepare("SELECT * FROM ai_commands WHERE id = ?").get(commandId),
        );
        db.exec("COMMIT");
        return { ok: true, command: updated };
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    });
  }

  async cancelPendingAiCommandsForClient(clientId, updatedAt) {
    return this.withLock(() => {
      const db = this.requireDb();
      const rows = db
        .prepare(
          `SELECT id FROM ai_commands
           WHERE client_id = ? AND status IN ('queued', 'dispatched', 'executing')`,
        )
        .all(clientId);
      db.prepare(
        `UPDATE ai_commands
         SET status = 'cancelled', error_code = 'client_revoked', error_message = 'OAuth client revoked', updated_at = ?
         WHERE client_id = ? AND status IN ('queued', 'dispatched', 'executing')`,
      ).run(updatedAt, clientId);
      return rows.map((r) => r.id);
    });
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
    const oauthClients = db
      .prepare("SELECT * FROM oauth_clients ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapOAuthClient(r));
    const oauthApprovalSessions = db
      .prepare("SELECT * FROM oauth_approval_sessions ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapOAuthApprovalSession(r));
    const oauthAuthorizations = db
      .prepare("SELECT * FROM oauth_authorizations ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapOAuthAuthorization(r));
    const oauthAuthCodes = db
      .prepare("SELECT * FROM oauth_auth_codes ORDER BY created_at ASC, code_hash ASC")
      .all()
      .map((r) => this.mapOAuthAuthCode(r));
    const oauthTokens = db
      .prepare("SELECT * FROM oauth_tokens ORDER BY created_at ASC, token_hash ASC")
      .all()
      .map((r) => this.mapOAuthToken(r));
    const aiAuditEvents = db
      .prepare("SELECT * FROM ai_audit_events ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapAiAudit(r));
    const aiDeviceCapabilities = db
      .prepare("SELECT * FROM ai_device_capabilities ORDER BY device_id ASC")
      .all()
      .map((r) => this.mapAiDeviceCapability(r));
    const aiCommands = db
      .prepare("SELECT * FROM ai_commands ORDER BY created_at ASC, id ASC")
      .all()
      .map((r) => this.mapAiCommand(r));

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

    return {
      vaults,
      devices,
      pairings,
      files,
      auditEvents,
      keyEnvelopes,
      cursors,
      oauthClients,
      oauthApprovalSessions,
      oauthAuthorizations,
      oauthAuthCodes,
      oauthTokens,
      aiAuditEvents,
      aiDeviceCapabilities,
      aiCommands,
      blobs,
    };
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

        const insertOAuthClient = db.prepare(
          `INSERT OR REPLACE INTO oauth_clients (
            id, name, provider, redirect_uris_json, token_endpoint_auth_method, client_secret_hash, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const client of snapshot.oauthClients ?? []) {
          insertOAuthClient.run(
            client.id,
            client.name,
            client.provider,
            JSON.stringify(client.redirectUris ?? []),
            client.tokenEndpointAuthMethod,
            client.clientSecretHash ?? null,
            client.createdAt,
            client.revokedAt ?? null,
          );
        }

        const insertApproval = db.prepare(
          `INSERT OR REPLACE INTO oauth_approval_sessions (
            id, vault_id, created_by_device_id, code_hash, provider, allowed_scopes_json, created_at, expires_at, used_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const sess of snapshot.oauthApprovalSessions ?? []) {
          insertApproval.run(
            sess.id,
            sess.vaultId,
            sess.createdByDeviceId,
            sess.codeHash,
            sess.provider,
            JSON.stringify(sess.allowedScopes ?? []),
            sess.createdAt,
            sess.expiresAt,
            sess.usedAt ?? null,
            sess.revokedAt ?? null,
          );
        }

        const insertAuthz = db.prepare(
          `INSERT OR REPLACE INTO oauth_authorizations (
            id, client_id, vault_ids_json, scopes_json, granted_by_device_id, created_at, updated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const authz of snapshot.oauthAuthorizations ?? []) {
          insertAuthz.run(
            authz.id,
            authz.clientId,
            JSON.stringify(authz.vaultIds ?? []),
            JSON.stringify(authz.scopes ?? []),
            authz.grantedByDeviceId ?? null,
            authz.createdAt,
            authz.updatedAt,
            authz.revokedAt ?? null,
          );
        }

        const insertAuthCode = db.prepare(
          `INSERT OR REPLACE INTO oauth_auth_codes (
            code_hash, client_id, authorization_id, redirect_uri, code_challenge, code_challenge_method, scopes_json, vault_ids_json, created_at, expires_at, used_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const code of snapshot.oauthAuthCodes ?? []) {
          insertAuthCode.run(
            code.codeHash,
            code.clientId,
            code.authorizationId,
            code.redirectUri,
            code.codeChallenge,
            code.codeChallengeMethod,
            JSON.stringify(code.scopes ?? []),
            JSON.stringify(code.vaultIds ?? []),
            code.createdAt,
            code.expiresAt,
            code.usedAt ?? null,
          );
        }

        const insertToken = db.prepare(
          `INSERT OR REPLACE INTO oauth_tokens (
            token_hash, token_type, family_id, client_id, authorization_id, scopes_json, vault_ids_json, created_at, expires_at, rotated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const tok of snapshot.oauthTokens ?? []) {
          insertToken.run(
            tok.tokenHash,
            tok.tokenType,
            tok.familyId,
            tok.clientId,
            tok.authorizationId,
            JSON.stringify(tok.scopes ?? []),
            JSON.stringify(tok.vaultIds ?? []),
            tok.createdAt,
            tok.expiresAt,
            tok.rotatedAt ?? null,
            tok.revokedAt ?? null,
          );
        }

        const insertAiAudit = db.prepare(
          `INSERT OR REPLACE INTO ai_audit_events (
            id, vault_id, client_id, event_type, actor_device_id, command_id, detail, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const ev of snapshot.aiAuditEvents ?? []) {
          insertAiAudit.run(
            ev.id,
            ev.vaultId ?? null,
            ev.clientId ?? null,
            ev.eventType,
            ev.actorDeviceId ?? null,
            ev.commandId ?? null,
            ev.detail ?? null,
            ev.createdAt,
          );
        }

        const insertAiDevCap = db.prepare(
          `INSERT OR REPLACE INTO ai_device_capabilities (
            device_id, vault_id, ai_enabled, e2ee_unlocked, allow_writes, foreground, online, platform, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const cap of snapshot.aiDeviceCapabilities ?? []) {
          insertAiDevCap.run(
            cap.deviceId,
            cap.vaultId,
            cap.aiEnabled ? 1 : 0,
            cap.e2eeUnlocked ? 1 : 0,
            cap.allowWrites ? 1 : 0,
            cap.foreground ? 1 : 0,
            cap.online ? 1 : 0,
            cap.platform ?? "unknown",
            cap.updatedAt,
          );
        }

        const insertAiCmd = db.prepare(
          `INSERT OR REPLACE INTO ai_commands (
            id, client_id, authorization_id, vault_id, target_device_id, claimed_by_device_id,
            operation, payload_json, idempotency_key, status, result_summary_json,
            error_code, error_message, created_at, expires_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const cmd of snapshot.aiCommands ?? []) {
          insertAiCmd.run(
            cmd.id,
            cmd.clientId,
            cmd.authorizationId,
            cmd.vaultId,
            cmd.targetDeviceId ?? null,
            cmd.claimedByDeviceId ?? null,
            cmd.operation,
            JSON.stringify(cmd.payload ?? {}),
            cmd.idempotencyKey,
            cmd.status,
            cmd.resultSummary ? JSON.stringify(cmd.resultSummary) : null,
            cmd.errorCode ?? null,
            cmd.errorMessage ?? null,
            cmd.createdAt,
            cmd.expiresAt,
            cmd.updatedAt,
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
