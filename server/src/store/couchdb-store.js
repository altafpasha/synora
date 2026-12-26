/**
 * CouchDB-backed store for Synora Standard Mode.
 * Uses Node's native fetch against CouchDB's internal HTTP API (no public exposure).
 */
export class CouchDbStore {
  /**
   * @param {{
   *   url: string,
   *   user?: string,
   *   password?: string,
   *   dbName?: string,
   *   now?: () => number,
   * }} options
   */
  constructor(options) {
    this.baseUrl = options.url.replace(/\/+$/, "");
    this.dbName = options.dbName ?? "synora_meta";
    this.now = options.now ?? (() => Date.now());
    this.authHeader = null;
    if (options.user && options.password !== undefined) {
      const encoded = Buffer.from(`${options.user}:${options.password}`, "utf8").toString("base64");
      this.authHeader = `Basic ${encoded}`;
    }
    this.lockTail = Promise.resolve();
  }

  /** @private */
  async request(reqPath, init = {}) {
    const headers = {
      ...(this.authHeader ? { Authorization: this.authHeader } : {}),
      ...(init.headers ?? {}),
    };
    const response = await fetch(`${this.baseUrl}${reqPath}`, {
      ...init,
      headers,
    });
    const text = await response.text();
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return { status: response.status, ok: response.ok, json };
  }

  async init() {
    const res = await this.request(`/${encodeURIComponent(this.dbName)}`, { method: "PUT" });
    if (res.status !== 201 && res.status !== 412 && !res.ok) {
      throw new Error(`Failed to initialize CouchDB database (${res.status})`);
    }
    await this.ensureSchemaVersion();
  }

  /** @private */
  async ensureSchemaVersion() {
    const targetVersion = 5;
    const nowIso = new Date(this.now()).toISOString();
    const existing = await this.getDoc("meta:schema");
    if (existing && Number(existing.version ?? 0) >= targetVersion) {
      return;
    }
    const existingMigrations = Array.isArray(existing?.migrations) ? existing.migrations : [];
    const seen = new Set(existingMigrations.map((m) => m.version));
    const migrations = [...existingMigrations];
    const definitions = [
      { version: 1, name: "initial_core_schema" },
      { version: 2, name: "e2ee_pqc_columns_and_envelopes" },
      { version: 3, name: "pairing_validation_and_recovery_indexes" },
      { version: 4, name: "ai_connect_oauth_and_audit" },
      { version: 5, name: "ai_commands_and_device_capabilities" },
    ];
    for (const def of definitions) {
      if (!seen.has(def.version)) {
        migrations.push({ ...def, appliedAt: nowIso });
      }
    }
    await this.putDoc({
      ...(existing ? { _rev: existing._rev } : {}),
      _id: "meta:schema",
      type: "schema",
      version: targetVersion,
      migrations,
      updatedAt: nowIso,
    });
  }

  async getSchemaVersion() {
    const doc = await this.getDoc("meta:schema");
    return Number(doc?.version ?? 0);
  }

  async ping() {
    const res = await this.request(`/${encodeURIComponent(this.dbName)}`, { method: "GET" });
    if (!res.ok) {
      throw new Error(`CouchDB ping failed (${res.status})`);
    }
  }

  async close() {
    // Stateless HTTP client; nothing to close.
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

  /** @private */
  async getDoc(id) {
    const res = await this.request(`/${encodeURIComponent(this.dbName)}/${encodeURIComponent(id)}`, {
      method: "GET",
    });
    if (res.status === 404) return null;
    if (!res.ok) {
      throw new Error(`CouchDB GET ${id} failed (${res.status})`);
    }
    return res.json;
  }

  /** @private */
  async putDoc(doc) {
    const res = await this.request(
      `/${encodeURIComponent(this.dbName)}/${encodeURIComponent(doc._id)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(doc),
      },
    );
    if (!res.ok) {
      const error = new Error(`CouchDB PUT ${doc._id} failed (${res.status})`);
      /** @type {any} */ (error).status = res.status;
      throw error;
    }
    return res.json;
  }

  /** @private */
  async deleteDoc(id, rev) {
    const res = await this.request(
      `/${encodeURIComponent(this.dbName)}/${encodeURIComponent(id)}?rev=${encodeURIComponent(rev)}`,
      { method: "DELETE" },
    );
    if (res.status === 404) return;
    if (!res.ok) {
      throw new Error(`CouchDB DELETE ${id} failed (${res.status})`);
    }
  }

  /** @private */
  async listByPrefix(prefix) {
    const startkey = JSON.stringify(prefix);
    const endkey = JSON.stringify(`${prefix}\ufff0`);
    const res = await this.request(
      `/${encodeURIComponent(this.dbName)}/_all_docs?startkey=${encodeURIComponent(startkey)}&endkey=${encodeURIComponent(endkey)}&include_docs=true`,
      { method: "GET" },
    );
    if (!res.ok || !res.json || !Array.isArray(res.json.rows)) {
      throw new Error(`CouchDB _all_docs failed (${res.status})`);
    }
    return res.json.rows.map((row) => row.doc).filter(Boolean);
  }

  /** @private */
  normalizeOAuthClient(doc) {
    if (!doc) return null;
    return {
      id: doc.id,
      name: doc.name,
      provider: doc.provider,
      redirectUris: Array.isArray(doc.redirectUris) ? doc.redirectUris : [],
      tokenEndpointAuthMethod: doc.tokenEndpointAuthMethod,
      clientSecretHash: doc.clientSecretHash ?? null,
      createdAt: doc.createdAt,
      revokedAt: doc.revokedAt ?? null,
    };
  }

  /** @private */
  normalizeOAuthApprovalSession(doc) {
    if (!doc) return null;
    return {
      id: doc.id,
      vaultId: doc.vaultId,
      createdByDeviceId: doc.createdByDeviceId,
      codeHash: doc.codeHash,
      provider: doc.provider,
      allowedScopes: Array.isArray(doc.allowedScopes) ? doc.allowedScopes : [],
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
      usedAt: doc.usedAt ?? null,
      revokedAt: doc.revokedAt ?? null,
    };
  }

  /** @private */
  normalizeOAuthAuthorization(doc) {
    if (!doc) return null;
    return {
      id: doc.id,
      clientId: doc.clientId,
      vaultIds: Array.isArray(doc.vaultIds) ? doc.vaultIds : [],
      scopes: Array.isArray(doc.scopes) ? doc.scopes : [],
      grantedByDeviceId: doc.grantedByDeviceId ?? null,
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt,
      revokedAt: doc.revokedAt ?? null,
    };
  }

  /** @private */
  normalizeOAuthAuthCode(doc) {
    if (!doc) return null;
    return {
      codeHash: doc.codeHash,
      clientId: doc.clientId,
      authorizationId: doc.authorizationId,
      redirectUri: doc.redirectUri,
      codeChallenge: doc.codeChallenge,
      codeChallengeMethod: doc.codeChallengeMethod,
      scopes: Array.isArray(doc.scopes) ? doc.scopes : [],
      vaultIds: Array.isArray(doc.vaultIds) ? doc.vaultIds : [],
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
      usedAt: doc.usedAt ?? null,
    };
  }

  /** @private */
  normalizeOAuthToken(doc) {
    if (!doc) return null;
    return {
      tokenHash: doc.tokenHash,
      tokenType: doc.tokenType,
      familyId: doc.familyId,
      clientId: doc.clientId,
      authorizationId: doc.authorizationId,
      scopes: Array.isArray(doc.scopes) ? doc.scopes : [],
      vaultIds: Array.isArray(doc.vaultIds) ? doc.vaultIds : [],
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
      rotatedAt: doc.rotatedAt ?? null,
      revokedAt: doc.revokedAt ?? null,
    };
  }

  /** @private */
  normalizeAiAudit(doc) {
    if (!doc) return null;
    return {
      id: doc.id,
      vaultId: doc.vaultId ?? null,
      clientId: doc.clientId ?? null,
      eventType: doc.eventType,
      actorDeviceId: doc.actorDeviceId ?? null,
      commandId: doc.commandId ?? null,
      detail: doc.detail ?? null,
      createdAt: doc.createdAt,
    };
  }

  /** @private */
  normalizeAiDeviceCapability(doc) {
    if (!doc) return null;
    return {
      deviceId: doc.deviceId,
      vaultId: doc.vaultId,
      aiEnabled: Boolean(doc.aiEnabled),
      e2eeUnlocked: Boolean(doc.e2eeUnlocked),
      allowWrites: Boolean(doc.allowWrites),
      foreground: Boolean(doc.foreground),
      online: Boolean(doc.online),
      platform: doc.platform || "unknown",
      updatedAt: doc.updatedAt,
    };
  }

  /** @private */
  normalizeAiCommand(doc) {
    if (!doc) return null;
    return {
      id: doc.id,
      clientId: doc.clientId,
      authorizationId: doc.authorizationId,
      vaultId: doc.vaultId,
      targetDeviceId: doc.targetDeviceId ?? null,
      claimedByDeviceId: doc.claimedByDeviceId ?? null,
      operation: doc.operation,
      payload: doc.payload && typeof doc.payload === "object" ? doc.payload : {},
      idempotencyKey: doc.idempotencyKey,
      status: doc.status,
      resultSummary: doc.resultSummary ?? null,
      errorCode: doc.errorCode ?? null,
      errorMessage: doc.errorMessage ?? null,
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
      updatedAt: doc.updatedAt,
    };
  }

  /** @private */
  stripMeta(doc) {
    if (!doc) return null;
    const { _id, _rev, _attachments, type, ...rest } = doc;
    return rest;
  }

  async createVaultWithDevice(vault, device) {
    return this.withLock(async () => {
      await this.putDoc({
        _id: `vault:${vault.id}`,
        type: "vault",
        ...vault,
        e2ee: vault.e2ee ?? null,
      });
      await this.putDoc({
        _id: `cursor:${vault.id}`,
        type: "cursor",
        vaultId: vault.id,
        lastSeq: 0,
      });
      await this.putDoc({ _id: `device:${device.id}`, type: "device", ...device });
      await this.putDoc({
        _id: `token:${device.tokenHash}`,
        type: "token_index",
        deviceId: device.id,
      });
    });
  }

  async setVaultE2ee(vaultId, e2eeConfig) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`vault:${vaultId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (doc.e2ee) return { ok: false, reason: "already_enabled", vault: this.stripMeta(doc) };

      doc.e2ee = e2eeConfig;
      await this.putDoc(doc);
      return { ok: true, vault: this.stripMeta(doc) };
    });
  }

  async updateVaultE2eeConfig(vaultId, e2eeConfig, envelopes = [], verifiedAt = null) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`vault:${vaultId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      doc.e2ee = e2eeConfig;
      await this.putDoc(doc);
      if (envelopes.length > 0) {
        await this.upsertEnvelopesUnlocked(vaultId, envelopes, verifiedAt);
      }
      return { ok: true, vault: this.stripMeta(doc) };
    });
  }

  async updateDeviceKeys(deviceId, publicKeys) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`device:${deviceId}`);
      if (!doc) return null;
      doc.publicKeys = publicKeys ?? null;
      await this.putDoc(doc);
      return this.normalizeDevice(this.stripMeta(doc));
    });
  }

  async markDeviceKeyVerified(deviceId, verifiedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`device:${deviceId}`);
      if (!doc) return null;
      if (!doc.keyVerifiedAt) {
        doc.keyVerifiedAt = verifiedAt;
        await this.putDoc(doc);
      }
      return this.normalizeDevice(this.stripMeta(doc));
    });
  }

  /** @private */
  normalizeDevice(device) {
    if (!device) return null;
    return {
      ...device,
      publicKeys: device.publicKeys ?? null,
      keyVerifiedAt: device.keyVerifiedAt ?? null,
    };
  }

  /** @private */
  async upsertEnvelopesUnlocked(vaultId, envelopes, verifiedAtForRecipients) {
    for (const env of envelopes) {
      const docId = `envelope:${vaultId}:${env.id}`;
      const existing = await this.getDoc(docId);
      await this.putDoc({
        ...(existing ? { _rev: existing._rev } : {}),
        _id: docId,
        type: "key_envelope",
        ...env,
        vaultId,
      });
      if (verifiedAtForRecipients) {
        const recDoc = await this.getDoc(`device:${env.recipientDeviceId}`);
        if (recDoc && recDoc.vaultId === vaultId && !recDoc.revokedAt && !recDoc.keyVerifiedAt) {
          recDoc.keyVerifiedAt = verifiedAtForRecipients;
          await this.putDoc(recDoc);
        }
      }
    }
  }

  async saveKeyEnvelopes(vaultId, envelopes, verifiedAtForRecipients = null) {
    return this.withLock(async () => {
      await this.upsertEnvelopesUnlocked(vaultId, envelopes, verifiedAtForRecipients);
    });
  }

  async listKeyEnvelopesForDevice(vaultId, recipientDeviceId) {
    const docs = await this.listByPrefix(`envelope:${vaultId}:`);
    return docs
      .filter((doc) => doc.recipientDeviceId === recipientDeviceId)
      .map((doc) => this.stripMeta(doc))
      .sort((a, b) => b.epoch - a.epoch || b.createdAt.localeCompare(a.createdAt));
  }

  async getVaultById(vaultId) {
    const doc = await this.getDoc(`vault:${vaultId}`);
    if (!doc) return null;
    const stripped = this.stripMeta(doc);
    return { ...stripped, e2ee: stripped.e2ee ?? null };
  }

  async listVaults() {
    const docs = await this.listByPrefix("vault:");
    return docs
      .map((doc) => {
        const stripped = this.stripMeta(doc);
        return { ...stripped, e2ee: stripped.e2ee ?? null };
      })
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  async getDeviceById(deviceId) {
    const doc = await this.getDoc(`device:${deviceId}`);
    return this.normalizeDevice(this.stripMeta(doc));
  }

  async getDeviceByTokenHash(tokenHash) {
    const indexDoc = await this.getDoc(`token:${tokenHash}`);
    if (!indexDoc || typeof indexDoc.deviceId !== "string") return null;
    return this.getDeviceById(indexDoc.deviceId);
  }

  async listDevicesForVault(vaultId) {
    const docs = await this.listByPrefix("device:");
    return docs
      .filter((doc) => doc.vaultId === vaultId)
      .map((doc) => this.normalizeDevice(this.stripMeta(doc)))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  async updateDeviceLastSeen(deviceId, lastSeenAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`device:${deviceId}`);
      if (!doc) return;
      doc.lastSeenAt = lastSeenAt;
      await this.putDoc(doc);
    });
  }

  async revokeDeviceAndPairings(deviceId, revokedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`device:${deviceId}`);
      if (!doc) return null;
      if (doc.revokedAt === null || doc.revokedAt === undefined) {
        doc.revokedAt = revokedAt;
        await this.putDoc(doc);
      }

      const pairings = await this.listByPrefix("pairing:");
      for (const pairingDoc of pairings) {
        if (
          pairingDoc.createdByDeviceId === deviceId &&
          pairingDoc.usedAt === null &&
          pairingDoc.revokedAt === null
        ) {
          pairingDoc.revokedAt = revokedAt;
          await this.putDoc(pairingDoc);
        }
      }

      const approvals = await this.listByPrefix("oauth_approval:");
      for (const appDoc of approvals) {
        if (
          appDoc.createdByDeviceId === deviceId &&
          appDoc.usedAt === null &&
          appDoc.revokedAt === null
        ) {
          appDoc.revokedAt = revokedAt;
          await this.putDoc(appDoc);
        }
      }

      if (doc.vaultId) {
        const envelopes = await this.listByPrefix(`envelope:${doc.vaultId}:`);
        for (const envDoc of envelopes) {
          if (envDoc.recipientDeviceId === deviceId) {
            await this.deleteDoc(envDoc._id, envDoc._rev);
          }
        }
      }
      return this.normalizeDevice(this.stripMeta(doc));
    });
  }

  async createPairing(pairing) {
    return this.withLock(async () => {
      await this.putDoc({
        _id: `pairing:${pairing.codeHash}`,
        type: "pairing",
        ...pairing,
      });
    });
  }

  /** @private */
  async checkPairingUnlocked(codeHash, nowMs) {
    const pairingDoc = await this.getDoc(`pairing:${codeHash}`);
    if (!pairingDoc) {
      return { ok: false, reason: "not_found" };
    }
    if (pairingDoc.usedAt !== null) {
      return {
        ok: false,
        reason: "used",
        vaultId: pairingDoc.vaultId,
        pairingId: pairingDoc.id,
      };
    }
    const creator = await this.getDeviceById(pairingDoc.createdByDeviceId);
    if (pairingDoc.revokedAt !== null || !creator || creator.revokedAt !== null) {
      return {
        ok: false,
        reason: "revoked",
        vaultId: pairingDoc.vaultId,
        pairingId: pairingDoc.id,
      };
    }
    if (nowMs >= Date.parse(pairingDoc.expiresAt)) {
      return {
        ok: false,
        reason: "expired",
        vaultId: pairingDoc.vaultId,
        pairingId: pairingDoc.id,
      };
    }
    const vault = await this.getVaultById(pairingDoc.vaultId);
    if (!vault) {
      return { ok: false, reason: "vault_not_found" };
    }
    return { ok: true, pairingDoc, pairing: this.stripMeta(pairingDoc), vault };
  }

  async validatePairing({ codeHash, nowMs }) {
    return this.withLock(async () => {
      const checked = await this.checkPairingUnlocked(codeHash, nowMs);
      if (!checked.ok) return checked;
      return { ok: true, pairing: checked.pairing, vault: checked.vault };
    });
  }

  async redeemPairing({ codeHash, nowMs, createDevice }) {
    return this.withLock(async () => {
      const checked = await this.checkPairingUnlocked(codeHash, nowMs);
      if (!checked.ok) {
        return checked;
      }
      const { pairingDoc, vault } = checked;

      const device = createDevice(vault);
      pairingDoc.usedAt = device.createdAt;
      pairingDoc.usedByDeviceId = device.id;
      try {
        await this.putDoc(pairingDoc);
      } catch (error) {
        if (/** @type {any} */ (error).status === 409) {
          return {
            ok: false,
            reason: "used",
            vaultId: pairingDoc.vaultId,
            pairingId: pairingDoc.id,
          };
        }
        throw error;
      }

      await this.putDoc({ _id: `device:${device.id}`, type: "device", ...device });
      await this.putDoc({
        _id: `token:${device.tokenHash}`,
        type: "token_index",
        deviceId: device.id,
      });

      return { ok: true, vault, device, pairingId: pairingDoc.id };
    });
  }

  async appendAuditEvent(event) {
    return this.withLock(async () => {
      await this.putDoc({
        _id: `audit:${event.vaultId}:${event.createdAt}:${event.id}`,
        type: "audit",
        ...event,
      });
    });
  }

  async listAuditEvents(vaultId, limit = 50) {
    const docs = await this.listByPrefix(`audit:${vaultId}:`);
    return docs
      .map((doc) => this.stripMeta(doc))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  // --- AI Device Capabilities & Command Queue ---

  async upsertAiDeviceCapability(cap) {
    return this.withLock(async () => {
      const normalized = this.normalizeAiDeviceCapability(cap);
      const existing = await this.getDoc(`ai_cap:${normalized.deviceId}`);
      await this.putDoc({
        ...(existing ? { _rev: existing._rev } : {}),
        _id: `ai_cap:${normalized.deviceId}`,
        type: "ai_device_capability",
        ...normalized,
      });
      return normalized;
    });
  }

  async setAiDeviceOffline(deviceId, updatedAt) {
    return this.withLock(async () => {
      const existing = await this.getDoc(`ai_cap:${deviceId}`);
      if (!existing) return;
      existing.online = false;
      existing.updatedAt = updatedAt;
      await this.putDoc(existing);
    });
  }

  async listAiDeviceCapabilitiesForVault(vaultId) {
    const docs = await this.listByPrefix("ai_cap:");
    return docs
      .map((d) => this.normalizeAiDeviceCapability(this.stripMeta(d)))
      .filter((c) => c && c.vaultId === vaultId)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async createOrGetAiCommand(command) {
    return this.withLock(async () => {
      const existingIdx = await this.getDoc(`ai_cmd_idem:${command.clientId}:${command.idempotencyKey}`);
      if (existingIdx && existingIdx.commandId) {
        const existingCmd = await this.getDoc(`ai_cmd:${existingIdx.commandId}`);
        if (existingCmd) {
          return {
            created: false,
            command: this.normalizeAiCommand(this.stripMeta(existingCmd)),
          };
        }
      }
      const normalized = this.normalizeAiCommand(command);
      await this.putDoc({
        _id: `ai_cmd:${normalized.id}`,
        type: "ai_command",
        ...normalized,
      });
      await this.putDoc({
        _id: `ai_cmd_idem:${normalized.clientId}:${normalized.idempotencyKey}`,
        type: "ai_command_idem",
        commandId: normalized.id,
      });
      return { created: true, command: normalized };
    });
  }

  async getAiCommandById(commandId) {
    const doc = await this.getDoc(`ai_cmd:${commandId}`);
    return doc ? this.normalizeAiCommand(this.stripMeta(doc)) : null;
  }

  async listAiCommandsForVault(vaultId, limit = 50) {
    const docs = await this.listByPrefix("ai_cmd:");
    return docs
      .map((d) => this.normalizeAiCommand(this.stripMeta(d)))
      .filter((c) => c && c.vaultId === vaultId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  async listPendingAiCommandsForVault(vaultId, nowMs) {
    const docs = await this.listByPrefix("ai_cmd:");
    return docs
      .map((d) => this.normalizeAiCommand(this.stripMeta(d)))
      .filter(
        (c) =>
          c &&
          c.vaultId === vaultId &&
          (c.status === "queued" || c.status === "dispatched") &&
          Date.parse(c.expiresAt) > nowMs,
      )
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  async markAiCommandDispatched(commandId, targetDeviceId, updatedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return null;
      if (doc.status === "queued" || doc.status === "dispatched") {
        if (doc.status === "queued") doc.status = "dispatched";
        if (!doc.targetDeviceId) doc.targetDeviceId = targetDeviceId;
        doc.updatedAt = updatedAt;
        await this.putDoc(doc);
      }
      return this.normalizeAiCommand(this.stripMeta(doc));
    });
  }

  async claimAiCommand({ commandId, deviceId, nowMs }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      const nowIso = new Date(nowMs).toISOString();
      if (nowMs >= Date.parse(doc.expiresAt)) {
        if (doc.status === "queued" || doc.status === "dispatched") {
          doc.status = "timed_out";
          doc.errorCode = "expired";
          doc.updatedAt = nowIso;
          await this.putDoc(doc);
        }
        return { ok: false, reason: "expired" };
      }
      if (doc.status === "cancelled") {
        return { ok: false, reason: "cancelled" };
      }
      if (doc.claimedByDeviceId && doc.claimedByDeviceId !== deviceId) {
        return { ok: false, reason: "already_claimed" };
      }
      if (
        doc.status !== "queued" &&
        doc.status !== "dispatched" &&
        !(doc.status === "executing" && doc.claimedByDeviceId === deviceId)
      ) {
        return { ok: false, reason: "invalid_state", status: doc.status };
      }
      doc.status = "executing";
      doc.claimedByDeviceId = deviceId;
      doc.updatedAt = nowIso;
      await this.putDoc(doc);
      return { ok: true, command: this.normalizeAiCommand(this.stripMeta(doc)) };
    });
  }

  async finishAiCommand({
    commandId,
    deviceId = null,
    status,
    resultSummary = null,
    errorCode = null,
    errorMessage = null,
    updatedAt,
  }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (
        doc.status === "succeeded" ||
        doc.status === "failed" ||
        doc.status === "timed_out" ||
        doc.status === "cancelled"
      ) {
        return {
          ok: false,
          reason: "already_terminal",
          command: this.normalizeAiCommand(this.stripMeta(doc)),
        };
      }
      if (deviceId && doc.claimedByDeviceId && doc.claimedByDeviceId !== deviceId) {
        return { ok: false, reason: "wrong_device" };
      }
      doc.status = status;
      if (!doc.claimedByDeviceId && deviceId) doc.claimedByDeviceId = deviceId;
      doc.resultSummary = resultSummary;
      doc.errorCode = errorCode;
      doc.errorMessage = errorMessage;
      doc.updatedAt = updatedAt;
      await this.putDoc(doc);
      return { ok: true, command: this.normalizeAiCommand(this.stripMeta(doc)) };
    });
  }

  async cancelPendingAiCommandsForClient(clientId, updatedAt) {
    return this.withLock(async () => {
      const docs = await this.listByPrefix("ai_cmd:");
      const cancelledIds = [];
      for (const doc of docs) {
        if (
          doc.clientId === clientId &&
          (doc.status === "queued" || doc.status === "dispatched" || doc.status === "executing")
        ) {
          doc.status = "cancelled";
          doc.errorCode = "client_revoked";
          doc.errorMessage = "OAuth client revoked";
          doc.updatedAt = updatedAt;
          await this.putDoc(doc);
          cancelledIds.push(doc.id);
        }
      }
      return cancelledIds;
    });
  }

  // --- OAuth 2.1 & AI Connect Storage ---

  async createOAuthClient(client) {
    return this.withLock(async () => {
      const normalized = this.normalizeOAuthClient(client);
      await this.putDoc({
        _id: `oauth_client:${normalized.id}`,
        type: "oauth_client",
        ...normalized,
      });
      return normalized;
    });
  }

  async getOAuthClientById(clientId) {
    const doc = await this.getDoc(`oauth_client:${clientId}`);
    return doc ? this.normalizeOAuthClient(this.stripMeta(doc)) : null;
  }

  async listOAuthClients() {
    const docs = await this.listByPrefix("oauth_client:");
    return docs
      .map((doc) => this.normalizeOAuthClient(this.stripMeta(doc)))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async createOAuthApprovalSession(session) {
    return this.withLock(async () => {
      const normalized = this.normalizeOAuthApprovalSession(session);
      await this.putDoc({
        _id: `oauth_approval:${normalized.codeHash}`,
        type: "oauth_approval_session",
        ...normalized,
      });
      return normalized;
    });
  }

  async redeemOAuthApprovalSession({ codeHash, nowMs }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_approval:${codeHash}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (doc.revokedAt !== null && doc.revokedAt !== undefined) {
        return { ok: false, reason: "revoked" };
      }
      if (doc.usedAt !== null && doc.usedAt !== undefined) {
        return { ok: false, reason: "used" };
      }
      if (nowMs >= Date.parse(doc.expiresAt)) {
        return { ok: false, reason: "expired" };
      }
      const deviceDoc = await this.getDoc(`device:${doc.createdByDeviceId}`);
      if (!deviceDoc || (deviceDoc.revokedAt !== null && deviceDoc.revokedAt !== undefined)) {
        return { ok: false, reason: "revoked" };
      }
      const vaultDoc = await this.getDoc(`vault:${doc.vaultId}`);
      if (!vaultDoc) {
        return { ok: false, reason: "vault_not_found" };
      }

      doc.usedAt = new Date(nowMs).toISOString();
      await this.putDoc(doc);
      return {
        ok: true,
        session: this.normalizeOAuthApprovalSession(this.stripMeta(doc)),
        vault: { ...this.stripMeta(vaultDoc), e2ee: vaultDoc.e2ee ?? null },
      };
    });
  }

  async createOAuthAuthorization(authz) {
    return this.withLock(async () => {
      const normalized = this.normalizeOAuthAuthorization(authz);
      await this.putDoc({
        _id: `oauth_authz:${normalized.id}`,
        type: "oauth_authorization",
        ...normalized,
      });
      return normalized;
    });
  }

  async getOAuthAuthorizationById(authorizationId) {
    const doc = await this.getDoc(`oauth_authz:${authorizationId}`);
    return doc ? this.normalizeOAuthAuthorization(this.stripMeta(doc)) : null;
  }

  async listOAuthAuthorizationsForVault(vaultId) {
    const docs = await this.listByPrefix("oauth_authz:");
    return docs
      .map((doc) => this.normalizeOAuthAuthorization(this.stripMeta(doc)))
      .filter((authz) => authz && authz.vaultIds.includes(vaultId))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async updateOAuthAuthorizationScopes(authorizationId, scopes, updatedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_authz:${authorizationId}`);
      if (!doc || (doc.revokedAt !== null && doc.revokedAt !== undefined)) {
        return null;
      }
      doc.scopes = [...scopes];
      doc.updatedAt = updatedAt;
      await this.putDoc(doc);

      const tokenDocs = await this.listByPrefix("oauth_token:");
      for (const tokDoc of tokenDocs) {
        if (tokDoc.authorizationId === authorizationId && !tokDoc.revokedAt) {
          tokDoc.revokedAt = updatedAt;
          await this.putDoc(tokDoc);
        }
      }
      return this.normalizeOAuthAuthorization(this.stripMeta(doc));
    });
  }

  async revokeOAuthAuthorization(authorizationId, revokedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_authz:${authorizationId}`);
      if (!doc) return null;
      if (!doc.revokedAt) doc.revokedAt = revokedAt;
      doc.updatedAt = revokedAt;
      await this.putDoc(doc);

      const tokenDocs = await this.listByPrefix("oauth_token:");
      for (const tokDoc of tokenDocs) {
        if (tokDoc.authorizationId === authorizationId && !tokDoc.revokedAt) {
          tokDoc.revokedAt = revokedAt;
          await this.putDoc(tokDoc);
        }
      }
      return this.normalizeOAuthAuthorization(this.stripMeta(doc));
    });
  }

  async revokeOAuthClientAndGrants(clientId, revokedAt) {
    return this.withLock(async () => {
      const clientDoc = await this.getDoc(`oauth_client:${clientId}`);
      if (!clientDoc) return null;
      if (!clientDoc.revokedAt) {
        clientDoc.revokedAt = revokedAt;
        await this.putDoc(clientDoc);
      }

      const authzDocs = await this.listByPrefix("oauth_authz:");
      for (const authzDoc of authzDocs) {
        if (authzDoc.clientId === clientId) {
          if (!authzDoc.revokedAt) authzDoc.revokedAt = revokedAt;
          authzDoc.updatedAt = revokedAt;
          await this.putDoc(authzDoc);
        }
      }

      const tokenDocs = await this.listByPrefix("oauth_token:");
      for (const tokDoc of tokenDocs) {
        if (tokDoc.clientId === clientId && !tokDoc.revokedAt) {
          tokDoc.revokedAt = revokedAt;
          await this.putDoc(tokDoc);
        }
      }
      return this.normalizeOAuthClient(this.stripMeta(clientDoc));
    });
  }

  async createOAuthAuthCode(record) {
    return this.withLock(async () => {
      const normalized = this.normalizeOAuthAuthCode(record);
      await this.putDoc({
        _id: `oauth_code:${normalized.codeHash}`,
        type: "oauth_auth_code",
        ...normalized,
      });
      return normalized;
    });
  }

  async redeemOAuthAuthCode({ codeHash, clientId, redirectUri, nowMs }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_code:${codeHash}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (doc.usedAt !== null && doc.usedAt !== undefined) {
        const revokedAt = new Date(nowMs).toISOString();
        const tokenDocs = await this.listByPrefix("oauth_token:");
        for (const tokDoc of tokenDocs) {
          if (tokDoc.authorizationId === doc.authorizationId && !tokDoc.revokedAt) {
            tokDoc.revokedAt = revokedAt;
            await this.putDoc(tokDoc);
          }
        }
        return { ok: false, reason: "used", authorizationId: doc.authorizationId };
      }
      if (doc.clientId !== clientId || doc.redirectUri !== redirectUri) {
        return { ok: false, reason: "mismatch" };
      }
      if (nowMs >= Date.parse(doc.expiresAt)) {
        return { ok: false, reason: "expired" };
      }

      doc.usedAt = new Date(nowMs).toISOString();
      await this.putDoc(doc);
      return { ok: true, code: this.normalizeOAuthAuthCode(this.stripMeta(doc)) };
    });
  }

  async createOAuthTokenPair({ accessToken, refreshToken }) {
    return this.withLock(async () => {
      for (const tok of [accessToken, refreshToken]) {
        const normalized = this.normalizeOAuthToken(tok);
        await this.putDoc({
          _id: `oauth_token:${normalized.tokenHash}`,
          type: "oauth_token",
          ...normalized,
        });
      }
    });
  }

  async getOAuthTokenByHash(tokenHash) {
    const doc = await this.getDoc(`oauth_token:${tokenHash}`);
    return doc ? this.normalizeOAuthToken(this.stripMeta(doc)) : null;
  }

  async rotateOAuthRefreshToken({ refreshTokenHash, newAccessToken, newRefreshToken, nowMs }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_token:${refreshTokenHash}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (doc.tokenType !== "refresh") return { ok: false, reason: "invalid_type" };
      const nowIso = new Date(nowMs).toISOString();

      if (doc.rotatedAt || doc.revokedAt) {
        const tokenDocs = await this.listByPrefix("oauth_token:");
        for (const tokDoc of tokenDocs) {
          if (tokDoc.familyId === doc.familyId && !tokDoc.revokedAt) {
            tokDoc.revokedAt = nowIso;
            await this.putDoc(tokDoc);
          }
        }
        const authzDoc = await this.getDoc(`oauth_authz:${doc.authorizationId}`);
        if (authzDoc) {
          if (!authzDoc.revokedAt) authzDoc.revokedAt = nowIso;
          authzDoc.updatedAt = nowIso;
          await this.putDoc(authzDoc);
        }
        return {
          ok: false,
          reason: "token_reuse_detected",
          familyId: doc.familyId,
          clientId: doc.clientId,
          authorizationId: doc.authorizationId,
          vaultIds: Array.isArray(doc.vaultIds) ? doc.vaultIds : [],
        };
      }

      if (nowMs >= Date.parse(doc.expiresAt)) {
        return { ok: false, reason: "expired" };
      }

      const clientDoc = await this.getDoc(`oauth_client:${doc.clientId}`);
      const authzDoc = await this.getDoc(`oauth_authz:${doc.authorizationId}`);
      if (!clientDoc || clientDoc.revokedAt || !authzDoc || authzDoc.revokedAt) {
        return { ok: false, reason: "revoked" };
      }

      doc.rotatedAt = nowIso;
      await this.putDoc(doc);
      for (const tok of [newAccessToken, newRefreshToken]) {
        const normalized = this.normalizeOAuthToken(tok);
        await this.putDoc({
          _id: `oauth_token:${normalized.tokenHash}`,
          type: "oauth_token",
          ...normalized,
        });
      }
      return {
        ok: true,
        authorization: this.normalizeOAuthAuthorization(this.stripMeta(authzDoc)),
        client: this.normalizeOAuthClient(this.stripMeta(clientDoc)),
      };
    });
  }

  async revokeOAuthToken({ tokenHash, clientId = null, revokedAt }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`oauth_token:${tokenHash}`);
      if (!doc || (clientId && doc.clientId !== clientId)) {
        return false;
      }
      if (doc.tokenType === "refresh") {
        const tokenDocs = await this.listByPrefix("oauth_token:");
        for (const tokDoc of tokenDocs) {
          if (tokDoc.familyId === doc.familyId && !tokDoc.revokedAt) {
            tokDoc.revokedAt = revokedAt;
            await this.putDoc(tokDoc);
          }
        }
      } else if (!doc.revokedAt) {
        doc.revokedAt = revokedAt;
        await this.putDoc(doc);
      }
      return true;
    });
  }

  async appendAiAuditEvent(event) {
    return this.withLock(async () => {
      const normalized = this.normalizeAiAudit(event);
      await this.putDoc({
        _id: `ai_audit:${normalized.createdAt}:${normalized.id}`,
        type: "ai_audit",
        ...normalized,
      });
    });
  }

  async listAiAuditEvents({ vaultId = null, clientId = null, limit = 50 } = {}) {
    const docs = await this.listByPrefix("ai_audit:");
    return docs
      .map((doc) => this.normalizeAiAudit(this.stripMeta(doc)))
      .filter((ev) => {
        if (vaultId && ev.vaultId !== vaultId) return false;
        if (clientId && ev.clientId !== clientId) return false;
        return true;
      })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  // --- AI Device Capabilities & Command Queue ---

  async upsertAiDeviceCapability(cap) {
    return this.withLock(async () => {
      const normalized = this.normalizeAiDeviceCapability(cap);
      const existing = await this.getDoc(`ai_cap:${normalized.deviceId}`);
      await this.putDoc({
        ...(existing ? { _rev: existing._rev } : {}),
        _id: `ai_cap:${normalized.deviceId}`,
        type: "ai_device_capability",
        ...normalized,
      });
      return normalized;
    });
  }

  async setAiDeviceOffline(deviceId, updatedAt) {
    return this.withLock(async () => {
      const existing = await this.getDoc(`ai_cap:${deviceId}`);
      if (!existing) return;
      existing.online = false;
      existing.updatedAt = updatedAt;
      await this.putDoc(existing);
    });
  }

  async listAiDeviceCapabilitiesForVault(vaultId) {
    const docs = await this.listByPrefix("ai_cap:");
    return docs
      .map((d) => this.normalizeAiDeviceCapability(this.stripMeta(d)))
      .filter((c) => c && c.vaultId === vaultId)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async createOrGetAiCommand(command) {
    return this.withLock(async () => {
      const existingIdx = await this.getDoc(`ai_cmd_idem:${command.clientId}:${command.idempotencyKey}`);
      if (existingIdx && existingIdx.commandId) {
        const existingCmd = await this.getDoc(`ai_cmd:${existingIdx.commandId}`);
        if (existingCmd) {
          return {
            created: false,
            command: this.normalizeAiCommand(this.stripMeta(existingCmd)),
          };
        }
      }
      const normalized = this.normalizeAiCommand(command);
      await this.putDoc({
        _id: `ai_cmd:${normalized.id}`,
        type: "ai_command",
        ...normalized,
      });
      await this.putDoc({
        _id: `ai_cmd_idem:${normalized.clientId}:${normalized.idempotencyKey}`,
        type: "ai_command_idem",
        commandId: normalized.id,
      });
      return { created: true, command: normalized };
    });
  }

  async getAiCommandById(commandId) {
    const doc = await this.getDoc(`ai_cmd:${commandId}`);
    return doc ? this.normalizeAiCommand(this.stripMeta(doc)) : null;
  }

  async listAiCommandsForVault(vaultId, limit = 50) {
    const docs = await this.listByPrefix("ai_cmd:");
    return docs
      .map((d) => this.normalizeAiCommand(this.stripMeta(d)))
      .filter((c) => c && c.vaultId === vaultId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  async listPendingAiCommandsForVault(vaultId, nowMs) {
    const docs = await this.listByPrefix("ai_cmd:");
    return docs
      .map((d) => this.normalizeAiCommand(this.stripMeta(d)))
      .filter(
        (c) =>
          c &&
          c.vaultId === vaultId &&
          (c.status === "queued" || c.status === "dispatched") &&
          Date.parse(c.expiresAt) > nowMs,
      )
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  async markAiCommandDispatched(commandId, targetDeviceId, updatedAt) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return null;
      if (doc.status === "queued" || doc.status === "dispatched") {
        if (doc.status === "queued") doc.status = "dispatched";
        if (!doc.targetDeviceId) doc.targetDeviceId = targetDeviceId;
        doc.updatedAt = updatedAt;
        await this.putDoc(doc);
      }
      return this.normalizeAiCommand(this.stripMeta(doc));
    });
  }

  async claimAiCommand({ commandId, deviceId, nowMs }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      const nowIso = new Date(nowMs).toISOString();
      if (nowMs >= Date.parse(doc.expiresAt)) {
        if (doc.status === "queued" || doc.status === "dispatched") {
          doc.status = "timed_out";
          doc.errorCode = "expired";
          doc.updatedAt = nowIso;
          await this.putDoc(doc);
        }
        return { ok: false, reason: "expired" };
      }
      if (doc.status === "cancelled") {
        return { ok: false, reason: "cancelled" };
      }
      if (doc.claimedByDeviceId && doc.claimedByDeviceId !== deviceId) {
        return { ok: false, reason: "already_claimed" };
      }
      if (
        doc.status !== "queued" &&
        doc.status !== "dispatched" &&
        !(doc.status === "executing" && doc.claimedByDeviceId === deviceId)
      ) {
        return { ok: false, reason: "invalid_state", status: doc.status };
      }
      doc.status = "executing";
      doc.claimedByDeviceId = deviceId;
      doc.updatedAt = nowIso;
      await this.putDoc(doc);
      return { ok: true, command: this.normalizeAiCommand(this.stripMeta(doc)) };
    });
  }

  async finishAiCommand({
    commandId,
    deviceId = null,
    status,
    resultSummary = null,
    errorCode = null,
    errorMessage = null,
    updatedAt,
  }) {
    return this.withLock(async () => {
      const doc = await this.getDoc(`ai_cmd:${commandId}`);
      if (!doc) return { ok: false, reason: "not_found" };
      if (
        doc.status === "succeeded" ||
        doc.status === "failed" ||
        doc.status === "timed_out" ||
        doc.status === "cancelled"
      ) {
        return {
          ok: false,
          reason: "already_terminal",
          command: this.normalizeAiCommand(this.stripMeta(doc)),
        };
      }
      if (deviceId && doc.claimedByDeviceId && doc.claimedByDeviceId !== deviceId) {
        return { ok: false, reason: "wrong_device" };
      }
      doc.status = status;
      if (!doc.claimedByDeviceId && deviceId) doc.claimedByDeviceId = deviceId;
      doc.resultSummary = resultSummary;
      doc.errorCode = errorCode;
      doc.errorMessage = errorMessage;
      doc.updatedAt = updatedAt;
      await this.putDoc(doc);
      return { ok: true, command: this.normalizeAiCommand(this.stripMeta(doc)) };
    });
  }

  async cancelPendingAiCommandsForClient(clientId, updatedAt) {
    return this.withLock(async () => {
      const docs = await this.listByPrefix("ai_cmd:");
      const cancelledIds = [];
      for (const doc of docs) {
        if (
          doc.clientId === clientId &&
          (doc.status === "queued" || doc.status === "dispatched" || doc.status === "executing")
        ) {
          doc.status = "cancelled";
          doc.errorCode = "client_revoked";
          doc.errorMessage = "OAuth client revoked";
          doc.updatedAt = updatedAt;
          await this.putDoc(doc);
          cancelledIds.push(doc.id);
        }
      }
      return cancelledIds;
    });
  }

  async putBlob(vaultId, sha256, buffer) {
    const docId = `blob:${vaultId}:${sha256}`;
    return this.withLock(async () => {
      const existing = await this.getDoc(docId);
      if (existing && existing._attachments?.content) {
        return { created: false };
      }
      const meta = existing ?? (await this.putDoc({ _id: docId, type: "blob", vaultId, sha256 }));
      const rev = existing ? existing._rev : meta.rev;
      const response = await fetch(
        `${this.baseUrl}/${encodeURIComponent(this.dbName)}/${encodeURIComponent(docId)}/content?rev=${encodeURIComponent(rev)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/octet-stream",
            ...(this.authHeader ? { Authorization: this.authHeader } : {}),
          },
          body: buffer,
        },
      );
      if (!response.ok) {
        throw new Error(`CouchDB attachment PUT ${docId} failed (${response.status})`);
      }
      return { created: true };
    });
  }

  async hasBlob(vaultId, sha256) {
    const doc = await this.getDoc(`blob:${vaultId}:${sha256}`);
    return Boolean(doc && doc._attachments?.content);
  }

  async getBlob(vaultId, sha256) {
    const docId = `blob:${vaultId}:${sha256}`;
    const response = await fetch(
      `${this.baseUrl}/${encodeURIComponent(this.dbName)}/${encodeURIComponent(docId)}/content`,
      {
        method: "GET",
        headers: this.authHeader ? { Authorization: this.authHeader } : {},
      },
    );
    if (response.status === 404) return null;
    if (!response.ok) {
      throw new Error(`CouchDB attachment GET ${docId} failed (${response.status})`);
    }
    return Buffer.from(await response.arrayBuffer());
  }

  async listChanges(vaultId, sinceSeq, limit) {
    const cursorDoc = await this.getDoc(`cursor:${vaultId}`);
    const latestSeq = cursorDoc ? cursorDoc.lastSeq : 0;
    const docs = await this.listByPrefix(`file:${vaultId}:`);
    const filtered = docs
      .map((doc) => {
        const stripped = this.stripMeta(doc);
        return { ...stripped, encryptedMeta: stripped.encryptedMeta ?? null };
      })
      .filter((file) => file.seq > sinceSeq)
      .sort((a, b) => a.seq - b.seq);

    const hasMore = filtered.length > limit;
    return {
      latestSeq,
      hasMore,
      changes: hasMore ? filtered.slice(0, limit) : filtered,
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

    return this.withLock(async () => {
      const cursorId = `cursor:${vaultId}`;
      const cursorDoc = (await this.getDoc(cursorId)) ?? {
        _id: cursorId,
        type: "cursor",
        vaultId,
        lastSeq: 0,
      };
      const allDocs = await this.listByPrefix(`file:${vaultId}:`);
      const byIdDoc = fileId ? allDocs.find((doc) => doc.fileId === fileId) ?? null : null;
      const byPathDocs = allDocs
        .filter((doc) => doc.path === targetPath)
        .sort((a, b) => b.seq - a.seq);
      const activeAtPathDoc = byPathDocs.find((doc) => doc.deletedAt === null) ?? null;
      const latestAtPathDoc = byPathDocs[0] ?? null;
      const nextSeq = cursorDoc.lastSeq + 1;

      if (op === "upsert") {
        if (expectedRevision === 0) {
          if (byIdDoc && byIdDoc.deletedAt === null) {
            if (byIdDoc.contentHash === contentHash && byIdDoc.path === targetPath) {
              return { ok: true, file: this.stripMeta(byIdDoc), convergent: true };
            }
            return { ok: false, reason: "conflict", serverRecord: this.stripMeta(byIdDoc) };
          }
          if (activeAtPathDoc) {
            if (activeAtPathDoc.contentHash === contentHash) {
              return { ok: true, file: this.stripMeta(activeAtPathDoc), convergent: true };
            }
            return { ok: false, reason: "conflict", serverRecord: this.stripMeta(activeAtPathDoc) };
          }

          const baseRevision = latestAtPathDoc ? latestAtPathDoc.revision : 0;
          const resolvedId = latestAtPathDoc ? latestAtPathDoc.fileId : newFileId;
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

          await this.putDoc({
            ...(latestAtPathDoc ? { _rev: latestAtPathDoc._rev } : {}),
            _id: `file:${vaultId}:${resolvedId}`,
            type: "file",
            ...record,
          });
          cursorDoc.lastSeq = nextSeq;
          await this.putDoc(cursorDoc);
          return { ok: true, file: record };
        }

        const targetDoc = byIdDoc ?? latestAtPathDoc;
        if (!targetDoc) {
          return { ok: false, reason: "conflict", serverRecord: null };
        }
        if (targetDoc.revision !== expectedRevision) {
          if (
            targetDoc.deletedAt === null &&
            targetDoc.contentHash === contentHash &&
            targetDoc.path === targetPath
          ) {
            return { ok: true, file: this.stripMeta(targetDoc), convergent: true };
          }
          return { ok: false, reason: "conflict", serverRecord: this.stripMeta(targetDoc) };
        }
        if (activeAtPathDoc && activeAtPathDoc.fileId !== targetDoc.fileId) {
          return { ok: false, reason: "conflict", serverRecord: this.stripMeta(activeAtPathDoc) };
        }

        for (const stale of byPathDocs) {
          if (stale.fileId !== targetDoc.fileId && stale.deletedAt !== null) {
            await this.deleteDoc(stale._id, stale._rev);
          }
        }

        const updated = {
          fileId: targetDoc.fileId,
          vaultId,
          path: targetPath,
          revision: targetDoc.revision + 1,
          seq: nextSeq,
          contentHash,
          size,
          mtimeMs,
          encryptedMeta: encryptedMeta ?? null,
          deletedAt: null,
          updatedAt: nowIso,
          updatedByDeviceId: deviceId,
        };
        await this.putDoc({
          _rev: targetDoc._rev,
          _id: targetDoc._id,
          type: "file",
          ...updated,
        });
        cursorDoc.lastSeq = nextSeq;
        await this.putDoc(cursorDoc);
        return { ok: true, file: updated };
      }

      const targetDoc = byIdDoc ?? latestAtPathDoc;
      if (!targetDoc) {
        return { ok: false, reason: "not_found" };
      }
      if (targetDoc.deletedAt !== null) {
        return { ok: true, file: this.stripMeta(targetDoc), convergent: true };
      }
      if (expectedRevision > 0 && targetDoc.revision !== expectedRevision) {
        return { ok: false, reason: "conflict", serverRecord: this.stripMeta(targetDoc) };
      }

      const tombstone = {
        fileId: targetDoc.fileId,
        vaultId,
        path: targetDoc.path,
        revision: targetDoc.revision + 1,
        seq: nextSeq,
        contentHash: null,
        size: 0,
        mtimeMs: 0,
        encryptedMeta: null,
        deletedAt: nowIso,
        updatedAt: nowIso,
        updatedByDeviceId: deviceId,
      };
      await this.putDoc({
        _rev: targetDoc._rev,
        _id: targetDoc._id,
        type: "file",
        ...tombstone,
      });
      cursorDoc.lastSeq = nextSeq;
      await this.putDoc(cursorDoc);
      return { ok: true, file: tombstone };
    });
  }

  async exportSnapshot() {
    const vaults = (await this.listByPrefix("vault:")).map((d) => {
      const stripped = this.stripMeta(d);
      return { ...stripped, e2ee: stripped.e2ee ?? null };
    });
    const devices = (await this.listByPrefix("device:")).map((d) =>
      this.normalizeDevice(this.stripMeta(d)),
    );
    const pairings = (await this.listByPrefix("pairing:")).map((d) => this.stripMeta(d));
    const files = (await this.listByPrefix("file:")).map((d) => {
      const stripped = this.stripMeta(d);
      return { ...stripped, encryptedMeta: stripped.encryptedMeta ?? null };
    });
    const auditEvents = (await this.listByPrefix("audit:")).map((d) => this.stripMeta(d));
    const keyEnvelopes = (await this.listByPrefix("envelope:")).map((d) => this.stripMeta(d));
    const cursors = (await this.listByPrefix("cursor:")).map((d) => this.stripMeta(d));
    const oauthClients = (await this.listByPrefix("oauth_client:")).map((d) =>
      this.normalizeOAuthClient(this.stripMeta(d)),
    );
    const oauthApprovalSessions = (await this.listByPrefix("oauth_approval:")).map((d) =>
      this.normalizeOAuthApprovalSession(this.stripMeta(d)),
    );
    const oauthAuthorizations = (await this.listByPrefix("oauth_authz:")).map((d) =>
      this.normalizeOAuthAuthorization(this.stripMeta(d)),
    );
    const oauthAuthCodes = (await this.listByPrefix("oauth_code:")).map((d) =>
      this.normalizeOAuthAuthCode(this.stripMeta(d)),
    );
    const oauthTokens = (await this.listByPrefix("oauth_token:")).map((d) =>
      this.normalizeOAuthToken(this.stripMeta(d)),
    );
    const aiAuditEvents = (await this.listByPrefix("ai_audit:")).map((d) =>
      this.normalizeAiAudit(this.stripMeta(d)),
    );
    const aiDeviceCapabilities = (await this.listByPrefix("ai_cap:")).map((d) =>
      this.normalizeAiDeviceCapability(this.stripMeta(d)),
    );
    const aiCommands = (await this.listByPrefix("ai_cmd:")).map((d) =>
      this.normalizeAiCommand(this.stripMeta(d)),
    );
    const blobDocs = await this.listByPrefix("blob:");

    const blobs = [];
    for (const blobDoc of blobDocs) {
      const data = await this.getBlob(blobDoc.vaultId, blobDoc.sha256);
      if (data) {
        blobs.push({ vaultId: blobDoc.vaultId, sha256: blobDoc.sha256, data });
      }
    }

    return {
      vaults: vaults.sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      devices: devices.sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      pairings: pairings.sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      files: files.sort((a, b) => a.seq - b.seq),
      auditEvents: auditEvents.sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      keyEnvelopes: keyEnvelopes.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      cursors: cursors.sort((a, b) => a.vaultId.localeCompare(b.vaultId)),
      oauthClients: oauthClients.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      oauthApprovalSessions: oauthApprovalSessions.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      oauthAuthorizations: oauthAuthorizations.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      oauthAuthCodes: oauthAuthCodes.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.codeHash.localeCompare(b.codeHash),
      ),
      oauthTokens: oauthTokens.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.tokenHash.localeCompare(b.tokenHash),
      ),
      aiAuditEvents: aiAuditEvents.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      aiDeviceCapabilities: aiDeviceCapabilities.sort((a, b) =>
        a.deviceId.localeCompare(b.deviceId),
      ),
      aiCommands: aiCommands.sort(
        (a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id),
      ),
      blobs: blobs.sort((a, b) =>
        `${a.vaultId}:${a.sha256}`.localeCompare(`${b.vaultId}:${b.sha256}`),
      ),
    };
  }

  async importSnapshot(snapshot) {
    for (const blob of snapshot.blobs ?? []) {
      await this.putBlob(blob.vaultId, blob.sha256, blob.data);
    }

    return this.withLock(async () => {
      const upsert = async (id, type, payload) => {
        const existing = await this.getDoc(id);
        await this.putDoc({
          ...(existing ? { _rev: existing._rev } : {}),
          _id: id,
          type,
          ...payload,
        });
      };

      for (const vault of snapshot.vaults) {
        await upsert(`vault:${vault.id}`, "vault", { ...vault, e2ee: vault.e2ee ?? null });
      }
      for (const cursor of snapshot.cursors ?? []) {
        await upsert(`cursor:${cursor.vaultId}`, "cursor", cursor);
      }
      for (const device of snapshot.devices) {
        await upsert(`device:${device.id}`, "device", this.normalizeDevice(device));
        await upsert(`token:${device.tokenHash}`, "token_index", { deviceId: device.id });
      }
      for (const pairing of snapshot.pairings) {
        await upsert(`pairing:${pairing.codeHash}`, "pairing", pairing);
      }
      for (const file of snapshot.files ?? []) {
        await upsert(`file:${file.vaultId}:${file.fileId}`, "file", {
          ...file,
          encryptedMeta: file.encryptedMeta ?? null,
        });
      }
      for (const ev of snapshot.auditEvents ?? []) {
        await upsert(`audit:${ev.vaultId}:${ev.createdAt}:${ev.id}`, "audit", ev);
      }
      for (const env of snapshot.keyEnvelopes ?? []) {
        await upsert(`envelope:${env.vaultId}:${env.id}`, "key_envelope", env);
      }
      for (const client of snapshot.oauthClients ?? []) {
        await upsert(`oauth_client:${client.id}`, "oauth_client", this.normalizeOAuthClient(client));
      }
      for (const sess of snapshot.oauthApprovalSessions ?? []) {
        await upsert(
          `oauth_approval:${sess.codeHash}`,
          "oauth_approval_session",
          this.normalizeOAuthApprovalSession(sess),
        );
      }
      for (const authz of snapshot.oauthAuthorizations ?? []) {
        await upsert(
          `oauth_authz:${authz.id}`,
          "oauth_authorization",
          this.normalizeOAuthAuthorization(authz),
        );
      }
      for (const code of snapshot.oauthAuthCodes ?? []) {
        await upsert(
          `oauth_code:${code.codeHash}`,
          "oauth_auth_code",
          this.normalizeOAuthAuthCode(code),
        );
      }
      for (const tok of snapshot.oauthTokens ?? []) {
        await upsert(
          `oauth_token:${tok.tokenHash}`,
          "oauth_token",
          this.normalizeOAuthToken(tok),
        );
      }
      for (const ev of snapshot.aiAuditEvents ?? []) {
        await upsert(`ai_audit:${ev.createdAt}:${ev.id}`, "ai_audit", this.normalizeAiAudit(ev));
      }
      for (const cap of snapshot.aiDeviceCapabilities ?? []) {
        await upsert(
          `ai_cap:${cap.deviceId}`,
          "ai_device_capability",
          this.normalizeAiDeviceCapability(cap),
        );
      }
      for (const cmd of snapshot.aiCommands ?? []) {
        const normalized = this.normalizeAiCommand(cmd);
        await upsert(`ai_cmd:${normalized.id}`, "ai_command", normalized);
        await upsert(
          `ai_cmd_idem:${normalized.clientId}:${normalized.idempotencyKey}`,
          "ai_command_idem",
          { commandId: normalized.id },
        );
      }
    });
  }
}
