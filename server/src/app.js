import Fastify from "fastify";
import {
  constantTimeEqual,
  generateDeviceToken,
  generateId,
  generatePairingCode,
  normalizePairingCode,
  sha256Hex,
} from "./crypto.js";
import { PairingRateLimiter } from "./rate-limit.js";
import { createStore } from "./store/index.js";
import { registerWebsocket } from "./ws.js";

const VALID_PLATFORMS = new Set(["desktop", "android", "ios", "unknown"]);
const DEFAULT_PAIRING_TTL_SECONDS = 300;
const MIN_PAIRING_TTL_SECONDS = 30;
const MAX_PAIRING_TTL_SECONDS = 600;
const LAST_SEEN_PERSIST_INTERVAL_MS = 60_000;
const DEFAULT_MAX_FILE_BYTES = 25 * 1024 * 1024;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const MAX_ENCRYPTED_META_LEN = 4096;

function extractBearerToken(request) {
  const auth = request.headers.authorization;
  if (typeof auth !== "string") return "";
  if (!auth.startsWith("Bearer ")) return "";
  return auth.slice(7).trim();
}

function parseLabel(value, fieldName) {
  if (typeof value !== "string") {
    return { ok: false, message: `${fieldName} must be a string.` };
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > 100) {
    return { ok: false, message: `${fieldName} must be between 1 and 100 characters.` };
  }
  return { ok: true, value: trimmed };
}

function parsePlatform(value) {
  if (value === undefined || value === null || value === "") {
    return { ok: true, value: "unknown" };
  }
  if (typeof value !== "string" || !VALID_PLATFORMS.has(value)) {
    return { ok: false, message: "platform must be desktop, android, ios, or unknown." };
  }
  return { ok: true, value };
}

function parseE2eeConfig(value) {
  if (value === undefined || value === null) {
    return { ok: true, value: null };
  }
  if (typeof value !== "object") {
    return { ok: false, message: "e2ee must be an object." };
  }
  const obj = /** @type {Record<string, unknown>} */ (value);
  if (obj.enabled !== true) {
    return { ok: false, message: "e2ee.enabled must be true when providing e2ee config." };
  }
  if (obj.kdf !== "pbkdf2-sha256") {
    return { ok: false, message: "e2ee.kdf must be pbkdf2-sha256." };
  }
  if (
    typeof obj.iterations !== "number" ||
    !Number.isInteger(obj.iterations) ||
    obj.iterations < 100_000 ||
    obj.iterations > 2_000_000
  ) {
    return {
      ok: false,
      message: "e2ee.iterations must be an integer between 100000 and 2000000.",
    };
  }
  if (typeof obj.salt !== "string" || obj.salt.length < 16 || obj.salt.length > 128) {
    return { ok: false, message: "e2ee.salt is invalid." };
  }
  if (
    typeof obj.keyCheck !== "string" ||
    obj.keyCheck.length < 16 ||
    obj.keyCheck.length > 256
  ) {
    return { ok: false, message: "e2ee.keyCheck is invalid." };
  }
  return {
    ok: true,
    value: {
      enabled: true,
      kdf: "pbkdf2-sha256",
      iterations: obj.iterations,
      salt: obj.salt,
      keyCheck: obj.keyCheck,
    },
  };
}

function validateVaultPath(raw) {
  if (typeof raw !== "string") {
    return { ok: false, message: "path must be a string." };
  }
  if (raw.length < 1 || raw.length > 512) {
    return { ok: false, message: "path must be between 1 and 512 characters." };
  }
  if (raw.includes("\0") || raw.includes("\\")) {
    return { ok: false, message: "path contains invalid characters." };
  }
  if (raw.startsWith("/") || raw.endsWith("/")) {
    return { ok: false, message: "path must be relative without leading or trailing slash." };
  }
  const segments = raw.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      return { ok: false, message: "path contains invalid segment." };
    }
  }
  return { ok: true, value: raw };
}

function toDeviceDto(device, currentDeviceId) {
  return {
    id: device.id,
    name: device.name,
    platform: device.platform,
    createdAt: device.createdAt,
    lastSeenAt: device.lastSeenAt,
    revokedAt: device.revokedAt,
    isCurrent: currentDeviceId !== null && device.id === currentDeviceId,
  };
}

function toVaultDto(vault) {
  return {
    id: vault.id,
    name: vault.name,
    createdAt: vault.createdAt,
    e2ee: vault.e2ee ?? null,
  };
}

/**
 * Build and initialize the Synora Fastify application.
 * @param {{
 *   apiKey: string,
 *   dataDir: string,
 *   dbDriver?: "sqlite" | "couchdb",
 *   couchdbUrl?: string,
 *   couchdbUser?: string,
 *   couchdbPassword?: string,
 *   couchdbDb?: string,
 *   store?: any,
 *   now?: () => number,
 *   logger?: boolean | object,
 *   pairRateLimitMax?: number,
 *   pairRateLimitWindowMs?: number,
 *   maxFileBytes?: number,
 * }} options
 */
export async function buildApp(options) {
  const { apiKey, dataDir } = options;
  const now = options.now ?? (() => Date.now());
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  if (!apiKey || apiKey.length < 32) {
    throw new Error("SYNORA_API_KEY must be set to a random value of at least 32 characters");
  }

  const loggerConfig =
    options.logger === false
      ? false
      : {
          redact: {
            paths: [
              "req.headers.authorization",
              "req.headers.cookie",
              "*.deviceToken",
              "*.pairingCode",
              "*.apiKey",
            ],
            censor: "[REDACTED]",
          },
          ...(typeof options.logger === "object" ? options.logger : {}),
        };

  const app = Fastify({ logger: loggerConfig, trustProxy: true, bodyLimit: maxFileBytes });

  app.addContentTypeParser(
    "application/octet-stream",
    { parseAs: "buffer", bodyLimit: maxFileBytes },
    (_request, body, done) => {
      done(null, body);
    },
  );

  app.addHook("onSend", async (request, reply, payload) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "no-referrer");
    if (request.url.startsWith("/api/")) {
      reply.header("Cache-Control", "no-store");
    }
    return payload;
  });

  const store =
    options.store ??
    createStore({
      driver: options.dbDriver ?? "sqlite",
      dataDir,
      couchdbUrl: options.couchdbUrl,
      couchdbUser: options.couchdbUser,
      couchdbPassword: options.couchdbPassword,
      couchdbDb: options.couchdbDb,
      now,
    });
  await store.init();

  app.addHook("onClose", async () => {
    await store.close();
  });

  const wsHub = await registerWebsocket(app, { store, now });

  const rateLimiter = new PairingRateLimiter({
    maxAttempts: options.pairRateLimitMax ?? 15,
    windowMs: options.pairRateLimitWindowMs ?? 60_000,
    now,
  });

  const vaultRateLimiter = new PairingRateLimiter({
    maxAttempts: options.pairRateLimitMax ?? 15,
    windowMs: options.pairRateLimitWindowMs ?? 60_000,
    now,
  });

  async function recordAudit(vaultId, eventType, { actorDeviceId = null, targetId = null, detail = null } = {}) {
    await store.appendAuditEvent({
      id: generateId("aud"),
      vaultId,
      eventType,
      actorDeviceId,
      targetId,
      detail,
      createdAt: new Date(now()).toISOString(),
    });
  }

  async function touchDeviceIfNeeded(device) {
    const currentMs = now();
    const lastSeenMs = device.lastSeenAt ? Date.parse(device.lastSeenAt) : 0;
    const nowIso = new Date(currentMs).toISOString();
    if (!lastSeenMs || currentMs - lastSeenMs >= LAST_SEEN_PERSIST_INTERVAL_MS) {
      await store.updateDeviceLastSeen(device.id, nowIso);
      device.lastSeenAt = nowIso;
    }
  }

  async function requireDeviceAuth(request, reply) {
    const token = extractBearerToken(request);
    if (!token) {
      reply.code(401).send({ error: "unauthorized", message: "Device credential required." });
      return null;
    }

    const device = await store.getDeviceByTokenHash(sha256Hex(token));
    if (!device) {
      reply.code(401).send({ error: "unauthorized", message: "Invalid device credential." });
      return null;
    }

    if (device.revokedAt !== null) {
      reply.code(401).send({ error: "device_revoked", message: "This device has been revoked." });
      return null;
    }

    const vault = await store.getVaultById(device.vaultId);
    if (!vault) {
      reply.code(401).send({ error: "unauthorized", message: "Vault not found for device." });
      return null;
    }

    await touchDeviceIfNeeded(device);
    return { device, vault };
  }

  app.get("/health", async (_request, reply) => {
    try {
      await store.ping();
      return { ok: true, service: "Synora" };
    } catch {
      return reply.code(503).send({ ok: false, service: "Synora" });
    }
  });

  app.get("/api/status", async (request, reply) => {
    const token = extractBearerToken(request);
    if (!token) {
      return reply.code(401).send({ error: "unauthorized", message: "Credential required." });
    }

    if (constantTimeEqual(token, apiKey)) {
      return {
        service: "Synora",
        milestone: "M7",
        status: "ready",
        syncEnabled: true,
        authType: "bootstrap",
      };
    }

    const device = await store.getDeviceByTokenHash(sha256Hex(token));
    if (!device) {
      return reply.code(401).send({ error: "unauthorized", message: "Invalid credential." });
    }
    if (device.revokedAt !== null) {
      return reply.code(401).send({ error: "device_revoked", message: "This device has been revoked." });
    }

    const vault = await store.getVaultById(device.vaultId);
    if (!vault) {
      return reply.code(401).send({ error: "unauthorized", message: "Vault not found." });
    }

    await touchDeviceIfNeeded(device);

    return {
      service: "Synora",
      milestone: "M7",
      status: "ready",
      syncEnabled: true,
      authType: "device",
      vault: toVaultDto(vault),
      device: toDeviceDto(device, device.id),
    };
  });

  app.post("/api/vaults", async (request, reply) => {
    const rateKey = request.ip || "unknown";
    if (!vaultRateLimiter.isAllowed(rateKey)) {
      return reply.code(429).send({
        error: "rate_limited",
        message: "Too many failed setup attempts. Please wait and try again.",
      });
    }

    const token = extractBearerToken(request);
    if (!token || !constantTimeEqual(token, apiKey)) {
      vaultRateLimiter.recordFailure(rateKey);
      return reply.code(401).send({ error: "unauthorized", message: "Valid server setup key required." });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const vaultNameRes = parseLabel(body.vaultName, "vaultName");
    if (!vaultNameRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: vaultNameRes.message });
    }
    const deviceNameRes = parseLabel(body.deviceName, "deviceName");
    if (!deviceNameRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: deviceNameRes.message });
    }
    const platformRes = parsePlatform(body.platform);
    if (!platformRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: platformRes.message });
    }
    const e2eeRes = parseE2eeConfig(body.e2ee);
    if (!e2eeRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: e2eeRes.message });
    }

    const createdAt = new Date(now()).toISOString();
    const vault = {
      id: generateId("vlt"),
      name: vaultNameRes.value,
      createdAt,
      e2ee: e2eeRes.value,
    };
    const deviceToken = generateDeviceToken();
    const device = {
      id: generateId("dev"),
      vaultId: vault.id,
      name: deviceNameRes.value,
      platform: platformRes.value,
      tokenHash: sha256Hex(deviceToken),
      createdAt,
      lastSeenAt: createdAt,
      revokedAt: null,
    };

    await store.createVaultWithDevice(vault, device);
    await recordAudit(vault.id, "vault_created", {
      actorDeviceId: device.id,
      targetId: vault.id,
      detail: vault.e2ee ? "e2ee_enabled" : "standard_vault",
    });

    request.log.info({ vaultId: vault.id, deviceId: device.id }, "Created vault and initial device");

    return reply.code(201).send({
      vault: toVaultDto(vault),
      device: toDeviceDto(device, device.id),
      deviceToken,
    });
  });

  app.post("/api/vault/e2ee", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const e2eeRes = parseE2eeConfig(request.body);
    if (!e2eeRes.ok || !e2eeRes.value) {
      return reply.code(400).send({
        error: "invalid_request",
        message: e2eeRes.ok ? "e2ee config is required." : e2eeRes.message,
      });
    }

    const result = await store.setVaultE2ee(auth.vault.id, e2eeRes.value);
    if (!result.ok) {
      if (result.reason === "already_enabled") {
        return reply.code(409).send({
          error: "e2ee_already_enabled",
          message: "End-to-end encryption is already enabled on this vault.",
        });
      }
      return reply.code(404).send({ error: "vault_not_found", message: "Vault not found." });
    }

    await recordAudit(auth.vault.id, "e2ee_enabled", {
      actorDeviceId: auth.device.id,
      targetId: auth.vault.id,
      detail: `${e2eeRes.value.kdf}:${e2eeRes.value.iterations}`,
    });

    return { vault: toVaultDto(result.vault) };
  });

  app.post("/api/pair/start", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    let ttlSeconds = DEFAULT_PAIRING_TTL_SECONDS;
    if (body.ttlSeconds !== undefined) {
      if (
        typeof body.ttlSeconds !== "number" ||
        !Number.isInteger(body.ttlSeconds) ||
        body.ttlSeconds < MIN_PAIRING_TTL_SECONDS ||
        body.ttlSeconds > MAX_PAIRING_TTL_SECONDS
      ) {
        return reply.code(400).send({
          error: "invalid_request",
          message: `ttlSeconds must be an integer between ${MIN_PAIRING_TTL_SECONDS} and ${MAX_PAIRING_TTL_SECONDS}.`,
        });
      }
      ttlSeconds = body.ttlSeconds;
    }

    const currentMs = now();
    const createdAt = new Date(currentMs).toISOString();
    const expiresAt = new Date(currentMs + ttlSeconds * 1000).toISOString();
    const pairingCode = generatePairingCode();
    const codeHash = sha256Hex(normalizePairingCode(pairingCode));
    const pairing = {
      id: generateId("pair"),
      vaultId: auth.vault.id,
      createdByDeviceId: auth.device.id,
      codeHash,
      createdAt,
      expiresAt,
      usedAt: null,
      usedByDeviceId: null,
      revokedAt: null,
    };

    await store.createPairing(pairing);
    await recordAudit(auth.vault.id, "pairing_started", {
      actorDeviceId: auth.device.id,
      targetId: pairing.id,
    });
    request.log.info({ vaultId: auth.vault.id, pairingId: pairing.id }, "Issued pairing code");

    return reply.code(201).send({
      pairingId: pairing.id,
      pairingCode,
      expiresAt,
      ttlSeconds,
      vault: toVaultDto(auth.vault),
    });
  });

  app.post("/api/pair/complete", async (request, reply) => {
    const rateKey = request.ip || "unknown";
    if (!rateLimiter.isAllowed(rateKey)) {
      return reply.code(429).send({
        error: "rate_limited",
        message: "Too many failed pairing attempts. Please wait and try again.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );

    if (typeof body.pairingCode !== "string" || !body.pairingCode.trim()) {
      return reply.code(400).send({ error: "invalid_request", message: "pairingCode is required." });
    }
    const deviceNameRes = parseLabel(body.deviceName, "deviceName");
    if (!deviceNameRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: deviceNameRes.message });
    }
    const platformRes = parsePlatform(body.platform);
    if (!platformRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: platformRes.message });
    }

    const normalizedCode = normalizePairingCode(body.pairingCode);
    if (normalizedCode.length < 8) {
      rateLimiter.recordFailure(rateKey);
      return reply.code(401).send({ error: "invalid_pairing_code", message: "Invalid pairing code." });
    }

    const codeHash = sha256Hex(normalizedCode);
    const currentMs = now();
    let issuedToken = "";

    const result = await store.redeemPairing({
      codeHash,
      nowMs: currentMs,
      createDevice: (vault) => {
        const createdAt = new Date(currentMs).toISOString();
        issuedToken = generateDeviceToken();
        return {
          id: generateId("dev"),
          vaultId: vault.id,
          name: deviceNameRes.value,
          platform: platformRes.value,
          tokenHash: sha256Hex(issuedToken),
          createdAt,
          lastSeenAt: createdAt,
          revokedAt: null,
        };
      },
    });

    if (!result.ok) {
      if (result.vaultId) {
        await recordAudit(result.vaultId, "pairing_failed", {
          targetId: result.pairingId ?? null,
          detail: result.reason,
        });
      }
      if (result.reason === "not_found") {
        rateLimiter.recordFailure(rateKey);
        return reply.code(401).send({ error: "invalid_pairing_code", message: "Invalid pairing code." });
      }
      if (result.reason === "used") {
        return reply.code(409).send({
          error: "pairing_code_used",
          message: "This pairing code has already been used.",
        });
      }
      if (result.reason === "revoked") {
        return reply.code(401).send({
          error: "pairing_revoked",
          message: "This pairing code is no longer valid.",
        });
      }
      if (result.reason === "expired") {
        return reply.code(410).send({
          error: "pairing_code_expired",
          message: "This pairing code has expired.",
        });
      }
      return reply.code(404).send({ error: "vault_not_found", message: "Vault no longer exists." });
    }

    await recordAudit(result.vault.id, "pairing_completed", {
      actorDeviceId: result.device.id,
      targetId: result.pairingId,
      detail: `${result.device.name} (${result.device.platform})`,
    });

    request.log.info(
      { vaultId: result.vault.id, deviceId: result.device.id, pairingId: result.pairingId },
      "Completed device pairing",
    );

    wsHub.broadcastToVault(result.vault.id, {
      type: "device_paired",
      device: toDeviceDto(result.device, null),
    });

    return reply.code(201).send({
      vault: toVaultDto(result.vault),
      device: toDeviceDto(result.device, result.device.id),
      deviceToken: issuedToken,
    });
  });

  app.get("/api/devices", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const devices = (await store.listDevicesForVault(auth.vault.id)).map((device) =>
      toDeviceDto(device, auth.device.id),
    );

    return {
      vault: toVaultDto(auth.vault),
      devices,
    };
  });

  app.post("/api/devices/:deviceId/revoke", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const { deviceId } = /** @type {{ deviceId: string }} */ (request.params);
    const target = await store.getDeviceById(deviceId);
    if (!target || target.vaultId !== auth.vault.id) {
      return reply.code(404).send({ error: "device_not_found", message: "Device not found in this vault." });
    }

    const updated = await store.revokeDeviceAndPairings(target.id, new Date(now()).toISOString());
    await recordAudit(auth.vault.id, "device_revoked", {
      actorDeviceId: auth.device.id,
      targetId: target.id,
      detail: target.name,
    });
    request.log.info({ vaultId: auth.vault.id, deviceId: target.id }, "Revoked device");

    wsHub.disconnectDevice(auth.vault.id, target.id, "device_revoked");
    wsHub.broadcastToVault(auth.vault.id, {
      type: "device_revoked",
      deviceId: target.id,
    });

    return {
      device: toDeviceDto(updated, auth.device.id),
    };
  });

  app.get("/api/audit", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const query = /** @type {Record<string, unknown>} */ (request.query ?? {});
    const limit = query.limit !== undefined ? Number(query.limit) : 50;
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
      return reply.code(400).send({ error: "invalid_request", message: "limit must be between 1 and 200." });
    }

    const events = await store.listAuditEvents(auth.vault.id, limit);
    return {
      vaultId: auth.vault.id,
      events,
    };
  });

  // --- M5 Sync API ---

  app.put("/api/sync/blobs/:hash", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const { hash } = /** @type {{ hash: string }} */ (request.params);
    if (!SHA256_HEX_RE.test(hash)) {
      return reply.code(400).send({ error: "invalid_hash", message: "Blob hash must be 64 hex chars." });
    }

    let body = request.body;
    if ((body === undefined || body === null) && request.headers["content-length"] === "0") {
      body = Buffer.alloc(0);
    }
    if (!Buffer.isBuffer(body)) {
      request.log.warn(
        { vaultId: auth.vault.id, deviceId: auth.device.id },
        "Rejected blob upload without binary body",
      );
      return reply.code(400).send({
        error: "invalid_request",
        message: "Blob upload requires application/octet-stream binary body.",
      });
    }
    if (body.byteLength > maxFileBytes) {
      return reply.code(413).send({ error: "file_too_large", message: "File exceeds max allowed size." });
    }

    if (sha256Hex(body) !== hash) {
      request.log.warn(
        { vaultId: auth.vault.id, deviceId: auth.device.id, size: body.byteLength },
        "Rejected blob upload due to hash mismatch",
      );
      return reply.code(400).send({ error: "hash_mismatch", message: "Uploaded bytes do not match hash." });
    }

    const outcome = await store.putBlob(auth.vault.id, hash, body);
    request.log.info(
      {
        vaultId: auth.vault.id,
        deviceId: auth.device.id,
        hashPrefix: hash.slice(0, 12),
        size: body.byteLength,
        created: outcome.created,
      },
      "Persisted sync blob",
    );
    return reply.code(outcome.created ? 201 : 200).send({
      hash,
      size: body.byteLength,
    });
  });

  app.get("/api/sync/blobs/:hash", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const { hash } = /** @type {{ hash: string }} */ (request.params);
    if (!SHA256_HEX_RE.test(hash)) {
      return reply.code(400).send({ error: "invalid_hash", message: "Blob hash must be 64 hex chars." });
    }

    const bytes = await store.getBlob(auth.vault.id, hash);
    if (!bytes) {
      return reply.code(404).send({ error: "blob_not_found", message: "Blob not found." });
    }

    return reply.header("Content-Type", "application/octet-stream").send(bytes);
  });

  app.get("/api/sync/changes", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const query = /** @type {Record<string, unknown>} */ (request.query ?? {});
    const rawSince = query.since !== undefined ? Number(query.since) : 0;
    const rawLimit = query.limit !== undefined ? Number(query.limit) : 200;

    if (!Number.isInteger(rawSince) || rawSince < 0) {
      return reply.code(400).send({ error: "invalid_request", message: "since must be a non-negative integer." });
    }
    if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 1000) {
      return reply.code(400).send({ error: "invalid_request", message: "limit must be between 1 and 1000." });
    }

    const result = await store.listChanges(auth.vault.id, rawSince, rawLimit);
    request.log.info(
      {
        vaultId: auth.vault.id,
        deviceId: auth.device.id,
        since: rawSince,
        returned: result.changes.length,
        latestSeq: result.latestSeq,
      },
      "Served sync changes",
    );
    return {
      vaultId: auth.vault.id,
      since: rawSince,
      latestSeq: result.latestSeq,
      hasMore: result.hasMore,
      changes: result.changes,
    };
  });

  app.post("/api/sync/commit", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const op = body.op;
    if (op !== "upsert" && op !== "delete") {
      return reply.code(400).send({ error: "invalid_request", message: "op must be 'upsert' or 'delete'." });
    }

    const pathRes = validateVaultPath(body.path);
    if (!pathRes.ok) {
      return reply.code(400).send({ error: "invalid_path", message: pathRes.message });
    }

    const expectedRevision = body.expectedRevision ?? 0;
    if (typeof expectedRevision !== "number" || !Number.isInteger(expectedRevision) || expectedRevision < 0) {
      return reply.code(400).send({
        error: "invalid_request",
        message: "expectedRevision must be a non-negative integer.",
      });
    }

    const fileId = typeof body.fileId === "string" && body.fileId.trim() ? body.fileId.trim() : null;

    let encryptedMeta = null;
    if (body.encryptedMeta !== undefined && body.encryptedMeta !== null) {
      if (typeof body.encryptedMeta !== "string" || body.encryptedMeta.length > MAX_ENCRYPTED_META_LEN) {
        return reply.code(400).send({ error: "invalid_request", message: "Invalid encryptedMeta." });
      }
      encryptedMeta = body.encryptedMeta;
    }

    let contentHash = null;
    let size = 0;
    let mtimeMs = 0;

    if (op === "upsert") {
      if (typeof body.contentHash !== "string" || !SHA256_HEX_RE.test(body.contentHash)) {
        return reply.code(400).send({
          error: "invalid_hash",
          message: "contentHash must be a valid 64-char SHA-256 hex digest.",
        });
      }
      contentHash = body.contentHash;

      if (
        typeof body.size !== "number" ||
        !Number.isInteger(body.size) ||
        body.size < 0 ||
        body.size > maxFileBytes
      ) {
        return reply.code(400).send({ error: "invalid_request", message: "Invalid file size." });
      }
      size = body.size;

      if (body.mtimeMs !== undefined) {
        if (typeof body.mtimeMs !== "number" || !Number.isFinite(body.mtimeMs) || body.mtimeMs < 0) {
          return reply.code(400).send({ error: "invalid_request", message: "Invalid mtimeMs." });
        }
        mtimeMs = Math.trunc(body.mtimeMs);
      }
    }

    const nowIso = new Date(now()).toISOString();
    const outcome = await store.commitFileMutation({
      vaultId: auth.vault.id,
      deviceId: auth.device.id,
      op,
      fileId,
      path: pathRes.value,
      expectedRevision,
      contentHash,
      size,
      mtimeMs,
      encryptedMeta,
      nowIso,
      newFileId: generateId("fil"),
    });

    if (!outcome.ok) {
      request.log.warn(
        {
          vaultId: auth.vault.id,
          deviceId: auth.device.id,
          op,
          reason: outcome.reason,
        },
        "Sync commit rejected",
      );
      if (outcome.reason === "blob_missing") {
        return reply.code(400).send({
          error: "blob_missing",
          message: "Upload file content blob before committing.",
        });
      }
      if (outcome.reason === "not_found") {
        return reply.code(404).send({ error: "file_not_found", message: "File not found." });
      }
      return reply.code(409).send({
        error: "conflict",
        message: "File was modified on another device.",
        serverRecord: outcome.serverRecord ?? null,
      });
    }

    request.log.info(
      {
        vaultId: auth.vault.id,
        deviceId: auth.device.id,
        op,
        fileId: outcome.file.fileId,
        revision: outcome.file.revision,
        seq: outcome.file.seq,
        convergent: Boolean(outcome.convergent),
      },
      "Committed sync mutation",
    );

    if (!outcome.convergent) {
      wsHub.broadcastToVault(auth.vault.id, {
        type: "sync_available",
        vaultId: auth.vault.id,
        seq: outcome.file.seq,
        updatedByDeviceId: auth.device.id,
      });
    }

    return reply.code(outcome.convergent ? 200 : 201).send({
      file: outcome.file,
      convergent: Boolean(outcome.convergent),
    });
  });

  return app;
}
