import { readFileSync } from "node:fs";
import Fastify from "fastify";
import { AiCommandRouter } from "./ai/command-router.js";
import { AiDeviceRegistry } from "./ai/device-registry.js";
import { registerOAuthRoutes } from "./auth/oauth.js";
import { buildMcpEndpointUrl, resolvePublicBaseUrl } from "./auth/url.js";
import { registerMcpGateway } from "./mcp/transport.js";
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

function loadServerVersion() {
  try {
    const raw = readFileSync(new URL("../package.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw);
    return typeof parsed?.version === "string" && parsed.version ? parsed.version : "0.4.8";
  } catch {
    return "0.4.8";
  }
}

export const SYNORA_SERVER_VERSION = loadServerVersion();
export const SYNORA_API_VERSION = 2;
export const SYNORA_MIN_PLUGIN_VERSION = "0.4.6";
export const SYNORA_SERVER_FEATURES = Object.freeze([
  "pairing_validate",
  "pairing_complete",
  "device_keys",
  "device_verify",
  "e2ee_v2_envelopes",
  "sync_ws",
  "mcp_oauth",
  "mcp_gateway",
  "ai_connect",
]);

function getServerCapabilitiesPayload() {
  return {
    service: "Synora",
    version: SYNORA_SERVER_VERSION,
    apiVersion: SYNORA_API_VERSION,
    minPluginVersion: SYNORA_MIN_PLUGIN_VERSION,
    features: [...SYNORA_SERVER_FEATURES],
  };
}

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

const PQC_SUITES = new Set([
  "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256",
  "x25519+aes-256-gcm+hkdf-sha256",
]);

const FORBIDDEN_PRIVATE_KEY_FIELDS = [
  "mlKem768Priv",
  "x25519Priv",
  "privateKey",
  "secretKey",
  "privKey",
  "seed",
];

function containsForbiddenPrivateKeyField(obj) {
  if (!obj || typeof obj !== "object") return false;
  return FORBIDDEN_PRIVATE_KEY_FIELDS.some((key) => key in obj && obj[key] !== undefined);
}

function sanitizePublicKeys(publicKeys) {
  if (!publicKeys || typeof publicKeys !== "object") return null;
  return {
    suite: publicKeys.suite,
    mlKem768Pub: publicKeys.mlKem768Pub,
    x25519Pub: publicKeys.x25519Pub,
    fingerprint: publicKeys.fingerprint,
  };
}

function parseDevicePublicKeys(value) {
  if (value === undefined || value === null) {
    return { ok: true, value: null };
  }
  if (typeof value !== "object") {
    return { ok: false, message: "publicKeys must be an object." };
  }
  const obj = /** @type {Record<string, unknown>} */ (value);
  if (containsForbiddenPrivateKeyField(obj)) {
    return { ok: false, message: "Private encryption keys must never be sent to the server." };
  }
  if (obj.suite !== "ml-kem-768+x25519") {
    return { ok: false, message: "publicKeys.suite must be ml-kem-768+x25519." };
  }
  if (
    typeof obj.mlKem768Pub !== "string" ||
    obj.mlKem768Pub.length < 1500 ||
    obj.mlKem768Pub.length > 1700
  ) {
    return { ok: false, message: "publicKeys.mlKem768Pub is invalid." };
  }
  if (typeof obj.x25519Pub !== "string" || obj.x25519Pub.length < 40 || obj.x25519Pub.length > 64) {
    return { ok: false, message: "publicKeys.x25519Pub is invalid." };
  }
  if (typeof obj.fingerprint !== "string" || !SHA256_HEX_RE.test(obj.fingerprint)) {
    return { ok: false, message: "publicKeys.fingerprint must be 64-char hex SHA-256." };
  }
  const expectedFp = sha256Hex(`synora-device-fp-v2|${obj.mlKem768Pub}|${obj.x25519Pub}`);
  if (expectedFp !== obj.fingerprint) {
    return { ok: false, message: "publicKeys.fingerprint verification failed." };
  }
  return {
    ok: true,
    value: {
      suite: "ml-kem-768+x25519",
      mlKem768Pub: obj.mlKem768Pub,
      x25519Pub: obj.x25519Pub,
      fingerprint: obj.fingerprint,
    },
  };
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

  // Quantum-Safe Hybrid v2 (Argon2id + ML-KEM-768/X25519 + AES-256-GCM + HKDF-SHA256)
  if (obj.version === 2) {
    if (typeof obj.suite !== "string" || !PQC_SUITES.has(obj.suite)) {
      return { ok: false, message: "e2ee.suite is unsupported." };
    }
    if (typeof obj.pqcEnabled !== "boolean") {
      return { ok: false, message: "e2ee.pqcEnabled must be boolean." };
    }
    if (typeof obj.epoch !== "number" || !Number.isInteger(obj.epoch) || obj.epoch < 1) {
      return { ok: false, message: "e2ee.epoch must be a positive integer." };
    }
    if (obj.kdf !== "argon2id") {
      return { ok: false, message: "e2ee.kdf must be argon2id for v2." };
    }
    const kdfParams = /** @type {Record<string, unknown>} */ (
      obj.kdfParams && typeof obj.kdfParams === "object" ? obj.kdfParams : {}
    );
    if (
      typeof kdfParams.m !== "number" ||
      !Number.isInteger(kdfParams.m) ||
      kdfParams.m < 4096 ||
      kdfParams.m > 524288 ||
      typeof kdfParams.t !== "number" ||
      !Number.isInteger(kdfParams.t) ||
      kdfParams.t < 1 ||
      kdfParams.t > 16 ||
      typeof kdfParams.p !== "number" ||
      !Number.isInteger(kdfParams.p) ||
      kdfParams.p < 1 ||
      kdfParams.p > 8
    ) {
      return { ok: false, message: "e2ee.kdfParams are invalid." };
    }
    if (typeof obj.salt !== "string" || obj.salt.length < 16 || obj.salt.length > 128) {
      return { ok: false, message: "e2ee.salt is invalid." };
    }
    if (typeof obj.keyCheck !== "string" || obj.keyCheck.length < 24 || obj.keyCheck.length > 512) {
      return { ok: false, message: "e2ee.keyCheck is invalid." };
    }
    const wrap = /** @type {Record<string, unknown>} */ (
      obj.recoveryWrap && typeof obj.recoveryWrap === "object" ? obj.recoveryWrap : null
    );
    if (
      !wrap ||
      wrap.wrapVersion !== 2 ||
      wrap.kdf !== "argon2id" ||
      !wrap.kdfParams ||
      typeof wrap.kdfParams !== "object" ||
      typeof wrap.salt !== "string" ||
      wrap.salt.length < 16 ||
      typeof wrap.wrappedKeyring !== "string" ||
      wrap.wrappedKeyring.length < 32 ||
      wrap.wrappedKeyring.length > 16384 ||
      typeof wrap.hint !== "string" ||
      wrap.hint.length > 120
    ) {
      return { ok: false, message: "e2ee.recoveryWrap is invalid." };
    }
    const wp = /** @type {Record<string, unknown>} */ (wrap.kdfParams);
    if (
      typeof wp.m !== "number" ||
      !Number.isInteger(wp.m) ||
      typeof wp.t !== "number" ||
      !Number.isInteger(wp.t) ||
      typeof wp.p !== "number" ||
      !Number.isInteger(wp.p)
    ) {
      return { ok: false, message: "e2ee.recoveryWrap.kdfParams are invalid." };
    }

    return {
      ok: true,
      value: {
        version: 2,
        enabled: true,
        suite: obj.suite,
        pqcEnabled: obj.pqcEnabled,
        epoch: obj.epoch,
        kdf: "argon2id",
        kdfParams: { m: kdfParams.m, t: kdfParams.t, p: kdfParams.p },
        salt: obj.salt,
        keyCheck: obj.keyCheck,
        recoveryWrap: {
          wrapVersion: 2,
          kdf: "argon2id",
          kdfParams: { m: wp.m, t: wp.t, p: wp.p },
          salt: wrap.salt,
          wrappedKeyring: wrap.wrappedKeyring,
          hint: wrap.hint,
        },
      },
    };
  }

  // Legacy v1 (PBKDF2-SHA256 + SYN1)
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

function parseKeyEnvelopes(rawEnvelopes, vaultId, senderDeviceId) {
  if (rawEnvelopes === undefined || rawEnvelopes === null) {
    return { ok: true, value: [] };
  }
  if (!Array.isArray(rawEnvelopes) || rawEnvelopes.length > 100) {
    return { ok: false, message: "envelopes must be an array of at most 100 items." };
  }
  const validated = [];
  for (const raw of rawEnvelopes) {
    if (!raw || typeof raw !== "object") {
      return { ok: false, message: "Each key envelope must be an object." };
    }
    const env = /** @type {Record<string, unknown>} */ (raw);
    if (
      typeof env.id !== "string" ||
      env.id.length < 6 ||
      env.id.length > 64 ||
      env.vaultId !== vaultId ||
      env.senderDeviceId !== senderDeviceId ||
      typeof env.recipientDeviceId !== "string" ||
      !env.recipientDeviceId ||
      typeof env.suite !== "string" ||
      !PQC_SUITES.has(env.suite) ||
      typeof env.epoch !== "number" ||
      !Number.isInteger(env.epoch) ||
      env.epoch < 1 ||
      typeof env.kemCiphertextB64 !== "string" ||
      env.kemCiphertextB64.length > 4096 ||
      typeof env.x25519EphemeralPubB64 !== "string" ||
      env.x25519EphemeralPubB64.length < 40 ||
      env.x25519EphemeralPubB64.length > 64 ||
      typeof env.wrappedKeyB64 !== "string" ||
      env.wrappedKeyB64.length < 32 ||
      env.wrappedKeyB64.length > 32768 ||
      typeof env.senderFingerprint !== "string" ||
      !SHA256_HEX_RE.test(env.senderFingerprint) ||
      typeof env.createdAt !== "string"
    ) {
      return { ok: false, message: "Invalid sealed key envelope payload." };
    }
    validated.push({
      id: env.id,
      vaultId,
      recipientDeviceId: env.recipientDeviceId,
      senderDeviceId,
      suite: env.suite,
      epoch: env.epoch,
      kemCiphertextB64: env.kemCiphertextB64,
      x25519EphemeralPubB64: env.x25519EphemeralPubB64,
      wrappedKeyB64: env.wrappedKeyB64,
      senderFingerprint: env.senderFingerprint,
      createdAt: env.createdAt,
    });
  }
  return { ok: true, value: validated };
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
    publicKeys: sanitizePublicKeys(device.publicKeys),
    keyVerifiedAt: device.keyVerifiedAt ?? null,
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
 *   publicUrl?: string,
 *   aiCommandTimeoutMs?: number,
 *   mcpRateLimitMax?: number,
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
              "*.clientSecret",
              "*.client_secret",
              "*.accessToken",
              "*.access_token",
              "*.refreshToken",
              "*.refresh_token",
              "*.codeVerifier",
              "*.code_verifier",
              "*.approvalCode",
              "*.adminKey",
            ],
            censor: "[REDACTED]",
          },
          ...(typeof options.logger === "object" ? options.logger : {}),
        };

  const app = Fastify({
    logger: loggerConfig,
    trustProxy: true,
    bodyLimit: maxFileBytes,
    routerOptions: { ignoreTrailingSlash: true },
  });

  app.addContentTypeParser(
    "application/octet-stream",
    { parseAs: "buffer", bodyLimit: maxFileBytes },
    (_request, body, done) => {
      done(null, body);
    },
  );

  app.addContentTypeParser(
    "application/x-www-form-urlencoded",
    { parseAs: "string", bodyLimit: 64 * 1024 },
    (_request, body, done) => {
      const params = new URLSearchParams(body);
      /** @type {Record<string, string | string[]>} */
      const parsed = {};
      for (const [key, value] of params.entries()) {
        if (Object.hasOwn(parsed, key)) {
          const existing = parsed[key];
          parsed[key] = Array.isArray(existing) ? [...existing, value] : [existing, value];
        } else {
          parsed[key] = value;
        }
      }
      done(null, parsed);
    },
  );

  app.addHook("onSend", async (request, reply, payload) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "no-referrer");
    if (request.url.startsWith("/api/") || request.url.startsWith("/oauth/") || request.url.startsWith("/mcp")) {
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

  const deviceRegistry = new AiDeviceRegistry({ store, now });
  const commandRouter = new AiCommandRouter({
    store,
    wsHub,
    deviceRegistry,
    now,
    defaultTimeoutMs: options.aiCommandTimeoutMs,
  });

  wsHub.setAiHandlers({
    async onDeviceStatus(vaultId, deviceId, status) {
      await deviceRegistry.updateDeviceStatus(vaultId, deviceId, status);
      await commandRouter.flushPendingForDevice(vaultId, deviceId);
    },
    async onDeviceOffline(vaultId, deviceId) {
      await commandRouter.handleDeviceDisconnect(vaultId, deviceId);
    },
    async onCommandAck(vaultId, deviceId, commandId) {
      await commandRouter.handleAck(vaultId, deviceId, commandId);
    },
    async onCommandStarted(vaultId, deviceId, commandId) {
      await commandRouter.handleStarted(vaultId, deviceId, commandId);
    },
    async onCommandCompleted(vaultId, deviceId, commandId, result) {
      await commandRouter.handleCompleted(vaultId, deviceId, commandId, result);
    },
    async onCommandFailed(vaultId, deviceId, commandId, errorCode, errorMessage) {
      await commandRouter.handleFailed(vaultId, deviceId, commandId, errorCode, errorMessage);
    },
  });

  app.addHook("onClose", async () => {
    commandRouter.close();
  });

  const mcpRateLimiter = new PairingRateLimiter({
    maxAttempts: options.mcpRateLimitMax ?? 120,
    windowMs: 60_000,
    now,
  });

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
      return {
        ok: true,
        ...getServerCapabilitiesPayload(),
      };
    } catch {
      return reply.code(503).send({
        ok: false,
        service: "Synora",
        version: SYNORA_SERVER_VERSION,
        apiVersion: SYNORA_API_VERSION,
      });
    }
  });

  app.get("/api/capabilities", async (request, reply) => {
    const base = resolvePublicBaseUrl(request, options.publicUrl);
    const aiConnect = base.ok
      ? {
          mcpEndpoint: buildMcpEndpointUrl(base.baseUrl),
          oauthProtectedResource: `${base.baseUrl}/.well-known/oauth-protected-resource`,
          oauthAuthorizationServer: `${base.baseUrl}/.well-known/oauth-authorization-server`,
        }
      : null;
    try {
      await store.ping();
      return {
        ok: true,
        ...getServerCapabilitiesPayload(),
        ...(aiConnect ? { aiConnect } : {}),
      };
    } catch {
      return reply.code(503).send({
        ok: false,
        ...getServerCapabilitiesPayload(),
        ...(aiConnect ? { aiConnect } : {}),
      });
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
        version: SYNORA_SERVER_VERSION,
        apiVersion: SYNORA_API_VERSION,
        features: [...SYNORA_SERVER_FEATURES],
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
      version: SYNORA_SERVER_VERSION,
      apiVersion: SYNORA_API_VERSION,
      features: [...SYNORA_SERVER_FEATURES],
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
    const pubKeysRes = parseDevicePublicKeys(body.publicKeys);
    if (!pubKeysRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: pubKeysRes.message });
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
      publicKeys: pubKeysRes.value,
      keyVerifiedAt: createdAt,
    };

    await store.createVaultWithDevice(vault, device);
    await recordAudit(vault.id, "vault_created", {
      actorDeviceId: device.id,
      targetId: vault.id,
      detail: vault.e2ee
        ? vault.e2ee.version === 2
          ? `pqc_e2ee_enabled:${vault.e2ee.suite}`
          : "e2ee_enabled"
        : "standard_vault",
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

    let updatedDevice = auth.device;
    if (e2eeRes.value.version === 2 && auth.device.publicKeys) {
      const verifiedAt = new Date(now()).toISOString();
      const verified = await store.markDeviceKeyVerified(auth.device.id, verifiedAt);
      if (verified) {
        updatedDevice = verified;
      }
    }

    const detailText =
      e2eeRes.value.version === 2
        ? `${e2eeRes.value.suite}:epoch=${e2eeRes.value.epoch}`
        : `${e2eeRes.value.kdf}:${e2eeRes.value.iterations}`;

    await recordAudit(auth.vault.id, "e2ee_enabled", {
      actorDeviceId: auth.device.id,
      targetId: auth.vault.id,
      detail: detailText,
    });

    return {
      vault: toVaultDto(result.vault),
      device: toDeviceDto(updatedDevice, auth.device.id),
    };
  });

  app.post("/api/vault/e2ee/upgrade", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const e2eeRes = parseE2eeConfig(body.e2ee ?? body);
    if (!e2eeRes.ok || !e2eeRes.value || e2eeRes.value.version !== 2) {
      return reply.code(400).send({
        error: "invalid_request",
        message: e2eeRes.ok ? "Quantum-Safe v2 e2ee config is required." : e2eeRes.message,
      });
    }
    if (auth.vault.e2ee?.version === 2) {
      return reply.code(409).send({
        error: "already_v2",
        message: "Vault is already using Quantum-Safe v2 encryption.",
      });
    }

    const pubKeysRes = parseDevicePublicKeys(body.publicKeys);
    if (!pubKeysRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: pubKeysRes.message });
    }
    const envelopesRes = parseKeyEnvelopes(body.envelopes, auth.vault.id, auth.device.id);
    if (!envelopesRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: envelopesRes.message });
    }

    const nowIso = new Date(now()).toISOString();
    if (pubKeysRes.value) {
      await store.updateDeviceKeys(auth.device.id, pubKeysRes.value);
    }
    await store.markDeviceKeyVerified(auth.device.id, nowIso);
    const result = await store.updateVaultE2eeConfig(
      auth.vault.id,
      e2eeRes.value,
      envelopesRes.value,
      nowIso,
    );
    if (!result.ok) {
      return reply.code(404).send({ error: "vault_not_found", message: "Vault not found." });
    }

    await recordAudit(auth.vault.id, "e2ee_upgraded", {
      actorDeviceId: auth.device.id,
      targetId: auth.vault.id,
      detail: `${e2eeRes.value.suite}:epoch=${e2eeRes.value.epoch}`,
    });

    wsHub.broadcastToVault(auth.vault.id, {
      type: "vault_e2ee_updated",
      epoch: e2eeRes.value.epoch,
      suite: e2eeRes.value.suite,
    });

    return { vault: toVaultDto(result.vault) };
  });

  app.post("/api/vault/e2ee/rotate", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    if (!auth.vault.e2ee || auth.vault.e2ee.version !== 2) {
      return reply.code(400).send({
        error: "e2ee_v2_required",
        message: "Key rotation requires Quantum-Safe v2 encryption.",
      });
    }
    if (!auth.device.keyVerifiedAt) {
      return reply.code(403).send({
        error: "device_unverified",
        message: "Only a verified device may rotate vault keys.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const e2eeRes = parseE2eeConfig(body.e2ee);
    if (!e2eeRes.ok || !e2eeRes.value || e2eeRes.value.version !== 2) {
      return reply.code(400).send({
        error: "invalid_request",
        message: e2eeRes.ok ? "e2ee v2 config is required." : e2eeRes.message,
      });
    }
    if (e2eeRes.value.epoch !== auth.vault.e2ee.epoch + 1) {
      return reply.code(409).send({
        error: "epoch_conflict",
        message: `Expected epoch ${auth.vault.e2ee.epoch + 1}, received ${e2eeRes.value.epoch}.`,
      });
    }

    const envelopesRes = parseKeyEnvelopes(body.envelopes, auth.vault.id, auth.device.id);
    if (!envelopesRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: envelopesRes.message });
    }

    const nowIso = new Date(now()).toISOString();
    const result = await store.updateVaultE2eeConfig(
      auth.vault.id,
      e2eeRes.value,
      envelopesRes.value,
      nowIso,
    );
    if (!result.ok) {
      return reply.code(404).send({ error: "vault_not_found", message: "Vault not found." });
    }

    await recordAudit(auth.vault.id, "e2ee_rotated", {
      actorDeviceId: auth.device.id,
      targetId: auth.vault.id,
      detail: `${e2eeRes.value.suite}:epoch=${e2eeRes.value.epoch}:envelopes=${envelopesRes.value.length}`,
    });

    wsHub.broadcastToVault(auth.vault.id, {
      type: "vault_e2ee_rotated",
      epoch: e2eeRes.value.epoch,
      suite: e2eeRes.value.suite,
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

  function sendPairingFailure(reply, result, rateKey) {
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

  app.post("/api/pair/validate", async (request, reply) => {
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

    const normalizedCode = normalizePairingCode(body.pairingCode);
    if (normalizedCode.length < 8) {
      rateLimiter.recordFailure(rateKey);
      return reply.code(401).send({ error: "invalid_pairing_code", message: "Invalid pairing code." });
    }

    const codeHash = sha256Hex(normalizedCode);
    const result = await store.validatePairing({ codeHash, nowMs: now() });
    if (!result.ok) {
      return sendPairingFailure(reply, result, rateKey);
    }

    return {
      valid: true,
      expiresAt: result.pairing.expiresAt,
      vault: toVaultDto(result.vault),
    };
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
    const pubKeysRes = parseDevicePublicKeys(body.publicKeys);
    if (!pubKeysRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: pubKeysRes.message });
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
          publicKeys: pubKeysRes.value,
          keyVerifiedAt: null,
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
      return sendPairingFailure(reply, result, rateKey);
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

  app.get("/api/devices/keys", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const activeDevices = (await store.listDevicesForVault(auth.vault.id)).filter(
      (device) => device.revokedAt === null,
    );

    return {
      vaultId: auth.vault.id,
      deviceId: auth.device.id,
      publicKeys: sanitizePublicKeys(auth.device.publicKeys),
      devices: activeDevices.map((device) => toDeviceDto(device, auth.device.id)),
    };
  });

  async function handleRegisterDeviceKeys(request, reply) {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    if (containsForbiddenPrivateKeyField(body)) {
      return reply.code(400).send({
        error: "invalid_request",
        message: "Private encryption keys must never be sent to the server.",
      });
    }

    const pubKeysRes = parseDevicePublicKeys(body.publicKeys ?? body);
    if (!pubKeysRes.ok || !pubKeysRes.value) {
      return reply.code(400).send({
        error: "invalid_request",
        message: pubKeysRes.ok ? "publicKeys is required." : pubKeysRes.message,
      });
    }

    if (auth.device.publicKeys) {
      if (auth.device.publicKeys.fingerprint === pubKeysRes.value.fingerprint) {
        return { device: toDeviceDto(auth.device, auth.device.id) };
      }
      return reply.code(409).send({
        error: "device_keys_already_registered",
        message:
          "Device public keys are already registered; use recovery verification or pair a new device instead.",
      });
    }

    const updated = await store.updateDeviceKeys(auth.device.id, pubKeysRes.value);
    if (!updated) {
      return reply.code(404).send({
        error: "device_not_found",
        message: "Active device not found.",
      });
    }
    await recordAudit(auth.vault.id, "device_keys_registered", {
      actorDeviceId: auth.device.id,
      targetId: auth.device.id,
      detail: pubKeysRes.value.fingerprint.slice(0, 12),
    });

    return { device: toDeviceDto(updated, auth.device.id) };
  }

  app.post("/api/devices/keys", handleRegisterDeviceKeys);
  app.put("/api/devices/keys", handleRegisterDeviceKeys);

  app.post("/api/devices/:deviceId/verify", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    if (auth.vault.e2ee?.version === 2 && !auth.device.keyVerifiedAt) {
      return reply.code(403).send({
        error: "device_unverified",
        message: "Only an already-verified device can approve another device.",
      });
    }

    const { deviceId } = /** @type {{ deviceId: string }} */ (request.params);
    const target = await store.getDeviceById(deviceId);
    if (!target || target.vaultId !== auth.vault.id || target.revokedAt !== null) {
      return reply.code(404).send({ error: "device_not_found", message: "Active device not found in this vault." });
    }

    const verifiedAt = new Date(now()).toISOString();
    const updated = await store.markDeviceKeyVerified(target.id, verifiedAt);
    await recordAudit(auth.vault.id, "device_verified", {
      actorDeviceId: auth.device.id,
      targetId: target.id,
      detail: target.publicKeys?.fingerprint?.slice(0, 12) ?? target.name,
    });

    return { device: toDeviceDto(updated, auth.device.id) };
  });

  app.post("/api/devices/self/verify-recovery", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const pubKeysRes = parseDevicePublicKeys(body.publicKeys);
    if (!pubKeysRes.ok) {
      return reply.code(400).send({ error: "invalid_request", message: pubKeysRes.message });
    }

    if (pubKeysRes.value) {
      await store.updateDeviceKeys(auth.device.id, pubKeysRes.value);
    }
    const verifiedAt = new Date(now()).toISOString();
    const updated = await store.markDeviceKeyVerified(auth.device.id, verifiedAt);
    await recordAudit(auth.vault.id, "device_recovery_verified", {
      actorDeviceId: auth.device.id,
      targetId: auth.device.id,
      detail: updated.name,
    });

    return { device: toDeviceDto(updated, auth.device.id) };
  });

  app.post("/api/e2ee/envelopes", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    if (auth.vault.e2ee?.version === 2 && !auth.device.keyVerifiedAt) {
      return reply.code(403).send({
        error: "device_unverified",
        message: "Only a verified device may provision vault key envelopes.",
      });
    }

    const body = /** @type {Record<string, unknown>} */ (
      request.body && typeof request.body === "object" ? request.body : {}
    );
    const envelopesRes = parseKeyEnvelopes(body.envelopes, auth.vault.id, auth.device.id);
    if (!envelopesRes.ok || envelopesRes.value.length === 0) {
      return reply.code(400).send({
        error: "invalid_request",
        message: envelopesRes.ok ? "At least one key envelope is required." : envelopesRes.message,
      });
    }

    const vaultDevices = await store.listDevicesForVault(auth.vault.id);
    const activeIds = new Set(vaultDevices.filter((d) => d.revokedAt === null).map((d) => d.id));
    for (const env of envelopesRes.value) {
      if (!activeIds.has(env.recipientDeviceId)) {
        return reply.code(400).send({
          error: "invalid_recipient",
          message: `Recipient device ${env.recipientDeviceId} is missing or revoked.`,
        });
      }
    }

    const nowIso = new Date(now()).toISOString();
    await store.saveKeyEnvelopes(auth.vault.id, envelopesRes.value, nowIso);
    for (const env of envelopesRes.value) {
      await recordAudit(auth.vault.id, "key_envelope_issued", {
        actorDeviceId: auth.device.id,
        targetId: env.recipientDeviceId,
        detail: `${env.suite}:epoch=${env.epoch}`,
      });
      wsHub.broadcastToVault(auth.vault.id, {
        type: "key_envelope_available",
        recipientDeviceId: env.recipientDeviceId,
        epoch: env.epoch,
      });
    }

    return reply.code(201).send({ count: envelopesRes.value.length });
  });

  app.get("/api/e2ee/envelopes/me", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;

    const envelopes = await store.listKeyEnvelopesForDevice(auth.vault.id, auth.device.id);
    return {
      vaultId: auth.vault.id,
      deviceId: auth.device.id,
      envelopes,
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
    if (
      auth.vault.e2ee?.version === 2 &&
      !auth.device.keyVerifiedAt &&
      target.id !== auth.device.id
    ) {
      return reply.code(403).send({
        error: "device_unverified",
        message: "Only a verified device may revoke other devices.",
      });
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

  registerOAuthRoutes(app, {
    store,
    apiKey,
    now,
    publicUrl: options.publicUrl,
    rateLimiter,
    requireDeviceAuth,
    recordAudit,
    commandRouter,
  });

  registerMcpGateway(app, {
    serverVersion: SYNORA_SERVER_VERSION,
    store,
    deviceRegistry,
    commandRouter,
    now,
    publicUrl: options.publicUrl,
    rateLimiter: mcpRateLimiter,
    commandTimeoutMs: options.aiCommandTimeoutMs,
  });

  app.get("/api/ai/devices", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;
    return deviceRegistry.getVaultExecutorSummary(auth.vault.id);
  });

  app.get("/api/ai/commands", async (request, reply) => {
    const auth = await requireDeviceAuth(request, reply);
    if (!auth) return;
    const query = /** @type {Record<string, unknown>} */ (request.query ?? {});
    const limit = query.limit !== undefined ? Number(query.limit) : 30;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      return reply.code(400).send({ error: "invalid_request", message: "limit must be between 1 and 100." });
    }
    const commands = await store.listAiCommandsForVault(auth.vault.id, limit);
    return {
      vaultId: auth.vault.id,
      commands: commands.map((c) => ({
        id: c.id,
        clientId: c.clientId,
        operation: c.operation,
        status: c.status,
        targetDeviceId: c.targetDeviceId,
        claimedByDeviceId: c.claimedByDeviceId,
        errorCode: c.errorCode,
        errorMessage: c.errorMessage,
        createdAt: c.createdAt,
        expiresAt: c.expiresAt,
        updatedAt: c.updatedAt,
      })),
    };
  });

  return app;
}
