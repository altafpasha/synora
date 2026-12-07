import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  buildPairingUri,
  isPairingExpired,
  parsePairingInput,
} from "../../plugin/src/pairing.ts";
import {
  createAdapterFromVaultKeyring,
  createPqcVaultConfig,
  decapsulateVaultKeyringForDevice,
  encapsulateVaultKeyringForDevice,
  generateDeviceKeyPair,
  rotateVaultKeyring,
  unlockLocalVaultKeys,
} from "../../plugin/src/sync/crypto.ts";
import { VaultSyncEngine } from "../../plugin/src/sync/engine.ts";
import { getDefaultExcludePatterns } from "../../plugin/src/sync/filters.ts";
import { buildApp } from "../src/app.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

class FsVaultAdapter {
  constructor(rootDir) {
    this.rootDir = rootDir;
  }

  async listFiles() {
    const out = [];
    const walk = async (dir) => {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(abs);
        } else if (entry.isFile()) {
          const stat = await fs.stat(abs);
          const rel = path.relative(this.rootDir, abs).split(path.sep).join("/");
          out.push({ path: rel, size: stat.size, mtimeMs: stat.mtimeMs });
        }
      }
    };
    await walk(this.rootDir);
    return out;
  }

  async exists(relPath) {
    try {
      await fs.access(path.join(this.rootDir, relPath));
      return true;
    } catch {
      return false;
    }
  }

  async readFile(relPath) {
    const abs = path.join(this.rootDir, relPath);
    try {
      const [buf, stat] = await Promise.all([fs.readFile(abs), fs.stat(abs)]);
      return {
        bytes: buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        size: stat.size,
        mtimeMs: stat.mtimeMs,
      };
    } catch (error) {
      if (error && error.code === "ENOENT") return null;
      throw error;
    }
  }

  async writeFile(relPath, bytes) {
    const abs = path.join(this.rootDir, relPath);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, Buffer.from(bytes));
    const stat = await fs.stat(abs);
    return { size: stat.size, mtimeMs: stat.mtimeMs };
  }

  async deleteFile(relPath) {
    await fs.rm(path.join(this.rootDir, relPath), { force: true });
  }
}

function createHttpTransport(baseUrl, token, isOfflineFn = () => false) {
  const headers = { Authorization: `Bearer ${token}` };
  return {
    async getChanges(sinceSeq, limit = 200) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/changes?since=${sinceSeq}&limit=${limit}`, { headers });
      if (!res.ok) throw new Error(`getChanges failed (${res.status})`);
      return res.json();
    },
    async uploadBlob(sha256, bytes) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, {
        method: "PUT",
        headers: { ...headers, "Content-Type": "application/octet-stream" },
        body: Buffer.from(bytes),
      });
      if (!res.ok) throw new Error(`uploadBlob failed (${res.status})`);
    },
    async downloadBlob(sha256) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/blobs/${sha256}`, { headers });
      if (!res.ok) throw new Error(`downloadBlob failed (${res.status})`);
      return res.arrayBuffer();
    },
    async commitMutation(payload) {
      if (isOfflineFn()) throw new Error("Network disconnected");
      const res = await fetch(`${baseUrl}/api/sync/commit`, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      if (res.ok) {
        return { status: res.status, ok: true, convergent: json.convergent, file: json.file };
      }
      return {
        status: res.status,
        ok: false,
        serverRecord: json.serverRecord ?? null,
        error: json.error,
        message: json.message,
      };
    },
  };
}

function makeState() {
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

async function apiJson(baseUrl, reqPath, { method = "GET", token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  return { status: res.status, ok: res.ok, json };
}

describe("Cross-device Desktop + Android pairing, E2EE, revocation, conflicts & restart persistence", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("TEST A: Desktop to Android pairing and bidirectional sync with encryption OFF", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testa-srv-"));
    const desktopDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testa-desk-"));
    const androidDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testa-and-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: srvDir, logger: false });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
      await fs.rm(desktopDir, { recursive: true, force: true });
      await fs.rm(androidDir, { recursive: true, force: true });
    });

    // 1. Create vault on desktop (encryption OFF)
    const desktopKeys = generateDeviceKeyPair();
    const create = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: {
        vaultName: "Plain Vault",
        deviceName: "MacBook Pro",
        platform: "desktop",
        publicKeys: desktopKeys.publicKeys,
      },
    });
    assert.equal(create.status, 201);

    // 2. Generate QR URI on desktop
    const pairStart = await apiJson(baseUrl, "/api/pair/start", {
      method: "POST",
      token: create.json.deviceToken,
      body: { ttlSeconds: 300 },
    });
    assert.equal(pairStart.status, 201);
    const qrUri = buildPairingUri({
      serverUrl: baseUrl,
      pairingCode: pairStart.json.pairingCode,
      expiresAt: pairStart.json.expiresAt,
      vaultName: pairStart.json.vault.name,
    });
    assert.equal(qrUri.includes(create.json.deviceToken), false);

    // 3. Scan/parse on Android, validate, and complete pairing
    const parsed = parsePairingInput(qrUri);
    assert.ok(parsed);
    const validated = await apiJson(baseUrl, "/api/pair/validate", {
      method: "POST",
      body: { pairingCode: parsed.pairingCode },
    });
    assert.equal(validated.status, 200);
    assert.equal(validated.json.vault.e2ee, null);

    const androidKeys = generateDeviceKeyPair();
    const pairComplete = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: {
        pairingCode: parsed.pairingCode,
        deviceName: "Pixel 9",
        platform: "android",
        publicKeys: androidKeys.publicKeys,
      },
    });
    assert.equal(pairComplete.status, 201);

    // 4. Create note on desktop -> sync -> verify on Android -> edit on Android -> verify on desktop
    await fs.writeFile(path.join(desktopDir, "Welcome.md"), "Hello from Desktop", "utf8");
    const stateDesktop = makeState();
    const stateAndroid = makeState();
    const engDesktop = new VaultSyncEngine({
      vault: new FsVaultAdapter(desktopDir),
      transport: createHttpTransport(baseUrl, create.json.deviceToken),
      state: stateDesktop,
      deviceName: "MacBook Pro",
      onPersistState: async () => {},
    });
    const engAndroid = new VaultSyncEngine({
      vault: new FsVaultAdapter(androidDir),
      transport: createHttpTransport(baseUrl, pairComplete.json.deviceToken),
      state: stateAndroid,
      deviceName: "Pixel 9",
      onPersistState: async () => {},
    });

    const dPush = await engDesktop.syncNow();
    assert.equal(dPush.uploaded, 1);
    const aPull = await engAndroid.syncNow();
    assert.equal(aPull.downloaded, 1);
    assert.equal(await fs.readFile(path.join(androidDir, "Welcome.md"), "utf8"), "Hello from Desktop");

    await fs.writeFile(path.join(androidDir, "Welcome.md"), "Edited on Android", "utf8");
    const aPush = await engAndroid.syncNow();
    assert.equal(aPush.uploaded, 1);
    const dPull = await engDesktop.syncNow();
    assert.equal(dPull.downloaded, 1);
    assert.equal(await fs.readFile(path.join(desktopDir, "Welcome.md"), "utf8"), "Edited on Android");
  });

  it("TEST B & C: Desktop to Android E2EE ON, wrong passphrase safe retry, bidirectional zero-knowledge sync", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testbc-srv-"));
    const desktopDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testbc-desk-"));
    const androidDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testbc-and-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: srvDir, logger: false });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
      await fs.rm(desktopDir, { recursive: true, force: true });
      await fs.rm(androidDir, { recursive: true, force: true });
    });

    // 1. Desktop creates E2EE v2 vault with a user passphrase
    const passphrase = "correct-horse-battery-staple";
    const createdE2ee = await createPqcVaultConfig({ recoverySecret: passphrase, pqcEnabled: true });
    const desktopKeys = generateDeviceKeyPair();
    const create = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: {
        vaultName: "Encrypted Vault",
        deviceName: "Laptop",
        platform: "desktop",
        e2ee: createdE2ee.config,
        publicKeys: desktopKeys.publicKeys,
      },
    });
    assert.equal(create.status, 201);

    // 2. Desktop generates QR pairing code
    const pairStart = await apiJson(baseUrl, "/api/pair/start", {
      method: "POST",
      token: create.json.deviceToken,
      body: { ttlSeconds: 300 },
    });
    assert.equal(pairStart.status, 201);

    // 3. TEST C: Android validates pairing code and tests WRONG passphrase locally BEFORE consuming code
    const validated = await apiJson(baseUrl, "/api/pair/validate", {
      method: "POST",
      body: { pairingCode: pairStart.json.pairingCode },
    });
    assert.equal(validated.status, 200);
    assert.equal(validated.json.vault.e2ee.enabled, true);

    await assert.rejects(
      () => unlockLocalVaultKeys("wrong-passphrase-123", validated.json.vault.e2ee),
      /Incorrect/,
    );

    // Confirm no extra device was registered yet and pairing code was NOT burned
    const devListBeforeRetry = await apiJson(baseUrl, "/api/devices", {
      token: create.json.deviceToken,
    });
    assert.equal(devListBeforeRetry.json.devices.length, 1);

    // 4. TEST B: Retry with CORRECT passphrase -> local key derivation succeeds -> complete pairing & verify device
    const unlockedAndroid = await unlockLocalVaultKeys(passphrase, validated.json.vault.e2ee);
    assert.equal(unlockedAndroid.version, 2);

    const androidKeys = generateDeviceKeyPair();
    const pairComplete = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: {
        pairingCode: pairStart.json.pairingCode,
        deviceName: "Android Phone",
        platform: "android",
        publicKeys: androidKeys.publicKeys,
      },
    });
    assert.equal(pairComplete.status, 201);

    // Verify self with recovery/passphrase so Android is marked verified for key rotation
    const verifyRes = await apiJson(baseUrl, "/api/devices/self/verify-recovery", {
      method: "POST",
      token: pairComplete.json.deviceToken,
      body: { publicKeys: androidKeys.publicKeys },
    });
    assert.equal(verifyRes.status, 200);
    assert.ok(verifyRes.json.device.keyVerifiedAt);

    // 5. Bidirectional encrypted sync
    const desktopCrypto = await createAdapterFromVaultKeyring(createdE2ee.keyring);
    const androidCrypto = unlockedAndroid.cryptoAdapter;

    await fs.writeFile(path.join(desktopDir, "SecretNote.md"), "Top secret desktop content", "utf8");
    const engDesktop = new VaultSyncEngine({
      vault: new FsVaultAdapter(desktopDir),
      transport: createHttpTransport(baseUrl, create.json.deviceToken),
      state: makeState(),
      deviceName: "Laptop",
      cryptoProvider: desktopCrypto,
      onPersistState: async () => {},
    });
    const engAndroid = new VaultSyncEngine({
      vault: new FsVaultAdapter(androidDir),
      transport: createHttpTransport(baseUrl, pairComplete.json.deviceToken),
      state: makeState(),
      deviceName: "Android Phone",
      cryptoProvider: androidCrypto,
      onPersistState: async () => {},
    });

    assert.equal((await engDesktop.syncNow()).uploaded, 1);
    assert.equal((await engAndroid.syncNow()).downloaded, 1);
    assert.equal(
      await fs.readFile(path.join(androidDir, "SecretNote.md"), "utf8"),
      "Top secret desktop content",
    );

    await fs.writeFile(path.join(androidDir, "SecretNote.md"), "Secret edited from Android", "utf8");
    assert.equal((await engAndroid.syncNow()).uploaded, 1);
    assert.equal((await engDesktop.syncNow()).downloaded, 1);
    assert.equal(
      await fs.readFile(path.join(desktopDir, "SecretNote.md"), "utf8"),
      "Secret edited from Android",
    );

    // 6. Verify server DB & blobs NEVER contain plaintext note path, content, or passphrase
    const dbRaw = await fs.readFile(path.join(srvDir, "synora.db"));
    assert.equal(dbRaw.includes("SecretNote.md"), false);
    assert.equal(dbRaw.includes(passphrase), false);
    const changes = await apiJson(baseUrl, "/api/sync/changes?since=0", {
      token: create.json.deviceToken,
    });
    assert.ok(changes.json.changes[0].path.startsWith("e2ee/"));
    const blobDir = path.join(srvDir, "blobs", create.json.vault.id);
    const blobFiles = await fs.readdir(blobDir);
    for (const bf of blobFiles) {
      const bytes = await fs.readFile(path.join(blobDir, bf));
      assert.equal(bytes.includes("Secret edited from Android"), false);
      assert.equal(bytes.includes("Top secret desktop content"), false);
    }
  });

  it("TEST D: Rejects expired QR codes and allows regeneration + pairing", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testd-srv-"));
    let nowMs = Date.parse("2026-12-07T10:00:00.000Z");
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: srvDir,
      now: () => nowMs,
      logger: false,
    });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
    });

    const create = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: { vaultName: "Expiry Vault", deviceName: "Mac", platform: "desktop" },
    });
    const pair1 = await apiJson(baseUrl, "/api/pair/start", {
      method: "POST",
      token: create.json.deviceToken,
      body: { ttlSeconds: 300 },
    });
    assert.equal(pair1.status, 201);

    // Advance past 5-minute TTL
    nowMs += 300_000;
    assert.equal(isPairingExpired(pair1.json.expiresAt, nowMs), true);

    const valExpired = await apiJson(baseUrl, "/api/pair/validate", {
      method: "POST",
      body: { pairingCode: pair1.json.pairingCode },
    });
    assert.equal(valExpired.status, 410);
    assert.equal(valExpired.json.error, "pairing_code_expired");

    const compExpired = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: { pairingCode: pair1.json.pairingCode, deviceName: "Android", platform: "android" },
    });
    assert.equal(compExpired.status, 410);

    // Regenerate and pair successfully
    const pair2 = await apiJson(baseUrl, "/api/pair/start", {
      method: "POST",
      token: create.json.deviceToken,
      body: { ttlSeconds: 300 },
    });
    const compFresh = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: { pairingCode: pair2.json.pairingCode, deviceName: "Android", platform: "android" },
    });
    assert.equal(compFresh.status, 201);
  });

  it("TEST E & G: Multi-device listing, hybrid key exchange, key rotation across offline device, revocation & restart persistence", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testeg-srv-"));
    let app = await buildApp({ apiKey: TEST_API_KEY, dataDir: srvDir, logger: false });
    let baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      if (app) await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
    });

    const createdE2ee = await createPqcVaultConfig({ recoverySecret: "vault-pass-99", pqcEnabled: true });
    const keysA = generateDeviceKeyPair();
    const keysB = generateDeviceKeyPair();
    const keysC = generateDeviceKeyPair();

    // Pair Desktop A, Android B, Desktop C
    const devA = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: {
        vaultName: "Team Vault",
        deviceName: "Desktop A",
        platform: "desktop",
        e2ee: createdE2ee.config,
        publicKeys: keysA.publicKeys,
      },
    });
    assert.equal(devA.status, 201);

    const pB = await apiJson(baseUrl, "/api/pair/start", { method: "POST", token: devA.json.deviceToken, body: {} });
    const devB = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: {
        pairingCode: pB.json.pairingCode,
        deviceName: "Android B",
        platform: "android",
        publicKeys: keysB.publicKeys,
      },
    });
    assert.equal(devB.status, 201);

    // Unverified Android B must NOT be allowed to revoke Desktop A
    const unauthRevoke = await apiJson(baseUrl, `/api/devices/${devA.json.device.id}/revoke`, {
      method: "POST",
      token: devB.json.deviceToken,
      body: {},
    });
    assert.equal(unauthRevoke.status, 403);
    assert.equal(unauthRevoke.json.error, "device_unverified");

    // Desktop A approves Android B via ML-KEM-768 + X25519 key envelope
    const envForB = await encapsulateVaultKeyringForDevice({
      keyring: createdE2ee.keyring,
      vaultId: devA.json.vault.id,
      recipientDeviceId: devB.json.device.id,
      recipientPublicKeys: keysB.publicKeys,
      senderDeviceId: devA.json.device.id,
      senderPublicKeys: keysA.publicKeys,
      usePqc: true,
    });
    const sendEnvB = await apiJson(baseUrl, "/api/e2ee/envelopes", {
      method: "POST",
      token: devA.json.deviceToken,
      body: { envelopes: [envForB] },
    });
    assert.equal(sendEnvB.status, 201);

    const myEnvsB = await apiJson(baseUrl, "/api/e2ee/envelopes/me", { token: devB.json.deviceToken });
    const keyringB = await decapsulateVaultKeyringForDevice({
      envelope: myEnvsB.json.envelopes[0],
      vaultId: devA.json.vault.id,
      localDeviceId: devB.json.device.id,
      localKeys: keysB,
      config: createdE2ee.config,
    });
    assert.equal(keyringB.currentEpoch, 1);

    // Pair Desktop C and verify all 3 appear in Registered devices
    const pC = await apiJson(baseUrl, "/api/pair/start", { method: "POST", token: devA.json.deviceToken, body: {} });
    const devC = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: {
        pairingCode: pC.json.pairingCode,
        deviceName: "Desktop C",
        platform: "desktop",
        publicKeys: keysC.publicKeys,
      },
    });
    assert.equal(devC.status, 201);

    const listRes = await apiJson(baseUrl, "/api/devices", { token: devA.json.deviceToken });
    assert.equal(listRes.json.devices.length, 3);

    // Revoke Desktop C & rotate vault keys to epoch 2 (excluding C, including B)
    const revC = await apiJson(baseUrl, `/api/devices/${devC.json.device.id}/revoke`, {
      method: "POST",
      token: devA.json.deviceToken,
      body: {},
    });
    assert.equal(revC.status, 200);
    assert.ok(revC.json.device.revokedAt);

    const cAfterRevoke = await apiJson(baseUrl, "/api/status", { token: devC.json.deviceToken });
    assert.equal(cAfterRevoke.status, 401);
    assert.equal(cAfterRevoke.json.error, "device_revoked");

    const rotated = await rotateVaultKeyring({
      keyring: createdE2ee.keyring,
      recoverySecret: "vault-pass-99",
      pqcEnabled: true,
    });
    const envB2 = await encapsulateVaultKeyringForDevice({
      keyring: rotated.keyring,
      vaultId: devA.json.vault.id,
      recipientDeviceId: devB.json.device.id,
      recipientPublicKeys: keysB.publicKeys,
      senderDeviceId: devA.json.device.id,
      senderPublicKeys: keysA.publicKeys,
      usePqc: true,
    });
    const rotRes = await apiJson(baseUrl, "/api/vault/e2ee/rotate", {
      method: "POST",
      token: devA.json.deviceToken,
      body: { e2ee: rotated.config, envelopes: [envB2] },
    });
    assert.equal(rotRes.status, 200);

    // TEST G: Restart server -> verify devices, public keys, E2EE epoch, and envelopes persist
    await app.close();
    app = await buildApp({ apiKey: TEST_API_KEY, dataDir: srvDir, logger: false });
    baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });

    const statusBAfter = await apiJson(baseUrl, "/api/status", { token: devB.json.deviceToken });
    assert.equal(statusBAfter.status, 200);
    assert.equal(statusBAfter.json.vault.e2ee.epoch, 2);

    const keysAfter = await apiJson(baseUrl, "/api/devices/keys", { token: devB.json.deviceToken });
    assert.equal(keysAfter.status, 200);
    assert.equal(keysAfter.json.publicKeys.fingerprint, keysB.publicKeys.fingerprint);

    const envsAfter = await apiJson(baseUrl, "/api/e2ee/envelopes/me", { token: devB.json.deviceToken });
    assert.equal(envsAfter.json.envelopes[0].epoch, 2);
    const keyringB2 = await decapsulateVaultKeyringForDevice({
      envelope: envsAfter.json.envelopes[0],
      vaultId: devA.json.vault.id,
      localDeviceId: devB.json.device.id,
      localKeys: keysB,
      config: statusBAfter.json.vault.e2ee,
    });
    assert.equal(keyringB2.currentEpoch, 2);

    // Revoked device C stays revoked after restart
    const cAfterRestart = await apiJson(baseUrl, "/api/status", { token: devC.json.deviceToken });
    assert.equal(cAfterRestart.status, 401);
  });

  it("TEST F: Preserves concurrent offline edits as conflict copies under E2EE without silent data loss", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testf-srv-"));
    const dirA = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testf-a-"));
    const dirB = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testf-b-"));
    const app = await buildApp({ apiKey: TEST_API_KEY, dataDir: srvDir, logger: false });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
      await fs.rm(dirA, { recursive: true, force: true });
      await fs.rm(dirB, { recursive: true, force: true });
    });

    const createdE2ee = await createPqcVaultConfig({ recoverySecret: "conflict-test-pass", pqcEnabled: true });
    const cryptoAdapter = await createAdapterFromVaultKeyring(createdE2ee.keyring);

    const devA = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: { vaultName: "Conflict Vault", deviceName: "Desktop", platform: "desktop", e2ee: createdE2ee.config },
    });
    const pB = await apiJson(baseUrl, "/api/pair/start", { method: "POST", token: devA.json.deviceToken, body: {} });
    const devB = await apiJson(baseUrl, "/api/pair/complete", {
      method: "POST",
      body: { pairingCode: pB.json.pairingCode, deviceName: "Android", platform: "android" },
    });

    let offline = false;
    const engA = new VaultSyncEngine({
      vault: new FsVaultAdapter(dirA),
      transport: createHttpTransport(baseUrl, devA.json.deviceToken, () => offline),
      state: makeState(),
      deviceName: "Desktop",
      cryptoProvider: cryptoAdapter,
      onPersistState: async () => {},
    });
    const engB = new VaultSyncEngine({
      vault: new FsVaultAdapter(dirB),
      transport: createHttpTransport(baseUrl, devB.json.deviceToken, () => offline),
      state: makeState(),
      deviceName: "Android",
      cryptoProvider: cryptoAdapter,
      onPersistState: async () => {},
    });

    // Baseline sync
    await fs.writeFile(path.join(dirA, "Shared.md"), "Baseline", "utf8");
    await engA.syncNow();
    await engB.syncNow();

    // Both go offline and edit Shared.md concurrently
    offline = true;
    await fs.writeFile(path.join(dirA, "Shared.md"), "Offline edit A", "utf8");
    await fs.writeFile(path.join(dirB, "Shared.md"), "Offline edit B", "utf8");

    // Reconnect both
    offline = false;
    await engA.syncNow();
    const resB = await engB.syncNow();
    assert.equal(resB.conflicts, 1);
    await engA.syncNow();

    const filesA = await fs.readdir(dirA);
    const filesB = await fs.readdir(dirB);
    assert.ok(filesA.some((f) => f.includes(".conflict-")));
    assert.ok(filesB.some((f) => f.includes(".conflict-")));

    // Neither offline edit was lost
    const allContentsB = await Promise.all(
      filesB.map((f) => fs.readFile(path.join(dirB, f), "utf8")),
    );
    assert.ok(allContentsB.includes("Offline edit A"));
    assert.ok(allContentsB.includes("Offline edit B"));
  });

  it("TEST C/G: Rejects invalid or expired pairing codes via POST /api/pair/validate and exposes server capabilities", async () => {
    const srvDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-testcg-srv-"));
    let nowMs = 1_750_000_000_000;
    const app = await buildApp({
      apiKey: TEST_API_KEY,
      dataDir: srvDir,
      logger: false,
      now: () => nowMs,
    });
    const baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    cleanups.push(async () => {
      await app.close();
      await fs.rm(srvDir, { recursive: true, force: true });
    });

    const caps = await apiJson(baseUrl, "/api/capabilities");
    assert.equal(caps.status, 200);
    assert.equal(caps.json.apiVersion, 2);
    assert.ok(caps.json.features.includes("pairing_validate"));
    assert.ok(caps.json.features.includes("device_keys"));

    const devA = await apiJson(baseUrl, "/api/vaults", {
      method: "POST",
      token: TEST_API_KEY,
      body: { vaultName: "Validation Vault", deviceName: "Desktop", platform: "desktop" },
    });
    assert.equal(devA.status, 201);

    // Wrong pairing code is rejected with structured error
    const badCode = await apiJson(baseUrl, "/api/pair/validate", {
      method: "POST",
      body: { pairingCode: "aaaa-bbbb-cccc" },
    });
    assert.equal(badCode.status, 401);
    assert.equal(badCode.json.error, "invalid_pairing_code");

    // Start short-lived pairing and let it expire
    const started = await apiJson(baseUrl, "/api/pair/start", {
      method: "POST",
      token: devA.json.deviceToken,
      body: { ttlSeconds: 60 },
    });
    assert.equal(started.status, 201);

    nowMs += 61_000;
    const expiredVal = await apiJson(baseUrl, "/api/pair/validate", {
      method: "POST",
      body: { pairingCode: started.json.pairingCode },
    });
    assert.equal(expiredVal.status, 410);
    assert.equal(expiredVal.json.error, "pairing_code_expired");
  });
});
