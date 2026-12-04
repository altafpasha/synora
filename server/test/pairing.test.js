import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { issueCliPairing } from "../src/pair-cli.js";
import { SqliteStore } from "../src/store/sqlite-store.js";

const TEST_API_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async function createTestServer(options = {}) {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-test-"));
  let currentTime = options.initialNow ?? Date.parse("2026-12-04T18:00:00.000Z");

  const app = await buildApp({
    apiKey: TEST_API_KEY,
    dataDir,
    now: () => currentTime,
    logger: false,
    pairRateLimitMax: options.pairRateLimitMax ?? 15,
    pairRateLimitWindowMs: options.pairRateLimitWindowMs ?? 60_000,
  });

  return {
    app,
    dataDir,
    advanceMs(ms) {
      currentTime += ms;
    },
    async reopen() {
      await app.close();
      return buildApp({
        apiKey: TEST_API_KEY,
        dataDir,
        now: () => currentTime,
        logger: false,
      });
    },
  };
}

describe("Synora M3 server API", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      await fn();
    }
  });

  it("creates a vault, pairs a second device with a short-lived code, and lists devices", async () => {
    const ctx = await createTestServer();
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const createRes = await ctx.app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: "Personal Notes", deviceName: "MacBook Pro", platform: "desktop" },
    });
    assert.equal(createRes.statusCode, 201);
    const created = createRes.json();
    assert.equal(created.vault.name, "Personal Notes");
    assert.equal(created.device.name, "MacBook Pro");
    assert.ok(created.deviceToken.startsWith("syn_dev_"));

    const startRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${created.deviceToken}` },
      payload: { ttlSeconds: 300 },
    });
    assert.equal(startRes.statusCode, 201);
    const started = startRes.json();
    assert.match(started.pairingCode, /^[23456789A-Z]{4}-[23456789A-Z]{4}-[23456789A-Z]{4}$/);
    assert.equal(started.ttlSeconds, 300);

    // Pair with lowercase and spaces to verify normalization.
    const completeRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode: started.pairingCode.toLowerCase().replaceAll("-", " "),
        deviceName: "Pixel 9",
        platform: "android",
      },
    });
    assert.equal(completeRes.statusCode, 201);
    const paired = completeRes.json();
    assert.equal(paired.vault.id, created.vault.id);
    assert.equal(paired.device.name, "Pixel 9");
    assert.equal(paired.device.platform, "android");
    assert.notEqual(paired.deviceToken, created.deviceToken);

    const statusRes = await ctx.app.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${paired.deviceToken}` },
    });
    assert.equal(statusRes.statusCode, 200);
    const status = statusRes.json();
    assert.equal(status.service, "Synora");
    assert.equal(status.authType, "device");
    assert.equal(status.syncEnabled, true);
    assert.equal(status.device.id, paired.device.id);

    const devicesRes = await ctx.app.inject({
      method: "GET",
      url: "/api/devices",
      headers: { authorization: `Bearer ${paired.deviceToken}` },
    });
    assert.equal(devicesRes.statusCode, 200);
    const { devices } = devicesRes.json();
    assert.equal(devices.length, 2);
    assert.equal(devices.find((d) => d.id === created.device.id).isCurrent, false);
    assert.equal(devices.find((d) => d.id === paired.device.id).isCurrent, true);

    // Ensure no plaintext token or pairing code is stored on disk.
    const rawDb = await fs.readFile(path.join(ctx.dataDir, "synora.db"));
    assert.equal(rawDb.includes(created.deviceToken), false);
    assert.equal(rawDb.includes(paired.deviceToken), false);
    assert.equal(rawDb.includes(started.pairingCode), false);
  });

  it("rejects expired pairing codes", async () => {
    const ctx = await createTestServer();
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const createRes = await ctx.app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: "Work", deviceName: "Laptop", platform: "desktop" },
    });
    const { deviceToken } = createRes.json();

    const startRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${deviceToken}` },
      payload: { ttlSeconds: 60 },
    });
    const { pairingCode } = startRes.json();

    ctx.advanceMs(60_000);

    const completeRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode, deviceName: "iPhone", platform: "ios" },
    });
    assert.equal(completeRes.statusCode, 410);
    assert.equal(completeRes.json().error, "pairing_code_expired");
  });

  it("rejects reused pairing codes and concurrent replay attempts", async () => {
    const ctx = await createTestServer();
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const createRes = await ctx.app.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: "Vault", deviceName: "Laptop", platform: "desktop" },
    });
    const { deviceToken } = createRes.json();

    const startRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${deviceToken}` },
    });
    const { pairingCode } = startRes.json();

    // Concurrent replay race test: only one caller may redeem a single-use code.
    const [first, second] = await Promise.all([
      ctx.app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode, deviceName: "Device A", platform: "android" },
      }),
      ctx.app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode, deviceName: "Device B", platform: "ios" },
      }),
    ]);

    const codes = [first.statusCode, second.statusCode].sort();
    assert.deepEqual(codes, [201, 409]);

    const third = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode, deviceName: "Device C", platform: "desktop" },
    });
    assert.equal(third.statusCode, 409);
    assert.equal(third.json().error, "pairing_code_used");
  });

  it("rejects unauthorized requests across endpoints", async () => {
    const ctx = await createTestServer();
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    assert.equal((await ctx.app.inject({ method: "GET", url: "/api/status" })).statusCode, 401);
    assert.equal(
      (
        await ctx.app.inject({
          method: "GET",
          url: "/api/status",
          headers: { authorization: "Bearer invalid-key" },
        })
      ).statusCode,
      401,
    );
    assert.equal(
      (
        await ctx.app.inject({
          method: "POST",
          url: "/api/vaults",
          headers: { authorization: "Bearer wrong-bootstrap-key" },
          payload: { vaultName: "V", deviceName: "D" },
        })
      ).statusCode,
      401,
    );
    assert.equal(
      (
        await ctx.app.inject({
          method: "POST",
          url: "/api/pair/start",
          headers: { authorization: `Bearer ${TEST_API_KEY}` },
        })
      ).statusCode,
      401,
    );
    assert.equal(
      (
        await ctx.app.inject({
          method: "GET",
          url: "/api/devices",
          headers: { authorization: "Bearer syn_dev_nonexistent" },
        })
      ).statusCode,
      401,
    );
    assert.equal(
      (
        await ctx.app.inject({
          method: "POST",
          url: "/api/pair/complete",
          payload: { pairingCode: "AAAA-BBBB-CCCC", deviceName: "Attacker" },
        })
      ).statusCode,
      401,
    );
  });

  it("revokes device credentials, invalidates its unused pairing codes, and persists across restarts", async () => {
    const ctx = await createTestServer();
    let activeApp = ctx.app;
    cleanups.push(async () => {
      await activeApp.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const createRes = await activeApp.inject({
      method: "POST",
      url: "/api/vaults",
      headers: { authorization: `Bearer ${TEST_API_KEY}` },
      payload: { vaultName: "Main", deviceName: "Desktop", platform: "desktop" },
    });
    const first = createRes.json();

    const startRes = await activeApp.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${first.deviceToken}` },
    });
    const pairRes = await activeApp.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode: startRes.json().pairingCode,
        deviceName: "iPad",
        platform: "ios",
      },
    });
    const second = pairRes.json();

    // Second device creates a pairing code, then first device revokes second device.
    const unusedCodeRes = await activeApp.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${second.deviceToken}` },
    });
    const unusedCode = unusedCodeRes.json().pairingCode;

    const revokeRes = await activeApp.inject({
      method: "POST",
      url: `/api/devices/${second.device.id}/revoke`,
      headers: { authorization: `Bearer ${first.deviceToken}` },
    });
    assert.equal(revokeRes.statusCode, 200);
    assert.ok(revokeRes.json().device.revokedAt);

    // Revoked device token must be rejected everywhere.
    const revokedStatus = await activeApp.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${second.deviceToken}` },
    });
    assert.equal(revokedStatus.statusCode, 401);
    assert.equal(revokedStatus.json().error, "device_revoked");

    const revokedDevices = await activeApp.inject({
      method: "GET",
      url: "/api/devices",
      headers: { authorization: `Bearer ${second.deviceToken}` },
    });
    assert.equal(revokedDevices.statusCode, 401);
    assert.equal(revokedDevices.json().error, "device_revoked");

    const revokedPairStart = await activeApp.inject({
      method: "POST",
      url: "/api/pair/start",
      headers: { authorization: `Bearer ${second.deviceToken}` },
    });
    assert.equal(revokedPairStart.statusCode, 401);
    assert.equal(revokedPairStart.json().error, "device_revoked");

    // Unused pairing code created by the revoked device must also fail.
    const unusedAttempt = await activeApp.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: unusedCode, deviceName: "Rogue", platform: "android" },
    });
    assert.equal(unusedAttempt.statusCode, 401);
    assert.equal(unusedAttempt.json().error, "pairing_revoked");

    // Reopen server from disk and verify state persisted accurately.
    activeApp = await ctx.reopen();

    const persistedFirstStatus = await activeApp.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${first.deviceToken}` },
    });
    assert.equal(persistedFirstStatus.statusCode, 200);

    const persistedRevokedStatus = await activeApp.inject({
      method: "GET",
      url: "/api/status",
      headers: { authorization: `Bearer ${second.deviceToken}` },
    });
    assert.equal(persistedRevokedStatus.statusCode, 401);
    assert.equal(persistedRevokedStatus.json().error, "device_revoked");
  });

  it("isolates devices across separate vaults and rate-limits guessing", async () => {
    const ctx = await createTestServer({ pairRateLimitMax: 3 });
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const vaultA = (
      await ctx.app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Vault A", deviceName: "Dev A" },
      })
    ).json();

    const vaultB = (
      await ctx.app.inject({
        method: "POST",
        url: "/api/vaults",
        headers: { authorization: `Bearer ${TEST_API_KEY}` },
        payload: { vaultName: "Vault B", deviceName: "Dev B" },
      })
    ).json();

    const crossRevoke = await ctx.app.inject({
      method: "POST",
      url: `/api/devices/${vaultA.device.id}/revoke`,
      headers: { authorization: `Bearer ${vaultB.deviceToken}` },
    });
    assert.equal(crossRevoke.statusCode, 404);

    for (let i = 0; i < 3; i += 1) {
      const failRes = await ctx.app.inject({
        method: "POST",
        url: "/api/pair/complete",
        payload: { pairingCode: "ZZZZ-ZZZZ-ZZZZ", deviceName: "Guess" },
      });
      assert.equal(failRes.statusCode, 401);
    }

    const limitedRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: { pairingCode: "ZZZZ-ZZZZ-ZZZZ", deviceName: "Guess" },
    });
    assert.equal(limitedRes.statusCode, 429);
    assert.equal(limitedRes.json().error, "rate_limited");
  });

  it("issues short-lived terminal QR pairing codes via VPS CLI without permanent credentials", async () => {
    const ctx = await createTestServer();
    cleanups.push(async () => {
      await ctx.app.close();
      await fs.rm(ctx.dataDir, { recursive: true, force: true });
    });

    const cliStore = new SqliteStore({ dataDir: ctx.dataDir });
    const cliResult = await issueCliPairing({
      store: cliStore,
      serverUrl: "https://sync.example.com",
      initVaultName: "VPS Vault",
    });
    await cliStore.close();

    assert.equal(cliResult.ok, true);
    assert.ok(cliResult.qrTerminal.length > 50);
    assert.ok(cliResult.pairingUri.startsWith("obsidian://synora-pair?"));
    assert.equal(cliResult.pairingUri.includes(TEST_API_KEY), false);
    assert.equal(cliResult.pairingUri.includes("syn_dev_"), false);

    const completeRes = await ctx.app.inject({
      method: "POST",
      url: "/api/pair/complete",
      payload: {
        pairingCode: cliResult.pairingCode,
        deviceName: "Phone",
        platform: "android",
      },
    });
    assert.equal(completeRes.statusCode, 201);
    assert.equal(completeRes.json().vault.name, "VPS Vault");
  });
});
