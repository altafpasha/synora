import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildPairingUri,
  createQrMatrix,
  formatPairingCode,
  isPairingExpired,
  normalizeAndValidateServerUrl,
  parsePairingInput,
} from "../src/pairing.ts";
import { boostContrastRgba, decodeQrFromRgba } from "../src/qr-scanner.ts";
import {
  createE2eeVaultConfig,
  createPqcVaultConfig,
  unlockLocalVaultKeys,
} from "../src/sync/crypto.ts";

describe("Synora plugin pairing helpers", () => {
  it("enforces HTTPS for remote server URLs while allowing local loopback for dev", () => {
    const validHttps = normalizeAndValidateServerUrl("https://sync.example.com/");
    assert.equal(validHttps.ok, true);
    if (validHttps.ok) {
      assert.equal(validHttps.url, "https://sync.example.com");
    }

    const remoteHttp = normalizeAndValidateServerUrl("http://sync.example.com");
    assert.equal(remoteHttp.ok, false);

    const localHttp = normalizeAndValidateServerUrl("http://127.0.0.1:3000/");
    assert.equal(localHttp.ok, true);

    const withCreds = normalizeAndValidateServerUrl("https://user:pass@sync.example.com");
    assert.equal(withCreds.ok, false);
  });

  it("builds and parses QR enrollment URIs without permanent credentials", () => {
    const uri = buildPairingUri({
      serverUrl: "https://sync.example.com/",
      pairingCode: "7k9mp2qrvw4x",
      expiresAt: "2026-12-04T18:05:00.000Z",
      vaultName: "Research Vault",
    });

    assert.ok(uri.startsWith("obsidian://synora-pair?"));
    assert.equal(uri.includes("syn_dev_"), false);
    assert.equal(uri.includes("apiKey"), false);

    const parsedUri = parsePairingInput(uri);
    assert.deepEqual(parsedUri, {
      serverUrl: "https://sync.example.com",
      pairingCode: "7K9M-P2QR-VW4X",
      expiresAt: "2026-12-04T18:05:00.000Z",
      vaultName: "Research Vault",
    });

    const parsedRawCode = parsePairingInput("  7k9m p2qr vw4x ");
    assert.deepEqual(parsedRawCode, {
      pairingCode: "7K9M-P2QR-VW4X",
    });
  });

  it("detects pairing expiration and generates a valid QR matrix", () => {
    assert.equal(isPairingExpired("2026-12-04T18:05:00.000Z", Date.parse("2026-12-04T18:04:59.000Z")), false);
    assert.equal(isPairingExpired("2026-12-04T18:05:00.000Z", Date.parse("2026-12-04T18:05:00.000Z")), true);
    assert.equal(formatPairingCode("ab cd ef gh 23 45"), "ABCD-EFGH-2345");

    const matrix = createQrMatrix("obsidian://synora-pair?url=https%3A%2F%2Fsync.example.com&code=7K9M-P2QR-VW4X");
    assert.ok(matrix.length > 20);
    assert.equal(matrix.length, matrix[0].length);
    // Verify 4-module quiet zone around all four edges
    for (let borderIdx = 0; borderIdx < 4; borderIdx += 1) {
      for (let i = 0; i < matrix.length; i += 1) {
        assert.equal(matrix[borderIdx][i], false);
        assert.equal(matrix[matrix.length - 1 - borderIdx][i], false);
        assert.equal(matrix[i][borderIdx], false);
        assert.equal(matrix[i][matrix.length - 1 - borderIdx], false);
      }
    }
  });

  it("validates E2EE passphrases locally for both v1 and v2 without server calls", async () => {
    const v2 = await createPqcVaultConfig({ recoverySecret: "desktop-passphrase-123" });
    const unlockedV2 = await unlockLocalVaultKeys("desktop-passphrase-123", v2.config);
    assert.equal(unlockedV2.version, 2);
    await assert.rejects(() => unlockLocalVaultKeys("wrong-pass", v2.config), /Incorrect/);

    const v1 = await createE2eeVaultConfig("legacy-passphrase-123", 100_000);
    const unlockedV1 = await unlockLocalVaultKeys("legacy-passphrase-123", v1.config);
    assert.equal(unlockedV1.version, 1);
    await assert.rejects(() => unlockLocalVaultKeys("wrong-pass", v1.config), /Incorrect/);
  });

  it("decodes both dark-on-light and inverted light-on-dark QR images from RGBA pixels", () => {
    const uri = buildPairingUri({
      serverUrl: "https://sync.example.com",
      pairingCode: "7K9M-P2QR-VW4X",
      expiresAt: "2026-12-04T18:05:00.000Z",
      vaultName: "sec_brain",
    });
    const matrix = createQrMatrix(uri);
    const scale = 6;
    const size = matrix.length * scale;

    for (const inverted of [false, true]) {
      const rgba = new Uint8ClampedArray(size * size * 4);
      for (let y = 0; y < size; y += 1) {
        for (let x = 0; x < size; x += 1) {
          const isModule = matrix[Math.floor(y / scale)][Math.floor(x / scale)];
          const dark = inverted ? !isModule : isModule;
          const color = dark ? 0 : 255;
          const idx = (y * size + x) * 4;
          rgba[idx] = color;
          rgba[idx + 1] = color;
          rgba[idx + 2] = color;
          rgba[idx + 3] = 255;
        }
      }
      const decoded = decodeQrFromRgba(rgba, size, size);
      assert.equal(decoded, uri);
    }
  });

  it("recovers low-contrast QR image pixels via contrast normalization", () => {
    const uri = buildPairingUri({
      serverUrl: "https://sync.example.com",
      pairingCode: "7K9M-P2QR-VW4X",
      expiresAt: "2026-12-04T18:05:00.000Z",
      vaultName: "sec_brain",
    });
    const matrix = createQrMatrix(uri);
    const scale = 6;
    const size = matrix.length * scale;
    const lowContrast = new Uint8ClampedArray(size * size * 4);
    for (let y = 0; y < size; y += 1) {
      for (let x = 0; x < size; x += 1) {
        const isModule = matrix[Math.floor(y / scale)][Math.floor(x / scale)];
        const color = isModule ? 115 : 155; // washed-out screen photo
        const idx = (y * size + x) * 4;
        lowContrast[idx] = color;
        lowContrast[idx + 1] = color;
        lowContrast[idx + 2] = color;
        lowContrast[idx + 3] = 255;
      }
    }
    const boosted = boostContrastRgba(lowContrast);
    assert.equal(decodeQrFromRgba(boosted, size, size), uri);
  });
});
