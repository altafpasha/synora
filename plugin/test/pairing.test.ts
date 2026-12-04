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
  });
});
