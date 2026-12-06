import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { applyPairingInputUpdate, validatePairingSubmission } from "../src/pairing-form.ts";

describe("Synora pairing form helper", () => {
  it("auto-populates long Cloudflare Tunnel Server URL when pasting or scanning a pairing URI", () => {
    const longUrl = "https://quantum-sync-alpha-bravo-charlie-delta.trycloudflare.com";
    const uri = `obsidian://synora-pair?url=${encodeURIComponent(longUrl)}&code=7k9m-p2qr-vw4x&vault=${encodeURIComponent("Main Notes")}`;

    const updated = applyPairingInputUpdate(
      {
        pairingInput: "",
        serverUrl: "",
        deviceName: "Pixel 9",
      },
      `  ${uri}  `,
    );

    assert.equal(updated.autoFilledServerUrl, true);
    assert.equal(updated.detectedVaultName, "Main Notes");
    assert.equal(updated.nextState.serverUrl, longUrl);

    const validated = validatePairingSubmission(updated.nextState);
    assert.equal(validated.ok, true);
    if (validated.ok) {
      assert.equal(validated.pairingCode, "7K9M-P2QR-VW4X");
      assert.equal(validated.serverUrl, longUrl);
      assert.equal(validated.deviceName, "Pixel 9");
    }
  });

  it("normalizes plain manual codes and keeps user-entered Server URL", () => {
    const updated = applyPairingInputUpdate(
      {
        pairingInput: "",
        serverUrl: "https://sync.example.com/",
        deviceName: "MacBook Pro",
      },
      "abcd efgh 1234",
    );

    assert.equal(updated.autoFilledServerUrl, false);
    const validated = validatePairingSubmission(updated.nextState);
    assert.equal(validated.ok, true);
    if (validated.ok) {
      assert.equal(validated.pairingCode, "ABCD-EFGH-1234");
      assert.equal(validated.serverUrl, "https://sync.example.com");
    }
  });

  it("returns field-specific errors for invalid pairing codes, HTTP remote URLs, and missing device names", () => {
    const badCode = validatePairingSubmission({
      pairingInput: "123",
      serverUrl: "https://sync.example.com",
      deviceName: "Phone",
    });
    assert.equal(badCode.ok, false);
    if (!badCode.ok) assert.equal(badCode.field, "pairingInput");

    const badUrl = validatePairingSubmission({
      pairingInput: "ABCD-EFGH-1234",
      serverUrl: "http://sync.example.com",
      deviceName: "Phone",
    });
    assert.equal(badUrl.ok, false);
    if (!badUrl.ok) assert.equal(badUrl.field, "serverUrl");

    const badDevice = validatePairingSubmission({
      pairingInput: "ABCD-EFGH-1234",
      serverUrl: "https://sync.example.com",
      deviceName: "   ",
    });
    assert.equal(badDevice.ok, false);
    if (!badDevice.ok) assert.equal(badDevice.field, "deviceName");
  });
});
