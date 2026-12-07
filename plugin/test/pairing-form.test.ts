import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import {
  applyPairingInputUpdate,
  validatePairingSubmission,
  validatePassphraseInput,
} from "../src/pairing-form.ts";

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

  it("rejects expired QR pairing URIs and validates E2EE passphrase input", () => {
    const expiredUri =
      "obsidian://synora-pair?url=https%3A%2F%2Fsync.example.com&code=7K9M-P2QR-VW4X&exp=2026-12-04T18:00:00.000Z";
    const applied = applyPairingInputUpdate(
      { pairingInput: "", serverUrl: "", deviceName: "Android" },
      expiredUri,
    );
    const validated = validatePairingSubmission(
      applied.nextState,
      Date.parse("2026-12-04T18:05:00.000Z"),
    );
    assert.equal(validated.ok, false);
    if (!validated.ok) {
      assert.equal(validated.field, "pairingInput");
      assert.match(validated.error, /expired/i);
    }

    assert.equal(validatePassphraseInput("   ").ok, false);
    assert.equal(validatePassphraseInput("my-vault-passphrase").ok, true);
  });

  it("ensures mobile settings CSS and QR styling prevent WebView collapse and preserve crisp scanning contrast", () => {
    const css = fs.readFileSync(path.resolve("styles.css"), "utf8");
    const qrSrc = fs.readFileSync(path.resolve("src/qr.ts"), "utf8");
    const settingsSrc = fs.readFileSync(path.resolve("src/settings.ts"), "utf8");

    assert.equal(css.includes("container-type: inline-size"), false);
    assert.equal(css.includes(".setting-item-info"), false);
    assert.equal(css.includes("!important"), false);
    assert.equal(qrSrc.includes(".style."), false);
    assert.equal(qrSrc.includes("document.createElement("), false);
    assert.ok(css.includes("background-color: #ffffff;"));
    assert.ok(css.includes("shape-rendering: crispEdges"));
    assert.ok(qrSrc.includes('"#000000"'));
    assert.ok(qrSrc.includes('"#ffffff"'));
    assert.ok(settingsSrc.includes("renderSetupWorkspace"));
    assert.ok(settingsSrc.includes("getSettingDefinitions(): SettingDefinitionItem[]"));
    assert.ok(settingsSrc.includes("Vault encryption passphrase"));
  });
});
