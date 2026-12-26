import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  classifyApiError,
  evaluateServerCompatibility,
  parseServerCapabilities,
} from "../src/compatibility.ts";

describe("Synora plugin/server API compatibility checks", () => {
  it("flags an older server missing /api/capabilities and /health capabilities as requiring upgrade", () => {
    const parsedHealth = parseServerCapabilities({ ok: true, service: "Synora" });
    const result = evaluateServerCompatibility(parsedHealth, {
      fromHealthFallback: true,
      statusCode: 200,
    });

    assert.equal(result.compatible, false);
    assert.equal(result.reason, "server_upgrade_required");
    assert.match(result.message ?? "", /server upgrade required/i);
    assert.match(result.message ?? "", /\/api\/pair\/validate/);
    assert.match(result.message ?? "", /\/api\/devices\/keys/);
  });

  it("accepts a compatible v0.4.6+ server advertising apiVersion >= 2 and required features", () => {
    const parsedCaps = parseServerCapabilities({
      ok: true,
      service: "Synora",
      version: "0.4.8",
      apiVersion: 2,
      minPluginVersion: "0.4.6",
      features: ["pairing_validate", "pairing_complete", "device_keys", "e2ee_v2_envelopes"],
    });
    const result = evaluateServerCompatibility(parsedCaps, { statusCode: 200 });

    assert.equal(result.compatible, true);
    assert.equal(result.reason, "ok");
  });

  it("translates Fastify 404 Route not found on /api/pair/validate and /api/devices/keys into server_upgrade_required", () => {
    const pairErr = classifyApiError(404, "POST", "/api/pair/validate", {
      statusCode: 404,
      error: "Not Found",
      message: "Route POST:/api/pair/validate not found",
    });
    assert.equal(pairErr.code, "server_upgrade_required");
    assert.doesNotMatch(pairErr.message, /^Route POST:\/api\/pair\/validate not found$/);
    assert.match(pairErr.message, /upgrade/i);

    const keysErr = classifyApiError(404, "POST", "/api/devices/keys", {
      statusCode: 404,
      error: "Not Found",
      message: "Route POST:/api/devices/keys not found",
    });
    assert.equal(keysErr.code, "server_upgrade_required");
    assert.match(keysErr.message, /POST \/api\/devices\/keys/);
  });

  it("preserves domain errors such as vault_not_found or invalid_pairing_code on valid servers", () => {
    const vaultErr = classifyApiError(404, "POST", "/api/pair/validate", {
      error: "vault_not_found",
      message: "Vault no longer exists.",
    });
    assert.equal(vaultErr.code, "vault_not_found");
    assert.equal(vaultErr.message, "Vault no longer exists.");

    const pairingErr = classifyApiError(401, "POST", "/api/pair/validate", {
      error: "invalid_pairing_code",
      message: "Invalid pairing code.",
    });
    assert.equal(pairingErr.code, "invalid_pairing_code");
    assert.equal(pairingErr.message, "Invalid pairing code.");
  });

  it("returns an actionable Cloudflare Tunnel message on HTTP 530", () => {
    const res = evaluateServerCompatibility(null, { statusCode: 530 });
    assert.equal(res.compatible, false);
    assert.equal(res.reason, "server_unavailable");
    assert.match(res.message ?? "", /1033|Cloudflare Tunnel/i);
  });

  it("reports v0.5.0+ requirement when /api/ai/clients returns 404", () => {
    const aiErr = classifyApiError(404, "GET", "/api/ai/clients", {
      statusCode: 404,
      error: "Not Found",
      message: "Route GET:/api/ai/clients not found",
    });
    assert.equal(aiErr.code, "server_upgrade_required");
    assert.match(aiErr.message, /v0\.5\.0\+/);
  });
});
