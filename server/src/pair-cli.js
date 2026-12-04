import path from "node:path";
import { renderUnicodeCompact } from "uqr";
import {
  generateDeviceToken,
  generateId,
  generatePairingCode,
  normalizePairingCode,
  sha256Hex,
} from "./crypto.js";
import { createStore } from "./store/index.js";

/**
 * Issue a short-lived, single-use pairing code and QR enrollment URI for a vault.
 * Never embeds permanent credentials in the QR payload.
 */
export async function issueCliPairing(options) {
  const { store, serverUrl, vaultSelector, initVaultName, ttlSeconds = 300, now = () => Date.now() } = options;
  await store.init();

  let vaults = await store.listVaults();
  let vault = null;

  if (vaults.length === 0) {
    if (!initVaultName) {
      return { ok: false, reason: "no_vaults" };
    }
    const createdAt = new Date(now()).toISOString();
    vault = {
      id: generateId("vlt"),
      name: initVaultName.trim(),
      createdAt,
      e2ee: null,
    };
    const anchorToken = generateDeviceToken();
    const anchorDevice = {
      id: generateId("dev"),
      vaultId: vault.id,
      name: "VPS Setup",
      platform: "unknown",
      tokenHash: sha256Hex(anchorToken),
      createdAt,
      lastSeenAt: createdAt,
      revokedAt: null,
    };
    await store.createVaultWithDevice(vault, anchorDevice);
    await store.appendAuditEvent({
      id: generateId("aud"),
      vaultId: vault.id,
      eventType: "vault_created",
      actorDeviceId: anchorDevice.id,
      targetId: vault.id,
      detail: "vps_cli_init",
      createdAt,
    });
    vaults = [vault];
  }

  if (!vault) {
    if (vaultSelector) {
      vault = vaults.find((v) => v.id === vaultSelector || v.name === vaultSelector) ?? null;
      if (!vault) {
        return { ok: false, reason: "vault_not_found", vaults };
      }
    } else if (vaults.length === 1) {
      vault = vaults[0];
    } else {
      return { ok: false, reason: "multiple_vaults", vaults };
    }
  }

  const devices = await store.listDevicesForVault(vault.id);
  const activeDevice = devices.find((d) => d.revokedAt === null) ?? null;
  if (!activeDevice) {
    return { ok: false, reason: "no_active_devices", vault };
  }

  const currentMs = now();
  const createdAt = new Date(currentMs).toISOString();
  const expiresAt = new Date(currentMs + ttlSeconds * 1000).toISOString();
  const pairingCode = generatePairingCode();
  const pairing = {
    id: generateId("pair"),
    vaultId: vault.id,
    createdByDeviceId: activeDevice.id,
    codeHash: sha256Hex(normalizePairingCode(pairingCode)),
    createdAt,
    expiresAt,
    usedAt: null,
    usedByDeviceId: null,
    revokedAt: null,
  };

  await store.createPairing(pairing);
  await store.appendAuditEvent({
    id: generateId("aud"),
    vaultId: vault.id,
    eventType: "pairing_started",
    actorDeviceId: activeDevice.id,
    targetId: pairing.id,
    detail: "vps_cli",
    createdAt,
  });

  const cleanUrl = serverUrl.trim().replace(/\/+$/, "");
  const query = new URLSearchParams({
    url: cleanUrl,
    code: pairingCode,
    exp: expiresAt,
    vault: vault.name,
  });
  const pairingUri = `obsidian://synora-pair?${query.toString()}`;

  return {
    ok: true,
    vault,
    pairingId: pairing.id,
    pairingCode,
    expiresAt,
    ttlSeconds,
    pairingUri,
    qrTerminal: renderUnicodeCompact(pairingUri, { border: 2 }),
  };
}

const isCli =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  path.basename(process.argv[1]) === "pair-cli.js";

if (isCli) {
  const args = process.argv.slice(2);
  let vaultSelector = "";
  let initVaultName = "";
  let serverUrl = process.env.SYNORA_PUBLIC_URL || "";

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--vault" && args[i + 1]) {
      vaultSelector = args[++i];
    } else if (args[i] === "--init" && args[i + 1]) {
      initVaultName = args[++i];
    } else if (args[i] === "--url" && args[i + 1]) {
      serverUrl = args[++i];
    }
  }

  if (!serverUrl) {
    console.error("Error: SYNORA_PUBLIC_URL (or --url) is required.");
    process.exit(1);
  }

  const dataDir = process.env.SYNORA_DATA_DIR || path.resolve(process.cwd(), "data");
  const dbDriver = process.env.SYNORA_DB_DRIVER === "couchdb" ? "couchdb" : "sqlite";
  const store = createStore({
    driver: dbDriver,
    dataDir,
    couchdbUrl: process.env.COUCHDB_URL,
    couchdbUser: process.env.COUCHDB_USER,
    couchdbPassword: process.env.COUCHDB_PASSWORD,
    couchdbDb: process.env.COUCHDB_DB,
  });

  try {
    const result = await issueCliPairing({
      store,
      serverUrl,
      vaultSelector: vaultSelector || undefined,
      initVaultName: initVaultName || undefined,
    });

    if (!result.ok) {
      if (result.reason === "no_vaults") {
        console.error("NO_VAULTS");
        process.exit(2);
      }
      if (result.reason === "multiple_vaults") {
        console.error("Multiple vaults found. Re-run with --vault <name-or-id>:");
        for (const v of result.vaults) {
          console.error(`  - ${v.name} (${v.id})`);
        }
        process.exit(3);
      }
      console.error(`Could not issue pairing code: ${result.reason}`);
      process.exit(1);
    }

    console.log("");
    console.log(`=== Synora Device Pairing (${result.vault.name}) ===`);
    console.log("");
    console.log(result.qrTerminal);
    console.log("");
    console.log(`Pairing code: ${result.pairingCode}`);
    console.log(`Server URL:   ${serverUrl}`);
    console.log(`Pairing link: ${result.pairingUri}`);
    console.log(`Expires at:   ${result.expiresAt} (5 minutes, single-use, no permanent secrets)`);
    console.log("");
  } finally {
    await store.close();
  }
}
