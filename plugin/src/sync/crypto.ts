import {
  createPqcVaultCryptoAdapter,
  unwrapKeyringWithRecovery,
  type E2eeV2Config,
  type VaultKeyring,
} from "./pqc.ts";
import type { VaultCryptoAdapter } from "./types.ts";

export * from "./pqc.ts";

export type AnyE2eeConfig = E2eeConfig | E2eeV2Config;

const MAGIC_HEADER = new Uint8Array([0x53, 0x59, 0x4e, 0x31]); // "SYN1"
const KEYCHECK_PLAINTEXT = "synora-e2ee-keycheck-v1";
const DEFAULT_PBKDF2_ITERATIONS = 210_000;

export interface E2eeConfig {
  version?: 1;
  enabled: true;
  kdf: "pbkdf2-sha256";
  iterations: number;
  salt: string;
  keyCheck: string;
}

export interface DerivedVaultKeys {
  contentKey: CryptoKey;
  pathMacKey: CryptoKey;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toExactBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveMasterBytes(
  passphrase: string,
  saltBytes: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toExactBuffer(enc.encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: toExactBuffer(saltBytes),
      iterations,
    },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

export async function importMasterKey(masterKeyB64: string): Promise<DerivedVaultKeys> {
  const masterBytes = fromBase64Url(masterKeyB64);
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    toExactBuffer(masterBytes),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const enc = new TextEncoder();
  const zeroSalt = new Uint8Array(32);

  const contentKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: zeroSalt,
      info: enc.encode("synora-content-v1"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );

  const pathMacKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: zeroSalt,
      info: enc.encode("synora-path-v1"),
    },
    hkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );

  return { contentKey, pathMacKey };
}

async function encryptRawGcm(contentKey: CryptoKey, plaintext: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      contentKey,
      toExactBuffer(plaintext),
    ),
  );
  const out = new Uint8Array(MAGIC_HEADER.length + iv.length + encrypted.length);
  out.set(MAGIC_HEADER, 0);
  out.set(iv, MAGIC_HEADER.length);
  out.set(encrypted, MAGIC_HEADER.length + iv.length);
  return out;
}

async function decryptRawGcm(contentKey: CryptoKey, envelope: Uint8Array): Promise<Uint8Array> {
  if (envelope.length < MAGIC_HEADER.length + 12 + 16) {
    throw new Error("Encrypted payload is truncated or invalid.");
  }
  for (let i = 0; i < MAGIC_HEADER.length; i += 1) {
    if (envelope[i] !== MAGIC_HEADER[i]) {
      throw new Error("Unsupported Synora encrypted envelope version.");
    }
  }
  const iv = envelope.slice(MAGIC_HEADER.length, MAGIC_HEADER.length + 12);
  const ciphertext = envelope.slice(MAGIC_HEADER.length + 12);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    contentKey,
    toExactBuffer(ciphertext),
  );
  return new Uint8Array(plain);
}

/**
 * Initialize new E2EE parameters and derived keys from a user passphrase.
 */
export async function createE2eeVaultConfig(
  passphrase: string,
  iterations = DEFAULT_PBKDF2_ITERATIONS,
): Promise<{ config: E2eeConfig; keys: DerivedVaultKeys; masterKeyB64: string }> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Encryption passphrase must be at least 8 characters.");
  }
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const masterBytes = await deriveMasterBytes(passphrase, saltBytes, iterations);
  const masterKeyB64 = toBase64Url(masterBytes);
  const keys = await importMasterKey(masterKeyB64);

  const checkBytes = await encryptRawGcm(
    keys.contentKey,
    new TextEncoder().encode(KEYCHECK_PLAINTEXT),
  );

  return {
    config: {
      enabled: true,
      kdf: "pbkdf2-sha256",
      iterations,
      salt: toBase64Url(saltBytes),
      keyCheck: toBase64Url(checkBytes),
    },
    keys,
    masterKeyB64,
  };
}

/**
 * Derive vault keys from a passphrase and verify against the server's non-secret keyCheck.
 */
export async function unlockE2eeWithPassphrase(
  passphrase: string,
  config: E2eeConfig,
): Promise<{ keys: DerivedVaultKeys; masterKeyB64: string }> {
  const saltBytes = fromBase64Url(config.salt);
  const masterBytes = await deriveMasterBytes(passphrase, saltBytes, config.iterations);
  const masterKeyB64 = toBase64Url(masterBytes);
  const keys = await importMasterKey(masterKeyB64);

  try {
    const plain = await decryptRawGcm(keys.contentKey, fromBase64Url(config.keyCheck));
    const decoded = new TextDecoder().decode(plain);
    if (decoded !== KEYCHECK_PLAINTEXT) {
      throw new Error("Key check mismatch");
    }
  } catch {
    throw new Error("Incorrect vault encryption passphrase.");
  }

  return { keys, masterKeyB64 };
}

/**
 * Create a VaultCryptoAdapter consumed by VaultSyncEngine for zero-knowledge sync.
 */
export function createVaultCryptoAdapter(keys: DerivedVaultKeys): VaultCryptoAdapter {
  return {
    async blindPath(plainPath: string): Promise<string> {
      const mac = await crypto.subtle.sign(
        "HMAC",
        keys.pathMacKey,
        toExactBuffer(new TextEncoder().encode(plainPath)),
      );
      const bytes = new Uint8Array(mac);
      let hex = "";
      for (let i = 0; i < bytes.length; i += 1) {
        hex += bytes[i].toString(16).padStart(2, "0");
      }
      return `e2ee/${hex}`;
    },

    async encryptBytes(plainBytes: ArrayBuffer): Promise<ArrayBuffer> {
      const out = await encryptRawGcm(keys.contentKey, new Uint8Array(plainBytes));
      return toExactBuffer(out);
    },

    async decryptBytes(cipherBytes: ArrayBuffer): Promise<ArrayBuffer> {
      const plain = await decryptRawGcm(keys.contentKey, new Uint8Array(cipherBytes));
      return toExactBuffer(plain);
    },

    async encryptMeta(meta): Promise<string> {
      const jsonBytes = new TextEncoder().encode(JSON.stringify(meta));
      const out = await encryptRawGcm(keys.contentKey, jsonBytes);
      return toBase64Url(out);
    },

    async decryptMeta(encryptedMeta: string) {
      const plainBytes = await decryptRawGcm(keys.contentKey, fromBase64Url(encryptedMeta));
      const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as {
        path: string;
        size: number;
        mtimeMs: number;
        plaintextHash: string;
      };
      if (!parsed || typeof parsed.path !== "string" || typeof parsed.plaintextHash !== "string") {
        throw new Error("Invalid decrypted file metadata.");
      }
      return parsed;
    },
  };
}

/**
 * Build a VaultCryptoAdapter from a Quantum-Safe v2 VaultKeyring, automatically
 * preserving read compatibility with legacy SYN1 blobs if upgraded from v1.
 */
export async function createAdapterFromVaultKeyring(
  keyring: VaultKeyring,
): Promise<VaultCryptoAdapter> {
  let legacyAdapter: VaultCryptoAdapter | null = null;
  if (keyring.legacyV1MasterKeyB64) {
    const legacyKeys = await importMasterKey(keyring.legacyV1MasterKeyB64);
    legacyAdapter = createVaultCryptoAdapter(legacyKeys);
  }
  return createPqcVaultCryptoAdapter(keyring, legacyAdapter);
}

export type LocalVaultUnlockResult =
  | {
      version: 1;
      masterKeyB64: string;
      cryptoAdapter: VaultCryptoAdapter;
    }
  | {
      version: 2;
      keyring: VaultKeyring;
      cryptoAdapter: VaultCryptoAdapter;
    };

/**
 * Locally derive and verify vault encryption keys from a user passphrase or recovery key
 * against the server-stored non-secret vault E2EE metadata (never sending the passphrase).
 */
export async function unlockLocalVaultKeys(
  passphrase: string,
  config: AnyE2eeConfig,
): Promise<LocalVaultUnlockResult> {
  if (!passphrase || !passphrase.trim()) {
    throw new Error("Enter your vault encryption passphrase.");
  }

  if (config.version === 2) {
    const keyring = await unwrapKeyringWithRecovery(config, passphrase);
    const cryptoAdapter = await createAdapterFromVaultKeyring(keyring);
    return {
      version: 2,
      keyring,
      cryptoAdapter,
    };
  }

  const { keys, masterKeyB64 } = await unlockE2eeWithPassphrase(passphrase, config);
  const cryptoAdapter = createVaultCryptoAdapter(keys);
  return {
    version: 1,
    masterKeyB64,
    cryptoAdapter,
  };
}
