import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { VaultCryptoAdapter } from "./types.ts";

const SYN2_MAGIC = new Uint8Array([0x53, 0x59, 0x4e, 0x32]); // "SYN2"
const SYN2_ALG_AES256GCM = 0x02;
const SYN2_HEADER_LEN = 4 + 1 + 4 + 12; // magic + alg + uint32BE epoch + 12B IV = 21 bytes
const KEYCHECK_V2_PLAINTEXT = "synora-e2ee-keycheck-v2";
const RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 chars (5 bits/char)

export const PQC_SUITE_HYBRID = "ml-kem-768+x25519+aes-256-gcm+hkdf-sha256" as const;
export const PQC_SUITE_CLASSICAL = "x25519+aes-256-gcm+hkdf-sha256" as const;

export const DEFAULT_ARGON2_PARAMS: Argon2Params = {
  m: 19456, // 19 MiB (OWASP minimum recommended Argon2id memory parameter)
  t: 2,
  p: 1,
};

export interface Argon2Params {
  m: number;
  t: number;
  p: number;
}

export interface DevicePublicKeys {
  suite: "ml-kem-768+x25519";
  mlKem768Pub: string;
  x25519Pub: string;
  fingerprint: string;
}

export interface DeviceKeyPair {
  publicKeys: DevicePublicKeys;
  mlKem768Priv: string;
  x25519Priv: string;
}

export interface RecoveryWrapConfig {
  wrapVersion: 2;
  kdf: "argon2id";
  kdfParams: Argon2Params;
  salt: string;
  wrappedKeyring: string; // SYN2 envelope encrypted under Argon2id key with AAD
  hint: string;
}

export interface E2eeV2Config {
  version: 2;
  enabled: true;
  suite: typeof PQC_SUITE_HYBRID | typeof PQC_SUITE_CLASSICAL;
  pqcEnabled: boolean;
  epoch: number;
  kdf: "argon2id";
  kdfParams: Argon2Params;
  salt: string;
  keyCheck: string;
  recoveryWrap: RecoveryWrapConfig;
}

export interface VaultKeyring {
  version: 2;
  pqcEnabled: boolean;
  currentEpoch: number;
  pathKeyB64: string;
  epochs: Record<number, string>;
  legacyV1MasterKeyB64?: string;
}

export interface SealedKeyEnvelope {
  id: string;
  vaultId: string;
  recipientDeviceId: string;
  senderDeviceId: string;
  suite: typeof PQC_SUITE_HYBRID | typeof PQC_SUITE_CLASSICAL;
  epoch: number;
  kemCiphertextB64: string;
  x25519EphemeralPubB64: string;
  wrappedKeyB64: string;
  senderFingerprint: string;
  createdAt: string;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(value: string): Uint8Array {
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

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

function generateId(prefix: string): string {
  return `${prefix}_${toBase64Url(randomBytes(12))}`;
}

/**
 * Compute deterministic, human-verifiable key fingerprint and confirmation code
 * from a device's hybrid ML-KEM-768 + X25519 public keys.
 */
export function computePublicKeyFingerprint(mlKem768Pub: string, x25519Pub: string): string {
  const input = new TextEncoder().encode(`synora-device-fp-v2|${mlKem768Pub}|${x25519Pub}`);
  return bytesToHex(sha256(input));
}

/**
 * Format a 64-hex fingerprint as an easy-to-compare verification code (e.g., 8F3A-91C2-04B7).
 */
export function formatFingerprintCode(fingerprintHex: string): string {
  const clean = fingerprintHex.replace(/[^a-fA-F0-9]/g, "").toUpperCase().slice(0, 12);
  if (clean.length < 12) return clean;
  return `${clean.slice(0, 4)}-${clean.slice(4, 8)}-${clean.slice(8, 12)}`;
}

/**
 * Generate a local hybrid device identity keypair (ML-KEM-768 + X25519).
 * Secret keys remain strictly on-device and are never transmitted to the server.
 */
export function generateDeviceKeyPair(): DeviceKeyPair {
  const kem = ml_kem768.keygen();
  const xkp = x25519.keygen();
  const mlKem768Pub = toBase64Url(kem.publicKey);
  const x25519Pub = toBase64Url(xkp.publicKey);
  const fingerprint = computePublicKeyFingerprint(mlKem768Pub, x25519Pub);

  return {
    publicKeys: {
      suite: "ml-kem-768+x25519",
      mlKem768Pub,
      x25519Pub,
      fingerprint,
    },
    mlKem768Priv: toBase64Url(kem.secretKey),
    x25519Priv: toBase64Url(xkp.secretKey),
  };
}

/**
 * Generate a 140-bit recovery key formatted into readable 4-character groups.
 */
export function generateRecoveryKey(): string {
  const bytes = randomBytes(28);
  let raw = "";
  for (let i = 0; i < 28; i += 1) {
    raw += RECOVERY_ALPHABET[bytes[i] % RECOVERY_ALPHABET.length];
  }
  const groups = raw.match(/.{1,4}/g) ?? [raw];
  return `SYNR-${groups.join("-")}`;
}

/**
 * Normalize recovery secret for consistent Argon2id derivation across devices.
 * Preserves case if user supplied a custom passphrase, normalizes formatting for SYNR- keys.
 */
export function normalizeRecoverySecret(raw: string): string {
  const trimmed = raw.trim();
  if (/^synr-/i.test(trimmed)) {
    return trimmed.toUpperCase().replace(/\s+/g, "");
  }
  return trimmed;
}

/**
 * Derive a 32-byte key from a recovery secret using Argon2id (RFC 9106).
 */
export function deriveArgon2idKey(
  secret: string,
  saltBytes: Uint8Array,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS,
): Uint8Array {
  const normalized = normalizeRecoverySecret(secret);
  if (normalized.length < 8) {
    throw new Error("Recovery passphrase or key must be at least 8 characters.");
  }
  return argon2id(new TextEncoder().encode(normalized), saltBytes, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: 32,
  });
}

async function importAesGcmKey(raw32: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  if (raw32.byteLength !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key.");
  }
  return crypto.subtle.importKey("raw", toExactBuffer(raw32), { name: "AES-GCM" }, false, usages);
}

function buildSyn2Aad(purpose: string, epoch: number): Uint8Array {
  return new TextEncoder().encode(`SYN2|${purpose}|epoch=${epoch}`);
}

export async function encryptSyn2WithRawKey(
  raw32: Uint8Array,
  plaintext: Uint8Array,
  epoch: number,
  purpose: string,
): Promise<Uint8Array> {
  const key = await importAesGcmKey(raw32, ["encrypt"]);
  const iv = randomBytes(12);
  const aad = buildSyn2Aad(purpose, epoch);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toExactBuffer(iv),
        additionalData: toExactBuffer(aad),
      },
      key,
      toExactBuffer(plaintext),
    ),
  );

  const out = new Uint8Array(SYN2_HEADER_LEN + encrypted.length);
  out.set(SYN2_MAGIC, 0);
  out[4] = SYN2_ALG_AES256GCM;
  const view = new DataView(out.buffer);
  view.setUint32(5, epoch >>> 0, false);
  out.set(iv, 9);
  out.set(encrypted, SYN2_HEADER_LEN);
  return out;
}

export function isSyn2Envelope(bytes: Uint8Array): boolean {
  if (bytes.length < SYN2_HEADER_LEN + 16) return false;
  for (let i = 0; i < 4; i += 1) {
    if (bytes[i] !== SYN2_MAGIC[i]) return false;
  }
  return true;
}

export function parseSyn2Epoch(bytes: Uint8Array): number {
  if (!isSyn2Envelope(bytes)) {
    throw new Error("Invalid SYN2 encrypted envelope header.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getUint32(5, false);
}

export async function decryptSyn2WithEpochResolver(
  envelope: Uint8Array,
  purpose: string,
  resolveEpochKey: (epoch: number) => Uint8Array | null,
): Promise<Uint8Array> {
  if (!isSyn2Envelope(envelope)) {
    throw new Error("Unsupported or truncated SYN2 encrypted payload.");
  }
  if (envelope[4] !== SYN2_ALG_AES256GCM) {
    throw new Error(`Unsupported SYN2 algorithm identifier: ${envelope[4]}`);
  }
  const epoch = parseSyn2Epoch(envelope);
  const rawKey = resolveEpochKey(epoch);
  if (!rawKey) {
    throw new Error(`Missing vault epoch key ${epoch} for decryption.`);
  }
  const iv = envelope.slice(9, 21);
  const ciphertext = envelope.slice(SYN2_HEADER_LEN);
  const aad = buildSyn2Aad(purpose, epoch);
  const key = await importAesGcmKey(rawKey, ["decrypt"]);

  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toExactBuffer(iv),
      additionalData: toExactBuffer(aad),
    },
    key,
    toExactBuffer(ciphertext),
  );
  return new Uint8Array(plain);
}

function deriveEpochSubkey(epochSecret: Uint8Array, epoch: number, label: string): Uint8Array {
  const enc = new TextEncoder();
  return hkdf(
    sha256,
    epochSecret,
    enc.encode(`synora-epoch-salt-v2|${epoch}`),
    enc.encode(`synora-${label}-v2|epoch=${epoch}`),
    32,
  );
}

async function computeKeyCheckV2(keyring: VaultKeyring): Promise<string> {
  const epochSecret = fromBase64Url(keyring.epochs[keyring.currentEpoch]);
  const contentKey = deriveEpochSubkey(epochSecret, keyring.currentEpoch, "content");
  const checkBytes = await encryptSyn2WithRawKey(
    contentKey,
    new TextEncoder().encode(KEYCHECK_V2_PLAINTEXT),
    keyring.currentEpoch,
    "keycheck",
  );
  return toBase64Url(checkBytes);
}

export async function verifyKeyringAgainstConfig(
  keyring: VaultKeyring,
  config: E2eeV2Config,
): Promise<boolean> {
  try {
    const checkBytes = fromBase64Url(config.keyCheck);
    const plain = await decryptSyn2WithEpochResolver(checkBytes, "keycheck", (epoch) => {
      const secretB64 = keyring.epochs[epoch];
      if (!secretB64) return null;
      return deriveEpochSubkey(fromBase64Url(secretB64), epoch, "content");
    });
    return new TextDecoder().decode(plain) === KEYCHECK_V2_PLAINTEXT;
  } catch {
    return false;
  }
}

export async function wrapKeyringWithRecovery(
  keyring: VaultKeyring,
  recoverySecret: string,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS,
): Promise<RecoveryWrapConfig> {
  const saltBytes = randomBytes(16);
  const saltB64 = toBase64Url(saltBytes);
  const wrapKey = deriveArgon2idKey(recoverySecret, saltBytes, params);
  const payload = new TextEncoder().encode(JSON.stringify(keyring));
  const sealed = await encryptSyn2WithRawKey(wrapKey, payload, keyring.currentEpoch, `recovery:${saltB64}`);

  const normalized = normalizeRecoverySecret(recoverySecret);
  const hint = /^SYNR-/.test(normalized)
    ? `Key prefix ${normalized.slice(0, 9)}...`
    : "Custom recovery passphrase";

  return {
    wrapVersion: 2,
    kdf: "argon2id",
    kdfParams: { ...params },
    salt: saltB64,
    wrappedKeyring: toBase64Url(sealed),
    hint,
  };
}

export async function unwrapKeyringWithRecovery(
  config: E2eeV2Config,
  recoverySecret: string,
): Promise<VaultKeyring> {
  const wrap = config.recoveryWrap;
  const saltBytes = fromBase64Url(wrap.salt);
  const wrapKey = deriveArgon2idKey(recoverySecret, saltBytes, wrap.kdfParams);
  let keyring: VaultKeyring;

  try {
    const plain = await decryptSyn2WithEpochResolver(
      fromBase64Url(wrap.wrappedKeyring),
      `recovery:${wrap.salt}`,
      () => wrapKey,
    );
    keyring = JSON.parse(new TextDecoder().decode(plain)) as VaultKeyring;
  } catch {
    throw new Error("Incorrect recovery key or passphrase.");
  }

  const verified = await verifyKeyringAgainstConfig(keyring, config);
  if (!verified) {
    throw new Error("Recovered keyring failed vault key-check verification.");
  }
  return keyring;
}

/**
 * Create a new Quantum-Safe Hybrid E2EE v2 vault configuration and keyring.
 */
export async function createPqcVaultConfig(options: {
  recoverySecret?: string;
  pqcEnabled?: boolean;
  kdfParams?: Argon2Params;
} = {}): Promise<{
  config: E2eeV2Config;
  keyring: VaultKeyring;
  recoveryKey: string;
}> {
  const pqcEnabled = options.pqcEnabled ?? true;
  const kdfParams = options.kdfParams ?? DEFAULT_ARGON2_PARAMS;
  const recoveryKey = options.recoverySecret
    ? normalizeRecoverySecret(options.recoverySecret)
    : generateRecoveryKey();

  const keyring: VaultKeyring = {
    version: 2,
    pqcEnabled,
    currentEpoch: 1,
    pathKeyB64: toBase64Url(randomBytes(32)),
    epochs: {
      1: toBase64Url(randomBytes(32)),
    },
  };

  const keyCheck = await computeKeyCheckV2(keyring);
  const recoveryWrap = await wrapKeyringWithRecovery(keyring, recoveryKey, kdfParams);

  return {
    config: {
      version: 2,
      enabled: true,
      suite: pqcEnabled ? PQC_SUITE_HYBRID : PQC_SUITE_CLASSICAL,
      pqcEnabled,
      epoch: 1,
      kdf: "argon2id",
      kdfParams: { ...kdfParams },
      salt: recoveryWrap.salt,
      keyCheck,
      recoveryWrap,
    },
    keyring,
    recoveryKey,
  };
}

function deriveHybridWrapKey(params: {
  pqcEnabled: boolean;
  ssPqc: Uint8Array;
  ssClassical: Uint8Array;
  kemCiphertext: Uint8Array;
  ephemeralX25519Pub: Uint8Array;
  recipientX25519Pub: Uint8Array;
  vaultId: string;
  recipientDeviceId: string;
  epoch: number;
}): Uint8Array {
  const enc = new TextEncoder();
  const ikm = params.pqcEnabled
    ? concatBytes(
        params.ssPqc,
        params.ssClassical,
        params.kemCiphertext,
        params.ephemeralX25519Pub,
        params.recipientX25519Pub,
      )
    : concatBytes(params.ssClassical, params.ephemeralX25519Pub, params.recipientX25519Pub);

  const salt = sha256(
    enc.encode(
      `synora-hybrid-wrap-salt-v2|${params.vaultId}|${params.recipientDeviceId}|epoch=${params.epoch}`,
    ),
  );
  const suiteLabel = params.pqcEnabled ? PQC_SUITE_HYBRID : PQC_SUITE_CLASSICAL;
  const info = enc.encode(
    `synora-pqc-keywrap-v2|${suiteLabel}|${params.vaultId}|${params.recipientDeviceId}|epoch=${params.epoch}`,
  );
  return hkdf(sha256, ikm, salt, info, 32);
}

/**
 * Encapsulate the VaultKeyring for a specific verified recipient device using
 * hybrid ML-KEM-768 + X25519 key establishment and HKDF-SHA-256 + AES-256-GCM.
 */
export async function encapsulateVaultKeyringForDevice(options: {
  keyring: VaultKeyring;
  vaultId: string;
  recipientDeviceId: string;
  recipientPublicKeys: DevicePublicKeys;
  senderDeviceId: string;
  senderPublicKeys: DevicePublicKeys;
  usePqc?: boolean;
}): Promise<SealedKeyEnvelope> {
  const usePqc = options.usePqc ?? options.keyring.pqcEnabled;
  const recipientXPub = fromBase64Url(options.recipientPublicKeys.x25519Pub);
  const recipientKemPub = fromBase64Url(options.recipientPublicKeys.mlKem768Pub);

  const expectedFp = computePublicKeyFingerprint(
    options.recipientPublicKeys.mlKem768Pub,
    options.recipientPublicKeys.x25519Pub,
  );
  if (expectedFp !== options.recipientPublicKeys.fingerprint) {
    throw new Error("Recipient device public key fingerprint mismatch.");
  }

  const eph = x25519.keygen();
  const ssClassical = x25519.getSharedSecret(eph.secretKey, recipientXPub);

  let kemCiphertext: Uint8Array = new Uint8Array(0);
  let ssPqc: Uint8Array = new Uint8Array(0);
  if (usePqc) {
    const encap = ml_kem768.encapsulate(recipientKemPub);
    kemCiphertext = encap.cipherText;
    ssPqc = encap.sharedSecret;
  }

  const wrapKey = deriveHybridWrapKey({
    pqcEnabled: usePqc,
    ssPqc,
    ssClassical,
    kemCiphertext,
    ephemeralX25519Pub: eph.publicKey,
    recipientX25519Pub: recipientXPub,
    vaultId: options.vaultId,
    recipientDeviceId: options.recipientDeviceId,
    epoch: options.keyring.currentEpoch,
  });

  const createdAt = new Date().toISOString();
  const payload = new TextEncoder().encode(
    JSON.stringify({
      keyring: options.keyring,
      vaultId: options.vaultId,
      recipientDeviceId: options.recipientDeviceId,
      senderDeviceId: options.senderDeviceId,
      epoch: options.keyring.currentEpoch,
      nonce: toBase64Url(randomBytes(16)),
      createdAt,
    }),
  );

  const wrapped = await encryptSyn2WithRawKey(
    wrapKey,
    payload,
    options.keyring.currentEpoch,
    `wrap:${options.vaultId}:${options.recipientDeviceId}`,
  );

  return {
    id: generateId("env"),
    vaultId: options.vaultId,
    recipientDeviceId: options.recipientDeviceId,
    senderDeviceId: options.senderDeviceId,
    suite: usePqc ? PQC_SUITE_HYBRID : PQC_SUITE_CLASSICAL,
    epoch: options.keyring.currentEpoch,
    kemCiphertextB64: toBase64Url(kemCiphertext),
    x25519EphemeralPubB64: toBase64Url(eph.publicKey),
    wrappedKeyB64: toBase64Url(wrapped),
    senderFingerprint: options.senderPublicKeys.fingerprint,
    createdAt,
  };
}

/**
 * Decapsulate a SealedKeyEnvelope on the recipient device using its local
 * ML-KEM-768 and X25519 private keys.
 */
export async function decapsulateVaultKeyringForDevice(options: {
  envelope: SealedKeyEnvelope;
  vaultId: string;
  localDeviceId: string;
  localKeys: DeviceKeyPair;
  config: E2eeV2Config;
}): Promise<VaultKeyring> {
  const { envelope } = options;
  if (envelope.vaultId !== options.vaultId) {
    throw new Error("Key envelope vaultId mismatch.");
  }
  if (envelope.recipientDeviceId !== options.localDeviceId) {
    throw new Error("Key envelope recipientDeviceId mismatch.");
  }

  const usePqc = envelope.suite === PQC_SUITE_HYBRID;
  const ephPub = fromBase64Url(envelope.x25519EphemeralPubB64);
  const localXPriv = fromBase64Url(options.localKeys.x25519Priv);
  const localXPub = fromBase64Url(options.localKeys.publicKeys.x25519Pub);
  const ssClassical = x25519.getSharedSecret(localXPriv, ephPub);

  let kemCiphertext: Uint8Array = new Uint8Array(0);
  let ssPqc: Uint8Array = new Uint8Array(0);
  if (usePqc) {
    kemCiphertext = fromBase64Url(envelope.kemCiphertextB64);
    const localKemPriv = fromBase64Url(options.localKeys.mlKem768Priv);
    ssPqc = ml_kem768.decapsulate(kemCiphertext, localKemPriv);
  }

  const wrapKey = deriveHybridWrapKey({
    pqcEnabled: usePqc,
    ssPqc,
    ssClassical,
    kemCiphertext,
    ephemeralX25519Pub: ephPub,
    recipientX25519Pub: localXPub,
    vaultId: options.vaultId,
    recipientDeviceId: options.localDeviceId,
    epoch: envelope.epoch,
  });

  const plain = await decryptSyn2WithEpochResolver(
    fromBase64Url(envelope.wrappedKeyB64),
    `wrap:${options.vaultId}:${options.localDeviceId}`,
    (epoch) => (epoch === envelope.epoch ? wrapKey : null),
  );

  const parsed = JSON.parse(new TextDecoder().decode(plain)) as {
    keyring: VaultKeyring;
    vaultId: string;
    recipientDeviceId: string;
    epoch: number;
  };
  if (
    parsed.vaultId !== options.vaultId ||
    parsed.recipientDeviceId !== options.localDeviceId ||
    parsed.epoch !== envelope.epoch
  ) {
    throw new Error("Unwrapped key envelope metadata mismatch.");
  }

  const valid = await verifyKeyringAgainstConfig(parsed.keyring, options.config);
  if (!valid) {
    throw new Error("Decapsulated keyring failed vault key-check verification.");
  }

  return parsed.keyring;
}

/**
 * Rotate the vault encryption key to epoch + 1 and re-wrap recovery + device envelopes.
 */
export async function rotateVaultKeyring(options: {
  keyring: VaultKeyring;
  recoverySecret: string;
  pqcEnabled?: boolean;
  kdfParams?: Argon2Params;
}): Promise<{
  config: E2eeV2Config;
  keyring: VaultKeyring;
}> {
  const nextEpoch = options.keyring.currentEpoch + 1;
  const pqcEnabled = options.pqcEnabled ?? options.keyring.pqcEnabled;
  const kdfParams = options.kdfParams ?? DEFAULT_ARGON2_PARAMS;

  const nextKeyring: VaultKeyring = {
    version: 2,
    pqcEnabled,
    currentEpoch: nextEpoch,
    pathKeyB64: options.keyring.pathKeyB64,
    epochs: {
      ...options.keyring.epochs,
      [nextEpoch]: toBase64Url(randomBytes(32)),
    },
    ...(options.keyring.legacyV1MasterKeyB64
      ? { legacyV1MasterKeyB64: options.keyring.legacyV1MasterKeyB64 }
      : {}),
  };

  const keyCheck = await computeKeyCheckV2(nextKeyring);
  const recoveryWrap = await wrapKeyringWithRecovery(nextKeyring, options.recoverySecret, kdfParams);

  return {
    config: {
      version: 2,
      enabled: true,
      suite: pqcEnabled ? PQC_SUITE_HYBRID : PQC_SUITE_CLASSICAL,
      pqcEnabled,
      epoch: nextEpoch,
      kdf: "argon2id",
      kdfParams: { ...kdfParams },
      salt: recoveryWrap.salt,
      keyCheck,
      recoveryWrap,
    },
    keyring: nextKeyring,
  };
}

/**
 * Upgrade a legacy v1 (PBKDF2 + SYN1) vault safely to Quantum-Safe v2 (SYN2 + Argon2id + ML-KEM-768)
 * while retaining the v1 master key and path key so existing encrypted files remain readable.
 */
export async function upgradeV1ToPqcVaultConfig(options: {
  v1MasterKeyB64: string;
  recoverySecret?: string;
  pqcEnabled?: boolean;
  kdfParams?: Argon2Params;
}): Promise<{
  config: E2eeV2Config;
  keyring: VaultKeyring;
  recoveryKey: string;
}> {
  const pqcEnabled = options.pqcEnabled ?? true;
  const kdfParams = options.kdfParams ?? DEFAULT_ARGON2_PARAMS;
  const recoveryKey = options.recoverySecret
    ? normalizeRecoverySecret(options.recoverySecret)
    : generateRecoveryKey();

  // Derive the exact same path HMAC key material from v1 master key so existing e2ee/<hmac> paths match.
  const v1Master = fromBase64Url(options.v1MasterKeyB64);
  const pathKeyBytes = hkdf(
    sha256,
    v1Master,
    new Uint8Array(32),
    new TextEncoder().encode("synora-path-v1"),
    32,
  );

  const keyring: VaultKeyring = {
    version: 2,
    pqcEnabled,
    currentEpoch: 1,
    pathKeyB64: toBase64Url(pathKeyBytes),
    epochs: {
      1: toBase64Url(randomBytes(32)),
    },
    legacyV1MasterKeyB64: options.v1MasterKeyB64,
  };

  const keyCheck = await computeKeyCheckV2(keyring);
  const recoveryWrap = await wrapKeyringWithRecovery(keyring, recoveryKey, kdfParams);

  return {
    config: {
      version: 2,
      enabled: true,
      suite: pqcEnabled ? PQC_SUITE_HYBRID : PQC_SUITE_CLASSICAL,
      pqcEnabled,
      epoch: 1,
      kdf: "argon2id",
      kdfParams: { ...kdfParams },
      salt: recoveryWrap.salt,
      keyCheck,
      recoveryWrap,
    },
    keyring,
    recoveryKey,
  };
}

/**
 * Create a VaultCryptoAdapter backed by a v2 Quantum-Safe VaultKeyring (SYN2)
 * with optional transparent v1 (SYN1) fallback for migrated vaults.
 */
export async function createPqcVaultCryptoAdapter(
  keyring: VaultKeyring,
  legacyV1Adapter?: VaultCryptoAdapter | null,
): Promise<VaultCryptoAdapter> {
  const pathKeyBytes = fromBase64Url(keyring.pathKeyB64);
  const pathMacKey = await crypto.subtle.importKey(
    "raw",
    toExactBuffer(pathKeyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const resolveContentKey = (epoch: number): Uint8Array | null => {
    const secretB64 = keyring.epochs[epoch];
    if (!secretB64) return null;
    return deriveEpochSubkey(fromBase64Url(secretB64), epoch, "content");
  };

  return {
    async blindPath(plainPath: string): Promise<string> {
      const mac = await crypto.subtle.sign(
        "HMAC",
        pathMacKey,
        toExactBuffer(new TextEncoder().encode(plainPath)),
      );
      return `e2ee/${bytesToHex(new Uint8Array(mac))}`;
    },

    async encryptBytes(plainBytes: ArrayBuffer): Promise<ArrayBuffer> {
      const epochKey = resolveContentKey(keyring.currentEpoch);
      if (!epochKey) throw new Error("Missing active vault epoch key.");
      const out = await encryptSyn2WithRawKey(
        epochKey,
        new Uint8Array(plainBytes),
        keyring.currentEpoch,
        "blob",
      );
      return toExactBuffer(out);
    },

    async decryptBytes(cipherBytes: ArrayBuffer): Promise<ArrayBuffer> {
      const view = new Uint8Array(cipherBytes);
      if (isSyn2Envelope(view)) {
        const plain = await decryptSyn2WithEpochResolver(view, "blob", resolveContentKey);
        return toExactBuffer(plain);
      }
      if (legacyV1Adapter) {
        return legacyV1Adapter.decryptBytes(cipherBytes);
      }
      throw new Error("Unsupported Synora encrypted envelope version.");
    },

    async encryptMeta(meta): Promise<string> {
      const epochKey = resolveContentKey(keyring.currentEpoch);
      if (!epochKey) throw new Error("Missing active vault epoch key.");
      const jsonBytes = new TextEncoder().encode(JSON.stringify(meta));
      const out = await encryptSyn2WithRawKey(epochKey, jsonBytes, keyring.currentEpoch, "meta");
      return toBase64Url(out);
    },

    async decryptMeta(encryptedMeta: string) {
      const rawBytes = fromBase64Url(encryptedMeta);
      if (isSyn2Envelope(rawBytes)) {
        const plainBytes = await decryptSyn2WithEpochResolver(rawBytes, "meta", resolveContentKey);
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
      }
      if (legacyV1Adapter) {
        return legacyV1Adapter.decryptMeta(encryptedMeta);
      }
      throw new Error("Unsupported Synora encrypted metadata envelope version.");
    },
  };
}
