import crypto from "node:crypto";

const PAIRING_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const PAIRING_CODE_LENGTH = 12;

/**
 * Compute a SHA-256 hex digest of a UTF-8 string or binary buffer.
 * @param {string | Buffer | Uint8Array} value
 * @returns {string}
 */
export function sha256Hex(value) {
  const hash = crypto.createHash("sha256");
  if (typeof value === "string") {
    hash.update(value, "utf8");
  } else {
    hash.update(value);
  }
  return hash.digest("hex");
}

/**
 * Constant-time equality comparison for two UTF-8 strings.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

/**
 * Generate an opaque identifier with a readable prefix.
 * @param {string} prefix
 * @returns {string}
 */
export function generateId(prefix) {
  return `${prefix}_${crypto.randomBytes(12).toString("base64url")}`;
}

/**
 * Generate a high-entropy per-device bearer credential.
 * @returns {string}
 */
export function generateDeviceToken() {
  return `syn_dev_${crypto.randomBytes(32).toString("base64url")}`;
}

/**
 * Generate a human-readable, unambiguous 12-character pairing code (60 bits of entropy).
 * @returns {string}
 */
export function generatePairingCode() {
  let raw = "";
  for (let i = 0; i < PAIRING_CODE_LENGTH; i += 1) {
    raw += PAIRING_ALPHABET[crypto.randomInt(PAIRING_ALPHABET.length)];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

/**
 * Normalize user-entered pairing codes (remove whitespace/hyphens and uppercase).
 * @param {string} raw
 * @returns {string}
 */
export function normalizePairingCode(raw) {
  return raw.replace(/[\s-]+/g, "").toUpperCase();
}
