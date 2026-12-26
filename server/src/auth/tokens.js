import crypto from "node:crypto";
import { constantTimeEqual, generateId, sha256Hex } from "../crypto.js";

export const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
export const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000;
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const APPROVAL_CODE_TTL_MS = 10 * 60 * 1000;

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43,128}$/;
const APPROVAL_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function generateOAuthClientId() {
  return generateId("syn_cli");
}

export function generateOAuthClientSecret() {
  return `syn_sec_${crypto.randomBytes(32).toString("base64url")}`;
}

export function generateOAuthAuthorizationId() {
  return generateId("oauthz");
}

export function generateOAuthFamilyId() {
  return generateId("fam");
}

export function generateAuthorizationCode() {
  return `syn_code_${crypto.randomBytes(32).toString("base64url")}`;
}

export function generateAccessToken() {
  return `syn_at_${crypto.randomBytes(32).toString("base64url")}`;
}

export function generateRefreshToken() {
  return `syn_rt_${crypto.randomBytes(32).toString("base64url")}`;
}

export function generateApprovalCode() {
  let raw = "";
  for (let i = 0; i < 12; i += 1) {
    raw += APPROVAL_ALPHABET[crypto.randomInt(APPROVAL_ALPHABET.length)];
  }
  return `AI-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

export function normalizeApprovalCode(raw) {
  const compact = String(raw || "")
    .replace(/[\s-]+/g, "")
    .toUpperCase();
  if (compact.length === 14 && compact.startsWith("AI")) {
    return compact.slice(2);
  }
  return compact;
}

export function validatePkceChallenge(codeChallenge, method) {
  if (method !== "S256") {
    return { ok: false, message: "Only PKCE code_challenge_method=S256 is supported." };
  }
  if (typeof codeChallenge !== "string" || !PKCE_CHALLENGE_RE.test(codeChallenge)) {
    return { ok: false, message: "Invalid PKCE code_challenge format." };
  }
  return { ok: true };
}

export function verifyPkceS256(codeVerifier, expectedChallenge) {
  if (typeof codeVerifier !== "string" || !PKCE_VERIFIER_RE.test(codeVerifier)) {
    return false;
  }
  if (typeof expectedChallenge !== "string" || !PKCE_CHALLENGE_RE.test(expectedChallenge)) {
    return false;
  }
  const computed = crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  return constantTimeEqual(computed, expectedChallenge);
}

export function hashOAuthSecret(value) {
  return sha256Hex(value);
}
