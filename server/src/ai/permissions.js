import { hasRequiredScopes } from "../auth/scopes.js";

const EXCLUDED_SYSTEM_PREFIXES = [".obsidian", ".git", ".trash"];

/**
 * Validate a relative Obsidian vault path for AI operations.
 * Rejects traversal, backslashes, null bytes, leading/trailing slashes, and `.obsidian/`.
 * @param {unknown} raw
 * @param {{ allowRoot?: boolean }} [options]
 * @returns {{ ok: true, value: string } | { ok: false, message: string }}
 */
export function validateAiVaultPath(raw, options = {}) {
  if (typeof raw !== "string") {
    return { ok: false, message: "path must be a string." };
  }
  const trimmed = raw.trim();
  if (options.allowRoot && (trimmed === "" || trimmed === "/")) {
    return { ok: true, value: "" };
  }
  if (trimmed.length < 1 || trimmed.length > 512) {
    return { ok: false, message: "path must be between 1 and 512 characters." };
  }
  if (trimmed.includes("\0") || trimmed.includes("\\")) {
    return { ok: false, message: "path contains invalid characters." };
  }
  if (trimmed.startsWith("/") || trimmed.endsWith("/")) {
    return { ok: false, message: "path must be relative without leading or trailing slash." };
  }
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      return { ok: false, message: "path contains invalid segment." };
    }
  }
  const firstLower = segments[0].toLowerCase();
  if (EXCLUDED_SYSTEM_PREFIXES.includes(firstLower)) {
    return { ok: false, message: `Access to system folder '${segments[0]}' is forbidden.` };
  }
  return { ok: true, value: trimmed };
}

/**
 * Enforce both OAuth scope and per-vault authorization for an MCP tool call.
 * @param {{ vaultIds: string[], scopes: string[] }} oauthAuth
 * @param {string} vaultId
 * @param {string} requiredScope
 * @returns {{ ok: true } | { ok: false, code: string, message: string }}
 */
export function authorizeVaultOperation(oauthAuth, vaultId, requiredScope) {
  if (!oauthAuth || !Array.isArray(oauthAuth.vaultIds) || !oauthAuth.vaultIds.includes(vaultId)) {
    return {
      ok: false,
      code: "vault_forbidden",
      message: "This AI client is not authorized to access the requested vault.",
    };
  }
  if (!hasRequiredScopes(oauthAuth.scopes || [], [requiredScope])) {
    return {
      ok: false,
      code: "insufficient_scope",
      message: `Missing required OAuth scope: ${requiredScope}.`,
    };
  }
  return { ok: true };
}
