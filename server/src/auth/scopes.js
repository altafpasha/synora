/**
 * Granular OAuth 2.1 scopes for Synora AI Connect.
 * Write scopes are excluded by default and require explicit user consent.
 */

export const AI_SCOPE_DEFINITIONS = Object.freeze({
  "ai:vault:read": {
    label: "Read vault list, folders, and device/sync status",
    isWrite: false,
  },
  "ai:notes:search": {
    label: "Search notes inside authorized vaults",
    isWrite: false,
  },
  "ai:notes:read": {
    label: "Read note contents inside authorized vaults",
    isWrite: false,
  },
  "ai:notes:create": {
    label: "Create new notes inside authorized vaults",
    isWrite: true,
  },
  "ai:notes:append": {
    label: "Append content to existing notes",
    isWrite: true,
  },
  "ai:notes:update": {
    label: "Update existing notes",
    isWrite: true,
  },
});

export const READ_ONLY_AI_SCOPES = Object.freeze([
  "ai:vault:read",
  "ai:notes:search",
  "ai:notes:read",
]);

export const WRITE_AI_SCOPES = Object.freeze([
  "ai:notes:create",
  "ai:notes:append",
  "ai:notes:update",
]);

export const ALL_AI_SCOPES = Object.freeze([
  ...READ_ONLY_AI_SCOPES,
  ...WRITE_AI_SCOPES,
]);

const VALID_SCOPE_SET = new Set(ALL_AI_SCOPES);
const WRITE_SCOPE_SET = new Set(WRITE_AI_SCOPES);

/**
 * Parse a space-delimited OAuth scope string or array of scope names.
 * Rejects unknown scopes instead of silently granting extra capabilities.
 * @param {unknown} raw
 * @returns {{ ok: true, scopes: string[] } | { ok: false, message: string }}
 */
export function parseRequestedScopes(raw) {
  let parts;
  if (raw === undefined || raw === null || raw === "") {
    return { ok: true, scopes: [...READ_ONLY_AI_SCOPES] };
  }
  if (typeof raw === "string") {
    parts = raw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  } else if (Array.isArray(raw)) {
    if (!raw.every((item) => typeof item === "string")) {
      return { ok: false, message: "scopes array must contain strings only." };
    }
    parts = raw.map((s) => s.trim()).filter(Boolean);
  } else {
    return { ok: false, message: "scope must be a space-separated string or array of strings." };
  }

  if (parts.length === 0) {
    return { ok: true, scopes: [...READ_ONLY_AI_SCOPES] };
  }

  const deduped = [];
  const seen = new Set();
  for (const scope of parts) {
    if (!VALID_SCOPE_SET.has(scope)) {
      return { ok: false, message: `Unsupported scope: ${scope}` };
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      deduped.push(scope);
    }
  }
  return { ok: true, scopes: deduped };
}

/**
 * Filter a list of scopes to only those allowed by an approval session.
 * @param {string[]} requested
 * @param {string[]} allowed
 * @returns {string[]}
 */
export function intersectScopes(requested, allowed) {
  const allowedSet = new Set(allowed);
  return requested.filter((s) => VALID_SCOPE_SET.has(s) && allowedSet.has(s));
}

/**
 * Check whether granted scopes satisfy all required scopes.
 * @param {string[]} granted
 * @param {string[]} required
 * @returns {boolean}
 */
export function hasRequiredScopes(granted, required) {
  const set = new Set(granted);
  return required.every((scope) => set.has(scope));
}

/**
 * Check whether a scope list includes any write capability.
 * @param {string[]} scopes
 * @returns {boolean}
 */
export function hasWriteScopes(scopes) {
  return scopes.some((s) => WRITE_SCOPE_SET.has(s));
}
