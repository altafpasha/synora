import { isPathExcluded } from "../sync/filters.ts";

export interface AiExecutorPolicy {
  aiExecutorEnabled: boolean;
  aiAllowWrites: boolean;
  aiRequireWriteApprovalModal: boolean;
}

export type AiOperationName =
  | "list_folders"
  | "search_notes"
  | "read_note"
  | "create_note"
  | "append_note"
  | "update_note"
  | "get_sync_status";

const WRITE_OPERATIONS = new Set<AiOperationName>([
  "create_note",
  "append_note",
  "update_note",
]);

export function isAiWriteOperation(operation: string): boolean {
  return WRITE_OPERATIONS.has(operation as AiOperationName);
}

/**
 * Validate a relative vault path locally before touching Obsidian APIs.
 */
export function validateLocalVaultPath(
  rawPath: unknown,
  options: { allowRoot?: boolean; excludePatterns?: string[]; configDir?: string } = {},
): { ok: true; value: string } | { ok: false; message: string } {
  if (typeof rawPath !== "string") {
    return { ok: false, message: "path must be a string." };
  }
  const trimmed = rawPath.trim();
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
  const normalizedConfigDir = (options.configDir ?? "")
    .replace(/\\/g, "/")
    .replace(/^\/+|\/+$/g, "");
  const topConfigSegment = normalizedConfigDir.split("/")[0]?.toLowerCase() ?? "";
  if (
    (topConfigSegment && segments[0].toLowerCase() === topConfigSegment) ||
    isPathExcluded(trimmed, options.excludePatterns)
  ) {
    return { ok: false, message: `Access to excluded path '${trimmed}' is forbidden.` };
  }
  return { ok: true, value: trimmed };
}

/**
 * Enforce local executor policy and E2EE lock state before executing any command.
 */
export function checkLocalExecutorPermission(
  operation: string,
  policy: AiExecutorPolicy,
  isE2eeLocked: boolean,
): { ok: true } | { ok: false; code: string; message: string } {
  if (!policy.aiExecutorEnabled) {
    return {
      ok: false,
      code: "executor_disabled",
      message: "AI local executor is disabled on this Obsidian device.",
    };
  }
  if (isE2eeLocked) {
    return {
      ok: false,
      code: "vault_locked",
      message: "Obsidian vault E2EE is locked. Unlock the vault to run AI commands.",
    };
  }
  if (isAiWriteOperation(operation) && !policy.aiAllowWrites) {
    return {
      ok: false,
      code: "write_not_permitted",
      message: "AI write operations are disabled on this Obsidian device.",
    };
  }
  return { ok: true };
}
