export const BASE_EXCLUDE_PATTERNS: string[] = [
  ".git/",
  ".trash/",
  ".DS_Store",
  "Thumbs.db",
];

/**
 * Build default exclusion patterns anchored to the active Vault#configDir.
 */
export function getDefaultExcludePatterns(configDir?: string): string[] {
  const normalized = configDir?.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "") ?? "";
  return normalized ? [`${normalized}/`, ...BASE_EXCLUDE_PATTERNS] : [...BASE_EXCLUDE_PATTERNS];
}

/**
 * Check whether a vault-relative file path matches exclusion rules.
 */
export function isPathExcluded(filePath: string, patterns: string[] = BASE_EXCLUDE_PATTERNS): boolean {
  const normalized = filePath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!normalized) return true;

  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim().replace(/\\/g, "/").replace(/^\/+/, "");
    if (!pattern) continue;

    if (pattern.endsWith("/")) {
      const prefix = pattern.slice(0, -1);
      if (normalized === prefix || normalized.startsWith(`${prefix}/`)) {
        return true;
      }
      continue;
    }

    if (pattern.startsWith("*.")) {
      const ext = pattern.slice(1);
      if (normalized.endsWith(ext)) return true;
      continue;
    }

    const baseName = normalized.split("/").pop() ?? normalized;
    if (normalized === pattern || baseName === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Compute lowercase SHA-256 hex digest using Web Crypto (compatible with Desktop, Android, iOS, and Node 22).
 */
export async function sha256HexBrowser(data: ArrayBuffer | Uint8Array): Promise<string> {
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Generate a non-colliding, human-recoverable conflict copy path.
 */
export function createConflictCopyPath(
  originalPath: string,
  deviceLabel: string,
  now = new Date(),
  existingPaths?: Set<string>,
): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = [
    now.getUTCFullYear(),
    pad(now.getUTCMonth() + 1),
    pad(now.getUTCDate()),
    "-",
    pad(now.getUTCHours()),
    pad(now.getUTCMinutes()),
    pad(now.getUTCSeconds()),
  ].join("");

  const safeDevice =
    deviceLabel
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 16) || "device";

  const slashIdx = originalPath.lastIndexOf("/");
  const dir = slashIdx >= 0 ? originalPath.slice(0, slashIdx + 1) : "";
  const fileName = slashIdx >= 0 ? originalPath.slice(slashIdx + 1) : originalPath;
  const dotIdx = fileName.lastIndexOf(".");
  const base = dotIdx > 0 ? fileName.slice(0, dotIdx) : fileName;
  const ext = dotIdx > 0 ? fileName.slice(dotIdx) : "";

  const baseCandidate = `${dir}${base}.conflict-${stamp}-${safeDevice}${ext}`;
  if (!existingPaths || !existingPaths.has(baseCandidate)) {
    return baseCandidate;
  }

  let counter = 2;
  while (true) {
    const candidate = `${dir}${base}.conflict-${stamp}-${safeDevice}-${counter}${ext}`;
    if (!existingPaths.has(candidate)) {
      return candidate;
    }
    counter += 1;
  }
}
