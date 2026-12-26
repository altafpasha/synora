import { encode } from "uqr";

export type DevicePlatform = "desktop" | "android" | "ios" | "unknown";

export interface PairingUriParams {
  serverUrl: string;
  pairingCode: string;
  expiresAt: string;
  vaultName: string;
}

export interface ParsedPairingInput {
  serverUrl?: string;
  pairingCode: string;
  expiresAt?: string;
  vaultName?: string;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Validate and normalize a Synora server URL.
 * Remote servers must use HTTPS; HTTP is allowed only for local loopback testing.
 */
export function normalizeAndValidateServerUrl(
  raw: string,
): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    return { ok: false, error: "Enter your Synora server URL." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Server URL is not a valid URL." };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: "Server URL must not include embedded credentials." };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: "Server URL must not include query parameters or fragments." };
  }

  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    return { ok: false, error: "Remote Synora servers must use HTTPS." };
  }

  return { ok: true, url: parsed.toString().replace(/\/+$/, "") };
}

export type ServerUrlKind = "quick_tunnel" | "custom_https" | "loopback" | "invalid";

/**
 * Classify a configured Synora server URL without coupling core sync/AI logic to Cloudflare.
 */
export function detectServerUrlKind(raw: string): ServerUrlKind {
  const check = normalizeAndValidateServerUrl(raw);
  if (!check.ok) return "invalid";
  const parsed = new URL(check.url);
  if (LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return "loopback";
  }
  if (parsed.hostname.toLowerCase().endsWith(".trycloudflare.com")) {
    return "quick_tunnel";
  }
  return "custom_https";
}

/**
 * Construct the authenticated MCP Streamable HTTP endpoint from the configured Synora server URL.
 */
export function buildMcpEndpointUrl(rawServerUrl: string): string | null {
  const check = normalizeAndValidateServerUrl(rawServerUrl);
  if (!check.ok) return null;
  return `${check.url}/mcp`;
}

/**
 * Construct the OAuth Protected Resource metadata URL from the configured Synora server URL.
 */
export function buildOAuthProtectedResourceUrl(rawServerUrl: string): string | null {
  const check = normalizeAndValidateServerUrl(rawServerUrl);
  if (!check.ok) return null;
  return `${check.url}/.well-known/oauth-protected-resource`;
}

/**
 * Format a raw pairing code into uppercase groups when 12 alphanumeric chars.
 */
export function formatPairingCode(raw: string): string {
  const clean = raw.replace(/[\s-]+/g, "").toUpperCase();
  if (clean.length === 12) {
    return `${clean.slice(0, 4)}-${clean.slice(4, 8)}-${clean.slice(8, 12)}`;
  }
  return clean;
}

/**
 * Build a short-lived Obsidian protocol URI for QR enrollment.
 * Contains only enrollment metadata, never permanent API or device credentials.
 */
export function buildPairingUri(params: PairingUriParams): string {
  const query = new URLSearchParams({
    url: params.serverUrl.trim().replace(/\/+$/, ""),
    code: formatPairingCode(params.pairingCode),
    exp: params.expiresAt,
    vault: params.vaultName,
  });
  return `obsidian://synora-pair?${query.toString()}`;
}

/**
 * Parse either an `obsidian://synora-pair?...` URI, a JSON enrollment payload,
 * or a plain pairing code entered by the user.
 */
export function parsePairingInput(raw: string): ParsedPairingInput | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (trimmed.toLowerCase().startsWith("obsidian://synora-pair")) {
    try {
      const parsed = new URL(trimmed);
      const code = parsed.searchParams.get("code")?.trim() ?? "";
      const url = parsed.searchParams.get("url")?.trim() ?? "";
      const exp = parsed.searchParams.get("exp")?.trim() ?? "";
      const vault = parsed.searchParams.get("vault")?.trim() ?? "";
      if (!code) return null;
      return {
        pairingCode: formatPairingCode(code),
        serverUrl: url || undefined,
        expiresAt: exp || undefined,
        vaultName: vault || undefined,
      };
    } catch {
      return null;
    }
  }

  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      const code = typeof obj.code === "string" ? obj.code.trim() : "";
      if (!code) return null;
      const url = typeof obj.url === "string" ? obj.url.trim() : "";
      const exp = typeof obj.exp === "string" ? obj.exp.trim() : "";
      const vault = typeof obj.vault === "string" ? obj.vault.trim() : "";
      return {
        pairingCode: formatPairingCode(code),
        serverUrl: url || undefined,
        expiresAt: exp || undefined,
        vaultName: vault || undefined,
      };
    } catch {
      return null;
    }
  }

  const normalized = formatPairingCode(trimmed);
  const compact = normalized.replace(/-/g, "");
  if (!/^[A-Z0-9]{8,32}$/.test(compact)) {
    return null;
  }
  return { pairingCode: normalized };
}

/**
 * Check whether an ISO expiry timestamp has already passed.
 */
export function isPairingExpired(expiresAt: string | undefined, nowMs = Date.now()): boolean {
  if (!expiresAt) return false;
  const parsed = Date.parse(expiresAt);
  if (Number.isNaN(parsed)) return false;
  return nowMs >= parsed;
}

/**
 * Format remaining validity duration for UI countdowns.
 */
export function formatRemainingTime(expiresAt: string, nowMs = Date.now()): string {
  const diffMs = Date.parse(expiresAt) - nowMs;
  if (Number.isNaN(diffMs) || diffMs <= 0) {
    return "Expired";
  }
  const totalSeconds = Math.ceil(diffMs / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes === 0) return `${seconds}s`;
  return `${minutes}m ${seconds}s`;
}

/**
 * Encode a pairing URI into a 2D boolean QR matrix without any Node.js dependencies.
 * Uses ECC level M and the ISO-standard 4-module quiet zone (`border: 4`) for reliable camera scanning.
 */
export function createQrMatrix(payload: string): boolean[][] {
  const result = encode(payload, { ecc: "M", border: 4 });
  return result.data;
}
