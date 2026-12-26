export const REQUIRED_API_VERSION = 2;
export const REQUIRED_PAIRING_FEATURES = [
  "pairing_validate",
  "pairing_complete",
  "device_keys",
] as const;

export interface ServerCapabilitiesResponse {
  ok?: boolean;
  service: string;
  version?: string;
  apiVersion?: number;
  minPluginVersion?: string;
  features?: string[];
}

export interface CompatibilityCheckResult {
  compatible: boolean;
  reason: "ok" | "server_upgrade_required" | "not_synora" | "server_unavailable" | "unknown";
  capabilities: ServerCapabilitiesResponse | null;
  message?: string;
}

const UPGRADE_REQUIRED_PATH_PATTERNS = [
  /^\/api\/pair\/validate$/,
  /^\/api\/pair\/complete$/,
  /^\/api\/devices\/keys$/,
  /^\/api\/devices\/[^/]+\/verify$/,
  /^\/api\/devices\/self\/verify-recovery$/,
  /^\/api\/e2ee\/envelopes(?:\/me)?$/,
  /^\/api\/ai\/.+$/,
];

export function buildServerUpgradeMessage(missingHint?: string, detectedVersion?: string): string {
  const versionInfo = detectedVersion ? ` (detected server v${detectedVersion})` : "";
  const routeInfo = missingHint ? ` Missing capability/route: ${missingHint}.` : "";
  if (missingHint && /\/api\/ai\/|ai_connect|mcp_gateway|mcp_oauth/i.test(missingHint)) {
    return `Synora server upgrade required${versionInfo}.${routeInfo} Please upgrade your VPS Synora server to v0.5.0+ (or run install.sh --upgrade --version main) to enable AI Connect.`;
  }
  return `Synora server upgrade required${versionInfo}.${routeInfo} Please upgrade your VPS Synora server to v0.4.6+ (run the Synora installer --upgrade) so QR pairing and E2EE device keys are enabled.`;
}

export function parseServerCapabilities(payload: unknown): ServerCapabilitiesResponse | null {
  if (!payload || typeof payload !== "object") {
    return null;
  }
  const obj = payload as Record<string, unknown>;
  if (typeof obj.service !== "string") {
    return null;
  }
  const capabilities: ServerCapabilitiesResponse = {
    service: obj.service,
  };
  if (typeof obj.ok === "boolean") capabilities.ok = obj.ok;
  if (typeof obj.version === "string") capabilities.version = obj.version;
  if (typeof obj.apiVersion === "number") capabilities.apiVersion = obj.apiVersion;
  if (typeof obj.minPluginVersion === "string") capabilities.minPluginVersion = obj.minPluginVersion;
  if (Array.isArray(obj.features)) {
    capabilities.features = obj.features.filter((f): f is string => typeof f === "string");
  }
  return capabilities;
}

export function evaluateServerCompatibility(
  capabilities: ServerCapabilitiesResponse | null,
  options?: { fromHealthFallback?: boolean; statusCode?: number },
): CompatibilityCheckResult {
  if (!capabilities) {
    if (options?.statusCode === 404) {
      return {
        compatible: false,
        reason: "server_upgrade_required",
        capabilities: null,
        message: buildServerUpgradeMessage("GET /api/capabilities"),
      };
    }
    if (options?.statusCode === 530) {
      return {
        compatible: false,
        reason: "server_unavailable",
        capabilities: null,
        message:
          "Cloudflare Tunnel is offline or the Quick Tunnel URL changed (HTTP 530 / error 1033).",
      };
    }
    if (options?.statusCode !== undefined && options.statusCode >= 500) {
      return {
        compatible: false,
        reason: "server_unavailable",
        capabilities: null,
        message: `Synora server returned HTTP ${options.statusCode}.`,
      };
    }
    if (options?.fromHealthFallback && options?.statusCode === 200) {
      return {
        compatible: false,
        reason: "not_synora",
        capabilities: null,
        message: "The configured URL responded to /health but is not a Synora server.",
      };
    }
    return { compatible: true, reason: "unknown", capabilities: null };
  }

  if (capabilities.service !== "Synora") {
    return {
      compatible: false,
      reason: "not_synora",
      capabilities,
      message: "The configured URL did not respond as a Synora server.",
    };
  }

  if (typeof capabilities.apiVersion !== "number" || capabilities.apiVersion < REQUIRED_API_VERSION) {
    return {
      compatible: false,
      reason: "server_upgrade_required",
      capabilities,
      message: buildServerUpgradeMessage(
        "POST /api/pair/validate, POST /api/devices/keys",
        capabilities.version,
      ),
    };
  }

  if (Array.isArray(capabilities.features)) {
    const missing = REQUIRED_PAIRING_FEATURES.filter((f) => !capabilities.features?.includes(f));
    if (missing.length > 0) {
      return {
        compatible: false,
        reason: "server_upgrade_required",
        capabilities,
        message: buildServerUpgradeMessage(missing.join(", "), capabilities.version),
      };
    }
  }

  return {
    compatible: true,
    reason: "ok",
    capabilities,
  };
}

export function classifyApiError(
  status: number,
  method: string,
  reqPath: string,
  json?: Record<string, unknown>,
): { code: string; message: string } {
  const cleanPath = reqPath.split("?")[0] || reqPath;
  const rawCode = typeof json?.error === "string" ? json.error : "server_error";
  const rawMessage =
    typeof json?.message === "string" ? json.message : `Synora request failed (${status}).`;

  const isMissingRouteMessage = /^Route [A-Z]+:\/api\/.+ not found$/i.test(rawMessage);
  const isGenericNotFound =
    !json?.error || rawCode === "Not Found" || rawCode === "not_found";
  const isRouteNotFound =
    status === 404 &&
    (isMissingRouteMessage ||
      (isGenericNotFound && UPGRADE_REQUIRED_PATH_PATTERNS.some((re) => re.test(cleanPath))));

  if (isRouteNotFound) {
    return {
      code: "server_upgrade_required",
      message: buildServerUpgradeMessage(`${method.toUpperCase()} ${cleanPath}`),
    };
  }

  return {
    code: rawCode,
    message: rawMessage,
  };
}
