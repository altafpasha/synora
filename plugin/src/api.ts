import { requestUrl } from "obsidian";
import {
  classifyApiError,
  evaluateServerCompatibility,
  parseServerCapabilities,
  type CompatibilityCheckResult,
  type ServerCapabilitiesResponse,
} from "./compatibility";
import type { DevicePlatform } from "./pairing";
import type {
  AnyE2eeConfig,
  DevicePublicKeys,
  E2eeV2Config,
  SealedKeyEnvelope,
} from "./sync/crypto";
import type { ChangesResponse, CommitResult, SyncTransport } from "./sync/types";

export interface VaultInfo {
  id: string;
  name: string;
  createdAt: string;
  e2ee?: AnyE2eeConfig | null;
}

export interface AuditEventInfo {
  id: string;
  vaultId: string;
  eventType: string;
  actorDeviceId: string | null;
  targetId: string | null;
  detail: string | null;
  createdAt: string;
}

export interface DeviceInfo {
  id: string;
  name: string;
  platform: DevicePlatform;
  createdAt: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
  isCurrent: boolean;
  publicKeys?: DevicePublicKeys | null;
  keyVerifiedAt?: string | null;
}

export type { CompatibilityCheckResult, ServerCapabilitiesResponse };

export interface StatusResponse {
  service: string;
  version?: string;
  apiVersion?: number;
  features?: string[];
  milestone: string;
  status: string;
  syncEnabled: boolean;
  authType: "bootstrap" | "device";
  vault?: VaultInfo;
  device?: DeviceInfo;
}

export interface VaultCreateResponse {
  vault: VaultInfo;
  device: DeviceInfo;
  deviceToken: string;
}

export interface PairingStartResponse {
  pairingId: string;
  pairingCode: string;
  expiresAt: string;
  ttlSeconds: number;
  vault: VaultInfo;
}

export interface PairingValidateResponse {
  valid: boolean;
  expiresAt: string;
  vault: VaultInfo;
}

export interface PairingCompleteResponse {
  vault: VaultInfo;
  device: DeviceInfo;
  deviceToken: string;
}

export interface DeviceListResponse {
  vault: VaultInfo;
  devices: DeviceInfo[];
}

export interface DeviceKeysResponse {
  vaultId: string;
  deviceId: string;
  publicKeys: DevicePublicKeys | null;
  devices: DeviceInfo[];
}

export class SynoraApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "SynoraApiError";
    this.status = status;
    this.code = code;
  }
}

function safeReadJson(response: { text?: string; json?: unknown }): Record<string, unknown> | undefined {
  try {
    if (typeof response.text === "string") {
      const trimmed = response.text.trim();
      if (!trimmed) return undefined;
      const parsed = JSON.parse(trimmed) as unknown;
      return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : undefined;
    }
    const val = response.json;
    return val && typeof val === "object" ? (val as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function classifyNonJsonHttpError(
  status: number,
  text: string | undefined,
): { code: string; message: string } | null {
  const raw = (text ?? "").trim();
  if (status === 530 || /error code:\s*1033/i.test(raw)) {
    return {
      code: "tunnel_unavailable",
      message:
        "Cloudflare Tunnel is offline or the Quick Tunnel URL changed (error 1033). If you restarted your server with Quick Tunnel, update your Server URL to the new trycloudflare.com address.",
    };
  }
  if (status >= 502 && status <= 504) {
    return {
      code: "server_unavailable",
      message: `Synora server or reverse proxy is temporarily unreachable (HTTP ${status}).`,
    };
  }
  if (raw && !raw.startsWith("{") && !raw.startsWith("[")) {
    const snippet = raw.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
    return {
      code: "invalid_server_response",
      message: snippet
        ? `Server returned non-JSON response (HTTP ${status}): ${snippet}`
        : `Server returned non-JSON response (HTTP ${status}).`,
    };
  }
  return null;
}

async function apiRequest<T>(options: {
  serverUrl: string;
  path: string;
  method: "GET" | "POST" | "PUT" | "PATCH";
  bearerToken?: string;
  body?: unknown;
}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.bearerToken) {
    headers.Authorization = `Bearer ${options.bearerToken}`;
  }
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await requestUrl({
    url: `${options.serverUrl}${options.path}`,
    method: options.method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    throw: false,
  });

  const json = safeReadJson(response);
  if (response.status < 200 || response.status >= 300) {
    const nonJson = !json ? classifyNonJsonHttpError(response.status, response.text) : null;
    if (nonJson) {
      throw new SynoraApiError(response.status, nonJson.code, nonJson.message);
    }
    const classified = classifyApiError(response.status, options.method, options.path, json);
    throw new SynoraApiError(response.status, classified.code, classified.message);
  }

  if (!json) {
    const nonJson = classifyNonJsonHttpError(response.status, response.text);
    throw new SynoraApiError(
      response.status,
      nonJson?.code ?? "invalid_server_response",
      nonJson?.message ?? "Synora server returned an empty or non-JSON response.",
    );
  }

  return json as unknown as T;
}

export async function checkServerCompatibility(serverUrl: string): Promise<CompatibilityCheckResult> {
  const capRes = await requestUrl({
    url: `${serverUrl}/api/capabilities`,
    method: "GET",
    throw: false,
  });

  const capJson = safeReadJson(capRes);
  if (capRes.status === 200) {
    return evaluateServerCompatibility(parseServerCapabilities(capJson), {
      statusCode: 200,
    });
  }

  if (capRes.status === 404) {
    const healthRes = await requestUrl({
      url: `${serverUrl}/health`,
      method: "GET",
      throw: false,
    });
    const healthJson = safeReadJson(healthRes);
    return evaluateServerCompatibility(
      healthRes.status === 200 ? parseServerCapabilities(healthJson) : null,
      { fromHealthFallback: true, statusCode: healthRes.status },
    );
  }

  return evaluateServerCompatibility(null, { statusCode: capRes.status });
}

export function getServerStatus(serverUrl: string, token: string): Promise<StatusResponse> {
  return apiRequest<StatusResponse>({
    serverUrl,
    path: "/api/status",
    method: "GET",
    bearerToken: token,
  });
}

export function createVault(
  serverUrl: string,
  setupKey: string,
  payload: {
    vaultName: string;
    deviceName: string;
    platform: DevicePlatform;
    e2ee?: AnyE2eeConfig | null;
    publicKeys?: DevicePublicKeys | null;
  },
): Promise<VaultCreateResponse> {
  return apiRequest<VaultCreateResponse>({
    serverUrl,
    path: "/api/vaults",
    method: "POST",
    bearerToken: setupKey,
    body: payload,
  });
}

export function enableVaultE2ee(
  serverUrl: string,
  deviceToken: string,
  e2ee: AnyE2eeConfig,
): Promise<{ vault: VaultInfo }> {
  return apiRequest<{ vault: VaultInfo }>({
    serverUrl,
    path: "/api/vault/e2ee",
    method: "POST",
    bearerToken: deviceToken,
    body: e2ee,
  });
}

export function upgradeVaultE2eeToPqc(
  serverUrl: string,
  deviceToken: string,
  payload: {
    e2ee: E2eeV2Config;
    publicKeys?: DevicePublicKeys | null;
    envelopes?: SealedKeyEnvelope[];
  },
): Promise<{ vault: VaultInfo }> {
  return apiRequest<{ vault: VaultInfo }>({
    serverUrl,
    path: "/api/vault/e2ee/upgrade",
    method: "POST",
    bearerToken: deviceToken,
    body: payload,
  });
}

export function rotateVaultE2ee(
  serverUrl: string,
  deviceToken: string,
  payload: {
    e2ee: E2eeV2Config;
    envelopes?: SealedKeyEnvelope[];
  },
): Promise<{ vault: VaultInfo }> {
  return apiRequest<{ vault: VaultInfo }>({
    serverUrl,
    path: "/api/vault/e2ee/rotate",
    method: "POST",
    bearerToken: deviceToken,
    body: payload,
  });
}

export function listAuditEvents(
  serverUrl: string,
  deviceToken: string,
  limit = 50,
): Promise<{ vaultId: string; events: AuditEventInfo[] }> {
  return apiRequest<{ vaultId: string; events: AuditEventInfo[] }>({
    serverUrl,
    path: `/api/audit?limit=${encodeURIComponent(String(limit))}`,
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function startPairing(
  serverUrl: string,
  deviceToken: string,
  ttlSeconds = 300,
): Promise<PairingStartResponse> {
  return apiRequest<PairingStartResponse>({
    serverUrl,
    path: "/api/pair/start",
    method: "POST",
    bearerToken: deviceToken,
    body: { ttlSeconds },
  });
}

export function validatePairing(
  serverUrl: string,
  pairingCode: string,
): Promise<PairingValidateResponse> {
  return apiRequest<PairingValidateResponse>({
    serverUrl,
    path: "/api/pair/validate",
    method: "POST",
    body: { pairingCode },
  });
}

export function completePairing(
  serverUrl: string,
  payload: {
    pairingCode: string;
    deviceName: string;
    platform: DevicePlatform;
    publicKeys?: DevicePublicKeys | null;
  },
): Promise<PairingCompleteResponse> {
  return apiRequest<PairingCompleteResponse>({
    serverUrl,
    path: "/api/pair/complete",
    method: "POST",
    body: payload,
  });
}

export function registerDeviceKeys(
  serverUrl: string,
  deviceToken: string,
  publicKeys: DevicePublicKeys,
): Promise<{ device: DeviceInfo }> {
  return apiRequest<{ device: DeviceInfo }>({
    serverUrl,
    path: "/api/devices/keys",
    method: "POST",
    bearerToken: deviceToken,
    body: { publicKeys },
  });
}

export function fetchDeviceKeys(serverUrl: string, deviceToken: string): Promise<DeviceKeysResponse> {
  return apiRequest<DeviceKeysResponse>({
    serverUrl,
    path: "/api/devices/keys",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function verifyDevice(
  serverUrl: string,
  deviceToken: string,
  deviceId: string,
): Promise<{ device: DeviceInfo }> {
  return apiRequest<{ device: DeviceInfo }>({
    serverUrl,
    path: `/api/devices/${encodeURIComponent(deviceId)}/verify`,
    method: "POST",
    bearerToken: deviceToken,
    body: {},
  });
}

export function verifySelfWithRecovery(
  serverUrl: string,
  deviceToken: string,
  publicKeys?: DevicePublicKeys | null,
): Promise<{ device: DeviceInfo }> {
  return apiRequest<{ device: DeviceInfo }>({
    serverUrl,
    path: "/api/devices/self/verify-recovery",
    method: "POST",
    bearerToken: deviceToken,
    body: publicKeys ? { publicKeys } : {},
  });
}

export function uploadKeyEnvelopes(
  serverUrl: string,
  deviceToken: string,
  envelopes: SealedKeyEnvelope[],
): Promise<{ count: number }> {
  return apiRequest<{ count: number }>({
    serverUrl,
    path: "/api/e2ee/envelopes",
    method: "POST",
    bearerToken: deviceToken,
    body: { envelopes },
  });
}

export function fetchMyKeyEnvelopes(
  serverUrl: string,
  deviceToken: string,
): Promise<{ vaultId: string; deviceId: string; envelopes: SealedKeyEnvelope[] }> {
  return apiRequest<{ vaultId: string; deviceId: string; envelopes: SealedKeyEnvelope[] }>({
    serverUrl,
    path: "/api/e2ee/envelopes/me",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function listDevices(serverUrl: string, deviceToken: string): Promise<DeviceListResponse> {
  return apiRequest<DeviceListResponse>({
    serverUrl,
    path: "/api/devices",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function revokeDevice(
  serverUrl: string,
  deviceToken: string,
  deviceId: string,
): Promise<{ device: DeviceInfo }> {
  return apiRequest<{ device: DeviceInfo }>({
    serverUrl,
    path: `/api/devices/${encodeURIComponent(deviceId)}/revoke`,
    method: "POST",
    bearerToken: deviceToken,
    body: {},
  });
}

// --- Synora AI Connect Management API ---

export type AiProviderId = "chatgpt" | "claude" | "mcp" | "unknown";

export interface AiApprovalCodeResponse {
  approvalId: string;
  approvalCode: string;
  provider: AiProviderId;
  allowedScopes: string[];
  expiresAt: string;
  vault: { id: string; name: string };
}

export interface AiClientInfo {
  authorizationId: string;
  clientId: string;
  clientName: string;
  provider: AiProviderId;
  vaultIds: string[];
  scopes: string[];
  createdAt: string;
  updatedAt: string;
  revokedAt: string | null;
}

export interface AiDeviceStatusSummary {
  vaultId: string;
  onlineCount: number;
  readyCount: number;
  writeReadyCount: number;
  lockedCount: number;
  liveDevices: Array<{
    deviceId: string;
    aiEnabled: boolean;
    e2eeUnlocked: boolean;
    allowWrites: boolean;
    foreground: boolean;
    platform: string;
    updatedAt: string;
  }>;
}

export interface AiCommandInfo {
  id: string;
  clientId: string;
  operation: string;
  status: string;
  targetDeviceId: string | null;
  claimedByDeviceId: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  createdAt: string;
  expiresAt: string;
  updatedAt: string;
}

export interface AiAuditEventInfo {
  id: string;
  vaultId: string | null;
  clientId: string | null;
  eventType: string;
  actorDeviceId: string | null;
  commandId: string | null;
  detail: string | null;
  createdAt: string;
}

export function createAiApprovalCode(
  serverUrl: string,
  deviceToken: string,
  params: { provider: AiProviderId; allowedScopes: string[]; allowWrites: boolean },
): Promise<AiApprovalCodeResponse> {
  return apiRequest<AiApprovalCodeResponse>({
    serverUrl,
    path: "/api/ai/oauth/approval-codes",
    method: "POST",
    bearerToken: deviceToken,
    body: params,
  });
}

export function listAiClients(
  serverUrl: string,
  deviceToken: string,
): Promise<{ vaultId: string; clients: AiClientInfo[] }> {
  return apiRequest<{ vaultId: string; clients: AiClientInfo[] }>({
    serverUrl,
    path: "/api/ai/clients",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function updateAiClientPermissions(
  serverUrl: string,
  deviceToken: string,
  authorizationId: string,
  params: { scopes: string[]; allowWrites: boolean },
): Promise<{ authorization: { id: string; scopes: string[]; updatedAt: string } }> {
  return apiRequest({
    serverUrl,
    path: `/api/ai/clients/${encodeURIComponent(authorizationId)}/permissions`,
    method: "PATCH",
    bearerToken: deviceToken,
    body: params,
  });
}

export function revokeAiClient(
  serverUrl: string,
  deviceToken: string,
  clientId: string,
): Promise<{ ok: boolean; clientId: string; revokedAt: string }> {
  return apiRequest({
    serverUrl,
    path: `/api/ai/clients/${encodeURIComponent(clientId)}/revoke`,
    method: "POST",
    bearerToken: deviceToken,
    body: {},
  });
}

export function listAiDevices(
  serverUrl: string,
  deviceToken: string,
): Promise<AiDeviceStatusSummary> {
  return apiRequest<AiDeviceStatusSummary>({
    serverUrl,
    path: "/api/ai/devices",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function listAiCommands(
  serverUrl: string,
  deviceToken: string,
  limit = 20,
): Promise<{ vaultId: string; commands: AiCommandInfo[] }> {
  return apiRequest({
    serverUrl,
    path: `/api/ai/commands?limit=${encodeURIComponent(String(limit))}`,
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function fetchPendingAiCommands(
  serverUrl: string,
  deviceToken: string,
): Promise<{ vaultId: string; commands: Array<Record<string, unknown>> }> {
  return apiRequest({
    serverUrl,
    path: "/api/ai/commands/pending",
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function reportAiCommandResult(
  serverUrl: string,
  deviceToken: string,
  commandId: string,
  body: Record<string, unknown>,
): Promise<{ ok: boolean }> {
  return apiRequest({
    serverUrl,
    path: `/api/ai/commands/${encodeURIComponent(commandId)}/result`,
    method: "POST",
    bearerToken: deviceToken,
    body,
  });
}

export function listAiAuditEvents(
  serverUrl: string,
  deviceToken: string,
  limit = 25,
): Promise<{ vaultId: string; events: AiAuditEventInfo[] }> {
  return apiRequest({
    serverUrl,
    path: `/api/ai/audit?limit=${encodeURIComponent(String(limit))}`,
    method: "GET",
    bearerToken: deviceToken,
  });
}

export function createSyncTransport(serverUrl: string, deviceToken: string): SyncTransport {
  const authHeaders = { Authorization: `Bearer ${deviceToken}` };

  return {
    async getChanges(sinceSeq: number, limit = 200): Promise<ChangesResponse> {
      return apiRequest<ChangesResponse>({
        serverUrl,
        path: `/api/sync/changes?since=${encodeURIComponent(String(sinceSeq))}&limit=${encodeURIComponent(String(limit))}`,
        method: "GET",
        bearerToken: deviceToken,
      });
    },

    async uploadBlob(sha256: string, bytes: ArrayBuffer): Promise<void> {
      const response = await requestUrl({
        url: `${serverUrl}/api/sync/blobs/${encodeURIComponent(sha256)}`,
        method: "PUT",
        headers: authHeaders,
        contentType: "application/octet-stream",
        body: bytes,
        throw: false,
      });
      if (response.status < 200 || response.status >= 300) {
        const json = safeReadJson(response);
        const nonJson = !json ? classifyNonJsonHttpError(response.status, response.text) : null;
        const code =
          nonJson?.code ?? (typeof json?.error === "string" ? json.error : "upload_failed");
        const message =
          nonJson?.message ??
          (typeof json?.message === "string"
            ? json.message
            : `Blob upload failed (${response.status}).`);
        throw new SynoraApiError(response.status, code, message);
      }
    },

    async downloadBlob(sha256: string): Promise<ArrayBuffer> {
      const response = await requestUrl({
        url: `${serverUrl}/api/sync/blobs/${encodeURIComponent(sha256)}`,
        method: "GET",
        headers: authHeaders,
        throw: false,
      });
      if (response.status < 200 || response.status >= 300) {
        throw new SynoraApiError(
          response.status,
          "download_failed",
          `Blob download failed (${response.status}).`,
        );
      }
      return response.arrayBuffer;
    },

    async commitMutation(payload): Promise<CommitResult> {
      const response = await requestUrl({
        url: `${serverUrl}/api/sync/commit`,
        method: "POST",
        headers: {
          ...authHeaders,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        throw: false,
      });

      const json = safeReadJson(response) ?? {};
      if (response.status >= 200 && response.status < 300) {
        return {
          status: response.status,
          ok: true,
          file: json.file as CommitResult["file"],
        };
      }
      if (response.status === 401) {
        const code = typeof json.error === "string" ? json.error : "unauthorized";
        const message =
          typeof json.message === "string" ? json.message : "Device credential rejected.";
        throw new SynoraApiError(401, code, message);
      }
      const nonJson = Object.keys(json).length === 0
        ? classifyNonJsonHttpError(response.status, response.text)
        : null;

      return {
        status: response.status,
        ok: false,
        serverRecord: (json.serverRecord as CommitResult["serverRecord"]) ?? null,
        error: nonJson?.code ?? (typeof json.error === "string" ? json.error : "commit_failed"),
        message:
          nonJson?.message ??
          (typeof json.message === "string" ? json.message : "Sync commit failed."),
      };
    },
  };
}
