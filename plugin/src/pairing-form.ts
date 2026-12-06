import { normalizeAndValidateServerUrl, parsePairingInput } from "./pairing.ts";

export interface PairingFormDraft {
  pairingInput: string;
  serverUrl: string;
  deviceName: string;
}

export interface PairingInputApplyResult {
  nextState: PairingFormDraft;
  autoFilledServerUrl: boolean;
  detectedVaultName?: string;
}

export type PairingValidationResult =
  | {
      ok: true;
      serverUrl: string;
      pairingCode: string;
      deviceName: string;
    }
  | {
      ok: false;
      field: "pairingInput" | "serverUrl" | "deviceName";
      error: string;
    };

/**
 * Update pairing draft when the user types, pastes, or scans a QR payload.
 * Preserves existing Server URL unless the pairing payload explicitly supplies one.
 */
export function applyPairingInputUpdate(
  current: PairingFormDraft,
  rawPayload: string,
): PairingInputApplyResult {
  const trimmed = rawPayload.trim();
  const parsed = parsePairingInput(trimmed);
  let nextServerUrl = current.serverUrl;
  let autoFilledServerUrl = false;

  if (parsed?.serverUrl) {
    nextServerUrl = parsed.serverUrl;
    autoFilledServerUrl = true;
  }

  return {
    nextState: {
      ...current,
      pairingInput: trimmed,
      serverUrl: nextServerUrl,
    },
    autoFilledServerUrl,
    detectedVaultName: parsed?.vaultName,
  };
}

/**
 * Validate and normalize all fields before submitting `/api/pair/complete`.
 */
export function validatePairingSubmission(draft: PairingFormDraft): PairingValidationResult {
  const parsed = parsePairingInput(draft.pairingInput);
  if (!parsed) {
    return {
      ok: false,
      field: "pairingInput",
      error: "Enter a valid pairing code (XXXX-XXXX-XXXX) or paste an obsidian://synora-pair link.",
    };
  }

  const candidateUrl = parsed.serverUrl || draft.serverUrl;
  const urlCheck = normalizeAndValidateServerUrl(candidateUrl);
  if (!urlCheck.ok) {
    return {
      ok: false,
      field: "serverUrl",
      error: urlCheck.error,
    };
  }

  const deviceName = draft.deviceName.trim();
  if (!deviceName) {
    return {
      ok: false,
      field: "deviceName",
      error: "Enter a device name.",
    };
  }

  return {
    ok: true,
    serverUrl: urlCheck.url,
    pairingCode: parsed.pairingCode,
    deviceName,
  };
}
