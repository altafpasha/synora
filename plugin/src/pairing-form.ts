import { isPairingExpired, normalizeAndValidateServerUrl, parsePairingInput } from "./pairing.ts";

export interface PairingFormDraft {
  pairingInput: string;
  serverUrl: string;
  deviceName: string;
}

export interface PairingInputApplyResult {
  nextState: PairingFormDraft;
  autoFilledServerUrl: boolean;
  detectedVaultName?: string;
  detectedExpiresAt?: string;
  isExpired: boolean;
}

export type PairingValidationResult =
  | {
      ok: true;
      serverUrl: string;
      pairingCode: string;
      deviceName: string;
      expiresAt?: string;
      vaultName?: string;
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
    detectedExpiresAt: parsed?.expiresAt,
    isExpired: isPairingExpired(parsed?.expiresAt),
  };
}

/**
 * Validate and normalize all fields before validating or completing pairing.
 */
export function validatePairingSubmission(
  draft: PairingFormDraft,
  nowMs = Date.now(),
): PairingValidationResult {
  const parsed = parsePairingInput(draft.pairingInput);
  if (!parsed) {
    return {
      ok: false,
      field: "pairingInput",
      error: "Enter a valid pairing code (XXXX-XXXX-XXXX) or paste an obsidian://synora-pair link.",
    };
  }

  if (isPairingExpired(parsed.expiresAt, nowMs)) {
    return {
      ok: false,
      field: "pairingInput",
      error: "This QR pairing code has expired. Regenerate a new QR code on your connected device.",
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
    expiresAt: parsed.expiresAt,
    vaultName: parsed.vaultName,
  };
}

/**
 * Validate a locally supplied vault encryption passphrase or recovery key.
 */
export function validatePassphraseInput(
  rawPassphrase: string,
): { ok: true; value: string } | { ok: false; error: string } {
  if (!rawPassphrase || !rawPassphrase.trim()) {
    return { ok: false, error: "Enter your vault encryption passphrase." };
  }
  return { ok: true, value: rawPassphrase };
}
