import { Notice, Platform, Plugin, TFile, TextFileView } from "obsidian";
import { promptAiWriteApproval } from "./ai/approval-modal";
import { AiCommandHandler, type IncomingAiCommand } from "./ai/command-handler";
import { AiLocalExecutor } from "./ai/executor";
import { ObsidianAiVaultBackend } from "./ai/obsidian-backend";
import {
  SynoraApiError,
  checkServerCompatibility,
  completePairing,
  createAiApprovalCode,
  createSyncTransport,
  createVault,
  enableVaultE2ee,
  fetchMyKeyEnvelopes,
  fetchPendingAiCommands,
  getServerStatus,
  listAiAuditEvents,
  listAiClients,
  listAiCommands,
  listAiDevices,
  listAuditEvents,
  listDevices,
  registerDeviceKeys,
  reportAiCommandResult,
  revokeAiClient,
  revokeDevice,
  rotateVaultE2ee,
  startPairing,
  updateAiClientPermissions,
  upgradeVaultE2eeToPqc,
  uploadKeyEnvelopes,
  validatePairing,
  verifyDevice,
  verifySelfWithRecovery,
  type AiApprovalCodeResponse,
  type AiAuditEventInfo,
  type AiClientInfo,
  type AiCommandInfo,
  type AiDeviceStatusSummary,
  type AiProviderId,
  type AuditEventInfo,
  type DeviceInfo,
  type DeviceListResponse,
  type PairingStartResponse,
  type PairingValidateResponse,
  type VaultInfo,
} from "./api";
import {
  ConflictRecoveryModal,
  PairDeviceModal,
  PairingConfirmModal,
  PassphraseUnlockModal,
  PqcDeviceUnlockModal,
  QrScanModal,
  RecoveryKeyDisplayModal,
} from "./modals";
import {
  formatPairingCode,
  normalizeAndValidateServerUrl,
  parsePairingInput,
  type DevicePlatform,
} from "./pairing";
import {
  DEFAULT_SETTINGS,
  SynoraSettingTab,
  createDefaultSyncState,
  type SynoraSettings,
} from "./settings";
import {
  createAdapterFromVaultKeyring,
  createPqcVaultConfig,
  createVaultCryptoAdapter,
  decapsulateVaultKeyringForDevice,
  encapsulateVaultKeyringForDevice,
  generateDeviceKeyPair,
  generateRecoveryKey,
  importMasterKey,
  rotateVaultKeyring,
  unlockE2eeWithPassphrase,
  unlockLocalVaultKeys,
  unwrapKeyringWithRecovery,
  upgradeV1ToPqcVaultConfig,
  type AnyE2eeConfig,
  type DeviceKeyPair,
  type E2eeV2Config,
  type LocalVaultUnlockResult,
  type VaultKeyring,
} from "./sync/crypto";
import { DiagnosticLogger } from "./sync/diagnostics";
import { VaultSyncEngine } from "./sync/engine";
import { getDefaultExcludePatterns, isPathExcluded } from "./sync/filters";
import { ObsidianVaultAdapter } from "./sync/obsidian-vault-adapter";
import {
  enqueueDeleteOp,
  enqueueRenameOp,
  enqueueUpsertOp,
  normalizePendingQueue,
} from "./sync/queue";
import type { SyncPhase, SyncStateSnapshot, VaultCryptoAdapter } from "./sync/types";

const SYNC_DEBOUNCE_MS = 1200;
const POLL_SYNC_INTERVAL_MS = 15000;
const RETRY_SYNC_MIN_MS = 5000;
const RETRY_SYNC_MAX_MS = 60000;
const WS_RECONNECT_MIN_MS = 2000;
const WS_RECONNECT_MAX_MS = 30000;
const WS_HEARTBEAT_INTERVAL_MS = 25000;
const WS_PONG_TIMEOUT_MS = 6000;
const CONFLICT_FILE_RE = /\.conflict-\d{8}-\d{6}-[a-z0-9-]+(?:-\d+)?(?:\.[^./]+)?$/;

const PHASE_LABELS: Record<SyncPhase, string> = {
  connected: "Connected",
  scanning: "Scanning vault",
  uploading: "Uploading",
  downloading: "Downloading",
  up_to_date: "Up to date",
  offline: "Offline",
  failed: "Failed",
  conflict: "Conflict detected",
};

export interface CompletePairingParams {
  serverUrl: string;
  pairingCode: string;
  deviceName: string;
  passphrase?: string;
  allowTrustedApprovalPending?: boolean;
}

export type CompletePairingOutcome =
  | { status: "connected"; syncSucceeded: boolean; vault: VaultInfo }
  | { status: "needs_passphrase"; vault: VaultInfo; expiresAt: string }
  | { status: "pending_approval"; vault: VaultInfo }
  | { status: "invalid_passphrase"; error: string; vault: VaultInfo }
  | { status: "failed"; error: string };

export default class SynoraPlugin extends Plugin {
  settings: SynoraSettings;
  readonly diagnostics = new DiagnosticLogger();
  private currentPhase: SyncPhase = "connected";
  private statusEl: HTMLElement | null = null;
  private syncEngine: VaultSyncEngine | null = null;
  private cryptoAdapter: VaultCryptoAdapter | null = null;
  private remoteWritePaths = new Map<string, number>();
  private syncDebounceTimer: number | null = null;
  private retrySyncTimer: number | null = null;
  private pollSyncTimer: number | null = null;
  private retrySyncDelayMs = RETRY_SYNC_MIN_MS;
  private ws: WebSocket | null = null;
  private wsReconnectTimer: number | null = null;
  private wsReconnectDelayMs = WS_RECONNECT_MIN_MS;
  private wsHeartbeatTimer: number | null = null;
  private wsPongTimer: number | null = null;
  private aiPollInFlight = false;
  private aiHandler: AiCommandHandler | null = null;
  private unloading = false;
  private uiListeners = new Set<() => void>();

  onUiStateChange(listener: () => void): () => void {
    this.uiListeners.add(listener);
    return () => {
      this.uiListeners.delete(listener);
    };
  }

  private notifyUiStateChange(): void {
    for (const listener of this.uiListeners) {
      try {
        listener();
      } catch {
        // Ignore listener errors during unmount.
      }
    }
  }

  async onload(): Promise<void> {
    this.unloading = false;
    await this.loadSettings();

    const aiExecutor = new AiLocalExecutor({
      backend: new ObsidianAiVaultBackend(this.app),
      getExcludePatterns: () => this.settings.syncState.excludePatterns,
      getConfigDir: () => this.app.vault.configDir,
      getSyncStatus: () => ({
        vaultId: this.settings.vaultId,
        vaultName: this.settings.vaultName,
        syncEnabled: this.settings.syncEnabled,
        phase: this.currentPhase,
        phaseLabel: this.getSyncPhaseLabel(),
        lastSyncAt: this.settings.syncState.lastSyncAt,
        pendingQueueCount: this.settings.syncState.pendingQueue.length,
        trackedFileCount: Object.keys(this.settings.syncState.syncedFiles).length,
        e2eeEnabled: Boolean(this.settings.vaultE2ee?.enabled),
        e2eeLocked: this.isE2eeLocked(),
        platform: this.getPlatform(),
      }),
      onNoteMutated: () => {
        if (this.settings.syncEnabled && !this.isE2eeLocked()) {
          this.scheduleDebouncedSync();
        }
      },
    });

    this.aiHandler = new AiCommandHandler({
      executor: aiExecutor,
      getVaultId: () => this.settings.vaultId,
      getPolicy: () => ({
        aiExecutorEnabled: this.settings.aiExecutorEnabled,
        aiAllowWrites: this.settings.aiAllowWrites,
        aiRequireWriteApprovalModal: this.settings.aiRequireWriteApprovalModal,
      }),
      isE2eeLocked: () => this.isE2eeLocked(),
      sendWs: (payload) => this.sendWsMessage(payload),
      reportResultHttp: async (commandId, body) => {
        const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
        if (!urlCheck.ok || !this.settings.deviceToken) return;
        await reportAiCommandResult(urlCheck.url, this.settings.deviceToken, commandId, body);
      },
      confirmWrite: (req) =>
        promptAiWriteApproval(this.app, {
          ...req,
          onAlwaysAllow: async () => {
            this.settings.aiRequireWriteApprovalModal = false;
            await this.saveSettings();
            this.notifyUiStateChange();
          },
        }),
      onActivity: () => this.notifyUiStateChange(),
    });

    this.addSettingTab(new SynoraSettingTab(this.app, this));
    this.statusEl = this.addStatusBarItem();
    this.statusEl.addClass("synora-status");
    this.renderStatus(this.isConnected() ? "Connected" : "Not connected");

    this.addCommand({
      id: "test-connection",
      name: "Test server connection",
      callback: () => {
        void this.testConnection(true);
      },
    });

    this.addCommand({
      id: "sync-now",
      name: "Sync vault now",
      callback: () => {
        void this.syncNow(true);
      },
    });

    this.addCommand({
      id: "pair-device",
      name: "Pair another device (QR code)",
      callback: () => {
        new PairDeviceModal(this.app, this).open();
      },
    });

    this.addCommand({
      id: "scan-pairing-qr",
      name: "Scan pairing QR code",
      callback: () => {
        new QrScanModal(this.app, (rawPayload) => {
          const parsed = parsePairingInput(rawPayload);
          if (!parsed || !parsed.serverUrl) {
            new Notice("Scanned QR code did not include a Synora server URL.");
            return;
          }
          new PairingConfirmModal(
            this.app,
            this,
            {
              serverUrl: parsed.serverUrl,
              pairingCode: parsed.pairingCode,
              expiresAt: parsed.expiresAt,
              vaultName: parsed.vaultName,
            },
            () => this.notifyUiStateChange(),
          ).open();
        }).open();
      },
    });

    this.addCommand({
      id: "review-conflicts",
      name: "Review sync conflicts",
      callback: () => {
        new ConflictRecoveryModal(this.app, this).open();
      },
    });

    this.addRibbonIcon("cloud", "Synora: Sync now / Test connection", () => {
      if (this.isConnected() && this.settings.syncEnabled) {
        void this.syncNow(true);
      } else {
        void this.testConnection(true);
      }
    });

    this.registerObsidianProtocolHandler("synora-pair", (params) => {
      const serverUrl = params.url ?? "";
      const pairingCode = params.code ? formatPairingCode(params.code) : "";
      if (!serverUrl || !pairingCode) {
        new Notice("Invalid Synora pairing link.");
        return;
      }
      new PairingConfirmModal(
        this.app,
        this,
        {
          serverUrl,
          pairingCode,
          expiresAt: params.exp,
          vaultName: params.vault,
        },
        () => this.notifyUiStateChange(),
      ).open();
    });

    this.registerVaultWatchers();
    this.registerLifecycleListeners();

    this.app.workspace.onLayoutReady(async () => {
      if (!this.isConnected()) return;
      await this.restoreCryptoAdapter();
      if (this.isE2eeLocked()) {
        this.renderStatus(
          this.settings.vaultE2ee?.version === 2
            ? "Locked (approval or recovery required)"
            : "Locked (passphrase required)",
        );
        if (this.settings.vaultE2ee?.version === 2) {
          const unlocked = await this.tryUnlockFromEnvelopes(false);
          if (!unlocked && this.settings.syncEnabled) {
            this.connectWebSocket();
          }
          if (!unlocked) return;
        } else {
          return;
        }
      }
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
        if (this.settings.vaultE2ee?.version === 2) {
          void this.syncKeyringFromEnvelopes(false);
        }
      }
    });
  }

  onunload(): void {
    this.unloading = true;
    this.clearTimers();
    this.stopPollTimer();
    this.disconnectWebSocket();
    this.statusEl?.remove();
  }

  async loadSettings(): Promise<void> {
    const raw = (await this.loadData()) as Partial<SynoraSettings> | null;
    const rawSync = (raw?.syncState ?? {}) as Partial<SyncStateSnapshot>;
    const defaults = createDefaultSyncState(this.app.vault.configDir);

    this.settings = {
      serverUrl: typeof raw?.serverUrl === "string" ? raw.serverUrl : DEFAULT_SETTINGS.serverUrl,
      vaultId: typeof raw?.vaultId === "string" ? raw.vaultId : DEFAULT_SETTINGS.vaultId,
      vaultName: typeof raw?.vaultName === "string" ? raw.vaultName : DEFAULT_SETTINGS.vaultName,
      deviceId: typeof raw?.deviceId === "string" ? raw.deviceId : DEFAULT_SETTINGS.deviceId,
      deviceName: typeof raw?.deviceName === "string" ? raw.deviceName : DEFAULT_SETTINGS.deviceName,
      deviceToken: typeof raw?.deviceToken === "string" ? raw.deviceToken : DEFAULT_SETTINGS.deviceToken,
      vaultE2ee: (raw?.vaultE2ee as AnyE2eeConfig | null) ?? null,
      e2eeMasterKeyB64: typeof raw?.e2eeMasterKeyB64 === "string" ? raw.e2eeMasterKeyB64 : "",
      pqcKeyring: (raw?.pqcKeyring as VaultKeyring | null) ?? null,
      deviceKeyPair: (raw?.deviceKeyPair as DeviceKeyPair | null) ?? null,
      pqcEnabled: typeof raw?.pqcEnabled === "boolean" ? raw.pqcEnabled : true,
      syncEnabled: typeof raw?.syncEnabled === "boolean" ? raw.syncEnabled : true,
      aiExecutorEnabled:
        typeof raw?.aiExecutorEnabled === "boolean" ? raw.aiExecutorEnabled : true,
      aiAllowWrites: typeof raw?.aiAllowWrites === "boolean" ? raw.aiAllowWrites : false,
      aiRequireWriteApprovalModal:
        typeof raw?.aiRequireWriteApprovalModal === "boolean"
          ? raw.aiRequireWriteApprovalModal
          : false,
      aiLastKnownServerUrl:
        typeof raw?.aiLastKnownServerUrl === "string" ? raw.aiLastKnownServerUrl : "",
      syncState: {
        lastSeq: typeof rawSync.lastSeq === "number" ? rawSync.lastSeq : defaults.lastSeq,
        syncedFiles:
          rawSync.syncedFiles && typeof rawSync.syncedFiles === "object"
            ? rawSync.syncedFiles
            : {},
        pendingQueue: normalizePendingQueue(rawSync.pendingQueue),
        excludePatterns:
          Array.isArray(rawSync.excludePatterns) && rawSync.excludePatterns.length > 0
            ? rawSync.excludePatterns
            : getDefaultExcludePatterns(this.app.vault.configDir),
        lastSyncAt: typeof rawSync.lastSyncAt === "string" ? rawSync.lastSyncAt : null,
        lastConflictCount:
          typeof rawSync.lastConflictCount === "number" ? rawSync.lastConflictCount : 0,
        lastSyncError: typeof rawSync.lastSyncError === "string" ? rawSync.lastSyncError : null,
      },
    };
  }

  async saveSettings(): Promise<void> {
    await this.saveData(this.settings);
  }

  isConnected(): boolean {
    return Boolean(this.settings.serverUrl && this.settings.deviceToken && this.settings.vaultId);
  }

  isE2eeLocked(): boolean {
    return Boolean(this.settings.vaultE2ee?.enabled && !this.cryptoAdapter);
  }

  getSyncPhaseLabel(): string {
    if (!this.isConnected()) return "Not connected";
    if (this.isE2eeLocked()) return "Locked (passphrase required)";
    if (!this.settings.syncEnabled) return "Sync paused";
    return PHASE_LABELS[this.currentPhase];
  }

  findConflictFiles(): TFile[] {
    return this.app.vault.getFiles().filter((file) => CONFLICT_FILE_RE.test(file.path));
  }

  getPlatform(): DevicePlatform {
    if (Platform.isIosApp) return "ios";
    if (Platform.isAndroidApp) return "android";
    if (Platform.isDesktop || Platform.isDesktopApp) return "desktop";
    return "unknown";
  }

  getDefaultDeviceName(): string {
    if (Platform.isIosApp) return "iPhone / iPad";
    if (Platform.isAndroidApp) return "Android";
    if (Platform.isMacOS) return "Mac";
    if (Platform.isWin) return "Windows";
    if (Platform.isLinux) return "Linux";
    return "Desktop";
  }

  renderStatus(status: string): void {
    if (this.statusEl) {
      this.statusEl.setText(`Synora: ${status}`);
    }
  }

  private setPhase(phase: SyncPhase): void {
    this.currentPhase = phase;
    this.renderStatus(PHASE_LABELS[phase]);
  }

  async setSyncEnabled(enabled: boolean): Promise<void> {
    this.settings.syncEnabled = enabled;
    await this.saveSettings();
    if (enabled && this.isConnected() && !this.isE2eeLocked()) {
      this.rebuildSyncEngine();
      this.connectWebSocket();
      this.startPollTimer();
      void this.syncNow(false);
    } else {
      this.disconnectWebSocket();
      this.stopPollTimer();
      this.clearRetryTimer();
      this.syncEngine = null;
      this.renderStatus(this.isConnected() ? "Sync paused" : "Not connected");
    }
  }

  async clearConnection(): Promise<void> {
    const preservedUrl = this.settings.serverUrl;
    this.clearTimers();
    this.stopPollTimer();
    this.disconnectWebSocket();
    this.syncEngine = null;
    this.cryptoAdapter = null;
    this.settings = {
      ...DEFAULT_SETTINGS,
      serverUrl: preservedUrl,
      syncState: createDefaultSyncState(this.app.vault.configDir),
    };
    await this.saveSettings();
    this.renderStatus("Not connected");
    new Notice("Disconnected this device from Synora.");
  }

  ensureDeviceKeyPair(): DeviceKeyPair {
    if (this.settings.deviceKeyPair?.publicKeys?.mlKem768Pub && this.settings.deviceKeyPair?.mlKem768Priv) {
      return this.settings.deviceKeyPair;
    }
    const generated = generateDeviceKeyPair();
    this.settings.deviceKeyPair = generated;
    return generated;
  }

  async createVaultConnection(params: {
    serverUrl: string;
    setupKey: string;
    vaultName: string;
    deviceName: string;
    passphrase?: string;
    enableEncryption?: boolean;
    pqcEnabled?: boolean;
  }): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(params.serverUrl);
    if (!urlCheck.ok) {
      new Notice(urlCheck.error);
      return false;
    }

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return false;
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      const wantEncryption = Boolean(params.enableEncryption ?? params.passphrase);
      const usePqc = params.pqcEnabled ?? this.settings.pqcEnabled;

      let e2eeConfig: AnyE2eeConfig | null = null;
      let masterKeyB64 = "";
      let pqcKeyring: VaultKeyring | null = null;
      let generatedRecoveryKey = "";
      let derivedAdapter: VaultCryptoAdapter | null = null;

      if (wantEncryption) {
        const created = await createPqcVaultConfig({
          recoverySecret: params.passphrase || undefined,
          pqcEnabled: usePqc,
        });
        e2eeConfig = created.config;
        pqcKeyring = created.keyring;
        generatedRecoveryKey = created.recoveryKey;
        derivedAdapter = await createAdapterFromVaultKeyring(created.keyring);
      }

      const response = await createVault(urlCheck.url, params.setupKey, {
        vaultName: params.vaultName,
        deviceName: params.deviceName,
        platform: this.getPlatform(),
        e2ee: e2eeConfig,
        publicKeys: deviceKeys.publicKeys,
      });

      this.cryptoAdapter = derivedAdapter;
      this.settings = {
        ...this.settings,
        serverUrl: urlCheck.url,
        vaultId: response.vault.id,
        vaultName: response.vault.name,
        deviceId: response.device.id,
        deviceName: response.device.name,
        deviceToken: response.deviceToken,
        vaultE2ee: response.vault.e2ee ?? null,
        e2eeMasterKeyB64: masterKeyB64,
        pqcKeyring,
        deviceKeyPair: deviceKeys,
        pqcEnabled: usePqc,
        syncState: createDefaultSyncState(this.app.vault.configDir),
      };
      await this.saveSettings();
      this.setPhase("connected");
      new Notice(`Connected vault "${response.vault.name}" to Synora.`);

      if (generatedRecoveryKey && !params.passphrase) {
        new RecoveryKeyDisplayModal(
          this.app,
          "Save your Quantum-Safe recovery key",
          generatedRecoveryKey,
        ).open();
      }

      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
      }
      return true;
    } catch (error) {
      this.logSafeError("Vault creation failed", error);
      new Notice(this.describeError(error, "Could not create vault connection."));
      return false;
    }
  }

  async inspectPairingSession(serverUrl: string, pairingCode: string): Promise<PairingValidateResponse> {
    const urlCheck = normalizeAndValidateServerUrl(serverUrl);
    if (!urlCheck.ok) {
      throw new Error(urlCheck.error);
    }
    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        throw new Error(compat.message);
      }
      return await validatePairing(urlCheck.url, pairingCode);
    } catch (error) {
      throw new Error(this.describeError(error, "Could not validate pairing code with server."));
    }
  }

  async completePairingFlow(params: CompletePairingParams): Promise<CompletePairingOutcome> {
    const urlCheck = normalizeAndValidateServerUrl(params.serverUrl);
    if (!urlCheck.ok) {
      new Notice(urlCheck.error);
      return { status: "failed", error: urlCheck.error };
    }

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return { status: "failed", error: compat.message };
      }

      const validation = await validatePairing(urlCheck.url, params.pairingCode);
      const remoteE2ee = validation.vault.e2ee ?? null;

      let localUnlock: LocalVaultUnlockResult | null = null;
      if (remoteE2ee?.enabled) {
        const passphrase = params.passphrase ?? "";
        if (!passphrase && !params.allowTrustedApprovalPending) {
          return {
            status: "needs_passphrase",
            vault: validation.vault,
            expiresAt: validation.expiresAt,
          };
        }

        if (passphrase) {
          try {
            localUnlock = await unlockLocalVaultKeys(passphrase, remoteE2ee);
          } catch (unlockError) {
            const msg =
              unlockError instanceof Error
                ? unlockError.message
                : "Incorrect vault encryption passphrase.";
            new Notice(msg);
            return {
              status: "invalid_passphrase",
              error: msg,
              vault: validation.vault,
            };
          }
        }
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      const response = await completePairing(urlCheck.url, {
        pairingCode: params.pairingCode,
        deviceName: params.deviceName,
        platform: this.getPlatform(),
        publicKeys: deviceKeys.publicKeys,
      });

      const resolvedE2ee = response.vault.e2ee ?? remoteE2ee ?? null;

      if (resolvedE2ee?.enabled && !localUnlock) {
        if (resolvedE2ee.version === 2 && params.allowTrustedApprovalPending) {
          this.cryptoAdapter = null;
          this.settings = {
            ...this.settings,
            serverUrl: urlCheck.url,
            vaultId: response.vault.id,
            vaultName: response.vault.name,
            deviceId: response.device.id,
            deviceName: response.device.name,
            deviceToken: response.deviceToken,
            vaultE2ee: resolvedE2ee,
            e2eeMasterKeyB64: "",
            pqcKeyring: null,
            deviceKeyPair: deviceKeys,
            pqcEnabled: resolvedE2ee.pqcEnabled,
            syncState: createDefaultSyncState(this.app.vault.configDir),
          };
          await this.saveSettings();
          this.renderStatus("Locked (approval or recovery required)");
          this.connectWebSocket();
          this.notifyUiStateChange();
          new Notice(
            `Registered "${response.device.name}" with "${response.vault.name}". Approve it from a trusted device or enter your vault passphrase to start syncing.`,
          );
          return { status: "pending_approval", vault: response.vault };
        }
        return {
          status: "failed",
          error: "Vault encryption passphrase is required to complete pairing.",
        };
      }

      if (localUnlock?.version === 2) {
        try {
          await verifySelfWithRecovery(urlCheck.url, response.deviceToken, deviceKeys.publicKeys);
        } catch {
          // Local key unwrap already succeeded; server verification will retry when reachable.
        }
        this.cryptoAdapter = localUnlock.cryptoAdapter;
        this.settings = {
          ...this.settings,
          serverUrl: urlCheck.url,
          vaultId: response.vault.id,
          vaultName: response.vault.name,
          deviceId: response.device.id,
          deviceName: response.device.name,
          deviceToken: response.deviceToken,
          vaultE2ee: resolvedE2ee,
          e2eeMasterKeyB64: "",
          pqcKeyring: localUnlock.keyring,
          deviceKeyPair: deviceKeys,
          pqcEnabled: localUnlock.keyring.pqcEnabled,
          syncState: createDefaultSyncState(this.app.vault.configDir),
        };
      } else if (localUnlock?.version === 1) {
        this.cryptoAdapter = localUnlock.cryptoAdapter;
        this.settings = {
          ...this.settings,
          serverUrl: urlCheck.url,
          vaultId: response.vault.id,
          vaultName: response.vault.name,
          deviceId: response.device.id,
          deviceName: response.device.name,
          deviceToken: response.deviceToken,
          vaultE2ee: resolvedE2ee,
          e2eeMasterKeyB64: localUnlock.masterKeyB64,
          pqcKeyring: null,
          deviceKeyPair: deviceKeys,
          syncState: createDefaultSyncState(this.app.vault.configDir),
        };
      } else {
        this.cryptoAdapter = null;
        this.settings = {
          ...this.settings,
          serverUrl: urlCheck.url,
          vaultId: response.vault.id,
          vaultName: response.vault.name,
          deviceId: response.device.id,
          deviceName: response.device.name,
          deviceToken: response.deviceToken,
          vaultE2ee: null,
          e2eeMasterKeyB64: "",
          pqcKeyring: null,
          deviceKeyPair: deviceKeys,
          syncState: createDefaultSyncState(this.app.vault.configDir),
        };
      }

      await this.saveSettings();
      this.setPhase("connected");

      let syncSucceeded = true;
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        await this.syncNow(false);
        syncSucceeded = this.currentPhase === "up_to_date" || this.currentPhase === "conflict";
      }

      this.notifyUiStateChange();
      if (syncSucceeded) {
        new Notice(`Paired "${response.device.name}" with vault "${response.vault.name}".`);
      } else {
        new Notice(
          `Paired "${response.device.name}", but initial sync did not finish (${this.getSyncPhaseLabel()}).`,
        );
      }
      return { status: "connected", syncSucceeded, vault: response.vault };
    } catch (error) {
      this.logSafeError("Device pairing failed", error);
      const message = this.describeError(error, "Device pairing failed.");
      new Notice(message);
      return { status: "failed", error: message };
    }
  }

  async unlockE2ee(passphrase: string): Promise<boolean> {
    if (!this.settings.vaultE2ee) return false;
    if (this.settings.vaultE2ee.version === 2) {
      return this.unlockPqcWithRecovery(passphrase);
    }
    try {
      const { keys, masterKeyB64 } = await unlockE2eeWithPassphrase(
        passphrase,
        this.settings.vaultE2ee,
      );
      this.cryptoAdapter = createVaultCryptoAdapter(keys);
      this.settings.e2eeMasterKeyB64 = masterKeyB64;
      await this.saveSettings();
      this.setPhase("connected");
      this.notifyUiStateChange();
      new Notice("Vault encryption unlocked.");
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
      }
      return true;
    } catch (error) {
      new Notice(error instanceof Error ? error.message : "Could not unlock vault encryption.");
      return false;
    }
  }

  async tryUnlockFromEnvelopes(showNotice = false): Promise<boolean> {
    return this.syncKeyringFromEnvelopes(showNotice);
  }

  /**
   * Fetch sealed key envelopes from the server to unlock a newly paired v2 device
   * OR pick up rotated epoch keys created while this device was offline.
   */
  async syncKeyringFromEnvelopes(showNotice = false): Promise<boolean> {
    if (
      !this.isConnected() ||
      !this.settings.vaultE2ee ||
      this.settings.vaultE2ee.version !== 2 ||
      !this.settings.deviceKeyPair
    ) {
      return false;
    }
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return false;

    const wasLocked = this.isE2eeLocked();
    const currentEpoch = this.settings.pqcKeyring?.currentEpoch ?? 0;

    try {
      const status = await getServerStatus(urlCheck.url, this.settings.deviceToken);
      if (status.vault?.e2ee) {
        this.settings.vaultE2ee = status.vault.e2ee;
      }
      if (!this.settings.vaultE2ee || this.settings.vaultE2ee.version !== 2) return false;

      if (!wasLocked && this.settings.vaultE2ee.epoch <= currentEpoch) {
        return false;
      }

      const { envelopes } = await fetchMyKeyEnvelopes(urlCheck.url, this.settings.deviceToken);
      if (envelopes.length === 0) {
        if (showNotice) {
          new Notice("No key envelope available yet. Approve this device on a trusted device.");
        }
        return false;
      }

      for (const envelope of envelopes) {
        if (!wasLocked && envelope.epoch <= currentEpoch) {
          continue;
        }
        try {
          const keyring = await decapsulateVaultKeyringForDevice({
            envelope,
            vaultId: this.settings.vaultId,
            localDeviceId: this.settings.deviceId,
            localKeys: this.settings.deviceKeyPair,
            config: this.settings.vaultE2ee,
          });
          this.settings.pqcKeyring = keyring;
          this.settings.pqcEnabled = keyring.pqcEnabled;
          this.cryptoAdapter = await createAdapterFromVaultKeyring(keyring);
          await this.saveSettings();
          this.setPhase("connected");
          this.rebuildSyncEngine();
          this.notifyUiStateChange();
          if (wasLocked || showNotice) {
            new Notice("Vault encryption unlocked via hybrid key exchange.");
          }
          if (this.settings.syncEnabled) {
            this.connectWebSocket();
            this.startPollTimer();
            void this.syncNow(false);
          }
          return true;
        } catch {
          // Try older/other envelopes if present.
        }
      }

      if (showNotice) {
        new Notice("Could not unwrap any key envelope for this device.");
      }
      return false;
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      if (showNotice) {
        new Notice(this.describeError(error, "Could not fetch key envelopes."));
      }
      return false;
    }
  }

  async unlockPqcWithRecovery(recoverySecret: string): Promise<boolean> {
    if (!this.settings.vaultE2ee || this.settings.vaultE2ee.version !== 2) return false;
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return false;

    try {
      const keyring = await unwrapKeyringWithRecovery(this.settings.vaultE2ee, recoverySecret);
      const deviceKeys = this.ensureDeviceKeyPair();
      this.settings.pqcKeyring = keyring;
      this.settings.pqcEnabled = keyring.pqcEnabled;
      this.cryptoAdapter = await createAdapterFromVaultKeyring(keyring);
      await this.saveSettings();

      try {
        await verifySelfWithRecovery(urlCheck.url, this.settings.deviceToken, deviceKeys.publicKeys);
      } catch {
        // Local recovery unlock remains valid even if offline; verification syncs next check.
      }

      this.setPhase("connected");
      this.notifyUiStateChange();
      new Notice("Vault encryption unlocked.");
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
      }
      return true;
    } catch (error) {
      new Notice(error instanceof Error ? error.message : "Could not unlock with recovery key.");
      return false;
    }
  }

  async enableE2eeOnVault(passphrase?: string, pqcEnabled = this.settings.pqcEnabled): Promise<string | null> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return null;

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return null;
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      const created = await createPqcVaultConfig({
        recoverySecret: passphrase || undefined,
        pqcEnabled,
      });
      await registerDeviceKeys(urlCheck.url, this.settings.deviceToken, deviceKeys.publicKeys);
      const res = await enableVaultE2ee(urlCheck.url, this.settings.deviceToken, created.config);
      this.cryptoAdapter = await createAdapterFromVaultKeyring(created.keyring);
      this.settings.vaultE2ee = res.vault.e2ee ?? created.config;
      this.settings.pqcKeyring = created.keyring;
      this.settings.pqcEnabled = pqcEnabled;
      await this.saveSettings();
      this.rebuildSyncEngine();

      try {
        const { devices } = await listDevices(urlCheck.url, this.settings.deviceToken);
        const envelopes = [];
        for (const dev of devices) {
          if (dev.revokedAt || dev.id === this.settings.deviceId || !dev.publicKeys) continue;
          envelopes.push(
            await encapsulateVaultKeyringForDevice({
              keyring: created.keyring,
              vaultId: this.settings.vaultId,
              recipientDeviceId: dev.id,
              recipientPublicKeys: dev.publicKeys,
              senderDeviceId: this.settings.deviceId,
              senderPublicKeys: deviceKeys.publicKeys,
              usePqc: pqcEnabled,
            }),
          );
        }
        if (envelopes.length > 0) {
          await uploadKeyEnvelopes(urlCheck.url, this.settings.deviceToken, envelopes);
        }
      } catch {
        // Non-fatal: other devices can be approved later or unlocked via recovery key.
      }

      new Notice("Quantum-Safe end-to-end encryption enabled for this vault.");
      return created.recoveryKey;
    } catch (error) {
      if (error instanceof SynoraApiError && error.status === 404) {
        new Notice(
          "Your Synora server is missing the Quantum-Safe E2EE routes (/api/devices/keys). Update and rebuild the server container, then try again.",
          8000,
        );
        return null;
      }
      new Notice(this.describeError(error, "Could not enable end-to-end encryption."));
      return null;
    }
  }

  async upgradeVaultToQuantumSafe(recoverySecret?: string, pqcEnabled = true): Promise<string | null> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return null;

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return null;
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      let config: E2eeV2Config;
      let keyring: VaultKeyring;
      let recoveryKey: string;

      if (this.settings.vaultE2ee && this.settings.vaultE2ee.version !== 2 && this.settings.e2eeMasterKeyB64) {
        const upgraded = await upgradeV1ToPqcVaultConfig({
          v1MasterKeyB64: this.settings.e2eeMasterKeyB64,
          recoverySecret,
          pqcEnabled,
        });
        config = upgraded.config;
        keyring = upgraded.keyring;
        recoveryKey = upgraded.recoveryKey;
      } else {
        const created = await createPqcVaultConfig({ recoverySecret, pqcEnabled });
        config = created.config;
        keyring = created.keyring;
        recoveryKey = created.recoveryKey;
      }

      const { devices } = await listDevices(urlCheck.url, this.settings.deviceToken);
      const envelopes = [];
      for (const dev of devices) {
        if (dev.revokedAt || dev.id === this.settings.deviceId || !dev.publicKeys) continue;
        envelopes.push(
          await encapsulateVaultKeyringForDevice({
            keyring,
            vaultId: this.settings.vaultId,
            recipientDeviceId: dev.id,
            recipientPublicKeys: dev.publicKeys,
            senderDeviceId: this.settings.deviceId,
            senderPublicKeys: deviceKeys.publicKeys,
            usePqc: pqcEnabled,
          }),
        );
      }

      const res = await upgradeVaultE2eeToPqc(urlCheck.url, this.settings.deviceToken, {
        e2ee: config,
        publicKeys: deviceKeys.publicKeys,
        envelopes,
      });

      this.settings.vaultE2ee = res.vault.e2ee ?? config;
      this.settings.pqcKeyring = keyring;
      this.settings.pqcEnabled = pqcEnabled;
      this.cryptoAdapter = await createAdapterFromVaultKeyring(keyring);
      await this.saveSettings();
      this.rebuildSyncEngine();
      new Notice("Vault upgraded to Quantum-Safe Hybrid E2EE.");
      return recoveryKey;
    } catch (error) {
      new Notice(this.describeError(error, "Could not upgrade vault encryption."));
      return null;
    }
  }

  async rotateVaultKeys(options: { recoverySecret?: string; pqcEnabled?: boolean } = {}): Promise<string | null> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken || !this.settings.pqcKeyring) {
      new Notice("Unlock Quantum-Safe encryption before rotating keys.");
      return null;
    }

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return null;
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      const finalRecovery = options.recoverySecret || generateRecoveryKey();
      const usePqc = options.pqcEnabled ?? this.settings.pqcEnabled;

      const rotated = await rotateVaultKeyring({
        keyring: this.settings.pqcKeyring,
        recoverySecret: finalRecovery,
        pqcEnabled: usePqc,
      });

      const { devices } = await listDevices(urlCheck.url, this.settings.deviceToken);
      const envelopes = [];
      for (const dev of devices) {
        if (dev.revokedAt || dev.id === this.settings.deviceId) continue;
        if (dev.publicKeys && dev.keyVerifiedAt) {
          envelopes.push(
            await encapsulateVaultKeyringForDevice({
              keyring: rotated.keyring,
              vaultId: this.settings.vaultId,
              recipientDeviceId: dev.id,
              recipientPublicKeys: dev.publicKeys,
              senderDeviceId: this.settings.deviceId,
              senderPublicKeys: deviceKeys.publicKeys,
              usePqc: usePqc,
            }),
          );
        }
      }

      const res = await rotateVaultE2ee(urlCheck.url, this.settings.deviceToken, {
        e2ee: rotated.config,
        envelopes,
      });

      this.settings.vaultE2ee = res.vault.e2ee ?? rotated.config;
      this.settings.pqcKeyring = rotated.keyring;
      this.settings.pqcEnabled = usePqc;
      this.cryptoAdapter = await createAdapterFromVaultKeyring(rotated.keyring);
      await this.saveSettings();
      this.rebuildSyncEngine();
      new Notice(`Vault keys rotated to epoch ${rotated.keyring.currentEpoch}.`);
      return finalRecovery;
    } catch (error) {
      new Notice(this.describeError(error, "Could not rotate vault keys."));
      return null;
    }
  }

  async approveAndProvisionDevice(targetDevice: DeviceInfo): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken || !this.settings.pqcKeyring) {
      new Notice("Unlock vault encryption on this device first.");
      return false;
    }

    try {
      const compat = await checkServerCompatibility(urlCheck.url);
      if (!compat.compatible && compat.message) {
        new Notice(compat.message, 8000);
        return false;
      }

      const deviceKeys = this.ensureDeviceKeyPair();
      if (!targetDevice.publicKeys) {
        await verifyDevice(urlCheck.url, this.settings.deviceToken, targetDevice.id);
        new Notice(`Verified "${targetDevice.name}" (no PQC public key uploaded yet).`);
        return true;
      }

      const envelope = await encapsulateVaultKeyringForDevice({
        keyring: this.settings.pqcKeyring,
        vaultId: this.settings.vaultId,
        recipientDeviceId: targetDevice.id,
        recipientPublicKeys: targetDevice.publicKeys,
        senderDeviceId: this.settings.deviceId,
        senderPublicKeys: deviceKeys.publicKeys,
        usePqc: this.settings.pqcKeyring.pqcEnabled,
      });

      await uploadKeyEnvelopes(urlCheck.url, this.settings.deviceToken, [envelope]);
      new Notice(`Approved "${targetDevice.name}" and sent ML-KEM-768 + X25519 key envelope.`);
      return true;
    } catch (error) {
      new Notice(this.describeError(error, "Could not provision key for device."));
      return false;
    }
  }

  async syncNow(showNotice = false): Promise<void> {
    if (!this.isConnected()) {
      if (showNotice) new Notice("Connect this vault in Settings → Synora first.");
      return;
    }
    if (!this.settings.syncEnabled) {
      if (showNotice) new Notice("Automatic sync is disabled in Settings → Synora.");
      return;
    }
    if (this.isE2eeLocked()) {
      this.renderStatus(
        this.settings.vaultE2ee?.version === 2
          ? "Locked (approval or recovery required)"
          : "Locked (passphrase required)",
      );
      if (showNotice) {
        if (this.settings.vaultE2ee?.version === 2) {
          new PqcDeviceUnlockModal(this.app, this).open();
        } else {
          new PassphraseUnlockModal(this.app, this).open();
        }
      }
      return;
    }

    await this.flushActiveEditor();

    if (!this.syncEngine) {
      this.rebuildSyncEngine();
    }
    if (!this.syncEngine) return;

    this.clearRetryTimer();
    this.setPhase("scanning");
    try {
      const summary = await this.syncEngine.syncNow();
      const queued = this.settings.syncState.pendingQueue.length;

      if (summary.errors > 0) {
        this.setPhase("failed");
        this.scheduleRetrySync();
        if (showNotice) {
          new Notice(
            `Synora sync failed (${queued} queued): ${summary.lastError ?? "See diagnostics."}`,
          );
        }
        return;
      }

      this.retrySyncDelayMs = RETRY_SYNC_MIN_MS;
      if (summary.conflicts > 0) {
        this.setPhase("conflict");
      } else {
        this.setPhase("up_to_date");
      }

      if (showNotice) {
        if (summary.uploaded === 0 && summary.downloaded === 0 && summary.conflicts === 0) {
          new Notice("Already up to date.");
        } else {
          new Notice(
            `Sync complete:\n${summary.uploaded} uploaded\n${summary.downloaded} downloaded\n${summary.conflicts} conflicts`,
          );
        }
      }
    } catch (error) {
      if (
        error instanceof Error &&
        error.message.includes("Missing vault epoch key") &&
        this.settings.vaultE2ee?.version === 2
      ) {
        const updated = await this.syncKeyringFromEnvelopes(false);
        if (updated) {
          return this.syncNow(showNotice);
        }
      }
      this.logSafeError("Vault sync failed", error);
      if (error instanceof SynoraApiError && error.code === "device_revoked") {
        this.renderStatus("Revoked");
        this.disconnectWebSocket();
        this.stopPollTimer();
        if (showNotice) new Notice("This device has been revoked.");
        return;
      }

      const isServerOrAuthError = error instanceof SynoraApiError && error.status >= 400 && error.status < 500;
      const errMessage = this.describeError(
        error,
        "Could not reach Synora. Local edits remain queued.",
      );
      this.settings.syncState.lastSyncError = errMessage;
      await this.saveSettings();
      this.diagnostics.log("retry", "Sync pass interrupted", { error: errMessage });

      if (isServerOrAuthError) {
        this.setPhase("failed");
      } else {
        this.setPhase("offline");
        this.scheduleRetrySync();
      }

      if (showNotice) {
        new Notice(
          isServerOrAuthError
            ? `Synora sync failed: ${errMessage}`
            : "Synora is offline. Local edits stay safely queued until reconnect.",
        );
      }
    }
  }

  private async flushActiveEditor(): Promise<void> {
    try {
      const activeView = this.app.workspace.getActiveViewOfType(TextFileView);
      if (activeView) {
        await activeView.save();
      }
    } catch {
      // Best-effort flush before scanning disk.
    }
  }

  async startPairingSession(): Promise<PairingStartResponse> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device to a Synora server first.");
    }
    try {
      return await startPairing(urlCheck.url, this.settings.deviceToken);
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not start pairing session."));
    }
  }

  async fetchDevices(): Promise<DeviceListResponse> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device to a Synora server first.");
    }
    try {
      return await listDevices(urlCheck.url, this.settings.deviceToken);
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not load device list."));
    }
  }

  async fetchAuditEvents(limit = 20): Promise<{ vaultId: string; events: AuditEventInfo[] }> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device to a Synora server first.");
    }
    try {
      return await listAuditEvents(urlCheck.url, this.settings.deviceToken, limit);
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not load audit log."));
    }
  }

  async revokeDeviceById(deviceId: string, isCurrent: boolean): Promise<void> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    try {
      await revokeDevice(urlCheck.url, this.settings.deviceToken, deviceId);
      if (isCurrent) {
        await this.clearConnection();
      } else {
        new Notice("Device revoked.");
      }
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      new Notice(this.describeError(error, "Could not revoke device."));
      throw error;
    }
  }

  getAiPendingCommandCount(): number {
    return this.aiHandler?.getPendingCount() ?? 0;
  }

  isWsConnected(): boolean {
    return Boolean(this.ws && this.ws.readyState === WebSocket.OPEN);
  }

  sendWsMessage(payload: Record<string, unknown>): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    try {
      this.ws.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  sendAiDeviceStatus(): void {
    if (!this.isConnected() || !this.isWsConnected()) return;
    this.sendWsMessage({
      type: "ai_device_status",
      aiEnabled: this.settings.aiExecutorEnabled,
      e2eeUnlocked: !this.isE2eeLocked(),
      allowWrites: this.settings.aiAllowWrites,
      foreground: typeof document === "undefined" ? true : document.visibilityState === "visible",
      platform: this.getPlatform(),
    });
  }

  async generateAiApprovalCode(params: {
    provider: AiProviderId;
    allowedScopes: string[];
    allowWrites: boolean;
  }): Promise<AiApprovalCodeResponse> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device to a Synora server first.");
    }
    try {
      if (this.settings.aiLastKnownServerUrl !== urlCheck.url) {
        this.settings.aiLastKnownServerUrl = urlCheck.url;
        await this.saveSettings();
      }
      return await createAiApprovalCode(urlCheck.url, this.settings.deviceToken, params);
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not generate AI approval code."));
    }
  }

  async fetchAiClients(): Promise<{ vaultId: string; clients: AiClientInfo[] }> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device to a Synora server first.");
    }
    try {
      return await listAiClients(urlCheck.url, this.settings.deviceToken);
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not load connected AI clients."));
    }
  }

  async updateAiPermissions(
    authorizationId: string,
    scopes: string[],
    allowWrites: boolean,
  ): Promise<void> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    try {
      await updateAiClientPermissions(urlCheck.url, this.settings.deviceToken, authorizationId, {
        scopes,
        allowWrites,
      });
      this.notifyUiStateChange();
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not update AI permissions."));
    }
  }

  async revokeAiClientAccess(clientId: string): Promise<void> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    try {
      await revokeAiClient(urlCheck.url, this.settings.deviceToken, clientId);
      this.notifyUiStateChange();
    } catch (error) {
      this.handleAuthFailureIfRevoked(error);
      throw new Error(this.describeError(error, "Could not revoke AI client access."));
    }
  }

  async fetchAiDevices(): Promise<AiDeviceStatusSummary> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    return listAiDevices(urlCheck.url, this.settings.deviceToken);
  }

  async fetchAiCommands(limit = 20): Promise<{ vaultId: string; commands: AiCommandInfo[] }> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    return listAiCommands(urlCheck.url, this.settings.deviceToken, limit);
  }

  async fetchAiAuditEvents(limit = 25): Promise<{ vaultId: string; events: AiAuditEventInfo[] }> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) {
      throw new Error("Connect this device first.");
    }
    return listAiAuditEvents(urlCheck.url, this.settings.deviceToken, limit);
  }

  async testConnection(showNotice = false): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    const token = this.settings.deviceToken.trim();

    if (!urlCheck.ok || !token) {
      this.renderStatus("Needs setup");
      if (showNotice) {
        new Notice("Connect this vault in Settings → Synora first.");
      }
      return false;
    }

    try {
      const data = await getServerStatus(urlCheck.url, token);
      if (data.vault?.e2ee) {
        const prevEpoch = this.settings.pqcKeyring?.currentEpoch ?? 0;
        const nextE2ee = data.vault.e2ee;
        if (
          !this.settings.vaultE2ee ||
          (nextE2ee.version === 2 &&
            (this.settings.vaultE2ee.version !== 2 || nextE2ee.epoch > this.settings.vaultE2ee.epoch))
        ) {
          this.settings.vaultE2ee = nextE2ee;
          await this.saveSettings();
        }
        if (nextE2ee.version === 2 && nextE2ee.epoch > prevEpoch) {
          await this.syncKeyringFromEnvelopes(false);
        }
      }
      const serverOutdated =
        typeof data.apiVersion !== "number" ||
        data.apiVersion < 2 ||
        (Array.isArray(data.features) && !data.features.includes("pairing_validate"));

      this.renderStatus(serverOutdated ? "Server upgrade needed" : this.getSyncPhaseLabel());
      if (showNotice) {
        if (serverOutdated) {
          new Notice(
            "Connected to Synora, but your server is outdated and missing pairing/E2EE routes (POST /api/pair/validate). Run the Synora upgrade script on your VPS.",
            8000,
          );
        } else {
          const vaultPart = data.vault ? ` · Vault "${data.vault.name}"` : "";
          const verPart = data.version ? ` v${data.version}` : ` (${data.milestone})`;
          new Notice(
            `Connected to ${data.service}${verPart}${vaultPart}. Sync is ${data.syncEnabled ? "enabled" : "disabled"}.`,
          );
        }
      }
      return true;
    } catch (error) {
      this.logSafeError("Connection test failed", error);
      if (error instanceof SynoraApiError) {
        if (error.code === "device_revoked") {
          this.renderStatus("Revoked");
        } else if (error.status === 401) {
          this.renderStatus("Unauthorized");
        } else {
          this.setPhase("failed");
        }
      } else {
        this.setPhase("offline");
      }
      if (showNotice) {
        new Notice(this.describeError(error, "Could not reach Synora. Check the URL and network."));
      }
      return false;
    }
  }

  async updateServerUrl(rawUrl: string): Promise<string> {
    const urlCheck = normalizeAndValidateServerUrl(rawUrl);
    if (!urlCheck.ok) {
      throw new Error(urlCheck.error);
    }
    const token = this.settings.deviceToken.trim();
    if (!token) {
      throw new Error("This device is not paired with a vault yet.");
    }

    const compat = await checkServerCompatibility(urlCheck.url);
    if (!compat.compatible && compat.message) {
      throw new Error(compat.message);
    }

    const status = await getServerStatus(urlCheck.url, token);
    if (status.vault && this.settings.vaultId && status.vault.id !== this.settings.vaultId) {
      throw new Error(
        `This URL points to vault "${status.vault.name}", not your connected vault "${this.settings.vaultName}".`,
      );
    }

    const previousUrl = this.settings.serverUrl;
    this.settings.serverUrl = urlCheck.url;
    await this.saveSettings();
    this.disconnectWebSocket();
    this.rebuildSyncEngine();
    if (this.settings.syncEnabled && !this.isE2eeLocked()) {
      this.connectWebSocket();
      void this.syncNow(false);
    }
    this.notifyUiStateChange();

    if (this.settings.aiLastKnownServerUrl && this.settings.aiLastKnownServerUrl !== urlCheck.url) {
      new Notice(
        "Server URL updated. Connected AI clients may need to reconnect with the new MCP endpoint.",
        7000,
      );
    } else if (previousUrl !== urlCheck.url) {
      new Notice(`Synora server URL updated to ${urlCheck.url}.`);
    }
    return urlCheck.url;
  }

  private async restoreCryptoAdapter(): Promise<void> {
    if (!this.settings.vaultE2ee?.enabled) {
      this.cryptoAdapter = null;
      return;
    }
    if (this.settings.vaultE2ee.version === 2) {
      if (!this.settings.pqcKeyring) {
        this.cryptoAdapter = null;
        return;
      }
      try {
        this.cryptoAdapter = await createAdapterFromVaultKeyring(this.settings.pqcKeyring);
      } catch {
        this.cryptoAdapter = null;
        this.settings.pqcKeyring = null;
        await this.saveSettings();
      }
      return;
    }
    if (!this.settings.e2eeMasterKeyB64) {
      this.cryptoAdapter = null;
      return;
    }
    try {
      const keys = await importMasterKey(this.settings.e2eeMasterKeyB64);
      this.cryptoAdapter = createVaultCryptoAdapter(keys);
    } catch {
      this.cryptoAdapter = null;
      this.settings.e2eeMasterKeyB64 = "";
      await this.saveSettings();
    }
  }

  private rebuildSyncEngine(): void {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken || this.isE2eeLocked()) {
      this.syncEngine = null;
      this.sendAiDeviceStatus();
      return;
    }

    this.sendAiDeviceStatus();
    this.syncEngine = new VaultSyncEngine({
      vault: new ObsidianVaultAdapter(this.app),
      transport: createSyncTransport(urlCheck.url, this.settings.deviceToken),
      state: this.settings.syncState,
      deviceName: this.settings.deviceName || this.getDefaultDeviceName(),
      cryptoProvider: this.cryptoAdapter,
      diagnostics: this.diagnostics,
      onPhaseChange: (phase) => {
        this.setPhase(phase);
      },
      onPersistState: async (nextState) => {
        this.settings.syncState = nextState;
        await this.saveSettings();
      },
      onRemoteWriteStart: (filePath) => {
        const count = this.remoteWritePaths.get(filePath) ?? 0;
        this.remoteWritePaths.set(filePath, count + 1);
      },
      onRemoteWriteEnd: (filePath) => {
        window.setTimeout(() => {
          const count = this.remoteWritePaths.get(filePath) ?? 0;
          if (count <= 1) {
            this.remoteWritePaths.delete(filePath);
          } else {
            this.remoteWritePaths.set(filePath, count - 1);
          }
        }, 500);
      },
      onNotice: (message) => {
        new Notice(message);
      },
    });
  }

  private isSuppressedRemotePath(filePath: string): boolean {
    return (this.remoteWritePaths.get(filePath) ?? 0) > 0;
  }

  private registerVaultWatchers(): void {
    this.registerEvent(
      this.app.vault.on("create", (file) => {
        if (!(file instanceof TFile)) return;
        this.diagnostics.log("event", "Vault create event received", { path: file.path });
        this.handleLocalUpsertEvent(file.path);
      }),
    );

    this.registerEvent(
      this.app.vault.on("modify", (file) => {
        if (!(file instanceof TFile)) return;
        this.diagnostics.log("event", "Vault modify event received", { path: file.path });
        this.handleLocalUpsertEvent(file.path);
      }),
    );

    this.registerEvent(
      this.app.vault.on("delete", (file) => {
        if (!(file instanceof TFile)) return;
        this.diagnostics.log("event", "Vault delete event received", { path: file.path });
        if (!this.isConnected() || !this.settings.syncEnabled) return;
        if (this.isSuppressedRemotePath(file.path)) {
          this.diagnostics.log("filter", "Ignored remote-write delete event", { path: file.path });
          return;
        }
        if (isPathExcluded(file.path, this.settings.syncState.excludePatterns)) {
          this.diagnostics.log("filter", "Excluded delete path", { path: file.path });
          return;
        }

        const tracked = this.settings.syncState.syncedFiles[file.path];
        this.settings.syncState.pendingQueue = enqueueDeleteOp(
          this.settings.syncState.pendingQueue,
          { path: file.path, tracked },
        );
        this.diagnostics.log("queue", "Enqueued delete operation", { path: file.path });
        void this.saveSettings();
        this.scheduleDebouncedSync();
      }),
    );

    this.registerEvent(
      this.app.vault.on("rename", (file, oldPath) => {
        if (!(file instanceof TFile)) return;
        this.diagnostics.log("event", "Vault rename event received", {
          oldPath,
          newPath: file.path,
        });
        if (!this.isConnected() || !this.settings.syncEnabled) return;
        if (this.isSuppressedRemotePath(file.path) || this.isSuppressedRemotePath(oldPath)) {
          this.diagnostics.log("filter", "Ignored remote-write rename event", { path: file.path });
          return;
        }

        const oldExcluded = isPathExcluded(oldPath, this.settings.syncState.excludePatterns);
        const newExcluded = isPathExcluded(file.path, this.settings.syncState.excludePatterns);
        const trackedOld = this.settings.syncState.syncedFiles[oldPath];

        if (oldExcluded && newExcluded) return;
        if (!oldExcluded && newExcluded) {
          this.settings.syncState.pendingQueue = enqueueDeleteOp(
            this.settings.syncState.pendingQueue,
            { path: oldPath, tracked: trackedOld },
          );
        } else if (oldExcluded && !newExcluded) {
          this.settings.syncState.pendingQueue = enqueueUpsertOp(
            this.settings.syncState.pendingQueue,
            { path: file.path },
          );
        } else {
          this.settings.syncState.pendingQueue = enqueueRenameOp(
            this.settings.syncState.pendingQueue,
            { oldPath, newPath: file.path, trackedOld },
          );
        }
        this.diagnostics.log("queue", "Enqueued rename operation", {
          oldPath,
          newPath: file.path,
        });
        void this.saveSettings();
        this.scheduleDebouncedSync();
      }),
    );
  }

  private handleLocalUpsertEvent(filePath: string): void {
    if (!this.isConnected() || !this.settings.syncEnabled) return;
    if (this.isSuppressedRemotePath(filePath)) {
      this.diagnostics.log("filter", "Ignored remote-write upsert event", { path: filePath });
      return;
    }
    if (isPathExcluded(filePath, this.settings.syncState.excludePatterns)) {
      this.diagnostics.log("filter", "Excluded path", { path: filePath });
      return;
    }

    const tracked = this.settings.syncState.syncedFiles[filePath];
    this.settings.syncState.pendingQueue = enqueueUpsertOp(
      this.settings.syncState.pendingQueue,
      { path: filePath, tracked },
    );
    this.diagnostics.log("queue", "Enqueued upsert operation", {
      path: filePath,
      expectedRevision: tracked?.revision ?? 0,
    });
    void this.saveSettings();
    this.scheduleDebouncedSync();
  }

  private scheduleDebouncedSync(): void {
    if (this.syncDebounceTimer !== null) {
      window.clearTimeout(this.syncDebounceTimer);
    }
    this.syncDebounceTimer = window.setTimeout(() => {
      this.syncDebounceTimer = null;
      void this.syncNow(false);
    }, SYNC_DEBOUNCE_MS);
  }

  private scheduleRetrySync(): void {
    if (this.unloading || !this.isConnected() || !this.settings.syncEnabled || this.isE2eeLocked()) {
      return;
    }
    if (this.retrySyncTimer !== null) return;
    const delay = this.retrySyncDelayMs;
    this.retrySyncDelayMs = Math.min(this.retrySyncDelayMs * 2, RETRY_SYNC_MAX_MS);
    this.retrySyncTimer = window.setTimeout(() => {
      this.retrySyncTimer = null;
      void this.syncNow(false);
    }, delay);
  }

  private startPollTimer(): void {
    if (this.pollSyncTimer !== null) return;
    this.pollSyncTimer = window.setInterval(() => {
      if (this.unloading || !this.isConnected() || !this.settings.syncEnabled || this.isE2eeLocked()) {
        return;
      }
      if (!this.ws || (this.ws.readyState !== WebSocket.OPEN && this.ws.readyState !== WebSocket.CONNECTING)) {
        this.connectWebSocket();
      }
      if (this.settings.aiExecutorEnabled && !this.isWsConnected()) {
        void this.pollPendingAiCommands();
      }
      if (document.visibilityState === "visible") {
        void this.syncNow(false);
      }
    }, POLL_SYNC_INTERVAL_MS);
  }

  private stopPollTimer(): void {
    if (this.pollSyncTimer !== null) {
      window.clearInterval(this.pollSyncTimer);
      this.pollSyncTimer = null;
    }
  }

  private clearRetryTimer(): void {
    if (this.retrySyncTimer !== null) {
      window.clearTimeout(this.retrySyncTimer);
      this.retrySyncTimer = null;
    }
  }

  private clearTimers(): void {
    if (this.syncDebounceTimer !== null) {
      window.clearTimeout(this.syncDebounceTimer);
      this.syncDebounceTimer = null;
    }
    this.clearRetryTimer();
  }

  private registerLifecycleListeners(): void {
    const resumeSync = () => {
      if (this.isConnected() && this.settings.syncEnabled && !this.isE2eeLocked()) {
        this.retrySyncDelayMs = RETRY_SYNC_MIN_MS;
        this.startPollTimer();
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
          this.connectWebSocket();
        } else {
          this.sendAiDeviceStatus();
        }
        void this.syncNow(false);
      }
    };

    this.registerDomEvent(window, "online", resumeSync);
    this.registerDomEvent(window, "pageshow", resumeSync);
    this.registerDomEvent(window, "pagehide", () => {
      void this.saveSettings();
      this.clearTimers();
      this.stopPollTimer();
    });

    this.registerDomEvent(document, "visibilitychange", () => {
      if (document.visibilityState === "visible") {
        resumeSync();
      } else {
        void this.saveSettings();
      }
    });
  }

  private connectWebSocket(): void {
    if (this.unloading || !this.isConnected() || !this.settings.syncEnabled) {
      return;
    }
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok) return;

    const wsUrl = urlCheck.url.replace(/^http/, "ws") + "/ws";
    const socket = new WebSocket(wsUrl);
    this.ws = socket;

    socket.addEventListener("open", () => {
      this.wsReconnectDelayMs = WS_RECONNECT_MIN_MS;
      socket.send(JSON.stringify({ type: "auth", token: this.settings.deviceToken }));
    });

    socket.addEventListener("message", (event) => {
      this.clearWsPongTimeout();
      try {
        const msg = JSON.parse(String(event.data)) as Record<string, unknown>;
        if (msg.type === "pong") {
          return;
        }
        if (msg.type === "welcome") {
          this.startWsHeartbeat();
          this.sendAiDeviceStatus();
          if (this.settings.aiExecutorEnabled && !this.isE2eeLocked()) {
            void this.pollPendingAiCommands();
          }
          if (this.isE2eeLocked() && this.settings.vaultE2ee?.version === 2) {
            void this.tryUnlockFromEnvelopes(false);
          } else {
            void this.syncNow(false);
          }
          return;
        }
        if (msg.type === "ai_command_available" && msg.command && typeof msg.command === "object") {
          void this.aiHandler?.handleCommand(msg.command as IncomingAiCommand);
          return;
        }
        if (msg.type === "ai_command_cancelled" && typeof msg.commandId === "string") {
          this.aiHandler?.handleCancel(msg.commandId);
          return;
        }
        if (
          msg.type === "key_envelope_available" &&
          msg.recipientDeviceId === this.settings.deviceId
        ) {
          void this.tryUnlockFromEnvelopes(false);
          return;
        }
        if (msg.type === "vault_e2ee_rotated" || msg.type === "vault_e2ee_updated") {
          void this.tryUnlockFromEnvelopes(false);
          return;
        }
        if (msg.type === "sync_available" && msg.updatedByDeviceId !== this.settings.deviceId) {
          this.diagnostics.log("download", "WebSocket sync_available received", {
            seq: typeof msg.seq === "number" ? msg.seq : null,
          });
          void this.syncNow(false);
          return;
        }
        if (msg.type === "device_paired" || msg.type === "device_revoked") {
          this.notifyUiStateChange();
          return;
        }
        if (msg.type === "error" && msg.error === "device_revoked") {
          this.renderStatus("Revoked");
          this.disconnectWebSocket();
          this.notifyUiStateChange();
        }
      } catch {
        // Ignore malformed messages.
      }
    });

    socket.addEventListener("close", (event) => {
      if (this.ws === socket) {
        this.stopWsHeartbeat();
        this.ws = null;
      }
      if (event.code === 4001) {
        return;
      }
      this.scheduleWsReconnect();
    });

    socket.addEventListener("error", () => {
      socket.close();
    });
  }

  private clearWsPongTimeout(): void {
    if (this.wsPongTimer !== null) {
      window.clearTimeout(this.wsPongTimer);
      this.wsPongTimer = null;
    }
  }

  private stopWsHeartbeat(): void {
    this.clearWsPongTimeout();
    if (this.wsHeartbeatTimer !== null) {
      window.clearInterval(this.wsHeartbeatTimer);
      this.wsHeartbeatTimer = null;
    }
  }

  private startWsHeartbeat(): void {
    this.stopWsHeartbeat();
    this.wsHeartbeatTimer = window.setInterval(() => {
      if (this.unloading || !this.isConnected() || !this.settings.syncEnabled) {
        this.stopWsHeartbeat();
        return;
      }
      const activeSocket = this.ws;
      if (!activeSocket || activeSocket.readyState !== WebSocket.OPEN) {
        return;
      }
      try {
        activeSocket.send(JSON.stringify({ type: "ping" }));
      } catch {
        activeSocket.close();
        return;
      }
      this.clearWsPongTimeout();
      this.wsPongTimer = window.setTimeout(() => {
        if (this.ws === activeSocket) {
          this.diagnostics.log("retry", "WebSocket pong timeout; reconnecting", {});
          try {
            activeSocket.close();
          } catch {
            // Ignore close failures on stale sockets.
          }
          this.ws = null;
          this.scheduleWsReconnect();
        }
      }, WS_PONG_TIMEOUT_MS);
    }, WS_HEARTBEAT_INTERVAL_MS);
  }

  private async pollPendingAiCommands(): Promise<void> {
    if (
      this.aiPollInFlight ||
      this.unloading ||
      !this.isConnected() ||
      !this.settings.aiExecutorEnabled ||
      this.isE2eeLocked() ||
      !this.aiHandler
    ) {
      return;
    }
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return;
    this.aiPollInFlight = true;
    try {
      const res = await fetchPendingAiCommands(urlCheck.url, this.settings.deviceToken);
      for (const cmd of res.commands) {
        void this.aiHandler.handleCommand(cmd as unknown as IncomingAiCommand);
      }
    } catch {
      // Ignore transient HTTP poll errors; next WS reconnect or poll retries.
    } finally {
      this.aiPollInFlight = false;
    }
  }

  private scheduleWsReconnect(): void {
    if (this.unloading || !this.isConnected() || !this.settings.syncEnabled || this.isE2eeLocked()) {
      return;
    }
    if (this.wsReconnectTimer !== null) return;

    const delay = this.wsReconnectDelayMs;
    this.wsReconnectDelayMs = Math.min(this.wsReconnectDelayMs * 2, WS_RECONNECT_MAX_MS);
    this.wsReconnectTimer = window.setTimeout(() => {
      this.wsReconnectTimer = null;
      this.connectWebSocket();
    }, delay);
  }

  private disconnectWebSocket(): void {
    this.stopWsHeartbeat();
    if (this.wsReconnectTimer !== null) {
      window.clearTimeout(this.wsReconnectTimer);
      this.wsReconnectTimer = null;
    }
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }

  private handleAuthFailureIfRevoked(error: unknown): void {
    if (error instanceof SynoraApiError && error.code === "device_revoked") {
      this.renderStatus("Revoked");
      this.disconnectWebSocket();
      this.stopPollTimer();
    }
  }

  private describeError(error: unknown, fallback: string): string {
    if (error instanceof SynoraApiError) {
      return error.message;
    }
    if (error instanceof Error && error.message && !error.message.includes("syn_dev_")) {
      return error.message;
    }
    return fallback;
  }

  private logSafeError(context: string, error: unknown): void {
    const summary =
      error instanceof SynoraApiError
        ? `${error.status} ${error.code}`
        : error instanceof Error
          ? error.message
          : "unknown error";
    console.error(`Synora: ${context} (${summary})`);
  }
}
