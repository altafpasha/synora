import { Notice, Platform, Plugin, TFile, TextFileView } from "obsidian";
import {
  SynoraApiError,
  completePairing,
  createSyncTransport,
  createVault,
  enableVaultE2ee,
  getServerStatus,
  listAuditEvents,
  listDevices,
  revokeDevice,
  startPairing,
  type AuditEventInfo,
  type DeviceListResponse,
  type PairingStartResponse,
} from "./api";
import {
  ConflictRecoveryModal,
  PairDeviceModal,
  PairingConfirmModal,
  PassphraseUnlockModal,
  QrScanModal,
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
  createE2eeVaultConfig,
  createVaultCryptoAdapter,
  importMasterKey,
  unlockE2eeWithPassphrase,
  type E2eeConfig,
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
  private unloading = false;

  async onload(): Promise<void> {
    this.unloading = false;
    await this.loadSettings();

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
          new PairingConfirmModal(this.app, this, {
            serverUrl: parsed.serverUrl,
            pairingCode: parsed.pairingCode,
            expiresAt: parsed.expiresAt,
            vaultName: parsed.vaultName,
          }).open();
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
      new PairingConfirmModal(this.app, this, {
        serverUrl,
        pairingCode,
        expiresAt: params.exp,
        vaultName: params.vault,
      }).open();
    });

    this.registerVaultWatchers();
    this.registerLifecycleListeners();

    this.app.workspace.onLayoutReady(async () => {
      if (!this.isConnected()) return;
      await this.restoreCryptoAdapter();
      if (this.isE2eeLocked()) {
        this.renderStatus("Locked (passphrase required)");
        return;
      }
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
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
      vaultE2ee: (raw?.vaultE2ee as E2eeConfig | null) ?? null,
      e2eeMasterKeyB64: typeof raw?.e2eeMasterKeyB64 === "string" ? raw.e2eeMasterKeyB64 : "",
      syncEnabled: typeof raw?.syncEnabled === "boolean" ? raw.syncEnabled : true,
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

  async createVaultConnection(params: {
    serverUrl: string;
    setupKey: string;
    vaultName: string;
    deviceName: string;
    passphrase?: string;
  }): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(params.serverUrl);
    if (!urlCheck.ok) {
      new Notice(urlCheck.error);
      return false;
    }

    try {
      let e2eeConfig: E2eeConfig | null = null;
      let masterKeyB64 = "";
      let derivedAdapter: VaultCryptoAdapter | null = null;

      if (params.passphrase) {
        const created = await createE2eeVaultConfig(params.passphrase);
        e2eeConfig = created.config;
        masterKeyB64 = created.masterKeyB64;
        derivedAdapter = createVaultCryptoAdapter(created.keys);
      }

      const response = await createVault(urlCheck.url, params.setupKey, {
        vaultName: params.vaultName,
        deviceName: params.deviceName,
        platform: this.getPlatform(),
        e2ee: e2eeConfig,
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
        syncState: createDefaultSyncState(this.app.vault.configDir),
      };
      await this.saveSettings();
      this.setPhase("connected");
      new Notice(`Connected vault "${response.vault.name}" to Synora.`);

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

  async completePairingFlow(params: {
    serverUrl: string;
    pairingCode: string;
    deviceName: string;
  }): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(params.serverUrl);
    if (!urlCheck.ok) {
      new Notice(urlCheck.error);
      return false;
    }

    try {
      const response = await completePairing(urlCheck.url, {
        pairingCode: params.pairingCode,
        deviceName: params.deviceName,
        platform: this.getPlatform(),
      });

      this.cryptoAdapter = null;
      this.settings = {
        ...this.settings,
        serverUrl: urlCheck.url,
        vaultId: response.vault.id,
        vaultName: response.vault.name,
        deviceId: response.device.id,
        deviceName: response.device.name,
        deviceToken: response.deviceToken,
        vaultE2ee: response.vault.e2ee ?? null,
        e2eeMasterKeyB64: "",
        syncState: createDefaultSyncState(this.app.vault.configDir),
      };
      await this.saveSettings();

      if (this.settings.vaultE2ee?.enabled) {
        this.renderStatus("Locked (passphrase required)");
        new Notice(`Paired with "${response.vault.name}". Enter your vault passphrase to unlock sync.`);
        new PassphraseUnlockModal(this.app, this).open();
        return true;
      }

      this.setPhase("connected");
      new Notice(`Paired "${response.device.name}" with vault "${response.vault.name}".`);
      if (this.settings.syncEnabled) {
        this.rebuildSyncEngine();
        this.connectWebSocket();
        this.startPollTimer();
        void this.syncNow(false);
      }
      return true;
    } catch (error) {
      this.logSafeError("Device pairing failed", error);
      new Notice(this.describeError(error, "Device pairing failed."));
      return false;
    }
  }

  async unlockE2ee(passphrase: string): Promise<boolean> {
    if (!this.settings.vaultE2ee) return false;
    try {
      const { keys, masterKeyB64 } = await unlockE2eeWithPassphrase(
        passphrase,
        this.settings.vaultE2ee,
      );
      this.cryptoAdapter = createVaultCryptoAdapter(keys);
      this.settings.e2eeMasterKeyB64 = masterKeyB64;
      await this.saveSettings();
      this.setPhase("connected");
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

  async enableE2eeOnVault(passphrase: string): Promise<boolean> {
    const urlCheck = normalizeAndValidateServerUrl(this.settings.serverUrl);
    if (!urlCheck.ok || !this.settings.deviceToken) return false;

    try {
      const created = await createE2eeVaultConfig(passphrase);
      const res = await enableVaultE2ee(urlCheck.url, this.settings.deviceToken, created.config);
      this.cryptoAdapter = createVaultCryptoAdapter(created.keys);
      this.settings.vaultE2ee = res.vault.e2ee ?? created.config;
      this.settings.e2eeMasterKeyB64 = created.masterKeyB64;
      await this.saveSettings();
      this.rebuildSyncEngine();
      new Notice("End-to-end encryption enabled for this vault.");
      return true;
    } catch (error) {
      new Notice(this.describeError(error, "Could not enable end-to-end encryption."));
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
      this.renderStatus("Locked (passphrase required)");
      if (showNotice) {
        new PassphraseUnlockModal(this.app, this).open();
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
      if (data.vault?.e2ee && !this.settings.vaultE2ee) {
        this.settings.vaultE2ee = data.vault.e2ee;
        await this.saveSettings();
      }
      this.renderStatus(this.getSyncPhaseLabel());
      if (showNotice) {
        const vaultPart = data.vault ? ` · Vault "${data.vault.name}"` : "";
        new Notice(
          `Connected to ${data.service} (${data.milestone})${vaultPart}. Sync is ${data.syncEnabled ? "enabled" : "disabled"}.`,
        );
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

  private async restoreCryptoAdapter(): Promise<void> {
    if (!this.settings.vaultE2ee?.enabled) {
      this.cryptoAdapter = null;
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
      return;
    }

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
      if (
        !this.unloading &&
        document.visibilityState === "visible" &&
        this.isConnected() &&
        this.settings.syncEnabled &&
        !this.isE2eeLocked()
      ) {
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
    if (this.unloading || !this.isConnected() || !this.settings.syncEnabled || this.isE2eeLocked()) {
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
      try {
        const msg = JSON.parse(String(event.data)) as Record<string, unknown>;
        if (msg.type === "welcome") {
          void this.syncNow(false);
          return;
        }
        if (msg.type === "sync_available" && msg.updatedByDeviceId !== this.settings.deviceId) {
          this.diagnostics.log("download", "WebSocket sync_available received", {
            seq: typeof msg.seq === "number" ? msg.seq : null,
          });
          void this.syncNow(false);
          return;
        }
        if (msg.type === "error" && msg.error === "device_revoked") {
          this.renderStatus("Revoked");
          this.disconnectWebSocket();
        }
      } catch {
        // Ignore malformed messages.
      }
    });

    socket.addEventListener("close", (event) => {
      if (this.ws === socket) {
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
    if (error instanceof Error && error.message) {
      return fallback;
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
