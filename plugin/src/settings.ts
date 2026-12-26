import {
  App,
  ButtonComponent,
  Notice,
  PluginSettingTab,
  Setting,
  TextComponent,
  ToggleComponent,
  type SettingDefinitionItem,
} from "obsidian";
import { renderAiConnectionsSection } from "./ai/ai-settings";
import type { AuditEventInfo, DeviceInfo, PairingStartResponse, VaultInfo } from "./api";
import type SynoraPlugin from "./main";
import {
  ConfirmActionModal,
  ConflictRecoveryModal,
  PassphraseUnlockModal,
  PqcDeviceUnlockModal,
  QrScanModal,
  RecoveryKeyDisplayModal,
  RotateVaultKeysModal,
  createPasswordInputWithToggle,
} from "./modals";
import { normalizeAndValidateServerUrl, parsePairingInput } from "./pairing";
import {
  applyPairingInputUpdate,
  validatePairingSubmission,
  validatePassphraseInput,
} from "./pairing-form";
import { renderPairingCard } from "./pairing-view";
import {
  formatFingerprintCode,
  type AnyE2eeConfig,
  type DeviceKeyPair,
  type VaultKeyring,
} from "./sync/crypto";
import { getDefaultExcludePatterns } from "./sync/filters";
import type { SyncStateSnapshot } from "./sync/types";

export interface SynoraSettings {
  serverUrl: string;
  vaultId: string;
  vaultName: string;
  deviceId: string;
  deviceName: string;
  deviceToken: string;
  vaultE2ee: AnyE2eeConfig | null;
  e2eeMasterKeyB64: string;
  pqcKeyring: VaultKeyring | null;
  deviceKeyPair: DeviceKeyPair | null;
  pqcEnabled: boolean;
  syncEnabled: boolean;
  aiExecutorEnabled: boolean;
  aiAllowWrites: boolean;
  aiRequireWriteApprovalModal: boolean;
  aiLastKnownServerUrl: string;
  syncState: SyncStateSnapshot;
}

export function createDefaultSyncState(configDir?: string): SyncStateSnapshot {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: getDefaultExcludePatterns(configDir),
    lastSyncAt: null,
    lastConflictCount: 0,
  };
}

export const DEFAULT_SETTINGS: SynoraSettings = {
  serverUrl: "",
  vaultId: "",
  vaultName: "",
  deviceId: "",
  deviceName: "",
  deviceToken: "",
  vaultE2ee: null,
  e2eeMasterKeyB64: "",
  pqcKeyring: null,
  deviceKeyPair: null,
  pqcEnabled: true,
  syncEnabled: true,
  aiExecutorEnabled: true,
  aiAllowWrites: false,
  aiRequireWriteApprovalModal: false,
  aiLastKnownServerUrl: "",
  syncState: createDefaultSyncState(),
};

type SetupMode = "pair" | "create";

const PLATFORM_LABELS: Record<string, string> = {
  desktop: "Desktop",
  android: "Android",
  ios: "iOS",
  unknown: "Unknown",
};

const ONLINE_THRESHOLD_MS = 5 * 60 * 1000;

export function formatRelativeLastSeen(lastSeenAt: string | null, nowMs = Date.now()): {
  label: string;
  isOnline: boolean;
} {
  if (!lastSeenAt) {
    return { label: "Never seen", isOnline: false };
  }
  const ts = Date.parse(lastSeenAt);
  if (Number.isNaN(ts)) {
    return { label: lastSeenAt, isOnline: false };
  }
  const diffMs = Math.max(0, nowMs - ts);
  const isOnline = diffMs <= ONLINE_THRESHOLD_MS;
  if (diffMs < 60_000) {
    return { label: "Just now", isOnline: true };
  }
  const minutes = Math.floor(diffMs / 60_000);
  if (minutes < 60) {
    return { label: `${minutes}m ago`, isOnline };
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return { label: `${hours}h ago`, isOnline: false };
  }
  const days = Math.floor(hours / 24);
  return { label: `${days}d ago`, isOnline: false };
}

export class SynoraSettingTab extends PluginSettingTab {
  plugin: SynoraPlugin;
  private setupMode: SetupMode = "pair";
  private activePairing: PairingStartResponse | null = null;
  private cleanupPairingTimer: (() => void) | null = null;
  private unsubscribeUi: (() => void) | null = null;
  private pairingHostEl: HTMLElement | null = null;
  private deviceListHostEl: HTMLElement | null = null;
  private auditHostEl: HTMLElement | null = null;
  private diagHostEl: HTMLElement | null = null;

  constructor(app: App, plugin: SynoraPlugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  hide(): void {
    this.cleanupPairingTimer?.();
    this.cleanupPairingTimer = null;
    this.pairingHostEl = null;
    this.deviceListHostEl = null;
    this.auditHostEl = null;
    this.diagHostEl = null;
    this.unsubscribeUi?.();
    this.unsubscribeUi = null;
    super.hide();
  }

  private ensureUiSubscription(): void {
    if (this.unsubscribeUi) return;
    this.unsubscribeUi = this.plugin.onUiStateChange(() => {
      this.rerender();
    });
  }

  private getConfigDirPattern(): string {
    const clean = this.app.vault.configDir.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    return clean ? `${clean}/` : `${this.app.vault.configDir}/`;
  }

  private rerender(): void {
    if (typeof this.update === "function") {
      this.update();
    } else {
      this.display();
    }
  }

  private makeBlockHost(setting: Setting): HTMLElement {
    setting.settingEl.empty();
    setting.settingEl.addClass("synora-block-item");
    return setting.settingEl;
  }

  getControlValue(key: string): unknown {
    if (key === "syncEnabled") {
      return this.plugin.settings.syncEnabled;
    }
    if (key === "pqcEnabled") {
      return this.plugin.settings.pqcEnabled;
    }
    if (key === "excludePatterns") {
      return this.plugin.settings.syncState.excludePatterns.join(", ");
    }
    return undefined;
  }

  async setControlValue(key: string, value: unknown): Promise<void> {
    if (key === "syncEnabled") {
      await this.plugin.setSyncEnabled(Boolean(value));
      return;
    }
    if (key === "pqcEnabled") {
      this.plugin.settings.pqcEnabled = Boolean(value);
      await this.plugin.saveSettings();
      return;
    }
    if (key === "excludePatterns") {
      await this.saveExcludePatternsInput(String(value ?? ""));
    }
  }

  private async saveExcludePatternsInput(rawValue: string): Promise<void> {
    const parsed = rawValue
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    this.plugin.settings.syncState.excludePatterns =
      parsed.length > 0 ? parsed : getDefaultExcludePatterns(this.app.vault.configDir);
    await this.plugin.saveSettings();
  }

  getSettingDefinitions(): SettingDefinitionItem[] {
    this.ensureUiSubscription();
    const defaultConfigDir = this.getConfigDirPattern();

    return [
      {
        type: "group",
        id: "synora-intro",
        items: [
          {
            name: "Synora overview",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              host.createEl("p", {
                text: "Simple self-hosted sync for Obsidian across desktop, Android, and iOS.",
                cls: "synora-setting-note",
              });
              if (!this.plugin.isConnected()) {
                this.renderSetupWorkspace(host);
              } else {
                this.renderVaultSummaryCard(host);
              }
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-connected-security",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Unlock vault encryption",
            desc: "Syncing is paused until you enter the vault passphrase or approve this device.",
            visible: () => this.plugin.isConnected() && this.plugin.isE2eeLocked(),
            render: (setting) => {
              this.configureUnlockSetting(setting);
            },
          },
          {
            name: "Enable end-to-end encryption",
            desc: "Encrypt notes, attachments, and filenames before upload (set before syncing files).",
            visible: () =>
              this.plugin.isConnected() &&
              !this.plugin.settings.vaultE2ee &&
              Object.keys(this.plugin.settings.syncState.syncedFiles).length === 0,
            render: (setting) => {
              this.configureEnableE2eeSetting(setting);
            },
          },
          {
            name: "Conflict copies detected",
            desc: "Synora preserved conflicting edits instead of overwriting your notes.",
            visible: () => this.plugin.isConnected() && this.plugin.findConflictFiles().length > 0,
            render: (setting) => {
              this.configureConflictSetting(setting, this.plugin.findConflictFiles().length);
            },
          },
          {
            name: "Connection",
            desc: "Verify HTTPS reachability and confirm this device credential is active.",
            render: (setting) => {
              this.configureConnectionSetting(setting);
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-quantum-encryption",
        heading: "Encryption & Key Exchange",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Encryption overview",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.renderQuantumSafeSummary(host);
            },
          },
          {
            name: "Enable hybrid post-quantum key exchange",
            desc: "Use ML-KEM-768 (FIPS 203) + X25519 hybrid encapsulation when provisioning device keys or rotating vault keys.",
            control: {
              type: "toggle",
              key: "pqcEnabled",
            },
          },
          {
            name: "Upgrade vault to Quantum-Safe v2",
            desc: "Upgrade legacy v1 encryption to ML-KEM-768 + X25519 + Argon2id recovery while preserving access to existing encrypted notes.",
            visible: () =>
              this.plugin.isConnected() &&
              !this.plugin.isE2eeLocked() &&
              Boolean(this.plugin.settings.vaultE2ee && this.plugin.settings.vaultE2ee.version !== 2),
            render: (setting) => {
              this.configureUpgradeToPqcSetting(setting);
            },
          },
          {
            name: "Key rotation & recovery setup",
            desc: "Rotate the vault epoch key (excluding revoked devices) or update your Argon2id passphrase/recovery key.",
            visible: () =>
              this.plugin.isConnected() &&
              !this.plugin.isE2eeLocked() &&
              this.plugin.settings.vaultE2ee?.version === 2,
            render: (setting) => {
              this.configureKeyRotationSetting(setting);
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-vault-sync",
        heading: "Vault synchronization",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Automatic sync",
            desc: "Sync Markdown notes and attachments incrementally; conflicting edits are saved as separate conflict copies. Changes recover automatically when Obsidian returns online or to the foreground.",
            control: {
              type: "toggle",
              key: "syncEnabled",
            },
          },
          {
            name: "Sync now",
            desc: "Run an immediate incremental upload and download pass.",
            render: (setting) => {
              this.configureSyncNowSetting(setting);
            },
          },
          {
            name: "Excluded paths",
            desc: `Comma-separated folders or filenames excluded from sync (${defaultConfigDir} is excluded by default).`,
            control: {
              type: "text",
              key: "excludePatterns",
              placeholder: `${defaultConfigDir}, .git/, .trash/`,
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-pairing",
        heading: "Pair another device",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "QR code enrollment",
            desc: "Generates a single-use, 5-minute pairing code. Never includes permanent secrets or encryption keys.",
            render: (setting) => {
              this.configurePairingButton(setting);
            },
          },
          {
            name: "Active pairing QR code",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.pairingHostEl = host.createDiv({ cls: "synora-pairing-host" });
              if (this.activePairing) {
                this.renderActivePairingCard(this.pairingHostEl, this.activePairing);
              }
              return () => {
                this.cleanupPairingTimer?.();
                this.cleanupPairingTimer = null;
                if (this.pairingHostEl && this.pairingHostEl.parentElement === host) {
                  this.pairingHostEl = null;
                }
              };
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-ai-connections",
        heading: "AI Connections",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "AI Connections",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              renderAiConnectionsSection(this.app, this.plugin, host);
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-devices",
        heading: "Registered devices",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Devices in this vault",
            desc: "Inspect device status, approve paired devices, or revoke lost/compromised devices.",
            render: (setting) => {
              this.configureDevicesRefreshButton(setting);
            },
          },
          {
            name: "Registered device list",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.deviceListHostEl = host.createDiv({ cls: "synora-devices-host" });
              void this.loadDeviceList(this.deviceListHostEl);
              return () => {
                if (this.deviceListHostEl && this.deviceListHostEl.parentElement === host) {
                  this.deviceListHostEl = null;
                }
              };
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-audit",
        heading: "Security & audit log",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Recent vault security events",
            desc: "Shows vault creation, E2EE activation, pairing, and revocation events (no secrets or note contents).",
            render: (setting) => {
              this.configureAuditRefreshButton(setting);
            },
          },
          {
            name: "Security event list",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.auditHostEl = host.createDiv();
              void this.loadAuditLog(this.auditHostEl);
              return () => {
                if (this.auditHostEl && this.auditHostEl.parentElement === host) {
                  this.auditHostEl = null;
                }
              };
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-diagnostics",
        heading: "Sync diagnostics",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Recent sync events & queue",
            desc: "Diagnostic log of file events, queue operations, uploads, and downloads (never includes tokens or note text).",
            render: (setting) => {
              this.configureDiagnosticsButtons(setting);
            },
          },
          {
            name: "Diagnostic output",
            searchable: false,
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.diagHostEl = host.createDiv();
              this.renderDiagnostics(this.diagHostEl);
              return () => {
                if (this.diagHostEl && this.diagHostEl.parentElement === host) {
                  this.diagHostEl = null;
                }
              };
            },
          },
        ],
      },
    ];
  }

  display(): void {
    this.ensureUiSubscription();
    this.cleanupPairingTimer?.();
    this.cleanupPairingTimer = null;

    const { containerEl } = this;
    containerEl.empty();

    containerEl.createEl("p", {
      text: "Simple self-hosted sync for Obsidian across desktop, Android, and iOS.",
      cls: "synora-setting-note",
    });

    if (this.plugin.isConnected()) {
      this.renderConnectedView(containerEl);
    } else {
      this.renderSetupWorkspace(containerEl);
    }
  }

  /**
   * Self-contained setup workspace rendered inside `display()`,
   * switching between Pair and Create panels directly in DOM so Desktop, Android, and iOS WebViews never lose fields.
   */
  private renderSetupWorkspace(containerEl: HTMLElement): void {
    const modeRow = containerEl.createDiv({ cls: "synora-mode-tabs" });
    const pairTab = modeRow.createEl("button", {
      text: "Pair existing vault (QR / code)",
      cls: this.setupMode === "pair" ? "mod-cta" : "",
    });
    pairTab.type = "button";

    const createTab = modeRow.createEl("button", {
      text: "Create new vault (First device)",
      cls: this.setupMode === "create" ? "mod-cta" : "",
    });
    createTab.type = "button";

    const panelHost = containerEl.createDiv({ cls: "synora-setup-panel" });

    const renderActivePanel = () => {
      pairTab.toggleClass("mod-cta", this.setupMode === "pair");
      createTab.toggleClass("mod-cta", this.setupMode === "create");
      panelHost.empty();
      if (this.setupMode === "pair") {
        this.renderPairDeviceForm(panelHost, true);
      } else {
        this.renderCreateVaultForm(panelHost, true);
      }
    };

    pairTab.addEventListener("click", () => {
      if (this.setupMode === "pair") return;
      this.setupMode = "pair";
      renderActivePanel();
    });

    createTab.addEventListener("click", () => {
      if (this.setupMode === "create") return;
      this.setupMode = "create";
      renderActivePanel();
    });

    renderActivePanel();
  }

  private renderPairDeviceForm(containerEl: HTMLElement, includeHeading: boolean): void {
    if (includeHeading) {
      new Setting(containerEl).setName("Pair this device").setHeading();
    }

    const card = containerEl.createDiv({ cls: "synora-pair-card" });
    card.createEl("p", {
      text: "Scan the QR code from a connected device (or SSH via installer/pair.sh) or enter your pairing code below.",
      cls: "synora-pair-intro",
    });

    let serverUrl = this.plugin.settings.serverUrl;
    let pairingInput = "";
    let deviceName = this.plugin.getDefaultDeviceName();
    let passphrase = "";
    let inspectedVault: VaultInfo | null = null;
    let isSubmitting = false;

    const codeId = "synora-pair-code-input";
    const codeDescId = "synora-pair-code-desc";
    const urlId = "synora-pair-url-input";
    const urlDescId = "synora-pair-url-desc";
    const deviceId = "synora-pair-device-input";
    const deviceDescId = "synora-pair-device-desc";
    const passphraseId = "synora-pair-passphrase-input";

    // 1. Pairing code / URI + Scan QR code
    const codeGroup = card.createDiv({ cls: "synora-field-group" });
    const codeLabel = codeGroup.createEl("label", {
      text: "Pairing code or link",
      cls: "synora-field-label",
    });
    codeLabel.setAttr("for", codeId);
    const codeDesc = codeGroup.createDiv({ cls: "synora-field-desc" });
    codeDesc.id = codeDescId;
    codeDesc.setText("Enter a 12-character code (XXXX-XXXX-XXXX) or paste an obsidian://synora-pair link.");

    const codeRow = codeGroup.createDiv({ cls: "synora-code-row" });
    const codeInputWrap = codeRow.createDiv({ cls: "synora-input-wrap synora-input-wrap--grow" });
    const codeField = new TextComponent(codeInputWrap);
    codeField.inputEl.id = codeId;
    codeField.inputEl.addClass("synora-input", "synora-input--code");
    codeField.inputEl.autocomplete = "off";
    codeField.inputEl.spellcheck = false;
    codeField.inputEl.setAttr("aria-describedby", codeDescId);
    codeField.setPlaceholder("XXXX-XXXX-XXXX");

    const scanBtnWrap = codeRow.createDiv({ cls: "synora-scan-btn-wrap" });
    const scanButton = new ButtonComponent(scanBtnWrap)
      .setButtonText("Scan QR code")
      .setTooltip("Scan a QR code with your camera or choose a QR image");
    scanButton.buttonEl.type = "button";
    scanButton.buttonEl.addClass("synora-pair-btn");

    const codeHintEl = codeGroup.createDiv({ cls: "synora-field-hint" });
    codeHintEl.setAttr("aria-live", "polite");
    codeHintEl.hidden = true;

    card.createDiv({ cls: "synora-pair-divider" }).setAttr("role", "separator");

    // 2. Server URL
    const urlGroup = card.createDiv({ cls: "synora-field-group" });
    const urlLabel = urlGroup.createEl("label", {
      text: "Server URL",
      cls: "synora-field-label",
    });
    urlLabel.setAttr("for", urlId);
    const urlDesc = urlGroup.createDiv({ cls: "synora-field-desc" });
    urlDesc.id = urlDescId;
    urlDesc.setText("HTTPS address of your Synora server (auto-filled when scanning a QR code).");

    const urlInputWrap = urlGroup.createDiv({ cls: "synora-input-wrap" });
    const urlField = new TextComponent(urlInputWrap);
    urlField.inputEl.id = urlId;
    urlField.inputEl.type = "url";
    urlField.inputEl.inputMode = "url";
    urlField.inputEl.setAttr("autocomplete", "url");
    urlField.inputEl.spellcheck = false;
    urlField.inputEl.addClass("synora-input");
    urlField.inputEl.setAttr("aria-describedby", urlDescId);
    urlField.setPlaceholder("https://sync.example.com").setValue(serverUrl);

    // 3. Device name
    const deviceGroup = card.createDiv({ cls: "synora-field-group" });
    const deviceLabel = deviceGroup.createEl("label", {
      text: "Device name",
      cls: "synora-field-label",
    });
    deviceLabel.setAttr("for", deviceId);
    const deviceDesc = deviceGroup.createDiv({ cls: "synora-field-desc" });
    deviceDesc.id = deviceDescId;
    deviceDesc.setText("Helps identify this device in Registered devices.");

    const deviceInputWrap = deviceGroup.createDiv({ cls: "synora-input-wrap" });
    const deviceField = new TextComponent(deviceInputWrap);
    deviceField.inputEl.id = deviceId;
    deviceField.inputEl.addClass("synora-input");
    deviceField.inputEl.setAttr("aria-describedby", deviceDescId);
    deviceField.setPlaceholder("My device").setValue(deviceName);

    // 4. Inline Encryption Unlock section (shown when server confirms vault E2EE is enabled)
    const e2eePanel = card.createDiv({ cls: "synora-e2ee-unlock-panel" });
    e2eePanel.hidden = true;

    const e2eeBadge = e2eePanel.createDiv({ cls: "synora-e2ee-badge" });
    const e2eeDesc = e2eePanel.createEl("p", { cls: "synora-field-desc" });

    const passLabel = e2eePanel.createEl("label", {
      text: "Vault encryption passphrase",
      cls: "synora-field-label",
    });
    passLabel.setAttr("for", passphraseId);

    const errorBanner = card.createDiv({ cls: "synora-inline-error" });
    errorBanner.setAttr("role", "alert");
    errorBanner.hidden = true;

    const clearInlineError = () => {
      if (!errorBanner.hidden) {
        errorBanner.hidden = true;
        errorBanner.setText("");
      }
      codeField.inputEl.removeClass("synora-input--invalid");
      urlField.inputEl.removeClass("synora-input--invalid");
      deviceField.inputEl.removeClass("synora-input--invalid");
      passControl.inputEl.removeClass("synora-input--invalid");
    };

    const passControl = createPasswordInputWithToggle(e2eePanel, {
      id: passphraseId,
      placeholder: "Enter vault passphrase or SYNR-... recovery key",
      onChange: (value) => {
        clearInlineError();
        passphrase = value;
      },
      onSubmit: () => {
        void submitPairing(false);
      },
    });

    const trustedApproveBtnWrap = e2eePanel.createDiv({ cls: "synora-e2ee-alt-actions" });
    const trustedApproveBtn = new ButtonComponent(trustedApproveBtnWrap)
      .setButtonText("Approve via trusted device instead")
      .onClick(() => {
        void submitPairing(true);
      });
    trustedApproveBtn.buttonEl.type = "button";

    const showE2eePanelForVault = (vault: VaultInfo) => {
      inspectedVault = vault;
      const isV2 = vault.e2ee?.version === 2;
      e2eeBadge.setText(
        isV2
          ? `End-to-end encryption enabled · Vault "${vault.name}" (Quantum-Safe v2)`
          : `End-to-end encryption enabled · Vault "${vault.name}" (v1)`,
      );
      e2eeDesc.setText(
        "This vault is encrypted. Enter the exact same vault passphrase (or SYNR-... recovery key) used on your first device. Your passphrase is validated locally and never sent to the server.",
      );
      trustedApproveBtnWrap.hidden = !isV2;
      e2eePanel.hidden = false;
    };

    const resetInspectedVault = () => {
      inspectedVault = null;
      passphrase = "";
      passControl.inputEl.value = "";
      e2eePanel.hidden = true;
    };

    const handlePairingPayloadChange = (raw: string, fromQrScan = false) => {
      clearInlineError();
      const prevCode = parsePairingInput(pairingInput)?.pairingCode ?? "";
      const res = applyPairingInputUpdate(
        { pairingInput, serverUrl, deviceName },
        raw,
      );
      pairingInput = res.nextState.pairingInput;
      serverUrl = res.nextState.serverUrl;
      const nextCode = parsePairingInput(pairingInput)?.pairingCode ?? "";
      if (nextCode !== prevCode) {
        resetInspectedVault();
      }

      if (fromQrScan) {
        codeField.setValue(pairingInput);
      }
      if (res.autoFilledServerUrl) {
        urlField.setValue(serverUrl);
        const vaultMsg = res.detectedVaultName
          ? `Detected server URL for vault "${res.detectedVaultName}".`
          : "Detected server URL from pairing link.";
        codeHintEl.setText(vaultMsg);
        codeHintEl.removeClass("synora-text-error");
        codeHintEl.hidden = false;
      } else if (!pairingInput) {
        codeHintEl.hidden = true;
        codeHintEl.setText("");
      }

      if (res.isExpired) {
        codeHintEl.setText("This QR code has expired. Regenerate a new QR code on your other device.");
        codeHintEl.addClass("synora-text-error");
        codeHintEl.hidden = false;
      }

      if (fromQrScan && !res.isExpired) {
        new Notice("Pairing QR code scanned. Checking vault encryption...");
        void preflightVaultInspection();
      }
    };

    const preflightVaultInspection = async () => {
      const check = validatePairingSubmission({ pairingInput, serverUrl, deviceName });
      if (!check.ok) return;
      try {
        const res = await this.plugin.inspectPairingSession(check.serverUrl, check.pairingCode);
        if (res.vault.e2ee?.enabled) {
          showE2eePanelForVault(res.vault);
          passControl.inputEl.focus();
        } else {
          resetInspectedVault();
        }
      } catch (error) {
        const msg = error instanceof Error ? error.message : "Could not validate pairing code.";
        errorBanner.setText(msg);
        errorBanner.hidden = false;
      }
    };

    codeField.onChange((value) => {
      handlePairingPayloadChange(value, false);
    });

    codeField.inputEl.addEventListener("blur", () => {
      const parsed = parsePairingInput(pairingInput);
      if (parsed && !pairingInput.toLowerCase().startsWith("obsidian://") && !pairingInput.startsWith("{")) {
        pairingInput = parsed.pairingCode;
        codeField.setValue(parsed.pairingCode);
      }
    });

    urlField.onChange((value) => {
      clearInlineError();
      serverUrl = value.trim();
      resetInspectedVault();
    });

    deviceField.onChange((value) => {
      clearInlineError();
      deviceName = value.trim();
    });

    scanButton.onClick(() => {
      if (isSubmitting) return;
      new QrScanModal(this.app, (rawPayload) => {
        handlePairingPayloadChange(rawPayload, true);
      }).open();
    });

    card.createDiv({ cls: "synora-pair-divider" }).setAttr("role", "separator");

    // 5. Primary Action Row
    const actionsRow = card.createDiv({ cls: "synora-pair-actions" });
    const footerNote = actionsRow.createSpan({ cls: "synora-pair-footer-note" });
    footerNote.setText("First device? Switch to Create new vault above.");

    const pairButton = new ButtonComponent(actionsRow)
      .setButtonText("Pair device")
      .setCta();
    pairButton.buttonEl.type = "button";
    pairButton.buttonEl.addClass("synora-pair-btn", "synora-pair-btn--primary");

    const setBusy = (busy: boolean) => {
      isSubmitting = busy;
      card.setAttr("aria-busy", busy ? "true" : "false");
      pairButton.setButtonText(busy ? "Pairing..." : inspectedVault?.e2ee?.enabled ? "Verify & pair device" : "Pair device");
      pairButton.setDisabled(busy);
      scanButton.setDisabled(busy);
      codeField.setDisabled(busy);
      urlField.setDisabled(busy);
      deviceField.setDisabled(busy);
      passControl.setDisabled(busy);
      trustedApproveBtn.setDisabled(busy);
    };

    const submitPairing = async (allowTrustedApprovalPending = false) => {
      if (isSubmitting) return;
      clearInlineError();

      const result = validatePairingSubmission({
        pairingInput,
        serverUrl,
        deviceName,
      });

      if (!result.ok) {
        errorBanner.setText(result.error);
        errorBanner.hidden = false;
        new Notice(result.error);
        if (result.field === "pairingInput") {
          codeField.inputEl.addClass("synora-input--invalid");
          codeField.inputEl.focus();
        } else if (result.field === "serverUrl") {
          urlField.inputEl.addClass("synora-input--invalid");
          urlField.inputEl.focus();
        } else {
          deviceField.inputEl.addClass("synora-input--invalid");
          deviceField.inputEl.focus();
        }
        return;
      }

      if (inspectedVault?.e2ee?.enabled && !allowTrustedApprovalPending) {
        const passCheck = validatePassphraseInput(passphrase);
        if (!passCheck.ok) {
          errorBanner.setText(passCheck.error);
          errorBanner.hidden = false;
          passControl.inputEl.addClass("synora-input--invalid");
          passControl.inputEl.focus();
          return;
        }
      }

      setBusy(true);
      try {
        const outcome = await this.plugin.completePairingFlow({
          serverUrl: result.serverUrl,
          pairingCode: result.pairingCode,
          deviceName: result.deviceName,
          passphrase: allowTrustedApprovalPending ? undefined : passphrase || undefined,
          allowTrustedApprovalPending,
        });

        if (outcome.status === "needs_passphrase") {
          showE2eePanelForVault(outcome.vault);
          pairButton.setButtonText("Verify & pair device");
          new Notice(`Vault "${outcome.vault.name}" uses E2EE. Enter the vault passphrase below.`);
          passControl.inputEl.focus();
          return;
        }

        if (outcome.status === "invalid_passphrase") {
          showE2eePanelForVault(outcome.vault);
          errorBanner.setText(outcome.error);
          errorBanner.hidden = false;
          passControl.inputEl.addClass("synora-input--invalid");
          passControl.inputEl.focus();
          return;
        }

        if (outcome.status === "failed") {
          errorBanner.setText(outcome.error);
          errorBanner.hidden = false;
          return;
        }

        if (outcome.status === "pending_approval") {
          this.rerender();
          new PqcDeviceUnlockModal(this.app, this.plugin, () => this.rerender()).open();
          return;
        }

        if (outcome.status === "connected") {
          passphrase = "";
          this.rerender();
        }
      } finally {
        setBusy(false);
        if (inspectedVault?.e2ee?.enabled) {
          pairButton.setButtonText("Verify & pair device");
        }
      }
    };

    pairButton.onClick(() => {
      void submitPairing(false);
    });

    for (const inputEl of [codeField.inputEl, urlField.inputEl, deviceField.inputEl]) {
      inputEl.addEventListener("keydown", (event: KeyboardEvent) => {
        if (event.key === "Enter") {
          event.preventDefault();
          void submitPairing(false);
        }
      });
    }
  }

  private renderCreateVaultForm(containerEl: HTMLElement, includeHeading: boolean): void {
    if (includeHeading) {
      new Setting(containerEl).setName("Create a new vault connection").setHeading();
    }

    const card = containerEl.createDiv({ cls: "synora-pair-card" });
    card.createEl("p", {
      text: "Use the URL and one-time connection key printed by the Synora VPS installer. The setup key is used once to register this vault and is never saved.",
      cls: "synora-pair-intro",
    });

    let serverUrl = this.plugin.settings.serverUrl;
    let setupKey = "";
    let vaultName = this.app.vault.getName() || "My Vault";
    let deviceName = this.plugin.getDefaultDeviceName();
    let enableEncryption = true;
    let pqcEnabled = this.plugin.settings.pqcEnabled;
    let passphrase = "";

    const urlGroup = card.createDiv({ cls: "synora-field-group" });
    urlGroup.createEl("label", { text: "Server URL", cls: "synora-field-label" }).setAttr("for", "synora-create-url");
    urlGroup.createDiv({ text: "Your HTTPS address, for example https://sync.example.com", cls: "synora-field-desc" });
    const urlField = new TextComponent(urlGroup.createDiv({ cls: "synora-input-wrap" }));
    urlField.inputEl.id = "synora-create-url";
    urlField.inputEl.type = "url";
    urlField.inputEl.addClass("synora-input");
    urlField.setPlaceholder("https://sync.example.com").setValue(serverUrl).onChange((value) => {
      serverUrl = value.trim();
    });

    const keyGroup = card.createDiv({ cls: "synora-field-group" });
    keyGroup.createEl("label", { text: "Server setup key", cls: "synora-field-label" }).setAttr("for", "synora-create-setupkey");
    keyGroup.createDiv({ text: "Printed once by installer/install.sh. Not stored after setup.", cls: "synora-field-desc" });
    createPasswordInputWithToggle(keyGroup, {
      id: "synora-create-setupkey",
      placeholder: "Paste your setup key",
      onChange: (value) => {
        setupKey = value.trim();
      },
    });

    const vaultGroup = card.createDiv({ cls: "synora-field-group" });
    vaultGroup.createEl("label", { text: "Vault name", cls: "synora-field-label" }).setAttr("for", "synora-create-vaultname");
    const vaultField = new TextComponent(vaultGroup.createDiv({ cls: "synora-input-wrap" }));
    vaultField.inputEl.id = "synora-create-vaultname";
    vaultField.inputEl.addClass("synora-input");
    vaultField.setValue(vaultName).onChange((value) => {
      vaultName = value.trim();
    });

    const devGroup = card.createDiv({ cls: "synora-field-group" });
    devGroup.createEl("label", { text: "This device name", cls: "synora-field-label" }).setAttr("for", "synora-create-devicename");
    const devField = new TextComponent(devGroup.createDiv({ cls: "synora-input-wrap" }));
    devField.inputEl.id = "synora-create-devicename";
    devField.inputEl.addClass("synora-input");
    devField.setValue(deviceName).onChange((value) => {
      deviceName = value.trim();
    });

    const e2eeOptionsHost = card.createDiv({ cls: "synora-e2ee-create-options" });

    const e2eeRow = e2eeOptionsHost.createDiv({ cls: "synora-toggle-row" });
    const e2eeInfo = e2eeRow.createDiv({ cls: "synora-toggle-info" });
    e2eeInfo.createDiv({
      text: "Enable end-to-end encryption (recommended)",
      cls: "synora-field-label",
    });
    e2eeInfo.createDiv({
      text: "Encrypt notes, attachments, and filenames locally with AES-256-GCM before upload.",
      cls: "synora-field-desc",
    });
    const e2eeToggle = new ToggleComponent(e2eeRow.createDiv({ cls: "synora-toggle-control" }));
    e2eeToggle.setValue(enableEncryption).onChange((v) => {
      enableEncryption = v;
      passGroup.hidden = !v;
    });

    const pqcRow = e2eeOptionsHost.createDiv({ cls: "synora-toggle-row" });
    const pqcInfo = pqcRow.createDiv({ cls: "synora-toggle-info" });
    pqcInfo.createDiv({
      text: "Enable hybrid post-quantum key exchange",
      cls: "synora-field-label",
    });
    pqcInfo.createDiv({
      text: "Use ML-KEM-768 (FIPS 203) + X25519 hybrid key establishment across your devices.",
      cls: "synora-field-desc",
    });
    const pqcToggle = new ToggleComponent(pqcRow.createDiv({ cls: "synora-toggle-control" }));
    pqcToggle.setValue(pqcEnabled).onChange((v) => {
      pqcEnabled = v;
    });

    const passGroup = card.createDiv({ cls: "synora-field-group" });
    passGroup.hidden = !enableEncryption;
    passGroup.createEl("label", { text: "Vault encryption passphrase", cls: "synora-field-label" }).setAttr("for", "synora-create-passphrase");
    passGroup.createDiv({
      text: "Enter a strong passphrase (8+ chars) to unlock additional devices, or leave blank to auto-generate a 140-bit SYNR-... recovery key. Derived locally via Argon2id.",
      cls: "synora-field-desc",
    });
    createPasswordInputWithToggle(passGroup, {
      id: "synora-create-passphrase",
      placeholder: "8+ characters (or leave blank to auto-generate key)",
      onChange: (value) => {
        passphrase = value;
      },
    });

    const actionsRow = card.createDiv({ cls: "synora-pair-actions" });
    actionsRow.createSpan({
      text: "Already created a vault? Switch to Pair existing vault above.",
      cls: "synora-pair-footer-note",
    });
    const createBtn = new ButtonComponent(actionsRow)
      .setButtonText("Create vault & connect")
      .setCta();
    createBtn.buttonEl.type = "button";
    createBtn.buttonEl.addClass("synora-pair-btn", "synora-pair-btn--primary");
    createBtn.onClick(async () => {
      const urlCheck = normalizeAndValidateServerUrl(serverUrl);
      if (!urlCheck.ok) {
        new Notice(urlCheck.error);
        return;
      }
      if (!setupKey) {
        new Notice("Enter your Synora server setup key.");
        return;
      }
      if (!vaultName || !deviceName) {
        new Notice("Vault name and device name are required.");
        return;
      }
      if (enableEncryption && passphrase && passphrase.length < 8) {
        new Notice("Vault encryption passphrase must be at least 8 characters.");
        return;
      }

      createBtn.setButtonText("Creating...");
      createBtn.setDisabled(true);
      try {
        const ok = await this.plugin.createVaultConnection({
          serverUrl: urlCheck.url,
          setupKey,
          vaultName,
          deviceName,
          enableEncryption,
          pqcEnabled,
          passphrase: passphrase || undefined,
        });
        if (ok) {
          setupKey = "";
          passphrase = "";
          this.rerender();
        }
      } finally {
        createBtn.setButtonText("Create vault & connect");
        createBtn.setDisabled(false);
      }
    });
  }

  private renderVaultSummaryCard(containerEl: HTMLElement): void {
    const summary = containerEl.createDiv({ cls: "synora-summary-card" });
    const header = summary.createDiv({ cls: "synora-summary-header" });
    header.createDiv({
      text: `Vault: ${this.plugin.settings.vaultName}`,
      cls: "synora-summary-title",
    });

    const phaseLabel = this.plugin.getSyncPhaseLabel();
    const badgeCls = this.plugin.isE2eeLocked()
      ? "synora-badge synora-badge--warning"
      : this.plugin.settings.syncState.lastSyncError
        ? "synora-badge synora-badge--error"
        : "synora-badge synora-badge--success";
    header.createSpan({ text: phaseLabel, cls: badgeCls });

    summary.createDiv({
      text: `Server: ${this.plugin.settings.serverUrl}`,
      cls: "synora-setting-note",
    });
    summary.createDiv({
      text: `This device: ${this.plugin.settings.deviceName}`,
      cls: "synora-setting-note",
    });

    const e2ee = this.plugin.settings.vaultE2ee;
    const e2eeStatus = !e2ee
      ? "Off"
      : this.plugin.isE2eeLocked()
        ? e2ee.version === 2
          ? "Locked (passphrase or approval required)"
          : "Locked (enter passphrase)"
        : e2ee.version === 2
          ? e2ee.pqcEnabled
            ? `Active · ML-KEM-768 + X25519 Hybrid (Epoch ${e2ee.epoch})`
            : `Active · AES-256-GCM + X25519 (Epoch ${e2ee.epoch})`
          : "Active · Legacy v1 (PBKDF2 + AES-256-GCM)";
    summary.createDiv({
      text: `Encryption status: ${e2eeStatus}`,
      cls: this.plugin.isE2eeLocked() ? "synora-text-warning" : "synora-setting-note",
    });

    const trackedCount = Object.keys(this.plugin.settings.syncState.syncedFiles).length;
    const queuedCount = this.plugin.settings.syncState.pendingQueue.length;
    const lastSyncText = this.plugin.settings.syncState.lastSyncAt
      ? new Date(this.plugin.settings.syncState.lastSyncAt).toLocaleString()
      : "Never";

    if (this.plugin.settings.syncState.lastSyncError) {
      summary.createDiv({
        text: `Last error: ${this.plugin.settings.syncState.lastSyncError}`,
        cls: "synora-text-error",
      });
    }

    summary.createDiv({
      text: `Tracked files: ${trackedCount} · Queued offline changes: ${queuedCount} · Last synced: ${lastSyncText}`,
      cls: "synora-setting-note",
    });
  }

  private configureUnlockSetting(setting: Setting): void {
    setting.addButton((button) =>
      button
        .setButtonText(
          this.plugin.settings.vaultE2ee?.version === 2 ? "Unlock / verify device" : "Enter passphrase",
        )
        .setCta()
        .onClick(() => {
          if (this.plugin.settings.vaultE2ee?.version === 2) {
            new PqcDeviceUnlockModal(this.app, this.plugin, () => this.rerender()).open();
          } else {
            new PassphraseUnlockModal(this.app, this.plugin, () => this.rerender()).open();
          }
        }),
    );
  }

  private configureEnableE2eeSetting(setting: Setting): void {
    let newPassphrase = "";
    setting
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Passphrase (8+ chars) or blank").onChange((value) => {
          newPassphrase = value;
        });
      })
      .addButton((button) =>
        button
          .setButtonText("Enable E2EE")
          .setCta()
          .onClick(async () => {
            if (newPassphrase && newPassphrase.length < 8) {
              new Notice("Vault passphrase must be at least 8 characters (or leave blank to auto-generate).");
              return;
            }
            button.setDisabled(true);
            try {
              const recoveryKey = await this.plugin.enableE2eeOnVault(
                newPassphrase || undefined,
                this.plugin.settings.pqcEnabled,
              );
              if (recoveryKey) {
                const hadCustom = Boolean(newPassphrase);
                newPassphrase = "";
                this.rerender();
                if (!hadCustom) {
                  new RecoveryKeyDisplayModal(
                    this.app,
                    "Save your vault recovery key",
                    recoveryKey,
                  ).open();
                }
              }
            } finally {
              button.setDisabled(false);
            }
          }),
      );
  }

  private renderQuantumSafeSummary(containerEl: HTMLElement): void {
    containerEl.createEl("p", {
      text: "Client-side zero-knowledge encryption protects note contents, attachments, and filenames before upload.",
      cls: "synora-setting-note",
    });

    const card = containerEl.createDiv({ cls: "synora-summary-card" });
    const e2ee = this.plugin.settings.vaultE2ee;
    const fp = this.plugin.settings.deviceKeyPair?.publicKeys.fingerprint;

    let statusLine = "Disabled (plaintext sync over HTTPS)";
    let algLine = "None (transport TLS only)";

    if (e2ee?.enabled) {
      if (e2ee.version === 2) {
        statusLine = this.plugin.isE2eeLocked()
          ? `Locked — passphrase or trusted approval required (Epoch ${e2ee.epoch})`
          : `Active — Encrypted locally before upload (Epoch ${e2ee.epoch})`;
        algLine = e2ee.pqcEnabled
          ? "ML-KEM-768 (FIPS 203) · X25519 · AES-256-GCM (SYN2) · HKDF-SHA256 · Argon2id"
          : "X25519 · AES-256-GCM (SYN2) · HKDF-SHA256 · Argon2id";
      } else {
        statusLine = this.plugin.isE2eeLocked()
          ? "Legacy v1 (Locked)"
          : "Legacy v1 Active (Upgrade to v2 available)";
        algLine = "PBKDF2-SHA256 · HKDF-SHA256 · AES-256-GCM (SYN1) · HMAC-SHA256";
      }
    }

    card.createDiv({ text: `Status: ${statusLine}`, cls: "synora-summary-title" });
    card.createDiv({ text: `Algorithms: ${algLine}`, cls: "synora-setting-note" });
    if (fp) {
      card.createDiv({
        text: `This device verification code: ${formatFingerprintCode(fp)}`,
        cls: "synora-setting-note",
      });
    }
    if (e2ee?.version === 2 && e2ee.recoveryWrap?.hint) {
      card.createDiv({
        text: `Recovery status: Configured (${e2ee.recoveryWrap.hint})`,
        cls: "synora-setting-note",
      });
    }
    card.createDiv({
      text: "Security notice: Private keys and passphrases never leave your device. The server still sees operational metadata (vault/device IDs, timestamps, ciphertext sizes, and HMAC-blinded path hashes).",
      cls: "synora-setting-note",
    });
  }

  private configureUpgradeToPqcSetting(setting: Setting): void {
    let recoveryPass = "";
    setting
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Optional passphrase (8+ chars)").onChange((v) => {
          recoveryPass = v;
        });
      })
      .addButton((btn) =>
        btn
          .setButtonText("Upgrade to v2")
          .setCta()
          .onClick(async () => {
            if (recoveryPass && recoveryPass.length < 8) {
              new Notice("Passphrase must be at least 8 characters (or leave blank).");
              return;
            }
            btn.setDisabled(true);
            try {
              const generated = await this.plugin.upgradeVaultToQuantumSafe(
                recoveryPass || undefined,
                this.plugin.settings.pqcEnabled,
              );
              if (generated) {
                const hadCustom = Boolean(recoveryPass);
                recoveryPass = "";
                this.rerender();
                if (!hadCustom) {
                  new RecoveryKeyDisplayModal(
                    this.app,
                    "Upgraded to v2 — save your recovery key",
                    generated,
                  ).open();
                }
              }
            } finally {
              btn.setDisabled(false);
            }
          }),
      );
  }

  private configureKeyRotationSetting(setting: Setting): void {
    setting.addButton((btn) =>
      btn
        .setButtonText("Rotate keys / recovery")
        .setCta()
        .onClick(() => {
          new RotateVaultKeysModal(this.app, this.plugin, () => this.rerender()).open();
        }),
    );
  }

  private configureConflictSetting(setting: Setting, conflictCount: number): void {
    setting
      .setName(`Conflict copies detected (${conflictCount})`)
      .addButton((button) =>
        button
          .setButtonText("Review conflicts")
          .setWarning()
          .onClick(() => {
            new ConflictRecoveryModal(this.app, this.plugin).open();
          }),
      );
  }

  private configureConnectionSetting(setting: Setting): void {
    setting
      .addButton((button) =>
        button.setButtonText("Test connection").onClick(async () => {
          button.setButtonText("Testing...");
          button.setDisabled(true);
          try {
            await this.plugin.testConnection(true);
          } finally {
            button.setButtonText("Test connection");
            button.setDisabled(false);
          }
        }),
      )
      .addButton((button) =>
        button
          .setButtonText("Disconnect")
          .setWarning()
          .onClick(() => {
            new ConfirmActionModal(this.app, {
              title: "Disconnect this device?",
              message:
                "This clears Synora's saved credential, encryption key, and sync metadata from this device. Your local Obsidian notes are untouched.",
              confirmText: "Disconnect",
              isDanger: true,
              onConfirm: async () => {
                this.activePairing = null;
                await this.plugin.clearConnection();
                this.rerender();
              },
            }).open();
          }),
      );
  }

  private configureSyncNowSetting(setting: Setting): void {
    setting.addButton((button) =>
      button
        .setButtonText("Sync now")
        .setCta()
        .onClick(async () => {
          button.setButtonText("Syncing...");
          button.setDisabled(true);
          try {
            await this.plugin.syncNow(true);
            this.rerender();
          } finally {
            button.setButtonText("Sync now");
            button.setDisabled(false);
          }
        }),
    );
  }

  private renderActivePairingCard(host: HTMLElement, pairing: PairingStartResponse): void {
    this.cleanupPairingTimer?.();
    this.cleanupPairingTimer = renderPairingCard(host, {
      serverUrl: this.plugin.settings.serverUrl,
      pairing,
      deviceName: this.plugin.settings.deviceName || this.plugin.getDefaultDeviceName(),
      onRegenerate: async () => {
        const next = await this.plugin.startPairingSession();
        this.activePairing = next;
        return next;
      },
    });
  }

  private configurePairingButton(setting: Setting): void {
    setting.addButton((button) => {
      button.buttonEl.type = "button";
      button
        .setButtonText(this.activePairing ? "Regenerate QR code" : "Generate QR code")
        .setCta()
        .onClick(async () => {
          button.setButtonText("Generating...");
          button.setDisabled(true);
          if (this.pairingHostEl) {
            this.pairingHostEl.empty();
            this.pairingHostEl.createEl("p", {
              text: "Generating short-lived 5-minute pairing QR code...",
              cls: "synora-setting-note",
            });
          }
          try {
            const pairing = await this.plugin.startPairingSession();
            this.activePairing = pairing;
            if (this.pairingHostEl) {
              this.renderActivePairingCard(this.pairingHostEl, pairing);
            }
            new Notice("Generated a 5-minute pairing QR code.");
          } catch (error) {
            const message = error instanceof Error ? error.message : "Could not generate pairing code.";
            if (this.pairingHostEl) {
              this.pairingHostEl.empty();
              this.pairingHostEl.createEl("p", { text: message, cls: "synora-inline-error" });
            }
            new Notice(message);
          } finally {
            button.setButtonText(this.activePairing ? "Regenerate QR code" : "Generate QR code");
            button.setDisabled(false);
          }
        });
    });
  }

  private configurePairingSection(
    setting: Setting,
    containerEl: HTMLElement,
  ): () => void {
    this.pairingHostEl = containerEl.createDiv({ cls: "synora-pairing-host" });
    this.configurePairingButton(setting);

    if (this.activePairing) {
      this.renderActivePairingCard(this.pairingHostEl, this.activePairing);
    }

    return () => {
      this.cleanupPairingTimer?.();
      this.cleanupPairingTimer = null;
    };
  }

  private configureDevicesRefreshButton(setting: Setting): void {
    setting.addButton((button) => {
      button.buttonEl.type = "button";
      button.setButtonText("Refresh").onClick(async () => {
        if (!this.deviceListHostEl) return;
        button.setDisabled(true);
        button.setButtonText("Refreshing...");
        try {
          await this.loadDeviceList(this.deviceListHostEl);
        } finally {
          button.setDisabled(false);
          button.setButtonText("Refresh");
        }
      });
    });
  }

  private configureDevicesSection(
    setting: Setting,
    containerEl: HTMLElement,
  ): void {
    this.deviceListHostEl = containerEl.createDiv({ cls: "synora-devices-host" });
    this.configureDevicesRefreshButton(setting);
    void this.loadDeviceList(this.deviceListHostEl);
  }

  private configureAuditRefreshButton(setting: Setting): void {
    setting.addButton((button) => {
      button.buttonEl.type = "button";
      button.setButtonText("Refresh").onClick(async () => {
        if (this.auditHostEl) {
          await this.loadAuditLog(this.auditHostEl);
        }
      });
    });
  }

  private configureAuditSection(
    setting: Setting,
    containerEl: HTMLElement,
  ): void {
    this.auditHostEl = containerEl.createDiv();
    this.configureAuditRefreshButton(setting);
    void this.loadAuditLog(this.auditHostEl);
  }

  private configureDiagnosticsButtons(setting: Setting): void {
    setting
      .addButton((button) =>
        button.setButtonText("Copy logs").onClick(async () => {
          try {
            await navigator.clipboard.writeText(this.plugin.diagnostics.formatText() || "No diagnostic events yet.");
            new Notice("Diagnostic logs copied.");
          } catch {
            new Notice("Could not copy diagnostic logs.");
          }
        }),
      )
      .addButton((button) =>
        button.setButtonText("Refresh").onClick(() => {
          if (this.diagHostEl) {
            this.renderDiagnostics(this.diagHostEl);
          }
        }),
      );
  }

  private configureDiagnosticsSection(
    setting: Setting,
    containerEl: HTMLElement,
  ): void {
    this.diagHostEl = containerEl.createDiv();
    this.configureDiagnosticsButtons(setting);
    this.renderDiagnostics(this.diagHostEl);
  }

  private renderConnectedView(containerEl: HTMLElement): void {
    this.renderVaultSummaryCard(containerEl);

    const trackedCount = Object.keys(this.plugin.settings.syncState.syncedFiles).length;
    if (this.plugin.isE2eeLocked()) {
      const unlockSetting = new Setting(containerEl)
        .setName("Unlock vault encryption")
        .setDesc("Syncing is paused until you enter the vault passphrase on this device.");
      this.configureUnlockSetting(unlockSetting);
    } else if (!this.plugin.settings.vaultE2ee && trackedCount === 0) {
      const enableSetting = new Setting(containerEl)
        .setName("Enable end-to-end encryption")
        .setDesc("Encrypt notes, attachments, and filenames before upload (set before syncing files).");
      this.configureEnableE2eeSetting(enableSetting);
    }

    const conflicts = this.plugin.findConflictFiles();
    if (conflicts.length > 0) {
      const conflictSetting = new Setting(containerEl)
        .setDesc("Synora preserved conflicting edits instead of overwriting your notes.");
      this.configureConflictSetting(conflictSetting, conflicts.length);
    }

    const connectionSetting = new Setting(containerEl)
      .setName("Connection")
      .setDesc("Verify HTTPS reachability and confirm this device credential is active.");
    this.configureConnectionSetting(connectionSetting);

    new Setting(containerEl).setName("Encryption & Key Exchange").setHeading();
    this.renderQuantumSafeSummary(containerEl);

    new Setting(containerEl)
      .setName("Enable hybrid post-quantum key exchange")
      .setDesc("Use ML-KEM-768 (FIPS 203) + X25519 hybrid encapsulation when provisioning device keys or rotating vault keys.")
      .addToggle((toggle) =>
        toggle.setValue(this.plugin.settings.pqcEnabled).onChange(async (value) => {
          this.plugin.settings.pqcEnabled = value;
          await this.plugin.saveSettings();
        }),
      );

    if (!this.plugin.isE2eeLocked() && this.plugin.settings.vaultE2ee && this.plugin.settings.vaultE2ee.version !== 2) {
      const upgradeSetting = new Setting(containerEl)
        .setName("Upgrade vault to Quantum-Safe v2")
        .setDesc("Upgrade legacy v1 encryption to ML-KEM-768 + X25519 + Argon2id recovery while keeping existing files readable.");
      this.configureUpgradeToPqcSetting(upgradeSetting);
    }

    if (!this.plugin.isE2eeLocked() && this.plugin.settings.vaultE2ee?.version === 2) {
      const rotateSetting = new Setting(containerEl)
        .setName("Key rotation & recovery setup")
        .setDesc("Rotate the vault epoch key (excluding revoked devices) or update your Argon2id passphrase/recovery key.");
      this.configureKeyRotationSetting(rotateSetting);
    }

    new Setting(containerEl).setName("Vault synchronization").setHeading();
    containerEl.createEl("p", {
      text: "Changes sync automatically while Obsidian is open and recover when returning online or to the foreground. Mobile operating systems suspend background execution, so uninterrupted background syncing is not guaranteed.",
      cls: "synora-setting-note",
    });

    const autoSyncSetting = new Setting(containerEl)
      .setName("Automatic sync")
      .setDesc("Sync Markdown notes and attachments incrementally; conflicting edits are saved as separate conflict copies.")
      .addToggle((toggle) =>
        toggle.setValue(this.plugin.settings.syncEnabled).onChange(async (value) => {
          await this.plugin.setSyncEnabled(value);
          this.rerender();
        }),
      );
    this.configureSyncNowSetting(autoSyncSetting);

    new Setting(containerEl)
      .setName("Excluded paths")
      .setDesc(
        `Comma-separated folders or filenames excluded from sync (${this.getConfigDirPattern()} is excluded by default).`,
      )
      .addText((text) =>
        text
          .setValue(this.plugin.settings.syncState.excludePatterns.join(", "))
          .onChange(async (value) => {
            await this.saveExcludePatternsInput(value);
          }),
      );

    new Setting(containerEl).setName("Pair another device").setHeading();
    const pairingSetting = new Setting(containerEl)
      .setName("QR code enrollment")
      .setDesc("Generates a single-use, 5-minute pairing code. Never includes permanent secrets or encryption keys.");
    this.configurePairingSection(pairingSetting, containerEl);

    new Setting(containerEl).setName("AI Connections").setHeading();
    const aiHost = containerEl.createDiv({ cls: "synora-ai-host" });
    renderAiConnectionsSection(this.app, this.plugin, aiHost);

    new Setting(containerEl).setName("Registered devices").setHeading();
    const devicesSetting = new Setting(containerEl)
      .setName("Devices in this vault")
      .setDesc("Inspect device status, approve paired devices, or revoke lost/compromised devices.");
    this.configureDevicesSection(devicesSetting, containerEl);

    new Setting(containerEl).setName("Security & audit log").setHeading();
    const auditSetting = new Setting(containerEl)
      .setName("Recent vault security events")
      .setDesc("Shows vault creation, E2EE activation, pairing, and revocation events (no secrets or note contents).");
    this.configureAuditSection(auditSetting, containerEl);

    new Setting(containerEl).setName("Sync diagnostics").setHeading();
    const diagSetting = new Setting(containerEl)
      .setName("Recent sync events & queue")
      .setDesc("Diagnostic log of file events, queue operations, uploads, and downloads (never includes tokens or note text).");
    this.configureDiagnosticsSection(diagSetting, containerEl);
  }

  private renderDiagnostics(container: HTMLElement): void {
    container.empty();
    const queue = this.plugin.settings.syncState.pendingQueue;
    if (queue.length > 0) {
      container.createDiv({
        text: `Pending queue (${queue.length}):`,
        cls: "synora-summary-title",
      });
      for (const op of queue.slice(0, 10)) {
        const err = op.lastError ? ` · Error: ${op.lastError}` : "";
        container.createDiv({
          text: `${op.op.toUpperCase()} ${op.path} [${op.status}, retries=${op.retryCount}]${err}`,
          cls: op.status === "failed" ? "synora-text-error" : "synora-setting-note",
        });
      }
    }

    const entries = this.plugin.diagnostics.getEntries().slice(-15).reverse();
    if (entries.length === 0) {
      container.createEl("p", {
        text: "No sync diagnostic events recorded in this session yet.",
        cls: "synora-setting-note",
      });
      return;
    }

    const pre = container.createEl("pre", { cls: "synora-diag-log" });
    pre.setText(
      entries
        .map((e) => {
          const meta = e.meta ? ` ${JSON.stringify(e.meta)}` : "";
          return `[${e.timestamp.slice(11, 19)}] [${e.category}] ${e.message}${meta}`;
        })
        .join("\n"),
    );
  }

  private async loadDeviceList(container: HTMLElement): Promise<void> {
    container.empty();
    const loading = container.createEl("p", {
      text: "Loading registered devices...",
      cls: "synora-setting-note",
    });

    try {
      const response = await this.plugin.fetchDevices();
      loading.remove();

      if (response.devices.length === 0) {
        container.createDiv({
          text: "No devices registered in this vault yet.",
          cls: "synora-empty-state",
        });
        return;
      }

      const currentDevice = response.devices.find((d) => d.isCurrent);
      const isV2Vault = response.vault.e2ee?.version === 2;
      const currentCanManageOthers =
        !isV2Vault || Boolean(currentDevice && !currentDevice.revokedAt && currentDevice.keyVerifiedAt);

      if (isV2Vault && !currentCanManageOthers) {
        const warn = container.createDiv({ cls: "synora-inline-warning" });
        warn.setText(
          "This device is pending verification. Unlock with your vault passphrase or approve it from a verified device before managing other devices.",
        );
      }

      const listEl = container.createDiv({ cls: "synora-device-list" });
      for (const device of response.devices) {
        this.renderDeviceCard(listEl, device, currentCanManageOthers, () => this.loadDeviceList(container));
      }
    } catch (error) {
      loading.remove();
      const errBox = container.createDiv({ cls: "synora-device-error-box" });
      errBox.createEl("p", {
        text: error instanceof Error ? error.message : "Could not load registered devices.",
        cls: "synora-inline-error",
      });
      new ButtonComponent(errBox)
        .setButtonText("Retry")
        .onClick(() => void this.loadDeviceList(container));
    }
  }

  private async loadAuditLog(container: HTMLElement): Promise<void> {
    container.empty();
    const loading = container.createEl("p", {
      text: "Loading audit log...",
      cls: "synora-setting-note",
    });

    try {
      const response = await this.plugin.fetchAuditEvents(20);
      loading.remove();

      if (response.events.length === 0) {
        container.createEl("p", { text: "No security events recorded yet.", cls: "synora-setting-note" });
        return;
      }

      for (const ev of response.events) {
        this.renderAuditRow(container, ev);
      }
    } catch (error) {
      loading.setText(error instanceof Error ? error.message : "Could not load audit log.");
      loading.addClass("synora-text-error");
    }
  }

  private renderAuditRow(container: HTMLElement, ev: AuditEventInfo): void {
    const when = new Date(ev.createdAt).toLocaleString();
    const detail = ev.detail ? ` · ${ev.detail}` : "";
    new Setting(container).setName(ev.eventType).setDesc(`${when}${detail}`);
  }

  private renderDeviceCard(
    container: HTMLElement,
    device: DeviceInfo,
    currentCanManageOthers: boolean,
    reloadList: () => Promise<void>,
  ): void {
    const card = container.createDiv({
      cls: device.revokedAt ? "synora-device-card synora-device-card--revoked" : "synora-device-card",
    });

    const topRow = card.createDiv({ cls: "synora-device-header" });
    const titleGroup = topRow.createDiv({ cls: "synora-device-title-group" });
    titleGroup.createSpan({ text: device.name, cls: "synora-device-name" });
    if (device.isCurrent) {
      titleGroup.createSpan({ text: "This device", cls: "synora-badge synora-badge--accent" });
    }

    const badges = topRow.createDiv({ cls: "synora-device-badges" });
    const platformLabel = PLATFORM_LABELS[device.platform] ?? "Unknown";
    badges.createSpan({ text: platformLabel, cls: "synora-badge synora-badge--muted" });

    const lastSeen = formatRelativeLastSeen(device.lastSeenAt);
    if (device.revokedAt) {
      badges.createSpan({ text: "Revoked", cls: "synora-badge synora-badge--error" });
    } else if (this.plugin.settings.vaultE2ee?.version === 2) {
      if (device.keyVerifiedAt) {
        badges.createSpan({ text: "Verified", cls: "synora-badge synora-badge--success" });
      } else {
        badges.createSpan({ text: "Pending approval", cls: "synora-badge synora-badge--warning" });
      }
      badges.createSpan({
        text: lastSeen.isOnline ? "Online" : "Offline",
        cls: lastSeen.isOnline ? "synora-badge synora-badge--success" : "synora-badge synora-badge--muted",
      });
    } else {
      badges.createSpan({
        text: lastSeen.isOnline ? "Online" : "Offline",
        cls: lastSeen.isOnline ? "synora-badge synora-badge--success" : "synora-badge synora-badge--muted",
      });
    }

    const metaEl = card.createDiv({ cls: "synora-device-meta" });
    const createdStr = new Date(device.createdAt).toLocaleString();
    const lastSeenStr = device.lastSeenAt ? new Date(device.lastSeenAt).toLocaleString() : "Never";
    const metaParts = [
      `Last seen: ${lastSeen.label} (${lastSeenStr})`,
      `Registered: ${createdStr}`,
    ];
    if (device.revokedAt) {
      metaParts.push(`Revoked: ${new Date(device.revokedAt).toLocaleString()}`);
    }
    if (device.publicKeys?.fingerprint) {
      metaParts.push(`Key code: ${formatFingerprintCode(device.publicKeys.fingerprint)}`);
    }
    metaEl.setText(metaParts.join(" · "));

    const actions = card.createDiv({ cls: "synora-device-actions" });

    if (
      !device.revokedAt &&
      !device.isCurrent &&
      !device.keyVerifiedAt &&
      this.plugin.settings.vaultE2ee?.version === 2 &&
      !this.plugin.isE2eeLocked() &&
      currentCanManageOthers
    ) {
      const approveBtn = new ButtonComponent(actions)
        .setButtonText("Approve & Send Key")
        .setCta()
        .onClick(async () => {
          approveBtn.setDisabled(true);
          approveBtn.setButtonText("Approving...");
          try {
            const ok = await this.plugin.approveAndProvisionDevice(device);
            if (ok) await reloadList();
          } finally {
            approveBtn.setDisabled(false);
            approveBtn.setButtonText("Approve & Send Key");
          }
        });
      approveBtn.buttonEl.type = "button";
    }

    if (!device.revokedAt) {
      const canRevoke = device.isCurrent || currentCanManageOthers;
      const revokeBtn = new ButtonComponent(actions)
        .setButtonText(device.isCurrent ? "Revoke this device" : "Revoke")
        .setWarning()
        .setDisabled(!canRevoke)
        .onClick(() => {
          if (!canRevoke) {
            new Notice("Verify or unlock this device before managing other devices.");
            return;
          }
          const isV2 = this.plugin.settings.vaultE2ee?.version === 2 && !this.plugin.isE2eeLocked();
          new ConfirmActionModal(this.app, {
            title: `Revoke "${device.name}"?`,
            message: device.isCurrent
              ? "This will revoke the current device and disconnect it from the server."
              : isV2
                ? "This device will immediately lose server access. Rotate vault keys afterward so future encrypted writes use a new epoch key."
                : "This device will immediately lose access to the vault.",
            confirmText: "Revoke device",
            isDanger: true,
            onConfirm: async () => {
              await this.plugin.revokeDeviceById(device.id, device.isCurrent);
              if (device.isCurrent) {
                this.activePairing = null;
                this.rerender();
              } else {
                await reloadList();
              }
            },
          }).open();
        });
      revokeBtn.buttonEl.type = "button";
    }
  }
}
