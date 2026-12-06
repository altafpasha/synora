import {
  App,
  ButtonComponent,
  Notice,
  PluginSettingTab,
  Setting,
  TextComponent,
  type SettingDefinitionItem,
  type SettingGroup,
} from "obsidian";
import type { AuditEventInfo, DeviceInfo, PairingStartResponse } from "./api";
import type SynoraPlugin from "./main";
import {
  ConfirmActionModal,
  ConflictRecoveryModal,
  PassphraseUnlockModal,
  PqcDeviceUnlockModal,
  QrScanModal,
  RecoveryKeyDisplayModal,
  RotateVaultKeysModal,
} from "./modals";
import { normalizeAndValidateServerUrl, parsePairingInput } from "./pairing";
import { applyPairingInputUpdate, validatePairingSubmission } from "./pairing-form";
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
  syncState: createDefaultSyncState(),
};

type SetupMode = "pair" | "create";

export class SynoraSettingTab extends PluginSettingTab {
  plugin: SynoraPlugin;
  private setupMode: SetupMode = "pair";
  private activePairing: PairingStartResponse | null = null;
  private cleanupPairingTimer: (() => void) | null = null;

  constructor(app: App, plugin: SynoraPlugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  hide(): void {
    this.cleanupPairingTimer?.();
    this.cleanupPairingTimer = null;
    super.hide();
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
    setting.settingEl.addClass("synora-setting-block");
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
                this.renderSetupModeTabs(host);
              } else {
                this.renderVaultSummaryCard(host);
              }
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-setup-pair",
        heading: "Pair this device",
        visible: () => !this.plugin.isConnected() && this.setupMode === "pair",
        items: [
          {
            name: "Pair existing vault",
            aliases: ["QR code", "pairing code", "server URL"],
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.renderPairDeviceForm(host, false);
            },
          },
        ],
      },
      {
        type: "group",
        id: "synora-setup-create",
        heading: "Create a new vault connection",
        visible: () => !this.plugin.isConnected() && this.setupMode === "create",
        items: [
          {
            name: "Create new vault",
            aliases: ["setup key", "encryption passphrase", "E2EE"],
            render: (setting) => {
              const host = this.makeBlockHost(setting);
              this.renderCreateVaultForm(host, false);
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
            desc: "Syncing is paused until you enter the vault passphrase on this device.",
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
        heading: "Quantum-Safe Encryption",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Quantum-Safe overview",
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
            desc: "Rotate the vault epoch key (excluding revoked devices) or update your Argon2id recovery key.",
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
            render: (setting, group) => {
              return this.configurePairingSection(setting, group);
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
            desc: "Approve paired devices with hybrid key exchange or revoke lost/compromised devices.",
            render: (setting, group) => {
              this.configureDevicesSection(setting, group);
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
            render: (setting, group) => {
              this.configureAuditSection(setting, group);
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
            render: (setting, group) => {
              this.configureDiagnosticsSection(setting, group);
            },
          },
        ],
      },
    ];
  }

  display(): void {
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
      this.renderDisconnectedView(containerEl);
    }
  }

  private renderSetupModeTabs(containerEl: HTMLElement): void {
    const modeRow = containerEl.createDiv({ cls: "synora-mode-tabs" });
    const pairTab = modeRow.createEl("button", {
      text: "Pair existing vault (QR / code)",
      cls: this.setupMode === "pair" ? "mod-cta" : "",
    });
    const createTab = modeRow.createEl("button", {
      text: "Create new vault (First device)",
      cls: this.setupMode === "create" ? "mod-cta" : "",
    });

    pairTab.addEventListener("click", () => {
      this.setupMode = "pair";
      this.rerender();
    });
    createTab.addEventListener("click", () => {
      this.setupMode = "create";
      this.rerender();
    });
  }

  private renderDisconnectedView(containerEl: HTMLElement): void {
    this.renderSetupModeTabs(containerEl);

    if (this.setupMode === "pair") {
      this.renderPairDeviceForm(containerEl, true);
    } else {
      this.renderCreateVaultForm(containerEl, true);
    }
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
    let isSubmitting = false;

    const codeId = "synora-pair-code-input";
    const codeDescId = "synora-pair-code-desc";
    const urlId = "synora-pair-url-input";
    const urlDescId = "synora-pair-url-desc";
    const deviceId = "synora-pair-device-input";
    const deviceDescId = "synora-pair-device-desc";

    // 1. Pairing code + Scan QR code row
    const codeGroup = card.createDiv({ cls: "synora-field-group" });
    const codeLabel = codeGroup.createEl("label", {
      text: "Pairing code",
      cls: "synora-field-label",
    });
    codeLabel.setAttr("for", codeId);
    const codeDesc = codeGroup.createDiv({ cls: "synora-field-desc" });
    codeDesc.id = codeDescId;
    codeDesc.setText("Enter a 12-character code or paste an obsidian://synora-pair link.");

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
    urlDesc.setText("HTTPS address of your Synora server (filled automatically from QR links).");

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
    deviceDesc.setText("Helps you recognize this device when approving keys or revoking access.");

    const deviceInputWrap = deviceGroup.createDiv({ cls: "synora-input-wrap" });
    const deviceField = new TextComponent(deviceInputWrap);
    deviceField.inputEl.id = deviceId;
    deviceField.inputEl.addClass("synora-input");
    deviceField.inputEl.setAttr("aria-describedby", deviceDescId);
    deviceField.setPlaceholder("My device").setValue(deviceName);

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
    };

    const handlePairingPayloadChange = (raw: string, fromQrScan = false) => {
      clearInlineError();
      const res = applyPairingInputUpdate(
        { pairingInput, serverUrl, deviceName },
        raw,
      );
      pairingInput = res.nextState.pairingInput;
      serverUrl = res.nextState.serverUrl;

      if (fromQrScan) {
        codeField.setValue(pairingInput);
      }
      if (res.autoFilledServerUrl) {
        urlField.setValue(serverUrl);
        const vaultMsg = res.detectedVaultName
          ? `Detected server URL for vault "${res.detectedVaultName}".`
          : "Detected server URL from pairing link.";
        codeHintEl.setText(vaultMsg);
        codeHintEl.hidden = false;
      } else if (!pairingInput) {
        codeHintEl.hidden = true;
        codeHintEl.setText("");
      }
      if (fromQrScan) {
        new Notice("Pairing QR code scanned. Click 'Pair device' to connect.");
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

    // 4. Primary Action Row
    const actionsRow = card.createDiv({ cls: "synora-pair-actions" });
    const footerNote = actionsRow.createSpan({ cls: "synora-pair-footer-note" });
    footerNote.setText("First device? Switch to Create new vault above.");

    const pairButton = new ButtonComponent(actionsRow)
      .setButtonText("Pair device")
      .setCta();
    pairButton.buttonEl.addClass("synora-pair-btn", "synora-pair-btn--primary");

    const submitPairing = async () => {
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

      isSubmitting = true;
      pairButton.setButtonText("Pairing...");
      pairButton.setDisabled(true);
      scanButton.setDisabled(true);
      codeField.setDisabled(true);
      urlField.setDisabled(true);
      deviceField.setDisabled(true);
      card.setAttr("aria-busy", "true");

      try {
        const ok = await this.plugin.completePairingFlow({
          serverUrl: result.serverUrl,
          pairingCode: result.pairingCode,
          deviceName: result.deviceName,
        });
        if (ok) {
          this.rerender();
        }
      } finally {
        isSubmitting = false;
        card.removeAttribute("aria-busy");
        pairButton.setButtonText("Pair device");
        pairButton.setDisabled(false);
        scanButton.setDisabled(false);
        codeField.setDisabled(false);
        urlField.setDisabled(false);
        deviceField.setDisabled(false);
      }
    };

    pairButton.onClick(() => {
      void submitPairing();
    });

    for (const inputEl of [codeField.inputEl, urlField.inputEl, deviceField.inputEl]) {
      inputEl.addEventListener("keydown", (event: KeyboardEvent) => {
        if (event.key === "Enter") {
          event.preventDefault();
          void submitPairing();
        }
      });
    }
  }

  private renderCreateVaultForm(containerEl: HTMLElement, includeHeading: boolean): void {
    if (includeHeading) {
      new Setting(containerEl).setName("Create a new vault connection").setHeading();
    }
    containerEl.createEl("p", {
      text: "Use the URL and one-time connection key printed by the Synora VPS installer. The setup key is used once to register this vault and is never saved.",
      cls: "synora-setting-note",
    });

    let serverUrl = this.plugin.settings.serverUrl;
    let setupKey = "";
    let vaultName = this.app.vault.getName() || "My Vault";
    let deviceName = this.plugin.getDefaultDeviceName();
    let enableEncryption = true;
    let pqcEnabled = this.plugin.settings.pqcEnabled;
    let passphrase = "";

    new Setting(containerEl)
      .setName("Server URL")
      .setDesc("Your HTTPS address, for example https://sync.example.com")
      .addText((text) =>
        text
          .setPlaceholder("https://sync.example.com")
          .setValue(serverUrl)
          .onChange((value) => {
            serverUrl = value.trim();
          }),
      );

    new Setting(containerEl)
      .setName("Server setup key")
      .setDesc("Printed once by installer/install.sh. Not stored after setup.")
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Paste your setup key").onChange((value) => {
          setupKey = value.trim();
        });
      });

    new Setting(containerEl)
      .setName("Vault name")
      .addText((text) =>
        text.setValue(vaultName).onChange((value) => {
          vaultName = value.trim();
        }),
      );

    new Setting(containerEl)
      .setName("This device name")
      .addText((text) =>
        text.setValue(deviceName).onChange((value) => {
          deviceName = value.trim();
        }),
      );

    new Setting(containerEl)
      .setName("Enable end-to-end encryption (recommended)")
      .setDesc("Encrypt notes, attachments, and filenames locally with AES-256-GCM before upload.")
      .addToggle((toggle) =>
        toggle.setValue(enableEncryption).onChange((v) => {
          enableEncryption = v;
        }),
      );

    new Setting(containerEl)
      .setName("Enable hybrid post-quantum key exchange")
      .setDesc("Use ML-KEM-768 (FIPS 203) + X25519 hybrid key establishment across your devices.")
      .addToggle((toggle) =>
        toggle.setValue(pqcEnabled).onChange((v) => {
          pqcEnabled = v;
        }),
      );

    new Setting(containerEl)
      .setName("Recovery passphrase (optional)")
      .setDesc(
        "Leave empty to auto-generate a 140-bit SYNR-... recovery key, or enter a passphrase (8+ chars) derived via Argon2id.",
      )
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Leave empty to auto-generate recovery key").onChange((value) => {
          passphrase = value;
        });
      });

    new Setting(containerEl).addButton((button) =>
      button
        .setButtonText("Create vault & connect")
        .setCta()
        .onClick(async () => {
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
            new Notice("Recovery passphrase must be at least 8 characters.");
            return;
          }

          button.setButtonText("Creating...");
          button.setDisabled(true);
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
            button.setButtonText("Create vault & connect");
            button.setDisabled(false);
          }
        }),
    );
  }

  private renderVaultSummaryCard(containerEl: HTMLElement): void {
    const summary = containerEl.createDiv({ cls: "synora-summary-card" });
    summary.createDiv({
      text: `Vault: ${this.plugin.settings.vaultName}`,
      cls: "synora-summary-title",
    });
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
          ? "Quantum-Safe v2 (Locked — approval or recovery required)"
          : "Legacy v1 (Locked — enter passphrase)"
        : e2ee.version === 2
          ? e2ee.pqcEnabled
            ? `Quantum-Safe Hybrid Active (ML-KEM-768 + X25519 · Epoch ${e2ee.epoch})`
            : `AES-256-GCM Active (X25519 · Epoch ${e2ee.epoch})`
          : "Legacy v1 Active (PBKDF2 + AES-256-GCM)";
    summary.createDiv({
      text: `Encryption status: ${e2eeStatus}`,
      cls: this.plugin.isE2eeLocked() ? "synora-text-warning" : "synora-setting-note",
    });

    const trackedCount = Object.keys(this.plugin.settings.syncState.syncedFiles).length;
    const queuedCount = this.plugin.settings.syncState.pendingQueue.length;
    const lastSyncText = this.plugin.settings.syncState.lastSyncAt
      ? new Date(this.plugin.settings.syncState.lastSyncAt).toLocaleString()
      : "Never";

    summary.createDiv({
      text: `Sync status: ${this.plugin.getSyncPhaseLabel()}`,
      cls: this.plugin.settings.syncState.lastSyncError ? "synora-text-error" : "synora-setting-note",
    });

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
        text.setPlaceholder("Optional passphrase (8+ chars) or blank").onChange((value) => {
          newPassphrase = value;
        });
      })
      .addButton((button) =>
        button
          .setButtonText("Enable Quantum-Safe E2EE")
          .setCta()
          .onClick(async () => {
            if (newPassphrase && newPassphrase.length < 8) {
              new Notice("Recovery passphrase must be at least 8 characters (or leave blank to auto-generate).");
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
                    "Save your Quantum-Safe recovery key",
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
      text: "Protect your Obsidian vault with end-to-end encryption and next-generation cryptographic technology designed to prepare for the quantum computing era.",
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
          ? `Locked — waiting for trusted approval or recovery key (Epoch ${e2ee.epoch})`
          : `Active — Encrypted locally before upload (Epoch ${e2ee.epoch})`;
        algLine = e2ee.pqcEnabled
          ? "ML-KEM-768 (FIPS 203) · X25519 · AES-256-GCM (SYN2) · HKDF-SHA-256 · Argon2id"
          : "X25519 · AES-256-GCM (SYN2) · HKDF-SHA-256 · Argon2id";
      } else {
        statusLine = this.plugin.isE2eeLocked()
          ? "Legacy v1 (Locked)"
          : "Legacy v1 Active (Upgrade to Quantum-Safe v2 available)";
        algLine = "PBKDF2-SHA256 · HKDF-SHA256 · AES-256-GCM (SYN1) · HMAC-SHA256";
      }
    }

    card.createDiv({ text: `Status: ${statusLine}`, cls: "synora-summary-title" });
    card.createDiv({ text: `Active algorithms: ${algLine}`, cls: "synora-setting-note" });
    if (fp) {
      card.createDiv({
        text: `This device verification code: ${formatFingerprintCode(fp)}`,
        cls: "synora-setting-note",
      });
    }
    if (e2ee?.version === 2 && e2ee.recoveryWrap?.hint) {
      card.createDiv({
        text: `Recovery key status: Configured (${e2ee.recoveryWrap.hint})`,
        cls: "synora-setting-note",
      });
    }
    card.createDiv({
      text: "Security notice: Private keys and recovery secrets never leave your device. The server still sees operational metadata (vault/device IDs, timestamps, ciphertext sizes, and blinded paths).",
      cls: "synora-setting-note",
    });
  }

  private configureUpgradeToPqcSetting(setting: Setting): void {
    let recoveryPass = "";
    setting
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Optional recovery passphrase").onChange((v) => {
          recoveryPass = v;
        });
      })
      .addButton((btn) =>
        btn
          .setButtonText("Upgrade to Quantum-Safe v2")
          .setCta()
          .onClick(async () => {
            if (recoveryPass && recoveryPass.length < 8) {
              new Notice("Recovery passphrase must be at least 8 characters (or leave blank).");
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
                    "Upgraded to Quantum-Safe — save your recovery key",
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

  private configurePairingSection(
    setting: Setting,
    hostParent: HTMLElement | SettingGroup,
  ): () => void {
    const parentEl = "listEl" in hostParent ? hostParent.listEl : hostParent;
    let pairingHost: HTMLElement;

    setting.addButton((button) =>
      button
        .setButtonText(this.activePairing ? "Regenerate QR code" : "Generate QR code")
        .setCta()
        .onClick(async () => {
          button.setButtonText("Generating...");
          button.setDisabled(true);
          try {
            const pairing = await this.plugin.startPairingSession();
            this.activePairing = pairing;
            this.cleanupPairingTimer?.();
            this.cleanupPairingTimer = renderPairingCard(
              pairingHost,
              this.plugin.settings.serverUrl,
              pairing,
            );
          } catch (error) {
            const message = error instanceof Error ? error.message : "Could not generate pairing code.";
            new Notice(message);
          } finally {
            button.setButtonText(this.activePairing ? "Regenerate QR code" : "Generate QR code");
            button.setDisabled(false);
          }
        }),
    );

    pairingHost = parentEl.createDiv();
    if (this.activePairing) {
      this.cleanupPairingTimer = renderPairingCard(
        pairingHost,
        this.plugin.settings.serverUrl,
        this.activePairing,
      );
    }

    return () => {
      this.cleanupPairingTimer?.();
      this.cleanupPairingTimer = null;
    };
  }

  private configureDevicesSection(
    setting: Setting,
    hostParent: HTMLElement | SettingGroup,
  ): void {
    const parentEl = "listEl" in hostParent ? hostParent.listEl : hostParent;
    const deviceListHost = parentEl.createDiv();

    setting.addButton((button) =>
      button.setButtonText("Refresh").onClick(async () => {
        await this.loadDeviceList(deviceListHost);
      }),
    );

    void this.loadDeviceList(deviceListHost);
  }

  private configureAuditSection(
    setting: Setting,
    hostParent: HTMLElement | SettingGroup,
  ): void {
    const parentEl = "listEl" in hostParent ? hostParent.listEl : hostParent;
    const auditHost = parentEl.createDiv();

    setting.addButton((button) =>
      button.setButtonText("Refresh").onClick(async () => {
        await this.loadAuditLog(auditHost);
      }),
    );

    void this.loadAuditLog(auditHost);
  }

  private configureDiagnosticsSection(
    setting: Setting,
    hostParent: HTMLElement | SettingGroup,
  ): void {
    const parentEl = "listEl" in hostParent ? hostParent.listEl : hostParent;
    const diagHost = parentEl.createDiv();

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
          this.renderDiagnostics(diagHost);
        }),
      );

    this.renderDiagnostics(diagHost);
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

    new Setting(containerEl).setName("Quantum-Safe Encryption").setHeading();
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
        .setDesc("Rotate the vault epoch key (excluding revoked devices) or update your Argon2id recovery key.");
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

    new Setting(containerEl).setName("Registered devices").setHeading();
    const devicesSetting = new Setting(containerEl)
      .setName("Devices in this vault")
      .setDesc("Approve paired devices with hybrid key exchange or revoke lost/compromised devices.");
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
      text: "Loading devices...",
      cls: "synora-setting-note",
    });

    try {
      const response = await this.plugin.fetchDevices();
      loading.remove();

      if (response.devices.length === 0) {
        container.createEl("p", { text: "No devices registered yet.", cls: "synora-setting-note" });
        return;
      }

      for (const device of response.devices) {
        this.renderDeviceRow(container, device, () => this.loadDeviceList(container));
      }
    } catch (error) {
      loading.setText(error instanceof Error ? error.message : "Could not load devices.");
      loading.addClass("synora-text-error");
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

  private renderDeviceRow(
    container: HTMLElement,
    device: DeviceInfo,
    reloadList: () => Promise<void>,
  ): void {
    const label = device.isCurrent ? `${device.name} (This device)` : device.name;
    const fpCode = device.publicKeys?.fingerprint
      ? ` · Code: ${formatFingerprintCode(device.publicKeys.fingerprint)}`
      : "";
    const verifyLabel = device.keyVerifiedAt ? "Verified" : "Pending verification";
    const statusText = device.revokedAt
      ? `Revoked (${new Date(device.revokedAt).toLocaleString()})`
      : `${verifyLabel} · ${device.platform}${fpCode}`;

    const setting = new Setting(container).setName(label).setDesc(statusText);
    if (
      !device.revokedAt &&
      !device.isCurrent &&
      !device.keyVerifiedAt &&
      this.plugin.settings.vaultE2ee?.version === 2 &&
      !this.plugin.isE2eeLocked()
    ) {
      setting.addButton((button) =>
        button
          .setButtonText("Approve & Send Key")
          .setCta()
          .onClick(async () => {
            button.setDisabled(true);
            try {
              const ok = await this.plugin.approveAndProvisionDevice(device);
              if (ok) await reloadList();
            } finally {
              button.setDisabled(false);
            }
          }),
      );
    }

    if (!device.revokedAt) {
      setting.addButton((button) =>
        button
          .setButtonText("Revoke")
          .setWarning()
          .onClick(() => {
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
          }),
      );
    }
  }
}
