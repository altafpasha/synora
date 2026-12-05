import {
  App,
  Notice,
  PluginSettingTab,
  Setting,
  type SettingDefinitionItem,
  type SettingGroup,
} from "obsidian";
import type { AuditEventInfo, DeviceInfo, PairingStartResponse } from "./api";
import type SynoraPlugin from "./main";
import { ConfirmActionModal, ConflictRecoveryModal, PassphraseUnlockModal, QrScanModal } from "./modals";
import { normalizeAndValidateServerUrl, parsePairingInput } from "./pairing";
import { renderPairingCard } from "./pairing-view";
import type { E2eeConfig } from "./sync/crypto";
import { getDefaultExcludePatterns } from "./sync/filters";
import type { SyncStateSnapshot } from "./sync/types";

export interface SynoraSettings {
  serverUrl: string;
  vaultId: string;
  vaultName: string;
  deviceId: string;
  deviceName: string;
  deviceToken: string;
  vaultE2ee: E2eeConfig | null;
  e2eeMasterKeyB64: string;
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
        heading: "Paired devices",
        visible: () => this.plugin.isConnected(),
        items: [
          {
            name: "Devices in this vault",
            desc: "Revoke lost or unused devices immediately.",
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
    containerEl.createEl("p", {
      text: "First device? Switch to 'Create new vault (First device)' above and enter your VPS Server URL and Connection key. To pair an additional device, scan the QR code from a connected device or run 'sudo bash installer/pair.sh' on your VPS.",
      cls: "synora-setting-note",
    });

    let serverUrl = this.plugin.settings.serverUrl;
    let pairingInput = "";
    let deviceName = this.plugin.getDefaultDeviceName();
    let pairingInputRef: HTMLInputElement | null = null;
    let serverUrlInputRef: HTMLInputElement | null = null;

    const applyScannedPayload = (rawPayload: string) => {
      pairingInput = rawPayload.trim();
      if (pairingInputRef) {
        pairingInputRef.value = pairingInput;
      }
      const parsed = parsePairingInput(pairingInput);
      if (parsed?.serverUrl && serverUrlInputRef) {
        serverUrl = parsed.serverUrl;
        serverUrlInputRef.value = parsed.serverUrl;
      }
      new Notice("Pairing QR code scanned! Click 'Pair device' to connect.");
    };

    new Setting(containerEl)
      .setName("Scan QR code")
      .setDesc("Use your camera or choose a QR image/screenshot.")
      .addButton((btn) =>
        btn
          .setButtonText("Scan QR code")
          .setCta()
          .onClick(() => {
            new QrScanModal(this.app, applyScannedPayload).open();
          }),
      );

    new Setting(containerEl)
      .setName("Pairing code or QR link")
      .setDesc("Paste an obsidian://synora-pair link or a code like 7K9M-P2QR-VW4X.")
      .addText((text) => {
        pairingInputRef = text.inputEl;
        text.setPlaceholder("XXXX-XXXX-XXXX or obsidian://synora-pair?...").onChange((value) => {
          pairingInput = value.trim();
          const parsed = parsePairingInput(pairingInput);
          if (parsed?.serverUrl && serverUrlInputRef) {
            serverUrl = parsed.serverUrl;
            serverUrlInputRef.value = parsed.serverUrl;
          }
        });
      });

    new Setting(containerEl)
      .setName("Server URL")
      .setDesc("HTTPS address of your Synora server (filled automatically from QR links).")
      .addText((text) => {
        serverUrlInputRef = text.inputEl;
        text
          .setPlaceholder("https://sync.example.com")
          .setValue(serverUrl)
          .onChange((value) => {
            serverUrl = value.trim();
          });
      });

    new Setting(containerEl)
      .setName("This device name")
      .setDesc("Helps you recognize this device when managing or revoking access.")
      .addText((text) =>
        text.setValue(deviceName).onChange((value) => {
          deviceName = value.trim();
        }),
      );

    new Setting(containerEl).addButton((button) =>
      button
        .setButtonText("Pair device")
        .setCta()
        .onClick(async () => {
          const parsed = parsePairingInput(pairingInput);
          if (!parsed) {
            new Notice("Enter a valid pairing code or QR link.");
            return;
          }
          const urlToUse = parsed.serverUrl || serverUrl;
          const urlCheck = normalizeAndValidateServerUrl(urlToUse);
          if (!urlCheck.ok) {
            new Notice(urlCheck.error);
            return;
          }
          if (!deviceName) {
            new Notice("Enter a device name.");
            return;
          }

          button.setButtonText("Pairing...");
          button.setDisabled(true);
          try {
            const ok = await this.plugin.completePairingFlow({
              serverUrl: urlCheck.url,
              pairingCode: parsed.pairingCode,
              deviceName,
            });
            if (ok) {
              this.rerender();
            }
          } finally {
            button.setButtonText("Pair device");
            button.setDisabled(false);
          }
        }),
    );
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
      .setName("Encryption passphrase (recommended)")
      .setDesc(
        "Optional (8+ chars). Encrypts notes, attachments, and filenames on-device before upload. Never sent to the server or included in QR codes.",
      )
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("Leave empty or enter passphrase").onChange((value) => {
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
          if (passphrase && passphrase.length < 8) {
            new Notice("Encryption passphrase must be at least 8 characters.");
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

    const e2eeStatus = !this.plugin.settings.vaultE2ee
      ? "Off"
      : this.plugin.isE2eeLocked()
        ? "Enabled (Locked — enter passphrase)"
        : "Enabled (Unlocked)";
    summary.createDiv({
      text: `End-to-end encryption: ${e2eeStatus}`,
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
        .setButtonText("Enter passphrase")
        .setCta()
        .onClick(() => {
          new PassphraseUnlockModal(this.app, this.plugin, () => this.rerender()).open();
        }),
    );
  }

  private configureEnableE2eeSetting(setting: Setting): void {
    let newPassphrase = "";
    setting
      .addText((text) => {
        text.inputEl.type = "password";
        text.setPlaceholder("8+ char passphrase").onChange((value) => {
          newPassphrase = value;
        });
      })
      .addButton((button) =>
        button.setButtonText("Enable E2EE").onClick(async () => {
          if (newPassphrase.length < 8) {
            new Notice("Encryption passphrase must be at least 8 characters.");
            return;
          }
          button.setDisabled(true);
          try {
            const ok = await this.plugin.enableE2eeOnVault(newPassphrase);
            if (ok) {
              newPassphrase = "";
              this.rerender();
            }
          } finally {
            button.setDisabled(false);
          }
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

    new Setting(containerEl).setName("Paired devices").setHeading();
    const devicesSetting = new Setting(containerEl)
      .setName("Devices in this vault")
      .setDesc("Revoke lost or unused devices immediately.");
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
    const statusText = device.revokedAt
      ? `Revoked (${new Date(device.revokedAt).toLocaleString()})`
      : `Active · ${device.platform}`;

    const setting = new Setting(container).setName(label).setDesc(statusText);
    if (!device.revokedAt) {
      setting.addButton((button) =>
        button
          .setButtonText("Revoke")
          .setWarning()
          .onClick(() => {
            new ConfirmActionModal(this.app, {
              title: `Revoke "${device.name}"?`,
              message: device.isCurrent
                ? "This will revoke the current device and disconnect it from the server."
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
