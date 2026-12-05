import { App, Notice, PluginSettingTab, Setting } from "obsidian";
import type { AuditEventInfo, DeviceInfo, PairingStartResponse } from "./api";
import type SynoraPlugin from "./main";
import { ConfirmActionModal, ConflictRecoveryModal, PassphraseUnlockModal, QrScanModal } from "./modals";
import { normalizeAndValidateServerUrl, parsePairingInput } from "./pairing";
import { renderPairingCard } from "./pairing-view";
import type { E2eeConfig } from "./sync/crypto";
import { DEFAULT_EXCLUDE_PATTERNS } from "./sync/filters";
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

export function createDefaultSyncState(): SyncStateSnapshot {
  return {
    lastSeq: 0,
    syncedFiles: {},
    pendingQueue: [],
    excludePatterns: [...DEFAULT_EXCLUDE_PATTERNS],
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

  private renderDisconnectedView(containerEl: HTMLElement): void {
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
      this.display();
    });
    createTab.addEventListener("click", () => {
      this.setupMode = "create";
      this.display();
    });

    if (this.setupMode === "pair") {
      this.renderPairDeviceForm(containerEl);
    } else {
      this.renderCreateVaultForm(containerEl);
    }
  }

  private renderPairDeviceForm(containerEl: HTMLElement): void {
    new Setting(containerEl).setName("Pair this device").setHeading();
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
              this.display();
            }
          } finally {
            button.setButtonText("Pair device");
            button.setDisabled(false);
          }
        }),
    );
  }

  private renderCreateVaultForm(containerEl: HTMLElement): void {
    new Setting(containerEl).setName("Create a new vault connection").setHeading();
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
              this.display();
            }
          } finally {
            button.setButtonText("Create vault & connect");
            button.setDisabled(false);
          }
        }),
    );
  }

  private renderConnectedView(containerEl: HTMLElement): void {
    const summary = containerEl.createDiv({ cls: "synora-summary-card" });
    summary.createEl("div", {
      text: `Vault: ${this.plugin.settings.vaultName}`,
      cls: "synora-summary-title",
    });
    summary.createEl("div", {
      text: `Server: ${this.plugin.settings.serverUrl}`,
      cls: "synora-setting-note",
    });
    summary.createEl("div", {
      text: `This device: ${this.plugin.settings.deviceName}`,
      cls: "synora-setting-note",
    });

    const e2eeStatus = !this.plugin.settings.vaultE2ee
      ? "Off"
      : this.plugin.isE2eeLocked()
        ? "Enabled (Locked — enter passphrase)"
        : "Enabled (Unlocked)";
    summary.createEl("div", {
      text: `End-to-end encryption: ${e2eeStatus}`,
      cls: this.plugin.isE2eeLocked() ? "synora-text-warning" : "synora-setting-note",
    });

    const trackedCount = Object.keys(this.plugin.settings.syncState.syncedFiles).length;
    const queuedCount = this.plugin.settings.syncState.pendingQueue.length;
    const lastSyncText = this.plugin.settings.syncState.lastSyncAt
      ? new Date(this.plugin.settings.syncState.lastSyncAt).toLocaleString()
      : "Never";

    summary.createEl("div", {
      text: `Sync status: ${this.plugin.getSyncPhaseLabel()}`,
      cls: this.plugin.settings.syncState.lastSyncError ? "synora-text-error" : "synora-setting-note",
    });

    if (this.plugin.settings.syncState.lastSyncError) {
      summary.createEl("div", {
        text: `Last error: ${this.plugin.settings.syncState.lastSyncError}`,
        cls: "synora-text-error",
      });
    }

    summary.createEl("div", {
      text: `Tracked files: ${trackedCount} · Queued offline changes: ${queuedCount} · Last synced: ${lastSyncText}`,
      cls: "synora-setting-note",
    });

    if (this.plugin.isE2eeLocked()) {
      new Setting(containerEl)
        .setName("Unlock vault encryption")
        .setDesc("Syncing is paused until you enter the vault passphrase on this device.")
        .addButton((button) =>
          button
            .setButtonText("Enter passphrase")
            .setCta()
            .onClick(() => {
              new PassphraseUnlockModal(this.app, this.plugin, () => this.display()).open();
            }),
        );
    } else if (!this.plugin.settings.vaultE2ee && trackedCount === 0) {
      let newPassphrase = "";
      new Setting(containerEl)
        .setName("Enable end-to-end encryption")
        .setDesc("Encrypt notes, attachments, and filenames before upload (set before syncing files).")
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
                this.display();
              }
            } finally {
              button.setDisabled(false);
            }
          }),
        );
    }

    const conflicts = this.plugin.findConflictFiles();
    if (conflicts.length > 0) {
      new Setting(containerEl)
        .setName(`Conflict copies detected (${conflicts.length})`)
        .setDesc("Synora preserved conflicting edits instead of overwriting your notes.")
        .addButton((button) =>
          button
            .setButtonText("Review conflicts")
            .setWarning()
            .onClick(() => {
              new ConflictRecoveryModal(this.app, this.plugin).open();
            }),
        );
    }

    new Setting(containerEl)
      .setName("Connection")
      .setDesc("Verify HTTPS reachability and confirm this device credential is active.")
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
                this.display();
              },
            }).open();
          }),
      );

    new Setting(containerEl).setName("Vault synchronization").setHeading();
    containerEl.createEl("p", {
      text: "Changes sync automatically while Obsidian is open and recover when returning online or to the foreground. Mobile operating systems suspend background execution, so uninterrupted background syncing is not guaranteed.",
      cls: "synora-setting-note",
    });

    new Setting(containerEl)
      .setName("Automatic sync")
      .setDesc("Sync Markdown notes and attachments incrementally; conflicting edits are saved as separate conflict copies.")
      .addToggle((toggle) =>
        toggle.setValue(this.plugin.settings.syncEnabled).onChange(async (value) => {
          await this.plugin.setSyncEnabled(value);
          this.display();
        }),
      )
      .addButton((button) =>
        button
          .setButtonText("Sync now")
          .setCta()
          .onClick(async () => {
            button.setButtonText("Syncing...");
            button.setDisabled(true);
            try {
              await this.plugin.syncNow(true);
              this.display();
            } finally {
              button.setButtonText("Sync now");
              button.setDisabled(false);
            }
          }),
      );

    new Setting(containerEl)
      .setName("Excluded paths")
      .setDesc("Comma-separated folders or filenames excluded from sync (.obsidian/ is excluded by default).")
      .addText((text) =>
        text
          .setValue(this.plugin.settings.syncState.excludePatterns.join(", "))
          .onChange(async (value) => {
            const parsed = value
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            this.plugin.settings.syncState.excludePatterns =
              parsed.length > 0 ? parsed : [...DEFAULT_EXCLUDE_PATTERNS];
            await this.plugin.saveSettings();
          }),
      );

    new Setting(containerEl).setName("Pair another device").setHeading();
    let pairingHost: HTMLElement;

    new Setting(containerEl)
      .setName("QR code enrollment")
      .setDesc("Generates a single-use, 5-minute pairing code. Never includes permanent secrets or encryption keys.")
      .addButton((button) =>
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

    pairingHost = containerEl.createDiv();

    if (this.activePairing) {
      this.cleanupPairingTimer = renderPairingCard(
        pairingHost,
        this.plugin.settings.serverUrl,
        this.activePairing,
      );
    }

    new Setting(containerEl).setName("Paired devices").setHeading();
    const deviceListHost = containerEl.createDiv();

    new Setting(containerEl)
      .setName("Devices in this vault")
      .setDesc("Revoke lost or unused devices immediately.")
      .addButton((button) =>
        button.setButtonText("Refresh").onClick(async () => {
          await this.loadDeviceList(deviceListHost);
        }),
      );

    void this.loadDeviceList(deviceListHost);

    new Setting(containerEl).setName("Security & audit log").setHeading();
    const auditHost = containerEl.createDiv();
    new Setting(containerEl)
      .setName("Recent vault security events")
      .setDesc("Shows vault creation, E2EE activation, pairing, and revocation events (no secrets or note contents).")
      .addButton((button) =>
        button.setButtonText("Refresh").onClick(async () => {
          await this.loadAuditLog(auditHost);
        }),
      );

    void this.loadAuditLog(auditHost);

    new Setting(containerEl).setName("Sync diagnostics").setHeading();
    const diagHost = containerEl.createDiv();
    new Setting(containerEl)
      .setName("Recent sync events & queue")
      .setDesc("Diagnostic log of file events, queue operations, uploads, and downloads (never includes tokens or note text).")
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

  private renderDiagnostics(container: HTMLElement): void {
    container.empty();
    const queue = this.plugin.settings.syncState.pendingQueue;
    if (queue.length > 0) {
      container.createEl("div", {
        text: `Pending queue (${queue.length}):`,
        cls: "synora-summary-title",
      });
      for (const op of queue.slice(0, 10)) {
        const err = op.lastError ? ` · Error: ${op.lastError}` : "";
        container.createEl("div", {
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
                  this.display();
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
