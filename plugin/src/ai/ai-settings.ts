import { App, ButtonComponent, Modal, Notice, Setting, TextComponent } from "obsidian";
import type {
  AiApprovalCodeResponse,
  AiClientInfo,
  AiCommandInfo,
  AiDeviceStatusSummary,
  AiProviderId,
} from "../api";
import type SynoraPlugin from "../main";
import { buildMcpEndpointUrl, detectServerUrlKind } from "../pairing";

const READ_SCOPES = [
  { id: "ai:vault:read", label: "List vault & folders / device & sync status" },
  { id: "ai:notes:search", label: "Search notes locally" },
  { id: "ai:notes:read", label: "Read note contents" },
] as const;

const WRITE_SCOPES = [
  { id: "ai:notes:create", label: "Create new notes" },
  { id: "ai:notes:append", label: "Append to existing notes" },
  { id: "ai:notes:update", label: "Update existing notes" },
] as const;

async function copyText(value: string, successNotice: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    new Notice(successNotice);
  } catch {
    new Notice("Could not copy to clipboard.");
  }
}

function providerDisplayName(provider: AiProviderId): string {
  if (provider === "chatgpt") return "ChatGPT";
  if (provider === "claude") return "Claude";
  return "MCP Client";
}

function formatScopeSummary(scopes: string[]): string {
  const hasWrites = scopes.some((s) =>
    s === "ai:notes:create" || s === "ai:notes:append" || s === "ai:notes:update",
  );
  return hasWrites
    ? `Read + Write (${scopes.length} scopes)`
    : `Read-only (${scopes.length} scopes)`;
}

/**
 * Modal allowing users to update their Server URL in place (for example when a Cloudflare Quick Tunnel restarts).
 */
class UpdateServerUrlModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly onDone: () => void;

  constructor(app: App, plugin: SynoraPlugin, onDone: () => void) {
    super(app);
    this.plugin = plugin;
    this.onDone = onDone;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h2", { text: "Update Synora Server URL" });
    contentEl.createEl("p", {
      text: "Paste your new Cloudflare Quick Tunnel, permanent Cloudflare hostname, or HTTPS server URL. Your vault, device token, and E2EE keys are preserved.",
      cls: "synora-setting-note",
    });

    let nextUrl = this.plugin.settings.serverUrl;
    const input = new TextComponent(contentEl);
    input
      .setPlaceholder("https://new-tunnel.trycloudflare.com")
      .setValue(nextUrl)
      .onChange((val) => {
        nextUrl = val.trim();
      });
    input.inputEl.addClass("synora-full-width-input");

    const errEl = contentEl.createDiv({ cls: "synora-text-error" });
    errEl.hidden = true;

    const actions = contentEl.createDiv({ cls: "synora-modal-actions" });
    new ButtonComponent(actions).setButtonText("Cancel").onClick(() => this.close());
    const saveBtn = new ButtonComponent(actions)
      .setButtonText("Verify & Save URL")
      .setCta();

    saveBtn.onClick(async () => {
      errEl.hidden = true;
      saveBtn.setDisabled(true);
      saveBtn.setButtonText("Verifying...");
      try {
        await this.plugin.updateServerUrl(nextUrl);
        this.onDone();
        this.close();
      } catch (err) {
        errEl.setText(err instanceof Error ? err.message : "Could not connect to that server URL.");
        errEl.hidden = false;
      } finally {
        saveBtn.setDisabled(false);
        saveBtn.setButtonText("Verify & Save URL");
      }
    });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Modal for generating a single-use OAuth approval code with explicit vault permission selection.
 */
class AiConnectProviderModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly provider: AiProviderId;
  private readonly onDone: () => void;

  constructor(app: App, plugin: SynoraPlugin, provider: AiProviderId, onDone: () => void) {
    super(app);
    this.plugin = plugin;
    this.provider = provider;
    this.onDone = onDone;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();

    const title = providerDisplayName(this.provider);
    const mcpUrl = buildMcpEndpointUrl(this.plugin.settings.serverUrl) ?? "Invalid server URL";

    contentEl.createEl("h2", { text: `Connect ${title} to ${this.plugin.settings.vaultName}` });
    contentEl.createEl("p", {
      text: "Synora defaults to read-only access. Write permissions require explicit opt-in.",
      cls: "synora-setting-note",
    });

    const disclosure = contentEl.createDiv({ cls: "synora-ai-disclosure" });
    disclosure.createEl("strong", { text: "E2EE & AI Privacy Notice: " });
    disclosure.createSpan({
      text: "Synora keeps encryption keys on your device and runs commands locally. Any note content you ask this AI assistant to read or write is transmitted to that AI provider.",
    });

    const selected = new Set<string>(READ_SCOPES.map((s) => s.id));
    let allowWrites = false;

    const permsBox = contentEl.createDiv({ cls: "synora-ai-perms-box" });
    permsBox.createDiv({ text: "Authorized vault", cls: "synora-summary-title" });
    permsBox.createDiv({
      text: `${this.plugin.settings.vaultName} (${this.plugin.settings.vaultId})`,
      cls: "synora-setting-note",
    });

    for (const scope of READ_SCOPES) {
      new Setting(permsBox).setName(scope.label).addToggle((t) =>
        t.setValue(true).onChange((v) => {
          if (v) selected.add(scope.id);
          else selected.delete(scope.id);
        }),
      );
    }

    new Setting(permsBox)
      .setName("Enable write permissions (explicit consent)")
      .setDesc("Allow creating, appending, or updating notes in this vault.")
      .addToggle((t) =>
        t.setValue(false).onChange((v) => {
          allowWrites = v;
          if (!v) {
            for (const w of WRITE_SCOPES) selected.delete(w.id);
          }
          writeGroup.hidden = !v;
        }),
      );

    const writeGroup = permsBox.createDiv({ cls: "synora-ai-write-group" });
    writeGroup.hidden = true;
    for (const scope of WRITE_SCOPES) {
      new Setting(writeGroup).setName(scope.label).addToggle((t) =>
        t.setValue(false).onChange((v) => {
          if (v) selected.add(scope.id);
          else selected.delete(scope.id);
        }),
      );
    }

    const resultHost = contentEl.createDiv({ cls: "synora-ai-approval-result" });
    resultHost.hidden = true;

    const actions = contentEl.createDiv({ cls: "synora-modal-actions" });
    new ButtonComponent(actions).setButtonText("Close").onClick(() => this.close());
    const genBtn = new ButtonComponent(actions)
      .setButtonText("Generate OAuth Approval Code")
      .setCta();

    genBtn.onClick(async () => {
      if (selected.size === 0) {
        new Notice("Select at least one permission.");
        return;
      }
      genBtn.setDisabled(true);
      genBtn.setButtonText("Generating...");
      try {
        const res: AiApprovalCodeResponse = await this.plugin.generateAiApprovalCode({
          provider: this.provider,
          allowedScopes: Array.from(selected),
          allowWrites,
        });
        resultHost.empty();
        resultHost.hidden = false;
        resultHost.createDiv({
          text: "1. Add this MCP endpoint in your AI client:",
          cls: "synora-summary-title",
        });
        const urlRow = resultHost.createDiv({ cls: "synora-ai-copy-row" });
        urlRow.createEl("code", { text: mcpUrl });
        new ButtonComponent(urlRow)
          .setButtonText("Copy URL")
          .onClick(() => void copyText(mcpUrl, "MCP endpoint copied."));

        resultHost.createDiv({
          text: "2. Enter this single-use Approval Code on the OAuth consent page:",
          cls: "synora-summary-title",
        });
        const codeRow = resultHost.createDiv({ cls: "synora-ai-copy-row" });
        codeRow.createEl("code", { text: res.approvalCode, cls: "synora-pairing-code" });
        new ButtonComponent(codeRow)
          .setButtonText("Copy Code")
          .onClick(() => void copyText(res.approvalCode, "AI Approval Code copied."));

        resultHost.createDiv({
          text: `Expires at ${new Date(res.expiresAt).toLocaleTimeString()} · ${formatScopeSummary(res.allowedScopes)}`,
          cls: "synora-setting-note",
        });
        this.onDone();
      } catch (err) {
        new Notice(err instanceof Error ? err.message : "Could not generate approval code.");
      } finally {
        genBtn.setDisabled(false);
        genBtn.setButtonText("Generate OAuth Approval Code");
      }
    });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Modal for adjusting read/write scopes or revoking an already-connected AI client.
 */
class AiManageClientModal extends Modal {
  private readonly plugin: SynoraPlugin;
  private readonly client: AiClientInfo;
  private readonly onDone: () => void;

  constructor(app: App, plugin: SynoraPlugin, client: AiClientInfo, onDone: () => void) {
    super(app);
    this.plugin = plugin;
    this.client = client;
    this.onDone = onDone;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h2", { text: `Manage Access — ${this.client.clientName}` });
    contentEl.createEl("p", {
      text: "Updating permissions revokes existing active tokens so new scopes take effect immediately.",
      cls: "synora-setting-note",
    });

    const selected = new Set<string>(this.client.scopes);
    let allowWrites = WRITE_SCOPES.some((w) => selected.has(w.id));

    for (const scope of READ_SCOPES) {
      new Setting(contentEl).setName(scope.label).addToggle((t) =>
        t.setValue(selected.has(scope.id)).onChange((v) => {
          if (v) selected.add(scope.id);
          else selected.delete(scope.id);
        }),
      );
    }

    const deviceWriteWarn = contentEl.createDiv({ cls: "synora-ai-disclosure" });
    deviceWriteWarn.setText(
      "Note: 'Allow AI write operations on this device' is currently OFF in Synora → AI Connections. Enable that toggle as well so this device can execute writes.",
    );
    const syncDeviceWriteWarn = () => {
      deviceWriteWarn.hidden = !allowWrites || this.plugin.settings.aiAllowWrites;
    };
    syncDeviceWriteWarn();

    new Setting(contentEl)
      .setName("Allow write operations")
      .addToggle((t) =>
        t.setValue(allowWrites).onChange((v) => {
          allowWrites = v;
          if (!v) {
            for (const w of WRITE_SCOPES) selected.delete(w.id);
          }
          writeHost.hidden = !v;
          syncDeviceWriteWarn();
        }),
      );

    const writeHost = contentEl.createDiv({ cls: "synora-ai-write-group" });
    writeHost.hidden = !allowWrites;
    for (const scope of WRITE_SCOPES) {
      new Setting(writeHost).setName(scope.label).addToggle((t) =>
        t.setValue(selected.has(scope.id)).onChange((v) => {
          if (v) selected.add(scope.id);
          else selected.delete(scope.id);
        }),
      );
    }

    const actions = contentEl.createDiv({ cls: "synora-modal-actions" });
    new ButtonComponent(actions)
      .setButtonText("Revoke Access")
      .setWarning()
      .onClick(async () => {
        await this.plugin.revokeAiClientAccess(this.client.clientId);
        new Notice(`Revoked access for ${this.client.clientName}.`);
        this.onDone();
        this.close();
      });

    new ButtonComponent(actions)
      .setButtonText("Save Permissions")
      .setCta()
      .onClick(async () => {
        if (selected.size === 0) {
          new Notice("Select at least one permission or revoke access.");
          return;
        }
        await this.plugin.updateAiPermissions(
          this.client.authorizationId,
          Array.from(selected),
          allowWrites,
        );
        new Notice("Updated AI permissions.");
        this.onDone();
        this.close();
      });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/**
 * Render the complete Synora -> AI Connections management experience.
 */
export function renderAiConnectionsSection(
  app: App,
  plugin: SynoraPlugin,
  containerEl: HTMLElement,
): void {
  containerEl.empty();
  const root = containerEl.createDiv({ cls: "synora-ai-root" });

  const serverUrl = plugin.settings.serverUrl;
  const mcpUrl = buildMcpEndpointUrl(serverUrl);
  const urlKind = detectServerUrlKind(serverUrl);

  // 1. Connectivity & Local Executor Summary Card
  const statusCard = root.createDiv({ cls: "synora-summary-card synora-ai-status-card" });
  statusCard.createDiv({ text: "Connectivity & Local Executor", cls: "synora-summary-title" });

  const tunnelLabel =
    urlKind === "quick_tunnel"
      ? "Cloudflare Quick Tunnel (ephemeral URL)"
      : urlKind === "custom_https"
        ? "HTTPS Server / Permanent Tunnel"
        : urlKind === "loopback"
          ? "Local Loopback (dev)"
          : "Unconfigured";

  const wsOnline = plugin.isWsConnected();
  const e2eeLocked = plugin.isE2eeLocked();
  const executorState = !plugin.settings.aiExecutorEnabled
    ? "Disabled on this device"
    : e2eeLocked
      ? "Locked (unlock E2EE vault to execute)"
      : wsOnline
        ? "Online & ready"
        : "Connecting / Offline";

  const metaGrid = statusCard.createDiv({ cls: "synora-ai-meta-grid" });
  metaGrid.createDiv({ text: `Server URL: ${serverUrl || "Not set"}` });
  metaGrid.createDiv({ text: `Transport: ${tunnelLabel}` });
  metaGrid.createDiv({ text: `MCP Endpoint: ${mcpUrl || "Unavailable"}` });
  metaGrid.createDiv({
    text: `Local Executor: ${executorState} · Pending commands: ${plugin.getAiPendingCommandCount()}`,
  });

  if (
    plugin.settings.aiLastKnownServerUrl &&
    serverUrl &&
    plugin.settings.aiLastKnownServerUrl !== serverUrl
  ) {
    const warn = statusCard.createDiv({ cls: "synora-ai-disclosure" });
    warn.setText(
      `Public server URL changed since your last AI authorization (${plugin.settings.aiLastKnownServerUrl} → ${serverUrl}). Connected AI clients may need to reconnect using the updated MCP endpoint.`,
    );
  }

  const copyActions = statusCard.createDiv({ cls: "synora-pairing-actions" });
  if (serverUrl) {
    new ButtonComponent(copyActions)
      .setButtonText("Copy Server URL")
      .onClick(() => void copyText(serverUrl, "Server URL copied."));
  }
  if (mcpUrl) {
    new ButtonComponent(copyActions)
      .setButtonText("Copy MCP Endpoint")
      .setCta()
      .onClick(() => void copyText(mcpUrl, "MCP Endpoint copied."));
  }
  new ButtonComponent(copyActions)
    .setButtonText("Update Server URL")
    .onClick(() => {
      new UpdateServerUrlModal(app, plugin, () => {
        renderAiConnectionsSection(app, plugin, containerEl);
      }).open();
    });

  // Device executor policy toggles
  new Setting(root)
    .setName("Enable AI local executor on this device")
    .setDesc(
      "Allows this open Obsidian session to process authorized AI queries against your local vault (foreground-only on Android/iOS).",
    )
    .addToggle((t) =>
      t.setValue(plugin.settings.aiExecutorEnabled).onChange(async (val) => {
        plugin.settings.aiExecutorEnabled = val;
        await plugin.saveSettings();
        plugin.sendAiDeviceStatus();
        renderAiConnectionsSection(app, plugin, containerEl);
      }),
    );

  new Setting(root)
    .setName("Allow AI write operations on this device")
    .setDesc(
      "Disabled by default. Must be enabled here AND granted in OAuth permissions for AI clients to create, append, or update notes.",
    )
    .addToggle((t) =>
      t.setValue(plugin.settings.aiAllowWrites).onChange(async (val) => {
        plugin.settings.aiAllowWrites = val;
        await plugin.saveSettings();
        plugin.sendAiDeviceStatus();
      }),
    );

  new Setting(root)
    .setName("Confirm AI note writes with prompt")
    .setDesc("Show a confirmation modal in Obsidian before any AI write modifies a note.")
    .addToggle((t) =>
      t.setValue(plugin.settings.aiRequireWriteApprovalModal).onChange(async (val) => {
        plugin.settings.aiRequireWriteApprovalModal = val;
        await plugin.saveSettings();
      }),
    );

  // Live Clients, Devices & Pending Commands Host
  const dynamicHost = root.createDiv({ cls: "synora-ai-dynamic-host" });

  const refreshDynamic = async () => {
    dynamicHost.empty();
    const loading = dynamicHost.createEl("p", {
      text: "Loading AI connections and executor status...",
      cls: "synora-setting-note",
    });

    let clients: AiClientInfo[] = [];
    let devicesSummary: AiDeviceStatusSummary | null = null;
    let commands: AiCommandInfo[] = [];
    let loadError: string | null = null;

    try {
      const [cRes, dRes, cmdRes] = await Promise.all([
        plugin.fetchAiClients(),
        plugin.fetchAiDevices(),
        plugin.fetchAiCommands(10),
      ]);
      clients = cRes.clients;
      devicesSummary = dRes;
      commands = cmdRes.commands;
    } catch (err) {
      loadError = err instanceof Error ? err.message : "Could not fetch AI status from server.";
    } finally {
      loading.remove();
    }

    // 2. Provider Cards
    const providersGrid = dynamicHost.createDiv({ cls: "synora-ai-providers" });

    const activeByProvider = (provider: AiProviderId) =>
      clients.filter((c) => c.provider === provider && c.revokedAt === null);

    const renderProviderCard = (opts: {
      provider: AiProviderId;
      title: string;
      description: string;
      connectLabel: string;
      instructions: string;
    }) => {
      const active = activeByProvider(opts.provider);
      const card = providersGrid.createDiv({ cls: "synora-ai-provider-card" });
      const head = card.createDiv({ cls: "synora-ai-provider-head" });
      head.createDiv({ text: opts.title, cls: "synora-summary-title" });
      head.createSpan({
        text: active.length > 0 ? `${active.length} connected` : "Not connected",
        cls: active.length > 0 ? "synora-badge-ok" : "synora-badge-muted",
      });
      card.createEl("p", { text: opts.description, cls: "synora-setting-note" });
      card.createEl("p", { text: opts.instructions, cls: "synora-field-desc" });

      if (active.length > 0) {
        const list = card.createDiv({ cls: "synora-ai-client-list" });
        for (const client of active) {
          const row = list.createDiv({ cls: "synora-ai-client-row" });
          row.createDiv({
            text: `${client.clientName} · ${formatScopeSummary(client.scopes)}`,
            cls: "synora-setting-note",
          });
          const rowBtns = row.createDiv({ cls: "synora-device-actions" });
          new ButtonComponent(rowBtns).setButtonText("Manage access").onClick(() => {
            new AiManageClientModal(app, plugin, client, () => void refreshDynamic()).open();
          });
          new ButtonComponent(rowBtns)
            .setButtonText("Disconnect")
            .setWarning()
            .onClick(async () => {
              await plugin.revokeAiClientAccess(client.clientId);
              new Notice(`Disconnected ${client.clientName}.`);
              void refreshDynamic();
            });
        }
      }

      const btnRow = card.createDiv({ cls: "synora-pairing-actions" });
      new ButtonComponent(btnRow)
        .setButtonText(opts.connectLabel)
        .setCta()
        .onClick(() => {
          new AiConnectProviderModal(app, plugin, opts.provider, () => void refreshDynamic()).open();
        });
      if (mcpUrl && opts.provider === "mcp") {
        new ButtonComponent(btnRow)
          .setButtonText("Copy MCP endpoint")
          .onClick(() => void copyText(mcpUrl, "MCP endpoint copied."));
      }
    };

    renderProviderCard({
      provider: "chatgpt",
      title: "ChatGPT",
      description: "Connect ChatGPT to your Obsidian vault.",
      connectLabel: "Connect with ChatGPT",
      instructions:
        "Add Synora's MCP endpoint in ChatGPT Developer/Connector settings using OAuth 2.1 + PKCE S256 and approve with a one-time code.",
    });

    renderProviderCard({
      provider: "claude",
      title: "Claude",
      description: "Connect Claude to your Obsidian vault through MCP.",
      connectLabel: "Connect with Claude",
      instructions:
        "Add Synora's MCP endpoint in Claude custom connectors (OAuth 2.1 + Dynamic Client Registration) and approve with a one-time code.",
    });

    renderProviderCard({
      provider: "mcp",
      title: "Other MCP Clients",
      description: "Connect any compatible remote MCP client supporting Streamable HTTP + OAuth 2.1.",
      connectLabel: "Authorize MCP Client",
      instructions:
        "Clients discover OAuth metadata at /.well-known/oauth-protected-resource and connect via Streamable HTTP at /mcp.",
    });

    if (loadError) {
      dynamicHost.createDiv({
        text: `Server status check: ${loadError}`,
        cls: "synora-text-error",
      });
      return;
    }

    // 3. Vault Executor Availability & Recent Commands
    if (devicesSummary) {
      const availBox = dynamicHost.createDiv({ cls: "synora-summary-card" });
      availBox.createDiv({ text: "Vault AI Availability", cls: "synora-summary-title" });
      availBox.createDiv({
        text: `Online devices: ${devicesSummary.onlineCount} · Ready: ${devicesSummary.readyCount} · Write-ready: ${devicesSummary.writeReadyCount} · Locked: ${devicesSummary.lockedCount}`,
        cls: "synora-setting-note",
      });
    }

    if (commands.length > 0) {
      const cmdBox = dynamicHost.createDiv({ cls: "synora-summary-card" });
      cmdBox.createDiv({ text: "Recent AI Commands", cls: "synora-summary-title" });
      for (const cmd of commands.slice(0, 6)) {
        const err = cmd.errorCode ? ` (${cmd.errorCode})` : "";
        cmdBox.createDiv({
          text: `${cmd.operation} · ${cmd.status}${err} · ${new Date(cmd.createdAt).toLocaleTimeString()}`,
          cls: "synora-setting-note",
        });
      }
    }
  };

  const refreshSetting = new Setting(root)
    .setName("Connected AI clients & live status")
    .setDesc("Refresh authorized providers, vault availability, and recent commands.");
  refreshSetting.addButton((btn) =>
    btn.setButtonText("Refresh").onClick(() => void refreshDynamic()),
  );

  void refreshDynamic();
}
