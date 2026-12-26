/**
 * Tracks online AI-capable Obsidian plugin executors per vault and selects
 * an unlocked, foreground-ready device for local command execution.
 */
export class AiDeviceRegistry {
  /**
   * @param {{ store: any, now: () => number }} options
   */
  constructor({ store, now }) {
    this.store = store;
    this.now = now;
    /** @type {Map<string, Map<string, { deviceId: string, vaultId: string, aiEnabled: boolean, e2eeUnlocked: boolean, allowWrites: boolean, foreground: boolean, platform: string, updatedAt: string }>>} */
    this.liveByVault = new Map();
  }

  async updateDeviceStatus(vaultId, deviceId, status = {}) {
    const updatedAt = new Date(this.now()).toISOString();
    const record = {
      deviceId,
      vaultId,
      aiEnabled: Boolean(status.aiEnabled),
      e2eeUnlocked: Boolean(status.e2eeUnlocked),
      allowWrites: Boolean(status.allowWrites),
      foreground: status.foreground !== false,
      online: true,
      platform: typeof status.platform === "string" ? status.platform : "unknown",
      updatedAt,
    };

    let vaultMap = this.liveByVault.get(vaultId);
    if (!vaultMap) {
      vaultMap = new Map();
      this.liveByVault.set(vaultId, vaultMap);
    }
    vaultMap.set(deviceId, record);

    await this.store.upsertAiDeviceCapability(record);
    return record;
  }

  async markDeviceOffline(vaultId, deviceId) {
    const vaultMap = this.liveByVault.get(vaultId);
    if (vaultMap) {
      vaultMap.delete(deviceId);
      if (vaultMap.size === 0) {
        this.liveByVault.delete(vaultId);
      }
    }
    await this.store.setAiDeviceOffline(deviceId, new Date(this.now()).toISOString());
  }

  getLiveDevicesForVault(vaultId) {
    const vaultMap = this.liveByVault.get(vaultId);
    return vaultMap ? Array.from(vaultMap.values()) : [];
  }

  selectExecutorDevice(vaultId, { requireWrite = false, preferredDeviceId = null } = {}) {
    const live = this.getLiveDevicesForVault(vaultId);
    const eligible = live.filter(
      (d) => d.aiEnabled && d.e2eeUnlocked && (!requireWrite || d.allowWrites),
    );
    if (eligible.length === 0) return null;

    if (preferredDeviceId) {
      const preferred = eligible.find((d) => d.deviceId === preferredDeviceId);
      if (preferred) return preferred;
    }

    eligible.sort((a, b) => {
      if (a.foreground !== b.foreground) return a.foreground ? -1 : 1;
      const aDesktop = a.platform === "desktop" ? 1 : 0;
      const bDesktop = b.platform === "desktop" ? 1 : 0;
      if (aDesktop !== bDesktop) return bDesktop - aDesktop;
      return b.updatedAt.localeCompare(a.updatedAt);
    });
    return eligible[0];
  }

  async getVaultExecutorSummary(vaultId) {
    const live = this.getLiveDevicesForVault(vaultId);
    const persisted = await this.store.listAiDeviceCapabilitiesForVault(vaultId);
    return {
      vaultId,
      onlineCount: live.length,
      readyCount: live.filter((d) => d.aiEnabled && d.e2eeUnlocked).length,
      writeReadyCount: live.filter((d) => d.aiEnabled && d.e2eeUnlocked && d.allowWrites).length,
      lockedCount: live.filter((d) => d.aiEnabled && !d.e2eeUnlocked).length,
      liveDevices: live,
      knownDevices: persisted,
    };
  }
}
