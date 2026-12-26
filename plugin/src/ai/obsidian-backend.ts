import { TFile, TFolder, normalizePath, type App } from "obsidian";
import type { AiNoteBackend, AiVaultFileEntry } from "./executor.ts";

/**
 * Cross-platform Obsidian vault backend for AI Connect.
 * Uses strictly Obsidian's Vault APIs (compatible with Desktop, Android, iOS).
 */
export class ObsidianAiVaultBackend implements AiNoteBackend {
  private readonly app: App;

  constructor(app: App) {
    this.app = app;
  }

  async listFiles(): Promise<AiVaultFileEntry[]> {
    return this.app.vault.getFiles().map((file) => ({
      path: file.path,
      size: file.stat.size,
      mtimeMs: file.stat.mtime,
    }));
  }

  async listFolders(): Promise<string[]> {
    const folders: string[] = [];
    for (const item of this.app.vault.getAllLoadedFiles()) {
      if (item instanceof TFolder && item.path && item.path !== "/") {
        folders.push(item.path);
      }
    }
    return folders.sort();
  }

  async readText(filePath: string): Promise<{ content: string; size: number; mtimeMs: number } | null> {
    const file = this.app.vault.getAbstractFileByPath(normalizePath(filePath));
    if (!(file instanceof TFile)) return null;
    const content = await this.app.vault.read(file);
    return { content, size: file.stat.size, mtimeMs: file.stat.mtime };
  }

  async createText(filePath: string, content: string): Promise<{ size: number; mtimeMs: number }> {
    const normalized = normalizePath(filePath);
    await this.ensureParentFolders(normalized);
    const created = await this.app.vault.create(normalized, content);
    return { size: created.stat.size, mtimeMs: created.stat.mtime };
  }

  async modifyText(filePath: string, content: string): Promise<{ size: number; mtimeMs: number }> {
    const file = this.app.vault.getAbstractFileByPath(normalizePath(filePath));
    if (!(file instanceof TFile)) {
      throw new Error(`Note not found: ${filePath}`);
    }
    await this.app.vault.modify(file, content);
    return { size: file.stat.size, mtimeMs: file.stat.mtime };
  }

  private async ensureParentFolders(filePath: string): Promise<void> {
    const parts = filePath.split("/");
    parts.pop();
    if (parts.length === 0) return;

    let current = "";
    for (const part of parts) {
      current = current ? `${current}/${part}` : part;
      if (!this.app.vault.getAbstractFileByPath(current)) {
        try {
          await this.app.vault.createFolder(current);
        } catch {
          // Ignore folder-already-exists races.
        }
      }
    }
  }
}
