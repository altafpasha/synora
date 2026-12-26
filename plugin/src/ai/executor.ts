import { getDefaultExcludePatterns, isPathExcluded, sha256HexBrowser } from "../sync/filters.ts";
import { validateLocalVaultPath } from "./permissions.ts";

export interface AiVaultFileEntry {
  path: string;
  size: number;
  mtimeMs: number;
}

export interface AiNoteBackend {
  listFiles(): Promise<AiVaultFileEntry[]>;
  listFolders(): Promise<string[]>;
  readText(path: string): Promise<{ content: string; size: number; mtimeMs: number } | null>;
  createText(path: string, content: string): Promise<{ size: number; mtimeMs: number }>;
  modifyText(path: string, content: string): Promise<{ size: number; mtimeMs: number }>;
}

export class AiLocalExecutionError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "AiLocalExecutionError";
    this.code = code;
  }
}

export interface AiExecutorContext {
  backend: AiNoteBackend;
  getExcludePatterns: () => string[];
  getConfigDir?: () => string;
  getSyncStatus: () => Record<string, unknown>;
  onNoteMutated?: (path: string) => void;
}

function extractSnippet(content: string, queryLower: string): string {
  const idx = content.toLowerCase().indexOf(queryLower);
  if (idx < 0) {
    return content.slice(0, 180).replace(/\s+/g, " ").trim();
  }
  const start = Math.max(0, idx - 60);
  const end = Math.min(content.length, idx + queryLower.length + 120);
  return content.slice(start, end).replace(/\s+/g, " ").trim();
}

async function hashText(text: string): Promise<string> {
  return sha256HexBrowser(new TextEncoder().encode(text));
}

/**
 * Executes validated AI commands locally against the real Obsidian vault.
 */
export class AiLocalExecutor {
  private readonly ctx: AiExecutorContext;

  constructor(ctx: AiExecutorContext) {
    this.ctx = ctx;
  }

  private activeConfigDir(): string {
    return this.ctx.getConfigDir?.() ?? "";
  }

  private effectiveExcludes(): string[] {
    const base = getDefaultExcludePatterns(this.activeConfigDir());
    return [...new Set([...base, ...this.ctx.getExcludePatterns()])];
  }

  private validatePath(rawPath: unknown, allowRoot = false): string {
    const check = validateLocalVaultPath(rawPath, {
      allowRoot,
      excludePatterns: this.effectiveExcludes(),
      configDir: this.activeConfigDir(),
    });
    if (!check.ok) {
      throw new AiLocalExecutionError("invalid_path", check.message);
    }
    return check.value;
  }

  async execute(operation: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const excludes = this.effectiveExcludes();

    switch (operation) {
      case "list_folders": {
        const rawPath = typeof payload.path === "string" ? payload.path : "";
        const validatedPath = this.validatePath(rawPath, true);
        const prefix = validatedPath ? `${validatedPath}/` : "";
        const allFolders = await this.ctx.backend.listFolders();
        const folders = allFolders.filter((f) => {
          if (isPathExcluded(`${f}/_`, excludes)) return false;
          if (!prefix) return true;
          return f === validatedPath || f.startsWith(prefix);
        });
        return { folders };
      }

      case "search_notes": {
        const query = typeof payload.query === "string" ? payload.query.trim() : "";
        if (!query) {
          throw new AiLocalExecutionError("invalid_request", "Search query is required.");
        }
        const folderRaw = typeof payload.folder === "string" ? payload.folder : "";
        const folderValue = this.validatePath(folderRaw, true);
        const folderPrefix = folderValue ? `${folderValue}/` : "";
        const limit =
          typeof payload.limit === "number" && Number.isInteger(payload.limit)
            ? Math.min(Math.max(payload.limit, 1), 50)
            : 20;

        const queryLower = query.toLowerCase();
        const tokens = queryLower.split(/\s+/).filter(Boolean);
        const files = await this.ctx.backend.listFiles();

        const scored: Array<{
          score: number;
          path: string;
          title: string;
          snippet: string;
          mtimeMs: number;
          size: number;
        }> = [];

        for (const file of files) {
          if (isPathExcluded(file.path, excludes)) continue;
          if (folderPrefix && !file.path.startsWith(folderPrefix)) continue;
          if (!file.path.toLowerCase().endsWith(".md") && !file.path.toLowerCase().endsWith(".txt")) {
            continue;
          }

          const pathLower = file.path.toLowerCase();
          const title = (file.path.split("/").pop() ?? file.path).replace(/\.[^.]+$/, "");
          let score = 0;
          if (pathLower.includes(queryLower)) score += 10;

          const note = await this.ctx.backend.readText(file.path);
          if (!note) continue;
          const bodyLower = note.content.toLowerCase();
          if (bodyLower.includes(queryLower)) {
            score += 6;
          } else if (tokens.length > 1 && tokens.every((t) => pathLower.includes(t) || bodyLower.includes(t))) {
            score += 3;
          }

          if (score > 0) {
            scored.push({
              score,
              path: file.path,
              title,
              snippet: extractSnippet(note.content, queryLower),
              mtimeMs: note.mtimeMs,
              size: note.size,
            });
          }
        }

        scored.sort((a, b) => b.score - a.score || b.mtimeMs - a.mtimeMs);
        const truncated = scored.length > limit;
        const matches = scored.slice(0, limit).map(({ score: _s, ...rest }) => rest);
        return { matches, totalMatches: scored.length, truncated };
      }

      case "read_note": {
        const notePath = this.validatePath(payload.path);
        const note = await this.ctx.backend.readText(notePath);
        if (!note) {
          throw new AiLocalExecutionError("note_not_found", `Note not found: ${notePath}`);
        }
        return {
          path: notePath,
          content: note.content,
          size: note.size,
          mtimeMs: note.mtimeMs,
          sha256: await hashText(note.content),
        };
      }

      case "create_note": {
        const notePath = this.validatePath(payload.path);
        const content = typeof payload.content === "string" ? payload.content : "";
        const overwrite = Boolean(payload.overwrite);
        const existing = await this.ctx.backend.readText(notePath);
        if (existing && !overwrite) {
          throw new AiLocalExecutionError(
            "note_already_exists",
            `Note already exists at ${notePath}. Use update_note or set overwrite: true.`,
          );
        }

        const stat = existing
          ? await this.ctx.backend.modifyText(notePath, content)
          : await this.ctx.backend.createText(notePath, content);
        this.ctx.onNoteMutated?.(notePath);
        return {
          path: notePath,
          created: !existing,
          updated: Boolean(existing),
          size: stat.size,
          mtimeMs: stat.mtimeMs,
          sha256: await hashText(content),
        };
      }

      case "append_note": {
        const notePath = this.validatePath(payload.path);
        const addition = typeof payload.content === "string" ? payload.content : "";
        if (!addition) {
          throw new AiLocalExecutionError("invalid_request", "Append content must not be empty.");
        }
        const existing = await this.ctx.backend.readText(notePath);
        if (!existing) {
          throw new AiLocalExecutionError("note_not_found", `Note not found: ${notePath}`);
        }
        if (
          typeof payload.expectedMtimeMs === "number" &&
          existing.mtimeMs !== payload.expectedMtimeMs
        ) {
          throw new AiLocalExecutionError(
            "conflict",
            "Note was modified locally since it was last read.",
          );
        }
        const separator =
          existing.content.length === 0 || existing.content.endsWith("\n") ? "" : "\n";
        const nextContent = `${existing.content}${separator}${addition}`;
        const stat = await this.ctx.backend.modifyText(notePath, nextContent);
        this.ctx.onNoteMutated?.(notePath);
        return {
          path: notePath,
          appended: true,
          size: stat.size,
          mtimeMs: stat.mtimeMs,
          sha256: await hashText(nextContent),
        };
      }

      case "update_note": {
        const notePath = this.validatePath(payload.path);
        const content = typeof payload.content === "string" ? payload.content : "";
        const existing = await this.ctx.backend.readText(notePath);
        if (!existing) {
          throw new AiLocalExecutionError("note_not_found", `Note not found: ${notePath}`);
        }
        if (
          typeof payload.expectedMtimeMs === "number" &&
          existing.mtimeMs !== payload.expectedMtimeMs
        ) {
          throw new AiLocalExecutionError(
            "conflict",
            "Note was modified locally since it was last read.",
          );
        }
        if (typeof payload.expectedSha256 === "string") {
          const currentHash = await hashText(existing.content);
          if (currentHash !== payload.expectedSha256) {
            throw new AiLocalExecutionError(
              "conflict",
              "Note content hash changed since it was last read.",
            );
          }
        }
        const stat = await this.ctx.backend.modifyText(notePath, content);
        this.ctx.onNoteMutated?.(notePath);
        return {
          path: notePath,
          updated: true,
          size: stat.size,
          mtimeMs: stat.mtimeMs,
          sha256: await hashText(content),
        };
      }

      case "get_sync_status": {
        return {
          source: "local_executor",
          executorOnline: true,
          ...this.ctx.getSyncStatus(),
        };
      }

      default:
        throw new AiLocalExecutionError(
          "unsupported_operation",
          `Unsupported AI operation: ${operation}`,
        );
    }
  }
}
