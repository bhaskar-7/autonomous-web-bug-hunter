import fs from "node:fs";
import path from "node:path";

export interface CleanupOptions {
  reportsDir?: string;
  maxAgeDays?: number;
  keepLatest?: number;
  dryRun?: boolean;
}

export interface CleanupResult {
  reportsDir: string;
  inspectedCount: number;
  deletedCount: number;
  keptCount: number;
  deletedPaths: string[];
}

/**
 * Removes stale artifact directories inside reports/ according to retention rules
 * so sensitive traces, HARs, and screenshots are not stored indefinitely.
 */
export function cleanupReports(options: CleanupOptions = {}): CleanupResult {
  const reportsDir = path.resolve(options.reportsDir ?? path.join(process.cwd(), "reports"));
  const maxAgeDays = options.maxAgeDays ?? 7;
  const keepLatest = options.keepLatest ?? 5;
  const dryRun = options.dryRun ?? false;

  if (!fs.existsSync(reportsDir)) {
    return { reportsDir, inspectedCount: 0, deletedCount: 0, keptCount: 0, deletedPaths: [] };
  }

  const entries = fs
    .readdirSync(reportsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const fullPath = path.join(reportsDir, d.name);
      const stat = fs.statSync(fullPath);
      return { name: d.name, fullPath, mtimeMs: stat.mtimeMs };
    })
    .sort((a, b) => b.mtimeMs - a.mtimeMs); // newest first

  const cutoffMs = Date.now() - maxAgeDays * 24 * 60 * 60 * 1000;
  const deletedPaths: string[] = [];

  for (let i = 0; i < entries.length; i++) {
    const item = entries[i];
    if (i < keepLatest) continue;
    if (item.mtimeMs < cutoffMs || maxAgeDays === 0) {
      if (!dryRun) {
        fs.rmSync(item.fullPath, { recursive: true, force: true });
      }
      deletedPaths.push(item.fullPath);
    }
  }

  return {
    reportsDir,
    inspectedCount: entries.length,
    deletedCount: deletedPaths.length,
    keptCount: entries.length - deletedPaths.length,
    deletedPaths,
  };
}
