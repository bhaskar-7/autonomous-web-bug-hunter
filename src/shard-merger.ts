import fs from "node:fs";
import path from "node:path";
import { writeSuiteReports } from "./reporter.js";
import type { HuntRunResult, SuiteRunSummary } from "./schemas.js";

export interface MergeShardsOptions {
  shardPaths: string[];
  suiteName?: string;
  outputBaseDir?: string;
}

function resolveSummaryJsonPath(inputPath: string): string {
  const abs = path.resolve(inputPath);
  if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
    const candidate = path.join(abs, "suite-summary.json");
    if (!fs.existsSync(candidate)) {
      throw new Error(`No suite-summary.json found inside directory: ${abs}`);
    }
    return candidate;
  }
  if (!fs.existsSync(abs)) {
    throw new Error(`Shard summary path not found: ${abs}`);
  }
  return abs;
}

/**
 * Combines multiple sharded suite-summary.json outputs into a single executive
 * suite-summary.md, suite-summary.json, and interactive HTML dashboard.
 */
export function mergeShardReports(options: MergeShardsOptions): SuiteRunSummary {
  if (options.shardPaths.length === 0) {
    throw new Error("mergeShardReports requires at least one shard directory or suite-summary.json path.");
  }

  const summaries: SuiteRunSummary[] = options.shardPaths.map((p) => {
    const jsonPath = resolveSummaryJsonPath(p);
    return JSON.parse(fs.readFileSync(jsonPath, "utf-8")) as SuiteRunSummary;
  });

  const startedAt = summaries.map((s) => s.startedAt).sort()[0] ?? new Date().toISOString();
  const finishedAt =
    summaries.map((s) => s.finishedAt).sort().reverse()[0] ?? new Date().toISOString();
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const suiteId = `merged-suite-${stamp}`;
  const outputDir = path.resolve(
    options.outputBaseDir ?? path.join(process.cwd(), "reports"),
    suiteId
  );

  const allResults: HuntRunResult[] = [];
  const allFailed: Array<{ scenarioName: string; url: string; error: string }> = [];
  let totalScenarios = 0;
  let maxDurationMs = 0;
  let totalConcurrency = 0;

  for (const s of summaries) {
    allResults.push(...s.results);
    allFailed.push(...s.failedScenarios);
    totalScenarios += s.totalScenarios;
    maxDurationMs = Math.max(maxDurationMs, s.durationMs);
    totalConcurrency += s.concurrency;
  }

  const merged: SuiteRunSummary = {
    suiteId,
    suiteName:
      options.suiteName ||
      `${summaries[0].suiteName.replace(/\s*\[Shard\s+\d+\/\d+\]/i, "")} (Merged ${summaries.length} Shards)`,
    startedAt,
    finishedAt,
    durationMs: maxDurationMs,
    concurrency: totalConcurrency,
    totalScenarios,
    passedCount: allResults.filter((r) => r.finalStatus === "passed").length,
    bugFoundCount: allResults.filter((r) => r.finalStatus === "bug_found").length,
    blockedCount: allResults.filter((r) => r.finalStatus === "blocked").length,
    errorCount: allFailed.length,
    outputDir,
    summaryMarkdownPath: path.join(outputDir, "suite-summary.md"),
    summaryJsonPath: path.join(outputDir, "suite-summary.json"),
    dashboardHtmlPath: path.join(outputDir, "index.html"),
    results: allResults,
    failedScenarios: allFailed,
  };

  writeSuiteReports(merged);
  return merged;
}
