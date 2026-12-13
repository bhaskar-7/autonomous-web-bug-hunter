import fs from "node:fs";
import path from "node:path";
import type { HuntRunResult, ParsedSuiteConfig, SuiteScenario } from "./schemas.js";

export type ScenarioJobStatus = "pending" | "running" | "completed" | "failed";

export interface ScenarioJobEntry {
  index: number;
  slug: string;
  name: string;
  url: string;
  status: ScenarioJobStatus;
  attempts: number;
  updatedAt: string;
  finalStatus?: "passed" | "bug_found" | "blocked";
  metadataPath?: string;
  lastError?: string;
}

export interface SuiteJobState {
  version: 1;
  suiteId: string;
  suiteName: string;
  outputDir: string;
  createdAt: string;
  updatedAt: string;
  config: ParsedSuiteConfig;
  scenarios: ScenarioJobEntry[];
}

export function slugifyScenario(name: string, index: number): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);
  return `${String(index + 1).padStart(2, "0")}-${base || "scenario"}`;
}

export function saveSuiteJobStateAtomic(state: SuiteJobState): string {
  fs.mkdirSync(state.outputDir, { recursive: true });
  const targetPath = path.join(state.outputDir, "suite-state.json");
  const tmpPath = path.join(state.outputDir, `suite-state.${process.pid}.${Date.now()}.tmp`);
  state.updatedAt = new Date().toISOString();
  fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2), "utf-8");
  fs.renameSync(tmpPath, targetPath);
  return targetPath;
}

export function initSuiteJobState(params: {
  suiteId: string;
  outputDir: string;
  config: ParsedSuiteConfig;
}): SuiteJobState {
  const now = new Date().toISOString();
  const state: SuiteJobState = {
    version: 1,
    suiteId: params.suiteId,
    suiteName: params.config.name,
    outputDir: params.outputDir,
    createdAt: now,
    updatedAt: now,
    config: params.config,
    scenarios: params.config.scenarios.map((s, idx) => ({
      index: idx,
      slug: slugifyScenario(s.name, idx),
      name: s.name,
      url: s.url,
      status: "pending",
      attempts: 0,
      updatedAt: now,
    })),
  };
  saveSuiteJobStateAtomic(state);
  return state;
}

export function loadSuiteJobState(suiteDirOrStatePath: string): SuiteJobState {
  const resolved = path.resolve(suiteDirOrStatePath);
  const statePath =
    fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()
      ? path.join(resolved, "suite-state.json")
      : resolved;

  if (!fs.existsSync(statePath)) {
    throw new Error(`Suite job state file not found: ${statePath}`);
  }
  return JSON.parse(fs.readFileSync(statePath, "utf-8")) as SuiteJobState;
}

export function loadCompletedResult(entry: ScenarioJobEntry): HuntRunResult | undefined {
  if (entry.status !== "completed" || !entry.metadataPath) return undefined;
  if (!fs.existsSync(entry.metadataPath)) return undefined;
  return JSON.parse(fs.readFileSync(entry.metadataPath, "utf-8")) as HuntRunResult;
}

export function shardScenarios(
  scenarios: SuiteScenario[],
  shardIndex: number,
  shardTotal: number
): SuiteScenario[] {
  if (shardTotal < 1 || shardIndex < 1 || shardIndex > shardTotal) {
    throw new Error(`Invalid shard ${shardIndex}/${shardTotal}. Expected 1 <= index <= total.`);
  }
  return scenarios.filter((_, idx) => idx % shardTotal === shardIndex - 1);
}

export function listSuiteJobs(reportsDir?: string): Array<{
  suiteId: string;
  suiteName: string;
  outputDir: string;
  updatedAt: string;
  completed: number;
  pendingOrFailed: number;
  total: number;
}> {
  const baseDir = path.resolve(reportsDir ?? path.join(process.cwd(), "reports"));
  if (!fs.existsSync(baseDir)) return [];

  const dirs = fs.readdirSync(baseDir, { withFileTypes: true }).filter((d) => d.isDirectory());
  const out: Array<{
    suiteId: string;
    suiteName: string;
    outputDir: string;
    updatedAt: string;
    completed: number;
    pendingOrFailed: number;
    total: number;
  }> = [];

  for (const d of dirs) {
    const stateFile = path.join(baseDir, d.name, "suite-state.json");
    if (!fs.existsSync(stateFile)) continue;
    try {
      const state = loadSuiteJobState(stateFile);
      const completed = state.scenarios.filter((s) => s.status === "completed").length;
      out.push({
        suiteId: state.suiteId,
        suiteName: state.suiteName,
        outputDir: state.outputDir,
        updatedAt: state.updatedAt,
        completed,
        pendingOrFailed: state.scenarios.length - completed,
        total: state.scenarios.length,
      });
    } catch {
      // Ignore malformed state files
    }
  }

  return out.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}
