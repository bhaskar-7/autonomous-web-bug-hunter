import fs from "node:fs";
import path from "node:path";
import { runBugHunt } from "./agent.js";
import { ensureAuthStorageState } from "./auth-setup.js";
import { launchSharedChromium } from "./browser.js";
import {
  initSuiteJobState,
  loadCompletedResult,
  loadSuiteJobState,
  saveSuiteJobStateAtomic,
  shardScenarios,
  type SuiteJobState,
} from "./job-store.js";
import type { LLMConfig } from "./llm.js";
import { writeSuiteReports } from "./reporter.js";
import {
  SuiteConfigSchema,
  type HuntRunResult,
  type ParsedSuiteConfig,
  type SuiteConfig,
  type SuiteRunSummary,
} from "./schemas.js";
import type { ScopePolicy } from "./security.js";

export interface RunSuiteOptions {
  config: SuiteConfig;
  headless?: boolean;
  outputBaseDir?: string;
  llm?: LLMConfig;
  scope?: Partial<ScopePolicy>;
  shard?: { index: number; total: number };
  baselinePath?: string;
  signal?: AbortSignal;
  onLog?: (msg: string) => void;
}

export interface ResumeSuiteOptions {
  headless?: boolean;
  llm?: LLMConfig;
  scope?: Partial<ScopePolicy>;
  baselinePath?: string;
  signal?: AbortSignal;
  onLog?: (msg: string) => void;
}

export function loadSuiteConfig(filePath: string): SuiteConfig {
  const absPath = path.resolve(filePath);
  const raw = fs.readFileSync(absPath, "utf-8");
  return SuiteConfigSchema.parse(JSON.parse(raw));
}

async function executeSuiteFromState(
  jobState: SuiteJobState,
  options: {
    headless?: boolean;
    llm?: LLMConfig;
    scope?: Partial<ScopePolicy>;
    baselinePath?: string;
    signal?: AbortSignal;
    onLog?: (msg: string) => void;
    isResume: boolean;
  }
): Promise<SuiteRunSummary> {
  const cfg = jobState.config;
  const log = options.onLog ?? ((m: string) => console.log(m));
  const headless = options.headless ?? cfg.headless ?? (process.env.HEADLESS === "true");
  const scenariosDir = path.join(jobState.outputDir, "scenarios");
  fs.mkdirSync(scenariosDir, { recursive: true });

  const startedAt = jobState.createdAt;
  const startMs = Date.now();

  const results: Array<HuntRunResult | undefined> = new Array(cfg.scenarios.length);
  const pendingIndices: number[] = [];

  for (const entry of jobState.scenarios) {
    if (options.isResume && entry.status === "completed") {
      const cached = loadCompletedResult(entry);
      if (cached) {
        results[entry.index] = cached;
        continue;
      }
    }
    pendingIndices.push(entry.index);
  }

  const concurrency = Math.max(1, Math.min(cfg.concurrency, pendingIndices.length || 1));
  log(
    `[Suite] ${cfg.name} (${jobState.suiteId})${options.isResume ? " [RESUME]" : ""}`
  );
  log(
    `[Suite] Total: ${cfg.scenarios.length} | To Run: ${pendingIndices.length} | Concurrency: ${concurrency} | Headless: ${headless}`
  );

  const failedScenarios: Array<{ scenarioName: string; url: string; error: string }> = [];

  if (cfg.authRefresh && pendingIndices.length > 0) {
    const authScope = { ...(cfg.scope ?? {}), ...(options.scope ?? {}) };
    const refreshed = await ensureAuthStorageState(cfg.authRefresh, {
      forceRefresh: options.isResume,
      scope: authScope,
      headless,
    });
    if (refreshed) {
      log(`[Suite] Refreshed auth storageState -> ${refreshed.storageStatePath} (${refreshed.cookiesCount} cookie(s))`);
    }
  }

  if (pendingIndices.length > 0) {
    const sharedBrowser = await launchSharedChromium(headless);
    let queueCursor = 0;

    async function worker(workerId: number): Promise<void> {
      while (true) {
        if (options.signal?.aborted) return;
        const pos = queueCursor++;
        if (pos >= pendingIndices.length) return;

        const idx = pendingIndices[pos];
        const scenario = cfg.scenarios[idx];
        const jobEntry = jobState.scenarios[idx];
        const scenarioOutDir = path.join(scenariosDir, jobEntry.slug);

        jobEntry.status = "running";
        jobEntry.attempts += 1;
        jobEntry.updatedAt = new Date().toISOString();
        saveSuiteJobStateAtomic(jobState);

        const mergedIgnore = [
          ...(cfg.ignoreUrlPatterns ?? []),
          ...(scenario.ignoreUrlPatterns ?? []),
        ];
        const mergedScope: Partial<ScopePolicy> = {
          ...(cfg.scope ?? {}),
          ...(options.scope ?? {}),
          ...(scenario.scope ?? {}),
        };

        log(`[Worker ${workerId}] Starting "${scenario.name}" -> ${scenario.url}`);
        try {
          const res = await runBugHunt({
            url: scenario.url,
            goal: scenario.goal,
            scenarioName: scenario.name,
            tags: scenario.tags,
            maxSteps: scenario.maxSteps ?? 8,
            headless,
            viewport: scenario.viewport,
            storageState: scenario.storageState ?? cfg.authRefresh?.storageStatePath,
            ignoreUrlPatterns: mergedIgnore,
            disableScreenshots: scenario.disableScreenshots ?? cfg.disableScreenshots,
            axTreeFirst: cfg.axTreeFirst,
            maxVisionCalls: cfg.maxVisionCalls,
            autoRepro: cfg.autoRepro,
            baselinePath: options.baselinePath,
            scope: mergedScope,
            signal: options.signal,
            sharedBrowser,
            outputDir: scenarioOutDir,
            llm: {
              ...options.llm,
              allowExternalAi: options.llm?.allowExternalAi ?? cfg.allowExternalAi,
            },
            onLog: (line) => log(`  [W${workerId}:${jobEntry.slug}] ${line}`),
          });
          results[idx] = res;
          jobEntry.status = "completed";
          jobEntry.finalStatus = res.finalStatus;
          jobEntry.metadataPath = path.join(scenarioOutDir, "run-metadata.json");
          jobEntry.lastError = undefined;
          jobEntry.updatedAt = new Date().toISOString();
          saveSuiteJobStateAtomic(jobState);

          log(
            `[Worker ${workerId}] Completed "${scenario.name}" -> ${res.finalStatus.toUpperCase()} (${res.report.severity})`
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          jobEntry.status = "failed";
          jobEntry.lastError = msg;
          jobEntry.updatedAt = new Date().toISOString();
          saveSuiteJobStateAtomic(jobState);

          failedScenarios.push({
            scenarioName: scenario.name,
            url: scenario.url,
            error: msg,
          });
          log(`[Worker ${workerId}] ERROR in "${scenario.name}": ${msg}`);
        }
      }
    }

    try {
      const workers = Array.from({ length: concurrency }, (_, i) => worker(i + 1));
      await Promise.all(workers);
    } finally {
      await sharedBrowser.close().catch(() => {});
    }
  }

  const finishedResults = results.filter((r): r is HuntRunResult => Boolean(r));
  const finishedAt = new Date().toISOString();
  const durationMs = Date.now() - startMs;

  const summary: SuiteRunSummary = {
    suiteId: jobState.suiteId,
    suiteName: cfg.name,
    startedAt,
    finishedAt,
    durationMs,
    concurrency,
    totalScenarios: cfg.scenarios.length,
    passedCount: finishedResults.filter((r) => r.finalStatus === "passed").length,
    bugFoundCount: finishedResults.filter((r) => r.finalStatus === "bug_found").length,
    blockedCount: finishedResults.filter((r) => r.finalStatus === "blocked").length,
    errorCount: failedScenarios.length,
    outputDir: jobState.outputDir,
    summaryMarkdownPath: path.join(jobState.outputDir, "suite-summary.md"),
    summaryJsonPath: path.join(jobState.outputDir, "suite-summary.json"),
    dashboardHtmlPath: path.join(jobState.outputDir, "index.html"),
    results: finishedResults,
    failedScenarios,
  };

  writeSuiteReports(summary);
  log(`[Suite] Job State:        ${path.join(jobState.outputDir, "suite-state.json")}`);
  log(`[Suite] Summary Markdown: ${summary.summaryMarkdownPath}`);
  log(`[Suite] HTML Dashboard:   ${summary.dashboardHtmlPath}`);

  return summary;
}

export async function runBugHuntSuite(options: RunSuiteOptions): Promise<SuiteRunSummary> {
  const parsed = SuiteConfigSchema.parse(options.config);
  const scenarios = options.shard
    ? shardScenarios(parsed.scenarios, options.shard.index, options.shard.total)
    : parsed.scenarios;

  if (scenarios.length === 0) {
    throw new Error("No scenarios assigned to this suite/shard.");
  }

  const cfg: ParsedSuiteConfig = {
    ...parsed,
    name: options.shard
      ? `${parsed.name} [Shard ${options.shard.index}/${options.shard.total}]`
      : parsed.name,
    scenarios,
  };

  const startedAt = new Date().toISOString();
  const shardTag = options.shard ? `-shard-${options.shard.index}of${options.shard.total}` : "";
  const suiteId = `suite-${startedAt.replace(/[:.]/g, "-")}${shardTag}`;
  const outputDir = path.resolve(options.outputBaseDir ?? path.join(process.cwd(), "reports"), suiteId);

  const jobState = initSuiteJobState({ suiteId, outputDir, config: cfg });

  return executeSuiteFromState(jobState, {
    headless: options.headless,
    llm: options.llm,
    scope: options.scope,
    baselinePath: options.baselinePath,
    signal: options.signal,
    onLog: options.onLog,
    isResume: false,
  });
}

export async function resumeBugHuntSuite(
  suiteDirOrStatePath: string,
  options: ResumeSuiteOptions = {}
): Promise<SuiteRunSummary> {
  const jobState = loadSuiteJobState(suiteDirOrStatePath);
  return executeSuiteFromState(jobState, {
    headless: options.headless,
    llm: options.llm,
    scope: options.scope,
    baselinePath: options.baselinePath,
    signal: options.signal,
    onLog: options.onLog,
    isResume: true,
  });
}
