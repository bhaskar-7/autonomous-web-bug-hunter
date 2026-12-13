import fs from "node:fs";
import path from "node:path";
import type { Browser } from "playwright";
import { diffDiagnosticsAgainstBaseline } from "./baseline.js";
import { BugHunterBrowser } from "./browser.js";
import { decideNextAction, resolveLLMConfig, synthesizeBugReport, type LLMConfig } from "./llm.js";
import { sanitizeRunResult } from "./redaction.js";
import { writeMarkdownReport } from "./reporter.js";
import { replayAndVerifyBug } from "./reproducer.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";
import type { ActionLogEntry, HuntRunResult, PageSnapshot, RecordedActionStep } from "./schemas.js";

export interface RunHuntOptions {
  url: string;
  goal: string;
  scenarioName?: string;
  tags?: string[];
  maxSteps?: number;
  headless?: boolean;
  viewport?: { width: number; height: number };
  storageState?: string;
  ignoreUrlPatterns?: string[];
  disableScreenshots?: boolean;
  axTreeFirst?: boolean;
  maxVisionCalls?: number;
  autoRepro?: boolean;
  baselinePath?: string;
  scope?: Partial<ScopePolicy>;
  signal?: AbortSignal;
  sharedBrowser?: Browser;
  outputBaseDir?: string;
  outputDir?: string;
  llm?: LLMConfig;
  onLog?: (message: string) => void;
}

function snapshotSignature(snapshot: PageSnapshot): string {
  const elemSig = snapshot.elements
    .slice(0, 25)
    .map((e) => `${e.tag}:${e.label}:${e.value ?? ""}`)
    .join("|");
  return `${snapshot.url}::${snapshot.elements.length}::${elemSig}`;
}

export async function runBugHunt(options: RunHuntOptions): Promise<HuntRunResult> {
  const maxSteps = Math.min(Math.max(options.maxSteps ?? 10, 1), 20);
  const log = options.onLog ?? ((msg: string) => console.log(msg));
  const scopePolicy = buildDefaultScopePolicy(options.url, options.scope);

  // Enforce scope & authorization gate before resolving external AI or launching browser
  const preCheck = await validateDestinationUrl(options.url, scopePolicy);
  if (!preCheck.allowed) {
    throw new Error(`Scope/SSRF policy blocked target URL: ${preCheck.reason}`);
  }

  const resolvedLlm = resolveLLMConfig(options.llm);

  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const runId = `hunt-${startedAt.replace(/[:.]/g, "-")}`;
  const outputDir = options.outputDir
    ? path.resolve(options.outputDir)
    : path.resolve(options.outputBaseDir ?? path.join(process.cwd(), "reports"), runId);
  const screenshotsDir = path.join(outputDir, "screenshots");
  fs.mkdirSync(outputDir, { recursive: true });
  if (!options.disableScreenshots) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  log(`[BugHunter] Run ID: ${runId}${options.scenarioName ? ` (${options.scenarioName})` : ""}`);
  log(`[BugHunter] Target: ${options.url}`);
  log(`[BugHunter] Goal:   ${options.goal}`);
  log(`[BugHunter] Brain:  ${resolvedLlm.provider} (${resolvedLlm.model})`);

  const browser = new BugHunterBrowser({
    headless: options.headless ?? process.env.HEADLESS === "true",
    viewport: options.viewport,
    storageState: options.storageState,
    ignoreUrlPatterns: options.ignoreUrlPatterns,
    disableScreenshots: options.disableScreenshots,
    scopePolicy,
    sharedBrowser: options.sharedBrowser,
  });

  const actions: ActionLogEntry[] = [];
  const recordedSteps: RecordedActionStep[] = [];
  let finalStatus: "passed" | "bug_found" | "blocked" = "passed";
  let findings = "";
  let finalScreenshotBase64: string | undefined;
  let prevStateSig = "";
  let prevActionKey = "";
  let consecutiveStalls = 0;
  let visionCallsUsed = 0;
  const axTreeFirst = options.axTreeFirst ?? true;
  const maxVisionCalls = options.maxVisionCalls ?? 3;

  try {
    await browser.launch(options.url);

    // Drain any initial page-load errors so step 1 sees them clearly
    const initialDiag = browser.drainNewDiagnostics();
    if (
      initialDiag.consoleErrors.length +
        initialDiag.pageErrors.length +
        initialDiag.networkFailures.length >
      0
    ) {
      log(
        `[BugHunter] Initial load diagnostics: console=${initialDiag.consoleErrors.length}, pageErrors=${initialDiag.pageErrors.length}, network=${initialDiag.networkFailures.length}`
      );
    }

    for (let step = 1; step <= maxSteps; step++) {
      if (options.signal?.aborted) {
        finalStatus = "blocked";
        findings = "Execution stopped by global abort signal.";
        log("[BugHunter] Aborted by stop signal.");
        break;
      }
      const snapshot = await browser.captureSnapshot(step, screenshotsDir);
      finalScreenshotBase64 = snapshot.screenshotBase64;
      const currentStateSig = snapshotSignature(snapshot);
      const isStalled = Boolean(prevStateSig && currentStateSig === prevStateSig);
      consecutiveStalls = isStalled ? consecutiveStalls + 1 : 0;

      const stallHint = isStalled
        ? `The previous action (${prevActionKey}) did NOT change the URL or visible interactive elements. Choose a different element, scroll, or finish if blocked.`
        : undefined;

      const needsVision =
        !axTreeFirst ||
        !snapshot.ariaSnapshot ||
        snapshot.elements.length === 0 ||
        snapshot.layoutIssues.length > 0 ||
        consecutiveStalls >= 1;
      const attachScreenshot = needsVision && visionCallsUsed < maxVisionCalls;
      if (attachScreenshot && resolvedLlm.provider !== "local-demo") {
        visionCallsUsed += 1;
      }

      const latestMessages: string[] = [
        ...browser.consoleErrors.map((e) => `[console.error step ${e.step}] ${e.text}`),
        ...browser.pageErrors.map((e) => `[pageerror step ${e.step}] ${e.name}: ${e.message}`),
        ...browser.networkFailures.map(
          (n) =>
            `[network ${n.status ?? n.errorText} step ${n.step}] ${n.method} ${n.url}${
              n.responseSnippet ? ` -> ${n.responseSnippet}` : ""
            }`
        ),
      ];

      const action = await decideNextAction({
        llm: resolvedLlm,
        goal: options.goal,
        step,
        maxSteps,
        snapshot,
        history: actions,
        stallHint,
        attachScreenshot,
        diagnostics: {
          consoleErrors: browser.consoleErrors,
          pageErrors: browser.pageErrors,
          networkFailures: browser.networkFailures,
          layoutIssues: browser.layoutIssues,
        },
        recentErrors: {
          consoleErrors: browser.consoleErrors.length,
          pageErrors: browser.pageErrors.length,
          networkFailures: browser.networkFailures.length,
          latestMessages,
        },
      });

      prevStateSig = currentStateSig;
      prevActionKey = `${action.action}:${"id" in action ? action.id : ""}`;

      log(`[Step ${step}/${maxSteps}] ${action.action.toUpperCase()} — ${action.thought}`);

      const urlBefore = snapshot.url;
      const executionResult = await browser.executeAction(action);
      const urlAfter = browser.getCurrentUrl();
      const stepDiag = browser.drainNewDiagnostics();

      // Attach initial-load errors onto Step 1 if any happened during initial navigation
      if (step === 1) {
        stepDiag.consoleErrors.unshift(...initialDiag.consoleErrors);
        stepDiag.pageErrors.unshift(...initialDiag.pageErrors);
        stepDiag.networkFailures.unshift(...initialDiag.networkFailures);
      }

      const targetEl = "id" in action ? snapshot.elements.find((e) => e.id === action.id) : undefined;
      const recordedStep: RecordedActionStep = {
        step,
        url: snapshot.url,
        action,
        selectorHint: targetEl?.selectorHint,
        elementTag: targetEl?.tag,
        elementRole: targetEl?.role,
        elementLabel: targetEl?.label,
        isSelect: targetEl?.tag === "select",
      };
      if (action.action !== "finish") {
        recordedSteps.push(recordedStep);
      }

      actions.push({
        step,
        timestamp: snapshot.timestamp,
        urlBefore,
        urlAfter,
        action,
        recordedStep,
        executionResult,
        screenshotPath: snapshot.screenshotPath,
        newConsoleErrors: stepDiag.consoleErrors,
        newPageErrors: stepDiag.pageErrors,
        newNetworkFailures: stepDiag.networkFailures,
        layoutIssues: snapshot.layoutIssues,
      });

      if (
        stepDiag.consoleErrors.length ||
        stepDiag.pageErrors.length ||
        stepDiag.networkFailures.length
      ) {
        log(
          `  ↳ Captured errors on step ${step}: console=${stepDiag.consoleErrors.length}, pageerror=${stepDiag.pageErrors.length}, network=${stepDiag.networkFailures.length}`
        );
      }

      if (action.action === "finish") {
        finalStatus = action.status;
        findings = action.findings;
        break;
      }

      if (step === maxSteps) {
        // Capture final post-step screenshot for the report
        const endSnap = await browser.captureSnapshot(step + 1, screenshotsDir);
        finalScreenshotBase64 = endSnap.screenshotBase64;
        const anyError =
          browser.consoleErrors.length > 0 ||
          browser.pageErrors.length > 0 ||
          browser.networkFailures.length > 0 ||
          browser.layoutIssues.length > 0;
        finalStatus = anyError ? "bug_found" : "blocked";
        findings = anyError
          ? `Reached max steps (${maxSteps}) after capturing runtime/network/layout anomalies.`
          : `Reached max steps (${maxSteps}) without completing or confirming a defect.`;
      }
    }
  } finally {
    await browser.close();
  }

  const diagnostics = {
    consoleErrors: browser.consoleErrors,
    pageErrors: browser.pageErrors,
    networkFailures: browser.networkFailures,
    layoutIssues: browser.layoutIssues,
  };

  log(`[BugHunter] Synthesizing structured bug report...`);
  const report = await synthesizeBugReport({
    llm: resolvedLlm,
    targetUrl: options.url,
    goal: options.goal,
    finalStatus,
    findings,
    actions,
    diagnostics,
    finalScreenshotBase64,
  });

  let traceZipPath: string | undefined;
  let reproSpecPath: string | undefined;

  if (report.status === "bug_found" && options.autoRepro !== false && !options.signal?.aborted) {
    log(`[BugHunter] Running deterministic auto-repro + trace verification...`);
    try {
      const repro = await replayAndVerifyBug({
        runId,
        targetUrl: options.url,
        goal: options.goal,
        recordedSteps,
        outputDir,
        headless: true,
        viewport: options.viewport,
        storageState: options.storageState,
        ignoreUrlPatterns: options.ignoreUrlPatterns,
        scopePolicy,
        sharedBrowser: options.sharedBrowser,
      });
      traceZipPath = repro.traceZipPath;
      reproSpecPath = repro.reproSpecPath;
      if (repro.reproduced) {
        report.confidence = "confirmed";
      }
    } catch {
      // Auto-repro failure should not discard primary bug report
    }
  }

  let newRegressionsCount: number | undefined;
  let knownBaselineCount: number | undefined;
  if (options.baselinePath) {
    const diff = diffDiagnosticsAgainstBaseline(
      diagnostics,
      options.baselinePath,
      options.scenarioName || options.goal
    );
    newRegressionsCount = diff.newRegressions.length;
    knownBaselineCount = diff.knownBaselineIssues.length;
  }

  const finishedAt = new Date().toISOString();
  const durationMs = Date.now() - startMs;
  const reportPath = path.join(outputDir, "bug-report.md");

  const result: HuntRunResult = {
    runId,
    scenarioName: options.scenarioName,
    tags: options.tags,
    viewport: options.viewport ?? { width: 1280, height: 800 },
    targetUrl: options.url,
    goal: options.goal,
    providerUsed: resolvedLlm.provider,
    modelUsed: resolvedLlm.model,
    startedAt,
    finishedAt,
    durationMs,
    finalStatus: report.status,
    findings,
    reportPath,
    outputDir,
    traceZipPath,
    reproSpecPath,
    visionCallsUsed,
    newRegressionsCount,
    knownBaselineCount,
    actions,
    diagnostics,
    report,
  };

  const sanitizedResult = sanitizeRunResult(result);
  writeMarkdownReport(sanitizedResult);
  log(`[BugHunter] Report written: ${reportPath}`);
  return sanitizedResult;
}
