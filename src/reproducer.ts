import fs from "node:fs";
import path from "node:path";
import type { Browser } from "playwright";
import { BugHunterBrowser } from "./browser.js";
import { redactSecrets, redactUrl } from "./redaction.js";
import type { HuntDiagnostics, RecordedActionStep } from "./schemas.js";
import type { ScopePolicy } from "./security.js";

export interface AutoReproOptions {
  runId: string;
  targetUrl: string;
  goal: string;
  recordedSteps: RecordedActionStep[];
  outputDir: string;
  headless?: boolean;
  viewport?: { width: number; height: number };
  storageState?: string;
  ignoreUrlPatterns?: string[];
  scopePolicy?: ScopePolicy;
  sharedBrowser?: Browser;
}

export interface AutoReproResult {
  reproduced: boolean;
  traceZipPath?: string;
  reproSpecPath?: string;
  reproDiagnostics: HuntDiagnostics;
}

function escapeTsString(s: string): string {
  return JSON.stringify(redactSecrets(s));
}

export function generatePlaywrightSpec(params: {
  runId: string;
  targetUrl: string;
  goal: string;
  recordedSteps: RecordedActionStep[];
}): string {
  const safeUrl = redactUrl(params.targetUrl);
  const lines: string[] = [
    `import { test, expect } from "@playwright/test";`,
    ``,
    `// Auto-generated regression test for Bug Hunter run ${params.runId}`,
    `// Goal: ${redactSecrets(params.goal)}`,
    `test(${escapeTsString(`Repro ${params.runId}: ${params.goal}`)}, async ({ page }) => {`,
    `  const consoleErrors: string[] = [];`,
    `  const pageErrors: string[] = [];`,
    `  const http5xx: string[] = [];`,
    ``,
    `  page.on("console", (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text()); });`,
    `  page.on("pageerror", (err) => pageErrors.push(err.message));`,
    `  page.on("response", (res) => { if (res.status() >= 500) http5xx.push(\`\${res.status()} \${res.url()}\`); });`,
    ``,
    `  await page.goto(${JSON.stringify(safeUrl)}, { waitUntil: "domcontentloaded" });`,
  ];

  for (const step of params.recordedSteps) {
    const act = step.action;
    if (act.action === "finish") continue;
    if (act.action === "scroll") {
      const delta = act.direction === "down" ? 520 : -520;
      lines.push(`  await page.mouse.wheel(0, ${delta});`);
      continue;
    }

    const sel = step.selectorHint;
    if (!sel) continue;
    if (act.action === "click") {
      lines.push(`  await page.locator(${JSON.stringify(sel)}).first().click();`);
    } else if (act.action === "type") {
      if (step.isSelect) {
        lines.push(`  await page.locator(${JSON.stringify(sel)}).first().selectOption({ label: ${JSON.stringify(act.text)} });`);
      } else {
        lines.push(`  await page.locator(${JSON.stringify(sel)}).first().fill(${escapeTsString(act.text)});`);
        if (act.submit) {
          lines.push(`  await page.locator(${JSON.stringify(sel)}).first().press("Enter");`);
        }
      }
    }
    lines.push(`  await page.waitForTimeout(350);`);
  }

  lines.push(``);
  lines.push(`  expect(http5xx, "Unexpected HTTP 5xx responses").toEqual([]);`);
  lines.push(`  expect(pageErrors, "Uncaught page errors").toEqual([]);`);
  lines.push(`  expect(consoleErrors, "Console errors").toEqual([]);`);
  lines.push(`});`);
  lines.push(``);

  return lines.join("\n");
}

/**
 * Deterministically replays recorded steps in a clean isolated Playwright context
 * with tracing enabled (`retain-on-failure`), without calling any LLM.
 */
export async function replayAndVerifyBug(options: AutoReproOptions): Promise<AutoReproResult> {
  const browser = new BugHunterBrowser({
    headless: options.headless ?? true,
    viewport: options.viewport,
    storageState: options.storageState,
    ignoreUrlPatterns: options.ignoreUrlPatterns,
    disableScreenshots: true,
    enableTracing: true,
    scopePolicy: options.scopePolicy,
    sharedBrowser: options.sharedBrowser,
  });

  let reproduced = false;
  let traceZipPath: string | undefined;
  let reproSpecPath: string | undefined;

  try {
    await browser.launch(options.targetUrl);
    const page = (browser as unknown as { page: import("playwright").Page | null }).page;

    if (page) {
      for (const step of options.recordedSteps) {
        const act = step.action;
        if (act.action === "finish") continue;
        if (act.action === "scroll") {
          await page.mouse.wheel(0, act.direction === "down" ? 520 : -520);
          await page.waitForTimeout(300);
          continue;
        }
        if (!step.selectorHint) continue;
        const loc = page.locator(step.selectorHint).first();
        if ((await loc.count()) === 0) continue;

        if (act.action === "click") {
          await loc.click({ timeout: 4000 }).catch(() => {});
        } else if (act.action === "type") {
          if (step.isSelect) {
            await loc.selectOption({ label: act.text }).catch(() => loc.selectOption(act.text)).catch(() => {});
          } else {
            await loc.fill(act.text).catch(() => {});
            if (act.submit) await loc.press("Enter").catch(() => {});
          }
        }
        await page.waitForLoadState("networkidle", { timeout: 2000 }).catch(() => {});
        await page.waitForTimeout(300);
      }

      // Check layout on final state cleanly
      await browser.captureSnapshot(options.recordedSteps.length + 1, options.outputDir).catch(() => {});
    }

    const totalErrors =
      browser.networkFailures.length +
      browser.pageErrors.length +
      browser.consoleErrors.length +
      browser.layoutIssues.length;

    reproduced = totalErrors > 0;
    if (reproduced) {
      const candidateTrace = path.join(options.outputDir, "trace.zip");
      traceZipPath = await browser.stopTracing(candidateTrace);

      const specContent = generatePlaywrightSpec({
        runId: options.runId,
        targetUrl: options.targetUrl,
        goal: options.goal,
        recordedSteps: options.recordedSteps,
      });
      reproSpecPath = path.join(options.outputDir, `repro-${options.runId}.spec.ts`);
      fs.writeFileSync(reproSpecPath, specContent, "utf-8");
    } else {
      await browser.stopTracing(undefined);
    }
  } finally {
    await browser.close();
  }

  return {
    reproduced,
    traceZipPath,
    reproSpecPath,
    reproDiagnostics: {
      consoleErrors: browser.consoleErrors,
      pageErrors: browser.pageErrors,
      networkFailures: browser.networkFailures,
      layoutIssues: browser.layoutIssues,
    },
  };
}
