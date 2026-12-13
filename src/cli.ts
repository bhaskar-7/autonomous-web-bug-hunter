import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { runBugHunt } from "./agent.js";
import { runDeterministicApiChecks } from "./api-runner.js";
import { runAuthSetup } from "./auth-setup.js";
import { updateBaselineFromRuns } from "./baseline.js";
import { runLocalCapacityBenchmark } from "./benchmark.js";
import { sendWebhookAlert } from "./ci-reporters.js";
import { discoverSafeRoutes } from "./discovery.js";
import { runControlledK6Test } from "./k6-runner.js";
import { listSuiteJobs } from "./job-store.js";
import type { ProviderKind } from "./llm.js";
import { cleanupReports } from "./retention.js";
import type { ScopePolicy } from "./security.js";
import { mergeShardReports } from "./shard-merger.js";
import { loadSuiteConfig, resumeBugHuntSuite, runBugHuntSuite } from "./suite.js";
import { runZapSecurityScan } from "./zap-runner.js";

function parseArgs(argv: string[]): { subcommand?: string; flags: Record<string, string | boolean> } {
  const flags: Record<string, string | boolean> = {};
  let subcommand: string | undefined;
  let startIndex = 0;

  if (argv[0] && !argv[0].startsWith("--")) {
    subcommand = argv[0];
    startIndex = 1;
  }

  for (let i = startIndex; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i++;
    }
  }
  return { subcommand, flags };
}

function parseViewport(raw?: string): { width: number; height: number } | undefined {
  if (!raw) return undefined;
  const m = raw.match(/^(\d+)x(\d+)$/i);
  if (!m) throw new Error(`Invalid --viewport "${raw}". Expected WxH (e.g. 1280x800 or 390x844).`);
  return { width: Number(m[1]), height: Number(m[2]) };
}

function splitCsv(raw?: string | boolean): string[] | undefined {
  if (typeof raw !== "string") return undefined;
  const list = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : undefined;
}

function buildCliScope(args: Record<string, string | boolean>): Partial<ScopePolicy> {
  return {
    ...(args.authorized ? { authorized: true } : {}),
    ...(args["allow-local"] ? { allowLocal: true } : {}),
    ...(args["allow-private"] ? { allowPrivateNetwork: true } : {}),
    ...(splitCsv(args["allowed-hosts"]) ? { allowedHosts: splitCsv(args["allowed-hosts"]) } : {}),
    ...(splitCsv(args["allowed-paths"]) ? { allowedPathPrefixes: splitCsv(args["allowed-paths"]) } : {}),
    ...(typeof args["max-requests"] === "string" ? { maxRequestsPerScenario: Number(args["max-requests"]) } : {}),
  };
}

function printUsage(): void {
  console.log(`
Autonomous Web Bug Hunter (Vision LLM + Playwright + Zod)

Modes:
  hunt (default)  npm run hunt -- --url <URL> --goal "<goal>" --authorized [options]
  suite           npm run suite -- --suite suites/sample-suite.json [--shard 1/2] [options]
  resume          npm run suite -- --resume reports/<suite-id> [options]
  merge-shards    npm run merge-shards -- --inputs <dir1,dir2,...> [--out reports]
  auth-setup      npm run auth-setup -- --login-url <URL> --out-state auth.storageState.json --authorized
  jobs            npm run jobs [--out reports]
  discover        npm run discover -- --url <URL> --authorized [--max-pages 5] [--out-suite suite.json]
  api-check       npm run api-check -- --base-url <URL> --openapi <spec.json> --authorized
  k6              npm run k6 -- --url <URL> --authorized --confirm-load-test [--vus 2] [--duration 10]
  zap             npm run zap -- --url <URL> --authorized [--mode passive]
  cleanup         npm run cleanup -- [--max-age-days 7] [--keep 5] [--dry-run]
  benchmark       npm run benchmark

Safety & Scope Options:
  --authorized            Confirm ownership or written authorization for target
  --allow-local           Explicitly permit loopback targets (localhost / 127.0.0.1)
  --allow-private         Explicitly permit RFC1918 private lab IPs
  --allowed-hosts <csv>   Comma-separated allowlist of permitted hostnames
  --allowed-paths <csv>   Comma-separated allowlist of permitted URL path prefixes
  --max-requests <n>      Max network requests per scenario (default: 250)
  --disable-screenshots   Skip saving PNG screenshots (for sensitive routes)
  --allow-external-ai     Confirm transfer of page content to external cloud AI APIs

Browser / Suite Options:
  --url <url>             Target webpage URL
  --goal <text>           Plain-English user goal
  --suite <path>          Path to JSON suite config
  --resume <path>         Resume an incomplete suite from suite-state.json or suite directory
  --shard <i/n>           Run deterministic slice i of n across suite scenarios (e.g. 1/2)
  --concurrency <n>       Worker pool size in suite mode (1-8)
  --viewport <WxH>        Viewport size, e.g. 1280x800 or 390x844
  --storage-state <path>  Playwright storageState.json for authenticated apps
  --ignore <p1,p2>        Comma-separated URL patterns to ignore in error logs
  --provider <name>       auto | gemini | groq | openrouter | ollama | openai-compatible | local-demo
  --model <id>            Override model name (e.g. gemini-2.5-flash, qwen2.5vl)
  --max-steps <n>         Max agent loop steps per scenario (default: 10)
  --headless              Run Chromium headless instead of headed mode
  --fail-on-bugs          Exit with code 2 if any bugs or runner errors occur (CI mode)
  --out <dir>             Output directory for reports (default: ./reports)
`);
}

async function main(): Promise<void> {
  const { subcommand, flags: args } = parseArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    process.exit(0);
  }

  const abortController = new AbortController();
  process.on("SIGINT", () => {
    console.warn("\n[BugHunter] Stop signal (SIGINT) received — aborting gracefully...");
    abortController.abort();
  });

  const cliScope = buildCliScope(args);

  if (subcommand === "jobs") {
    const jobs = listSuiteJobs(typeof args.out === "string" ? args.out : undefined);
    console.log(JSON.stringify(jobs, null, 2));
    return;
  }

  if (subcommand === "merge-shards") {
    const inputs = splitCsv(args.inputs);
    if (!inputs || inputs.length === 0) {
      throw new Error("merge-shards requires --inputs <shardDir1,shardDir2,...>");
    }
    const merged = mergeShardReports({
      shardPaths: inputs,
      suiteName: typeof args.name === "string" ? args.name : undefined,
      outputBaseDir: typeof args.out === "string" ? args.out : undefined,
    });
    console.log(
      JSON.stringify(
        {
          suiteId: merged.suiteId,
          totalScenarios: merged.totalScenarios,
          passedCount: merged.passedCount,
          bugFoundCount: merged.bugFoundCount,
          summaryMarkdownPath: merged.summaryMarkdownPath,
          dashboardHtmlPath: merged.dashboardHtmlPath,
        },
        null,
        2
      )
    );
    if (args["fail-on-bugs"] && (merged.bugFoundCount > 0 || merged.errorCount > 0)) {
      process.exit(2);
    }
    return;
  }

  if (subcommand === "auth-setup") {
    const loginUrl = typeof args["login-url"] === "string" ? args["login-url"] : typeof args.url === "string" ? args.url : undefined;
    if (!loginUrl) throw new Error("auth-setup requires --login-url <URL>");
    const outState =
      typeof args["out-state"] === "string"
        ? args["out-state"]
        : typeof args["storage-state"] === "string"
          ? args["storage-state"]
          : "session.storageState.json";
    const username =
      typeof args.username === "string"
        ? args.username
        : typeof args["username-env"] === "string"
          ? process.env[args["username-env"]]
          : undefined;
    const password =
      typeof args.password === "string"
        ? args.password
        : typeof args["password-env"] === "string"
          ? process.env[args["password-env"]]
          : undefined;

    const authRes = await runAuthSetup({
      loginUrl,
      storageStatePath: outState,
      username,
      password,
      usernameSelector: typeof args["user-selector"] === "string" ? args["user-selector"] : undefined,
      passwordSelector: typeof args["pass-selector"] === "string" ? args["pass-selector"] : undefined,
      submitSelector: typeof args["submit-selector"] === "string" ? args["submit-selector"] : undefined,
      successUrlContains: typeof args["success-url"] === "string" ? args["success-url"] : undefined,
      interactive: Boolean(args.interactive),
      waitSeconds: typeof args["wait-seconds"] === "string" ? Number(args["wait-seconds"]) : undefined,
      headless: args.headless ? true : undefined,
      scope: cliScope,
    });
    console.log(JSON.stringify(authRes, null, 2));
    return;
  }

  if (subcommand === "cleanup") {
    const res = cleanupReports({
      reportsDir: typeof args.out === "string" ? args.out : undefined,
      maxAgeDays: typeof args["max-age-days"] === "string" ? Number(args["max-age-days"]) : 7,
      keepLatest: typeof args.keep === "string" ? Number(args.keep) : 5,
      dryRun: Boolean(args["dry-run"]),
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (subcommand === "benchmark") {
    const res = await runLocalCapacityBenchmark(typeof args.out === "string" ? args.out : undefined);
    console.log(`Benchmark complete: ${res.reportPath}`);
    console.table(res.rows);
    return;
  }

  if (subcommand === "discover") {
    if (typeof args.url !== "string") throw new Error("discover requires --url <URL>");
    const res = await discoverSafeRoutes({
      startUrl: args.url,
      maxPages: typeof args["max-pages"] === "string" ? Number(args["max-pages"]) : 5,
      headless: args.headless ? true : undefined,
      storageState: typeof args["storage-state"] === "string" ? args["storage-state"] : undefined,
      scope: cliScope,
    });
    if (typeof args["out-suite"] === "string") {
      const outFile = path.resolve(args["out-suite"]);
      fs.writeFileSync(outFile, JSON.stringify(res.suggestedSuite, null, 2), "utf-8");
      console.log(`Suggested suite written to: ${outFile}`);
    }
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (subcommand === "api-check") {
    const baseUrl = typeof args["base-url"] === "string" ? args["base-url"] : typeof args.url === "string" ? args.url : undefined;
    if (!baseUrl) throw new Error("api-check requires --base-url <URL>");
    const res = await runDeterministicApiChecks({
      baseUrl,
      openApiSpecPath: typeof args.openapi === "string" ? args.openapi : undefined,
      scope: cliScope,
    });
    console.log(JSON.stringify(res, null, 2));
    if (args["fail-on-bugs"] && res.failedCount > 0) process.exit(2);
    return;
  }

  if (subcommand === "k6") {
    if (typeof args.url !== "string") throw new Error("k6 requires --url <URL>");
    const res = await runControlledK6Test({
      targetUrl: args.url,
      vus: typeof args.vus === "string" ? Number(args.vus) : 2,
      durationSeconds: typeof args.duration === "string" ? Number(args.duration) : 10,
      confirmLoadTest: Boolean(args["confirm-load-test"]),
      scope: cliScope,
      outputDir: typeof args.out === "string" ? args.out : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (args["fail-on-bugs"] && res.exitCode !== 0) process.exit(2);
    return;
  }

  if (subcommand === "zap") {
    if (typeof args.url !== "string") throw new Error("zap requires --url <URL>");
    const mode = args.mode === "active" ? "active" : "passive";
    const res = await runZapSecurityScan({
      targetUrl: args.url,
      mode,
      confirmActiveScan: Boolean(args["confirm-active-scan"]),
      stagingConfirmed: Boolean(args["staging-confirmed"]),
      zapBinaryPath: typeof args["zap-path"] === "string" ? args["zap-path"] : undefined,
      scope: cliScope,
      outputDir: typeof args.out === "string" ? args.out : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  const provider = (typeof args.provider === "string" ? args.provider : "auto") as ProviderKind;
  const model = typeof args.model === "string" ? args.model : undefined;
  const headless = Boolean(args.headless);
  const failOnBugs = Boolean(args["fail-on-bugs"]);
  const failOnNewBugs = Boolean(args["fail-on-new-bugs"]);
  const baselinePath = typeof args.baseline === "string" ? args.baseline : undefined;
  const updateBaseline = Boolean(args["update-baseline"]);
  const allowExternalAi = Boolean(args["allow-external-ai"]);
  const disableScreenshots = Boolean(args["disable-screenshots"]);
  const axTreeFirst = args["no-ax-tree"] ? false : true;
  const maxVisionCalls = typeof args["max-vision-calls"] === "string" ? Number(args["max-vision-calls"]) : 3;
  const autoRepro = args["no-auto-repro"] ? false : true;
  const notifyWebhook = Boolean(args["notify-webhook"]) || process.env.NOTIFY_WEBHOOK === "true";
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL || process.env.SLACK_WEBHOOK_URL;
  const outputBaseDir = typeof args.out === "string" ? args.out : undefined;

  if (typeof args.resume === "string") {
    const summary = await resumeBugHuntSuite(args.resume, {
      headless: args.headless ? true : undefined,
      scope: cliScope,
      baselinePath,
      signal: abortController.signal,
      llm: { provider, model, allowExternalAi },
    });

    if (updateBaseline && baselinePath) {
      updateBaselineFromRuns(summary.results, baselinePath);
    }
    const newRegressions = summary.results.reduce((acc, r) => acc + (r.newRegressionsCount ?? 0), 0);
    if (notifyWebhook && webhookUrl) {
      await sendWebhookAlert({ webhookUrl, summary, newRegressionsCount: baselinePath ? newRegressions : undefined }).catch(() => {});
    }

    console.log("\n=== RESUMED SUITE SUMMARY ===");
    console.log(`Suite:      ${summary.suiteName}`);
    console.log(`Passed:     ${summary.passedCount}/${summary.totalScenarios}`);
    console.log(`Bugs Found: ${summary.bugFoundCount}`);
    console.log(`Errors:     ${summary.errorCount}`);
    console.log(`Markdown:   ${summary.summaryMarkdownPath}`);
    console.log(`Dashboard:  ${summary.dashboardHtmlPath}`);

    if (failOnNewBugs && baselinePath) {
      if (newRegressions > 0 || summary.errorCount > 0) process.exit(2);
    } else if (failOnBugs && (summary.bugFoundCount > 0 || summary.errorCount > 0)) {
      process.exit(2);
    }
    return;
  }

  if (typeof args.suite === "string") {
    const cfg = loadSuiteConfig(args.suite);
    if (typeof args.concurrency === "string") {
      cfg.concurrency = Number(args.concurrency);
    }
    if (disableScreenshots) cfg.disableScreenshots = true;
    if (args["no-ax-tree"]) cfg.axTreeFirst = false;
    if (typeof args["max-vision-calls"] === "string") cfg.maxVisionCalls = maxVisionCalls;
    if (args["no-auto-repro"]) cfg.autoRepro = false;

    let shard: { index: number; total: number } | undefined;
    if (typeof args.shard === "string") {
      const m = args.shard.match(/^(\d+)\/(\d+)$/);
      if (!m) throw new Error(`Invalid --shard "${args.shard}". Expected i/n (e.g. 1/2).`);
      shard = { index: Number(m[1]), total: Number(m[2]) };
    }

    const summary = await runBugHuntSuite({
      config: cfg,
      headless: args.headless ? true : undefined,
      outputBaseDir,
      scope: cliScope,
      shard,
      baselinePath,
      signal: abortController.signal,
      llm: { provider, model, allowExternalAi: allowExternalAi || cfg.allowExternalAi },
    });

    if (updateBaseline && baselinePath) {
      const bRes = updateBaselineFromRuns(summary.results, baselinePath);
      console.log(`Baseline updated: +${bRes.addedCount} (total ${bRes.totalCount}) -> ${bRes.baselinePath}`);
    }

    const newRegressions = summary.results.reduce((acc, r) => acc + (r.newRegressionsCount ?? 0), 0);
    if (notifyWebhook && webhookUrl) {
      await sendWebhookAlert({ webhookUrl, summary, newRegressionsCount: baselinePath ? newRegressions : undefined }).catch(() => {});
    }

    console.log("\n=== SUITE SUMMARY ===");
    console.log(`Suite:      ${summary.suiteName}`);
    console.log(`Passed:     ${summary.passedCount}/${summary.totalScenarios}`);
    console.log(`Bugs Found: ${summary.bugFoundCount}`);
    console.log(`Errors:     ${summary.errorCount}`);
    console.log(`Markdown:   ${summary.summaryMarkdownPath}`);
    console.log(`Dashboard:  ${summary.dashboardHtmlPath}`);

    if ((failOnNewBugs || cfg.failOnNewBugs) && baselinePath) {
      if (newRegressions > 0 || summary.errorCount > 0) process.exit(2);
    } else if (failOnBugs && (summary.bugFoundCount > 0 || summary.errorCount > 0)) {
      process.exit(2);
    }
    return;
  }

  if (!args.url || !args.goal) {
    printUsage();
    process.exit(1);
  }

  const result = await runBugHunt({
    url: String(args.url),
    goal: String(args.goal),
    maxSteps: typeof args["max-steps"] === "string" ? Number(args["max-steps"]) : 10,
    headless,
    viewport: parseViewport(typeof args.viewport === "string" ? args.viewport : undefined),
    storageState: typeof args["storage-state"] === "string" ? args["storage-state"] : undefined,
    ignoreUrlPatterns: splitCsv(args.ignore),
    disableScreenshots,
    axTreeFirst,
    maxVisionCalls,
    autoRepro,
    baselinePath,
    scope: cliScope,
    signal: abortController.signal,
    outputBaseDir,
    llm: { provider, model, allowExternalAi },
  });

  if (updateBaseline && baselinePath) {
    updateBaselineFromRuns([result], baselinePath);
  }

  console.log("\n=== BUG HUNT SUMMARY ===");
  console.log(`Status:   ${result.finalStatus}`);
  console.log(`Severity: ${result.report.severity} (${result.report.confidence})`);
  console.log(`Title:    ${result.report.title}`);
  console.log(`Report:   ${result.reportPath}`);

  if (failOnNewBugs && baselinePath) {
    if ((result.newRegressionsCount ?? 0) > 0) process.exit(2);
  } else if (failOnBugs && result.finalStatus === "bug_found") {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error("Fatal error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
