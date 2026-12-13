import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runBugHunt } from "../src/agent.js";
import { loadOpenApiInventory, runDeterministicApiChecks } from "../src/api-runner.js";
import { ensureAuthStorageState, runAuthSetup } from "../src/auth-setup.js";
import { diffDiagnosticsAgainstBaseline, updateBaselineFromRuns } from "../src/baseline.js";
import { BugHunterBrowser } from "../src/browser.js";
import { formatJunitXml, formatSarifReport, sendWebhookAlert } from "../src/ci-reporters.js";
import { startDemoStore } from "../src/demo-site.js";
import { deduplicateDiagnostics, shouldIgnoreUrl } from "../src/diagnostics.js";
import { discoverSafeRoutes } from "../src/discovery.js";
import { buildControlledK6Script, findK6Binary, runControlledK6Test } from "../src/k6-runner.js";
import { listSuiteJobs, loadSuiteJobState, saveSuiteJobStateAtomic, shardScenarios } from "../src/job-store.js";
import { extractJsonString, resolveLLMConfig } from "../src/llm.js";
import { redactJsonValue, redactSecrets, redactUrl } from "../src/redaction.js";
import { cleanupReports } from "../src/retention.js";
import { AgentActionSchema, BugReportSchema } from "../src/schemas.js";
import { classifyIpAddress, validateDestinationUrl } from "../src/security.js";
import { mergeShardReports } from "../src/shard-merger.js";
import { resumeBugHuntSuite, runBugHuntSuite } from "../src/suite.js";
import { normalizeZapJsonAlerts, runZapSecurityScan } from "../src/zap-runner.js";

test("AgentActionSchema validates all 4 bounded actions and rejects invalid ones", () => {
  const click = AgentActionSchema.parse({ action: "click", id: 3, thought: "Click filter button" });
  assert.equal(click.action, "click");
  assert.equal(click.id, 3);

  const type = AgentActionSchema.parse({ action: "type", id: 2, text: "Under $50", thought: "Select price" });
  assert.equal(type.action, "type");
  assert.equal(type.submit, false);

  const scroll = AgentActionSchema.parse({ action: "scroll", direction: "down", thought: "View more items" });
  assert.equal(scroll.direction, "down");

  const finish = AgentActionSchema.parse({
    action: "finish",
    status: "bug_found",
    findings: "HTTP 500 on filter",
    thought: "Done",
  });
  assert.equal(finish.status, "bug_found");

  assert.throws(() =>
    AgentActionSchema.parse({ action: "navigate", url: "https://evil.test", thought: "Not allowed" })
  );
});

test("extractJsonString strips markdown fences cleanly", () => {
  const raw = "Here is the action:\n```json\n{\"action\":\"scroll\",\"direction\":\"down\",\"thought\":\"check\"}\n```";
  const parsed = AgentActionSchema.parse(JSON.parse(extractJsonString(raw)));
  assert.equal(parsed.action, "scroll");
});

test("BugReportSchema validates structured report payload", () => {
  const report = BugReportSchema.parse({
    title: "Price filter crashes with HTTP 500",
    severity: "High",
    status: "bug_found",
    summary: "Selecting Under $50 triggers a 500 and uncaught TypeError.",
    stepsToReproduce: ["Open store", "Select Under $50"],
    actualBehavior: "HTTP 500 and uncaught TypeError",
    expectedBehavior: "Products under $50 are displayed",
  });
  assert.equal(report.severity, "High");
});

test("resolveLLMConfig falls back to zero-cost local-demo when no keys are set", () => {
  const prevGemini = process.env.GEMINI_API_KEY;
  const prevGroq = process.env.GROQ_API_KEY;
  const prevOpenRouter = process.env.OPENROUTER_API_KEY;
  const prevBaseUrl = process.env.LLM_BASE_URL;
  const prevProvider = process.env.LLM_PROVIDER;

  delete process.env.GEMINI_API_KEY;
  delete process.env.GROQ_API_KEY;
  delete process.env.OPENROUTER_API_KEY;
  delete process.env.LLM_BASE_URL;
  delete process.env.LLM_PROVIDER;

  try {
    const cfg = resolveLLMConfig({ provider: "auto" });
    assert.equal(cfg.provider, "local-demo");
  } finally {
    if (prevGemini) process.env.GEMINI_API_KEY = prevGemini;
    if (prevGroq) process.env.GROQ_API_KEY = prevGroq;
    if (prevOpenRouter) process.env.OPENROUTER_API_KEY = prevOpenRouter;
    if (prevBaseUrl) process.env.LLM_BASE_URL = prevBaseUrl;
    if (prevProvider) process.env.LLM_PROVIDER = prevProvider;
  }
});

test("End-to-end Playwright bug hunt catches injected filter 500, cart 422, pageerror, console error, and broken image", async () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-test-"));
  const server = await startDemoStore(0);

  try {
    const result = await runBugHunt({
      url: server.url,
      goal: "Filter products by price under $50 and add one to cart",
      maxSteps: 6,
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
    });

    assert.equal(result.finalStatus, "bug_found");
    assert.ok(result.actions.length >= 2, "Expected at least 2 agent steps");
    assert.ok(result.diagnostics.networkFailures.some((n) => n.status === 500), "Should capture HTTP 500 from /api/products");
    assert.ok(result.diagnostics.networkFailures.some((n) => n.status === 404), "Should capture HTTP 404 broken image");
    assert.ok(result.diagnostics.consoleErrors.length >= 1, "Should capture console.error");
    assert.ok(result.diagnostics.pageErrors.length >= 1, "Should capture uncaught TypeError pageerror");
    assert.ok(
      result.diagnostics.layoutIssues.some((l) => l.kind === "broken_image"),
      "Should detect broken_image layout issue"
    );

    assert.ok(fs.existsSync(result.reportPath), "bug-report.md should exist");
    const md = fs.readFileSync(result.reportPath, "utf-8");
    assert.ok(md.includes("## Steps to Reproduce"), "Markdown should include Steps to Reproduce");
    assert.ok(md.includes("## Actual vs. Expected Behavior"), "Markdown should include Actual vs Expected");
    assert.ok(md.includes("screenshots/step-01.png"), "Markdown should embed annotated screenshot");

    for (const action of result.actions) {
      assert.ok(fs.existsSync(action.screenshotPath), `Screenshot should exist: ${action.screenshotPath}`);
    }
  } finally {
    await server.close();
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("deduplicateDiagnostics and shouldIgnoreUrl collapse noisy duplicates", () => {
  assert.equal(shouldIgnoreUrl("https://www.google-analytics.com/g/collect", ["*google-analytics*"]), true);
  assert.equal(shouldIgnoreUrl("https://shop.local/api/cart", ["*google-analytics*"]), false);

  const deduped = deduplicateDiagnostics(
    {
      consoleErrors: [
        { timestamp: "t1", step: 1, type: "error", text: "Failed to fetch" },
        { timestamp: "t2", step: 2, type: "error", text: "Failed to fetch" },
      ],
      pageErrors: [],
      networkFailures: [
        {
          timestamp: "t1",
          step: 1,
          kind: "http_error",
          method: "GET",
          url: "http://127.0.0.1:4000/api/products?maxPrice=50&cb=111",
          status: 500,
        },
        {
          timestamp: "t2",
          step: 2,
          kind: "http_error",
          method: "GET",
          url: "http://127.0.0.1:4000/api/products?maxPrice=50&cb=222",
          status: 500,
        },
      ],
      layoutIssues: [],
    },
    "Filter Flow"
  );

  assert.equal(deduped.length, 2);
  assert.equal(deduped[0].occurrences, 2);
  assert.deepEqual(deduped[0].scenarios, ["Filter Flow"]);
});

test("Concurrent medium-scale suite runs multiple viewports, finds mobile overflow + clean pass, and builds HTML & MD reports", async () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-suite-"));
  const server = await startDemoStore(0);

  try {
    const summary = await runBugHuntSuite({
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
      config: {
        name: "Test Concurrent Suite",
        concurrency: 2,
        failOnBugs: true,
        ignoreUrlPatterns: [],
        scenarios: [
          {
            name: "Clean Search Smoke",
            url: `${server.url}/?clean=1`,
            goal: "Search for charger and verify results",
            maxSteps: 4,
            viewport: { width: 1280, height: 800 },
          },
          {
            name: "Mobile Overflow Check",
            url: `${server.url}/?clean=1`,
            goal: "Check mobile responsive layout and horizontal overflow",
            maxSteps: 3,
            viewport: { width: 390, height: 844 },
          },
          {
            name: "Filter Regression",
            url: server.url,
            goal: "Filter products by price under $50 and add one to cart",
            maxSteps: 5,
            viewport: { width: 1280, height: 800 },
          },
        ],
      },
    });

    assert.equal(summary.totalScenarios, 3);
    assert.equal(summary.passedCount, 1);
    assert.equal(summary.bugFoundCount, 2);
    assert.equal(summary.errorCount, 0);

    assert.ok(fs.existsSync(summary.summaryMarkdownPath), "suite-summary.md should exist");
    assert.ok(fs.existsSync(summary.summaryJsonPath), "suite-summary.json should exist");
    assert.ok(fs.existsSync(summary.dashboardHtmlPath), "index.html dashboard should exist");

    const html = fs.readFileSync(summary.dashboardHtmlPath, "utf-8");
    assert.ok(html.includes("Test Concurrent Suite"));
    assert.ok(html.includes("Deduplicated Defects Across Suite"));
  } finally {
    await server.close();
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Security policy blocks unauthorized remote targets, loopback without allowLocal, private IPs, and cloud metadata", async () => {
  const remoteNoAuth = await validateDestinationUrl("https://example.com/", {
    authorized: false,
    allowLocal: false,
    allowedHosts: ["example.com"],
  });
  assert.equal(remoteNoAuth.allowed, false);
  assert.match(remoteNoAuth.reason || "", /authorization/i);

  const loopbackBlocked = await validateDestinationUrl("http://127.0.0.1:4000/", {
    authorized: true,
    allowLocal: false,
    allowedHosts: ["127.0.0.1"],
  });
  assert.equal(loopbackBlocked.allowed, false);

  const metadataBlocked = await validateDestinationUrl("http://169.254.169.254/latest/meta-data/", {
    authorized: true,
    allowLocal: true,
    allowPrivateNetwork: true,
    allowedHosts: ["169.254.169.254"],
  });
  assert.equal(metadataBlocked.allowed, false);

  const privateBlocked = await validateDestinationUrl("http://10.0.0.5/admin", {
    authorized: true,
    allowLocal: true,
    allowedHosts: ["10.0.0.5"],
  });
  assert.equal(privateBlocked.allowed, false);

  assert.equal(classifyIpAddress("::ffff:127.0.0.1"), "loopback");
  assert.equal(classifyIpAddress("::ffff:169.254.169.254"), "metadata");
  assert.equal(classifyIpAddress("fe80::1"), "metadata");
  assert.equal(classifyIpAddress("192.168.1.50"), "private");
});

test("Playwright SSRF gate blocks redirect to metadata IP and out-of-scope hosts", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/redirect-ssrf") {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><body><img src='https://evil-third-party.example/track.png' /></body></html>");
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const port = (srv.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const browser = new BugHunterBrowser({
    headless: true,
    scopePolicy: {
      authorized: true,
      allowLocal: true,
      allowedHosts: ["127.0.0.1"],
      maxRequestsPerScenario: 20,
    },
  });

  try {
    await browser.launch(baseUrl);
    assert.ok(
      browser.blockedRequests.some((b) => b.url.includes("evil-third-party.example")),
      "Out-of-scope image request should be blocked"
    );

    const ssrfBrowser = new BugHunterBrowser({
      headless: true,
      scopePolicy: {
        authorized: true,
        allowLocal: true,
        allowedHosts: ["127.0.0.1"],
      },
    });
    try {
      await assert.rejects(
        () => ssrfBrowser.launch(`${baseUrl}/redirect-ssrf`),
        /Scope\/SSRF|blocked|net::ERR_BLOCKED_BY_CLIENT/i
      );
      assert.ok(
        ssrfBrowser.blockedRequests.some((b) => b.reason.includes("Redirect SSRF/scope block")),
        "Should record blocked redirect SSRF reason"
      );
    } finally {
      await ssrfBrowser.close();
    }
  } finally {
    await browser.close();
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test("Secret redaction strips headers, JWTs, API keys, query tokens, and JSON fields; password input is masked in snapshots", async () => {
  const text =
    'Authorization: Bearer super.secret.jwt\nCookie: sid=abc123\nURL: https://app.test/cb?token=secret123&ok=1\n{"password":"hunter2","safe":"yes"}';
  const redacted = redactSecrets(text);
  assert.ok(!redacted.includes("super.secret.jwt"));
  assert.ok(!redacted.includes("sid=abc123"));
  assert.ok(!redacted.includes("secret123"));
  assert.ok(!redacted.includes("hunter2"));
  assert.ok(redacted.includes("ok=1"));

  assert.equal(redactUrl("https://app.test/login?code=mysecret&page=2"), "https://app.test/login?code=REDACTED&page=2");

  const obj = redactJsonValue({ apiKey: "AIzaSySecret123456789012345", nested: { token: "t1", ok: true } });
  assert.equal(obj.apiKey, "[REDACTED]");
  assert.equal(obj.nested.token, "[REDACTED]");
  assert.equal(obj.nested.ok, true);

  // Verify password input masking & disableScreenshots=true
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end('<html><body><input id="pw" type="password" value="TopSecretPass!" aria-label="Password" /></body></html>');
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const port = (srv.address() as AddressInfo).port;
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-mask-"));

  const browser = new BugHunterBrowser({
    headless: true,
    disableScreenshots: true,
    scopePolicy: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
  });

  try {
    await browser.launch(`http://127.0.0.1:${port}`);
    const snap = await browser.captureSnapshot(1, tmpOut);
    assert.equal(snap.elements[0].value, "[MASKED]");
    assert.equal(snap.screenshotPath, "");
    assert.equal(snap.screenshotBase64, "");
  } finally {
    await browser.close();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("External cloud AI providers require explicit allowExternalAi opt-in", () => {
  assert.throws(
    () => resolveLLMConfig({ provider: "gemini", apiKey: "fake-key-for-test", allowExternalAi: false }),
    /blocked by default/i
  );
  const allowed = resolveLLMConfig({ provider: "gemini", apiKey: "fake-key-for-test", allowExternalAi: true });
  assert.equal(allowed.provider, "gemini");
  assert.equal(allowed.isExternalCloud, true);
});

test("OpenAPI inventory and deterministic API assertions validate status, JSON fields, and catch 500s", async () => {
  const inv = loadOpenApiInventory(path.resolve("suites/demo-openapi.json"));
  assert.equal(inv.endpoints.length, 3);

  const server = await startDemoStore(0);
  try {
    const report = await runDeterministicApiChecks({
      baseUrl: server.url,
      openApiSpecPath: path.resolve("suites/demo-openapi.json"),
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
    });
    assert.equal(report.totalChecks, 2); // Only safe GETs auto-generated
    assert.equal(report.passedCount, 2);

    const customReport = await runDeterministicApiChecks({
      baseUrl: server.url,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      assertions: [
        {
          name: "Health JSON check",
          method: "GET",
          path: "/api/health",
          expectedStatus: 200,
          requiredJsonFields: ["ok", "service"],
        },
        {
          name: "Price filter regression",
          method: "GET",
          path: "/api/products?maxPrice=50",
          expectedStatus: 200,
          requiredJsonFields: ["products"],
        },
      ],
    });
    assert.equal(customReport.passedCount, 1);
    assert.equal(customReport.failedCount, 1);
    assert.match(customReport.results[1].failures[0], /Expected HTTP 200, got HTTP 500/);
  } finally {
    await server.close();
  }
});

test("Safe discovery crawls same-origin routes and skips destructive logout links", async () => {
  const server = await startDemoStore(0);
  try {
    const discovery = await discoverSafeRoutes({
      startUrl: server.url,
      maxPages: 4,
      headless: true,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
    });

    assert.ok(discovery.visitedRoutes.some((r) => r.url.endsWith("/about")));
    assert.ok(!discovery.visitedRoutes.some((r) => r.url.includes("logout")));
    assert.ok(
      discovery.visitedRoutes[0].skippedDestructiveLinks.some((l) => l.includes("/logout")),
      "Should record skipped /logout link"
    );
    assert.ok(discovery.suggestedSuite.scenarios.length >= 2);
  } finally {
    await server.close();
  }
});

test("Controlled k6 wrapper requires confirmation and enforces thresholds (plus live k6.exe check if installed)", async () => {
  await assert.rejects(
    () =>
      runControlledK6Test({
        targetUrl: "http://127.0.0.1:4173/api/health",
        confirmLoadTest: false,
      }),
    /disabled by default/i
  );

  const script = buildControlledK6Script({
    targetUrl: "http://127.0.0.1:4173/api/health",
    vus: 2,
    durationSeconds: 3,
    maxErrorRate: 0.1,
    maxP95Ms: 2000,
  });
  assert.ok(script.includes("abortOnFail: true"));

  const k6Path = findK6Binary();
  if (k6Path && fs.existsSync(k6Path)) {
    const server = await startDemoStore(0);
    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-k6-"));
    try {
      const k6Res = await runControlledK6Test({
        targetUrl: `${server.url}/api/health`,
        vus: 1,
        durationSeconds: 2,
        confirmLoadTest: true,
        outputDir: tmpOut,
        k6BinaryPath: k6Path,
        scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      });
      assert.equal(k6Res.exitCode, 0);
      assert.ok(k6Res.requestsTotal >= 1);
      assert.ok(fs.existsSync(k6Res.reportMarkdownPath));
    } finally {
      await server.close();
      fs.rmSync(tmpOut, { recursive: true, force: true });
    }
  }
});

test("OWASP ZAP wrapper blocks unconfirmed active scans and marks alerts as observed leads", async () => {
  await assert.rejects(
    () =>
      runZapSecurityScan({
        targetUrl: "http://127.0.0.1:4173",
        mode: "active",
        confirmActiveScan: false,
        stagingConfirmed: false,
        scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      }),
    /active scanning is disabled by default/i
  );

  const alerts = normalizeZapJsonAlerts({
    site: [
      {
        alerts: [
          {
            alert: "Missing Anti-clickjacking Header",
            riskdesc: "Medium (Medium)",
            confidence: "Medium",
            desc: "<p>X-Frame-Options header is not included</p>",
            instances: [{ uri: "http://127.0.0.1:4173/?token=secret123" }],
          },
        ],
      },
    ],
  });
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].validationStatus, "observed");
  assert.ok(!alerts[0].url.includes("secret123"));
});

test("cleanupReports enforces retention keepLatest and maxAgeDays", () => {
  const tmpReports = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-clean-"));
  try {
    const dirA = path.join(tmpReports, "hunt-old-1");
    const dirB = path.join(tmpReports, "hunt-old-2");
    const dirC = path.join(tmpReports, "hunt-new-3");
    fs.mkdirSync(dirA);
    fs.mkdirSync(dirB);
    fs.mkdirSync(dirC);

    const oldTime = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000);
    fs.utimesSync(dirA, oldTime, oldTime);
    fs.utimesSync(dirB, oldTime, oldTime);

    const res = cleanupReports({ reportsDir: tmpReports, maxAgeDays: 7, keepLatest: 1 });
    assert.equal(res.inspectedCount, 3);
    assert.equal(res.deletedCount, 2);
    assert.equal(res.keptCount, 1);
    assert.equal(fs.existsSync(dirC), true);
  } finally {
    fs.rmSync(tmpReports, { recursive: true, force: true });
  }
});

test("Persistent suite job state supports resume without re-running completed scenarios and deterministic sharding", async () => {
  const server = await startDemoStore(0);
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-resume-"));

  try {
    // 1. Verify deterministic sharding splits 3 scenarios into 2 + 1 with zero overlap
    const allScenarios = [
      { name: "S1", url: `${server.url}/?clean=1`, goal: "Search for charger", maxSteps: 4 },
      { name: "S2", url: `${server.url}/?clean=1`, goal: "Check mobile layout", maxSteps: 3, viewport: { width: 390, height: 844 } },
      { name: "S3", url: server.url, goal: "Filter products by price under $50", maxSteps: 4 },
    ];
    const shard1 = shardScenarios(allScenarios, 1, 2);
    const shard2 = shardScenarios(allScenarios, 2, 2);
    assert.deepEqual(shard1.map((s) => s.name), ["S1", "S3"]);
    assert.deepEqual(shard2.map((s) => s.name), ["S2"]);

    // 2. Run initial 2-scenario suite
    const initial = await runBugHuntSuite({
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
      config: {
        name: "Resumable Suite Test",
        concurrency: 1,
        failOnBugs: false,
        ignoreUrlPatterns: [],
        scenarios: allScenarios.slice(0, 2),
      },
    });

    const statePath = path.join(initial.outputDir, "suite-state.json");
    assert.ok(fs.existsSync(statePath), "suite-state.json should exist");

    // Simulate interruption on scenario 2 by marking it back to 'running' (interrupted)
    const state = loadSuiteJobState(statePath);
    assert.equal(state.scenarios[0].attempts, 1);
    assert.equal(state.scenarios[1].attempts, 1);
    state.scenarios[1].status = "running";
    saveSuiteJobStateAtomic(state);

    const jobsBefore = listSuiteJobs(tmpOut);
    assert.equal(jobsBefore.length, 1);
    assert.equal(jobsBefore[0].completed, 1);
    assert.equal(jobsBefore[0].pendingOrFailed, 1);

    // 3. Resume suite: S1 should NOT re-run (attempts stays 1), S2 should re-run (attempts becomes 2)
    const resumed = await resumeBugHuntSuite(initial.outputDir, {
      headless: true,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
    });

    assert.equal(resumed.totalScenarios, 2);
    assert.equal(resumed.passedCount, 1);
    assert.equal(resumed.bugFoundCount, 1);

    const afterState = loadSuiteJobState(statePath);
    assert.equal(afterState.scenarios[0].attempts, 1, "Completed scenario must not re-run on resume");
    assert.equal(afterState.scenarios[1].attempts, 2, "Interrupted scenario must run on resume");
    assert.equal(afterState.scenarios[1].status, "completed");
  } finally {
    await server.close();
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Shadow DOM, same-scope iframe, and multi-tab popups are indexed, clickable, and scope-enforced", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/embed") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(
        `<!doctype html><html><body><button id="frame-btn" onclick="document.body.dataset.f='ok';this.textContent='Frame Clicked'">Frame Action</button></body></html>`
      );
      return;
    }
    if (req.url === "/popup") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Popup Tab</title></head><body><button id="pop-btn">Popup Button</button></body></html>`);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html><html><body>
      <custom-widget id="cw"></custom-widget>
      <iframe src="/embed" style="width:260px;height:80px;border:1px solid #ccc;"></iframe>
      <a id="tab-link" href="/popup" target="_blank">Open Tab</a>
      <script>
        const host = document.getElementById("cw");
        const shadow = host.attachShadow({ mode: "open" });
        shadow.innerHTML = '<button id="shadow-btn">Shadow Action</button>';
        shadow.getElementById("shadow-btn").addEventListener("click", (e) => {
          e.target.textContent = "Shadow Clicked";
        });
      </script>
    </body></html>`);
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const port = (srv.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-shadow-"));

  const browser = new BugHunterBrowser({
    headless: true,
    disableScreenshots: true,
    scopePolicy: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
  });

  try {
    await browser.launch(baseUrl);
    const snap1 = await browser.captureSnapshot(1, tmpOut);

    const shadowEl = snap1.elements.find((e) => e.label === "Shadow Action");
    const frameEl = snap1.elements.find((e) => e.label === "Frame Action");
    const tabLink = snap1.elements.find((e) => e.label === "Open Tab");

    assert.ok(shadowEl, "Should detect button inside open Shadow DOM");
    assert.ok(frameEl, "Should detect button inside same-scope iframe");
    assert.ok(tabLink, "Should detect target=_blank link");

    await browser.executeAction({ action: "click", id: shadowEl.id, thought: "Click shadow button" });
    await browser.executeAction({ action: "click", id: frameEl.id, thought: "Click iframe button" });

    const snap2 = await browser.captureSnapshot(2, tmpOut);
    assert.ok(snap2.elements.some((e) => e.label === "Shadow Clicked"), "Shadow DOM click should update state");
    assert.ok(snap2.elements.some((e) => e.label === "Frame Clicked"), "Iframe click should update state");

    const updatedTabLink = snap2.elements.find((e) => e.label === "Open Tab");
    assert.ok(updatedTabLink);
    await browser.executeAction({ action: "click", id: updatedTabLink.id, thought: "Open popup tab" });

    assert.equal(browser.getTabCount(), 2, "Should track newly opened tab");
    assert.ok(browser.getCurrentUrl().endsWith("/popup"), "Active page should switch to newly opened tab");

    const snap3 = await browser.captureSnapshot(3, tmpOut);
    assert.ok(snap3.elements.some((e) => e.label === "Popup Button"), "Should inspect elements on new popup tab");
  } finally {
    await browser.close();
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("AXTree snapshot and Auto-Repro generate trace.zip, repro .spec.ts, and upgrade confidence to confirmed", async () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-repro-"));
  const server = await startDemoStore(0);

  try {
    // Verify AXTree (ariaSnapshot) & selectorHint extraction directly
    const browser = new BugHunterBrowser({
      headless: true,
      disableScreenshots: true,
      scopePolicy: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
    });
    await browser.launch(server.url);
    const snap = await browser.captureSnapshot(1, tmpOut);
    assert.ok(snap.ariaSnapshot && snap.ariaSnapshot.length > 10, "Should extract AXTree ariaSnapshot YAML");
    assert.ok(snap.elements.some((e) => Boolean(e.selectorHint)), "Should record deterministic selectorHint");
    await browser.close();

    // Verify Auto-Repro creates trace.zip + .spec.ts and confirms bug
    const result = await runBugHunt({
      url: server.url,
      goal: "Filter products by price under $50 and add one to cart",
      maxSteps: 5,
      headless: true,
      autoRepro: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
    });

    assert.equal(result.finalStatus, "bug_found");
    assert.equal(result.report.confidence, "confirmed");
    assert.ok(result.traceZipPath && fs.existsSync(result.traceZipPath), "trace.zip should exist on failure");
    assert.ok(result.reproSpecPath && fs.existsSync(result.reproSpecPath), "repro .spec.ts should exist");

    const specText = fs.readFileSync(result.reproSpecPath!, "utf-8");
    assert.ok(specText.includes("@playwright/test"));
    assert.ok(specText.includes("expect(http5xx"));
  } finally {
    await server.close();
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Zero-cost baseline diffing separates known issues from new regressions", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-base-"));
  const baselinePath = path.join(tmpDir, "baseline-fingerprints.json");

  try {
    const knownDiag = {
      consoleErrors: [{ timestamp: "t1", step: 1, type: "error", text: "Known warning" }],
      pageErrors: [],
      networkFailures: [],
      layoutIssues: [],
    };

    const fakeRun = {
      runId: "r1",
      targetUrl: "http://127.0.0.1",
      goal: "Smoke",
      providerUsed: "local-demo",
      modelUsed: "v1",
      startedAt: "t1",
      finishedAt: "t2",
      durationMs: 100,
      finalStatus: "bug_found" as const,
      findings: "Known",
      reportPath: "r.md",
      outputDir: tmpDir,
      actions: [],
      diagnostics: knownDiag,
      report: BugReportSchema.parse({
        title: "Known issue",
        severity: "Low",
        status: "bug_found",
        summary: "Known issue",
        stepsToReproduce: ["Step 1"],
        actualBehavior: "Known",
        expectedBehavior: "Clean",
      }),
    };

    const upd = updateBaselineFromRuns([fakeRun], baselinePath);
    assert.equal(upd.addedCount, 1);

    const diffKnown = diffDiagnosticsAgainstBaseline(knownDiag, baselinePath, "Smoke");
    assert.equal(diffKnown.newRegressions.length, 0);
    assert.equal(diffKnown.knownBaselineIssues.length, 1);

    const withNewBug = {
      ...knownDiag,
      pageErrors: [{ timestamp: "t2", step: 2, name: "TypeError", message: "Brand new regression!" }],
    };
    const diffNew = diffDiagnosticsAgainstBaseline(withNewBug, baselinePath, "Smoke");
    assert.equal(diffNew.newRegressions.length, 1);
    assert.equal(diffNew.knownBaselineIssues.length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CI reporters emit SARIF 2.1.0, JUnit XML, and send redacted webhook alerts", async () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-ci-"));
  const server = await startDemoStore(0);
  let webhookReceived = "";

  const hookSrv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      webhookReceived = Buffer.concat(chunks).toString("utf-8");
      res.writeHead(204);
      res.end();
    });
  });
  await new Promise<void>((resolve) => hookSrv.listen(0, "127.0.0.1", () => resolve()));
  const hookPort = (hookSrv.address() as AddressInfo).port;

  try {
    const summary = await runBugHuntSuite({
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
      config: {
        name: "CI Reporter Suite",
        concurrency: 1,
        failOnBugs: false,
        ignoreUrlPatterns: [],
        scenarios: [
          {
            name: "Filter Bug",
            url: server.url,
            goal: "Filter products by price under $50",
            maxSteps: 4,
          },
        ],
      },
    });

    const sarifPath = path.join(summary.outputDir, "suite-results.sarif");
    const junitPath = path.join(summary.outputDir, "junit.xml");
    assert.ok(fs.existsSync(sarifPath), "suite-results.sarif should be emitted");
    assert.ok(fs.existsSync(junitPath), "junit.xml should be emitted");

    const sarif = formatSarifReport(summary) as { version: string; runs: Array<{ results: unknown[] }> };
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length >= 1);

    const junit = formatJunitXml(summary);
    assert.ok(junit.includes("<testsuites") && junit.includes("<failure"));

    const hookRes = await sendWebhookAlert({
      webhookUrl: `http://127.0.0.1:${hookPort}/webhook`,
      summary,
    });
    assert.equal(hookRes.sent, true);
    assert.ok(webhookReceived.includes("CI Reporter Suite"));
  } finally {
    await server.close();
    hookSrv.closeAllConnections?.();
    await new Promise<void>((resolve) => hookSrv.close(() => resolve()));
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Cross-shard report merger combines multiple shards into unified MD, JSON, and HTML reports", async () => {
  const server = await startDemoStore(0);
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-merge-"));

  try {
    const config = {
      name: "Sharded Suite",
      concurrency: 1,
      failOnBugs: false,
      ignoreUrlPatterns: [],
      scenarios: [
        { name: "Clean Search", url: `${server.url}/?clean=1`, goal: "Search for charger", maxSteps: 4 },
        { name: "Mobile Check", url: `${server.url}/?clean=1`, goal: "Check mobile layout", maxSteps: 3, viewport: { width: 390, height: 844 } },
      ],
    };

    const s1 = await runBugHuntSuite({
      config,
      shard: { index: 1, total: 2 },
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
    });

    const s2 = await runBugHuntSuite({
      config,
      shard: { index: 2, total: 2 },
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
    });

    const merged = mergeShardReports({
      shardPaths: [s1.outputDir, s2.outputDir],
      outputBaseDir: tmpOut,
    });

    assert.equal(merged.totalScenarios, 2);
    assert.equal(merged.passedCount, 1);
    assert.equal(merged.bugFoundCount, 1);
    assert.ok(fs.existsSync(merged.summaryMarkdownPath));
    assert.ok(fs.existsSync(merged.summaryJsonPath));
    assert.ok(fs.existsSync(merged.dashboardHtmlPath));
    const md = fs.readFileSync(merged.summaryMarkdownPath, "utf-8");
    assert.ok(md.includes("Clean Search") && md.includes("Mobile Check"));
  } finally {
    await server.close();
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Auth setup and suite authRefresh hook record storageState and authenticate protected routes", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/login" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><body>
        <form id="login-form" onsubmit="event.preventDefault(); fetch('/api/login',{method:'POST'}).then(()=>location.href='/dashboard')">
          <input type="email" name="email" aria-label="Email" />
          <input type="password" name="password" aria-label="Password" />
          <button type="submit">Sign in</button>
        </form>
      </body></html>`);
      return;
    }
    if (req.url === "/api/login" && req.method === "POST") {
      res.writeHead(200, {
        "Set-Cookie": "sid=valid-session; Path=/; HttpOnly",
        "Content-Type": "application/json",
      });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.url === "/dashboard") {
      const cookie = req.headers.cookie || "";
      if (!cookie.includes("sid=valid-session")) {
        res.writeHead(401, { "Content-Type": "text/plain" });
        res.end("Unauthorized");
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Protected Dashboard</title></head><body><h1>Welcome</h1><button>View Reports</button></body></html>`);
      return;
    }
    res.writeHead(404);
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const port = (srv.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "bughunter-auth-"));
  const statePath = path.join(tmpOut, "auth.storageState.json");

  process.env.TEST_AUTH_USER = "qa@example.test";
  process.env.TEST_AUTH_PASS = "Sup3rSecret!";

  try {
    const summary = await runBugHuntSuite({
      headless: true,
      outputBaseDir: tmpOut,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
      llm: { provider: "local-demo" },
      onLog: () => {},
      config: {
        name: "Authenticated Suite",
        concurrency: 1,
        failOnBugs: true,
        ignoreUrlPatterns: [],
        authRefresh: {
          loginUrl: `${baseUrl}/login`,
          storageStatePath: statePath,
          usernameEnv: "TEST_AUTH_USER",
          passwordEnv: "TEST_AUTH_PASS",
          successUrlContains: "/dashboard",
        },
        scenarios: [
          {
            name: "Protected Dashboard Load",
            url: `${baseUrl}/dashboard`,
            goal: "Verify dashboard loads cleanly without 401",
            maxSteps: 2,
          },
        ],
      },
    });

    assert.ok(fs.existsSync(statePath), "storageState file should be created");
    assert.equal(summary.passedCount, 1);
    assert.equal(summary.bugFoundCount, 0);
    assert.equal(summary.results[0].diagnostics.networkFailures.length, 0);

    // Also verify manual runAuthSetup + ensureAuthStorageState
    const authRes = await runAuthSetup({
      loginUrl: `${baseUrl}/login`,
      storageStatePath: statePath,
      username: "qa@example.test",
      password: "Sup3rSecret!",
      successUrlContains: "/dashboard",
      headless: true,
      scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
    });
    assert.ok(authRes.cookiesCount >= 1);

    const skippedRefresh = await ensureAuthStorageState(
      {
        loginUrl: `${baseUrl}/login`,
        storageStatePath: statePath,
        usernameEnv: "TEST_AUTH_USER",
        passwordEnv: "TEST_AUTH_PASS",
        maxAgeMinutes: 60,
      },
      { scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] } }
    );
    assert.equal(skippedRefresh, null, "Fresh storageState should not re-login unnecessarily");
  } finally {
    delete process.env.TEST_AUTH_USER;
    delete process.env.TEST_AUTH_PASS;
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});
