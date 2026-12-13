# Autonomous Web Bug Hunter — Build & Implementation Summary

**Project Location:** `C:\Users\VENKAT\.gemini\antigravity\scratch\web-bug-hunter`  
**Stack:** TypeScript (`ES2022` / `NodeNext`), Playwright (`1.58.2`), Zod (`4.6.7`), Node.js `tsx`  
**Updated:** 2026-12-10

---

## 1. What Was Built (All 5 Phases + Section 11 Safeguards)

1. **Core Playwright Bug Hunter & Free-Tier Vision LLM Support**
   - Headed/headless Chromium with passive `console`, `pageerror`, HTTP `>= 400`, and `requestfailed` listeners.
   - Set-of-Mark viewport screenshots with numbered red badges (`1`–`60`) across the main document, **open Shadow DOM**, and **same-scope `<iframe>`s**, plus **multi-tab/popup** tracking within `ScopePolicy`, broken-image detection (`complete && naturalWidth === 0`), and horizontal-overflow detection.
   - Bounded 4-action Zod schema (`click`, `type`, `scroll`, `finish`) + Markdown reports (`bug-report.md`) with `observed` / `reproduced` / `confirmed` confidence and `severityRationale`.
   - Free-of-cost LLM options: `gemini`, `groq`, `openrouter`, local `ollama` / `openai-compatible` (zero API key), and offline `local-demo`.

2. **Phase 1 & Section 11 — Security, SSRF, Secret Redaction & Dependency Hardening**
   - **Dependency Fix (`zod@4.6.7`):** Replaced `zod@3.24.2` (`<4.6.6` advisory GHSA-mrhx-c7xc-m3w5); `npm audit` reports `0` vulnerabilities.
   - **Scope & Authorization Gate (`src/security.ts`):** Requires `--authorized` for non-local targets and `--allow-local` for loopback; enforces `allowedHosts`, `allowedPathPrefixes`, DNS + IPv4/IPv6 + `3xx` redirect SSRF blocking (`route.fetch({ maxRedirects: 0 })`), `maxRequestsPerScenario` (`250`), `maxResponseBytes` (`5 MB`), and `SIGINT` / `AbortSignal` early stop.
   - **Redaction & Masking (`src/redaction.ts`, `src/browser.ts`):** Redacts headers, cookies, JWTs, API keys, query tokens, and JSON fields; masks `<input type="password">`, `[data-sensitive]`, and `[autocomplete*="cc-"]` values in snapshots/screenshots; supports `--disable-screenshots` and requires `--allow-external-ai` before sending content to external cloud AI providers.
   - **Retention Cleanup (`src/retention.ts`):** `cleanup` command prunes old `reports/` directories (`--max-age-days`, `--keep`, `--dry-run`).

3. **Phase 2 — OpenAPI Inventory, Deterministic API Checks & Safe Discovery**
   - **`src/api-runner.ts` (`api-check`):** Parses OpenAPI 3.x JSON specs (`suites/demo-openapi.json`), builds endpoint inventories, generates safe `GET` checks, and validates deterministic status, headers, required JSON fields, and latency within `ScopePolicy`.
   - **`src/discovery.ts` (`discover`):** Safely crawls same-origin routes within `ScopePolicy` while skipping destructive/logout/payment links (`/logout`, `delete`, `purchase`, etc.) and exports a draft suite JSON.

4. **Phase 3 — Passive-First OWASP ZAP Wrapper (`src/zap-runner.ts`)**
   - Defaults strictly to passive scanning; blocks `active` mode unless BOTH `--confirm-active-scan` and `--staging-confirmed` are provided; normalizes ZAP alerts with `validationStatus: "observed"` requiring manual validation; checks cleanly for local ZAP installation (`https://www.zaproxy.org/`).

5. **Phase 4 — Controlled Performance Testing with Grafana `k6` (`src/k6-runner.ts`)**
   - Uses local `k6.exe` (`C:\Program Files\k6\k6.exe` or `PATH`); requires `--confirm-load-test`; enforces conservative caps (`vus <= 20`, `duration <= 60s`) and automatic `abortOnFail` thresholds (`http_req_failed` & `http_req_duration` p95).

6. **Phase 5 — Medium-Scale Concurrent Suite & Local Capacity Benchmark**
   - **`src/suite.ts` + `src/job-store.ts` + `src/shard-merger.ts` + `src/auth-setup.ts` + `src/diagnostics.ts` + `src/reporter.ts`:** Shared-browser worker pool (`1`–`8` contexts), persistent atomic `suite-state.json` checkpointing, `--resume` for interrupted suites, deterministic `--shard i/n` splitting (`npm run jobs`), cross-shard merging (`npm run merge-shards`), automated/interactive login setup & `authRefresh` token refresh (`npm run auth-setup`), `storageState` auth reuse, desktop/mobile viewports, cross-scenario deduplication, `suite-summary.md`, `suite-summary.json`, and standalone `index.html` dashboard.
   - **`src/benchmark.ts` (`benchmark`):** Measures real wall-clock throughput and Node RSS/Heap on the host machine.

---

## 2. File Inventory

| File | Purpose |
| --- | --- |
| `package.json` | Pinned dependencies (`playwright`, `zod@4.6.7`, `dotenv`, `tsx`, `typescript`) and scripts (`build`, `hunt`, `suite`, `merge-shards`, `auth-setup`, `jobs`, `discover`, `api-check`, `k6`, `zap`, `cleanup`, `benchmark`, `demo`, `demo:suite`, `demo:site`, `test`) |
| `tsconfig.json` | Strict TypeScript compiler configuration (`src/` → `dist/`) |
| `.env.example` / `.gitignore` | Free-tier LLM templates (`ALLOW_EXTERNAL_AI=false`) and artifact/secret exclusions |
| `README.md` / `PROJECT_SUMMARY.md` | Architecture docs, CLI reference, and verified results |
| `src/schemas.ts` | Zod schemas (`AgentActionSchema`, `BugReportSchema` with `confidence`, `ScopeConfigSchema`, `SuiteConfigSchema`) |
| `src/security.ts` | Scope policy, IPv4/IPv6 classifier, host/path allowlists, DNS/redirect SSRF validation |
| `src/redaction.ts` | Secret redaction across text, URLs, JSON, diagnostics, and reports |
| `src/browser.ts` | Playwright engine, route SSRF/redirect/size/budget gate, Set-of-Mark snapshotter + password masking |
| `src/llm.ts` | Free-tier & local Vision LLM router, external AI opt-in gate, `429`/`503` backoff, `local-demo` heuristics |
| `src/agent.ts` | Bounded agent loop, `AbortSignal` stop handling, stall detection, sanitized report synthesis |
| `src/diagnostics.ts` | Error fingerprinting, cross-scenario deduplication, and `ignoreUrlPatterns` filtering |
| `src/reporter.ts` | Single-run `bug-report.md` / `run-metadata.json` and suite `suite-summary.md` / `suite-summary.json` / `index.html` |
| `src/suite.ts` | Concurrent worker pool runner, `--resume` rehydration, and shard execution |
| `src/job-store.ts` | Atomic `suite-state.json` checkpointing, `shardScenarios`, and `listSuiteJobs` |
| `src/shard-merger.ts` | Cross-shard report merger (`mergeShardReports`) combining sharded `suite-summary.json` outputs |
| `src/auth-setup.ts` | Automated/interactive `storageState` login recorder (`runAuthSetup`) and suite `authRefresh` hook (`ensureAuthStorageState`) |
| `src/reproducer.ts` | Deterministic replay engine (`replayAndVerifyBug`), `trace.zip` (`retain-on-failure`), and `.spec.ts` test generator (`generatePlaywrightSpec`) |
| `src/baseline.ts` | Zero-cost local `baseline-fingerprints.json` store and regression differ (`diffDiagnosticsAgainstBaseline`, `updateBaselineFromRuns`) |
| `src/ci-reporters.ts` | SARIF 2.1.0 (`suite-results.sarif`), JUnit XML (`junit.xml`), and Discord/Slack webhook notifier (`sendWebhookAlert`) |
| `Dockerfile` / `docker-compose.yml` / `tinyproxy.conf` | Unprivileged container + `internal: true` Docker network routed through TinyProxy SSRF egress ACLs |
| `.github/workflows/bug-hunter.yml` | Free-tier 4-shard GitHub Actions matrix workflow with `concurrency` cancellation, 7-day artifact retention, `merge-shards`, and SARIF upload |
| `src/api-runner.ts` | OpenAPI JSON importer and deterministic API assertion runner |
| `src/discovery.ts` | Safe same-origin route/form discovery (skips destructive links) |
| `src/k6-runner.ts` | Controlled local `k6` wrapper with mandatory safety caps & stop thresholds |
| `src/zap-runner.ts` | Passive-first OWASP ZAP wrapper |
| `src/retention.ts` | Artifact retention / cleanup utility |
| `src/benchmark.ts` | Repeatable local host benchmark runner |
| `src/cli.ts` | Unified CLI (`hunt`, `suite`, `discover`, `api-check`, `k6`, `zap`, `cleanup`, `benchmark`) |
| `src/demo-site.ts` / `src/demo-runner.ts` / `src/demo-suite-runner.ts` | Local NovaShop Demo Store sandbox and 1-command single/suite demos |
| `suites/sample-suite.json` / `suites/demo-openapi.json` | Example suite config and NovaShop OpenAPI 3.0.3 spec |
| `tests/bug-hunter.test.ts` | 23 automated unit, safety, API, discovery, k6, ZAP, retention, resume/shard/merge, auth-refresh, Shadow DOM/iframe/multi-tab, AXTree/auto-repro, baseline, CI reporter, and E2E tests |

---

## 3. Verified Execution Results

- **`npm audit`**: `found 0 vulnerabilities` (`zod@4.6.7`).
- **`npm run build` (`tsc`)**: Exited with code `0`.
- **`npm test` (`tsx --test tests/*.test.ts`)**: **23/23 tests passed** (`0` failed, run with `BypassSandbox` because the Windows socket sandbox blocks local loopback TCP connections from child processes), including:
  - Schema/JSON validation, single-target & concurrent suite Playwright runs
  - Unauthorized host, private/metadata IP, `3xx` redirect SSRF, and response/request budget blocking
  - Secret redaction, `<input type="password">` snapshot masking, `disableScreenshots`, external AI opt-in gate
  - OpenAPI deterministic API assertions (`200` health/products + catching `500` filter)
  - Safe same-origin discovery (`/` and `/about` discovered, `/logout` skipped)
  - Live `k6.exe` controlled load test (`1` VU, `2s`, `4` requests, `0.00%` failed, `p(95)=2.13ms`, thresholds passed)
  - OWASP ZAP active-scan guard & `observed` alert normalization *(live ZAP scan not run because OWASP ZAP is not installed on this machine)*
  - Artifact retention pruning (`cleanupReports`)
  - Persistent `suite-state.json` checkpointing, `resumeBugHuntSuite` skipping already-completed scenarios, `listSuiteJobs`, and deterministic `shardScenarios` splitting (`1/2` + `2/2`)
  - Open Shadow DOM + same-scope `<iframe>` element indexing/clicking and scope-checked multi-tab popup switching
  - Cross-shard report merging (`mergeShardReports`) across sharded runs
  - Automated `authRefresh` login and `storageState` reuse against cookie-protected `/dashboard` routes
  - AXTree (`ariaSnapshot`) + `selectorHint` extraction, deterministic auto-repro generating `trace.zip` + `repro-*.spec.ts`, and upgrading confidence to `confirmed`
  - Zero-cost baseline fingerprinting (`baseline-fingerprints.json`) separating known issues from new regressions
  - SARIF 2.1.0 (`suite-results.sarif`), JUnit XML (`junit.xml`), and redacted webhook alert delivery
- **`npm run benchmark`** (measured on `11th Gen Intel Core i3-1115G4`, `4` logical cores, `7.7 GB` RAM, `local-demo` headless Chromium):
  - `concurrency = 1`: `4` scenarios in **`10.16s`** (`23.6` scenarios/min, `150.9 MB` Node RSS)
  - `concurrency = 2`: `4` scenarios in **`6.46s`** (`37.1` scenarios/min, `144.0 MB` Node RSS)
  - Report: `reports/benchmark-2026-12-10T07-04-02-300Z/benchmark-report.md`
