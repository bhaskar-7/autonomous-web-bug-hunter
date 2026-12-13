# Autonomous Web Bug Hunter (Vision LLM + Playwright + Zod)

A local-first, zero-cost web testing platform combining Playwright browser automation, deterministic OpenAPI/API checks, passive-first OWASP ZAP integration, controlled Grafana `k6` performance testing, optional free-tier/local Vision LLMs, and strict security/SSRF/redaction safeguards.

## Capabilities

| Module | File | Purpose |
| --- | --- | --- |
| **Browser Engine & Set-of-Mark** | `src/browser.ts` | Shared Chromium + isolated `BrowserContext` workers, passive `console`/`pageerror`/`4xx`-`5xx` listeners, numbered visual badges, password masking, broken-image & overflow checks |
| **Scope & SSRF Gate** | `src/security.ts` | `--authorized` / `--allow-local` enforcement, host/path allowlists, DNS + IPv4/IPv6 + `3xx` redirect SSRF blocking, request & payload byte limits |
| **Secret Redaction** | `src/redaction.ts` | Strips headers, cookies, JWTs, API keys, query tokens, and sensitive JSON fields from logs, LLM prompts, and reports |
| **OpenAPI & API Runner** | `src/api-runner.ts` | Parses OpenAPI 3.x JSON specs and runs deterministic status, header, JSON-field, and latency assertions |
| **Safe Discovery** | `src/discovery.ts` | Discovers same-origin routes and forms within `ScopePolicy` while skipping logout/purchase/destructive links |
| **OWASP ZAP Wrapper** | `src/zap-runner.ts` | Passive-first local ZAP integration (active scans blocked without explicit staging confirmation; alerts marked `observed`) |
| **Controlled k6 Runner** | `src/k6-runner.ts` | Local `k6` wrapper capped at `<=20` VUs / `<=60s` with automatic `abortOnFail` latency & error-rate stop thresholds |
| **Concurrent Suite & Reports** | `src/suite.ts`, `src/reporter.ts` | Bounded worker pool (`1`–`8`), deduplicated error clustering, `bug-report.md` (with `observed`/`reproduced`/`confirmed` confidence), `suite-summary.md`, and `index.html` dashboard |
| **Retention & Benchmark** | `src/retention.ts`, `src/benchmark.ts` | Artifact cleanup (`cleanup`) and repeatable host CPU/RAM/throughput benchmarking (`benchmark`) |

## Quick Commands

```bash
npm install

# Safety & verification gates
npm audit
npm run build
npm test

# Single-target & medium-scale live demos (explicitly authorized local sandbox)
npm run demo
npm run demo:suite

# Discovery, OpenAPI deterministic API checks, k6 load test, ZAP passive scan, cleanup, and benchmark
npm run discover -- --url "https://staging.example.com" --authorized --out-suite suites/discovered.json
npm run api-check -- --base-url "https://staging.example.com" --openapi suites/demo-openapi.json --authorized
npm run k6 -- --url "https://staging.example.com/api/health" --authorized --confirm-load-test --vus 2 --duration 10
npm run zap -- --url "https://staging.example.com" --authorized --mode passive
npm run cleanup -- --max-age-days 7 --keep 5
npm run benchmark
```
