import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redactUrl } from "./redaction.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";

export interface K6LoadOptions {
  targetUrl: string;
  vus?: number;
  durationSeconds?: number;
  maxErrorRate?: number;
  maxP95Ms?: number;
  confirmLoadTest: boolean;
  scope?: Partial<ScopePolicy>;
  outputDir?: string;
  k6BinaryPath?: string;
}

export interface K6RunResult {
  targetUrl: string;
  vus: number;
  durationSeconds: number;
  exitCode: number;
  abortedByThreshold: boolean;
  requestsTotal: number;
  failedRate: number;
  p95DurationMs: number;
  avgDurationMs: number;
  summaryJsonPath: string;
  reportMarkdownPath: string;
}

export function findK6Binary(explicitPath?: string): string | undefined {
  if (explicitPath && fs.existsSync(explicitPath)) return explicitPath;
  const candidates = [
    process.env.K6_PATH,
    "C:\\Program Files\\k6\\k6.exe",
    "C:\\Program Files (x86)\\k6\\k6.exe",
  ].filter((p): p is string => Boolean(p));

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "k6"; // Fallback to PATH resolution
}

export function buildControlledK6Script(params: {
  targetUrl: string;
  vus: number;
  durationSeconds: number;
  maxErrorRate: number;
  maxP95Ms: number;
}): string {
  const safeUrl = JSON.stringify(params.targetUrl);
  return `import http from "k6/http";
import { check, sleep } from "k6";

export const options = {
  vus: ${params.vus},
  duration: "${params.durationSeconds}s",
  thresholds: {
    http_req_failed: [{ threshold: "rate<${params.maxErrorRate}", abortOnFail: true, delayAbortEval: "3s" }],
    http_req_duration: [{ threshold: "p(95)<${params.maxP95Ms}", abortOnFail: true, delayAbortEval: "3s" }],
  },
};

export default function () {
  const res = http.get(${safeUrl}, { timeout: "5s" });
  check(res, {
    "status is 2xx/3xx": (r) => r.status >= 200 && r.status < 400,
  });
  sleep(0.5);
}
`;
}

export async function runControlledK6Test(options: K6LoadOptions): Promise<K6RunResult> {
  if (!options.confirmLoadTest) {
    throw new Error(
      "Load testing is disabled by default. Pass --confirm-load-test (confirmLoadTest: true) for an explicitly authorized target."
    );
  }

  const policy = buildDefaultScopePolicy(options.targetUrl, options.scope);
  const scopeCheck = await validateDestinationUrl(options.targetUrl, policy);
  if (!scopeCheck.allowed) {
    throw new Error(`Scope/SSRF policy blocked k6 target URL: ${scopeCheck.reason}`);
  }

  // Enforce conservative safety limits
  const vus = Math.min(Math.max(options.vus ?? 2, 1), 20);
  const durationSeconds = Math.min(Math.max(options.durationSeconds ?? 10, 2), 60);
  const maxErrorRate = Math.min(Math.max(options.maxErrorRate ?? 0.1, 0.01), 0.5);
  const maxP95Ms = Math.min(Math.max(options.maxP95Ms ?? 2000, 200), 10000);

  const k6Bin = findK6Binary(options.k6BinaryPath) || "k6";
  const outDir = path.resolve(
    options.outputDir ?? path.join(process.cwd(), "reports", `k6-${new Date().toISOString().replace(/[:.]/g, "-")}`)
  );
  fs.mkdirSync(outDir, { recursive: true });

  const scriptPath = path.join(os.tmpdir(), `bughunter-k6-${Date.now()}.js`);
  const summaryJsonPath = path.join(outDir, "k6-summary.json");
  const reportMarkdownPath = path.join(outDir, "k6-report.md");

  fs.writeFileSync(
    scriptPath,
    buildControlledK6Script({
      targetUrl: options.targetUrl,
      vus,
      durationSeconds,
      maxErrorRate,
      maxP95Ms,
    }),
    "utf-8"
  );

  console.warn(
    `[k6 SAFETY WARNING] Starting controlled load test on ${redactUrl(options.targetUrl)} (vus=${vus}, duration=${durationSeconds}s, stop thresholds: error_rate<${maxErrorRate}, p95<${maxP95Ms}ms).`
  );

  try {
    const exitCode = await new Promise<number>((resolve, reject) => {
      const child = spawn(k6Bin, ["run", "--summary-export", summaryJsonPath, scriptPath], {
        stdio: "inherit",
      });
      child.on("error", (err) => reject(new Error(`Failed to launch k6 (${k6Bin}): ${err.message}`)));
      child.on("close", (code) => resolve(code ?? 1));
    });

    let requestsTotal = 0;
    let failedRate = 0;
    let p95DurationMs = 0;
    let avgDurationMs = 0;

    if (fs.existsSync(summaryJsonPath)) {
      const summary = JSON.parse(fs.readFileSync(summaryJsonPath, "utf-8")) as {
        metrics?: {
          http_reqs?: { count?: number };
          http_req_failed?: { value?: number };
          http_req_duration?: { avg?: number; "p(95)"?: number };
        };
      };
      requestsTotal = summary.metrics?.http_reqs?.count ?? 0;
      failedRate = summary.metrics?.http_req_failed?.value ?? 0;
      avgDurationMs = summary.metrics?.http_req_duration?.avg ?? 0;
      p95DurationMs = summary.metrics?.http_req_duration?.["p(95)"] ?? 0;
    }

    // k6 exits with 99 when a threshold fails/aborts
    const abortedByThreshold = exitCode === 99;

    const md = [
      `# Controlled k6 Performance Report`,
      ``,
      `| Metric | Value |`,
      `| --- | --- |`,
      `| **Target URL** | ${redactUrl(options.targetUrl)} |`,
      `| **Virtual Users (capped <=20)** | ${vus} |`,
      `| **Duration (capped <=60s)** | ${durationSeconds}s |`,
      `| **Total Requests** | ${requestsTotal} |`,
      `| **Error Rate** | ${(failedRate * 100).toFixed(2)}% (limit ${(maxErrorRate * 100).toFixed(0)}%) |`,
      `| **Avg Latency** | ${avgDurationMs.toFixed(1)} ms |`,
      `| **p95 Latency** | ${p95DurationMs.toFixed(1)} ms (limit ${maxP95Ms} ms) |`,
      `| **Threshold Status** | ${abortedByThreshold ? "STOPPED_ON_THRESHOLD" : exitCode === 0 ? "WITHIN_THRESHOLDS" : `EXIT_${exitCode}`} |`,
      ``,
    ].join("\n");
    fs.writeFileSync(reportMarkdownPath, md, "utf-8");

    return {
      targetUrl: redactUrl(options.targetUrl),
      vus,
      durationSeconds,
      exitCode,
      abortedByThreshold,
      requestsTotal,
      failedRate,
      p95DurationMs,
      avgDurationMs,
      summaryJsonPath,
      reportMarkdownPath,
    };
  } finally {
    fs.rmSync(scriptPath, { force: true });
  }
}
