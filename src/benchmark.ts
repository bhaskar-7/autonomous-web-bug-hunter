import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { startDemoStore } from "./demo-site.js";
import { runBugHuntSuite } from "./suite.js";

export interface BenchmarkRow {
  concurrency: number;
  scenarios: number;
  durationMs: number;
  scenariosPerMinute: number;
  rssMb: number;
  heapUsedMb: number;
}

export interface BenchmarkReport {
  timestamp: string;
  cpuModel: string;
  cpuCores: number;
  totalSystemRamGb: number;
  rows: BenchmarkRow[];
  reportPath: string;
}

/**
 * Repeatable local capacity benchmark (Phase 5):
 * Measures real wall-clock duration, throughput, and RSS memory at concurrency=1 and concurrency=2
 * against the local NovaShop demo store instead of guessing capacity.
 */
export async function runLocalCapacityBenchmark(outputBaseDir?: string): Promise<BenchmarkReport> {
  const server = await startDemoStore(0);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const outDir = path.resolve(outputBaseDir ?? path.join(process.cwd(), "reports"), `benchmark-${stamp}`);
  fs.mkdirSync(outDir, { recursive: true });

  const cpus = os.cpus();
  const rows: BenchmarkRow[] = [];

  try {
    for (const concurrency of [1, 2]) {
      const startMs = Date.now();
      const summary = await runBugHuntSuite({
        headless: true,
        outputBaseDir: outDir,
        scope: { authorized: true, allowLocal: true, allowedHosts: ["127.0.0.1"] },
        llm: { provider: "local-demo" },
        onLog: () => {},
        config: {
          name: `Benchmark Concurrency=${concurrency}`,
          concurrency,
          failOnBugs: false,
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
              name: "Mobile Layout Check",
              url: `${server.url}/?clean=1`,
              goal: "Check mobile responsive layout",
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
            {
              name: "Cart API Check",
              url: `${server.url}/?clean=1`,
              goal: "Add a product to cart",
              maxSteps: 4,
              viewport: { width: 1280, height: 800 },
            },
          ],
        },
      });

      const durationMs = Date.now() - startMs;
      const mem = process.memoryUsage();
      rows.push({
        concurrency,
        scenarios: summary.totalScenarios,
        durationMs,
        scenariosPerMinute: Number(((summary.totalScenarios / (durationMs / 1000)) * 60).toFixed(1)),
        rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
        heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      });
    }
  } finally {
    await server.close();
  }

  const reportPath = path.join(outDir, "benchmark-report.md");
  const cpuModel = cpus[0]?.model || "Unknown CPU";
  const totalSystemRamGb = Number((os.totalmem() / (1024 ** 3)).toFixed(1));

  const md = [
    `# Local Capacity Benchmark Report`,
    ``,
    `- **Timestamp:** ${new Date().toISOString()}`,
    `- **Host CPU:** ${cpuModel} (${cpus.length} logical cores)`,
    `- **System RAM:** ${totalSystemRamGb} GB`,
    `- **Mode:** \`local-demo\` headless Chromium (isolated contexts on shared browser)`,
    ``,
    `| Concurrency | Scenarios | Wall Duration | Throughput | Node RSS | Heap Used |`,
    `| --- | --- | --- | --- | --- | --- |`,
    ...rows.map(
      (r) =>
        `| ${r.concurrency} | ${r.scenarios} | ${(r.durationMs / 1000).toFixed(2)}s | ${r.scenariosPerMinute} scenarios/min | ${r.rssMb} MB | ${r.heapUsedMb} MB |`
    ),
    ``,
  ].join("\n");

  fs.writeFileSync(reportPath, md, "utf-8");

  return {
    timestamp: new Date().toISOString(),
    cpuModel,
    cpuCores: cpus.length,
    totalSystemRamGb,
    rows,
    reportPath,
  };
}

if (process.argv[1] && process.argv[1].endsWith("benchmark.ts")) {
  runLocalCapacityBenchmark().then((res) => {
    console.log("Benchmark complete:", res.reportPath);
    console.table(res.rows);
  });
}
