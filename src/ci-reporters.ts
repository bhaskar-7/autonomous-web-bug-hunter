import fs from "node:fs";
import path from "node:path";
import { mergeDeduplicatedIssues } from "./diagnostics.js";
import { redactSecrets, redactUrl } from "./redaction.js";
import type { SuiteRunSummary } from "./schemas.js";

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Exports deduplicated suite findings in SARIF 2.1.0 format for GitHub Code Scanning / Security Tab.
 */
export function formatSarifReport(summary: SuiteRunSummary): Record<string, unknown> {
  const merged = mergeDeduplicatedIssues(
    summary.results.map((r) => ({
      scenarioName: r.scenarioName || r.goal,
      diagnostics: r.diagnostics,
    }))
  );

  const rules = merged.map((issue) => ({
    id: `WBH-${issue.category.toUpperCase()}-${issue.fingerprint.slice(0, 24).replace(/[^a-zA-Z0-9_-]/g, "_")}`,
    shortDescription: { text: redactSecrets(issue.summary).slice(0, 120) },
    properties: {
      category: issue.category,
      severityScore: issue.severityScore,
    },
  }));

  const results = merged.map((issue, idx) => {
    const level = issue.severityScore >= 85 ? "error" : issue.severityScore >= 60 ? "warning" : "note";
    const uri = issue.sampleUrl ? redactUrl(issue.sampleUrl) : summary.results[0]?.targetUrl || "https://target.local";
    return {
      ruleId: rules[idx].id,
      level,
      message: {
        text: `${redactSecrets(issue.summary)} (occurrences=${issue.occurrences}, scenarios=${(issue.scenarios ?? []).join(", ")})`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
            },
          },
        },
      ],
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Autonomous Web Bug Hunter",
            version: "1.0.0",
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * Exports standard JUnit XML for CI/CD PR pass/fail checks.
 */
export function formatJunitXml(summary: SuiteRunSummary): string {
  const totalTests = summary.results.length + summary.failedScenarios.length;
  const failures = summary.bugFoundCount + summary.blockedCount + summary.errorCount;
  const totalTimeSec = (summary.durationMs / 1000).toFixed(3);

  const cases: string[] = [];
  for (const r of summary.results) {
    const name = escapeXml(r.scenarioName || r.goal);
    const cls = escapeXml(redactUrl(r.targetUrl));
    const timeSec = (r.durationMs / 1000).toFixed(3);
    if (r.finalStatus === "passed") {
      cases.push(`    <testcase classname="${cls}" name="${name}" time="${timeSec}" />`);
    } else {
      const msg = escapeXml(redactSecrets(r.report.title));
      const body = escapeXml(
        redactSecrets(`${r.report.summary}\nActual: ${r.report.actualBehavior}\nConfidence: ${r.report.confidence}`)
      );
      cases.push(
        `    <testcase classname="${cls}" name="${name}" time="${timeSec}">\n      <failure message="${msg}" type="${r.report.severity}">${body}</failure>\n    </testcase>`
      );
    }
  }

  for (const f of summary.failedScenarios) {
    cases.push(
      `    <testcase classname="${escapeXml(redactUrl(f.url))}" name="${escapeXml(f.scenarioName)}" time="0.000">\n      <error message="${escapeXml(redactSecrets(f.error))}" />\n    </testcase>`
    );
  }

  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuites tests="${totalTests}" failures="${failures}" time="${totalTimeSec}">`,
    `  <testsuite name="${escapeXml(summary.suiteName)}" tests="${totalTests}" failures="${failures}" time="${totalTimeSec}">`,
    ...cases,
    `  </testsuite>`,
    `</testsuites>`,
    ``,
  ].join("\n");
}

export function writeCiReports(summary: SuiteRunSummary): { sarifPath: string; junitPath: string } {
  fs.mkdirSync(summary.outputDir, { recursive: true });
  const sarifPath = path.join(summary.outputDir, "suite-results.sarif");
  const junitPath = path.join(summary.outputDir, "junit.xml");

  fs.writeFileSync(sarifPath, JSON.stringify(formatSarifReport(summary), null, 2), "utf-8");
  fs.writeFileSync(junitPath, formatJunitXml(summary), "utf-8");
  return { sarifPath, junitPath };
}

/**
 * Sends a redacted summary alert to Discord or Slack when explicitly enabled.
 */
export async function sendWebhookAlert(params: {
  webhookUrl: string;
  summary: SuiteRunSummary;
  newRegressionsCount?: number;
}): Promise<{ sent: boolean; status?: number }> {
  const newCount = params.newRegressionsCount ?? params.summary.bugFoundCount;
  if (newCount === 0 && params.summary.errorCount === 0) {
    return { sent: false };
  }

  const bugTitles = params.summary.results
    .filter((r) => r.finalStatus !== "passed")
    .slice(0, 5)
    .map((r) => `- [${r.report.severity}/${r.report.confidence}] ${redactSecrets(r.report.title)}`)
    .join("\n");

  const text = redactSecrets(
    `**${params.summary.suiteName}** (\`${params.summary.suiteId}\`)\nPassed: ${params.summary.passedCount}/${params.summary.totalScenarios} | Bugs: ${params.summary.bugFoundCount} | New Regressions: ${newCount}\n${bugTitles}`
  );

  const isDiscord = params.webhookUrl.includes("discord.com/api/webhooks");
  const payload = isDiscord ? { content: text } : { text };

  const res = await fetch(params.webhookUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return { sent: res.ok, status: res.status };
}
