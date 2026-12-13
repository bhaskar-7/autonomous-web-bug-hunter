import fs from "node:fs";
import path from "node:path";
import { writeCiReports } from "./ci-reporters.js";
import { mergeDeduplicatedIssues } from "./diagnostics.js";
import type { HuntRunResult, SuiteRunSummary } from "./schemas.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeMd(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatBugReportMarkdown(result: HuntRunResult): string {
  const { report, diagnostics, actions } = result;
  const statusBadge =
    report.status === "bug_found"
      ? "BUG FOUND"
      : report.status === "passed"
        ? "PASSED"
        : "BLOCKED";

  const lines: string[] = [];

  lines.push(`# [${report.severity}] ${report.title}`);
  lines.push("");
  lines.push(`| Field | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| **Run ID** | \`${result.runId}\` |`);
  lines.push(`| **Status** | \`${statusBadge}\` |`);
  lines.push(`| **Severity** | **${report.severity}** |`);
  lines.push(`| **Confidence** | \`${report.confidence}\` |`);
  if (report.severityRationale) {
    lines.push(`| **Severity Rationale** | ${escapeMd(report.severityRationale)} |`);
  }
  lines.push(`| **Target URL** | ${result.targetUrl} |`);
  lines.push(`| **User Goal** | ${escapeMd(result.goal)} |`);
  lines.push(`| **Agent Brain** | \`${result.providerUsed}\` (\`${result.modelUsed}\`) |`);
  lines.push(`| **Started At** | ${result.startedAt} |`);
  if (result.reproSpecPath) {
    lines.push(`| **Auto-Repro Test** | \`${path.basename(result.reproSpecPath)}\` |`);
  }
  if (result.traceZipPath) {
    lines.push(`| **Playwright Trace** | \`${path.basename(result.traceZipPath)}\` |`);
  }
  if (result.newRegressionsCount !== undefined) {
    lines.push(
      `| **Baseline Diff** | New regressions: **${result.newRegressionsCount}**, Known baseline: ${result.knownBaselineCount ?? 0} |`
    );
  }
  lines.push(`| **Duration** | ${(result.durationMs / 1000).toFixed(2)}s (${actions.length} step(s)) |`);
  lines.push("");

  lines.push(`## Summary`);
  lines.push("");
  lines.push(report.summary);
  lines.push("");

  lines.push(`## Actual vs. Expected Behavior`);
  lines.push("");
  lines.push(`- **Actual Behavior:** ${report.actualBehavior}`);
  lines.push(`- **Expected Behavior:** ${report.expectedBehavior}`);
  if (report.rootCauseHypothesis) {
    lines.push(`- **Root Cause Hypothesis:** ${report.rootCauseHypothesis}`);
  }
  if (report.recommendation) {
    lines.push(`- **Recommendation:** ${report.recommendation}`);
  }
  lines.push("");

  lines.push(`## Steps to Reproduce`);
  lines.push("");
  report.stepsToReproduce.forEach((stepText, idx) => {
    lines.push(`${idx + 1}. ${stepText}`);
  });
  lines.push("");

  lines.push(`## Agent Execution Trace & Annotated Screenshots`);
  lines.push("");
  if (actions.length === 0) {
    lines.push("_No agent actions were recorded._");
  } else {
    for (const entry of actions) {
      lines.push(`### Step ${entry.step} — \`${entry.action.action}\` (${entry.timestamp})`);
      lines.push("");
      lines.push(`- **Thought:** ${entry.action.thought}`);
      lines.push(`- **Execution:** ${entry.executionResult}`);
      lines.push(`- **URL:** ${entry.urlAfter}`);
      lines.push(
        `- **Step Diagnostics:** Console errors: ${entry.newConsoleErrors.length}, Page errors: ${entry.newPageErrors.length}, Network 4xx/5xx: ${entry.newNetworkFailures.length}, Layout issues: ${entry.layoutIssues.length}`
      );
      lines.push("");
      if (entry.screenshotPath) {
        const relShot = path.relative(result.outputDir, entry.screenshotPath).replace(/\\/g, "/");
        lines.push(`![Step ${entry.step} Annotated Screenshot](${relShot})`);
      } else {
        lines.push(`_Screenshots disabled for sensitive route._`);
      }
      lines.push("");
    }
  }

  lines.push(`## Captured Runtime & Network Evidence`);
  lines.push("");

  lines.push(`### Network Failures (HTTP 4xx / 5xx & Aborted Requests) (${diagnostics.networkFailures.length})`);
  lines.push("");
  if (diagnostics.networkFailures.length === 0) {
    lines.push("_None captured._");
  } else {
    lines.push(`| Timestamp | Step | Method | Status | URL | Details |`);
    lines.push(`| --- | --- | --- | --- | --- | --- |`);
    for (const nf of diagnostics.networkFailures) {
      const statusLabel = nf.status ? `HTTP ${nf.status} ${nf.statusText ?? ""}`.trim() : nf.errorText ?? "Failed";
      lines.push(
        `| ${nf.timestamp} | ${nf.step} | ${nf.method} | ${escapeMd(statusLabel)} | \`${escapeMd(nf.url)}\` | ${escapeMd(nf.responseSnippet ?? "-")} |`
      );
    }
  }
  lines.push("");

  lines.push(`### Uncaught Page Exceptions (\`pageerror\`) (${diagnostics.pageErrors.length})`);
  lines.push("");
  if (diagnostics.pageErrors.length === 0) {
    lines.push("_None captured._");
  } else {
    lines.push(`| Timestamp | Step | Error | Message |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const pe of diagnostics.pageErrors) {
      lines.push(`| ${pe.timestamp} | ${pe.step} | \`${escapeMd(pe.name)}\` | ${escapeMd(pe.message)} |`);
    }
  }
  lines.push("");

  lines.push(`### Console Errors (${diagnostics.consoleErrors.length})`);
  lines.push("");
  if (diagnostics.consoleErrors.length === 0) {
    lines.push("_None captured._");
  } else {
    lines.push(`| Timestamp | Step | Message | Location |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const ce of diagnostics.consoleErrors) {
      lines.push(
        `| ${ce.timestamp} | ${ce.step} | ${escapeMd(ce.text)} | ${escapeMd(ce.location ?? "-")} |`
      );
    }
  }
  lines.push("");

  lines.push(`### Layout & Broken Asset Anomalies (${diagnostics.layoutIssues.length})`);
  lines.push("");
  if (diagnostics.layoutIssues.length === 0) {
    lines.push("_None captured._");
  } else {
    for (const li of diagnostics.layoutIssues) {
      lines.push(`- **[${li.kind}]** (Step ${li.step}, ${li.timestamp}): ${li.description}`);
    }
  }
  lines.push("");

  return lines.join("\n");
}

export function writeMarkdownReport(result: HuntRunResult): void {
  fs.mkdirSync(result.outputDir, { recursive: true });
  const md = formatBugReportMarkdown(result);
  fs.writeFileSync(result.reportPath, md, "utf-8");

  const metaPath = path.join(result.outputDir, "run-metadata.json");
  fs.writeFileSync(metaPath, JSON.stringify(result, null, 2), "utf-8");
}

export function formatSuiteSummaryMarkdown(summary: SuiteRunSummary): string {
  const mergedBugs = mergeDeduplicatedIssues(
    summary.results.map((r) => ({
      scenarioName: r.scenarioName || r.goal,
      diagnostics: r.diagnostics,
    }))
  );

  const lines: string[] = [];
  lines.push(`# ${summary.suiteName} — Executive QA Summary`);
  lines.push("");
  lines.push(`| Metric | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| **Suite ID** | \`${summary.suiteId}\` |`);
  lines.push(`| **Total Scenarios** | ${summary.totalScenarios} |`);
  lines.push(`| **Passed** | ${summary.passedCount} |`);
  lines.push(`| **Bugs Found** | ${summary.bugFoundCount} |`);
  lines.push(`| **Blocked / Runner Errors** | ${summary.blockedCount + summary.errorCount} |`);
  lines.push(`| **Unique Deduplicated Defects** | ${mergedBugs.length} |`);
  lines.push(`| **Concurrency** | ${summary.concurrency} worker(s) |`);
  lines.push(`| **Total Duration** | ${(summary.durationMs / 1000).toFixed(2)}s |`);
  lines.push("");

  lines.push(`## Scenario Matrix`);
  lines.push("");
  lines.push(`| Scenario | Status | Severity | Viewport | Net | PageErr | Console | Layout | Duration | Report |`);
  lines.push(`| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |`);
  for (const r of summary.results) {
    const relReport = path.relative(summary.outputDir, r.reportPath).replace(/\\/g, "/");
    const vp = r.viewport ? `${r.viewport.width}x${r.viewport.height}` : "1280x800";
    lines.push(
      `| ${escapeMd(r.scenarioName || r.goal)} | \`${r.finalStatus.toUpperCase()}\` | **${r.report.severity}** | ${vp} | ${r.diagnostics.networkFailures.length} | ${r.diagnostics.pageErrors.length} | ${r.diagnostics.consoleErrors.length} | ${r.diagnostics.layoutIssues.length} | ${(r.durationMs / 1000).toFixed(1)}s | [bug-report.md](${relReport}) |`
    );
  }
  for (const f of summary.failedScenarios) {
    lines.push(
      `| ${escapeMd(f.scenarioName)} | \`RUNNER_ERROR\` | **Critical** | - | - | - | - | - | - | ${escapeMd(f.error)} |`
    );
  }
  lines.push("");

  lines.push(`## Top Deduplicated Defects Across Suite (${mergedBugs.length})`);
  lines.push("");
  if (mergedBugs.length === 0) {
    lines.push("_Zero runtime, network, or layout anomalies detected across the suite._");
  } else {
    lines.push(`| Category | Summary | Occurrences | Affected Scenarios |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const bug of mergedBugs) {
      lines.push(
        `| \`${bug.category}\` | ${escapeMd(bug.summary)} | ${bug.occurrences} | ${escapeMd((bug.scenarios ?? []).join(", "))} |`
      );
    }
  }
  lines.push("");

  return lines.join("\n");
}

export function formatSuiteDashboardHtml(summary: SuiteRunSummary): string {
  const mergedBugs = mergeDeduplicatedIssues(
    summary.results.map((r) => ({
      scenarioName: r.scenarioName || r.goal,
      diagnostics: r.diagnostics,
    }))
  );

  const cardsHtml = summary.results
    .map((r) => {
      const relReport = path.relative(summary.outputDir, r.reportPath).replace(/\\/g, "/");
      const lastShot = r.actions[r.actions.length - 1]?.screenshotPath;
      const relShot = lastShot ? path.relative(summary.outputDir, lastShot).replace(/\\/g, "/") : "";
      const vp = r.viewport ? `${r.viewport.width}x${r.viewport.height}` : "1280x800";
      const badgeClass =
        r.finalStatus === "bug_found" ? "badge-bug" : r.finalStatus === "passed" ? "badge-pass" : "badge-block";
      return `
      <article class="card" data-status="${escapeHtml(r.finalStatus)}">
        <div class="card-head">
          <div>
            <h3>${escapeHtml(r.scenarioName || r.goal)}</h3>
            <div class="meta">${escapeHtml(r.targetUrl)} &bull; ${vp} &bull; ${(r.durationMs / 1000).toFixed(1)}s</div>
          </div>
          <span class="badge ${badgeClass}">${escapeHtml(r.finalStatus.toUpperCase())} (${escapeHtml(r.report.severity)})</span>
        </div>
        <p class="goal"><strong>Goal:</strong> ${escapeHtml(r.goal)}</p>
        <p class="summary">${escapeHtml(r.report.summary)}</p>
        <div class="counters">
          <span>Network: <strong>${r.diagnostics.networkFailures.length}</strong></span>
          <span>PageErr: <strong>${r.diagnostics.pageErrors.length}</strong></span>
          <span>Console: <strong>${r.diagnostics.consoleErrors.length}</strong></span>
          <span>Layout: <strong>${r.diagnostics.layoutIssues.length}</strong></span>
          <span>Steps: <strong>${r.actions.length}</strong></span>
        </div>
        ${relShot ? `<a href="${escapeHtml(relShot)}" target="_blank"><img class="thumb" src="${escapeHtml(relShot)}" alt="Final annotated screenshot" /></a>` : ""}
        <div class="card-foot">
          <a class="btn-link" href="${escapeHtml(relReport)}" target="_blank">Open Markdown Ticket</a>
        </div>
      </article>`;
    })
    .join("\n");

  const bugRowsHtml =
    mergedBugs.length === 0
      ? `<tr><td colspan="4" class="empty">No defects detected across suite.</td></tr>`
      : mergedBugs
          .map(
            (b) => `
          <tr>
            <td><span class="cat">${escapeHtml(b.category)}</span></td>
            <td><code>${escapeHtml(b.summary)}</code></td>
            <td>${b.occurrences}</td>
            <td>${escapeHtml((b.scenarios ?? []).join(", "))}</td>
          </tr>`
          )
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(summary.suiteName)} — Bug Hunter Dashboard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; padding: 28px; }
    .wrap { max-width: 1200px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 24px; border-bottom: 1px solid #1e293b; padding-bottom: 16px; }
    h1 { margin: 0; font-size: 24px; color: #f8fafc; }
    .sub { color: #94a3b8; font-size: 13px; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .kpi { background: #111c33; border: 1px solid #1e293b; border-radius: 12px; padding: 14px 16px; }
    .kpi .val { font-size: 26px; font-weight: 700; color: #f8fafc; }
    .kpi .lbl { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: .04em; }
    .filters { display: flex; gap: 8px; margin-bottom: 16px; }
    .filter-btn { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; padding: 7px 14px; border-radius: 999px; cursor: pointer; font-size: 13px; font-weight: 600; }
    .filter-btn.active { background: #2563eb; border-color: #2563eb; color: #fff; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 16px; margin-bottom: 28px; }
    .card { background: #111c33; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
    .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
    .card-head h3 { margin: 0 0 4px; font-size: 16px; color: #f8fafc; }
    .meta { font-size: 12px; color: #94a3b8; word-break: break-all; }
    .badge { font-size: 11px; font-weight: 700; padding: 4px 8px; border-radius: 6px; white-space: nowrap; }
    .badge-bug { background: #7f1d1d; color: #fecaca; }
    .badge-pass { background: #14532d; color: #bbf7d0; }
    .badge-block { background: #78350f; color: #fde68a; }
    .goal, .summary { margin: 0; font-size: 13px; line-height: 1.45; color: #cbd5e1; }
    .counters { display: flex; flex-wrap: wrap; gap: 10px; font-size: 12px; color: #94a3b8; background: #0f172a; padding: 8px 10px; border-radius: 8px; }
    .thumb { width: 100%; height: 170px; object-fit: cover; border-radius: 8px; border: 1px solid #334155; }
    .btn-link { display: inline-block; text-decoration: none; background: #2563eb; color: #fff; padding: 7px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; background: #111c33; border: 1px solid #1e293b; border-radius: 12px; overflow: hidden; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; font-size: 13px; }
    th { background: #0f172a; color: #94a3b8; font-weight: 600; }
    .cat { background: #1e293b; padding: 2px 7px; border-radius: 4px; font-size: 11px; text-transform: uppercase; }
    code { color: #93c5fd; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>${escapeHtml(summary.suiteName)}</h1>
        <div class="sub">Suite ID: ${escapeHtml(summary.suiteId)} &bull; Concurrency: ${summary.concurrency} &bull; Duration: ${(summary.durationMs / 1000).toFixed(2)}s</div>
      </div>
    </header>
    <section class="kpis">
      <div class="kpi"><div class="val">${summary.totalScenarios}</div><div class="lbl">Scenarios</div></div>
      <div class="kpi"><div class="val" style="color:#4ade80">${summary.passedCount}</div><div class="lbl">Passed</div></div>
      <div class="kpi"><div class="val" style="color:#f87171">${summary.bugFoundCount}</div><div class="lbl">Bugs Found</div></div>
      <div class="kpi"><div class="val" style="color:#fbbf24">${summary.blockedCount + summary.errorCount}</div><div class="lbl">Blocked / Errors</div></div>
      <div class="kpi"><div class="val" style="color:#60a5fa">${mergedBugs.length}</div><div class="lbl">Unique Defects</div></div>
    </section>
    <div class="filters">
      <button class="filter-btn active" onclick="filterCards('all', this)">All (${summary.results.length})</button>
      <button class="filter-btn" onclick="filterCards('bug_found', this)">Bugs Found (${summary.bugFoundCount})</button>
      <button class="filter-btn" onclick="filterCards('passed', this)">Passed (${summary.passedCount})</button>
    </div>
    <section class="grid" id="cards">${cardsHtml}</section>
    <h2 style="font-size:18px;margin-bottom:12px;">Deduplicated Defects Across Suite</h2>
    <table>
      <thead><tr><th>Category</th><th>Normalized Fingerprint / Summary</th><th>Hits</th><th>Affected Scenarios</th></tr></thead>
      <tbody>${bugRowsHtml}</tbody>
    </table>
  </div>
  <script>
    function filterCards(status, btn) {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('#cards .card').forEach(c => {
        c.style.display = (status === 'all' || c.dataset.status === status) ? 'flex' : 'none';
      });
    }
  </script>
</body>
</html>`;
}

export function writeSuiteReports(summary: SuiteRunSummary): void {
  fs.mkdirSync(summary.outputDir, { recursive: true });
  fs.writeFileSync(summary.summaryMarkdownPath, formatSuiteSummaryMarkdown(summary), "utf-8");
  fs.writeFileSync(summary.summaryJsonPath, JSON.stringify(summary, null, 2), "utf-8");
  fs.writeFileSync(summary.dashboardHtmlPath, formatSuiteDashboardHtml(summary), "utf-8");
  writeCiReports(summary);
}
