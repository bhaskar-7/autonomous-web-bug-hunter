import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { deduplicateDiagnostics, type DeduplicatedIssue } from "./diagnostics.js";
import type { HuntDiagnostics, HuntRunResult } from "./schemas.js";

export interface BaselineEntry {
  hash: string;
  category: DeduplicatedIssue["category"];
  fingerprint: string;
  summary: string;
  firstSeenAt: string;
}

export interface BaselineStore {
  version: 1;
  updatedAt: string;
  entries: BaselineEntry[];
}

export interface BaselineDiffResult {
  newRegressions: Array<DeduplicatedIssue & { hash: string }>;
  knownBaselineIssues: Array<DeduplicatedIssue & { hash: string }>;
}

export function computeFingerprintHash(category: string, fingerprint: string): string {
  return crypto.createHash("sha256").update(`${category}::${fingerprint}`).digest("hex").slice(0, 16);
}

export function loadBaselineStore(baselinePath: string): BaselineStore {
  const abs = path.resolve(baselinePath);
  if (!fs.existsSync(abs)) {
    return { version: 1, updatedAt: new Date().toISOString(), entries: [] };
  }
  return JSON.parse(fs.readFileSync(abs, "utf-8")) as BaselineStore;
}

export function saveBaselineStore(baselinePath: string, store: BaselineStore): string {
  const abs = path.resolve(baselinePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  store.updatedAt = new Date().toISOString();
  fs.writeFileSync(abs, JSON.stringify(store, null, 2), "utf-8");
  return abs;
}

export function diffDiagnosticsAgainstBaseline(
  diagnostics: HuntDiagnostics,
  baselinePath: string,
  scenarioName?: string
): BaselineDiffResult {
  const store = loadBaselineStore(baselinePath);
  const knownSet = new Set(store.entries.map((e) => e.hash));
  const deduped = deduplicateDiagnostics(diagnostics, scenarioName);

  const newRegressions: Array<DeduplicatedIssue & { hash: string }> = [];
  const knownBaselineIssues: Array<DeduplicatedIssue & { hash: string }> = [];

  for (const issue of deduped) {
    const hash = computeFingerprintHash(issue.category, issue.fingerprint);
    if (knownSet.has(hash)) {
      knownBaselineIssues.push({ ...issue, hash });
    } else {
      newRegressions.push({ ...issue, hash });
    }
  }

  return { newRegressions, knownBaselineIssues };
}

export function updateBaselineFromRuns(
  runs: HuntRunResult[],
  baselinePath: string
): { addedCount: number; totalCount: number; baselinePath: string } {
  const store = loadBaselineStore(baselinePath);
  const existing = new Set(store.entries.map((e) => e.hash));
  let addedCount = 0;

  for (const run of runs) {
    const deduped = deduplicateDiagnostics(run.diagnostics, run.scenarioName || run.goal);
    for (const issue of deduped) {
      const hash = computeFingerprintHash(issue.category, issue.fingerprint);
      if (!existing.has(hash)) {
        existing.add(hash);
        store.entries.push({
          hash,
          category: issue.category,
          fingerprint: issue.fingerprint,
          summary: issue.summary,
          firstSeenAt: new Date().toISOString(),
        });
        addedCount += 1;
      }
    }
  }

  const saved = saveBaselineStore(baselinePath, store);
  return { addedCount, totalCount: store.entries.length, baselinePath: saved };
}
