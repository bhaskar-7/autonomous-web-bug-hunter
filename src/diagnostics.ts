import type {
  ConsoleErrorEvent,
  HuntDiagnostics,
  LayoutIssue,
  NetworkFailureEvent,
  PageErrorEvent,
} from "./schemas.js";

export interface DeduplicatedIssue {
  fingerprint: string;
  category: "network" | "pageerror" | "console" | "layout";
  severityScore: number;
  summary: string;
  occurrences: number;
  firstSeenStep: number;
  lastSeenStep: number;
  sampleUrl?: string;
  scenarios?: string[];
}

export function normalizeUrlForFingerprint(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    // Strip volatile query params like cachebusters or tokens while keeping route + param keys
    const keys = Array.from(u.searchParams.keys()).sort();
    return `${u.origin}${u.pathname}${keys.length ? `?keys=${keys.join(",")}` : ""}`;
  } catch {
    return rawUrl.split("?")[0];
  }
}

export function shouldIgnoreUrl(url: string, ignorePatterns: string[] = []): boolean {
  if (!ignorePatterns.length) return false;
  return ignorePatterns.some((pattern) => {
    const trimmed = pattern.trim();
    if (!trimmed) return false;
    // Simple wildcard (* and **) matching
    const escaped = trimmed
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*\*/g, ".*")
      .replace(/\*/g, "[^/]*");
    return new RegExp(escaped, "i").test(url);
  });
}

export function deduplicateDiagnostics(
  diagnostics: HuntDiagnostics,
  scenarioName?: string
): DeduplicatedIssue[] {
  const map = new Map<string, DeduplicatedIssue>();

  const upsert = (
    fingerprint: string,
    category: DeduplicatedIssue["category"],
    severityScore: number,
    summary: string,
    step: number,
    sampleUrl?: string
  ) => {
    const existing = map.get(fingerprint);
    if (existing) {
      existing.occurrences += 1;
      existing.firstSeenStep = Math.min(existing.firstSeenStep, step);
      existing.lastSeenStep = Math.max(existing.lastSeenStep, step);
      if (scenarioName && existing.scenarios && !existing.scenarios.includes(scenarioName)) {
        existing.scenarios.push(scenarioName);
      }
      return;
    }
    map.set(fingerprint, {
      fingerprint,
      category,
      severityScore,
      summary,
      occurrences: 1,
      firstSeenStep: step,
      lastSeenStep: step,
      sampleUrl,
      scenarios: scenarioName ? [scenarioName] : undefined,
    });
  };

  for (const nf of diagnostics.networkFailures) {
    const normUrl = normalizeUrlForFingerprint(nf.url);
    const statusKey = nf.status ? `HTTP_${nf.status}` : nf.errorText || "FAILED";
    const fp = `net:${nf.method}:${statusKey}:${normUrl}`;
    const score = (nf.status ?? 0) >= 500 ? 95 : (nf.status ?? 0) >= 400 ? 75 : 80;
    upsert(fp, "network", score, `${nf.method} ${normUrl} -> ${statusKey}`, nf.step, nf.url);
  }

  for (const pe of diagnostics.pageErrors) {
    const fp = `page:${pe.name}:${pe.message.slice(0, 120)}`;
    upsert(fp, "pageerror", 90, `${pe.name}: ${pe.message}`, pe.step);
  }

  for (const ce of diagnostics.consoleErrors) {
    const cleanText = ce.text.replace(/https?:\/\/\S+/g, "<url>").slice(0, 140);
    const fp = `console:${cleanText}`;
    upsert(fp, "console", 55, ce.text.slice(0, 180), ce.step, ce.location);
  }

  for (const li of diagnostics.layoutIssues) {
    const fp = `layout:${li.kind}:${li.selectorHint || li.description.slice(0, 100)}`;
    const score = li.kind === "horizontal_overflow" ? 65 : 60;
    upsert(fp, "layout", score, `[${li.kind}] ${li.description}`, li.step);
  }

  return Array.from(map.values()).sort(
    (a, b) => b.severityScore - a.severityScore || b.occurrences - a.occurrences
  );
}

export function mergeDeduplicatedIssues(
  batches: Array<{ scenarioName: string; diagnostics: HuntDiagnostics }>
): DeduplicatedIssue[] {
  const merged = new Map<string, DeduplicatedIssue>();
  for (const batch of batches) {
    const items = deduplicateDiagnostics(batch.diagnostics, batch.scenarioName);
    for (const item of items) {
      const existing = merged.get(item.fingerprint);
      if (existing) {
        existing.occurrences += item.occurrences;
        existing.firstSeenStep = Math.min(existing.firstSeenStep, item.firstSeenStep);
        existing.lastSeenStep = Math.max(existing.lastSeenStep, item.lastSeenStep);
        for (const s of item.scenarios ?? []) {
          if (existing.scenarios && !existing.scenarios.includes(s)) {
            existing.scenarios.push(s);
          }
        }
      } else {
        merged.set(item.fingerprint, {
          ...item,
          scenarios: item.scenarios ? [...item.scenarios] : [],
        });
      }
    }
  }
  return Array.from(merged.values()).sort(
    (a, b) =>
      (b.scenarios?.length ?? 0) - (a.scenarios?.length ?? 0) ||
      b.severityScore - a.severityScore ||
      b.occurrences - a.occurrences
  );
}

export function filterIgnoredDiagnostics(
  consoleErrors: ConsoleErrorEvent[],
  pageErrors: PageErrorEvent[],
  networkFailures: NetworkFailureEvent[],
  layoutIssues: LayoutIssue[],
  ignoreUrlPatterns: string[] = []
): HuntDiagnostics {
  if (ignoreUrlPatterns.length === 0) {
    return { consoleErrors, pageErrors, networkFailures, layoutIssues };
  }
  return {
    consoleErrors: consoleErrors.filter((c) => !c.location || !shouldIgnoreUrl(c.location, ignoreUrlPatterns)),
    pageErrors,
    networkFailures: networkFailures.filter((n) => !shouldIgnoreUrl(n.url, ignoreUrlPatterns)),
    layoutIssues,
  };
}
