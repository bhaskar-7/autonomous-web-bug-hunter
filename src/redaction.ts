import type { HuntDiagnostics, HuntRunResult } from "./schemas.js";

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "pwd",
  "auth",
  "authorization",
  "sig",
  "signature",
  "session",
  "sessionid",
  "code",
  "jwt",
]);

const SENSITIVE_OBJECT_KEY_RE =
  /^(authorization|cookie|set-cookie|x-api-key|x-auth-token|password|passwd|pwd|secret|token|access_token|refresh_token|accesstoken|refreshtoken|apikey|api_key|privatekey|private_key|ssn|creditcard|credit_card|cvv|pin)$/i;

/**
 * Redacts sensitive tokens, credentials, headers, and query-string secrets from arbitrary text.
 */
export function redactSecrets(input: string): string {
  if (!input) return input;
  let out = input;

  // Authorization / Cookie / API key header patterns
  out = out.replace(
    /\b(Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*([^\r\n]+)/gi,
    (_m, hdr: string) => `${hdr}: [REDACTED]`
  );

  // Bearer / Basic tokens
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi, "$1 [REDACTED]");

  // JWT tokens (header.payload.signature)
  out = out.replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, "[REDACTED_JWT]");

  // Common cloud/AI key prefixes
  out = out.replace(/\b(AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9\-_]{16,}|gsk_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, "[REDACTED_KEY]");

  // JSON key-value secrets in text snippets
  out = out.replace(
    /"(password|passwd|secret|token|access_token|refresh_token|apiKey|api_key|authorization|cookie)"\s*:\s*"([^"]*)"/gi,
    (_m, k: string) => `"${k}":"[REDACTED]"`
  );

  // Query-string secret parameters in embedded URLs
  out = out.replace(/([?&])([a-zA-Z0-9_.-]+)=([^&\s"'`]+)/g, (match, sep: string, key: string) => {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      return `${sep}${key}=[REDACTED]`;
    }
    return match;
  });

  return out;
}

export function redactUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    for (const key of Array.from(u.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
        u.searchParams.set(key, "REDACTED");
      }
    }
    return u.toString();
  } catch {
    return redactSecrets(rawUrl);
  }
}

export function redactJsonValue<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return redactSecrets(value) as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item)) as unknown as T;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_OBJECT_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactJsonValue(v);
      }
    }
    return out as T;
  }
  return value;
}

export function sanitizeDiagnostics(diag: HuntDiagnostics): HuntDiagnostics {
  return {
    consoleErrors: diag.consoleErrors.map((c) => ({
      ...c,
      text: redactSecrets(c.text),
      location: c.location ? redactUrl(c.location) : undefined,
    })),
    pageErrors: diag.pageErrors.map((p) => ({
      ...p,
      message: redactSecrets(p.message),
      stack: p.stack ? redactSecrets(p.stack) : undefined,
    })),
    networkFailures: diag.networkFailures.map((n) => ({
      ...n,
      url: redactUrl(n.url),
      errorText: n.errorText ? redactSecrets(n.errorText) : undefined,
      responseSnippet: n.responseSnippet ? redactSecrets(n.responseSnippet) : undefined,
    })),
    layoutIssues: diag.layoutIssues.map((l) => ({
      ...l,
      description: redactSecrets(l.description),
    })),
  };
}

export function sanitizeRunResult(result: HuntRunResult): HuntRunResult {
  return {
    ...result,
    targetUrl: redactUrl(result.targetUrl),
    findings: redactSecrets(result.findings),
    diagnostics: sanitizeDiagnostics(result.diagnostics),
    actions: result.actions.map((a) => ({
      ...a,
      urlBefore: redactUrl(a.urlBefore),
      urlAfter: redactUrl(a.urlAfter),
      executionResult: redactSecrets(a.executionResult),
      action:
        a.action.action === "type" && /password|secret|token|key/i.test(a.action.thought)
          ? { ...a.action, text: "[REDACTED]", thought: redactSecrets(a.action.thought) }
          : { ...a.action, thought: redactSecrets(a.action.thought) },
      newConsoleErrors: sanitizeDiagnostics({
        consoleErrors: a.newConsoleErrors,
        pageErrors: [],
        networkFailures: [],
        layoutIssues: [],
      }).consoleErrors,
      newPageErrors: sanitizeDiagnostics({
        consoleErrors: [],
        pageErrors: a.newPageErrors,
        networkFailures: [],
        layoutIssues: [],
      }).pageErrors,
      newNetworkFailures: sanitizeDiagnostics({
        consoleErrors: [],
        pageErrors: [],
        networkFailures: a.newNetworkFailures,
        layoutIssues: [],
      }).networkFailures,
    })),
    report: {
      ...result.report,
      title: redactSecrets(result.report.title),
      summary: redactSecrets(result.report.summary),
      stepsToReproduce: result.report.stepsToReproduce.map((s) => redactSecrets(s)),
      actualBehavior: redactSecrets(result.report.actualBehavior),
      expectedBehavior: redactSecrets(result.report.expectedBehavior),
      rootCauseHypothesis: result.report.rootCauseHypothesis
        ? redactSecrets(result.report.rootCauseHypothesis)
        : undefined,
      recommendation: result.report.recommendation
        ? redactSecrets(result.report.recommendation)
        : undefined,
    },
  };
}
