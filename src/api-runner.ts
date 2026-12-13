import fs from "node:fs";
import path from "node:path";
import { redactJsonValue, redactSecrets, redactUrl } from "./redaction.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";

export interface OpenApiEndpoint {
  method: string;
  path: string;
  summary?: string;
  operationId?: string;
  hasPathParams: boolean;
  expectedStatuses: number[];
}

export interface ApiAssertionSpec {
  name: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  headers?: Record<string, string>;
  body?: unknown;
  expectedStatus: number;
  requiredHeaders?: string[];
  requiredJsonFields?: string[];
  maxResponseTimeMs?: number;
}

export interface ApiCheckResult {
  name: string;
  method: string;
  url: string;
  passed: boolean;
  confidence: "confirmed";
  actualStatus?: number;
  expectedStatus: number;
  durationMs: number;
  failures: string[];
  sanitizedSnippet?: string;
}

export interface ApiSuiteReport {
  baseUrl: string;
  startedAt: string;
  finishedAt: string;
  totalChecks: number;
  passedCount: number;
  failedCount: number;
  discoveredEndpoints: OpenApiEndpoint[];
  results: ApiCheckResult[];
}

/**
 * Parses an OpenAPI 3.x / Swagger 2.0 JSON spec from disk and returns a safe endpoint inventory.
 */
export function loadOpenApiInventory(specPath: string): {
  title: string;
  version: string;
  endpoints: OpenApiEndpoint[];
} {
  const abs = path.resolve(specPath);
  const raw = JSON.parse(fs.readFileSync(abs, "utf-8")) as {
    info?: { title?: string; version?: string };
    paths?: Record<string, Record<string, { summary?: string; operationId?: string; responses?: Record<string, unknown> }>>;
  };

  const endpoints: OpenApiEndpoint[] = [];
  const pathsObj = raw.paths ?? {};
  const httpMethods = new Set(["get", "post", "put", "patch", "delete", "head", "options"]);

  for (const [routePath, methodsObj] of Object.entries(pathsObj)) {
    for (const [m, op] of Object.entries(methodsObj || {})) {
      if (!httpMethods.has(m.toLowerCase())) continue;
      const statuses = Object.keys(op?.responses ?? {})
        .map((s) => Number(s))
        .filter((n) => Number.isInteger(n) && n >= 100 && n < 600);

      endpoints.push({
        method: m.toUpperCase(),
        path: routePath,
        summary: op?.summary,
        operationId: op?.operationId,
        hasPathParams: /\{[^}]+\}/.test(routePath),
        expectedStatuses: statuses.length > 0 ? statuses : [200],
      });
    }
  }

  return {
    title: raw.info?.title || "OpenAPI Spec",
    version: raw.info?.version || "1.0.0",
    endpoints,
  };
}

/**
 * Generates safe, non-destructive default GET assertions from an OpenAPI inventory.
 */
export function buildSafeGetAssertionsFromOpenApi(endpoints: OpenApiEndpoint[]): ApiAssertionSpec[] {
  return endpoints
    .filter((ep) => ep.method === "GET" && !ep.hasPathParams)
    .map((ep) => {
      const preferred2xx = ep.expectedStatuses.find((s) => s >= 200 && s < 300) ?? 200;
      return {
        name: ep.operationId || `GET ${ep.path}`,
        method: "GET" as const,
        path: ep.path,
        expectedStatus: preferred2xx,
      };
    });
}

function hasJsonPath(obj: unknown, dottedPath: string): boolean {
  const parts = dottedPath.split(".").filter(Boolean);
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") return false;
    if (!(part in (cur as Record<string, unknown>))) return false;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur !== undefined;
}

export async function runDeterministicApiChecks(options: {
  baseUrl: string;
  assertions?: ApiAssertionSpec[];
  openApiSpecPath?: string;
  scope?: Partial<ScopePolicy>;
  maxResponseBytes?: number;
}): Promise<ApiSuiteReport> {
  const startedAt = new Date().toISOString();
  const policy = buildDefaultScopePolicy(options.baseUrl, options.scope);
  const maxBytes = options.maxResponseBytes ?? 2 * 1024 * 1024;

  let discoveredEndpoints: OpenApiEndpoint[] = [];
  let assertions = options.assertions ? [...options.assertions] : [];

  if (options.openApiSpecPath) {
    const inv = loadOpenApiInventory(options.openApiSpecPath);
    discoveredEndpoints = inv.endpoints;
    if (assertions.length === 0) {
      assertions = buildSafeGetAssertionsFromOpenApi(inv.endpoints);
    }
  }

  const results: ApiCheckResult[] = [];
  for (const check of assertions) {
    const targetUrl = new URL(check.path, options.baseUrl).toString();
    const startMs = Date.now();
    const failures: string[] = [];

    const scopeRes = await validateDestinationUrl(targetUrl, policy);
    if (!scopeRes.allowed) {
      results.push({
        name: check.name,
        method: check.method,
        url: redactUrl(targetUrl),
        passed: false,
        confidence: "confirmed",
        expectedStatus: check.expectedStatus,
        durationMs: Date.now() - startMs,
        failures: [`Scope/SSRF policy blocked request: ${scopeRes.reason}`],
      });
      continue;
    }

    try {
      const res = await fetch(targetUrl, {
        method: check.method,
        headers: {
          ...(check.body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(check.headers ?? {}),
        },
        body: check.body !== undefined ? JSON.stringify(check.body) : undefined,
        redirect: "manual",
      });

      const durationMs = Date.now() - startMs;
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (loc) {
          const redirUrl = new URL(loc, targetUrl).toString();
          const redirCheck = await validateDestinationUrl(redirUrl, policy);
          if (!redirCheck.allowed) {
            failures.push(`Blocked unsafe redirect to ${redactUrl(redirUrl)}: ${redirCheck.reason}`);
          }
        }
      }

      if (res.status !== check.expectedStatus) {
        failures.push(`Expected HTTP ${check.expectedStatus}, got HTTP ${res.status}`);
      }

      if (check.maxResponseTimeMs !== undefined && durationMs > check.maxResponseTimeMs) {
        failures.push(`Response took ${durationMs}ms > maxResponseTimeMs (${check.maxResponseTimeMs}ms)`);
      }

      for (const reqHdr of check.requiredHeaders ?? []) {
        if (!res.headers.get(reqHdr)) {
          failures.push(`Missing required header "${reqHdr}"`);
        }
      }

      const rawText = await res.text();
      if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
        failures.push(`Response body exceeded maxResponseBytes (${maxBytes})`);
      }

      const truncated = rawText.slice(0, 400);
      let sanitizedSnippet = redactSecrets(truncated);

      if (check.requiredJsonFields && check.requiredJsonFields.length > 0) {
        try {
          const json = JSON.parse(rawText);
          sanitizedSnippet = JSON.stringify(redactJsonValue(json)).slice(0, 400);
          for (const field of check.requiredJsonFields) {
            if (!hasJsonPath(json, field)) {
              failures.push(`Missing required JSON field "${field}"`);
            }
          }
        } catch {
          failures.push("Response is not valid JSON for requiredJsonFields assertion");
        }
      }

      results.push({
        name: check.name,
        method: check.method,
        url: redactUrl(targetUrl),
        passed: failures.length === 0,
        confidence: "confirmed",
        actualStatus: res.status,
        expectedStatus: check.expectedStatus,
        durationMs,
        failures,
        sanitizedSnippet,
      });
    } catch (err) {
      results.push({
        name: check.name,
        method: check.method,
        url: redactUrl(targetUrl),
        passed: false,
        confidence: "confirmed",
        expectedStatus: check.expectedStatus,
        durationMs: Date.now() - startMs,
        failures: [`Request threw error: ${redactSecrets(err instanceof Error ? err.message : String(err))}`],
      });
    }
  }

  return {
    baseUrl: redactUrl(options.baseUrl),
    startedAt,
    finishedAt: new Date().toISOString(),
    totalChecks: results.length,
    passedCount: results.filter((r) => r.passed).length,
    failedCount: results.filter((r) => !r.passed).length,
    discoveredEndpoints,
    results,
  };
}
