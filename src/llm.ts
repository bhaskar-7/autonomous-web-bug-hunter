import { z } from "zod";
import { redactSecrets } from "./redaction.js";
import {
  AgentActionSchema,
  BugReportSchema,
  type ActionLogEntry,
  type AgentAction,
  type HuntDiagnostics,
  type PageSnapshot,
  type SynthesizedBugReport,
} from "./schemas.js";

export type ProviderKind =
  | "auto"
  | "gemini"
  | "groq"
  | "openrouter"
  | "ollama"
  | "openai-compatible"
  | "local-demo";

export interface LLMConfig {
  provider?: ProviderKind;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  /** Must be true (or ALLOW_EXTERNAL_AI=true) to send page content/screenshots to hosted cloud AI APIs. */
  allowExternalAi?: boolean;
}

export interface ResolvedLLM {
  provider: Exclude<ProviderKind, "auto">;
  model: string;
  apiKey?: string;
  baseUrl?: string;
  isExternalCloud: boolean;
}

export function resolveLLMConfig(cfg: LLMConfig = {}): ResolvedLLM {
  const requested = (cfg.provider || (process.env.LLM_PROVIDER as ProviderKind) || "auto").toLowerCase() as ProviderKind;
  const allowExternal = cfg.allowExternalAi ?? process.env.ALLOW_EXTERNAL_AI === "true";

  const ensureExternalConsent = (providerName: string) => {
    if (!allowExternal) {
      throw new Error(
        `External AI provider "${providerName}" is blocked by default to prevent leaking page contents/screenshots. Pass --allow-external-ai (or ALLOW_EXTERNAL_AI=true) if the data owner approved external AI transfer, or use local Ollama / local-demo.`
      );
    }
  };

  if (requested === "local-demo") {
    return { provider: "local-demo", model: "heuristic-offline-v1", isExternalCloud: false };
  }

  if (requested === "gemini" || (requested === "auto" && process.env.GEMINI_API_KEY)) {
    const apiKey = cfg.apiKey || process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error("GEMINI_API_KEY is missing. Get a free key at https://aistudio.google.com/apikey");
    ensureExternalConsent("gemini");
    return {
      provider: "gemini",
      model: cfg.model || process.env.LLM_MODEL || "gemini-2.5-flash",
      apiKey,
      isExternalCloud: true,
    };
  }

  if (requested === "groq" || (requested === "auto" && process.env.GROQ_API_KEY)) {
    const apiKey = cfg.apiKey || process.env.GROQ_API_KEY;
    if (!apiKey) throw new Error("GROQ_API_KEY is missing. Get a free key at https://console.groq.com/keys");
    ensureExternalConsent("groq");
    return {
      provider: "groq",
      model: cfg.model || process.env.LLM_MODEL || "meta-llama/llama-4-scout-17b-16e-instruct",
      apiKey,
      baseUrl: cfg.baseUrl || process.env.LLM_BASE_URL || "https://api.groq.com/openai/v1",
      isExternalCloud: true,
    };
  }

  if (requested === "openrouter" || (requested === "auto" && process.env.OPENROUTER_API_KEY)) {
    const apiKey = cfg.apiKey || process.env.OPENROUTER_API_KEY;
    if (!apiKey) throw new Error("OPENROUTER_API_KEY is missing. Get a free key at https://openrouter.ai/keys");
    ensureExternalConsent("openrouter");
    return {
      provider: "openrouter",
      model: cfg.model || process.env.LLM_MODEL || "qwen/qwen2.5-vl-72b-instruct:free",
      apiKey,
      baseUrl: cfg.baseUrl || process.env.LLM_BASE_URL || "https://openrouter.ai/api/v1",
      isExternalCloud: true,
    };
  }

  if (requested === "ollama" || requested === "openai-compatible" || (requested === "auto" && process.env.LLM_BASE_URL)) {
    return {
      provider: requested === "ollama" ? "ollama" : "openai-compatible",
      model: cfg.model || process.env.LLM_MODEL || "qwen2.5vl",
      apiKey: cfg.apiKey || process.env.LLM_API_KEY || "ollama",
      baseUrl: cfg.baseUrl || process.env.LLM_BASE_URL || "http://localhost:11434/v1",
      isExternalCloud: false,
    };
  }

  return { provider: "local-demo", model: "heuristic-offline-v1", isExternalCloud: false };
}

/**
 * Extracts raw JSON from a model response that may contain markdown code fences.
 */
export function extractJsonString(raw: string): string {
  const trimmed = raw.trim();
  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch?.[1]) {
    return fenceMatch[1].trim();
  }
  const firstBrace = trimmed.indexOf("{");
  const lastBrace = trimmed.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return trimmed.slice(firstBrace, lastBrace + 1);
  }
  return trimmed;
}

function formatElementsForPrompt(snapshot: PageSnapshot): string {
  if (snapshot.elements.length === 0) {
    return "(No visible interactive elements detected in current viewport)";
  }
  return snapshot.elements
    .map((el) => {
      const parts = [`[${el.id}] <${el.tag}>`];
      if (el.type) parts.push(`type=${el.type}`);
      if (el.role) parts.push(`role=${el.role}`);
      parts.push(`label="${el.label}"`);
      if (el.placeholder) parts.push(`placeholder="${el.placeholder}"`);
      if (el.value !== undefined && el.value !== "") parts.push(`value="${el.value}"`);
      if (el.options && el.options.length > 0) parts.push(`options=[${el.options.join(" | ")}]`);
      if (el.disabled) parts.push("DISABLED");
      return parts.join(" ");
    })
    .join("\n");
}

function buildStepPrompt(params: {
  goal: string;
  step: number;
  maxSteps: number;
  snapshot: PageSnapshot;
  history: ActionLogEntry[];
  stallHint?: string;
  recentErrors: {
    consoleErrors: number;
    pageErrors: number;
    networkFailures: number;
    latestMessages: string[];
  };
}): string {
  const historyText =
    params.history.length === 0
      ? "None yet (initial page state)."
      : params.history
          .slice(-5)
          .map(
            (h) =>
              `Step ${h.step}: ${JSON.stringify(h.action)} -> ${h.executionResult} (errors: console=${h.newConsoleErrors.length}, page=${h.newPageErrors.length}, net=${h.newNetworkFailures.length})`
          )
          .join("\n");

  const errorText =
    params.recentErrors.latestMessages.length === 0
      ? "None observed so far."
      : redactSecrets(params.recentErrors.latestMessages.slice(-8).join("\n"));

  const layoutText =
    params.snapshot.layoutIssues.length === 0
      ? "None detected."
      : params.snapshot.layoutIssues.map((i) => `- [${i.kind}] ${i.description}`).join("\n");

  const stallBlock = params.stallHint ? `\nSTALL WARNING:\n${params.stallHint}\n` : "";
  const ariaBlock = params.snapshot.ariaSnapshot
    ? `\nACCESSIBILITY TREE (AXTree YAML):\n${params.snapshot.ariaSnapshot}\n`
    : "";

  return `You are an autonomous Web QA Bug Hunter driving a real browser to achieve a user goal and catch bugs (silent console errors, uncaught exceptions, HTTP 4xx/5xx failures, broken images/layouts, or broken UI flows).

GOAL: ${params.goal}
STEP: ${params.step} of ${params.maxSteps}
VIEWPORT: ${params.snapshot.viewport.width}x${params.snapshot.viewport.height}
CURRENT URL: ${params.snapshot.url}
PAGE TITLE: ${params.snapshot.title}

RECENT ACTION HISTORY:
${historyText}${stallBlock}

NEW RUNTIME / NETWORK ERRORS OBSERVED:
${errorText}

PASSIVE LAYOUT / ASSET CHECKS:
${layoutText}
${ariaBlock}
INDEXED VISIBLE INTERACTIVE ELEMENTS (matching red numbered badges when vision is attached):
${formatElementsForPrompt(params.snapshot)}

ALLOWED ACTIONS (respond with ONE strict JSON object matching one of these 4 shapes):
1. {"action": "click", "id": <number>, "thought": "<why>"}
2. {"action": "type", "id": <number>, "text": "<string>", "submit": false, "thought": "<why>"}
   (Note: if the target element is a <select>, set "text" to the exact option label you want to choose.)
3. {"action": "scroll", "direction": "down" | "up", "thought": "<why>"}
4. {"action": "finish", "status": "passed" | "bug_found" | "blocked", "findings": "<summary>", "thought": "<why>"}

RULES:
- Look closely at the annotated screenshot and element list.
- If a critical/goal-blocking bug, HTTP 4xx/5xx error, uncaught JS exception, broken UI state, or broken layout prevents the goal or confirms a bug, you may continue briefly to verify or call "finish" with status="bug_found" and cite exact evidence.
- If the user goal succeeded cleanly with zero errors, call "finish" with status="passed".
- Return ONLY valid JSON. No prose outside JSON.`;
}

/**
 * Resilient fetch with exponential backoff + Retry-After support for free-tier LLM rate limits (429/503).
 */
export async function fetchWithRateLimitRetry(
  url: string,
  init: RequestInit,
  maxRetries = 3
): Promise<Response> {
  let attempt = 0;
  while (true) {
    try {
      const res = await fetch(url, init);
      if ((res.status === 429 || res.status === 503) && attempt < maxRetries) {
        const retryAfterRaw = res.headers.get("retry-after");
        const retryAfterMs = retryAfterRaw && !Number.isNaN(Number(retryAfterRaw))
          ? Number(retryAfterRaw) * 1000
          : 0;
        const backoffMs = Math.max(retryAfterMs, 1000 * Math.pow(2, attempt)) + Math.floor(Math.random() * 400);
        await new Promise((r) => setTimeout(r, backoffMs));
        attempt += 1;
        continue;
      }
      return res;
    } catch (err) {
      if (attempt >= maxRetries) throw err;
      const backoffMs = 800 * Math.pow(2, attempt) + Math.floor(Math.random() * 300);
      await new Promise((r) => setTimeout(r, backoffMs));
      attempt += 1;
    }
  }
}

async function callGeminiVision(
  resolved: ResolvedLLM,
  prompt: string,
  screenshotBase64?: string
): Promise<string> {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    resolved.model
  )}:generateContent?key=${encodeURIComponent(resolved.apiKey || "")}`;

  const parts: Array<Record<string, unknown>> = [{ text: prompt }];
  if (screenshotBase64) {
    parts.push({
      inlineData: {
        mimeType: "image/png",
        data: screenshotBase64,
      },
    });
  }

  const res = await fetchWithRateLimitRetry(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [{ role: "user", parts }],
      generationConfig: {
        temperature: 0.1,
        responseMimeType: "application/json",
      },
    }),
  });

  if (!res.ok) {
    const errBody = await res.text();
    throw new Error(`Gemini API error (${res.status}): ${errBody.slice(0, 400)}`);
  }

  const data = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? "").join("") ?? "";
  if (!text) throw new Error("Gemini returned an empty response.");
  return text;
}

async function callOpenAICompatibleVision(
  resolved: ResolvedLLM,
  prompt: string,
  screenshotBase64?: string
): Promise<string> {
  const baseUrl = (resolved.baseUrl || "").replace(/\/+$/, "");
  const endpoint = `${baseUrl}/chat/completions`;

  const content: Array<Record<string, unknown>> = [{ type: "text", text: prompt }];
  if (screenshotBase64) {
    content.push({
      type: "image_url",
      image_url: { url: `data:image/png;base64,${screenshotBase64}` },
    });
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (resolved.apiKey) {
    headers["Authorization"] = `Bearer ${resolved.apiKey}`;
  }
  if (resolved.provider === "openrouter") {
    headers["HTTP-Referer"] = "https://localhost/web-bug-hunter";
    headers["X-Title"] = "Autonomous Web Bug Hunter";
  }

  const res = await fetchWithRateLimitRetry(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify({
      model: resolved.model,
      temperature: 0.1,
      response_format: { type: "json_object" },
      messages: [{ role: "user", content }],
    }),
  });

  if (!res.ok) {
    const errBody = await res.text();
    throw new Error(`${resolved.provider} API error (${res.status}): ${errBody.slice(0, 400)}`);
  }

  const data = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const text = data.choices?.[0]?.message?.content ?? "";
  if (!text) throw new Error(`${resolved.provider} returned an empty response.`);
  return text;
}

async function callWithZodRetry<Schema extends z.ZodType>(
  rawFetcher: (retryHint?: string) => Promise<string>,
  schema: Schema
): Promise<z.infer<Schema>> {
  let lastError = "";
  for (let attempt = 0; attempt < 2; attempt++) {
    const raw = await rawFetcher(attempt === 0 ? undefined : lastError);
    try {
      const parsed = JSON.parse(extractJsonString(raw));
      return schema.parse(parsed) as z.infer<Schema>;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }
  throw new Error(`Model failed strict Zod schema validation after retry: ${lastError}`);
}

/**
 * Deterministic zero-API-key heuristic brain for offline/free live demos & tests.
 * Uses the exact same 4-action Zod schema and evidence pipeline as cloud/local VLMs.
 */
function pickHeuristicDemoAction(params: {
  goal: string;
  step: number;
  maxSteps: number;
  snapshot: PageSnapshot;
  history: ActionLogEntry[];
  diagnostics: HuntDiagnostics;
}): AgentAction {
  const goalLower = params.goal.toLowerCase();
  const clickedIds = new Set(
    params.history
      .filter((h) => h.action.action === "click" || h.action.action === "type")
      .map((h) => (h.action as { id: number }).id)
  );

  const hasSeriousErrors =
    params.diagnostics.networkFailures.length > 0 ||
    params.diagnostics.pageErrors.length > 0 ||
    params.diagnostics.consoleErrors.length > 0;

  // If we already executed at least 2 interactive steps and captured errors, inspect one more item or finish with bug_found
  if (hasSeriousErrors && params.history.length >= 2) {
    const addToCartBtn = params.snapshot.elements.find(
      (el) =>
        !clickedIds.has(el.id) &&
        (el.tag === "button" || el.role === "button") &&
        /add to cart|checkout|submit/i.test(el.label)
    );
    if (addToCartBtn && params.history.length < 3) {
      return AgentActionSchema.parse({
        action: "click",
        id: addToCartBtn.id,
        thought: `An error was already captured, but let's also test "${addToCartBtn.label}" to check secondary goal flow.`,
      });
    }

    return AgentActionSchema.parse({
      action: "finish",
      status: "bug_found",
      findings: `Detected ${params.diagnostics.networkFailures.length} network failure(s), ${params.diagnostics.pageErrors.length} uncaught page error(s), ${params.diagnostics.consoleErrors.length} console error(s), and ${params.diagnostics.layoutIssues.length} layout issue(s) while pursuing goal: "${params.goal}".`,
      thought: "Sufficient runtime, network, and visual evidence collected to file a reproducible bug report.",
    });
  }

  // Step 1: look for price/sort <select> or search input matching the goal
  if (goalLower.includes("price") || goalLower.includes("filter")) {
    const priceSelect = params.snapshot.elements.find(
      (el) =>
        el.tag === "select" &&
        !clickedIds.has(el.id) &&
        (/price|filter/i.test(el.label) || el.options?.some((o) => /under|low|price/i.test(o)))
    );
    if (priceSelect) {
      const targetOption =
        priceSelect.options?.find((o) => /under \$?50|low to high/i.test(o)) ||
        priceSelect.options?.[1] ||
        priceSelect.options?.[0] ||
        "under-50";
      return AgentActionSchema.parse({
        action: "type",
        id: priceSelect.id,
        text: targetOption,
        thought: `Goal mentions price filtering; selecting "${targetOption}" in dropdown [${priceSelect.id}].`,
      });
    }

    const applyBtn = params.snapshot.elements.find(
      (el) => !clickedIds.has(el.id) && /apply|filter/i.test(el.label) && el.tag === "button"
    );
    if (applyBtn) {
      return AgentActionSchema.parse({
        action: "click",
        id: applyBtn.id,
        thought: `Clicking "${applyBtn.label}" button [${applyBtn.id}] to trigger price filter.`,
      });
    }
  }

  if (goalLower.includes("search")) {
    const searchInput = params.snapshot.elements.find(
      (el) =>
        el.tag === "input" &&
        !clickedIds.has(el.id) &&
        (/search/i.test(el.label) || /search/i.test(el.placeholder || ""))
    );
    if (searchInput) {
      const term = goalLower.includes("charger")
        ? "charger"
        : goalLower.includes("mouse")
          ? "mouse"
          : "headphones";
      return AgentActionSchema.parse({
        action: "type",
        id: searchInput.id,
        text: term,
        submit: true,
        thought: `Typing search query "${term}" into [${searchInput.id}].`,
      });
    }

    const applyBtn = params.snapshot.elements.find(
      (el) => !clickedIds.has(el.id) && /apply|search|filter/i.test(el.label) && el.tag === "button"
    );
    if (applyBtn) {
      return AgentActionSchema.parse({
        action: "click",
        id: applyBtn.id,
        thought: `Clicking "${applyBtn.label}" [${applyBtn.id}] to execute search.`,
      });
    }

    // Search goal completed without triggering unrelated actions
    const anyIssue = hasSeriousErrors || params.diagnostics.layoutIssues.length > 0;
    return AgentActionSchema.parse({
      action: "finish",
      status: anyIssue ? "bug_found" : "passed",
      findings: anyIssue
        ? `Search flow encountered ${params.diagnostics.networkFailures.length} network, ${params.diagnostics.pageErrors.length} page, ${params.diagnostics.consoleErrors.length} console, and ${params.diagnostics.layoutIssues.length} layout issue(s).`
        : "Search flow executed cleanly with zero runtime, network, or layout errors.",
      thought: "Search verification complete.",
    });
  }

  if (goalLower.includes("responsive") || goalLower.includes("layout") || goalLower.includes("mobile")) {
    const anyIssue = hasSeriousErrors || params.diagnostics.layoutIssues.length > 0;
    return AgentActionSchema.parse({
      action: "finish",
      status: anyIssue ? "bug_found" : "passed",
      findings: anyIssue
        ? `Responsive/layout inspection detected ${params.diagnostics.layoutIssues.length} layout issue(s) and ${params.diagnostics.networkFailures.length} network error(s).`
        : "Viewport layout rendered cleanly with zero overflow or broken assets.",
      thought: "Layout inspection complete.",
    });
  }

  if (goalLower.includes("cart") || goalLower.includes("add")) {
    const addBtn = params.snapshot.elements.find(
      (el) => !clickedIds.has(el.id) && /add to cart|buy|cart/i.test(el.label) && el.tag === "button"
    );
    if (addBtn) {
      return AgentActionSchema.parse({
        action: "click",
        id: addBtn.id,
        thought: `Clicking "${addBtn.label}" [${addBtn.id}] to test add-to-cart flow.`,
      });
    }
  }

  // Fallback: click first untested button/link, or scroll once, or finish
  const nextButton = params.snapshot.elements.find(
    (el) => !clickedIds.has(el.id) && (el.tag === "button" || el.tag === "a") && !el.disabled
  );
  if (nextButton && params.step < params.maxSteps) {
    return AgentActionSchema.parse({
      action: "click",
      id: nextButton.id,
      thought: `Exploring interactive element "${nextButton.label}" [${nextButton.id}].`,
    });
  }

  if (params.step === 1) {
    return AgentActionSchema.parse({
      action: "scroll",
      direction: "down",
      thought: "Scrolling down to inspect more elements.",
    });
  }

  const anyIssue = hasSeriousErrors || params.diagnostics.layoutIssues.length > 0;
  return AgentActionSchema.parse({
    action: "finish",
    status: anyIssue ? "bug_found" : "passed",
    findings: anyIssue
      ? `Observed ${params.diagnostics.networkFailures.length} network failures, ${params.diagnostics.pageErrors.length} page errors, ${params.diagnostics.consoleErrors.length} console errors, and ${params.diagnostics.layoutIssues.length} layout issues.`
      : "Completed interactive check with zero errors.",
    thought: "No further untried elements relevant to the goal.",
  });
}

function buildHeuristicBugReport(params: {
  goal: string;
  finalStatus: "passed" | "bug_found" | "blocked";
  findings: string;
  actions: ActionLogEntry[];
  diagnostics: HuntDiagnostics;
}): SynthesizedBugReport {
  const hasCriticalNetwork = params.diagnostics.networkFailures.some((n) => (n.status ?? 0) >= 500);
  const hasAnyError =
    params.diagnostics.networkFailures.length > 0 ||
    params.diagnostics.pageErrors.length > 0 ||
    params.diagnostics.consoleErrors.length > 0;

  const severity: SynthesizedBugReport["severity"] =
    params.finalStatus === "passed" && !hasAnyError && params.diagnostics.layoutIssues.length === 0
      ? "None"
      : hasCriticalNetwork || params.diagnostics.pageErrors.length > 0
        ? "High"
        : hasAnyError
          ? "Medium"
          : "Low";

  const steps = params.actions
    .filter((a) => a.action.action !== "finish")
    .map((a) => {
      const act = a.action;
      if (act.action === "click") return `Click element [${act.id}] (${act.thought})`;
      if (act.action === "type") return `Enter/select "${act.text}" in element [${act.id}] (${act.thought})`;
      if (act.action === "scroll") return `Scroll ${act.direction}`;
      return a.executionResult;
    });

  if (steps.length === 0) {
    steps.push(`Navigate to target page and inspect initial viewport for "${params.goal}"`);
  }

  const errorParts: string[] = [];
  if (params.diagnostics.networkFailures.length > 0) {
    const sortedNet = [...params.diagnostics.networkFailures].sort(
      (a, b) => (b.status ?? 0) - (a.status ?? 0)
    );
    const primary = sortedNet[0];
    errorParts.push(
      `HTTP ${primary.status ?? "ERR"} on ${primary.method} ${primary.url}${primary.responseSnippet ? ` (${primary.responseSnippet})` : ""}`
    );
  }
  if (params.diagnostics.pageErrors.length > 0) {
    errorParts.push(`Uncaught ${params.diagnostics.pageErrors[0].name}: ${params.diagnostics.pageErrors[0].message}`);
  }
  if (params.diagnostics.consoleErrors.length > 0) {
    errorParts.push(`Console error: ${params.diagnostics.consoleErrors[0].text}`);
  }
  if (params.diagnostics.layoutIssues.length > 0) {
    errorParts.push(`Layout issue: ${params.diagnostics.layoutIssues[0].description}`);
  }

  const hasRepeatedFailure =
    params.diagnostics.networkFailures.length >= 2 || params.diagnostics.pageErrors.length >= 2;
  const confidence: SynthesizedBugReport["confidence"] =
    !hasAnyError && params.diagnostics.layoutIssues.length === 0
      ? "confirmed"
      : hasRepeatedFailure
        ? "reproduced"
        : hasCriticalNetwork || params.diagnostics.pageErrors.length > 0
          ? "reproduced"
          : "observed";

  const severityRationale =
    severity === "None"
      ? "Zero runtime, network, or layout anomalies were captured."
      : `Assigned ${severity} (${confidence}) based on ${params.diagnostics.networkFailures.length} HTTP/network failure(s), ${params.diagnostics.pageErrors.length} uncaught page error(s), ${params.diagnostics.consoleErrors.length} console error(s), and ${params.diagnostics.layoutIssues.length} layout issue(s).`;

  return BugReportSchema.parse({
    title:
      params.finalStatus === "passed" && !hasAnyError
        ? `Verification Passed: ${params.goal}`
        : `Functional & Runtime Failure During "${params.goal}"`,
    severity,
    status: hasAnyError && params.finalStatus === "passed" ? "bug_found" : params.finalStatus,
    confidence,
    severityRationale,
    summary: params.findings,
    stepsToReproduce: steps,
    actualBehavior:
      errorParts.length > 0
        ? errorParts.join("; ")
        : "Page operated without capturing runtime or network failures.",
    expectedBehavior: `User goal ("${params.goal}") should complete cleanly with HTTP 2xx responses, zero console/page errors, and intact visual layout.`,
    rootCauseHypothesis:
      hasCriticalNetwork
        ? "Backend API endpoint returned HTTP 5xx and frontend failed to handle the error gracefully, triggering uncaught JS exceptions."
        : hasAnyError
          ? "Client-side validation/API contract mismatch caused silent failure."
          : "No defect detected.",
    recommendation:
      hasAnyError || params.diagnostics.layoutIssues.length > 0
        ? "Fix the failing API handler / null-check in frontend state update, surface user-friendly error states, and repair broken asset URLs."
        : "No action required.",
  });
}

export async function decideNextAction(params: {
  llm: ResolvedLLM;
  goal: string;
  step: number;
  maxSteps: number;
  snapshot: PageSnapshot;
  history: ActionLogEntry[];
  diagnostics: HuntDiagnostics;
  stallHint?: string;
  attachScreenshot?: boolean;
  recentErrors: {
    consoleErrors: number;
    pageErrors: number;
    networkFailures: number;
    latestMessages: string[];
  };
}): Promise<AgentAction> {
  if (params.llm.provider === "local-demo") {
    return pickHeuristicDemoAction(params);
  }

  const prompt = buildStepPrompt(params);
  const imageBase64 =
    params.attachScreenshot === false ? undefined : params.snapshot.screenshotBase64 || undefined;

  return callWithZodRetry(async (retryHint) => {
    const fullPrompt = retryHint
      ? `${prompt}\n\nPREVIOUS OUTPUT FAILED VALIDATION (${retryHint}). Return ONLY valid JSON matching the schema.`
      : prompt;

    if (params.llm.provider === "gemini") {
      return callGeminiVision(params.llm, fullPrompt, imageBase64);
    }
    return callOpenAICompatibleVision(params.llm, fullPrompt, imageBase64);
  }, AgentActionSchema);
}

export async function synthesizeBugReport(params: {
  llm: ResolvedLLM;
  targetUrl: string;
  goal: string;
  finalStatus: "passed" | "bug_found" | "blocked";
  findings: string;
  actions: ActionLogEntry[];
  diagnostics: HuntDiagnostics;
  finalScreenshotBase64?: string;
}): Promise<SynthesizedBugReport> {
  if (params.llm.provider === "local-demo") {
    return buildHeuristicBugReport(params);
  }

  const actionTrace = params.actions
    .map((a) => `Step ${a.step} (${a.timestamp}): ${JSON.stringify(a.action)} -> ${a.executionResult}`)
    .join("\n");

  const prompt = `You are a Principal QA Engineer writing a concise, ready-to-file bug ticket from automated browser evidence.

TARGET URL: ${params.targetUrl}
USER GOAL: ${params.goal}
AGENT FINAL STATUS: ${params.finalStatus}
AGENT FINDINGS: ${params.findings}

ACTION TRACE:
${actionTrace || "No actions executed."}

CAPTURED CONSOLE ERRORS (${params.diagnostics.consoleErrors.length}):
${JSON.stringify(params.diagnostics.consoleErrors.slice(0, 15), null, 2)}

CAPTURED UNCAUGHT PAGE ERRORS (${params.diagnostics.pageErrors.length}):
${JSON.stringify(params.diagnostics.pageErrors.slice(0, 15), null, 2)}

CAPTURED NETWORK FAILURES 4xx/5xx (${params.diagnostics.networkFailures.length}):
${JSON.stringify(params.diagnostics.networkFailures.slice(0, 15), null, 2)}

CAPTURED LAYOUT / BROKEN ASSET ISSUES (${params.diagnostics.layoutIssues.length}):
${JSON.stringify(params.diagnostics.layoutIssues.slice(0, 15), null, 2)}

Return ONLY a valid JSON object matching this exact schema:
{
  "title": "string",
  "severity": "Critical" | "High" | "Medium" | "Low" | "None",
  "status": "bug_found" | "passed" | "blocked",
  "confidence": "observed" | "reproduced" | "confirmed",
  "severityRationale": "string",
  "summary": "string",
  "stepsToReproduce": ["step 1", "step 2", ...],
  "actualBehavior": "string",
  "expectedBehavior": "string",
  "rootCauseHypothesis": "string",
  "recommendation": "string"
}
Note: Never mark a finding "confirmed" from an AI guess alone; use "observed" unless deterministic runtime/network evidence repeatedly reproduced it.`;

  return callWithZodRetry(async (retryHint) => {
    const fullPrompt = retryHint
      ? `${prompt}\n\nPREVIOUS OUTPUT FAILED VALIDATION (${retryHint}). Return ONLY valid JSON.`
      : prompt;
    if (params.llm.provider === "gemini") {
      return callGeminiVision(params.llm, fullPrompt, params.finalScreenshotBase64);
    }
    return callOpenAICompatibleVision(params.llm, fullPrompt, params.finalScreenshotBase64);
  }, BugReportSchema);
}
