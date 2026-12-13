import { z } from "zod";

/**
 * Strict 4-action schema for the Vision LLM agent loop:
 * - click(id)
 * - type(id, text)
 * - scroll(direction)
 * - finish(status, findings)
 */
export const ClickActionSchema = z.object({
  action: z.literal("click"),
  id: z.number().int().positive().describe("Numeric badge ID of the interactive element to click"),
  thought: z.string().min(1).describe("Brief reasoning for why this element is clicked"),
});

export const TypeActionSchema = z.object({
  action: z.literal("type"),
  id: z.number().int().positive().describe("Numeric badge ID of the input, textarea, or select element"),
  text: z.string().describe("Text to type (or option label/value if element is a <select>)"),
  submit: z.boolean().optional().default(false).describe("Press Enter after typing if applicable"),
  thought: z.string().min(1).describe("Brief reasoning for typing this text"),
});

export const ScrollActionSchema = z.object({
  action: z.literal("scroll"),
  direction: z.enum(["down", "up"]).describe("Scroll direction within the viewport"),
  thought: z.string().min(1).describe("Brief reasoning for scrolling"),
});

export const FinishActionSchema = z.object({
  action: z.literal("finish"),
  status: z.enum(["passed", "bug_found", "blocked"]).describe("Final outcome of the exploration"),
  findings: z.string().min(1).describe("Concise summary of what happened and any bugs or blockers observed"),
  thought: z.string().min(1).describe("Final reasoning"),
});

export const AgentActionSchema = z.discriminatedUnion("action", [
  ClickActionSchema,
  TypeActionSchema,
  ScrollActionSchema,
  FinishActionSchema,
]);

export type AgentAction = z.infer<typeof AgentActionSchema>;

/**
 * Strict schema for the final structured bug report synthesis call.
 */
export const BugReportSchema = z.object({
  title: z.string().min(3).describe("Short, specific bug ticket title"),
  severity: z.enum(["Critical", "High", "Medium", "Low", "None"]),
  status: z.enum(["bug_found", "passed", "blocked"]),
  confidence: z
    .enum(["observed", "reproduced", "confirmed"])
    .default("observed")
    .describe("Evidence validation level: observed, reproduced, or confirmed"),
  severityRationale: z
    .string()
    .optional()
    .describe("Why this severity and confidence level were assigned"),
  summary: z.string().min(5).describe("Executive summary of the defect or test result"),
  stepsToReproduce: z
    .array(z.string().min(1))
    .min(1)
    .describe("Ordered list of clear reproduction steps"),
  actualBehavior: z.string().min(3).describe("What actually happened, referencing observed errors"),
  expectedBehavior: z.string().min(3).describe("What should have happened according to the user goal"),
  rootCauseHypothesis: z.string().optional().describe("Likely technical cause based on console/network logs"),
  recommendation: z.string().optional().describe("Suggested fix or next verification step"),
});

export type SynthesizedBugReport = z.infer<typeof BugReportSchema>;

export interface ConsoleErrorEvent {
  timestamp: string;
  step: number;
  type: string;
  text: string;
  location?: string;
}

export interface PageErrorEvent {
  timestamp: string;
  step: number;
  name: string;
  message: string;
  stack?: string;
}

export interface NetworkFailureEvent {
  timestamp: string;
  step: number;
  kind: "http_error" | "request_failed";
  method: string;
  url: string;
  status?: number;
  statusText?: string;
  errorText?: string;
  responseSnippet?: string;
}

export interface LayoutIssue {
  timestamp: string;
  step: number;
  kind: "broken_image" | "horizontal_overflow" | "clipped_or_zero_size";
  description: string;
  selectorHint?: string;
}

export interface InteractiveElement {
  id: number;
  tag: string;
  type?: string;
  role?: string;
  label: string;
  value?: string;
  placeholder?: string;
  href?: string;
  disabled?: boolean;
  options?: string[];
  selectorHint?: string;
  rect: { x: number; y: number; width: number; height: number };
}

export interface PageSnapshot {
  step: number;
  timestamp: string;
  url: string;
  title: string;
  ariaSnapshot?: string;
  screenshotPath: string;
  screenshotBase64: string;
  elements: InteractiveElement[];
  layoutIssues: LayoutIssue[];
  viewport: { width: number; height: number };
}

export interface RecordedActionStep {
  step: number;
  url: string;
  action: AgentAction;
  selectorHint?: string;
  elementTag?: string;
  elementRole?: string;
  elementLabel?: string;
  isSelect?: boolean;
}

export interface ActionLogEntry {
  step: number;
  timestamp: string;
  urlBefore: string;
  urlAfter: string;
  action: AgentAction;
  recordedStep?: RecordedActionStep;
  executionResult: string;
  screenshotPath: string;
  newConsoleErrors: ConsoleErrorEvent[];
  newPageErrors: PageErrorEvent[];
  newNetworkFailures: NetworkFailureEvent[];
  layoutIssues: LayoutIssue[];
}

export interface HuntDiagnostics {
  consoleErrors: ConsoleErrorEvent[];
  pageErrors: PageErrorEvent[];
  networkFailures: NetworkFailureEvent[];
  layoutIssues: LayoutIssue[];
}

export const ViewportSchema = z.object({
  width: z.number().int().min(320).max(3840),
  height: z.number().int().min(320).max(2160),
});

export const ScopeConfigSchema = z.object({
  authorized: z.boolean().optional(),
  allowLocal: z.boolean().optional(),
  allowPrivateNetwork: z.boolean().optional(),
  allowedHosts: z.array(z.string()).optional(),
  allowedPathPrefixes: z.array(z.string()).optional(),
  maxRequestsPerScenario: z.number().int().min(10).max(2000).optional(),
});

export const SuiteScenarioSchema = z.object({
  name: z.string().min(1),
  url: z.string().url(),
  goal: z.string().min(1),
  maxSteps: z.number().int().min(1).max(20).optional(),
  viewport: ViewportSchema.optional(),
  storageState: z.string().optional(),
  ignoreUrlPatterns: z.array(z.string()).optional(),
  disableScreenshots: z.boolean().optional(),
  scope: ScopeConfigSchema.optional(),
  tags: z.array(z.string()).optional(),
});

export const AuthRefreshConfigSchema = z.object({
  loginUrl: z.string().url(),
  storageStatePath: z.string().min(1),
  usernameEnv: z.string().min(1),
  passwordEnv: z.string().min(1),
  usernameSelector: z.string().optional(),
  passwordSelector: z.string().optional(),
  submitSelector: z.string().optional(),
  successUrlContains: z.string().optional(),
  maxAgeMinutes: z.number().int().min(1).max(1440).optional(),
});

export type AuthRefreshConfig = z.infer<typeof AuthRefreshConfigSchema>;

export const SuiteConfigSchema = z.object({
  name: z.string().min(1).default("Web Bug Hunter Suite"),
  concurrency: z.number().int().min(1).max(8).default(2),
  headless: z.boolean().optional(),
  failOnBugs: z.boolean().optional().default(true),
  failOnNewBugs: z.boolean().optional(),
  allowExternalAi: z.boolean().optional(),
  disableScreenshots: z.boolean().optional(),
  axTreeFirst: z.boolean().optional().default(true),
  maxVisionCalls: z.number().int().min(0).max(20).optional().default(3),
  autoRepro: z.boolean().optional().default(true),
  authRefresh: AuthRefreshConfigSchema.optional(),
  scope: ScopeConfigSchema.optional(),
  ignoreUrlPatterns: z.array(z.string()).optional().default([]),
  scenarios: z.array(SuiteScenarioSchema).min(1),
});

export type SuiteScenario = z.infer<typeof SuiteScenarioSchema>;
export type SuiteConfig = z.input<typeof SuiteConfigSchema>;
export type ParsedSuiteConfig = z.output<typeof SuiteConfigSchema>;

export interface HuntRunResult {
  runId: string;
  scenarioName?: string;
  tags?: string[];
  viewport?: { width: number; height: number };
  targetUrl: string;
  goal: string;
  providerUsed: string;
  modelUsed: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  finalStatus: "passed" | "bug_found" | "blocked";
  findings: string;
  reportPath: string;
  outputDir: string;
  traceZipPath?: string;
  reproSpecPath?: string;
  visionCallsUsed?: number;
  newRegressionsCount?: number;
  knownBaselineCount?: number;
  actions: ActionLogEntry[];
  diagnostics: HuntDiagnostics;
  report: SynthesizedBugReport;
}

export interface SuiteRunSummary {
  suiteId: string;
  suiteName: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  concurrency: number;
  totalScenarios: number;
  passedCount: number;
  bugFoundCount: number;
  blockedCount: number;
  errorCount: number;
  outputDir: string;
  summaryMarkdownPath: string;
  summaryJsonPath: string;
  dashboardHtmlPath: string;
  results: HuntRunResult[];
  failedScenarios: Array<{ scenarioName: string; url: string; error: string }>;
}
