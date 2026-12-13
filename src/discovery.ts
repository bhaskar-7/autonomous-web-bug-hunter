import { BugHunterBrowser } from "./browser.js";
import { redactUrl } from "./redaction.js";
import type { SuiteConfig } from "./schemas.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";

const DESTRUCTIVE_HINT_RE = /\b(logout|sign[-_ ]?out|delete|remove|destroy|purchase|checkout|pay|billing|cancel[-_ ]?account)\b/i;

export interface DiscoveredRoute {
  url: string;
  title: string;
  linksFound: number;
  formsFound: number;
  interactiveButtons: string[];
  skippedDestructiveLinks: string[];
}

export interface DiscoveryResult {
  startUrl: string;
  visitedRoutes: DiscoveredRoute[];
  suggestedSuite: SuiteConfig;
}

/**
 * Safely discovers same-origin routes and interactive forms within ScopePolicy.
 * Never clicks destructive/logout/payment actions during discovery.
 */
export async function discoverSafeRoutes(options: {
  startUrl: string;
  maxPages?: number;
  headless?: boolean;
  storageState?: string;
  scope?: Partial<ScopePolicy>;
}): Promise<DiscoveryResult> {
  const maxPages = Math.min(Math.max(options.maxPages ?? 5, 1), 25);
  const policy = buildDefaultScopePolicy(options.startUrl, options.scope);
  const startOrigin = new URL(options.startUrl).origin;

  const check = await validateDestinationUrl(options.startUrl, policy);
  if (!check.allowed) {
    throw new Error(`Scope/SSRF policy blocked discovery startUrl: ${check.reason}`);
  }

  const queue: string[] = [options.startUrl];
  const visited = new Set<string>();
  const visitedRoutes: DiscoveredRoute[] = [];

  while (queue.length > 0 && visitedRoutes.length < maxPages) {
    const currentUrl = queue.shift()!;
    const cleanKey = currentUrl.split("#")[0];
    if (visited.has(cleanKey)) continue;
    visited.add(cleanKey);

    const browser = new BugHunterBrowser({
      headless: options.headless ?? true,
      storageState: options.storageState,
      disableScreenshots: true,
      scopePolicy: policy,
    });

    try {
      await browser.launch(currentUrl);
      const snap = await browser.captureSnapshot(1, "");
      const links = snap.elements.filter((el) => el.tag === "a" && el.href);
      const buttons = snap.elements.filter((el) => el.tag === "button").map((b) => b.label);
      const inputs = snap.elements.filter((el) => el.tag === "input" || el.tag === "select" || el.tag === "textarea");

      const skippedDestructive: string[] = [];
      let sameOriginLinkCount = 0;

      for (const link of links) {
        if (!link.href) continue;
        let resolved: URL;
        try {
          resolved = new URL(link.href, currentUrl);
        } catch {
          continue;
        }
        if (resolved.origin !== startOrigin) continue;

        if (DESTRUCTIVE_HINT_RE.test(link.label) || DESTRUCTIVE_HINT_RE.test(resolved.pathname)) {
          skippedDestructive.push(redactUrl(resolved.toString()));
          continue;
        }

        sameOriginLinkCount += 1;
        const nextUrl = resolved.toString().split("#")[0];
        if (!visited.has(nextUrl) && !queue.includes(nextUrl)) {
          const nextCheck = await validateDestinationUrl(nextUrl, policy);
          if (nextCheck.allowed) {
            queue.push(nextUrl);
          }
        }
      }

      visitedRoutes.push({
        url: redactUrl(currentUrl),
        title: snap.title,
        linksFound: sameOriginLinkCount,
        formsFound: inputs.length > 0 ? 1 : 0,
        interactiveButtons: buttons.slice(0, 10),
        skippedDestructiveLinks: skippedDestructive,
      });
    } finally {
      await browser.close();
    }
  }

  const suggestedSuite: SuiteConfig = {
    name: `Discovered Suite (${new URL(options.startUrl).hostname})`,
    concurrency: 2,
    headless: true,
    failOnBugs: true,
    allowExternalAi: false,
    scope: {
      authorized: policy.authorized,
      allowLocal: policy.allowLocal,
      allowPrivateNetwork: policy.allowPrivateNetwork,
      allowedHosts: policy.allowedHosts,
      maxRequestsPerScenario: policy.maxRequestsPerScenario,
    },
    ignoreUrlPatterns: ["**/favicon.ico"],
    scenarios: visitedRoutes.map((route, idx) => ({
      name: `Route ${idx + 1}: ${route.title || new URL(route.url).pathname}`,
      url: route.url,
      goal:
        route.formsFound > 0
          ? "Verify page loads with zero console/network errors and check layout + form controls"
          : "Verify page loads cleanly with zero console/network/layout errors",
      maxSteps: 4,
      viewport: { width: 1280, height: 800 },
      tags: ["discovered", "smoke"],
    })),
  };

  return {
    startUrl: redactUrl(options.startUrl),
    visitedRoutes,
    suggestedSuite,
  };
}
