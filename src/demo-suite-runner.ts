import "dotenv/config";
import type { ProviderKind } from "./llm.js";
import { startDemoStore } from "./demo-site.js";
import { runBugHuntSuite } from "./suite.js";

async function main(): Promise<void> {
  const headless = process.argv.includes("--headless") || process.env.HEADLESS === "true";
  const providerArgIdx = process.argv.indexOf("--provider");
  const provider = (
    providerArgIdx !== -1 ? process.argv[providerArgIdx + 1] : process.env.LLM_PROVIDER || "auto"
  ) as ProviderKind;

  console.log("Starting local NovaShop Demo Store for medium-scale concurrent suite...");
  const server = await startDemoStore(0);
  console.log(`Demo Store listening at: ${server.url}\n`);

  try {
    const summary = await runBugHuntSuite({
      headless,
      llm: { provider },
      scope: {
        authorized: true,
        allowLocal: true,
        allowedHosts: ["127.0.0.1"],
      },
      config: {
        name: "NovaShop Medium-Scale QA Suite",
        concurrency: 2,
        failOnBugs: false,
        ignoreUrlPatterns: [],
        scenarios: [
          {
            name: "Desktop: Filter Under $50 & Add to Cart",
            url: server.url,
            goal: "Filter products by price under $50 and add one to cart",
            maxSteps: 6,
            viewport: { width: 1280, height: 800 },
            tags: ["desktop", "e2e", "regression"],
          },
          {
            name: "Mobile 390px: Responsive Layout Check",
            url: server.url,
            goal: "Check mobile responsive layout and horizontal overflow",
            maxSteps: 3,
            viewport: { width: 390, height: 844 },
            tags: ["mobile", "responsive"],
          },
          {
            name: "Desktop Clean Assets: Search Charger Flow",
            url: `${server.url}/?clean=1`,
            goal: "Search for charger and verify results",
            maxSteps: 5,
            viewport: { width: 1280, height: 800 },
            tags: ["desktop", "smoke"],
          },
          {
            name: "Desktop: Add-to-Cart API Check",
            url: `${server.url}/?clean=1`,
            goal: "Add a product to cart",
            maxSteps: 4,
            viewport: { width: 1280, height: 800 },
            tags: ["desktop", "cart"],
          },
        ],
      },
    });

    console.log("\n=== MEDIUM-SCALE SUITE COMPLETE ===");
    console.log(`Scenarios:   ${summary.totalScenarios}`);
    console.log(`Passed:      ${summary.passedCount}`);
    console.log(`Bugs Found:  ${summary.bugFoundCount}`);
    console.log(`Summary MD:  ${summary.summaryMarkdownPath}`);
    console.log(`Dashboard:   ${summary.dashboardHtmlPath}`);
  } finally {
    await server.close();
  }
}

main().catch((err) => {
  console.error("Demo suite failed:", err);
  process.exit(1);
});
