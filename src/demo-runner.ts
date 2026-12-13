import "dotenv/config";
import { runBugHunt } from "./agent.js";
import { startDemoStore } from "./demo-site.js";
import type { ProviderKind } from "./llm.js";

async function main(): Promise<void> {
  const headless = process.argv.includes("--headless") || process.env.HEADLESS === "true";
  const providerArgIdx = process.argv.indexOf("--provider");
  const provider = (
    providerArgIdx !== -1 ? process.argv[providerArgIdx + 1] : process.env.LLM_PROVIDER || "auto"
  ) as ProviderKind;

  console.log("Starting local NovaShop Demo Store with deliberate bugs...");
  const server = await startDemoStore(0);
  console.log(`Demo Store listening at: ${server.url}\n`);

  try {
    const result = await runBugHunt({
      url: server.url,
      goal: "Filter products by price under $50 and add one to cart",
      maxSteps: 8,
      headless,
      scope: {
        authorized: true,
        allowLocal: true,
        allowedHosts: ["127.0.0.1"],
      },
      llm: { provider },
    });

    console.log("\n=== LIVE 60-SECOND DEMO COMPLETE ===");
    console.log(`Brain Used:      ${result.providerUsed} (${result.modelUsed})`);
    console.log(`Final Status:    ${result.finalStatus}`);
    console.log(`Severity:        ${result.report.severity}`);
    console.log(`Ticket Title:    ${result.report.title}`);
    console.log(`Network Errors:  ${result.diagnostics.networkFailures.length}`);
    console.log(`Page Errors:     ${result.diagnostics.pageErrors.length}`);
    console.log(`Console Errors:  ${result.diagnostics.consoleErrors.length}`);
    console.log(`Layout Issues:   ${result.diagnostics.layoutIssues.length}`);
    console.log(`Report Markdown: ${result.reportPath}`);
  } finally {
    await server.close();
  }
}

main().catch((err) => {
  console.error("Demo failed:", err);
  process.exit(1);
});
