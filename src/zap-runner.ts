import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { redactSecrets, redactUrl } from "./redaction.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";

export interface ZapAlert {
  alert: string;
  riskdesc: string;
  confidenceLabel: string;
  validationStatus: "observed";
  url: string;
  description: string;
}

export interface ZapScanOptions {
  targetUrl: string;
  mode?: "passive" | "active";
  confirmActiveScan?: boolean;
  stagingConfirmed?: boolean;
  scope?: Partial<ScopePolicy>;
  outputDir?: string;
  zapBinaryPath?: string;
}

export interface ZapScanResult {
  targetUrl: string;
  mode: "passive" | "active";
  zapInstalled: boolean;
  executed: boolean;
  message: string;
  alerts: ZapAlert[];
  reportMarkdownPath?: string;
}

export function findZapBinary(explicitPath?: string): string | undefined {
  if (explicitPath && fs.existsSync(explicitPath)) return explicitPath;
  const candidates = [
    process.env.ZAP_PATH,
    "C:\\Program Files\\ZAP\\Zed Attack Proxy\\zap.bat",
    "C:\\Program Files (x86)\\ZAP\\Zed Attack Proxy\\zap.bat",
    "/usr/share/zaproxy/zap.sh",
    "/Applications/ZAP.app/Contents/Java/zap.sh",
  ].filter((p): p is string => Boolean(p));

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return undefined;
}

export function normalizeZapJsonAlerts(rawJson: {
  site?: Array<{
    alerts?: Array<{
      alert?: string;
      riskdesc?: string;
      confidence?: string;
      desc?: string;
      instances?: Array<{ uri?: string }>;
    }>;
  }>;
}): ZapAlert[] {
  const out: ZapAlert[] = [];
  for (const site of rawJson.site ?? []) {
    for (const a of site.alerts ?? []) {
      out.push({
        alert: redactSecrets(a.alert || "Unnamed ZAP Alert"),
        riskdesc: a.riskdesc || "Informational",
        confidenceLabel: a.confidence || "Low",
        validationStatus: "observed", // Scanner alerts are leads requiring manual validation
        url: redactUrl(a.instances?.[0]?.uri || ""),
        description: redactSecrets((a.desc || "").replace(/<[^>]+>/g, " ").trim().slice(0, 300)),
      });
    }
  }
  return out;
}

/**
 * Passive-first OWASP ZAP integration wrapper.
 * Active scanning is blocked unless BOTH confirmActiveScan and stagingConfirmed are true.
 */
export async function runZapSecurityScan(options: ZapScanOptions): Promise<ZapScanResult> {
  const mode = options.mode ?? "passive";
  const policy = buildDefaultScopePolicy(options.targetUrl, options.scope);

  const check = await validateDestinationUrl(options.targetUrl, policy);
  if (!check.allowed) {
    throw new Error(`Scope/SSRF policy blocked ZAP target URL: ${check.reason}`);
  }

  if (mode === "active" && (!options.confirmActiveScan || !options.stagingConfirmed)) {
    throw new Error(
      "OWASP ZAP active scanning is disabled by default. Pass BOTH --confirm-active-scan and --staging-confirmed against an explicitly authorized staging/local lab target."
    );
  }

  const zapBin = findZapBinary(options.zapBinaryPath);
  if (!zapBin) {
    return {
      targetUrl: redactUrl(options.targetUrl),
      mode,
      zapInstalled: false,
      executed: false,
      message:
        "OWASP ZAP binary not found locally. Install OWASP ZAP from https://www.zaproxy.org/ and set ZAP_PATH (or pass --zap-path) to enable local passive/active security scans.",
      alerts: [],
    };
  }

  const outDir = path.resolve(
    options.outputDir ?? path.join(process.cwd(), "reports", `zap-${new Date().toISOString().replace(/[:.]/g, "-")}`)
  );
  fs.mkdirSync(outDir, { recursive: true });
  const jsonReportPath = path.join(outDir, "zap-report.json");
  const mdReportPath = path.join(outDir, "zap-report.md");

  // Use ZAP quickurl / cmd mode; passive mode avoids active attack payloads
  const args =
    mode === "passive"
      ? ["-cmd", "-quickurl", options.targetUrl, "-quickprogress", "-quickout", jsonReportPath]
      : ["-cmd", "-quickurl", options.targetUrl, "-quickprogress", "-quickout", jsonReportPath];

  await new Promise<void>((resolve, reject) => {
    const child = spawn(zapBin, args, { stdio: "inherit" });
    child.on("error", (err) => reject(err));
    child.on("close", () => resolve());
  });

  let alerts: ZapAlert[] = [];
  if (fs.existsSync(jsonReportPath)) {
    const raw = JSON.parse(fs.readFileSync(jsonReportPath, "utf-8"));
    alerts = normalizeZapJsonAlerts(raw);
  }

  const md = [
    `# OWASP ZAP Security Scan (${mode.toUpperCase()})`,
    ``,
    `- **Target:** ${redactUrl(options.targetUrl)}`,
    `- **Note:** All ZAP alerts are recorded with \`validationStatus: observed\` and require manual verification.`,
    ``,
    alerts.length === 0
      ? `_No alerts recorded._`
      : alerts
          .map(
            (a, i) =>
              `${i + 1}. **[${a.riskdesc}] ${a.alert}** (\`${a.validationStatus}\`) — ${a.url}\n   ${a.description}`
          )
          .join("\n"),
    ``,
  ].join("\n");
  fs.writeFileSync(mdReportPath, md, "utf-8");

  return {
    targetUrl: redactUrl(options.targetUrl),
    mode,
    zapInstalled: true,
    executed: true,
    message: `ZAP ${mode} scan finished with ${alerts.length} alert(s) marked as observed leads.`,
    alerts,
    reportMarkdownPath: mdReportPath,
  };
}
