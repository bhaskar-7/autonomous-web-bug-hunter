import fs from "node:fs";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type Frame, type Page } from "playwright";
import { shouldIgnoreUrl } from "./diagnostics.js";
import { redactSecrets, redactUrl } from "./redaction.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";
import type {
  AgentAction,
  ConsoleErrorEvent,
  InteractiveElement,
  LayoutIssue,
  NetworkFailureEvent,
  PageErrorEvent,
  PageSnapshot,
} from "./schemas.js";

export interface BrowserSessionOptions {
  headless?: boolean;
  viewport?: { width: number; height: number };
  timeoutMs?: number;
  storageState?: string;
  ignoreUrlPatterns?: string[];
  sharedBrowser?: Browser;
  scopePolicy?: ScopePolicy;
  disableScreenshots?: boolean;
  enableTracing?: boolean;
}

export async function launchSharedChromium(headless = false): Promise<Browser> {
  try {
    return await chromium.launch({ headless });
  } catch {
    const fallbackPath = findFallbackChromiumExecutable(headless);
    if (!fallbackPath) {
      throw new Error(
        "Could not launch Chromium. Run `npx playwright install chromium` or ensure Chromium is available."
      );
    }
    return await chromium.launch({ headless, executablePath: fallbackPath });
  }
}

/**
 * Resolves a cached Playwright Chromium executable if the local project was installed
 * with PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 or a mismatched minor browser cache.
 */
function findFallbackChromiumExecutable(headless: boolean): string | undefined {
  const localAppData = process.env.LOCALAPPDATA;
  if (!localAppData) return undefined;
  const pwDir = path.join(localAppData, "ms-playwright");
  if (!fs.existsSync(pwDir)) return undefined;

  const dirs = fs.readdirSync(pwDir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);

  if (headless) {
    const shellCandidates = dirs
      .filter((n) => n.startsWith("chromium_headless_shell-"))
      .sort()
      .reverse();
    for (const folder of shellCandidates) {
      const shellExe = path.join(pwDir, folder, "chrome-headless-shell-win64", "chrome-headless-shell.exe");
      if (fs.existsSync(shellExe)) return shellExe;
    }
  }

  const candidates = dirs
    .filter((n) => n.startsWith("chromium-"))
    .sort()
    .reverse();

  for (const folder of candidates) {
    const winExe = path.join(pwDir, folder, "chrome-win64", "chrome.exe");
    const winExeLegacy = path.join(pwDir, folder, "chrome-win", "chrome.exe");
    if (fs.existsSync(winExe)) return winExe;
    if (fs.existsSync(winExeLegacy)) return winExeLegacy;
  }
  return undefined;
}

export class BugHunterBrowser {
  private browser: Browser | null = null;
  private context: BrowserContext | null = null;
  private page: Page | null = null;
  private pages: Page[] = [];
  private elementFrameMap = new Map<number, Frame>();
  private currentStep = 0;

  public readonly consoleErrors: ConsoleErrorEvent[] = [];
  public readonly pageErrors: PageErrorEvent[] = [];
  public readonly networkFailures: NetworkFailureEvent[] = [];
  public readonly layoutIssues: LayoutIssue[] = [];
  public readonly blockedRequests: Array<{ url: string; reason: string; timestamp: string }> = [];

  private consoleCursor = 0;
  private pageErrorCursor = 0;
  private networkCursor = 0;
  private requestCount = 0;
  private budgetExceededLogged = false;

  constructor(private readonly options: BrowserSessionOptions = {}) {}

  async launch(targetUrl: string): Promise<void> {
    const policy = this.options.scopePolicy ?? buildDefaultScopePolicy(targetUrl);
    const initialValidation = await validateDestinationUrl(targetUrl, policy);
    if (!initialValidation.allowed) {
      throw new Error(`Scope/SSRF policy blocked target URL: ${initialValidation.reason}`);
    }

    const headless = this.options.headless ?? false;
    const viewport = this.options.viewport ?? { width: 1280, height: 800 };

    if (this.options.sharedBrowser) {
      this.browser = this.options.sharedBrowser;
    } else {
      this.browser = await launchSharedChromium(headless);
    }

    this.context = await this.browser.newContext({
      viewport,
      ...(this.options.storageState ? { storageState: this.options.storageState } : {}),
    });

    if (this.options.enableTracing) {
      await this.context.tracing.start({ screenshots: true, snapshots: true }).catch(() => {});
    }

    const maxRequests = policy.maxRequestsPerScenario ?? 250;
    await this.context.route("**/*", async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      this.requestCount += 1;

      if (this.requestCount > maxRequests) {
        if (!this.budgetExceededLogged) {
          this.budgetExceededLogged = true;
          this.blockedRequests.push({
            url: redactUrl(reqUrl),
            reason: `Request budget exceeded (${maxRequests})`,
            timestamp: new Date().toISOString(),
          });
        }
        await route.abort("aborted");
        return;
      }

      const check = await validateDestinationUrl(reqUrl, policy, { allowInlineAssets: true });
      if (!check.allowed) {
        this.blockedRequests.push({
          url: redactUrl(reqUrl),
          reason: check.reason || "Out-of-scope destination",
          timestamp: new Date().toISOString(),
        });
        await route.abort("blockedbyclient");
        return;
      }

      if (reqUrl.startsWith("data:") || reqUrl.startsWith("blob:")) {
        await route.continue();
        return;
      }

      try {
        const response = await route.fetch({ maxRedirects: 0 });
        const status = response.status();
        const maxResponseBytes = policy.maxResponseBytes ?? 5 * 1024 * 1024;
        const contentLenHeader = Number(response.headers()["content-length"] || "0");
        if (contentLenHeader > maxResponseBytes) {
          this.blockedRequests.push({
            url: redactUrl(reqUrl),
            reason: `Response Content-Length (${contentLenHeader}) exceeded maxResponseBytes (${maxResponseBytes})`,
            timestamp: new Date().toISOString(),
          });
          await route.abort("blockedbyclient");
          return;
        }
        const location = response.headers()["location"];
        if (status >= 300 && status < 400 && location) {
          const redirectTarget = new URL(location, reqUrl).toString();
          const redirectCheck = await validateDestinationUrl(redirectTarget, policy);
          if (!redirectCheck.allowed) {
            this.blockedRequests.push({
              url: redactUrl(redirectTarget),
              reason: `Redirect SSRF/scope block: ${redirectCheck.reason}`,
              timestamp: new Date().toISOString(),
            });
            await route.abort("blockedbyclient");
            return;
          }
        }
        await route.fulfill({ response });
      } catch {
        await route.abort("failed").catch(() => {});
      }
    });

    this.page = await this.context.newPage();
    this.page.setDefaultTimeout(this.options.timeoutMs ?? 8000);
    this.pages = [this.page];

    this.attachPassiveListeners(this.page, policy);

    // Multi-tab / popup support within ScopePolicy
    this.context.on("page", async (newPage) => {
      newPage.setDefaultTimeout(this.options.timeoutMs ?? 8000);
      this.attachPassiveListeners(newPage, policy);
      await newPage.waitForLoadState("domcontentloaded", { timeout: 5000 }).catch(() => {});
      const popupUrl = newPage.url();
      if (popupUrl && popupUrl !== "about:blank") {
        const popupCheck = await validateDestinationUrl(popupUrl, policy);
        if (!popupCheck.allowed) {
          this.blockedRequests.push({
            url: redactUrl(popupUrl),
            reason: `Popup tab blocked by scope/SSRF policy: ${popupCheck.reason}`,
            timestamp: new Date().toISOString(),
          });
          await newPage.close().catch(() => {});
          return;
        }
      }
      this.pages.push(newPage);
      this.page = newPage;
      await newPage.bringToFront().catch(() => {});
      newPage.on("close", () => {
        this.pages = this.pages.filter((p) => p !== newPage && !p.isClosed());
        if (this.page === newPage) {
          this.page = this.pages[this.pages.length - 1] ?? null;
        }
      });
    });

    await this.page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 20000 });
    await this.page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {});

    const postNavCheck = await validateDestinationUrl(this.page.url(), policy);
    if (!postNavCheck.allowed) {
      throw new Error(`Post-navigation URL blocked by scope/SSRF policy: ${postNavCheck.reason}`);
    }
  }

  getTabCount(): number {
    return this.pages.filter((p) => !p.isClosed()).length;
  }

  async stopTracing(saveToPath?: string): Promise<string | undefined> {
    if (!this.context || !this.options.enableTracing) return undefined;
    try {
      if (saveToPath) {
        fs.mkdirSync(path.dirname(saveToPath), { recursive: true });
        await this.context.tracing.stop({ path: saveToPath });
        return saveToPath;
      }
      await this.context.tracing.stop();
      return undefined;
    } catch {
      return undefined;
    }
  }

  private attachPassiveListeners(page: Page, policy: ScopePolicy): void {
    const ignorePatterns = this.options.ignoreUrlPatterns ?? [];
    const maxSnippetBytes = policy.maxResponseSnippetBytes ?? 300;

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        const loc = msg.location();
        if (loc?.url && shouldIgnoreUrl(loc.url, ignorePatterns)) return;
        this.consoleErrors.push({
          timestamp: new Date().toISOString(),
          step: this.currentStep,
          type: msg.type(),
          text: redactSecrets(msg.text()),
          location: loc?.url ? `${redactUrl(loc.url)}:${loc.lineNumber ?? 0}` : undefined,
        });
      }
    });

    page.on("pageerror", (err) => {
      this.pageErrors.push({
        timestamp: new Date().toISOString(),
        step: this.currentStep,
        name: err.name || "Error",
        message: redactSecrets(err.message || String(err)),
        stack: err.stack ? redactSecrets(err.stack) : undefined,
      });
    });

    page.on("response", async (res) => {
      const status = res.status();
      if (status >= 400) {
        if (shouldIgnoreUrl(res.url(), ignorePatterns)) return;
        let snippet: string | undefined;
        try {
          const ct = res.headers()["content-type"] || "";
          if (ct.includes("json") || ct.includes("text")) {
            snippet = redactSecrets((await res.text()).slice(0, maxSnippetBytes));
          }
        } catch {
          // Response body may be unavailable on redirects/aborts
        }
        this.networkFailures.push({
          timestamp: new Date().toISOString(),
          step: this.currentStep,
          kind: "http_error",
          method: res.request().method(),
          url: redactUrl(res.url()),
          status,
          statusText: res.statusText(),
          responseSnippet: snippet,
        });
      }
    });

    page.on("requestfailed", (req) => {
      if (shouldIgnoreUrl(req.url(), ignorePatterns)) return;
      this.networkFailures.push({
        timestamp: new Date().toISOString(),
        step: this.currentStep,
        kind: "request_failed",
        method: req.method(),
        url: redactUrl(req.url()),
        errorText: redactSecrets(req.failure()?.errorText || "Request failed"),
      });
    });
  }

  setStep(step: number): void {
    this.currentStep = step;
  }

  getCurrentUrl(): string {
    return this.page?.url() ?? "";
  }

  /**
   * Returns diagnostics captured since the previous drain call.
   */
  drainNewDiagnostics(): {
    consoleErrors: ConsoleErrorEvent[];
    pageErrors: PageErrorEvent[];
    networkFailures: NetworkFailureEvent[];
  } {
    const consoleSlice = this.consoleErrors.slice(this.consoleCursor);
    const pageErrorSlice = this.pageErrors.slice(this.pageErrorCursor);
    const networkSlice = this.networkFailures.slice(this.networkCursor);

    this.consoleCursor = this.consoleErrors.length;
    this.pageErrorCursor = this.pageErrors.length;
    this.networkCursor = this.networkFailures.length;

    return {
      consoleErrors: consoleSlice,
      pageErrors: pageErrorSlice,
      networkFailures: networkSlice,
    };
  }

  /**
   * Captures a compact Set-of-Mark page snapshot across main document, open Shadow DOM, and same-scope iframes:
   * 1. Indexes visible interactive elements and tags them with data-bughunter-id
   * 2. Draws high-contrast numbered visual badges + password masks on the top-level overlay
   * 3. Takes a PNG screenshot and saves it to disk
   * 4. Removes the overlay so it never interferes with clicks/layout
   * 5. Checks passive DOM layout anomalies (broken images, horizontal overflow)
   */
  async captureSnapshot(step: number, screenshotsDir: string): Promise<PageSnapshot> {
    if (!this.page) throw new Error("Browser not launched");
    this.currentStep = step;
    this.elementFrameMap.clear();

    const timestamp = new Date().toISOString();
    const url = this.page.url();
    const title = await this.page.title().catch(() => "");
    const viewport = this.page.viewportSize() ?? { width: 1280, height: 800 };
    const policy = this.options.scopePolicy ?? buildDefaultScopePolicy(url);

    const allElements: InteractiveElement[] = [];
    const allLayoutIssues: LayoutIssue[] = [];
    const overlayBadges: Array<{ id: number; top: number; left: number }> = [];
    const overlayMasks: Array<{ top: number; left: number; width: number; height: number }> = [];
    let nextId = 1;

    const framesToInspect: Array<{ frame: Frame; offsetX: number; offsetY: number; isMain: boolean }> = [
      { frame: this.page.mainFrame(), offsetX: 0, offsetY: 0, isMain: true },
    ];

    for (const f of this.page.frames()) {
      if (f === this.page.mainFrame() || f.isDetached()) continue;
      const fUrl = f.url();
      if (fUrl && fUrl !== "about:blank" && !fUrl.startsWith("about:")) {
        const fCheck = await validateDestinationUrl(fUrl, policy, { allowInlineAssets: true });
        if (!fCheck.allowed) continue;
      }
      const frameEl = await f.frameElement().catch(() => null);
      const box = frameEl ? await frameEl.boundingBox().catch(() => null) : null;
      if (!box || box.width < 10 || box.height < 10) continue;
      framesToInspect.push({ frame: f, offsetX: box.x, offsetY: box.y, isMain: false });
    }

    for (const target of framesToInspect) {
      if (nextId > 60) break;
      let frameScan: {
        elements: InteractiveElement[];
        layoutIssues: LayoutIssue[];
        badges: Array<{ id: number; top: number; left: number }>;
        masks: Array<{ top: number; left: number; width: number; height: number }>;
        nextId: number;
      };

      try {
        frameScan = await target.frame.evaluate(
          (arg) => {
            const INTERACTIVE_SELECTOR = [
              "a[href]",
              "button",
              "input:not([type='hidden'])",
              "select",
              "textarea",
              "[role='button']",
              "[role='link']",
              "[role='menuitem']",
              "[role='tab']",
              "[role='checkbox']",
              "[tabindex]:not([tabindex='-1'])",
            ].join(",");

            if (!document.body) {
              return { elements: [], layoutIssues: [], badges: [], masks: [], nextId: arg.startId };
            }

            if (arg.isMain) {
              document.getElementById("__bughunter_overlay__")?.remove();
            }

            // Collect roots iteratively (document + open Shadow DOM roots) without nested named functions
            const roots: Array<Document | ShadowRoot> = [document];
            const treeStack: Element[] = Array.from(document.body.children);
            while (treeStack.length > 0) {
              const node = treeStack.pop()!;
              node.removeAttribute("data-bughunter-id");
              if (node.shadowRoot) {
                roots.push(node.shadowRoot);
                for (const child of Array.from(node.shadowRoot.children)) {
                  treeStack.push(child);
                }
              }
              for (const child of Array.from(node.children)) {
                treeStack.push(child);
              }
            }

            // Deduplicate candidates in DOM order across main + shadow roots
            const seenEls = new Set<Element>();
            const candidates: Element[] = [];
            for (const root of roots) {
              root.querySelectorAll("[data-bughunter-id]").forEach((el) => el.removeAttribute("data-bughunter-id"));
              for (const el of Array.from(root.querySelectorAll(INTERACTIVE_SELECTOR))) {
                if (!seenEls.has(el)) {
                  seenEls.add(el);
                  candidates.push(el);
                }
              }
            }

            const indexed: Array<{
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
            }> = [];
            const badges: Array<{ id: number; top: number; left: number }> = [];
            const masks: Array<{ top: number; left: number; width: number; height: number }> = [];

            let idCursor = arg.startId;
            for (const el of candidates) {
              if (idCursor > arg.maxTotal) break;
              const style = window.getComputedStyle(el);
              if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
                continue;
              }
              const rect = el.getBoundingClientRect();
              if (rect.width < 4 || rect.height < 4) continue;
              const absX = rect.left + arg.offsetX;
              const absY = rect.top + arg.offsetY;
              if (absY + rect.height < 0 || absY > arg.vh || absX + rect.width < 0 || absX > arg.vw) continue;

              const id = idCursor++;
              el.setAttribute("data-bughunter-id", String(id));

              const htmlEl = el as HTMLElement;
              const inputEl = el as HTMLInputElement;
              const selectEl = el as HTMLSelectElement;

              const ariaLabel = el.getAttribute("aria-label") || "";
              const titleAttr = el.getAttribute("title") || "";
              const text = (htmlEl.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
              const placeholder = inputEl.placeholder || "";

              let assocLabel = "";
              if (inputEl.id) {
                const rootNode = el.getRootNode() as Document | ShadowRoot;
                const lbl = rootNode.querySelector(`label[for="${CSS.escape(inputEl.id)}"]`);
                if (lbl) assocLabel = (lbl.textContent || "").replace(/\s+/g, " ").trim();
              }

              const label = (
                ariaLabel ||
                assocLabel ||
                text ||
                placeholder ||
                titleAttr ||
                el.tagName.toLowerCase()
              ).slice(0, 80);

              let options: string[] | undefined;
              if (el.tagName.toLowerCase() === "select") {
                options = Array.from(selectEl.options)
                  .slice(0, 12)
                  .map((o) => o.text.trim() || o.value);
              }

              const isSensitiveInput =
                (inputEl.type || "").toLowerCase() === "password" ||
                el.hasAttribute("data-sensitive") ||
                /cc-|current-password|new-password/i.test(inputEl.autocomplete || "");

              const tagLower = el.tagName.toLowerCase();
              let selectorHint = "";
              if (htmlEl.id) {
                selectorHint = `#${CSS.escape(htmlEl.id)}`;
              } else if (ariaLabel) {
                selectorHint = `${tagLower}[aria-label="${ariaLabel.replace(/"/g, '\\"')}"]`;
              } else if (inputEl.name) {
                selectorHint = `${tagLower}[name="${inputEl.name.replace(/"/g, '\\"')}"]`;
              } else if (placeholder) {
                selectorHint = `${tagLower}[placeholder="${placeholder.replace(/"/g, '\\"')}"]`;
              } else if (text) {
                selectorHint = `${tagLower}:has-text("${text.slice(0, 40).replace(/"/g, '\\"')}")`;
              }

              indexed.push({
                id,
                tag: tagLower,
                type: inputEl.type || undefined,
                role: el.getAttribute("role") || undefined,
                label,
                value:
                  tagLower === "input" || tagLower === "select"
                    ? isSensitiveInput
                      ? "[MASKED]"
                      : (inputEl.value ?? "").slice(0, 50)
                    : undefined,
                placeholder: placeholder || undefined,
                href:
                  tagLower === "a"
                    ? (el as HTMLAnchorElement).getAttribute("href") || undefined
                    : undefined,
                disabled:
                  (el as HTMLButtonElement).disabled || el.getAttribute("aria-disabled") === "true" || undefined,
                options,
                selectorHint: selectorHint || undefined,
                rect: {
                  x: Math.round(absX),
                  y: Math.round(absY),
                  width: Math.round(rect.width),
                  height: Math.round(rect.height),
                },
              });

              if (isSensitiveInput) {
                masks.push({
                  top: Math.round(absY),
                  left: Math.round(absX),
                  width: Math.round(rect.width),
                  height: Math.round(rect.height),
                });
              }

              badges.push({
                id,
                top: Math.max(2, Math.round(absY) - 6),
                left: Math.max(2, Math.round(absX) - 4),
              });
            }

            const issues: Array<{
              timestamp: string;
              step: number;
              kind: "broken_image" | "horizontal_overflow" | "clipped_or_zero_size";
              description: string;
              selectorHint?: string;
            }> = [];
            const now = new Date().toISOString();

            if (arg.isMain && document.documentElement.scrollWidth > window.innerWidth + 4) {
              issues.push({
                timestamp: now,
                step: arg.currentStepNum,
                kind: "horizontal_overflow",
                description: `Horizontal overflow detected: scrollWidth (${document.documentElement.scrollWidth}px) > viewport width (${window.innerWidth}px).`,
              });
            }

            for (const root of roots) {
              root.querySelectorAll("img").forEach((img) => {
                const style = window.getComputedStyle(img);
                if (style.display === "none" || style.visibility === "hidden") return;
                if (img.complete && img.naturalWidth === 0) {
                  issues.push({
                    timestamp: now,
                    step: arg.currentStepNum,
                    kind: "broken_image",
                    description: `Broken image asset failed to load: src="${img.getAttribute("src") || "(empty)"}" alt="${img.alt || ""}"`,
                    selectorHint: img.id ? `#${img.id}` : img.alt || img.getAttribute("src") || "img",
                  });
                }
              });
            }

            return { elements: indexed, layoutIssues: issues, badges, masks, nextId: idCursor };
          },
          {
            currentStepNum: step,
            startId: nextId,
            maxTotal: 60,
            offsetX: target.offsetX,
            offsetY: target.offsetY,
            vw: viewport.width,
            vh: viewport.height,
            isMain: target.isMain,
          }
        );
      } catch {
        continue;
      }

      for (const el of frameScan.elements) {
        allElements.push(el);
        this.elementFrameMap.set(el.id, target.frame);
      }
      allLayoutIssues.push(...frameScan.layoutIssues);
      overlayBadges.push(...frameScan.badges);
      overlayMasks.push(...frameScan.masks);
      nextId = frameScan.nextId;
    }

    for (const issue of allLayoutIssues) {
      const alreadyLogged = this.layoutIssues.some(
        (existing) => existing.kind === issue.kind && existing.description === issue.description
      );
      if (!alreadyLogged) {
        this.layoutIssues.push(issue);
      }
    }

    // Paint unified Set-of-Mark badges and password masks on top-level overlay
    await this.page.evaluate(
      (payload) => {
        document.getElementById("__bughunter_overlay__")?.remove();
        const overlay = document.createElement("div");
        overlay.id = "__bughunter_overlay__";
        overlay.style.cssText =
          "position:fixed;top:0;left:0;width:100vw;height:100vh;pointer-events:none;z-index:2147483647;";

        for (const m of payload.masks) {
          const maskBox = document.createElement("div");
          maskBox.textContent = "•••••••• (MASKED)";
          maskBox.style.cssText = [
            "position:fixed",
            `top:${m.top}px`,
            `left:${m.left}px`,
            `width:${m.width}px`,
            `height:${m.height}px`,
            "background:#0f172a",
            "color:#94a3b8",
            "font-family:monospace",
            "font-size:11px",
            "display:flex",
            "align-items:center",
            "padding:0 8px",
            "border-radius:4px",
            "pointer-events:none",
          ].join(";");
          overlay.appendChild(maskBox);
        }

        for (const b of payload.badges) {
          const badge = document.createElement("div");
          badge.textContent = String(b.id);
          badge.style.cssText = [
            "position:fixed",
            `top:${b.top}px`,
            `left:${b.left}px`,
            "background:#dc2626",
            "color:#ffffff",
            "font-family:monospace",
            "font-size:11px",
            "font-weight:700",
            "line-height:1",
            "padding:2px 5px",
            "border-radius:4px",
            "border:1px solid #ffffff",
            "box-shadow:0 1px 3px rgba(0,0,0,0.45)",
            "pointer-events:none",
          ].join(";");
          overlay.appendChild(badge);
        }

        document.body.appendChild(overlay);
      },
      { badges: overlayBadges, masks: overlayMasks }
    );

    let screenshotPath = "";
    let screenshotBase64 = "";

    if (!this.options.disableScreenshots) {
      fs.mkdirSync(screenshotsDir, { recursive: true });
      const filename = `step-${String(step).padStart(2, "0")}.png`;
      screenshotPath = path.join(screenshotsDir, filename);
      const pngBuffer = await this.page.screenshot({ path: screenshotPath, fullPage: false });
      screenshotBase64 = pngBuffer.toString("base64");
    }

    // Remove the badge/mask overlay cleanly after screenshot
    await this.page.evaluate(() => {
      document.getElementById("__bughunter_overlay__")?.remove();
    });

    // Extract compact Playwright Accessibility Tree (AXTree) YAML for token-efficient reasoning
    let ariaSnapshot = "";
    try {
      const rawAria = await this.page.ariaSnapshot({ mode: "ai" }).catch(() =>
        this.page!.locator("body").ariaSnapshot()
      );
      ariaSnapshot = redactSecrets(rawAria).slice(0, 6000);
    } catch {
      ariaSnapshot = "";
    }

    return {
      step,
      timestamp,
      url: redactUrl(url),
      title,
      ariaSnapshot: ariaSnapshot || undefined,
      screenshotPath,
      screenshotBase64,
      elements: allElements,
      layoutIssues: allLayoutIssues,
      viewport,
    };
  }

  /**
   * Executes one of the 3 browser-mutating actions: click, type, or scroll.
   */
  async executeAction(action: AgentAction): Promise<string> {
    if (!this.page) throw new Error("Browser not launched");

    if (action.action === "scroll") {
      const delta = action.direction === "down" ? 520 : -520;
      await this.page.mouse.wheel(0, delta);
      await this.page.waitForTimeout(450);
      return `Scrolled ${action.direction} by ${Math.abs(delta)}px`;
    }

    if (action.action === "finish") {
      return `Finished with status=${action.status}`;
    }

    const targetFrame = this.elementFrameMap.get(action.id) ?? this.page.mainFrame();
    const locator = targetFrame.locator(`[data-bughunter-id="${action.id}"]`).first();
    const count = await locator.count();
    if (count === 0) {
      return `Action failed: element with badge ID ${action.id} no longer exists in the DOM.`;
    }

    if (action.action === "click") {
      try {
        await locator.scrollIntoViewIfNeeded();
        await locator.click({ timeout: 5000 });
        await this.page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {});
        await this.page.waitForTimeout(450);
        return `Clicked element [${action.id}]`;
      } catch (err) {
        return `Click on [${action.id}] threw error: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    if (action.action === "type") {
      try {
        await locator.scrollIntoViewIfNeeded();
        const tagName = await locator.evaluate((el) => el.tagName.toLowerCase());
        if (tagName === "select") {
          await locator
            .selectOption({ label: action.text })
            .catch(() => locator.selectOption(action.text));
          await this.page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {});
          await this.page.waitForTimeout(450);
          return `Selected "${action.text}" in dropdown [${action.id}]`;
        }

        await locator.fill("");
        await locator.fill(action.text);
        if (action.submit) {
          await locator.press("Enter");
        }
        await this.page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {});
        await this.page.waitForTimeout(450);
        return `Typed "${action.text}" into [${action.id}]${action.submit ? " and pressed Enter" : ""}`;
      } catch (err) {
        return `Type into [${action.id}] threw error: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    return "Unknown action";
  }

  async close(): Promise<void> {
    await this.context?.close().catch(() => {});
    if (!this.options.sharedBrowser) {
      await this.browser?.close().catch(() => {});
    }
    this.context = null;
    this.browser = null;
    this.page = null;
  }
}
