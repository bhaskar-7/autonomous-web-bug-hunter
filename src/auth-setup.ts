import fs from "node:fs";
import path from "node:path";
import { launchSharedChromium } from "./browser.js";
import { redactUrl } from "./redaction.js";
import type { AuthRefreshConfig } from "./schemas.js";
import { buildDefaultScopePolicy, validateDestinationUrl, type ScopePolicy } from "./security.js";

export interface AuthSetupOptions {
  loginUrl: string;
  storageStatePath: string;
  username?: string;
  password?: string;
  usernameSelector?: string;
  passwordSelector?: string;
  submitSelector?: string;
  successUrlContains?: string;
  interactive?: boolean;
  waitSeconds?: number;
  headless?: boolean;
  scope?: Partial<ScopePolicy>;
}

export interface AuthSetupResult {
  loginUrl: string;
  finalUrl: string;
  storageStatePath: string;
  cookiesCount: number;
  refreshedAt: string;
}

/**
 * Records or refreshes a Playwright storageState.json file using either automated
 * form login (with non-logged env credentials) or interactive headed SSO login.
 */
export async function runAuthSetup(options: AuthSetupOptions): Promise<AuthSetupResult> {
  const policy = buildDefaultScopePolicy(options.loginUrl, options.scope);
  const check = await validateDestinationUrl(options.loginUrl, policy);
  if (!check.allowed) {
    throw new Error(`Scope/SSRF policy blocked loginUrl: ${check.reason}`);
  }

  const outPath = path.resolve(options.storageStatePath);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  const headless = options.interactive ? false : (options.headless ?? true);
  const browser = await launchSharedChromium(headless);

  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);

    await page.goto(options.loginUrl, { waitUntil: "domcontentloaded", timeout: 20000 });

    if (options.interactive) {
      const waitMs = Math.min(Math.max((options.waitSeconds ?? 45) * 1000, 3000), 180000);
      if (options.successUrlContains) {
        await page
          .waitForURL((u) => u.toString().includes(options.successUrlContains!), { timeout: waitMs })
          .catch(() => {});
      } else {
        await page.waitForTimeout(waitMs);
      }
    } else {
      if (!options.username || !options.password) {
        throw new Error("Automated auth-setup requires username and password (or use --interactive).");
      }

      const userLoc = page
        .locator(
          options.usernameSelector ||
            'input[type="email"], input[name*="user" i], input[name*="email" i], input[id*="user" i], input[id*="email" i], input[type="text"]'
        )
        .first();
      const passLoc = page
        .locator(options.passwordSelector || 'input[type="password"]')
        .first();

      await userLoc.fill(options.username);
      await passLoc.fill(options.password);

      if (options.submitSelector) {
        await page.locator(options.submitSelector).first().click();
      } else {
        const submitBtn = page
          .locator('button[type="submit"], input[type="submit"], button:has-text("Log in"), button:has-text("Sign in")')
          .first();
        if ((await submitBtn.count()) > 0) {
          await submitBtn.click();
        } else {
          await passLoc.press("Enter");
        }
      }

      if (options.successUrlContains) {
        await page.waitForURL((u) => u.toString().includes(options.successUrlContains!), {
          timeout: 12000,
        });
      } else {
        await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
      }
    }

    const postCheck = await validateDestinationUrl(page.url(), policy);
    if (!postCheck.allowed) {
      throw new Error(`Post-login URL blocked by Scope/SSRF policy: ${postCheck.reason}`);
    }

    const state = await context.storageState({ path: outPath });
    return {
      loginUrl: redactUrl(options.loginUrl),
      finalUrl: redactUrl(page.url()),
      storageStatePath: outPath,
      cookiesCount: state.cookies.length,
      refreshedAt: new Date().toISOString(),
    };
  } finally {
    await browser.close().catch(() => {});
  }
}

function isStorageStateExpired(storageStatePath: string, maxAgeMinutes = 60): boolean {
  if (!fs.existsSync(storageStatePath)) return true;
  const stat = fs.statSync(storageStatePath);
  const ageMs = Date.now() - stat.mtimeMs;
  return ageMs > maxAgeMinutes * 60 * 1000;
}

/**
 * Ensures storageState exists and is fresh before suite execution when authRefresh is configured.
 * Credentials are read strictly from environment variables named in authConfig.
 */
export async function ensureAuthStorageState(
  authConfig: AuthRefreshConfig,
  options: { forceRefresh?: boolean; scope?: Partial<ScopePolicy>; headless?: boolean } = {}
): Promise<AuthSetupResult | null> {
  const absStatePath = path.resolve(authConfig.storageStatePath);
  const needsRefresh =
    options.forceRefresh || isStorageStateExpired(absStatePath, authConfig.maxAgeMinutes ?? 60);

  if (!needsRefresh) {
    return null;
  }

  const username = process.env[authConfig.usernameEnv];
  const password = process.env[authConfig.passwordEnv];
  if (!username || !password) {
    throw new Error(
      `Auth refresh required but env vars "${authConfig.usernameEnv}" / "${authConfig.passwordEnv}" are not set.`
    );
  }

  return runAuthSetup({
    loginUrl: authConfig.loginUrl,
    storageStatePath: absStatePath,
    username,
    password,
    usernameSelector: authConfig.usernameSelector,
    passwordSelector: authConfig.passwordSelector,
    submitSelector: authConfig.submitSelector,
    successUrlContains: authConfig.successUrlContains,
    headless: options.headless ?? true,
    scope: options.scope,
  });
}
