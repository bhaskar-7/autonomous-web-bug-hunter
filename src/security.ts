import dns from "node:dns/promises";
import net from "node:net";

export interface ScopePolicy {
  /** Must be true for non-local targets to confirm owner/written authorization. */
  authorized: boolean;
  /** Must be true to permit loopback targets (127.0.0.1, ::1, localhost). */
  allowLocal?: boolean;
  /** Optional explicit opt-in for RFC1918 private lab targets (cloud metadata remains blocked). */
  allowPrivateNetwork?: boolean;
  /** Explicit hostname allowlist; supports exact match or *.domain.com wildcard. */
  allowedHosts: string[];
  /** Optional permitted URL path prefixes (e.g. ["/shop", "/api"]). */
  allowedPathPrefixes?: string[];
  /** Max total network requests allowed per scenario before aborting. */
  maxRequestsPerScenario?: number;
  /** Max response text bytes inspected for diagnostic snippets. */
  maxResponseSnippetBytes?: number;
  /** Max total response payload bytes allowed per HTTP response (default 5 MB). */
  maxResponseBytes?: number;
}

const BLOCKED_METADATA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "169.254.169.254",
  "100.100.100.200",
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inCidr4(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function classifyIpAddress(ipRaw: string): "loopback" | "metadata" | "private" | "multicast" | "public" {
  let ip = ipRaw.trim().toLowerCase();
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith("::ffff:")) {
    const rest = ip.slice(7);
    if (net.isIPv4(rest)) {
      ip = rest;
    } else if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(rest)) {
      const [hi, lo] = rest.split(":").map((h) => parseInt(h, 16));
      ip = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }

  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (inCidr4(n, "169.254.0.0", 16)) return "metadata"; // link-local & cloud metadata
    if (inCidr4(n, "127.0.0.0", 8)) return "loopback";
    if (inCidr4(n, "0.0.0.0", 8)) return "private";
    if (inCidr4(n, "10.0.0.0", 8)) return "private";
    if (inCidr4(n, "172.16.0.0", 12)) return "private";
    if (inCidr4(n, "192.168.0.0", 16)) return "private";
    if (inCidr4(n, "100.64.0.0", 10)) return "private"; // CGNAT / Alibaba metadata
    if (inCidr4(n, "224.0.0.0", 4) || inCidr4(n, "240.0.0.0", 4)) return "multicast";
    return "public";
  }

  if (net.isIPv6(ip)) {
    if (ip === "::1") return "loopback";
    if (ip === "::") return "private";
    if (ip.startsWith("fe80:") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return "metadata"; // link-local fe80::/10
    }
    if (ip.startsWith("fc") || ip.startsWith("fd")) return "private"; // fc00::/7 ULA
    if (ip.startsWith("ff")) return "multicast"; // ff00::/8
    return "public";
  }

  return "private";
}

export function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h.endsWith(".localhost");
}

export function hostMatchesAllowlist(hostname: string, allowlist: string[]): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return allowlist.some((patternRaw) => {
    const pattern = patternRaw.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (!pattern) return false;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1); // ".example.com"
      return host.endsWith(suffix) && host.length > suffix.length;
    }
    return host === pattern;
  });
}

export interface UrlValidationResult {
  allowed: boolean;
  reason?: string;
  resolvedIps?: string[];
}

export async function validateDestinationUrl(
  rawUrl: string,
  policy: ScopePolicy,
  options: { allowInlineAssets?: boolean } = {}
): Promise<UrlValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: `Malformed URL rejected: ${rawUrl}` };
  }

  // Allow inert browser inline data/blob URLs for rendered SVGs/images when explicitly permitted
  if (options.allowInlineAssets && (parsed.protocol === "data:" || parsed.protocol === "blob:")) {
    return { allowed: true };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Blocked disallowed protocol "${parsed.protocol}"` };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (BLOCKED_METADATA_HOSTS.has(hostname)) {
    return { allowed: false, reason: `Blocked cloud metadata / link-local host: ${hostname}` };
  }

  const isLocal = isLoopbackHostname(hostname);
  if (!isLocal && !policy.authorized) {
    return {
      allowed: false,
      reason: `Non-local target "${hostname}" requires explicit authorization (--authorized or authorized: true).`,
    };
  }

  if (isLocal && !policy.allowLocal) {
    return {
      allowed: false,
      reason: `Loopback target "${hostname}" is blocked unless allowLocal is explicitly enabled.`,
    };
  }

  if (policy.allowedHosts.length > 0 && !hostMatchesAllowlist(hostname, policy.allowedHosts)) {
    return {
      allowed: false,
      reason: `Host "${hostname}" is outside allowedHosts [${policy.allowedHosts.join(", ")}].`,
    };
  }

  if (policy.allowedPathPrefixes && policy.allowedPathPrefixes.length > 0) {
    const pathOk = policy.allowedPathPrefixes.some((prefix) => parsed.pathname.startsWith(prefix));
    if (!pathOk) {
      return {
        allowed: false,
        reason: `Path "${parsed.pathname}" is outside allowedPathPrefixes.`,
      };
    }
  }

  // Check IP literal or resolve DNS and verify ALL returned A/AAAA records
  const ipsToCheck: string[] = [];
  if (net.isIP(hostname)) {
    ipsToCheck.push(hostname);
  } else if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    ipsToCheck.push("127.0.0.1");
  } else {
    try {
      const records = await dns.lookup(hostname, { all: true });
      for (const rec of records) {
        ipsToCheck.push(rec.address);
      }
    } catch {
      return { allowed: false, reason: `DNS resolution failed for "${hostname}".` };
    }
  }

  if (ipsToCheck.length === 0) {
    return { allowed: false, reason: `No IP addresses resolved for "${hostname}".` };
  }

  for (const ip of ipsToCheck) {
    const kind = classifyIpAddress(ip);
    if (kind === "metadata" || kind === "multicast") {
      return { allowed: false, reason: `Blocked ${kind} IP destination (${ip}) for host "${hostname}".` };
    }
    if (kind === "loopback" && !policy.allowLocal) {
      return { allowed: false, reason: `Blocked loopback IP (${ip}) without allowLocal.` };
    }
    if (kind === "private" && !policy.allowPrivateNetwork) {
      return { allowed: false, reason: `Blocked private IP (${ip}) for host "${hostname}".` };
    }
  }

  return { allowed: true, resolvedIps: ipsToCheck };
}

export function buildDefaultScopePolicy(
  targetUrl: string,
  overrides: Partial<ScopePolicy> = {}
): ScopePolicy {
  const u = new URL(targetUrl);
  const host = u.hostname.toLowerCase();
  const isLocal = isLoopbackHostname(host);

  return {
    authorized: overrides.authorized ?? false,
    allowLocal: overrides.allowLocal ?? false,
    allowPrivateNetwork: overrides.allowPrivateNetwork ?? false,
    allowedHosts:
      overrides.allowedHosts && overrides.allowedHosts.length > 0
        ? overrides.allowedHosts
        : [host],
    allowedPathPrefixes: overrides.allowedPathPrefixes,
    maxRequestsPerScenario: overrides.maxRequestsPerScenario ?? 250,
    maxResponseSnippetBytes: overrides.maxResponseSnippetBytes ?? 300,
    maxResponseBytes: overrides.maxResponseBytes ?? 5 * 1024 * 1024,
  };
}
