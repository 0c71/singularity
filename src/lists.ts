import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { log } from "./config.ts";

const IGNORED_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "local",
  "broadcasthost",
  "ip6-localhost",
  "ip6-loopback",
  "ip6-localnet",
  "ip6-mcastprefix",
  "ip6-allnodes",
  "ip6-allrouters",
  "ip6-allhosts",
  "0.0.0.0",
]);

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-_]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const LIST_EXT_RE = /\.(txt|list|hosts|domains)$/;

export interface ParseResult {
  blocked: string[];
  allowed: string[];
}

export interface MatchResult {
  blocked: boolean;
  matched?: string;
  source?: string;
  reason?: "blocklist" | "allowlist";
}

export interface LoadStats {
  blockedCount: number;
  allowedCount: number;
  rewritesCount: number;
  filesLoaded: number;
  durationMs: number;
}

export interface UpdateResult {
  updated: number;
  unchanged: number;
  failed: number;
  totalSources: number;
}

export function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, "");
}

export function isValidDomain(domain: string): boolean {
  return (
    domain.length > 0 &&
    domain.length <= 253 &&
    !IGNORED_HOSTS.has(domain) &&
    !IPV4_RE.test(domain) &&
    !domain.includes(":") &&
    DOMAIN_RE.test(domain)
  );
}

/**
 * Parses plain domain lists, hosts files (0.0.0.0 domain), and AdBlock DNS
 * rules (||domain^ and @@||domain^).
 */
export function parseListContent(
  content: string,
  mode: "block" | "allow" = "block",
): ParseResult {
  const blocked: string[] = [];
  const allowed: string[] = [];
  const push = (domain: string, target: "block" | "allow" = mode) => {
    (target === "allow" ? allowed : blocked).push(domain);
  };

  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || /^[#!;/]/.test(line)) continue;

    // AdBlock DNS syntax: @@||domain^ (allow) or ||domain^ (block)
    if (line.startsWith("@@||") || line.startsWith("||")) {
      const isException = line.startsWith("@@");
      const rest = line.slice(isException ? 4 : 2).split("^")[0] ?? "";
      if (!/[/*$]/.test(rest)) {
        const domain = normalizeDomain(rest);
        if (isValidDomain(domain)) push(domain, isException ? "allow" : mode);
      }
      continue;
    }

    line = line.split("#")[0]?.trim() ?? "";
    if (!line) continue;
    line = line.replace(/^\*?\./, "");

    const parts = line.split(/\s+/);
    const tokens =
      parts.length >= 2 &&
      (parts[0] === "::" || parts[0] === "::1" || IPV4_RE.test(parts[0] ?? ""))
        ? parts.slice(1)
        : parts.length === 1
          ? parts
          : [];

    for (const token of tokens) {
      const domain = normalizeDomain(token);
      if (isValidDomain(domain)) push(domain);
    }
  }

  return { blocked, allowed };
}

function findMatchingSuffix(domain: string, set: Set<string>): string | null {
  let cur = domain;
  while (true) {
    if (set.has(cur)) return cur;
    const dot = cur.indexOf(".");
    if (dot === -1) return null;
    cur = cur.slice(dot + 1);
  }
}

export class BlocklistEngine {
  private blocked = new Set<string>();
  private allowed = new Set<string>();
  private rewritesExact = new Map<string, string[]>();
  private rewritesWild = new Map<string, string[]>();
  private blockedSources: Map<string, string> | null = null;
  private allowedSources: Map<string, string> | null = null;

  public get counts() {
    return {
      blocked: this.blocked.size,
      allowed: this.allowed.size,
      rewrites: this.rewritesExact.size + this.rewritesWild.size,
    };
  }

  public loadFromDirectory(
    listsDir: string,
    options: { trackSources?: boolean } = {},
  ): LoadStats {
    const start = performance.now();
    const nextBlocked = new Set<string>();
    const nextAllowed = new Set<string>();
    const nextExact = new Map<string, string[]>();
    const nextWild = new Map<string, string[]>();
    const track = options.trackSources ?? false;
    const nextBlockedSrc = track ? new Map<string, string>() : null;
    const nextAllowedSrc = track ? new Map<string, string>() : null;
    let filesLoaded = 0;

    const ingestFile = (
      filePath: string,
      label: string,
      mode: "block" | "allow",
    ) => {
      if (!existsSync(filePath)) return;
      const { blocked, allowed } = parseListContent(
        readFileSync(filePath, "utf8"),
        mode,
      );
      for (const d of blocked) {
        nextBlocked.add(d);
        if (nextBlockedSrc && !nextBlockedSrc.has(d)) nextBlockedSrc.set(d, label);
      }
      for (const d of allowed) {
        nextAllowed.add(d);
        if (nextAllowedSrc && !nextAllowedSrc.has(d)) nextAllowedSrc.set(d, label);
      }
      filesLoaded++;
    };

    for (const sub of ["remote", "local"] as const) {
      const dir = join(listsDir, sub);
      if (!existsSync(dir)) continue;
      for (const entry of readdirSync(dir).sort()) {
        if (!entry.startsWith(".") && LIST_EXT_RE.test(entry)) {
          ingestFile(join(dir, entry), `${sub}/${entry}`, "block");
        }
      }
    }

    ingestFile(join(listsDir, "blocklist.txt"), "blocklist.txt", "block");
    ingestFile(join(listsDir, "allowlist.txt"), "allowlist.txt", "allow");

    // Local DNS rewrites: `pi.home 192.168.1.31` or `*.lab.home 192.168.1.31`
    const rewritesPath = join(listsDir, "rewrites.txt");
    if (existsSync(rewritesPath)) {
      for (const rawLine of readFileSync(rewritesPath, "utf8").split(/\r?\n/)) {
        const line = rawLine.split("#")[0]?.trim() ?? "";
        if (!line) continue;
        const [rawPattern, ip] = line.split(/\s+/);
        if (!rawPattern || !ip || (!IPV4_RE.test(ip) && !ip.includes(":"))) {
          continue;
        }
        const isWild = rawPattern.startsWith("*.");
        const domain = normalizeDomain(isWild ? rawPattern.slice(2) : rawPattern);
        if (!isValidDomain(domain)) continue;
        const target = isWild ? nextWild : nextExact;
        const list = target.get(domain) ?? [];
        if (!list.includes(ip)) list.push(ip);
        target.set(domain, list);
      }
      filesLoaded++;
    }

    // Atomic swap so live DNS queries never observe partial state
    this.blocked = nextBlocked;
    this.allowed = nextAllowed;
    this.rewritesExact = nextExact;
    this.rewritesWild = nextWild;
    this.blockedSources = nextBlockedSrc;
    this.allowedSources = nextAllowedSrc;

    return {
      blockedCount: nextBlocked.size,
      allowedCount: nextAllowed.size,
      rewritesCount: nextExact.size + nextWild.size,
      filesLoaded,
      durationMs: Math.round(performance.now() - start),
    };
  }

  public loadEntries(entries: {
    blocked?: string[];
    allowed?: string[];
    rewrites?: Record<string, string | string[]>;
  }): void {
    this.blocked = new Set((entries.blocked ?? []).map(normalizeDomain));
    this.allowed = new Set((entries.allowed ?? []).map(normalizeDomain));
    this.rewritesExact = new Map();
    this.rewritesWild = new Map();
    for (const [pattern, ips] of Object.entries(entries.rewrites ?? {})) {
      const isWild = pattern.startsWith("*.");
      const domain = normalizeDomain(isWild ? pattern.slice(2) : pattern);
      const list = Array.isArray(ips) ? ips : [ips];
      (isWild ? this.rewritesWild : this.rewritesExact).set(domain, list);
    }
    this.blockedSources = null;
    this.allowedSources = null;
  }

  public resolveRewrite(rawDomain: string): string[] | null {
    const domain = normalizeDomain(rawDomain);
    if (!domain) return null;
    const exact = this.rewritesExact.get(domain);
    if (exact) return exact;

    // Walk parent labels for wildcard matches (*.lab.home -> matches app.lab.home)
    let dot = domain.indexOf(".");
    while (dot !== -1) {
      const parent = domain.slice(dot + 1);
      const wild = this.rewritesWild.get(parent);
      if (wild) return wild;
      dot = domain.indexOf(".", dot + 1);
    }
    return null;
  }

  public check(rawDomain: string): MatchResult {
    const domain = normalizeDomain(rawDomain);
    if (!domain) return { blocked: false };

    const allowHit = findMatchingSuffix(domain, this.allowed);
    if (allowHit) {
      return {
        blocked: false,
        matched: allowHit,
        source: this.allowedSources?.get(allowHit),
        reason: "allowlist",
      };
    }

    const blockHit = findMatchingSuffix(domain, this.blocked);
    if (blockHit) {
      return {
        blocked: true,
        matched: blockHit,
        source: this.blockedSources?.get(blockHit),
        reason: "blocklist",
      };
    }

    return { blocked: false };
  }
}

export function readSourceUrls(listsDir: string): string[] {
  const path = join(listsDir, "sources.txt");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^https?:\/\//.test(l));
}

function filenameForUrl(rawUrl: string): string {
  const { hostname, pathname } = new URL(rawUrl);
  const hash = createHash("sha256").update(rawUrl).digest("hex").slice(0, 8);
  const slug = `${hostname}-${pathname}`
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);
  return `${slug}-${hash}.txt`;
}

export async function updateRemoteLists(
  listsDir: string,
  options: { timeoutMs?: number; quiet?: boolean } = {},
): Promise<UpdateResult> {
  const { timeoutMs = 30000, quiet = false } = options;
  const remoteDir = join(listsDir, "remote");
  mkdirSync(remoteDir, { recursive: true });

  const urls = readSourceUrls(listsDir);
  const metaPath = join(remoteDir, ".meta.json");
  let meta: Record<string, { etag?: string; lastModified?: string }> = {};
  if (existsSync(metaPath)) {
    try {
      meta = JSON.parse(readFileSync(metaPath, "utf8"));
    } catch {
      meta = {};
    }
  }

  let updated = 0;
  let unchanged = 0;
  let failed = 0;
  const active = new Set<string>();

  for (const url of urls) {
    const file = filenameForUrl(url);
    active.add(file);
    const target = join(remoteDir, file);
    const headers: Record<string, string> = { "user-agent": "singularity/0.1" };
    if (existsSync(target)) {
      if (meta[file]?.etag) headers["if-none-match"] = meta[file].etag;
      if (meta[file]?.lastModified) {
        headers["if-modified-since"] = meta[file].lastModified;
      }
    }

    try {
      const res = await fetch(url, {
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status === 304) {
        unchanged++;
        if (!quiet) log.info("list unchanged", { url });
        continue;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const body = await res.text();
      writeFileSync(`${target}.tmp`, body, "utf8");
      renameSync(`${target}.tmp`, target);

      meta[file] = {
        etag: res.headers.get("etag") ?? undefined,
        lastModified: res.headers.get("last-modified") ?? undefined,
      };
      updated++;
      if (!quiet) {
        log.info("list downloaded", {
          kb: Math.round(Buffer.byteLength(body, "utf8") / 1024),
          url,
        });
      }
    } catch (err) {
      failed++;
      if (!quiet) log.warn("list download failed", { url, err });
    }
  }

  for (const entry of readdirSync(remoteDir)) {
    if (entry.endsWith(".txt") && !active.has(entry)) {
      unlinkSync(join(remoteDir, entry));
      delete meta[entry];
      if (!quiet) log.info("removed stale list", { file: entry });
    }
  }

  writeFileSync(metaPath, JSON.stringify(meta, null, 2), "utf8");
  return { updated, unchanged, failed, totalSources: urls.length };
}
