#!/usr/bin/env bun
import {
  appendFileSync,
  existsSync,
  readdirSync,
  readFileSync,
  unlinkSync,
  watch,
  type FSWatcher,
} from "node:fs";
import { join } from "node:path";
import { ensureListsScaffold, loadConfig, log } from "./config.ts";
import { createDnsServer, type StatsSnapshot } from "./dns.ts";
import {
  BlocklistEngine,
  isValidDomain,
  normalizeDomain,
  readSourceUrls,
  updateRemoteLists,
} from "./lists.ts";

const HELP = `singularity 🕳️ — minimal CLI DNS ad blocker

Usage:
  singularity start [--config path]    Start the UDP/TCP DNS server
  singularity top [--once]             Live terminal stats from running server
  singularity update [--config path]   Download/refresh remote blocklists
  singularity test <domain>            Check if a domain is blocked or rewritten
  singularity allow <domain>           Add a domain to lists/allowlist.txt
  singularity block <domain>           Add a domain to lists/blocklist.txt
`;

function parseArgs(argv: string[]) {
  const rest: string[] = [];
  let configPath: string | undefined;
  let once = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--config" || a === "-c") configPath = argv[++i];
    else if (a === "--once") once = true;
    else rest.push(a);
  }
  return { command: rest[0] ?? "help", args: rest.slice(1), configPath, once };
}

function appendRule(listsDir: string, file: string, raw?: string): void {
  if (!raw) {
    console.error(`Usage: singularity ${file.replace("list.txt", "")} <domain>`);
    process.exit(1);
  }
  const domain = normalizeDomain(raw);
  if (!isValidDomain(domain)) {
    log.error("invalid domain", { domain: raw });
    process.exit(1);
  }
  const filePath = join(listsDir, file);
  const existing = existsSync(filePath)
    ? new Set(readFileSync(filePath, "utf8").split(/\r?\n/).map(normalizeDomain))
    : new Set<string>();

  if (existing.has(domain)) {
    log.info("already present", { domain, file });
    return;
  }
  appendFileSync(filePath, `${domain}\n`, "utf8");
  log.info("added rule", { domain, file });
}

function fmtUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return h > 0 ? `${h}h ${m}m ${s}s` : m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function pct(part: number, total: number): string {
  return total > 0 ? `${((part / total) * 100).toFixed(1)}%` : "0.0%";
}

function renderTop(s: StatsSnapshot): string {
  const lines = [
    `singularity 🕳️   uptime ${fmtUptime(s.uptimeSec)}   rules ${s.rules.blocked.toLocaleString()} blocked / ${s.rules.allowed} allowed / ${s.rules.rewrites} rewrites   cache ${s.cacheSize}`,
    "",
    `  queries    ${s.total.toLocaleString()}`,
    `  blocked    ${s.blocked.toLocaleString()} (${pct(s.blocked, s.total)})${s.cnameBlocked > 0 ? `  [cname: ${s.cnameBlocked}]` : ""}`,
    `  cached     ${s.cached.toLocaleString()} (${pct(s.cached, s.total)})`,
    `  upstream   ${s.upstream.toLocaleString()}`,
    `  rewritten  ${s.rewritten.toLocaleString()}`,
    `  errors     ${s.errors.toLocaleString()}`,
  ];

  if (s.topBlocked.length > 0) {
    lines.push("", "Top blocked:");
    for (const [domain, count] of s.topBlocked) {
      lines.push(`  ${String(count).padStart(6)}  ${domain}`);
    }
  }
  if (s.topClients.length > 0) {
    lines.push("", "Top clients:");
    for (const [client, count] of s.topClients) {
      lines.push(`  ${String(count).padStart(6)}  ${client}`);
    }
  }
  return lines.join("\n");
}

async function cmdTop(configPath?: string, once = false): Promise<void> {
  const config = loadConfig(configPath);
  if (!config.statsSocket) {
    log.error("statsSocket is disabled in config");
    process.exit(1);
  }

  const draw = async () => {
    const res = await fetch("http://localhost/stats", {
      unix: config.statsSocket,
    } as RequestInit);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const snap = (await res.json()) as StatsSnapshot;
    if (!once) process.stdout.write("\x1b[2J\x1b[H");
    console.log(renderTop(snap));
  };

  try {
    await draw();
  } catch (err) {
    log.error("cannot reach singularity stats socket", {
      socket: config.statsSocket,
      err,
    });
    process.exit(1);
  }

  if (once) return;
  const timer = setInterval(() => {
    draw().catch(() => {});
  }, 1000);
  process.on("SIGINT", () => {
    clearInterval(timer);
    process.exit(0);
  });
}

async function cmdStart(configPath?: string): Promise<void> {
  const config = loadConfig(configPath);
  if (config.logLevel === "all") log.setLevel("debug");
  ensureListsScaffold(config.listsDir);

  const hasRemote = readdirSync(join(config.listsDir, "remote")).some((f) =>
    f.endsWith(".txt"),
  );
  if (!hasRemote && readSourceUrls(config.listsDir).length > 0) {
    log.info("no remote lists found, downloading from sources.txt");
    await updateRemoteLists(config.listsDir);
  }

  const matcher = new BlocklistEngine();
  const s = matcher.loadFromDirectory(config.listsDir);
  log.info("lists loaded", {
    blocked: s.blockedCount,
    allowed: s.allowedCount,
    rewrites: s.rewritesCount,
    files: s.filesLoaded,
    ms: s.durationMs,
  });

  const server = await createDnsServer(config, matcher);
  log.info("🕳️ singularity listening", {
    addr: `${config.host}:${server.udpPort}`,
    mode: config.blockMode,
    upstreams: config.upstreams,
  });

  // Local-only Unix socket for `singularity top` (never exposed on network)
  let statsServer: ReturnType<typeof Bun.serve> | null = null;
  if (config.statsSocket) {
    try {
      if (existsSync(config.statsSocket)) unlinkSync(config.statsSocket);
      statsServer = Bun.serve({
        unix: config.statsSocket,
        fetch: () => Response.json(server.getSnapshot()),
      });
    } catch (err) {
      log.warn("stats socket unavailable", { socket: config.statsSocket, err });
    }
  }

  let reloadTimer: ReturnType<typeof setTimeout> | null = null;
  const triggerReload = () => {
    if (reloadTimer) clearTimeout(reloadTimer);
    reloadTimer = setTimeout(() => {
      try {
        const next = matcher.loadFromDirectory(config.listsDir);
        server.cache.clear();
        log.info("lists reloaded", {
          blocked: next.blockedCount,
          allowed: next.allowedCount,
          rewrites: next.rewritesCount,
          ms: next.durationMs,
        });
      } catch (err) {
        log.error("reload failed", { err });
      }
    }, 500);
  };

  const watchers: FSWatcher[] = [];
  for (const dir of [
    config.listsDir,
    join(config.listsDir, "local"),
    join(config.listsDir, "remote"),
  ]) {
    try {
      watchers.push(
        watch(dir, (_ev, name) => {
          if (name && !name.startsWith(".") && !name.endsWith(".tmp")) {
            triggerReload();
          }
        }),
      );
    } catch {}
  }

  const refreshTimer =
    config.refreshIntervalHours > 0
      ? setInterval(async () => {
          const res = await updateRemoteLists(config.listsDir);
          if (res.updated > 0) triggerReload();
        }, config.refreshIntervalHours * 3600_000)
      : null;

  const shutdown = () => {
    log.info("shutting down", {
      queries: server.stats.total,
      blocked: server.stats.blocked,
      cached: server.stats.cached,
    });
    if (reloadTimer) clearTimeout(reloadTimer);
    if (refreshTimer) clearInterval(refreshTimer);
    for (const w of watchers) w.close();
    statsServer?.stop(true);
    if (config.statsSocket && existsSync(config.statsSocket)) {
      try {
        unlinkSync(config.statsSocket);
      } catch {}
    }
    server.stop();
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

const { command, args, configPath, once } = parseArgs(process.argv.slice(2));

switch (command) {
  case "start":
    await cmdStart(configPath);
    break;
  case "top":
    await cmdTop(configPath, once);
    break;
  case "update": {
    const config = loadConfig(configPath);
    ensureListsScaffold(config.listsDir);
    const res = await updateRemoteLists(config.listsDir);
    log.info("update complete", { ...res });
    if (res.failed > 0 && res.updated === 0 && res.unchanged === 0) process.exit(1);
    break;
  }
  case "test": {
    if (!args[0]) {
      console.error("Usage: singularity test <domain>");
      process.exit(1);
    }
    const config = loadConfig(configPath);
    const matcher = new BlocklistEngine();
    const s = matcher.loadFromDirectory(config.listsDir, { trackSources: true });
    const domain = normalizeDomain(args[0]);
    log.info("lists loaded", {
      blocked: s.blockedCount,
      allowed: s.allowedCount,
      rewrites: s.rewritesCount,
    });
    const rewrite = matcher.resolveRewrite(domain);
    if (rewrite) {
      console.log(`REWRITE  ${domain}  -> ${rewrite.join(", ")} (rewrites.txt)`);
      break;
    }
    const r = matcher.check(domain);
    console.log(
      r.blocked
        ? `BLOCKED  ${domain}  (rule: ${r.matched}, source: ${r.source ?? "unknown"})`
        : `ALLOWED  ${domain}  (${r.reason === "allowlist" ? `allowlist: ${r.matched}, source: ${r.source ?? "unknown"}` : "no matching rule"})`,
    );
    break;
  }
  case "allow":
  case "block": {
    const config = loadConfig(configPath);
    ensureListsScaffold(config.listsDir);
    appendRule(config.listsDir, `${command}list.txt`, args[0]);
    break;
  }
  case "help":
  case "--help":
  case "-h":
    console.log(HELP);
    break;
  default:
    log.error("unknown command", { command });
    console.log(HELP);
    process.exit(1);
}
