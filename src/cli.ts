#!/usr/bin/env bun
import {
  appendFileSync,
  existsSync,
  readdirSync,
  readFileSync,
  watch,
  type FSWatcher,
} from "node:fs";
import { join } from "node:path";
import { ensureListsScaffold, loadConfig, log } from "./config.ts";
import { createDnsServer } from "./dns.ts";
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
  singularity update [--config path]   Download/refresh remote blocklists
  singularity test <domain>            Check if a domain is blocked and why
  singularity allow <domain>           Add a domain to lists/allowlist.txt
  singularity block <domain>           Add a domain to lists/blocklist.txt
`;

function parseArgs(argv: string[]) {
  const rest: string[] = [];
  let configPath: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--config" || argv[i] === "-c") configPath = argv[++i];
    else rest.push(argv[i]!);
  }
  return { command: rest[0] ?? "help", args: rest.slice(1), configPath };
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
    files: s.filesLoaded,
    ms: s.durationMs,
  });

  const server = await createDnsServer(config, matcher);
  log.info("🕳️ singularity listening", {
    addr: `${config.host}:${server.udpPort}`,
    mode: config.blockMode,
    upstreams: config.upstreams,
  });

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
    server.stop();
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

const { command, args, configPath } = parseArgs(process.argv.slice(2));

switch (command) {
  case "start":
    await cmdStart(configPath);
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
    const r = matcher.check(args[0]);
    log.info("lists loaded", { blocked: s.blockedCount, allowed: s.allowedCount });
    console.log(
      r.blocked
        ? `BLOCKED  ${normalizeDomain(args[0])}  (rule: ${r.matched}, source: ${r.source ?? "unknown"})`
        : `ALLOWED  ${normalizeDomain(args[0])}  (${r.reason === "allowlist" ? `allowlist: ${r.matched}, source: ${r.source ?? "unknown"}` : "no matching rule"})`,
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
