import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createLogger } from "logosaur";

export type BlockMode = "zero" | "nxdomain";
export type LogLevel = "all" | "blocked" | "quiet";

export interface Config {
  host: string;
  port: number;
  upstreams: string[];
  upstreamTimeoutMs: number;
  cacheMaxEntries: number;
  blockMode: BlockMode;
  blockTtl: number;
  refreshIntervalHours: number;
  logLevel: LogLevel;
  listsDir: string;
  statsSocket: string;
}

export const DEFAULT_CONFIG: Config = {
  host: "0.0.0.0",
  port: 53,
  upstreams: ["https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query"],
  upstreamTimeoutMs: 3000,
  cacheMaxEntries: 10000,
  blockMode: "zero",
  blockTtl: 60,
  refreshIntervalHours: 24,
  logLevel: "blocked",
  listsDir: "./lists",
  statsSocket: process.platform === "win32" ? "" : "/tmp/singularity.sock",
};

const DEFAULT_SOURCES = `# Remote blocklist URLs — one per line (# comments ignored).
# Auto-synced every 24h or via \`singularity update\`.

# HaGeZi Multi PRO — high coverage, very low false positives
https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt

# Other popular archives (uncomment to enable):
# https://big.oisd.nl/domainswild2
# https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
# https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
`;

export const log = createLogger({ level: "info" });

export function loadConfig(configPath?: string): Config {
  const path = resolve(
    configPath ?? process.env.SINGULARITY_CONFIG ?? "./config.json",
  );
  const fileConfig = existsSync(path)
    ? (JSON.parse(readFileSync(path, "utf8")) as Partial<Config>)
    : {};

  const cfg: Config = { ...DEFAULT_CONFIG, ...fileConfig };
  const env = process.env;

  if (env.SINGULARITY_HOST) cfg.host = env.SINGULARITY_HOST;
  if (env.SINGULARITY_PORT) {
    const p = Number(env.SINGULARITY_PORT);
    if (!Number.isNaN(p) && p >= 0 && p <= 65535) cfg.port = p;
  }
  if (env.SINGULARITY_LISTS_DIR) cfg.listsDir = env.SINGULARITY_LISTS_DIR;
  if (
    env.SINGULARITY_LOG_LEVEL === "all" ||
    env.SINGULARITY_LOG_LEVEL === "blocked" ||
    env.SINGULARITY_LOG_LEVEL === "quiet"
  ) {
    cfg.logLevel = env.SINGULARITY_LOG_LEVEL;
  }
  if (env.SINGULARITY_UPSTREAMS) {
    cfg.upstreams = env.SINGULARITY_UPSTREAMS.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (
    env.SINGULARITY_BLOCK_MODE === "zero" ||
    env.SINGULARITY_BLOCK_MODE === "nxdomain"
  ) {
    cfg.blockMode = env.SINGULARITY_BLOCK_MODE;
  }
  if (env.SINGULARITY_STATS_SOCKET !== undefined) {
    cfg.statsSocket = env.SINGULARITY_STATS_SOCKET;
  }

  cfg.listsDir = resolve(cfg.listsDir);
  return cfg;
}

/**
 * Ensures the lists directory and starter files exist so singularity can run
 * out of the box even with an empty mounted volume.
 */
export function ensureListsScaffold(listsDir: string): void {
  mkdirSync(join(listsDir, "local"), { recursive: true });
  mkdirSync(join(listsDir, "remote"), { recursive: true });

  const files: [string, string][] = [
    ["sources.txt", DEFAULT_SOURCES],
    ["allowlist.txt", "# Domains (and subdomains) never blocked — one per line.\n"],
    ["blocklist.txt", "# Extra manual domains to block — one per line.\n"],
    [
      "rewrites.txt",
      "# Local DNS rewrites — exact or wildcard (*.domain), one per line:\n# pi.home 192.168.1.31\n# *.lab.home 192.168.1.31\n",
    ],
  ];

  for (const [name, content] of files) {
    const filePath = join(listsDir, name);
    if (!existsSync(filePath)) writeFileSync(filePath, content, "utf8");
  }
}
