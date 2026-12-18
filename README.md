# singularity 🕳️

![Runtime: Bun](https://img.shields.io/badge/runtime-Bun-af5fd7)
![License: MIT](https://img.shields.io/badge/license-MIT-5fffd7)
![Dependencies: 2](https://img.shields.io/badge/dependencies-2-d7ff87)

A tiny, fast, CLI-only DNS black hole for your router, built with **Bun**. Drop
in domain blocklists, point your router at port 53, and watch ads and trackers
vanish into the void. No web dashboard, no database, and nothing else dragged
along.

- **Tiny footprint**: just `dns-packet` and [logosaur](https://github.com/0c71/logosaur) on top of Bun's native UDP/TCP sockets
- **Drop-in blocklists**: auto-sync remote lists from `lists/sources.txt` or
  drop any `.txt`, `.hosts`, or AdBlock DNS file into `lists/local/` — hot-reloads
  without restarting
- **CNAME cloaking protection**: unwraps upstream `CNAME` chains and blocks
  first-party-cloaked trackers automatically
- **Wildcard local DNS**: drop `pi.home 192.168.1.31` or `*.lab.home 192.168.1.31`
  into `lists/rewrites.txt`
- **Encrypted by default**: forwards allowed queries over DNS-over-HTTPS (DoH)
  with IP-literal upstreams, or plain UDP if you prefer
- **CLI-only live stats**: run `singularity top` for live block rate, cache hits,
  top blocked domains, and top clients over a local Unix socket — zero web server

## Contents

- [Quick start](#quick-start)
- [Guide](#guide)
  - [Blocklists](#blocklists)
  - [CLI](#cli)
  - [Configuration](#configuration)
  - [Upstreams: DoH vs. UDP](#upstreams-doh-vs-udp)
  - [Block modes](#block-modes)
- [Router setup](#router-setup)
- [License](#license)

## Quick start

**Linux one-liner** (installs Bun if needed, frees port 53 from `systemd-resolved`, and starts a `systemd` service):

```bash
curl -fsSL https://raw.githubusercontent.com/0c71/singularity/main/install.sh | sudo bash
```

**Or with Docker Compose:**

```bash
git clone https://github.com/0c71/singularity.git
cd singularity
docker compose up -d --build
```

```
14:02:01 INF no remote lists found, downloading from sources.txt
14:02:02 INF list downloaded kb=4812 url=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt
14:02:02 INF lists loaded blocked=248912 allowed=0 files=3 ms=142
14:02:02 INF 🕳️ singularity listening addr=0.0.0.0:53 mode=zero upstreams=[https://1.1.1.1/dns-query https://9.9.9.9/dns-query]
14:02:04 INF blocked client=192.168.1.42 type=A domain=ads.doubleclick.net rule=doubleclick.net
14:02:05 INF blocked client=192.168.1.19 type=HTTPS domain=app-measurement.com rule=app-measurement.com
```

On first boot, singularity fetches the lists in `lists/sources.txt`, builds the
in-memory matcher, and starts answering UDP and TCP queries on port 53.

## Guide

### Blocklists

Everything lives in `lists/`. Singularity watches the folder and hot-reloads
atomically whenever a file changes — no restart, no dropped queries.

```
lists/
├── sources.txt     # Remote blocklist URLs (auto-synced every 24h)
├── allowlist.txt   # Never blocked (always wins over blocklists)
├── blocklist.txt   # Extra manual domains to block
├── rewrites.txt    # Local DNS rewrites (exact or wildcard *.domain)
├── local/          # Drop any .txt, .list, .hosts, or .domains file here
└── remote/         # Auto-managed cache of downloaded lists (ETag-aware)
```

Every list file is parsed automatically, regardless of format:

```
# Plain domains
ads.example.com

# Hosts files
0.0.0.0 tracker.example.com
127.0.0.1 metrics.example.com

# AdBlock DNS rules
||pixel.adnet.io^
@@||safe.adnet.io^
```

Blocking a domain blocks all of its subdomains too (`doubleclick.net` catches
`ad.doubleclick.net`). Allowlist rules work the same way and always take
precedence.

`lists/sources.txt` ships with **HaGeZi Multi PRO** enabled by default and
commented examples for other popular archives:

| List                                                                       | Best for                                           |
| -------------------------------------------------------------------------- | -------------------------------------------------- |
| [HaGeZi Multi PRO](https://github.com/hagezi/dns-blocklists)               | High coverage with very few false positives        |
| [OISD](https://oisd.nl)                                                    | Set-and-forget home networks with minimal breakage |
| [StevenBlack Hosts](https://github.com/StevenBlack/hosts)                  | Classic unified adware + malware hosts list        |
| [AdGuard DNS Filter](https://github.com/AdguardTeam/AdGuardSDNSFilter)     | Mobile and in-app trackers                         |

### CLI

| Command                       | What it does                                     |
| ----------------------------- | ------------------------------------------------ |
| `singularity start`           | Start the UDP/TCP DNS server                     |
| `singularity top [--once]`    | Live terminal stats (block %, top domains/clients) |
| `singularity update`          | Download/refresh remote lists from `sources.txt` |
| `singularity test <domain>`   | Check if a domain is blocked, allowed, or rewritten |
| `singularity allow <domain>`  | Append a domain to `lists/allowlist.txt`         |
| `singularity block <domain>`  | Append a domain to `lists/blocklist.txt`         |

*(From a local clone without `install.sh`, run `bun run src/cli.ts <command>`.)*

```bash
$ bun run src/cli.ts test stats.g.doubleclick.net
Loaded 248,912 blocked, 0 allowed
BLOCKED  stats.g.doubleclick.net  (rule: doubleclick.net, source: remote/cdn-jsdelivr-net-gh-hagezi-dns-blocklists-latest-a1b2c3d4.txt)
```

Pass `--config <path>` (or `-c`) to any command to use a different config file.

### Configuration

Edit `config.json`:

```json
{
  "host": "0.0.0.0",
  "port": 53,
  "upstreams": [
    "https://1.1.1.1/dns-query",
    "https://9.9.9.9/dns-query"
  ],
  "upstreamTimeoutMs": 3000,
  "cacheMaxEntries": 10000,
  "blockMode": "zero",
  "blockTtl": 60,
  "refreshIntervalHours": 24,
  "logLevel": "blocked",
  "listsDir": "./lists"
}
```

| Option                 | Default                                   | What it does                                                 |
| ---------------------- | ----------------------------------------- | ------------------------------------------------------------ |
| `host`                 | `"0.0.0.0"`                               | Address to bind UDP and TCP sockets on                       |
| `port`                 | `53`                                      | DNS port (`SINGULARITY_PORT` overrides)                      |
| `upstreams`            | Cloudflare + Quad9 DoH                    | Ordered list of `https://...` (DoH) or `udp://ip:port`       |
| `upstreamTimeoutMs`    | `3000`                                    | Per-upstream timeout before failing over to the next         |
| `cacheMaxEntries`      | `10000`                                   | Max cached DNS responses (LRU, respects upstream TTLs)       |
| `blockMode`            | `"zero"`                                  | `"zero"` (`0.0.0.0` / `::` + `NODATA`) or `"nxdomain"`       |
| `blockTtl`             | `60`                                      | TTL in seconds on blocked responses                          |
| `refreshIntervalHours` | `24`                                      | How often to re-sync `sources.txt` (`0` disables auto-sync)  |
| `logLevel`             | `"blocked"`                               | `"blocked"`, `"all"`, or `"quiet"`                           |
| `listsDir`             | `"./lists"`                               | Path to the blocklists folder                                |

Environment overrides: `SINGULARITY_CONFIG`, `SINGULARITY_HOST`,
`SINGULARITY_PORT`, `SINGULARITY_LISTS_DIR`, `SINGULARITY_LOG_LEVEL`,
`SINGULARITY_UPSTREAMS` (comma-separated), and `SINGULARITY_BLOCK_MODE`.

### Upstreams: DoH vs. UDP

By default, singularity forwards allowed queries over **DNS-over-HTTPS** to
IP-literal endpoints (`https://1.1.1.1/dns-query` and `https://9.9.9.9/dns-query`).
Using IP literals avoids needing a bootstrap DNS server, and HTTPS keeps your
ISP from snooping or tampering with queries.

If you want the lowest possible cache-miss latency instead, switch `upstreams`
to plain UDP:

```json
"upstreams": ["udp://1.1.1.1:53", "udp://9.9.9.9:53"]
```

You can also mix them — singularity tries upstreams in order and fails over
automatically if one times out.

### Block modes

- **`"zero"`** (default, same as Pi-hole): answers `A` with `0.0.0.0`, `AAAA`
  with `::`, and other record types (`HTTPS`, `SVCB`, `TXT`, …) with `NODATA`.
  Browsers and apps fail instantly instead of hanging on timeouts.
- **`"nxdomain"`**: returns `NXDOMAIN` for every blocked query.

## Router setup

1. Give the Linux machine (or Raspberry Pi) running singularity a **static LAN
   IP** in your router's DHCP reservations.
2. Set your router's **LAN / DHCP DNS server** to that IP. Leave the secondary
   DNS blank (or point it at a second singularity instance) so devices don't
   silently bypass the blocker.
3. Renew DHCP on a device and verify with `dig ads.doubleclick.net` — you should
   get `0.0.0.0`.

> **Ubuntu / Debian port 53 conflict:** If `systemd-resolved` is already
> listening on port 53, set `DNSStubListener=no` in `/etc/systemd/resolved.conf`
> and run `sudo systemctl restart systemd-resolved`.

## License

[MIT](LICENSE)

---

Made with 🕳️ and zero web dashboards.
