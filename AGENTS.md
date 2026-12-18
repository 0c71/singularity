# AGENTS.md

Singularity is a minimal, fast, CLI-only DNS ad blocker written in Bun/TypeScript for running privately on a Linux host (via `install.sh` + `systemd` or Docker Compose) as a router's primary DNS server.

## Architecture

Four cohesive files in `src/`:

- `src/config.ts` — `Config`, `loadConfig()` (`config.json` + `SINGULARITY_*` env overrides), shared `logosaur` logger (`log`), and `ensureListsScaffold()` (auto-creates starter `lists/` files on first run).
- `src/lists.ts` — Domain normalization/validation, parser (plain domains, hosts, AdBlock `||domain^` / `@@||domain^`), `BlocklistEngine` (in-memory `Set` subdomain matcher + exact/wildcard `rewrites.txt` with atomic hot-reload), and `updateRemoteLists()` (ETag-aware atomic downloads from `lists/sources.txt`).
- `src/dns.ts` — Bounded LRU/TTL `DnsCache`, `forwardQuery()` (DoH + UDP with failover), CNAME cloaking unwrapping, local DNS rewrites, live stats snapshot, and `createDnsServer()` (UDP `Bun.udpSocket` + TCP `Bun.listen` with RFC 1035 framing).
- `src/cli.ts` — CLI entrypoint (`start`, `top`, `update`, `test`, `allow`, `block`), local Unix stats socket (`/tmp/singularity.sock`), `fs.watch` hot-reload, and 24h auto-refresh.
- `install.sh` — One-line Linux installer (installs Bun if missing, handles `systemd-resolved` port 53 stub conflict, registers `singularity` CLI + `systemd` service).

## Commands

| What | Command |
| --- | --- |
| Typecheck | `bun run typecheck` |
| Run tests (isolated loopback only) | `bun test` |
| Sync remote blocklists | `bun run update` |
| Start DNS server | `bun run start` |
| Test / allow / block a domain | `bun run src/cli.ts test\|allow\|block <domain>` |
| Deploy with Docker Compose | `docker compose up -d --build` |

## Safety & Testing Rules

- **Never modify host/router DNS settings or bind port 53 during local tests.** All tests in `src/__tests__/` bind to `127.0.0.1` on ephemeral port `0` with local mock upstreams.
- After any code change, run `bun run typecheck` and `bun test`.
- Keep dependencies minimal (`dns-packet` and `logosaur` only).
