import { describe, expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BlocklistEngine,
  isValidDomain,
  normalizeDomain,
  parseListContent,
} from "../lists.ts";

describe("lists", () => {
  test("normalizes and validates domains", () => {
    expect(normalizeDomain("  Ads.Example.COM.  ")).toBe("ads.example.com");
    expect(isValidDomain("ads.example.com")).toBe(true);
    expect(isValidDomain("sub_1.example.co.uk")).toBe(true);
    expect(isValidDomain("localhost")).toBe(false);
    expect(isValidDomain("127.0.0.1")).toBe(false);
    expect(isValidDomain("::1")).toBe(false);
    expect(isValidDomain("notadomain")).toBe(false);
  });

  test("parses plain domains, hosts, and AdBlock DNS rules", () => {
    const res = parseListContent(`
# Comment
! AdBlock comment
ads.example.com # inline comment
0.0.0.0 tracker.example.com metrics.example.com
127.0.0.1 localhost
127.0.0.1 telemetry.example.org
||pixel.adnet.io^
@@||safe.adnet.io^
||ignore-with-path.com/ads^
*.wildcard.example.net
`);
    expect(res.blocked).toEqual([
      "ads.example.com",
      "tracker.example.com",
      "metrics.example.com",
      "telemetry.example.org",
      "pixel.adnet.io",
      "wildcard.example.net",
    ]);
    expect(res.allowed).toEqual(["safe.adnet.io"]);
  });

  test("blocks exact and subdomains with allowlist precedence", () => {
    const engine = new BlocklistEngine();
    engine.loadEntries({
      blocked: ["doubleclick.net"],
      allowed: ["safe.doubleclick.net"],
    });

    expect(engine.check("doubleclick.net").blocked).toBe(true);
    expect(engine.check("sub.a.doubleclick.net")).toMatchObject({
      blocked: true,
      matched: "doubleclick.net",
    });
    expect(engine.check("cdn.safe.doubleclick.net")).toMatchObject({
      blocked: false,
      reason: "allowlist",
      matched: "safe.doubleclick.net",
    });
    expect(engine.check("example.com").blocked).toBe(false);
  });

  test("loads remote, local, blocklist, and allowlist with source tracking", () => {
    const dir = mkdtempSync(join(tmpdir(), "singularity-test-"));
    try {
      mkdirSync(join(dir, "remote"), { recursive: true });
      mkdirSync(join(dir, "local"), { recursive: true });
      writeFileSync(join(dir, "remote", "hagezi.txt"), "ads.remote.test\n");
      writeFileSync(join(dir, "local", "custom.hosts"), "0.0.0.0 tracker.local.test\n");
      writeFileSync(join(dir, "blocklist.txt"), "manual.block.test\n");
      writeFileSync(join(dir, "allowlist.txt"), "ok.ads.remote.test\n");
      writeFileSync(
        join(dir, "rewrites.txt"),
        "pi.home 192.168.1.31\n*.lab.home 192.168.1.50\n",
      );

      const engine = new BlocklistEngine();
      const stats = engine.loadFromDirectory(dir, { trackSources: true });
      expect(stats).toMatchObject({
        blockedCount: 3,
        allowedCount: 1,
        rewritesCount: 2,
        filesLoaded: 5,
      });
      expect(engine.resolveRewrite("pi.home")).toEqual(["192.168.1.31"]);
      expect(engine.resolveRewrite("app.lab.home")).toEqual(["192.168.1.50"]);
      expect(engine.resolveRewrite("a.b.lab.home")).toEqual(["192.168.1.50"]);
      expect(engine.resolveRewrite("lab.home")).toBeNull();
      expect(engine.check("sub.ads.remote.test")).toMatchObject({
        blocked: true,
        matched: "ads.remote.test",
        source: "remote/hagezi.txt",
      });
      expect(engine.check("ok.ads.remote.test")).toMatchObject({
        blocked: false,
        reason: "allowlist",
        source: "allowlist.txt",
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
