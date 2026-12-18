import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import dnsPacket, { type Packet, type RecordType } from "dns-packet";
import { DEFAULT_CONFIG } from "../config.ts";
import { createDnsServer, type DnsServerHandle } from "../dns.ts";
import { BlocklistEngine } from "../lists.ts";

let mockUpstream: Bun.udp.Socket<"buffer">;
let mockCalls = 0;
let server: DnsServerHandle;

const makeQuery = (name: string, type: RecordType = "A", id = 0x1234) =>
  dnsPacket.encode({
    type: "query",
    id,
    flags: dnsPacket.RECURSION_DESIRED,
    questions: [{ type, class: "IN", name }],
  });

const queryUdp = (port: number, packet: Buffer) =>
  new Promise<Packet>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("UDP test timeout")), 2000);
    Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(sock, buf) {
          clearTimeout(timer);
          sock.close();
          resolve(dnsPacket.decode(Buffer.from(buf)));
        },
        error(sock, err) {
          clearTimeout(timer);
          sock.close();
          reject(err);
        },
      },
    }).then((sock) => sock.send(packet, port, "127.0.0.1"));
  });

const queryTcp = (port: number, packet: Buffer) =>
  new Promise<Packet>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("TCP test timeout")), 2000);
    let acc = Buffer.alloc(0);
    Bun.connect({
      hostname: "127.0.0.1",
      port,
      socket: {
        open(sock) {
          const framed = Buffer.allocUnsafe(2 + packet.length);
          framed.writeUInt16BE(packet.length, 0);
          packet.copy(framed, 2);
          sock.write(framed);
        },
        data(sock, chunk) {
          acc = Buffer.concat([acc, Buffer.from(chunk)]);
          if (acc.length >= 2) {
            const len = acc.readUInt16BE(0);
            if (acc.length >= 2 + len) {
              clearTimeout(timer);
              sock.end();
              resolve(dnsPacket.decode(acc.subarray(2, 2 + len)));
            }
          }
        },
        error(_s, err) {
          clearTimeout(timer);
          reject(err);
        },
      },
    });
  });

const mockAReply = (req: Packet, ip: string) =>
  dnsPacket.encode({
    type: "response",
    id: req.id ?? 0,
    flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
    questions: req.questions ?? [],
    answers: req.questions?.[0]
      ? [{ type: "A", class: "IN", name: req.questions[0].name, ttl: 120, data: ip }]
      : [],
  });

beforeAll(async () => {
  mockUpstream = await Bun.udpSocket({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(sock, buf, port, address) {
        mockCalls++;
        sock.send(mockAReply(dnsPacket.decode(Buffer.from(buf)), "93.184.216.34"), port, address);
      },
    },
  });

  const matcher = new BlocklistEngine();
  matcher.loadEntries({
    blocked: ["ads.example.com"],
    allowed: ["safe.ads.example.com"],
  });

  server = await createDnsServer(
    {
      ...DEFAULT_CONFIG,
      host: "127.0.0.1",
      port: 0,
      upstreams: [`udp://127.0.0.1:${mockUpstream.port}`],
      logLevel: "quiet",
    },
    matcher,
  );
});

afterAll(() => {
  server?.stop();
  mockUpstream?.close();
});

describe("DNS server (isolated loopback)", () => {
  test("blocks A with 0.0.0.0, AAAA with ::, and other types with NODATA", async () => {
    const a = await queryUdp(server.udpPort, makeQuery("sub.ads.example.com", "A", 0x1001));
    expect(a.answers?.[0]).toMatchObject({ type: "A", data: "0.0.0.0", ttl: 60 });

    const aaaa = await queryUdp(server.udpPort, makeQuery("ads.example.com", "AAAA", 0x1002));
    expect(aaaa.answers?.[0]).toMatchObject({ type: "AAAA", data: "::" });

    const txt = await queryUdp(server.udpPort, makeQuery("ads.example.com", "TXT", 0x1003));
    expect((txt.flags ?? 0) & 0x0f).toBe(0);
    expect(txt.answers?.length ?? 0).toBe(0);
  });

  test("forwards allowlisted domains and caches responses", async () => {
    const before = mockCalls;
    const first = await queryUdp(server.udpPort, makeQuery("safe.ads.example.com", "A", 0x2001));
    expect(first.answers?.[0]).toMatchObject({ type: "A", data: "93.184.216.34" });
    expect(mockCalls).toBe(before + 1);

    const second = await queryUdp(server.udpPort, makeQuery("safe.ads.example.com", "A", 0x2002));
    expect(second.id).toBe(0x2002);
    expect(second.answers?.[0]).toMatchObject({ type: "A", data: "93.184.216.34" });
    expect(mockCalls).toBe(before + 1);
  });

  test("handles TCP DNS queries", async () => {
    const res = await queryTcp(server.tcpPort, makeQuery("ads.example.com", "A", 0x3001));
    expect(res.id).toBe(0x3001);
    expect(res.answers?.[0]).toMatchObject({ type: "A", data: "0.0.0.0" });
  });

  test("supports nxdomain blockMode", async () => {
    const matcher = new BlocklistEngine();
    matcher.loadEntries({ blocked: ["evil.test"] });
    const nx = await createDnsServer(
      {
        ...DEFAULT_CONFIG,
        host: "127.0.0.1",
        port: 0,
        upstreams: [`udp://127.0.0.1:${mockUpstream.port}`],
        logLevel: "quiet",
        blockMode: "nxdomain",
      },
      matcher,
    );
    try {
      const res = await queryUdp(nx.udpPort, makeQuery("evil.test", "A", 0x4001));
      expect((res.flags ?? 0) & 0x0f).toBe(3);
    } finally {
      nx.stop();
    }
  });

  test("forwards allowed queries over DoH upstream", async () => {
    const mockDoH = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        expect(req.headers.get("content-type")).toBe("application/dns-message");
        const q = dnsPacket.decode(Buffer.from(await req.arrayBuffer()));
        return new Response(new Uint8Array(mockAReply(q, "1.2.3.4")), {
          headers: { "content-type": "application/dns-message" },
        });
      },
    });

    const matcher = new BlocklistEngine();
    const doh = await createDnsServer(
      {
        ...DEFAULT_CONFIG,
        host: "127.0.0.1",
        port: 0,
        upstreams: [`http://127.0.0.1:${mockDoH.port}/dns-query`],
        logLevel: "quiet",
      },
      matcher,
    );
    try {
      const res = await queryUdp(doh.udpPort, makeQuery("example.org", "A", 0x5001));
      expect(res.answers?.[0]).toMatchObject({ type: "A", data: "1.2.3.4" });
    } finally {
      doh.stop();
      mockDoH.stop(true);
    }
  });

  test("unwraps CNAME cloaking and blocks cloaked trackers", async () => {
    const cnameUpstream = await Bun.udpSocket({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(sock, buf, port, address) {
          const req = dnsPacket.decode(Buffer.from(buf));
          const q = req.questions?.[0]!;
          const reply = dnsPacket.encode({
            type: "response",
            id: req.id ?? 0,
            flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
            questions: req.questions ?? [],
            answers: [
              { type: "CNAME", class: "IN", name: q.name, ttl: 60, data: "shop.tracker.test" },
              { type: "A", class: "IN", name: "shop.tracker.test", ttl: 60, data: "9.9.9.9" },
            ],
          });
          sock.send(reply, port, address);
        },
      },
    });

    const matcher = new BlocklistEngine();
    matcher.loadEntries({ blocked: ["tracker.test"] });
    const srv = await createDnsServer(
      {
        ...DEFAULT_CONFIG,
        host: "127.0.0.1",
        port: 0,
        upstreams: [`udp://127.0.0.1:${cnameUpstream.port}`],
        logLevel: "quiet",
      },
      matcher,
    );

    try {
      const res = await queryUdp(srv.udpPort, makeQuery("metrics.shop.com", "A", 0x6001));
      expect(res.answers?.[0]).toMatchObject({ type: "A", data: "0.0.0.0" });
      const snap = srv.getSnapshot();
      expect(snap.cnameBlocked).toBe(1);
      expect(snap.topBlocked[0]).toEqual(["metrics.shop.com", 1]);
    } finally {
      srv.stop();
      cnameUpstream.close();
    }
  });

  test("serves exact and wildcard local DNS rewrites", async () => {
    const matcher = new BlocklistEngine();
    matcher.loadEntries({
      rewrites: {
        "pi.home": "192.168.1.31",
        "*.lab.home": "192.168.1.50",
      },
    });
    const srv = await createDnsServer(
      {
        ...DEFAULT_CONFIG,
        host: "127.0.0.1",
        port: 0,
        upstreams: [`udp://127.0.0.1:${mockUpstream.port}`],
        logLevel: "quiet",
      },
      matcher,
    );

    try {
      const exact = await queryUdp(srv.udpPort, makeQuery("pi.home", "A", 0x7001));
      expect(exact.answers?.[0]).toMatchObject({ type: "A", data: "192.168.1.31" });

      const wild = await queryUdp(srv.udpPort, makeQuery("grafana.lab.home", "A", 0x7002));
      expect(wild.answers?.[0]).toMatchObject({ type: "A", data: "192.168.1.50" });

      expect(srv.getSnapshot().rewritten).toBe(2);
    } finally {
      srv.stop();
    }
  });
});
