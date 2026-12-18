import dnsPacket, { type Answer, type Packet } from "dns-packet";
import { log, type Config } from "./config.ts";
import { BlocklistEngine, normalizeDomain } from "./lists.ts";

export interface ServerStats {
  total: number;
  blocked: number;
  cached: number;
  upstream: number;
  errors: number;
}

export interface DnsServerHandle {
  udpPort: number;
  tcpPort: number;
  stats: ServerStats;
  matcher: BlocklistEngine;
  cache: DnsCache;
  stop: () => void;
}

export class DnsCache {
  private readonly store = new Map<string, { wire: Uint8Array; expiresAt: number }>();

  constructor(private readonly maxEntries = 10000) {}

  public get(key: string, txId: number): Uint8Array | null {
    if (this.maxEntries <= 0) return null;
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAt) {
      this.store.delete(key);
      return null;
    }

    // Refresh LRU order and patch 2-byte transaction ID
    this.store.delete(key);
    this.store.set(key, entry);
    const out = Uint8Array.from(entry.wire);
    out[0] = (txId >> 8) & 0xff;
    out[1] = txId & 0xff;
    return out;
  }

  public set(key: string, wire: Uint8Array, ttlSeconds: number): void {
    if (this.maxEntries <= 0 || wire.length < 12) return;
    const ttl = Math.min(86400, Math.max(10, Math.floor(ttlSeconds)));

    if (this.store.has(key)) this.store.delete(key);
    else if (this.store.size >= this.maxEntries) {
      const oldest = this.store.keys().next().value;
      if (oldest !== undefined) this.store.delete(oldest);
    }

    this.store.set(key, {
      wire: Uint8Array.from(wire),
      expiresAt: Date.now() + ttl * 1000,
    });
  }

  public clear(): void {
    this.store.clear();
  }
}

export async function forwardQuery(
  queryWire: Uint8Array,
  upstreams: string[],
  timeoutMs: number,
): Promise<Uint8Array> {
  let lastErr: unknown = new Error("No upstreams configured");
  for (const upstream of upstreams) {
    try {
      return /^https?:\/\//.test(upstream)
        ? await forwardDoH(queryWire, upstream, timeoutMs)
        : await forwardUdp(queryWire, upstream, timeoutMs);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function forwardDoH(
  queryWire: Uint8Array,
  url: string,
  timeoutMs: number,
): Promise<Uint8Array> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/dns-message",
      accept: "application/dns-message",
    },
    body: Buffer.from(queryWire),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`DoH ${url} HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function forwardUdp(
  queryWire: Uint8Array,
  raw: string,
  timeoutMs: number,
): Promise<Uint8Array> {
  const cleaned = raw.replace(/^udp:\/\//, "");
  const sep = cleaned.lastIndexOf(":");
  const host = (sep === -1 ? cleaned : cleaned.slice(0, sep)).replace(/^\[|\]$/g, "");
  const port = sep === -1 ? 53 : Number(cleaned.slice(sep + 1)) || 53;
  const txId = ((queryWire[0] ?? 0) << 8) | (queryWire[1] ?? 0);

  return new Promise<Uint8Array>((resolve, reject) => {
    let done = false;
    let socket: Bun.udp.Socket<"buffer"> | null = null;
    const finish = (fn: () => void) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket?.close();
      } catch {}
      fn();
    };

    const timer = setTimeout(
      () => finish(() => reject(new Error(`UDP ${host}:${port} timed out`))),
      timeoutMs,
    );

    Bun.udpSocket({
      hostname: host === "127.0.0.1" ? "127.0.0.1" : "0.0.0.0",
      port: 0,
      socket: {
        data(_s, buf) {
          if (buf.length < 12) return;
          if ((((buf[0] ?? 0) << 8) | (buf[1] ?? 0)) !== txId) return;
          finish(() => resolve(Uint8Array.from(buf)));
        },
        error(_s, err) {
          finish(() => reject(err));
        },
      },
    })
      .then((s) => {
        if (done) return s.close();
        socket = s;
        s.send(queryWire, port, host);
      })
      .catch((err) => finish(() => reject(err)));
  });
}

function encodeReply(
  query: Packet,
  rcode: number,
  answers: Answer[] = [],
): Uint8Array {
  const rd = (query.flags ?? 0) & dnsPacket.RECURSION_DESIRED;
  return Uint8Array.from(
    dnsPacket.encode({
      type: "response",
      id: query.id ?? 0,
      flags: dnsPacket.RECURSION_AVAILABLE | rd | (rcode & 0x0f),
      questions: query.questions ?? [],
      answers,
    }),
  );
}

function buildBlockedReply(query: Packet, config: Config): Uint8Array {
  const q = query.questions?.[0];
  if (config.blockMode === "nxdomain" || !q) return encodeReply(query, 3);

  const answers: Answer[] =
    q.type === "A"
      ? [{ type: "A", class: "IN", name: q.name, ttl: config.blockTtl, data: "0.0.0.0" }]
      : q.type === "AAAA"
        ? [{ type: "AAAA", class: "IN", name: q.name, ttl: config.blockTtl, data: "::" }]
        : [];
  return encodeReply(query, 0, answers);
}

function minTtl(packet: Packet, fallback: number): number {
  const ttls = (packet.answers ?? [])
    .map((a) => ("ttl" in a && typeof a.ttl === "number" ? a.ttl : Infinity))
    .filter((t) => Number.isFinite(t) && t >= 0);
  return ttls.length > 0 ? Math.min(...ttls) : fallback;
}

export async function createDnsServer(
  config: Config,
  matcher: BlocklistEngine,
): Promise<DnsServerHandle> {
  const cache = new DnsCache(config.cacheMaxEntries);
  const stats: ServerStats = {
    total: 0,
    blocked: 0,
    cached: 0,
    upstream: 0,
    errors: 0,
  };

  const handlePacket = async (
    raw: Uint8Array,
    client: string,
  ): Promise<Uint8Array | null> => {
    let query: Packet;
    try {
      query = dnsPacket.decode(Buffer.from(raw));
    } catch {
      stats.errors++;
      return null;
    }

    const q = query.questions?.[0];
    if (!q) return encodeReply(query, 1);

    stats.total++;
    const domain = normalizeDomain(q.name);
    const match = matcher.check(domain);

    if (match.blocked) {
      stats.blocked++;
      if (config.logLevel !== "quiet") {
        log.info("blocked", { client, type: q.type, domain, rule: match.matched });
      }
      return buildBlockedReply(query, config);
    }

    const cacheKey = `${domain}:${q.type}:${q.class ?? "IN"}`;
    const hit = cache.get(cacheKey, query.id ?? 0);
    if (hit) {
      stats.cached++;
      if (config.logLevel === "all") {
        log.debug("cached", { client, type: q.type, domain });
      }
      return hit;
    }

    try {
      const reply = await forwardQuery(raw, config.upstreams, config.upstreamTimeoutMs);
      stats.upstream++;
      if (config.logLevel === "all") {
        log.debug("allowed", { client, type: q.type, domain });
      }
      try {
        const decoded = dnsPacket.decode(Buffer.from(reply));
        const rcode = (decoded.flags ?? 0) & 0x0f;
        if (rcode === 0 || rcode === 3) {
          cache.set(cacheKey, reply, minTtl(decoded, rcode === 3 ? 30 : 60));
        }
      } catch {}
      return reply;
    } catch (err) {
      stats.errors++;
      if (config.logLevel !== "quiet") {
        log.error("upstream failed", { type: q.type, domain, err });
      }
      return encodeReply(query, 2);
    }
  };

  const udpSocket = await Bun.udpSocket({
    hostname: config.host,
    port: config.port,
    socket: {
      data(sock, buf, port, address) {
        handlePacket(Uint8Array.from(buf), address)
          .then((reply) => reply && sock.send(reply, port, address))
          .catch(() => stats.errors++);
      },
      error(_s, err) {
        if (config.logLevel !== "quiet") log.error("udp socket error", { err });
      },
    },
  });

  const tcpServer = Bun.listen<{ buf: Buffer }>({
    hostname: config.host,
    port: config.port,
    socket: {
      open(sock) {
        sock.data = { buf: Buffer.alloc(0) };
      },
      data(sock, chunk) {
        sock.data.buf = Buffer.concat([sock.data.buf, Buffer.from(chunk)]);
        while (sock.data.buf.length >= 2) {
          const len = sock.data.buf.readUInt16BE(0);
          if (sock.data.buf.length < 2 + len) break;
          const msg = Uint8Array.from(sock.data.buf.subarray(2, 2 + len));
          sock.data.buf = sock.data.buf.subarray(2 + len);

          handlePacket(msg, sock.remoteAddress)
            .then((reply) => {
              if (!reply) return;
              const frame = Buffer.allocUnsafe(2 + reply.length);
              frame.writeUInt16BE(reply.length, 0);
              frame.set(reply, 2);
              try {
                sock.write(frame);
              } catch {}
            })
            .catch(() => stats.errors++);
        }
      },
      error(_s, err) {
        if (config.logLevel !== "quiet") log.error("tcp socket error", { err });
      },
    },
  });

  return {
    udpPort: udpSocket.port,
    tcpPort: tcpServer.port,
    stats,
    matcher,
    cache,
    stop() {
      udpSocket.close();
      tcpServer.stop(true);
    },
  };
}
