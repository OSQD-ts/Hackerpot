import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { parseConfigText } from "../src/config/index.js";
import { KafkaSink, SplunkHecSink } from "../src/index.js";
import type { KafkaProducerLike } from "../src/index.js";
import { KAFKA_OPLOG_KEY } from "../src/notify/kafka.js";
import { chainEntry, formatOperatorEntry, GENESIS_HASH, hashOperatorEntry, type OperatorLogEntry } from "../src/oplog.js";

/**
 * `[oplog] ship`: operator log entries reaching the SIEM sinks whole, with their hash and link,
 * so a collector can check the chain's continuity without the file.
 */

const first = chainEntry({ actor: "ops", action: "config.reload", target: "hackerpot.toml" }, GENESIS_HASH, 1, "2026-12-13T10:00:00.000Z");
const second = chainEntry({ actor: "jwt:alice", action: "policy.replace" }, first.hash, 2, "2026-12-13T10:01:00.000Z");

/** What a SIEM would do with what it received: recompute each hash and follow each link. */
function continuous(entries: Array<OperatorLogEntry & { kind?: string }>): boolean {
  let prev: string | undefined;
  for (const { kind: _kind, ...entry } of entries) {
    if (hashOperatorEntry(entry) !== entry.hash) return false;
    if (prev !== undefined && entry.prev !== prev) return false;
    prev = entry.hash;
  }
  return true;
}

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe("shipping operator log entries", () => {
  it("sends them to Splunk HEC as their own sourcetype, verifiable as received", async () => {
    const bodies: string[] = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        bodies.push(Buffer.concat(chunks).toString("utf8"));
        res.end('{"text":"Success","code":0}');
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const sink = new SplunkHecSink({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token: "t", index: "hp-{tenant}", batchSize: 2, flushMs: 10 });
    sink.sendOperatorEntry(first);
    sink.sendOperatorEntry(second);
    await until(() => bodies.length === 1);
    const events = bodies[0]!.split("\n").map((line) => JSON.parse(line) as { sourcetype: string; index?: string; event: OperatorLogEntry & { kind: string } });
    expect(events.map((e) => e.sourcetype)).toEqual(["hackerpot:oplog", "hackerpot:oplog"]);
    // A tenant index pattern leaves an operator action to the token's default index.
    expect(events[0]!.index).toBeUndefined();
    expect(events[1]!.event).toMatchObject({ kind: "oplog", seq: 2, prev: first.hash, hash: second.hash });
    expect(continuous(events.map((e) => e.event))).toBe(true);
    await sink.close();
  });

  it("sends them to Kafka on one key, so they stay in chain order", async () => {
    const sent: Array<{ key?: string; value: string }> = [];
    const producer: KafkaProducerLike = {
      connect: async () => undefined,
      send: async (record) => void sent.push(...record.messages),
      disconnect: async () => undefined,
    };
    const sink = new KafkaSink({ brokers: ["k:9092"], topic: "incidents", producer, batchSize: 2, flushMs: 10 });
    await sink.start();
    sink.sendOperatorEntry(first);
    sink.sendOperatorEntry(second);
    await until(() => sent.length === 2);
    expect(sent.map((m) => m.key)).toEqual([KAFKA_OPLOG_KEY, KAFKA_OPLOG_KEY]);
    expect(continuous(sent.map((m) => JSON.parse(m.value) as OperatorLogEntry))).toBe(true);
    await sink.close();
  });

  it("puts the link in the syslog text and CEF lines too", () => {
    expect(formatOperatorEntry(second, "text", "1.0.0")).toContain(`prev=${first.hash}`);
    expect(formatOperatorEntry(second, "cef", "1.0.0")).toContain(`cs3Label=prev cs3=${first.hash}`);
    expect(JSON.parse(formatOperatorEntry(second, "json", "1.0.0"))).toMatchObject({ prev: first.hash });
  });

  it("reads [oplog] ship and [oplog.anchor], and refuses them without a log", () => {
    const config = parseConfigText(
      `[oplog]\npath = "/tmp/oplog.jsonl"\nship = true\n[oplog.anchor]\ntsa_url = "http://tsa.example.test/"\nca_file = "/etc/tsa-ca.pem"\ninterval = "30m"\n`,
      "test.toml",
    );
    expect(config.oplog).toMatchObject({ ship: true, anchor: { enabled: true, intervalSeconds: 1800, timeoutMs: 10_000 } });
    expect(() => parseConfigText(`[oplog]\nship = true\n`, "test.toml")).toThrow(/operator log is off/);
    expect(() => parseConfigText(`[oplog]\npath = "/tmp/o.jsonl"\n[oplog.anchor]\ntsa_url = "http://tsa.example.test/"\n`, "test.toml")).toThrow(/ca_file/);
    expect(() => parseConfigText(`[oplog]\npath = "/tmp/o.jsonl"\n[oplog.anchor]\ntsa_url = "http://tsa.example.test/"\nca_file = "x"\ninterval = 5\n`, "test.toml")).toThrow(/at least 60/);
    expect(() => parseConfigText(`[oplog]\npath = "/tmp/o.jsonl"\n[oplog.anchor]\ntsa_url = "ftp://x"\nca_file = "x"\n`, "test.toml")).toThrow(/http/);
    expect(() => parseConfigText(`[oplog]\npath = "/tmp/o.jsonl"\nshp = true\n`, "test.toml")).toThrow(/unknown key/);
  });
});
