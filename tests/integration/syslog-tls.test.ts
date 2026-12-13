import { readFile } from "node:fs/promises";
import { expect, it } from "vitest";
import { SyslogSink } from "../../src/notify/syslog.js";
import { hit } from "../helpers.js";
import { backend, describeWith, eventually, linesOf, unique } from "./backend.js";

/**
 * `SyslogSink` over TLS (RFC 5425) into a real syslog-ng.
 *
 * syslog-ng's `syslog()` source reads octet-counted frames and writes each message to a file
 * as it arrived, so a frame length that counted characters instead of bytes, or a newline that
 * split a record, shows up as a mangled line here. The collector's certificate is issued by a
 * CA the script generates; the sink verifies it the way a production deployment does, and a
 * test checks that it refuses one it cannot verify.
 */

const target = backend("HP_IT_SYSLOG_TLS");
const caPath = backend("HP_IT_SYSLOG_CA");
const logFile = backend("HP_IT_SYSLOG_FILE");

describeWith(["HP_IT_SYSLOG_TLS", "HP_IT_SYSLOG_CA", "HP_IT_SYSLOG_FILE"], "SyslogSink over TLS against a real syslog-ng", () => {
  const [host, port] = (target ?? "127.0.0.1:6514").split(":") as [string, string];

  it("delivers verified, octet-counted messages, multi-byte text and all, one record per message", async () => {
    const run = unique("syslog");
    const errors: Error[] = [];
    const ca = await readFile(caPath!);
    const sink = new SyslogSink({ host, port: Number(port), protocol: "tls", format: "json", maxBytes: 4096, tls: { ca, servername: "localhost" }, onError: (e) => errors.push(e) });
    sink.start();
    // The first message is sent once the handshake is done: the sink drops rather than queues.
    await eventually("the TLS connection", () => ((sink as unknown as { tcpReady: boolean }).tcpReady ? true : undefined), 10_000, 50);
    sink.send(hit({ id: `${run}-1`, path: "/.env" }));
    sink.send(hit({ id: `${run}-2`, path: "/zażółć/gęślą/jaźń" }));
    sink.send(hit({ id: `${run}-3`, path: "/line\nbreak" }));
    const mine = await eventually("three messages in syslog-ng's file", async () => {
      const lines = (await linesOf(logFile!)).filter((line) => line.includes(run));
      return lines.length >= 3 ? lines : undefined;
    });
    await sink.close();
    expect(errors).toEqual([]);
    expect(sink.droppedCount).toBe(0);
    const bodies = mine.map((line) => JSON.parse(line.slice(line.indexOf("{"))) as { id: string; path: string });
    expect(bodies.map((b) => b.id)).toEqual([`${run}-1`, `${run}-2`, `${run}-3`]);
    expect(bodies[1]!.path).toBe("/zażółć/gęślą/jaźń");
    // A newline in attacker input never splits a record: JSON escapes it, so it arrives as one
    // line and decodes back to the original.
    expect(mine).toHaveLength(3);
    expect(bodies[2]!.path).toBe("/line\nbreak");
    expect(mine[0]).toMatch(/^<10[0-9]>\w{3} [ \d]\d \d\d:\d\d:\d\d hackerpot hackerpot: \{/);
  });

  it("ships operator messages through the same envelope", async () => {
    const run = unique("syslog-op");
    const sink = new SyslogSink({ host, port: Number(port), protocol: "tls", tls: { ca: await readFile(caPath!), servername: "localhost" } });
    sink.start();
    await eventually("the TLS connection", () => ((sink as unknown as { tcpReady: boolean }).tcpReady ? true : undefined), 10_000, 50);
    sink.sendMessage(`operator ${run} reloaded the policy`);
    await eventually("the operator message", async () => ((await linesOf(logFile!)).some((line) => line.includes(`operator ${run} reloaded the policy`)) ? true : undefined));
    await sink.close();
  });

  it("refuses a collector whose certificate it cannot verify, and drops rather than queues", async () => {
    const errors: Error[] = [];
    // No CA: Node's bundled roots do not know the integration CA.
    const sink = new SyslogSink({ host, port: Number(port), protocol: "tls", tls: { servername: "localhost" }, onError: (e) => errors.push(e) });
    sink.start();
    await eventually("the verification failure", () => (errors.some((e) => /certificate|self.signed|verify/i.test(e.message)) ? true : undefined), 10_000, 50);
    sink.send(hit());
    expect(sink.droppedCount).toBe(1);
    await sink.close();
  });
});
