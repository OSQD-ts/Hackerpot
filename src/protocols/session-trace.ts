import type net from "node:net";
import { SpanKind, type Tracer } from "../notify/trace.js";

/**
 * One span per protocol session, from connect to close, when tracing is on.
 *
 * Sessions are where the protocol listeners spend their time (an attacker in the fake shell
 * stays up to `maxSessionMs`), and nothing else shows how long they last or how much they
 * moved. The span carries the protocol, the peer and the byte counts; it never carries a
 * command, a credential or anything else the peer typed. Kept at the tracer's ratio.
 */
export function traceSession(tracer: Tracer | undefined, protocol: string, ip: string, connection: { once(event: "close", listener: () => void): unknown }, socket?: net.Socket): void {
  if (tracer === undefined) return;
  const startMs = tracer.now();
  connection.once("close", () => {
    tracer.record("hackerpot.session", SpanKind.SERVER, startMs, tracer.now(), {
      "network.protocol.name": protocol,
      "client.address": ip,
      ...(socket !== undefined ? { "network.io.received": socket.bytesRead, "network.io.sent": socket.bytesWritten } : {}),
    });
  });
}
