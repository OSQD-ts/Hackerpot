/**
 * `hackerpot healthcheck`: the container's own probe, with nothing in the image but Node.
 *
 * The image ships no curl and no wget-with-TLS, and should not grow either just to be
 * probed. The command picks the most informative probe the configuration offers: `/ready` on
 * the management API when it is enabled, else `/ready` on the metrics listener, else a TCP
 * connect to the honeypot port. That last one is deliberately not an HTTP request: a request
 * to the honeypot listener is a request to the honeypot, and it would be recorded and scored
 * like any other visitor's, every thirty seconds, for as long as the container runs.
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { HackerpotConfig } from "./config/index.js";

/**
 * `self` marks a probe of this config's own listener over loopback. Over https its certificate
 * is not checked: it names the service, not 127.0.0.1, its CA is often private, and the probe
 * sends nothing and reads only check names, so there is nothing a verification would protect.
 * An explicit `--url` is always verified.
 */
export type ProbeTarget = { kind: "http"; url: string; self?: boolean } | { kind: "tcp"; host: string; port: number };

export interface ProbeResult {
  ok: boolean;
  /** One line for the operator: what was probed and what came back. Never a response body. */
  detail: string;
}

/** A wildcard bind is reached over loopback from inside the same container. */
function reachableHost(host: string): string {
  if (host === "0.0.0.0" || host === "") return "127.0.0.1";
  if (host === "::" || host === "[::]") return "::1";
  return host;
}

function urlHost(host: string): string {
  const reachable = reachableHost(host);
  return net.isIPv6(reachable) ? `[${reachable}]` : reachable;
}

/** The probe a configuration offers, most informative first. */
export function defaultProbeTarget(config: HackerpotConfig): ProbeTarget {
  // A listener that demands a client certificate refuses this probe at the handshake, so it is
  // skipped for the next one rather than reported as down.
  const m = config.management;
  if (m.enabled && m.clientAuth !== "require") {
    return { kind: "http", url: `${m.tlsCert !== "" ? "https" : "http"}://${urlHost(m.host)}:${m.port}/ready`, self: true };
  }
  const metrics = config.metrics;
  if (metrics.enabled && metrics.clientAuth !== "require") {
    // The metrics path wins when it is set to `/ready`; that answer still means "alive".
    return { kind: "http", url: `${metrics.tlsCert !== "" ? "https" : "http"}://${urlHost(metrics.host)}:${metrics.port}/ready`, self: true };
  }
  return { kind: "tcp", host: reachableHost(config.server.host), port: config.server.port };
}

/** Upper bound on the response read. A readiness report is a few hundred bytes. */
const MAX_BODY_BYTES = 16 * 1024;

/** Runs one probe. Never rejects; a failure is `{ ok: false }` with the reason. */
export function probe(target: ProbeTarget, timeoutMs: number): Promise<ProbeResult> {
  return target.kind === "tcp" ? probeTcp(target.host, target.port, timeoutMs) : probeHttp(target.url, timeoutMs, target.self === true);
}

function probeTcp(host: string, port: number, timeoutMs: number): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const where = `tcp ${host}:${port}`;
    const socket = net.connect({ host, port });
    const finish = (result: ProbeResult): void => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs, () => finish({ ok: false, detail: `${where}: no answer within ${timeoutMs} ms` }));
    socket.once("connect", () => finish({ ok: true, detail: `${where}: listening (no readiness endpoint is enabled, so this is liveness only)` }));
    socket.once("error", (error) => finish({ ok: false, detail: `${where}: ${error.message}` }));
  });
}

function probeHttp(url: string, timeoutMs: number, self = false): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      resolve({ ok: false, detail: `${url}: not a URL` });
      return;
    }
    const client = parsed.protocol === "https:" ? https : parsed.protocol === "http:" ? http : undefined;
    if (!client) {
      resolve({ ok: false, detail: `${url}: only http and https are supported` });
      return;
    }
    let settled = false;
    const finish = (result: ProbeResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      request.destroy();
      resolve(result);
    };
    // One deadline for the whole exchange, not only for an idle socket: a server that
    // trickles a byte a second never trips a socket timeout.
    const deadline = setTimeout(() => finish({ ok: false, detail: `${url}: no answer within ${timeoutMs} ms` }), timeoutMs);
    deadline.unref?.();
    const request = client.get(parsed, { headers: { "user-agent": "hackerpot-healthcheck" }, ...(self && client === https ? { rejectUnauthorized: false } : {}) }, (response) => {
      const status = response.statusCode ?? 0;
      let received = 0;
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => {
        received += chunk.length;
        if (received <= MAX_BODY_BYTES) chunks.push(chunk);
      });
      response.on("end", () => {
        const failing = status >= 200 && status < 300 ? [] : failingChecks(Buffer.concat(chunks).toString("utf8"));
        finish({
          ok: status >= 200 && status < 300,
          detail: `${url}: ${status}${failing.length > 0 ? ` (failing: ${failing.join(", ")})` : ""}`,
        });
      });
      response.on("error", (error) => finish({ ok: false, detail: `${url}: ${error.message}` }));
    });
    request.on("error", (error) => finish({ ok: false, detail: `${url}: ${error.message}` }));
  });
}

/** The names of the failing checks in a readiness report, or nothing for any other body. */
function failingChecks(body: string): string[] {
  try {
    const report = JSON.parse(body) as { checks?: unknown };
    if (!Array.isArray(report.checks)) return [];
    return report.checks
      .filter((check): check is { name: string; ok: boolean } => typeof check === "object" && check !== null && typeof check.name === "string" && check.ok === false)
      .slice(0, 16)
      .map((check) => check.name.slice(0, 64));
  } catch {
    return [];
  }
}
