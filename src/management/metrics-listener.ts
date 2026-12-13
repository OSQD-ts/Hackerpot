import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { IpAllowlist } from "../allowlist.js";
import type { IncidentBroker } from "./broker.js";
import { type EngineCounters, IncidentCounters, renderReadinessMetrics } from "./metrics.js";
import type { ListenerTlsOptions } from "./types.js";
import { clientCertificate, secureContextOptions, serverTlsOptions, validateListenerTls } from "../internal/tls.js";
import { Readiness, readinessStatus } from "./readiness.js";

export interface MetricsListenerOptions {
  /** Default 127.0.0.1. */
  host?: string;
  /** Default 9502. */
  port?: number;
  /** The one path served. Default `/metrics`. */
  path?: string;
  /** Addresses or ranges allowed to scrape. Empty or absent allows any peer that reaches the bind. */
  allowedClients?: readonly string[];
  /** The fan-out every incident is published on. The counters subscribe at construction. */
  broker: IncidentBroker;
  /** Live gauges the incidents cannot supply: active blocks, tracked addresses. */
  gauges?: () => Record<string, number> | Promise<Record<string, number>>;
  /** What the engine counts that no incident carries. Pass `() => engine.counters()`. */
  engineCounters?: () => EngineCounters;
  /**
   * What `/ready` reports. Share the service's one, so this listener and the management API
   * agree. Omitted, only the shutdown latch is reported.
   */
  readiness?: Readiness;
  onError?: (error: Error) => void;
  /**
   * Serve HTTPS instead of plain HTTP. With `clientAuth: "require"` a scraper needs a
   * certificate that verifies against `ca` — the only credential this listener has, since it
   * takes no API key. Unset: plain HTTP, as before.
   */
  tls?: ListenerTlsOptions;
}

/**
 * Serves `/metrics` and nothing else.
 *
 * Scraping used to mean enabling `[management]`: a REST API over every captured request, a
 * WebSocket feed and an API key the scraper had to hold. A Prometheus server needs none of
 * that, and a listener that can only ever answer with counters has nothing to leak, so it can
 * sit on a network the management API never should. Counted from published incidents, as the
 * management server's own `/metrics` is, so it never reads the store.
 *
 * It also answers the two probes, `/health` (alive) and `/ready` (route traffic here), for a
 * deployment that runs without the management API. They belong here rather than on a port of
 * their own: like the counters, they carry nothing captured, so they can share the network
 * this listener already sits on, and an exporter answering its own probes on its metrics port
 * is the shape operators already expect. The configured metrics path wins if it is set to one
 * of them, so no existing scrape target changes meaning.
 */
export class MetricsListener {
  private readonly counters = new IncidentCounters();
  private readonly host: string;
  private readonly port: number;
  private readonly path: string;
  private readonly allowed: IpAllowlist | undefined;
  private server: http.Server | https.Server | undefined;
  private tls: ListenerTlsOptions | undefined;
  readonly readiness: Readiness;

  constructor(private readonly options: MetricsListenerOptions) {
    this.host = options.host ?? "127.0.0.1";
    this.port = options.port ?? 9502;
    this.path = options.path ?? "/metrics";
    this.allowed = options.allowedClients && options.allowedClients.length > 0 ? new IpAllowlist([...options.allowedClients]) : undefined;
    options.broker.subscribe((incident) => this.counters.record(incident));
    this.readiness = options.readiness ?? new Readiness();
    this.tls = options.tls;
    if (this.tls) validateListenerTls("metrics listener tls", this.tls);
  }

  /** True when the listener serves HTTPS. */
  get secure(): boolean {
    return this.tls !== undefined;
  }

  /** Swaps the certificate, key and CA bundle for new handshakes, without re-binding. See `ManagementServer.reloadTls`. */
  reloadTls(material: Pick<ListenerTlsOptions, "cert" | "key" | "ca">): void {
    if (!this.tls) throw new Error("the metrics listener is not serving TLS, so there is no certificate to reload");
    const next: ListenerTlsOptions = { ...this.tls, ...material };
    if (this.server instanceof https.Server) this.server.setSecureContext(secureContextOptions(next));
    this.tls = next;
  }

  /** The exposition text this listener serves. */
  async text(): Promise<string> {
    const gauges = this.options.gauges ? await this.options.gauges() : undefined;
    const engine = this.options.engineCounters?.();
    // Readiness as gauges too, so "not ready" can be alerted on from the scrape and not only
    // seen by whatever polls `/ready`.
    return `${this.counters.render(gauges, undefined, engine?.detectorFailures, engine)}${renderReadinessMetrics(await this.readiness.report())}`;
  }

  async listen(): Promise<void> {
    const handler = (request: http.IncomingMessage, response: http.ServerResponse): void => {
      void this.handle(request, response).catch((error: unknown) => {
        this.options.onError?.(error instanceof Error ? error : new Error(String(error)));
        if (!response.headersSent) response.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("Internal Server Error");
      });
    };
    const server = this.tls ? https.createServer(serverTlsOptions(this.tls), handler) : http.createServer(handler);
    // A scrape is one small request; nothing legitimate holds a connection open for long.
    server.requestTimeout = 10_000;
    server.headersTimeout = 10_000;
    server.keepAliveTimeout = 5_000;
    this.server = server;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.port, this.host, () => {
        server.off("error", reject);
        resolve();
      });
    });
  }

  private async handle(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    const peer = request.socket.remoteAddress ?? "";
    if (this.allowed !== undefined && !this.allowed.allows(peer)) {
      // Closed without an answer: a refused peer learns nothing about what is listening here.
      request.socket.destroy();
      return;
    }
    // `optional` lets a scraper connect with a certificate that does not verify; it is
    // refused the same way as a peer outside allowed_clients.
    const mode = this.tls?.clientAuth ?? "none";
    if (mode !== "none") {
      const certificate = clientCertificate(request);
      if (certificate === "rejected" || (mode === "require" && certificate !== "verified")) {
        request.socket.destroy();
        return;
      }
    }
    const path = (request.url ?? "/").split("?")[0];
    if (path !== this.path && (path === "/health" || path === "/ready") && (request.method === "GET" || request.method === "HEAD")) {
      let status = 200;
      let body: unknown = { status: "ok" };
      if (path === "/ready") {
        const report = await this.readiness.report();
        status = readinessStatus(report);
        body = report;
      }
      response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(request.method === "HEAD" ? undefined : JSON.stringify(body));
      return;
    }
    if (path !== this.path) {
      response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      response.end("Not Found");
      return;
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      response.writeHead(405, { Allow: "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" });
      response.end("Method Not Allowed");
      return;
    }
    const body = await this.text();
    response.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8", "Cache-Control": "no-store" });
    response.end(request.method === "HEAD" ? undefined : body);
  }

  address(): AddressInfo | string | null {
    return this.server?.address() ?? null;
  }

  async close(): Promise<void> {
    const server = this.server;
    if (!server) return;
    this.readiness.shutdown();
    this.server = undefined;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeAllConnections?.();
  }
}
