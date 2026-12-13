import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket } from "ws";
import type { HitStore } from "../types.js";
import { extractApiKey } from "./auth.js";
import { hasScope, KeyRing, RouteScopes, type KeyCheck, type ManagementKey, type RouteAccess } from "./keys.js";
import { AuthFailureRecorder, type OperatorLog, type OperatorLogEntry, type OperatorLogQuery } from "../oplog.js";
import { IncidentBroker } from "./broker.js";
import { WebhookDispatcher } from "./webhooks.js";
import { computeActors, computeIoc, computeSessions, computeStats, getIncident, listIncidents } from "./rest.js";
import { IncidentCounters } from "./metrics.js";
import type { EngineCounters } from "./metrics.js";
import { hardenHttpServer } from "../internal/http-hardening.js";
import type { ManagementConfig, ManagementTlsOptions } from "./types.js";
import { clientCertificate, secureContextOptions, serverTlsOptions, validateListenerTls } from "../internal/tls.js";
import type { TrafficAnomaly } from "../audit.js";
import { Readiness, readinessStatus, storeReadinessCheck } from "./readiness.js";
import { collectObservations, resolveIntelExportOptions, type IntelExportOptions, type ResolvedIntelExportOptions } from "../intel/observations.js";
import { buildMispEvent } from "../intel/misp.js";
import { handleTaxii } from "./taxii.js";
import type { Incident } from "./types.js";
import type { SubjectErasureReport, SubjectExportReport } from "../privacy/subjects.js";
import { defaultSensorId, type SensorSummary } from "../sensor.js";
import { VERSION } from "../version.js";

/**
 * Routes that act on personal data rather than read the incident feed, and so need the
 * `admin` scope (see `DEFAULT_ROUTE_SCOPES`). A full-access `api_keys` entry has it; a scoped
 * `[[management.keys]]` entry needs `admin` in its scopes.
 */
export const ADMIN_ROUTES: readonly string[] = ["GET /privacy/subjects/:ip", "DELETE /privacy/subjects/:ip"];

/** What the privacy routes call. `SubjectRequests` fits. */
export interface PrivacyRequestHandler {
  export(address: string, options: { by?: string }): Promise<SubjectExportReport>;
  erase(address: string, options: { by?: string }): Promise<SubjectErasureReport>;
}

export interface ManagementServerOptions extends ManagementConfig {
  /** The same store the honeypot writes hits to — REST queries read from it. */
  store: HitStore;
  /** Optional shared broker; one is created if omitted. Feed it via `publish()`. */
  broker?: IncidentBroker;
  onError?: (error: Error) => void;
  /**
   * Extra numeric gauges to include on `GET /metrics` (Prometheus). Wire live
   * values a store can't provide — e.g. active blocks or open honeypot connections.
   * Names must be `[a-zA-Z_][a-zA-Z0-9_]*`; each is emitted as `hackerpot_<name>`.
   */
  metrics?: () => Record<string, number> | Promise<Record<string, number>>;
  /**
   * Failures and timeouts per detector, for `hackerpot_detector_failures_total`. Pass
   * `() => engine.detectorFailures`. A failure is not an incident, so the store cannot supply it.
   */
  detectorFailures?: () => Map<string, number> | Record<string, number>;
  /**
   * Everything else the engine counts that no incident carries — exemptions and evaluation time.
   * Pass `() => engine.counters()`.
   */
  engineCounters?: () => EngineCounters;
  /**
   * Where refused calls are recorded, and what `GET /oplog` reads (when it has `query`).
   * Refusals are bounded per minute before they reach it. See `src/oplog.ts`.
   */
  operatorLog?: OperatorLog & { query?: (filter: OperatorLogQuery) => OperatorLogEntry[] };
  /**
   * What `GET /ready` reports. Share one with every other listener that answers it (the
   * standalone service adds its listeners and the store). Omitted, the server makes its own
   * with a single `store` check on `store`.
   */
  readiness?: Readiness;
  /**
   * Threat-intel export settings: the sensor name, TLP and thresholds `/misp/event.json` and the
   * TAXII routes use, and whether TAXII is served at all (off by default).
   */
  intelExport?: IntelExportOptions;
  /**
   * Data-subject access and erasure (`GET`/`DELETE /privacy/subjects/:ip`). Without it those
   * routes answer 404. See `SubjectRequests`.
   */
  privacy?: PrivacyRequestHandler;
  /**
   * Turns a stored pseudonym back into the address it stands for, when this process still
   * knows it. With pseudonymisation on, the IOC feed is the one read that needs real
   * addresses (its consumers are firewalls); see `PseudonymizingStore.reveal`.
   */
  revealAddress?: (value: string) => string | undefined;
  /**
   * Applied to every incident before a `[[management.webhooks]]` delivery, so that with
   * `[privacy] scope` including sinks a webhook never sees an address in clear. The live feed
   * and the REST routes are unaffected.
   */
  outgoing?: (incident: Incident) => Incident;
  /**
   * What `GET /sensor` answers. The standalone service passes its full summary (identity, config
   * hash, listeners, stores, reload state). Without one the route still answers, from what this
   * server knows itself: the hostname as the id, the version, the uptime and its own counters,
   * with an empty `configHash` because there is no config file to hash.
   */
  sensor?: () => SensorSummary | Promise<SensorSummary>;
}

/** Why a management request was refused, for `hackerpot_management_refused_total`. */
export type ManagementRefusal = "unauthenticated" | "expired" | "forbidden" | "throttled";

/**
 * Standalone HTTP server for retrieving incidents, bound to its own configurable
 * host/port and protected by API keys — kept entirely separate from the
 * attacker-facing honeypot listener. Exposes REST endpoints, a WebSocket live
 * feed, and drives webhook delivery.
 */
export class ManagementServer {
  readonly broker: IncidentBroker;
  private readonly store: HitStore;
  private keyRing: KeyRing;
  /**
   * Which scope each route needs. Public so a route added beside the built-in ones registers
   * its scope here; anything unregistered needs `admin`.
   */
  readonly routes = new RouteScopes();
  private readonly operatorLog: ManagementServerOptions["operatorLog"];
  private readonly authRecorder: AuthFailureRecorder | undefined;
  /** Refusals by reason. Every reason exists from the first scrape, at zero. */
  private readonly refused: Record<ManagementRefusal, number> = { unauthenticated: 0, expired: 0, forbidden: 0, throttled: 0 };
  private readonly host: string;
  private readonly port: number;
  private readonly wsEnabled: boolean;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly metricsProvider: (() => Record<string, number> | Promise<Record<string, number>>) | undefined;
  private readonly detectorFailures: (() => Map<string, number> | Record<string, number>) | undefined;
  private readonly engineCounters: (() => EngineCounters) | undefined;
  private readonly privacy: PrivacyRequestHandler | undefined;
  private readonly revealAddress: ((value: string) => string | undefined) | undefined;
  private readonly outgoing: ((incident: Incident) => Incident) | undefined;
  private readonly intelExport: ResolvedIntelExportOptions;
  private readonly sensorSummary: (() => SensorSummary | Promise<SensorSummary>) | undefined;
  private readonly startedAt = Date.now();
  private server?: http.Server | https.Server;
  private tls: ManagementTlsOptions | undefined;
  private wss?: WebSocketServer;
  private webhooks?: WebhookDispatcher;
  private readonly webhookConfigs;
  private readonly webhookGlobalMaxPerMinute: number | undefined;
  /** Failed-auth timestamps per peer IP, for rate-limiting API-key brute force. */
  private readonly authFailures = new Map<string, number[]>();
  private static readonly AUTH_WINDOW_MS = 60_000;
  private static readonly AUTH_MAX_FAILURES = 20;
  /** Unread bytes a live-feed viewer may accumulate before incidents are dropped for it. */
  private static readonly WS_MAX_BUFFERED_BYTES = 1024 * 1024;
  /** How long a viewer may stay over that ceiling before it is disconnected. */
  private static readonly WS_STALL_MS = 20_000;
  private streamDroppedTotal = 0;
  /** `/metrics` numbers, counted as incidents are published rather than read from the store. */
  private readonly counters = new IncidentCounters();
  /** Shared with the metrics listener in the standalone service. */
  readonly readiness: Readiness;

  constructor(options: ManagementServerOptions) {
    this.store = options.store;
    // A broker we create reports a misbehaving subscriber on the server's own error
    // channel; a broker passed in keeps whatever channel its owner gave it.
    this.broker = options.broker ?? new IncidentBroker((err) => options.onError?.(err as Error));
    // Subscribed at construction, so incidents published before `listen()` still count.
    this.broker.subscribe((incident) => this.counters.record(incident));
    this.keyRing = new KeyRing(options.apiKeys ?? [], options.keys ?? []);
    this.operatorLog = options.operatorLog;
    this.authRecorder = options.operatorLog ? new AuthFailureRecorder(options.operatorLog) : undefined;
    this.host = options.host ?? "127.0.0.1";
    this.port = options.port ?? 9500;
    this.wsEnabled = options.websocket ?? true;
    this.webhookConfigs = options.webhooks ?? [];
    this.webhookGlobalMaxPerMinute = options.webhookGlobalMaxPerMinute;
    this.onError = options.onError;
    this.metricsProvider = options.metrics;
    this.detectorFailures = options.detectorFailures;
    this.engineCounters = options.engineCounters;
    this.sensorSummary = options.sensor;
    this.privacy = options.privacy;
    this.revealAddress = options.revealAddress;
    this.outgoing = options.outgoing;
    this.intelExport = resolveIntelExportOptions(options.intelExport);
    this.readiness = options.readiness ?? new Readiness().add(storeReadinessCheck(options.store));
    this.tls = options.tls;
    if (this.tls) {
      validateListenerTls("management API tls", this.tls);
      if (this.tls.clientCertAuthOnly && this.tls.clientAuth !== "require") {
        throw new Error('management API tls: clientCertAuthOnly needs clientAuth "require", or a client could arrive with neither a certificate nor a key');
      }
    }
  }

  /** True when the listener serves HTTPS. */
  get secure(): boolean {
    return this.tls !== undefined;
  }

  /**
   * Swaps the certificate, key and CA bundle in place, for a SIGHUP after a rotation.
   *
   * `setSecureContext` applies to new handshakes only: connections already open keep the
   * context they were made with, and the listener is never re-bound, so a rotation drops
   * nothing. The client-certificate policy (`clientAuth`, `clientCertAuthOnly`) is not part
   * of a context and does not change here; that is a restart.
   */
  reloadTls(material: Pick<ManagementTlsOptions, "cert" | "key" | "ca">): void {
    if (!this.tls) throw new Error("the management API is not serving TLS, so there is no certificate to reload");
    const next: ManagementTlsOptions = { ...this.tls, ...material };
    if (this.server instanceof https.Server) this.server.setSecureContext(secureContextOptions(next));
    this.tls = next;
  }

  /**
   * The client certificate's part in admitting a request, where TLS asks for one. `admit()`
   * consults it before the key: a refused certificate is a 401 whatever key comes with it,
   * and under `clientCertAuthOnly` a verified one admits on its own, with every scope.
   *
   * A certificate is checked here even under `require`, where the handshake has already
   * refused a client without one, because `optional` lets a client present a certificate
   * that does not verify and still connect; treating that as "no certificate" would let a
   * forged one fall through to the key check as if nothing had been offered.
   */
  private certificateVerdict(req: http.IncomingMessage): "refused" | "sufficient" | "key-needed" {
    const mode = this.tls?.clientAuth ?? "none";
    if (mode === "none") return "key-needed";
    const certificate = clientCertificate(req);
    if (certificate === "rejected") return "refused";
    if (mode === "require" && certificate !== "verified") return "refused";
    if (this.tls?.clientCertAuthOnly && certificate === "verified") return "sufficient";
    return "key-needed";
  }

  /**
   * Sends a traffic anomaly (see `TrafficAudit`) to every webhook that accepts them. Does
   * nothing before `listen()` or without webhooks. Never throws.
   */
  announce = (anomaly: TrafficAnomaly): void => {
    this.webhooks?.announce(anomaly);
  };

  /**
   * Replaces the accepted keys, for a SIGHUP reload: a revoked key stops working without a
   * restart. Throws, keeping the old keys, if a key has no usable secret or expiry.
   */
  setKeys(apiKeys: readonly string[], keys: readonly ManagementKey[] = []): void {
    this.keyRing = new KeyRing(apiKeys, keys);
  }

  /** Names of configured keys already past their `expires`. They are refused. */
  expiredKeys(now?: number): string[] {
    return this.keyRing.expired(now);
  }

  /** Names of keys expiring within `withinMs`. */
  keysExpiringSoon(withinMs: number, now?: number): string[] {
    return this.keyRing.expiringSoon(withinMs, now);
  }

  /** Requests refused so far, by reason. */
  get refusals(): Readonly<Record<ManagementRefusal, number>> {
    return { ...this.refused };
  }

  /**
   * Sends an operator log entry to every webhook configured here with `oplog = true`. Does
   * nothing before `listen()` or without webhooks. Never throws.
   */
  forwardOperatorEntry = (entry: OperatorLogEntry): void => {
    this.webhooks?.operation(entry);
  };

  /**
   * Authenticates and authorises one request. Answers what to refuse with, or the key. The
   * HTTP and upgrade paths both go through here, so a scope cannot be enforced on one and
   * forgotten on the other.
   */
  private admit(
    req: http.IncomingMessage,
    path: string,
    access: RouteAccess,
  ): { status: 401 | 403 | 429; error: string } | { status: 200; key: string | undefined } {
    if (access === "public") return { status: 200, key: undefined };
    // Rate-limit API-key brute force per peer IP. Keyed on the real socket address
    // (never a client header — this API is private and directly connected), so it
    // can't be evaded or weaponized against a victim via a forged header.
    const peerIp = req.socket.remoteAddress ?? "unknown";
    if (this.tooManyAuthFailures(peerIp)) {
      this.refused.throttled += 1;
      return { status: 429, error: "too many failed authentications" };
    }
    const certificate = this.certificateVerdict(req);
    if (certificate === "refused") {
      this.recordAuthFailure(peerIp);
      this.refused.unauthenticated += 1;
      this.authRecorder?.record({ actor: "anonymous", action: "auth.refused", target: path, peer: peerIp, detail: { reason: "certificate" } });
      return { status: 401, error: "unauthorized" };
    }
    if (certificate === "sufficient") return { status: 200, key: "client-certificate" };
    const check: KeyCheck = this.keyRing.authenticate(extractApiKey(req));
    if (!check.ok) {
      this.recordAuthFailure(peerIp);
      this.refused[check.reason === "expired" ? "expired" : "unauthenticated"] += 1;
      this.authRecorder?.record({
        actor: check.name ?? "anonymous",
        action: "auth.refused",
        target: path,
        peer: peerIp,
        detail: { reason: check.reason },
      });
      return { status: 401, error: check.reason === "expired" ? "this key has expired" : "unauthorized" };
    }
    if (!hasScope(check.key, access)) {
      this.refused.forbidden += 1;
      this.authRecorder?.record({ actor: check.key.name, action: "auth.forbidden", target: path, peer: peerIp, detail: { needs: access } });
      return { status: 403, error: `this key does not have the ${access} scope` };
    }
    return { status: 200, key: check.key.name };
  }

  /** Feed an incident into the live feed + webhooks. Wire the engine's onHit to this. */
  publish = (incident: Parameters<IncidentBroker["publish"]>[0]): void => {
    this.broker.publish(incident);
  };

  async listen(): Promise<void> {
    const handler = (req: http.IncomingMessage, res: http.ServerResponse): void => void this.handleHttp(req, res);
    this.server = this.tls ? https.createServer(serverTlsOptions(this.tls), handler) : http.createServer(handler);
    hardenHttpServer(this.server);

    if (this.wsEnabled) {
      this.wss = new WebSocketServer({ noServer: true });
      this.server.on("upgrade", (req, socket, head) => this.handleUpgrade(req, socket as Duplex, head));
    }

    if (this.webhookConfigs.length > 0) {
      this.webhooks = new WebhookDispatcher({
        webhooks: this.webhookConfigs,
        ...(this.webhookGlobalMaxPerMinute ? { globalMaxPerMinute: this.webhookGlobalMaxPerMinute } : {}),
        onError: (url, err) => this.onError?.(new Error(`webhook ${url}: ${err.message}`)),
      });
      if (this.outgoing) {
        // A broker of its own, fed transformed copies: the live feed and the counters keep the
        // incident as recorded, and only the webhooks see the outgoing form.
        const outgoing = this.outgoing;
        const forWebhooks = new IncidentBroker((err) => this.onError?.(err as Error));
        this.broker.subscribe((incident) => forWebhooks.publish(outgoing(incident)));
        this.webhooks.attach(forWebhooks);
      } else {
        this.webhooks.attach(this.broker);
      }
    }

    // Reject on a failed bind rather than letting the `error` event surface as an
    // uncaughtException past the caller's `await` — same rail as `HoneypotServer.listen`.
    const server = this.server;
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error): void => reject(err);
      server.once("error", onError);
      server.listen(this.port, this.host, () => {
        server.removeListener("error", onError);
        resolve();
      });
    });
  }

  /** This peer's failures inside the current window, pruning what has aged out. */
  private recentAuthFailures(ip: string, now: number): number[] {
    const recorded = this.authFailures.get(ip);
    if (!recorded) return [];
    const recent = recorded.filter((t) => now - t < ManagementServer.AUTH_WINDOW_MS);
    // Write the pruned list back so a peer that stops failing shrinks instead of
    // being re-filtered from its full history on every subsequent request.
    if (recent.length === 0) this.authFailures.delete(ip);
    else if (recent.length !== recorded.length) this.authFailures.set(ip, recent);
    return recent;
  }

  /** True if this peer IP has exceeded the failed-auth budget in the current window. */
  private tooManyAuthFailures(ip: string): boolean {
    return this.recentAuthFailures(ip, Date.now()).length >= ManagementServer.AUTH_MAX_FAILURES;
  }

  /** Record a failed auth for a peer IP (windowed), keeping the map bounded. */
  private recordAuthFailure(ip: string): void {
    const now = Date.now();
    const recent = this.recentAuthFailures(ip, now);
    recent.push(now);
    this.authFailures.set(ip, recent);
    // Bound the map: drop entries whose most recent failure has aged out of the window.
    if (this.authFailures.size > 10_000) {
      for (const [k, ts] of this.authFailures) {
        if (ts.length === 0 || now - ts[ts.length - 1]! >= ManagementServer.AUTH_WINDOW_MS) this.authFailures.delete(k);
      }
    }
  }

  /** Decode a path segment, returning undefined on malformed percent-encoding (→ 404, not 500). */
  private static decodeSegment(segment: string): string | undefined {
    try {
      return decodeURIComponent(segment);
    } catch {
      return undefined;
    }
  }

  /**
   * Parses a request target into a `URL`, returning undefined when it will not parse.
   *
   * The base is the fixed literal `http://management.invalid` rather than the client's
   * `Host` header. Building the base out of that header made an attacker-supplied string
   * part of a URL the constructor has to accept — and `Host: ]` is not a parseable
   * authority, so `new URL()` threw `TypeError: Invalid URL`. On the HTTP path that
   * surfaced as a spurious 500; on the **upgrade** path, which runs inside an event
   * handler with no `try`, it was an uncaughtException that killed the process. One
   * unauthenticated request — the throw happens before the API-key check — took down
   * the management server and, in standalone mode, the honeypot sharing the process.
   *
   * Nothing here routes on the host: every endpoint dispatches on pathname and query
   * alone. So the header is simply not an input to this, and a request target that is
   * itself malformed is now reported rather than thrown.
   */
  private static parseUrl(req: http.IncomingMessage): URL | undefined {
    try {
      return new URL(req.url ?? "/", "http://management.invalid");
    } catch {
      return undefined;
    }
  }

  private sendJson(res: http.ServerResponse, status: number, body: unknown): void {
    // The catch-all in `handleHttp` calls this after a handler has already begun
    // writing (`/metrics` streams its body before it can fail). Setting a status or a
    // header then throws ERR_HTTP_HEADERS_SENT, which replaces the real error with a
    // second one and leaves the socket open until it times out.
    if (res.writableEnded) return;
    if (res.headersSent) {
      res.end();
      return;
    }
    const payload = JSON.stringify(body);
    res.statusCode = status;
    res.setHeader("Content-Type", "application/json");
    res.end(payload);
  }

  private async handleHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      const url = ManagementServer.parseUrl(req);
      if (!url) {
        this.sendJson(res, 400, { error: "bad request target" });
        return;
      }
      const path = url.pathname;
      const method = req.method ?? "GET";

      // Unauthenticated liveness probe.
      if (method === "GET" && path === "/health") {
        this.sendJson(res, 200, { status: "ok" });
        return;
      }

      // Unauthenticated readiness probe, ahead of the auth throttle like `/health`: a
      // kubelet or load balancer holds no key. It reveals check names and pass or fail and
      // nothing else, and every check that reaches the network is cached, so polling it
      // cannot be turned into load on the store.
      if (method === "GET" && path === "/ready") {
        const report = await this.readiness.report();
        res.setHeader("Cache-Control", "no-store");
        this.sendJson(res, readinessStatus(report), report);
        return;
      }

      // 401 is "who are you", 403 is "not with this key": a client told 403 knows its key
      // works and needs a scope, rather than rotating a credential that was never the problem.
      const admitted = this.admit(req, path, this.routes.accessFor(method, path));
      if (admitted.status !== 200) {
        if (admitted.status === 429) res.setHeader("Retry-After", "60");
        if (admitted.status === 401) res.setHeader("WWW-Authenticate", "Bearer");
        this.sendJson(res, admitted.status, { error: admitted.error });
        return;
      }

      if (method === "GET" && path === "/oplog") {
        if (this.operatorLog?.query === undefined) {
          this.sendJson(res, 404, { error: "the operator log is off: set [oplog] path to turn it on" });
          return;
        }
        const filter: OperatorLogQuery = {};
        const since = url.searchParams.get("since");
        if (since) filter.since = since;
        const actor = url.searchParams.get("actor");
        if (actor) filter.actor = actor;
        const action = url.searchParams.get("action");
        if (action) filter.action = action;
        // Only a limit that parses: `Number("abc")` is NaN, which would pass every clamp.
        const limit = Number(url.searchParams.get("limit") ?? "");
        if (Number.isFinite(limit) && limit > 0) filter.limit = limit;
        this.sendJson(res, 200, { entries: this.operatorLog.query(filter) });
        return;
      }

      if (method === "GET" && path === "/incidents") {
        this.sendJson(res, 200, { incidents: await listIncidents(this.store, url.searchParams) });
        return;
      }
      const idMatch = path.match(/^\/incidents\/([^/]+)$/);
      if (method === "GET" && idMatch) {
        const id = ManagementServer.decodeSegment(idMatch[1]!);
        const incident = id !== undefined ? await getIncident(this.store, id) : undefined;
        if (!incident) {
          this.sendJson(res, 404, { error: "not found" });
          return;
        }
        this.sendJson(res, 200, { incident });
        return;
      }
      // Scope: `stats:read`. A summary of this sensor — identity, version, config hash, counters —
      // with nothing captured from attackers in it, so it sits with the other aggregate reads.
      if (method === "GET" && path === "/sensor") {
        this.sendJson(res, 200, { sensor: await this.sensor() });
        return;
      }
      if (method === "GET" && path === "/stats") {
        this.sendJson(res, 200, await computeStats(this.store));
        return;
      }
      if (method === "GET" && path === "/metrics") {
        const body = await this.metricsText();
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
        res.end(body);
        return;
      }
      if (method === "GET" && path === "/ioc") {
        const minScore = Number(url.searchParams.get("min_score") ?? 0) || 0;
        this.sendJson(res, 200, { indicators: this.revealIoc(await computeIoc(this.store, minScore), false) });
        return;
      }
      if (method === "GET" && path === "/ioc.txt") {
        // Plain newline-separated IPs for direct firewall / ipset consumption.
        const minScore = Number(url.searchParams.get("min_score") ?? 0) || 0;
        const ips = this.revealIoc(await computeIoc(this.store, minScore), true).map((e) => e.ip);
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.end(ips.length ? ips.join("\n") + "\n" : "");
        return;
      }
      if (method === "GET" && path === "/sessions") {
        this.sendJson(res, 200, { sessions: await computeSessions(this.store) });
        return;
      }
      const sessionMatch = path.match(/^\/sessions\/([^/]+)$/);
      if (method === "GET" && sessionMatch) {
        const sip = ManagementServer.decodeSegment(sessionMatch[1]!);
        const sessions = sip !== undefined ? await computeSessions(this.store, sip) : [];
        if (sessions.length === 0) {
          this.sendJson(res, 404, { error: "no session for that IP" });
          return;
        }
        this.sendJson(res, 200, { session: sessions[0] });
        return;
      }
      if (method === "GET" && path === "/actors") {
        this.sendJson(res, 200, { actors: await computeActors(this.store) });
        return;
      }
      const actorMatch = path.match(/^\/actors\/([^/]+)$/);
      if (method === "GET" && actorMatch) {
        const fp = ManagementServer.decodeSegment(actorMatch[1]!);
        const actors = fp !== undefined ? await computeActors(this.store, fp) : [];
        if (actors.length === 0) {
          this.sendJson(res, 404, { error: "no actor with that fingerprint" });
          return;
        }
        this.sendJson(res, 200, { actor: actors[0] });
        return;
      }

      // Threat-intel exports, at INTEL_EXPORT_SCOPE ("ioc:read") in the route table.
      if (method === "GET" && path === "/misp/event.json") {
        const raw = url.searchParams.get("min_score");
        const minScore = raw !== null && Number.isFinite(Number(raw)) ? Number(raw) : this.intelExport.minScore;
        this.sendJson(res, 200, buildMispEvent(collectObservations(await this.store.list(), { minScore }), this.intelExport));
        return;
      }
      if (this.intelExport.taxii && (path === "/taxii2" || path.startsWith("/taxii2/"))) {
        const answer = await handleTaxii({ method, path, search: url.searchParams, accept: req.headers.accept }, this.store, this.intelExport);
        if (answer) {
          res.statusCode = answer.status;
          for (const [name, value] of Object.entries(answer.headers)) res.setHeader(name, value);
          res.end(JSON.stringify(answer.body));
          return;
        }
      }

      // Admin only (ADMIN_ROUTES, and the route table).
      const subjectMatch = path.match(/^\/privacy\/subjects\/([^/]+)$/);
      if (subjectMatch && (method === "GET" || method === "DELETE")) {
        const address = ManagementServer.decodeSegment(subjectMatch[1]!);
        if (!this.privacy || address === undefined) {
          this.sendJson(res, 404, { error: "not found" });
          return;
        }
        if (net.isIP(address.replace(/^::ffff:/i, "")) === 0) {
          this.sendJson(res, 400, { error: "not an IP address" });
          return;
        }
        // Who asked is the key that was admitted; `?by=` adds the requester it was made for
        // (a ticket, a DPO), never replacing the key's name.
        const actor = admitted.key ?? "management-api";
        const onBehalf = (url.searchParams.get("by") ?? "").slice(0, 128);
        const by = onBehalf ? `${actor} (for ${onBehalf})` : actor;
        if (method === "GET") this.sendJson(res, 200, await this.privacy.export(address, { by }));
        else {
          const report = await this.privacy.erase(address, { by });
          this.sendJson(res, report.errors.length > 0 ? 207 : 200, report);
        }
        return;
      }

      this.sendJson(res, 404, { error: "not found" });
    } catch (err) {
      this.onError?.(err as Error);
      this.sendJson(res, 500, { error: "internal error" });
    }
  }

  /**
   * The IOC entries with pseudonyms turned back into addresses where this process knows them.
   * For the plain-text feed an entry that stays a pseudonym is dropped, because a firewall
   * reading one address per line cannot use a token; the JSON feed keeps it, as a token.
   */
  private revealIoc<T extends { ip: string }>(entries: T[], addressesOnly: boolean): T[] {
    const reveal = this.revealAddress;
    if (!reveal) return entries;
    const out: T[] = [];
    for (const entry of entries) {
      const ip = reveal(entry.ip);
      if (ip !== undefined) out.push(ip === entry.ip ? entry : { ...entry, ip });
      else if (!addressesOnly) out.push(entry);
    }
    return out;
  }

  private handleUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): void {
    const url = ManagementServer.parseUrl(req);
    if (!url || url.pathname !== "/stream" || !this.wss) {
      socket.destroy();
      return;
    }
    // The upgrade path authenticates with the same keys as REST, so it must feed the
    // same failed-auth budget. Rate-limiting only the REST handler left this route as an
    // unmetered API-key brute-force oracle: an attacker who could reach the management
    // port simply guessed over `GET /stream?api_key=…` forever, and the 20-failures-per
    // -minute ceiling on /incidents never saw a single one of those attempts.
    const admitted = this.admit(req, url.pathname, this.routes.accessFor("GET", url.pathname));
    if (admitted.status !== 200) {
      const line = admitted.status === 429 ? "429 Too Many Requests\r\nRetry-After: 60" : admitted.status === 403 ? "403 Forbidden" : "401 Unauthorized";
      socket.write(`HTTP/1.1 ${line}\r\n\r\n`);
      socket.destroy();
      return;
    }
    this.wss.handleUpgrade(req, socket, head, (ws) => this.onWsConnection(ws));
  }

  /** Live-feed incidents dropped because a viewer was not reading fast enough. */
  get streamDropped(): number {
    return this.streamDroppedTotal;
  }

  private onWsConnection(ws: WebSocket): void {
    ws.send(JSON.stringify({ type: "connected", ts: new Date().toISOString() }));
    // `ws.send` never refuses. A viewer that stops reading (a frozen tab, a closed laptop,
    // a deliberately stalled client holding an API key) made every send queue in this
    // process: during a flood, one serialized incident per request, per stalled viewer,
    // with no bound. So past a buffer ceiling incidents are dropped for that viewer, it
    // is told how many it missed once it catches up, and a viewer stuck over the ceiling
    // for WS_STALL_MS is disconnected.
    let dropped = 0;
    let stalledSince: number | undefined;
    const unsubscribe = this.broker.subscribe((incident) => {
      if (ws.readyState !== ws.OPEN) return;
      if (ws.bufferedAmount > ManagementServer.WS_MAX_BUFFERED_BYTES) {
        dropped += 1;
        this.streamDroppedTotal += 1;
        const now = Date.now();
        stalledSince ??= now;
        if (now - stalledSince >= ManagementServer.WS_STALL_MS) ws.terminate();
        return;
      }
      stalledSince = undefined;
      if (dropped > 0) {
        ws.send(JSON.stringify({ type: "lagged", dropped }));
        dropped = 0;
      }
      ws.send(JSON.stringify({ type: "incident", incident }));
    });
    ws.on("close", unsubscribe);
    ws.on("error", unsubscribe);
  }

  /** What `GET /sensor` answers: the provider's summary, or this server's own view without one. */
  async sensor(): Promise<SensorSummary> {
    if (this.sensorSummary) return this.sensorSummary();
    const totals = this.counters.totals;
    const address = this.server?.address();
    const bound = address !== null && address !== undefined && typeof address === "object" ? `${address.address}:${address.port}` : `${this.host}:${this.port}`;
    return {
      id: defaultSensorId(),
      tags: [],
      version: VERSION,
      node: process.version,
      startedAt: new Date(this.startedAt).toISOString(),
      uptimeSeconds: Math.max(0, Math.floor((Date.now() - this.startedAt) / 1000)),
      configHash: "",
      listeners: [{ name: "management", address: bound, protocol: "http" }],
      protocols: ["http"],
      stores: [],
      counters: { hits: totals.incidents, downgrades: totals.downgrades, drops: this.streamDroppedTotal },
    };
  }

  /**
   * The Prometheus exposition `GET /metrics` serves: counted as incidents are published, so it
   * never reads the store and its counters only rise. Public so an in-process dashboard shows
   * the same numbers the scrape does.
   */
  async metricsText(): Promise<string> {
    const extra = this.metricsProvider ? await this.metricsProvider() : undefined;
    const text = this.counters.render(extra, { stream_dropped_total: this.streamDroppedTotal }, this.detectorFailures?.(), this.engineCounters?.());
    // Labelled by reason, which the counter renderer above does not do. The reasons are a
    // fixed set of our own words, so nothing here needs escaping.
    const refused = [
      "# HELP hackerpot_management_refused_total Management API requests refused, by reason.",
      "# TYPE hackerpot_management_refused_total counter",
      ...Object.entries(this.refused).map(([reason, count]) => `hackerpot_management_refused_total{reason="${reason}"} ${count}`),
    ].join("\n");
    return `${text.endsWith("\n") ? text : `${text}\n`}${refused}\n`;
  }

  address(): ReturnType<http.Server["address"]> {
    return this.server?.address() ?? null;
  }

  async close(): Promise<void> {
    this.authRecorder?.flush();
    // A probe answered while the listener closes must already say "do not route here".
    this.readiness.shutdown();
    this.webhooks?.detach();
    for (const client of this.wss?.clients ?? []) client.terminate();
    this.wss?.close();
    await new Promise<void>((resolve, reject) => {
      if (!this.server) return resolve();
      this.server.close((err) => (err ? reject(err) : resolve()));
      // `close()` waits for live connections; a peer mid-request (a half-sent header
      // line) holds one until `requestTimeout` fires, stalling shutdown by up to 30s.
      // See `HoneypotServer.close` — same reasoning, same fix.
      this.server.closeAllConnections();
    });
  }
}
