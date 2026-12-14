import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket } from "ws";
import type { HitStore } from "../types.js";
import { extractApiKey } from "./auth.js";
import { hasScope, KeyRing, RouteScopes, unversionedPath, type AuthenticatedKey, type KeyCheck, type ManagementKey, type ManagementScope, type RouteAccess, type RouteTenancy } from "./keys.js";
import { looksLikeJwt, ManagementJwtVerifier } from "./jwt.js";
import { ManagementRateLimiter } from "./rate-limit.js";
import { AuthFailureRecorder, type OperatorLog, type OperatorLogEntry, type OperatorLogQuery } from "../oplog.js";
import { IncidentBroker } from "./broker.js";
import { WebhookDispatcher } from "./webhooks.js";
import { computeActors, computeIoc, computeSessions, computeStats, getIncident, listIncidents } from "./rest.js";
import { IncidentCounters, renderKeyExpiry, renderReadinessMetrics } from "./metrics.js";
import type { EngineCounters } from "./metrics.js";
import type { ServiceLevelCounters } from "./service-levels.js";
import { SpanKind, type Tracer } from "../notify/trace.js";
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
import { effectiveTenants, inTenantScope, MAX_COUNTED_TENANTS, parseTenantParam, tenantView } from "../tenancy.js";
import { mergeExpositions } from "../dashboard/merged.js";
import { readBody } from "../internal/http.js";
import { caseSubject, caseTenant, incidentSubject, TriageError, TriageService, type TriageSubject } from "../triage/service.js";
import { isTriageStatus, TRIAGE_LIMITS, type TriageQuery } from "../triage/types.js";
import type { PolicyChanges } from "../policy/changes.js";
import { handlePolicyRoute } from "./policy-routes.js";
import { EvidenceRoute, type EvidenceProvider } from "./evidence-route.js";
import { handleHoneytokenRoute } from "./honeytokens.js";
import { handleCaseRoute } from "./case-routes.js";
import type { CaseService } from "../triage/case-service.js";
import type { CaseFile } from "../triage/cases.js";
import { TicketSyncError, type CaseTicketSync } from "../triage/ticket-sync.js";
import { handleBlockPushRoute } from "../blockpush/routes.js";
import { handlePlaybookRoute } from "../playbooks/routes.js";
import type { PlaybookService } from "../playbooks/service.js";
import { handleChangeRoute, type EffectiveConfigView } from "./change-routes.js";
import type { ChangeControl } from "../change-control/index.js";
import type { AccessGrant, AccessGrants } from "../change-control/access.js";
import { handleKitRoute } from "../kits/routes.js";
import type { DeceptionKits } from "../kits/service.js";
import { handleHoldRoute } from "../holds/routes.js";
import type { HoldService } from "../holds/index.js";
import type { BlockPushService } from "../blockpush/service.js";
import type { EdlConnector } from "../blockpush/edl.js";
import type { HoneytokenAdmin } from "../honeytokens/admin.js";
import { buildOpenApiDocument } from "./openapi.js";

/**
 * Routes that act on personal data rather than read the incident feed, and so need the
 * `admin` scope (see `DEFAULT_ROUTE_SCOPES`). A full-access `api_keys` entry has it; a scoped
 * `[[management.keys]]` entry needs `admin` in its scopes.
 */
export const ADMIN_ROUTES: readonly string[] = ["GET /privacy/subjects/:ip", "DELETE /privacy/subjects/:ip"];

/**
 * What the privacy routes call. `SubjectRequests` fits. `tenants` is set for a tenant-bound key:
 * the export then holds only those tenants' records, and the erasure must refuse (throwing
 * `SubjectScopeError`) an address that also has records outside them.
 */
export interface PrivacyRequestHandler {
  export(address: string, options: { by?: string; tenants?: readonly string[] }): Promise<SubjectExportReport>;
  erase(address: string, options: { by?: string; tenants?: readonly string[] }): Promise<SubjectErasureReport>;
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
   * Where request durations by status class and `[[management.webhooks]]` deliveries are
   * counted, for the service-level indicators. Rendered by whoever renders the operational
   * counters (`EngineCounters.operational.serviceLevels`); the standalone service shares one
   * with its top-level webhooks and paging sinks.
   * @experimental
   */
  serviceLevels?: ServiceLevelCounters;
  /**
   * What `GET /sensor` answers. The standalone service passes its full summary (identity, config
   * hash, listeners, stores, reload state). Without one the route still answers, from what this
   * server knows itself: the hostname as the id, the version, the uptime and its own counters,
   * with an empty `configHash` because there is no config file to hash.
   */
  sensor?: () => SensorSummary | Promise<SensorSummary>;
  /**
   * Incident triage: the `/triage`, `/incidents/:id/triage`, `/cases/:id/triage`, comment and
   * `/suppressions` routes, and the triage series on `/metrics`. Without it those routes
   * answer 404. See `TriageService`.
   */
  triage?: TriageService;
  /**
   * Explicit cases: the `/cases`, `/cases/bulk`, `/cases/breaches` and `/cases/c_…` routes, and
   * the case series on `/metrics`. Without it those routes answer 404. See `CaseService`.
   * @experimental
   */
  cases?: CaseService;
  /**
   * Two-way ticket sync: the inbound webhooks (`POST /cases/sync/jira`, `/cases/sync/servicenow`),
   * `/cases/sync`, `/cases/:id/tickets`, and its series on `/metrics`. See `CaseTicketSync`.
   * @experimental
   */
  caseSync?: CaseTicketSync;
  /**
   * Controlled policy changes: what `/policy/versions`, `/policy/diff`, `/policy/proposals`
   * and `/policy/rollback/:id` read and write. Without it those routes answer 404. See
   * `PolicyChanges`.
   */
  policyChanges?: PolicyChanges;
  /**
   * Records a span per request for OTLP traces. A request the server authenticated continues
   * its caller's `traceparent`; any other starts a new trace and keeps the incoming one only as
   * an attribute. The probes (`/health`, `/ready`) are not traced.
   */
  tracer?: Tracer;
  /**
   * The honeytoken registry behind `/honeytokens`, with the config's generation defaults and the
   * operator log writes are recorded in. Without it those routes answer 404.
   */
  honeytokens?: HoneytokenAdmin;
  /**
   * Block push: what `/blockpush` and its routes read and change, and the EDL feed
   * `/blockpush/edl.txt` serves. Without it those routes answer 404. See `BlockPushService`.
   */
  blockPush?: { service: BlockPushService; edl?: EdlConnector | undefined };
  /** Response playbooks: what `/playbooks` and its routes read and decide. Without it those routes answer 404. */
  playbooks?: PlaybookService;
  /**
   * The auditor evidence bundle behind `GET /compliance/evidence`. Without it the route answers
   * 404. See src/compliance-bundle.ts.
   * @experimental
   */
  evidence?: EvidenceProvider;
  /**
   * Change control: what `/changes` reads and decides. Without it those routes answer 404.
   * @experimental
   */
  changeControl?: ChangeControl;
  /**
   * Time-limited elevation: what `/access/grants` reads and decides, and what `admit` consults
   * when an identity lacks a route's scope. Without it no identity is ever elevated.
   * @experimental
   */
  accessGrants?: AccessGrants;
  /**
   * What `GET /config/effective` answers: the running configuration with every credential
   * redacted. Without it that route answers 404.
   * @experimental
   */
  effectiveConfig?: () => EffectiveConfigView | Promise<EffectiveConfigView>;
  /**
   * Deception kits: what `/kits` and its routes read and change. Without them those routes
   * answer 404. See `DeceptionKits`.
   * @experimental
   */
  kits?: DeceptionKits;
  /** Legal holds behind `/holds`. Without them those routes answer 404. @experimental */
  holds?: HoldService;
  /** More `/metrics` lines from a part built outside the server: the archive tier. @experimental */
  extraMetrics?: () => string;
}

/** The one route that takes a key as an HTTP Basic password: firewalls polling the EDL feed send nothing else. */
const EDL_FEED_PATH = "/blockpush/edl.txt";

/** Why a management request was refused, for `hackerpot_management_refused_total`. */
export type ManagementRefusal = "unauthenticated" | "expired" | "forbidden" | "throttled" | "rate_limited";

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
  /** Bearer tokens from the identity provider, when `jwt` is configured. */
  private readonly jwt: ManagementJwtVerifier | undefined;
  /** Per-identity and per-tenant request budgets. */
  private readonly rateLimiter: ManagementRateLimiter;
  /**
   * Which scope each route needs. Public so a route added beside the built-in ones registers
   * its scope here; anything unregistered needs `admin`.
   */
  readonly routes = new RouteScopes();
  private readonly operatorLog: ManagementServerOptions["operatorLog"];
  private readonly authRecorder: AuthFailureRecorder | undefined;
  /** Refusals by reason. Every reason exists from the first scrape, at zero. */
  private readonly refused: Record<ManagementRefusal, number> = { unauthenticated: 0, expired: 0, forbidden: 0, throttled: 0, rate_limited: 0 };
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
  private readonly serviceLevels: ServiceLevelCounters | undefined;
  private readonly intelExport: ResolvedIntelExportOptions;
  private readonly sensorSummary: (() => SensorSummary | Promise<SensorSummary>) | undefined;
  private readonly triage: TriageService | undefined;
  private readonly cases: CaseService | undefined;
  private readonly caseSync: CaseTicketSync | undefined;
  private policyChanges: PolicyChanges | undefined;
  private readonly honeytokens: HoneytokenAdmin | undefined;
  private blockPush: BlockPushService | undefined;
  private kits: DeceptionKits | undefined;
  private edl: EdlConnector | undefined;
  private playbooks: PlaybookService | undefined;
  private evidence: EvidenceRoute;
  private changeControl: ChangeControl | undefined;
  private accessGrants: AccessGrants | undefined;
  private effectiveConfig: (() => EffectiveConfigView | Promise<EffectiveConfigView>) | undefined;
  private holds: HoldService | undefined;
  private extraMetrics: (() => string) | undefined;
  private readonly startedAt = Date.now();
  private readonly tracer: Tracer | undefined;
  /** Requests admitted with a key or certificate, so their span may continue the caller's trace. */
  private readonly admittedKeys = new WeakMap<http.IncomingMessage, string>();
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
  /** `GET /openapi.json`, serialised on first request. Depends on nothing per server. */
  private static openApiText: string | undefined;
  /** `/metrics` numbers, counted as incidents are published rather than read from the store. */
  private readonly counters = new IncidentCounters();
  /**
   * The same numbers per tenant, for a tenant-bound key's `/metrics`: a tenant's scrape must not
   * carry counts that include another tenant's incidents. Bounded by `MAX_COUNTED_TENANTS`.
   */
  private readonly tenantCounters = new Map<string, IncidentCounters>();
  /** Shared with the metrics listener in the standalone service. */
  readonly readiness: Readiness;

  constructor(options: ManagementServerOptions) {
    this.store = options.store;
    // A broker we create reports a misbehaving subscriber on the server's own error
    // channel; a broker passed in keeps whatever channel its owner gave it.
    this.broker = options.broker ?? new IncidentBroker((err) => options.onError?.(err as Error));
    // Subscribed at construction, so incidents published before `listen()` still count.
    this.broker.subscribe((incident) => {
      this.counters.record(incident);
      const tenant = incident.sensor?.tenant;
      if (tenant === undefined) return;
      let counters = this.tenantCounters.get(tenant);
      if (counters === undefined) {
        if (this.tenantCounters.size >= MAX_COUNTED_TENANTS) return;
        counters = new IncidentCounters();
        this.tenantCounters.set(tenant, counters);
      }
      counters.record(incident);
    });
    this.keyRing = new KeyRing(options.apiKeys ?? [], options.keys ?? []);
    this.jwt = options.jwt !== undefined ? new ManagementJwtVerifier(options.jwt) : undefined;
    this.rateLimiter = new ManagementRateLimiter({ perMinute: options.rateLimit ?? 0, tenantPerMinute: options.tenantRateLimit ?? 0 });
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
    this.triage = options.triage;
    this.cases = options.cases;
    this.caseSync = options.caseSync;
    this.policyChanges = options.policyChanges;
    this.tracer = options.tracer;
    this.honeytokens = options.honeytokens;
    this.blockPush = options.blockPush?.service;
    this.edl = options.blockPush?.edl;
    this.playbooks = options.playbooks;
    this.evidence = new EvidenceRoute(options.evidence);
    this.changeControl = options.changeControl;
    this.accessGrants = options.accessGrants;
    this.effectiveConfig = options.effectiveConfig;
    this.kits = options.kits;
    this.holds = options.holds;
    this.extraMetrics = options.extraMetrics;
    this.privacy = options.privacy;
    this.revealAddress = options.revealAddress;
    this.outgoing = options.outgoing;
    this.serviceLevels = options.serviceLevels;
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

  /**
   * Attaches the policy change controller after construction, for a caller (the standalone
   * service) that builds it once the engine and this server both exist.
   */
  usePolicyChanges(changes: PolicyChanges | undefined): void {
    this.policyChanges = changes;
  }

  /**
   * Attaches the deception kits after construction, for the standalone service, which builds
   * them once the operator log and the engine exist. Without them `/kits` answers 404.
   */
  useKits(kits: DeceptionKits | undefined): void {
    this.kits = kits;
  }

  /**
   * Attaches block push after construction, for the standalone service, which builds it once the
   * operator log and the engine exist.
   */
  useBlockPush(service: BlockPushService | undefined, edl?: EdlConnector): void {
    this.blockPush = service;
    this.edl = edl;
  }

  /**
   * Attaches the playbook service after construction, for the standalone service, which builds it
   * once the cases, block push and the paging sinks its steps call exist.
   */
  usePlaybooks(service: PlaybookService | undefined): void {
    this.playbooks = service;
  }

  /**
   * Attaches the evidence bundle's builder after construction, for the standalone service, which
   * builds it once the operator log and the policy history exist.
   * @experimental
   */
  useEvidence(provider: EvidenceProvider | undefined): void {
    this.evidence = new EvidenceRoute(provider);
  }

  /**
   * Attaches change control, time-limited access and the effective configuration after
   * construction, for the standalone service, which builds them once the operator log exists.
   * @experimental
   */
  useChangeControl(parts: { changeControl?: ChangeControl | undefined; accessGrants?: AccessGrants | undefined; effectiveConfig?: (() => EffectiveConfigView | Promise<EffectiveConfigView>) | undefined }): void {
    this.changeControl = parts.changeControl;
    this.accessGrants = parts.accessGrants;
    this.effectiveConfig = parts.effectiveConfig;
  }

  /**
   * Attaches legal holds and the archive tier's metrics after construction, for the standalone
   * service, which builds the archive tier once the store and this server exist.
   * @experimental
   */
  useHolds(holds: HoldService | undefined, extraMetrics?: () => string): void {
    this.holds = holds;
    if (extraMetrics) this.extraMetrics = extraMetrics;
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
   *
   * Asynchronous only for a bearer token whose signing key has to be fetched from the identity
   * provider; a management key is checked without waiting on anything.
   */
  private async admit(
    req: http.IncomingMessage,
    path: string,
    access: RouteAccess,
    tenancy: RouteTenancy = "refused",
    search?: URLSearchParams,
  ): Promise<
    | { status: 400 | 401 | 403 | 429 | 503; error: string; retryAfter?: number }
    | { status: 200; key: string | undefined; tenants: ReadonlySet<string> | undefined; scopes?: ReadonlySet<ManagementScope> | undefined; grant?: string | undefined }
  > {
    if (access === "public") return { status: 200, key: undefined, tenants: undefined };
    // Rate-limit API-key brute force per peer IP. Keyed on the real socket address
    // (never a client header — this API is private and directly connected), so it
    // can't be evaded or weaponized against a victim via a forged header.
    const peerIp = req.socket.remoteAddress ?? "unknown";
    if (this.tooManyAuthFailures(peerIp)) {
      this.refused.throttled += 1;
      return { status: 429, error: "too many failed authentications", retryAfter: 60 };
    }
    const certificate = this.certificateVerdict(req);
    if (certificate === "refused") {
      this.recordAuthFailure(peerIp);
      this.refused.unauthenticated += 1;
      this.authRecorder?.record({ actor: "anonymous", action: "auth.refused", target: path, peer: peerIp, detail: { reason: "certificate" } });
      return { status: 401, error: "unauthorized" };
    }
    if (certificate === "sufficient") return this.throttle(path, peerIp, this.scopeTenants(req, path, "client-certificate", undefined, tenancy, search), undefined);
    const presented = extractApiKey(req, { basic: path === EDL_FEED_PATH });
    let key: AuthenticatedKey;
    if (this.jwt !== undefined && presented !== undefined && looksLikeJwt(presented)) {
      // A bearer token from the identity provider. Its subject is the actor everywhere a key's
      // name would be: the operator log, four-eyes approval, the rate limit.
      const check = await this.jwt.verify(presented);
      if (!check.ok) {
        if (check.reason === "forbidden") {
          this.refused.forbidden += 1;
          this.authRecorder?.record({ actor: "anonymous", action: "auth.forbidden", target: path, peer: peerIp, detail: { reason: "jwt", why: check.detail } });
          return { status: 403, error: check.detail };
        }
        // An unreachable identity provider is not the caller's fault and not a guess: it is
        // neither counted against the peer's failure budget nor answered as a bad credential.
        if (check.reason === "unavailable") {
          this.refused.unauthenticated += 1;
          this.authRecorder?.record({ actor: "anonymous", action: "auth.refused", target: path, peer: peerIp, detail: { reason: "jwt-unavailable" } });
          return { status: 503, error: "the identity provider's signing keys are unavailable; try again shortly", retryAfter: 10 };
        }
        this.recordAuthFailure(peerIp);
        this.refused[check.reason === "expired" ? "expired" : "unauthenticated"] += 1;
        this.authRecorder?.record({ actor: "anonymous", action: "auth.refused", target: path, peer: peerIp, detail: { reason: check.reason === "expired" ? "jwt-expired" : "jwt", why: check.detail } });
        return { status: 401, error: check.reason === "expired" ? "this token has expired" : "unauthorized" };
      }
      key = check.token;
    } else {
      const check: KeyCheck = this.keyRing.authenticate(presented);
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
      key = check.key;
    }
    // `[access]`: an identity without the scope may hold it for a while through an approved
    // grant. The grant is checked only after the identity's own scopes fail, so a key never
    // spends a grant it does not need, and each request it does let through is recorded.
    let grant: AccessGrant | undefined;
    if (access !== "authenticated" && !hasScope(key, access)) {
      grant = this.accessGrants?.covering(key.name, access);
      if (grant === undefined) {
        this.refused.forbidden += 1;
        this.authRecorder?.record({ actor: key.name, action: "auth.forbidden", target: path, peer: peerIp, detail: { needs: access } });
        return { status: 403, error: `this ${key.name.startsWith("jwt:") ? "token" : "key"} does not have the ${access} scope` };
      }
    }
    const admitted = this.throttle(path, peerIp, this.scopeTenants(req, path, key.name, key.tenants, tenancy, search), key);
    if (admitted.status !== 200) return admitted;
    if (grant !== undefined) this.accessGrants?.recordUse(grant, path, req.method ?? "GET");
    return { ...admitted, scopes: key.scopes, ...(grant !== undefined ? { grant: grant.id } : {}) };
  }

  /**
   * The rate-limit half of admitting a request, once the identity and its tenants are known.
   * Spent only by requests that would otherwise be answered, so a refused scope or tenant does
   * not use up a budget. The budget is per identity and per tenant the identity is bound to;
   * `?tenant=` narrows what is read, not whose budget pays for it.
   */
  private throttle(
    path: string,
    peer: string,
    admitted: { status: 400 | 403; error: string } | { status: 200; key: string; tenants: ReadonlySet<string> | undefined },
    key: AuthenticatedKey | undefined,
  ): { status: 400 | 403 | 429; error: string; retryAfter?: number } | { status: 200; key: string; tenants: ReadonlySet<string> | undefined } {
    if (admitted.status !== 200) return admitted;
    const own = key?.rateLimit;
    if (own === undefined && this.rateLimiter.idle) return admitted;
    const decision = this.rateLimiter.take(admitted.key, own, key?.tenants);
    if (decision.ok) return admitted;
    this.refused.rate_limited += 1;
    this.authRecorder?.record({ actor: admitted.key, action: "auth.throttled", target: path, peer, detail: { limit: decision.limit, retryAfter: decision.retryAfterSeconds } });
    return { status: 429, error: decision.limit === "tenant" ? "this tenant's request budget is spent" : "this identity's request budget is spent", retryAfter: decision.retryAfterSeconds };
  }

  /**
   * The tenant half of admitting a request, after the key is known: what the key is bound to,
   * narrowed by `?tenant=`, checked against what the route can do. One place for every route
   * and the live feed, so a route cannot forget it: a route that does not declare it filters
   * by tenant refuses a bound key, and a request naming a tenant its key is not bound to is
   * refused rather than quietly answered with the key's own tenants.
   */
  private scopeTenants(
    req: http.IncomingMessage,
    path: string,
    key: string,
    bound: ReadonlySet<string> | undefined,
    tenancy: RouteTenancy,
    search: URLSearchParams | undefined,
  ): { status: 400 | 403; error: string } | { status: 200; key: string; tenants: ReadonlySet<string> | undefined } {
    const peer = req.socket.remoteAddress ?? "unknown";
    const raw = search?.get("tenant") ?? null;
    let requested: string[] | undefined;
    if (raw !== null) {
      const parsed = parseTenantParam(raw);
      if (typeof parsed === "string") return { status: 400, error: `tenant ${parsed}` };
      requested = parsed;
    }
    if (tenancy === "refused") {
      if (bound !== undefined) {
        this.refused.forbidden += 1;
        this.authRecorder?.record({ actor: key, action: "auth.forbidden", target: path, peer, detail: { needs: "a key not bound to tenants" } });
        return { status: 403, error: "this key is bound to tenants, and this route cannot be limited to a tenant's data" };
      }
      if (requested !== undefined) return { status: 400, error: "this route cannot be limited to a tenant, so ?tenant= is not accepted here" };
      return { status: 200, key, tenants: undefined };
    }
    const tenants = effectiveTenants(bound, requested);
    if (tenants === "outside") {
      this.refused.forbidden += 1;
      this.authRecorder?.record({ actor: key, action: "auth.forbidden", target: path, peer, detail: { needs: "a tenant outside the key's binding" } });
      return { status: 403, error: "this key is not bound to every tenant named in ?tenant=" };
    }
    return { status: 200, key, tenants };
  }

  /** Feed an incident into the live feed + webhooks. Wire the engine's onHit to this. */
  publish = (incident: Parameters<IncidentBroker["publish"]>[0]): void => {
    this.broker.publish(incident);
  };

  async listen(): Promise<void> {
    const handler = (req: http.IncomingMessage, res: http.ServerResponse): void => {
      if (this.tracer !== undefined) this.traceRequest(this.tracer, req, res);
      const levels = this.serviceLevels;
      if (levels !== undefined) {
        const started = performance.now();
        res.once("finish", () => levels.request(res.statusCode, (performance.now() - started) / 1000));
      }
      void this.handleHttp(req, res);
    };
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
        ...(this.serviceLevels !== undefined ? { onDelivery: (outcome: "ok" | "failed", seconds?: number) => this.serviceLevels?.delivered("webhook", outcome, seconds) } : {}),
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

  /** Most bytes of a ticket webhook read: Jira sends the whole issue, which passes 64 KB easily. */
  private static readonly TICKET_WEBHOOK_MAX_BYTES = 1024 * 1024;

  /**
   * One inbound ticket webhook. The body is read whole (up to 1 MB, refused past it rather than
   * cut, because a signature over a cut body never verifies), and every refusal for a bad
   * signature or secret counts against the peer like a refused key.
   */
  private async handleTicketWebhook(req: http.IncomingMessage, res: http.ServerResponse, system: string, url: URL): Promise<void> {
    if (this.caseSync === undefined) {
      this.sendJson(res, 404, { error: "ticket sync is off: set [cases.sync] enabled = true" });
      return;
    }
    const peerIp = req.socket.remoteAddress ?? "unknown";
    if (this.tooManyAuthFailures(peerIp)) {
      this.refused.throttled += 1;
      res.setHeader("Retry-After", "60");
      this.sendJson(res, 429, { error: "too many failed authentications" });
      return;
    }
    const raw = await new Promise<string | undefined>((resolve) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let over = false;
      req.on("data", (chunk: Buffer) => {
        if (over) return;
        size += chunk.length;
        if (size > ManagementServer.TICKET_WEBHOOK_MAX_BYTES) {
          over = true;
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => resolve(over ? undefined : Buffer.concat(chunks).toString("utf8")));
      req.on("error", () => resolve(undefined));
      req.on("aborted", () => resolve(undefined));
    });
    if (raw === undefined) {
      this.sendJson(res, 413, { error: "the delivery is over 1 MB or was cut off" });
      return;
    }
    const answer = await this.caseSync.webhook(system, { headers: req.headers, rawBody: raw, rawPath: url.pathname, query: url.searchParams, nowMs: Date.now() });
    if (answer.status === 401) {
      this.recordAuthFailure(peerIp);
      this.refused.unauthenticated += 1;
      this.authRecorder?.record({ actor: "anonymous", action: "auth.refused", target: url.pathname, peer: peerIp, detail: { reason: `ticket-webhook:${system}` } });
    }
    for (const [name, value] of Object.entries(answer.headers ?? {})) res.setHeader(name, value);
    this.sendJson(res, answer.status, answer.body);
  }

  /** `/cases/sync`, `/cases/sync/poll` and `/cases/:id/tickets…`, at `tickets:sync`. */
  private async handleTicketRoute(req: http.IncomingMessage, method: string, path: string, actor: string): Promise<{ status: number; body: unknown }> {
    const sync = this.caseSync;
    if (sync === undefined) return { status: 404, body: { error: "ticket sync is off: set [cases.sync] enabled = true (it needs [cases])" } };
    // The same case shape the case routes answer, targets included.
    const full = (record: CaseFile): Record<string, unknown> => ({ ...record, ...(this.cases !== undefined ? { sla: this.cases.slaState(record) } : {}) });
    try {
      if (path === "/cases/sync") return method === "GET" ? { status: 200, body: sync.state() } : { status: 405, body: { error: "that method is not served on this path" } };
      if (path === "/cases/sync/poll") return method === "POST" ? { status: 200, body: await sync.poll() } : { status: 405, body: { error: "that method is not served on this path" } };
      const match = /^\/cases\/(c_[^/]+)\/tickets(?:\/([^/]+))?$/.exec(path) as RegExpExecArray;
      const id = match[1] as string;
      const system = match[2];
      if (system === undefined && method === "POST") {
        let body: unknown;
        try {
          body = JSON.parse((await readBody(req)) ?? "");
        } catch {
          throw new TriageError("this endpoint takes a JSON object: { system, id? }");
        }
        if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError("expected a JSON object: { system, id? }");
        const v = body as Record<string, unknown>;
        if (typeof v["system"] !== "string") throw new TriageError('system is required: "jira" or "servicenow"');
        if (v["id"] !== undefined && (typeof v["id"] !== "string" || v["id"] === "" || v["id"].length > 128)) throw new TriageError("id, when given, is the issue key or record to link");
        const linked = await sync.link(id, v["system"], v["id"] as string | undefined, actor);
        return { status: v["id"] === undefined ? 201 : 200, body: { case: full(linked) } };
      }
      if (system !== undefined && method === "DELETE") return { status: 200, body: { case: full(await sync.unlink(id, system, actor)) } };
      return { status: 405, body: { error: "that method is not served on this path" } };
    } catch (error) {
      if (error instanceof TriageError || error instanceof TicketSyncError) return { status: error.status, body: { error: error.message } };
      throw error;
    }
  }

  private async handleHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      const url = ManagementServer.parseUrl(req);
      if (!url) {
        this.sendJson(res, 400, { error: "bad request target" });
        return;
      }
      // `/v1/...` and its unversioned alias are one route: the prefix comes off here, before the
      // route table, the tenant check and every handler below see the path.
      const path = unversionedPath(url.pathname);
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

      // The OpenAPI document: public in the route table, and the same bytes for every
      // installation of a release, so it is built once and kept.
      if (method === "GET" && path === "/openapi.json") {
        ManagementServer.openApiText ??= JSON.stringify(buildOpenApiDocument());
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Cache-Control", "public, max-age=3600");
        res.end(ManagementServer.openApiText);
        return;
      }

      // Ticket webhooks: Jira and ServiceNow hold no management key, so these are verified by the
      // sync's own shared secret instead, behind the same per-peer failure budget as a key.
      const webhook = method === "POST" ? /^\/cases\/sync\/(jira|servicenow)$/.exec(path) : null;
      if (webhook) {
        await this.handleTicketWebhook(req, res, webhook[1] as string, url);
        return;
      }

      // 401 is "who are you", 403 is "not with this key": a client told 403 knows its key
      // works and needs a scope, rather than rotating a credential that was never the problem.
      const route = this.routes.lookup(method, path);
      const admitted = await this.admit(req, path, route.access, route.tenants, url.searchParams);
      if (admitted.status !== 200) {
        if ("retryAfter" in admitted && admitted.retryAfter !== undefined) res.setHeader("Retry-After", String(admitted.retryAfter));
        if (admitted.status === 401) res.setHeader("WWW-Authenticate", "Bearer");
        this.sendJson(res, admitted.status, { error: admitted.error });
        return;
      }
      // Every read below goes through `store`: the whole store for an unbound key, and for a
      // tenant-bound one (or `?tenant=`) a view holding only those tenants' incidents, so each
      // list and aggregate is computed from that tenant's records alone.
      const tenants = admitted.tenants;
      const store = tenantView(this.store, tenants);
      if (admitted.key !== undefined && this.tracer !== undefined) this.admittedKeys.set(req, admitted.key);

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

      // Scope `admin`, refused to a tenant-bound key: the bundle describes the whole installation.
      if (method === "GET" && path === "/compliance/evidence") {
        const answer = await this.evidence.answer(url.searchParams, admitted.key ?? "management-api");
        for (const [name, value] of Object.entries(answer.headers ?? {})) res.setHeader(name, value);
        if ("bytes" in answer) {
          res.statusCode = 200;
          res.end(answer.bytes);
        } else {
          this.sendJson(res, answer.status, answer.json);
        }
        return;
      }

      if (method === "GET" && path === "/incidents") {
        this.sendJson(res, 200, { incidents: await listIncidents(store, url.searchParams) });
        return;
      }
      const idMatch = path.match(/^\/incidents\/([^/]+)$/);
      if (method === "GET" && idMatch) {
        const id = ManagementServer.decodeSegment(idMatch[1]!);
        const incident = id !== undefined ? await getIncident(store, id) : undefined;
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
        const sensor = await this.sensor();
        // A bound key learns about a sensor only when that sensor is one of its tenants'.
        if (tenants !== undefined && (sensor.tenant === undefined || !tenants.has(sensor.tenant))) {
          this.sendJson(res, 404, { error: "this sensor does not belong to the tenants this request may read" });
          return;
        }
        this.sendJson(res, 200, { sensor });
        return;
      }
      if (method === "GET" && path === "/stats") {
        this.sendJson(res, 200, await computeStats(store));
        return;
      }
      if (method === "GET" && path === "/metrics") {
        const body = tenants === undefined ? await this.metricsText() : this.tenantMetricsText(tenants);
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
        res.end(body);
        return;
      }
      if (method === "GET" && path === "/ioc") {
        const minScore = Number(url.searchParams.get("min_score") ?? 0) || 0;
        this.sendJson(res, 200, { indicators: this.revealIoc(await computeIoc(store, minScore), false) });
        return;
      }
      if (method === "GET" && path === "/ioc.txt") {
        // Plain newline-separated IPs for direct firewall / ipset consumption.
        const minScore = Number(url.searchParams.get("min_score") ?? 0) || 0;
        const ips = this.revealIoc(await computeIoc(store, minScore), true).map((e) => e.ip);
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.end(ips.length ? ips.join("\n") + "\n" : "");
        return;
      }
      if (method === "GET" && path === "/sessions") {
        this.sendJson(res, 200, { sessions: await computeSessions(store) });
        return;
      }
      const sessionMatch = path.match(/^\/sessions\/([^/]+)$/);
      if (method === "GET" && sessionMatch) {
        const sip = ManagementServer.decodeSegment(sessionMatch[1]!);
        const sessions = sip !== undefined ? await computeSessions(store, sip) : [];
        if (sessions.length === 0) {
          this.sendJson(res, 404, { error: "no session for that IP" });
          return;
        }
        this.sendJson(res, 200, { session: sessions[0] });
        return;
      }
      if (method === "GET" && path === "/actors") {
        this.sendJson(res, 200, { actors: await computeActors(store) });
        return;
      }
      const actorMatch = path.match(/^\/actors\/([^/]+)$/);
      if (method === "GET" && actorMatch) {
        const fp = ManagementServer.decodeSegment(actorMatch[1]!);
        const actors = fp !== undefined ? await computeActors(store, fp) : [];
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
        this.sendJson(res, 200, buildMispEvent(collectObservations(await store.list(), { minScore }), this.intelExport));
        return;
      }
      if (this.intelExport.taxii && (path === "/taxii2" || path.startsWith("/taxii2/"))) {
        const answer = await handleTaxii({ method, path, search: url.searchParams, accept: req.headers.accept }, store, this.intelExport);
        if (answer) {
          res.statusCode = answer.status;
          for (const [name, value] of Object.entries(answer.headers)) res.setHeader(name, value);
          res.end(JSON.stringify(answer.body));
          return;
        }
      }

      if (path === "/cases/sync" || path === "/cases/sync/poll" || /^\/cases\/c_[^/]+\/tickets(\/[^/]+)?$/.test(path)) {
        const answer = await this.handleTicketRoute(req, method, path, admitted.key ?? "management-api");
        this.sendJson(res, answer.status, answer.body);
        return;
      }

      // Explicit cases, ahead of triage: `/cases/c_…/comments` is a case file's thread, and
      // everything this does not claim (`/cases/ip:…/triage`) falls through to triage below.
      const caseAnswer = await handleCaseRoute(
        {
          method,
          path,
          search: url.searchParams,
          actor: admitted.key ?? "management-api",
          body: async () => {
            try {
              return JSON.parse((await readBody(req)) ?? "") as unknown;
            } catch {
              throw new TriageError("this endpoint takes a JSON object");
            }
          },
          incident: (id) => getIncident(this.store, id),
        },
        this.cases,
      );
      if (caseAnswer) {
        this.sendJson(res, caseAnswer.status, caseAnswer.body);
        return;
      }
      if (await this.handleTriage(req, res, method, path, url, admitted.key ?? "management-api", store, tenants)) return;
      // `honeytokens:read` to list, `admin` to plant or retire (the route table). A bound key
      // lists, reads, plants and retires only its own tenants' tokens.
      if (path === "/honeytokens" || path.startsWith("/honeytokens/")) {
        const answer = await handleHoneytokenRoute(req, method, path, this.honeytokens, admitted.key ?? "management-api", tenants);
        if (answer) {
          // A create answer carries token material: it must not sit in any cache on the way.
          res.setHeader("Cache-Control", "no-store");
          this.sendJson(res, answer.status, answer.body);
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
        const scoped = tenants === undefined ? { by } : { by, tenants: [...tenants] };
        try {
          if (method === "GET") this.sendJson(res, 200, await this.privacy.export(address, scoped));
          else {
            const report = await this.privacy.erase(address, scoped);
            this.sendJson(res, report.errors.length > 0 ? 207 : 200, report);
          }
        } catch (err) {
          // An erasure that would reach another tenant's records is refused, not partly done.
          if (err instanceof Error && err.name === "SubjectScopeError") {
            this.sendJson(res, 403, { error: err.message });
            return;
          }
          // So is one that would reach records a legal hold keeps, until the hold is lifted.
          if (err instanceof Error && err.name === "SubjectHoldError") {
            this.sendJson(res, 409, { error: err.message, holds: (err as Error & { holds?: string[] }).holds ?? [] });
            return;
          }
          throw err;
        }
        return;
      }

      // Legal holds, admin only (the route table); never tenant-filtered.
      const holdAnswer = await handleHoldRoute({ method, path, search: url.searchParams, key: admitted.key, body: () => readBody(req) }, this.holds);
      if (holdAnswer) {
        this.sendJson(res, holdAnswer.status, holdAnswer.body);
        return;
      }

      // Block push, at blocks:read / blocks:write, and the EDL feed at edl:read (the route table).
      const ifNoneMatch = req.headers["if-none-match"];
      const blockAnswer = await handleBlockPushRoute(
        { method, path, search: url.searchParams, key: admitted.key, ifNoneMatch: typeof ifNoneMatch === "string" ? ifNoneMatch : undefined, body: () => readBody(req) },
        this.blockPush,
        this.edl,
      );
      if (blockAnswer) {
        for (const [name, value] of Object.entries(blockAnswer.headers ?? {})) res.setHeader(name, value);
        if (blockAnswer.text !== undefined) {
          res.statusCode = blockAnswer.status;
          res.end(blockAnswer.status === 304 ? undefined : blockAnswer.text);
        } else {
          this.sendJson(res, blockAnswer.status, blockAnswer.body ?? {});
        }
        return;
      }

      // Playbook runs: reads at incidents:read, decisions and cancels at blocks:write (the route table).
      const playbookAnswer = await handlePlaybookRoute({ method, path, search: url.searchParams, key: admitted.key, body: () => readBody(req) }, this.playbooks);
      if (playbookAnswer) {
        this.sendJson(res, playbookAnswer.status, playbookAnswer.body);
        return;
      }
      // Change control, time-limited access and the effective configuration (the route table).
      const changeAnswer = await handleChangeRoute(
        { method, path, key: admitted.key, scopes: "scopes" in admitted ? admitted.scopes : undefined, grant: "grant" in admitted ? admitted.grant : undefined, body: () => readBody(req) },
        { changeControl: this.changeControl, accessGrants: this.accessGrants, effectiveConfig: this.effectiveConfig },
      );
      if (changeAnswer) {
        this.sendJson(res, changeAnswer.status, changeAnswer.body);
        return;
      }
      // Deception kits, admin in the route table.
      const kitAnswer = await handleKitRoute({ method, path, key: admitted.key, body: () => readBody(req) }, this.kits);
      if (kitAnswer) {
        this.sendJson(res, kitAnswer.status, kitAnswer.body);
        return;
      }

      // Controlled policy changes, at policy:read / policy:write in the route table.
      const policyAnswer = await handlePolicyRoute({ method, path, search: url.searchParams, key: admitted.key, body: () => readBody(req) }, this.policyChanges);
      if (policyAnswer) {
        this.sendJson(res, policyAnswer.status, policyAnswer.body);
        return;
      }

      this.sendJson(res, 404, { error: "not found" });
    } catch (err) {
      this.onError?.(err as Error);
      this.sendJson(res, 500, { error: "internal error" });
    }
  }

  /**
   * The triage routes. Answers false when the path is not one of them. Scopes are in the route
   * table: reads `incidents:read`, status, owner and comments `triage:write`, suppression writes
   * `admin`. Every write is attributed to the key that was admitted.
   *
   * `store` is the request's tenant view and `tenants` its effective scope: incidents are looked
   * up through the view, so another tenant's incident is a 404 before triage is consulted, and
   * every service call carries the scope, so a record or suppression of another tenant (or of
   * none) is neither read nor written. A case is opened for the request's one tenant.
   */
  private async handleTriage(req: http.IncomingMessage, res: http.ServerResponse, method: string, path: string, url: URL, actor: string, store: HitStore, tenants: ReadonlySet<string> | undefined): Promise<boolean> {
    const isTriagePath = path === "/triage" || path === "/triage/bulk" || path === "/suppressions" || path.startsWith("/suppressions/") || /^\/(incidents|cases)\/[^/]+\/(triage|comments)$/.test(path);
    if (!isTriagePath) return false;
    const triage = this.triage;
    if (!triage) {
      this.sendJson(res, 404, { error: "triage is off: set [triage] enabled = true to turn it on" });
      return true;
    }
    const body = async (): Promise<unknown> => {
      try {
        return JSON.parse((await readBody(req)) ?? "") as unknown;
      } catch {
        throw new TriageError("this endpoint takes a JSON object");
      }
    };
    try {
      if (path === "/triage" && method === "GET") {
        const query: TriageQuery = {};
        const status = url.searchParams.get("status");
        if (status !== null) {
          if (!isTriageStatus(status)) throw new TriageError('status must be one of "new", "acknowledged", "false_positive", "resolved"');
          query.status = status;
        }
        const owner = url.searchParams.get("owner");
        if (owner !== null) query.owner = owner.slice(0, TRIAGE_LIMITS.maxFieldChars);
        const kind = url.searchParams.get("kind");
        if (kind === "incident" || kind === "case") query.kind = kind;
        const limit = Number(url.searchParams.get("limit") ?? "");
        query.limit = Number.isFinite(limit) && limit > 0 ? Math.min(limit, 1000) : 100;
        this.sendJson(res, 200, { records: await triage.list(query, tenants) });
        return true;
      }
      if (path === "/triage/bulk" && method === "POST") {
        const payload = (await body()) as { ids?: unknown };
        const patch = TriageService.parsePatch(payload);
        if (!Array.isArray(payload?.ids) || payload.ids.some((id) => typeof id !== "string")) throw new TriageError("expected ids: an array of incident ids");
        const ids = payload.ids as string[];
        if (ids.length > TRIAGE_LIMITS.maxBulk) throw new TriageError(`at most ${TRIAGE_LIMITS.maxBulk} incidents in one change, got ${ids.length}`);
        const subjects: TriageSubject[] = [];
        for (const id of ids) {
          // Through the tenant view: another tenant's incident counts as missing, never changed.
          const incident = await getIncident(store, id);
          if (incident) subjects.push(incidentSubject(incident));
        }
        if (subjects.length === 0) throw new TriageError("none of those incidents exist", 404);
        this.sendJson(res, 200, { ...(await triage.bulk(subjects, patch, actor, tenants)), missing: ids.length - subjects.length });
        return true;
      }
      if (path === "/suppressions") {
        if (method === "GET") {
          this.sendJson(res, 200, { suppressions: await triage.suppressions(tenants) });
          return true;
        }
        if (method === "POST") {
          this.sendJson(res, 201, { suppression: await triage.suppress(triage.parseSuppression(await body()), actor, tenants) });
          return true;
        }
      }
      const ruleMatch = path.match(/^\/suppressions\/([^/]+)$/);
      if (ruleMatch && method === "DELETE") {
        const id = ManagementServer.decodeSegment(ruleMatch[1]!);
        if (id === undefined || !(await triage.unsuppress(id, actor, tenants))) throw new TriageError("no suppression with that id", 404);
        this.sendJson(res, 200, { removed: id });
        return true;
      }
      const recordMatch = path.match(/^\/(incidents|cases)\/([^/]+)\/(triage|comments)$/);
      if (recordMatch) {
        const id = ManagementServer.decodeSegment(recordMatch[2]!);
        let subject: TriageSubject | undefined;
        if (id !== undefined && recordMatch[1] === "incidents") {
          const incident = await getIncident(store, id);
          subject = incident ? incidentSubject(incident) : undefined;
          if (!subject) throw new TriageError("no incident with that id", 404);
        } else if (id !== undefined) {
          subject = caseSubject(id, caseTenant(tenants));
          if (!subject) throw new TriageError('a case id is "ip:<address>" or "actor:<fingerprint>"');
        }
        if (!subject) throw new TriageError("not found", 404);
        if (recordMatch[3] === "triage" && method === "GET") {
          this.sendJson(res, 200, { triage: await triage.get(subject, tenants) });
          return true;
        }
        if (recordMatch[3] === "triage" && method === "PATCH") {
          this.sendJson(res, 200, { triage: await triage.update(subject, TriageService.parsePatch(await body()), actor, tenants) });
          return true;
        }
        if (recordMatch[3] === "comments" && method === "POST") {
          const payload = (await body()) as { text?: unknown } | null;
          this.sendJson(res, 201, { triage: await triage.comment(subject, payload?.text, actor, tenants) });
          return true;
        }
      }
      this.sendJson(res, 405, { error: "that method is not served on this path" });
    } catch (error) {
      if (!(error instanceof TriageError)) throw error;
      this.sendJson(res, error.status, { error: error.message });
    }
    return true;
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
    // Runs inside an event handler: a rejection here would be unhandled, so any failure
    // closes the socket instead.
    void this.upgrade(req, socket, head).catch((error: unknown) => {
      this.onError?.(error instanceof Error ? error : new Error(String(error)));
      socket.destroy();
    });
  }

  private async upgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    const url = ManagementServer.parseUrl(req);
    // `/v1/stream` is `/stream`, through the same `unversionedPath` as every HTTP route.
    const path = url === undefined ? undefined : unversionedPath(url.pathname);
    if (!url || path !== "/stream" || !this.wss) {
      socket.destroy();
      return;
    }
    // The upgrade path authenticates with the same keys as REST, so it must feed the
    // same failed-auth budget. Rate-limiting only the REST handler left this route as an
    // unmetered API-key brute-force oracle: an attacker who could reach the management
    // port simply guessed over `GET /stream?api_key=…` forever, and the 20-failures-per
    // -minute ceiling on /incidents never saw a single one of those attempts.
    const route = this.routes.lookup("GET", path);
    const admitted = await this.admit(req, path, route.access, route.tenants, url.searchParams);
    if (socket.destroyed) return;
    if (admitted.status !== 200) {
      const retry = "retryAfter" in admitted && admitted.retryAfter !== undefined ? `\r\nRetry-After: ${admitted.retryAfter}` : "";
      const line =
        admitted.status === 429
          ? `429 Too Many Requests${retry}`
          : admitted.status === 503
            ? `503 Service Unavailable${retry}`
            : admitted.status === 403
              ? "403 Forbidden"
              : admitted.status === 400
                ? "400 Bad Request"
                : "401 Unauthorized";
      socket.write(`HTTP/1.1 ${line}\r\n\r\n`);
      socket.destroy();
      return;
    }
    const tenants = admitted.tenants;
    this.wss.handleUpgrade(req, socket, head, (ws) => this.onWsConnection(ws, tenants));
  }

  /** Live-feed incidents dropped because a viewer was not reading fast enough. */
  get streamDropped(): number {
    return this.streamDroppedTotal;
  }

  private onWsConnection(ws: WebSocket, tenants?: ReadonlySet<string>): void {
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
      // A tenant-bound viewer hears only its tenants' incidents; the rest are not its to miss,
      // so they are skipped before the lag accounting rather than counted as dropped.
      if (!inTenantScope(incident, tenants)) return;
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
   * One span per request, ended when the response finishes. Whether it continues the caller's
   * trace is decided at the end, once authentication has run: only an admitted request may.
   */
  private traceRequest(tracer: Tracer, req: http.IncomingMessage, res: http.ServerResponse): void {
    const path = (req.url ?? "/").split("?")[0] ?? "/";
    if (path === "/health" || path === "/ready") return;
    const trace = tracer.begin("hackerpot.management", SpanKind.SERVER, { "http.request.method": req.method ?? "GET", "url.path": path });
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      const key = this.admittedKeys.get(req);
      trace.incoming(req.headers["traceparent"], key !== undefined);
      if (key !== undefined) trace.set("hackerpot.management.key", key);
      trace.set("http.response.status_code", res.statusCode);
      trace.finish(res.statusCode >= 500 ? { force: true, error: `answered ${res.statusCode}` } : {});
    };
    res.once("finish", finish);
    res.once("close", finish);
  }

  /** Webhook deliveries this server's `[[management.webhooks]]` dropped at their in-flight cap. */
  get webhookDropped(): number {
    return this.webhooks?.droppedCount ?? 0;
  }

  /** Keys with an expiry, by name, for `hackerpot_management_key_expiry_seconds`. */
  keyExpiries(): { name: string; expiresAt: number }[] {
    return this.keyRing.expiries();
  }

  /**
   * The Prometheus exposition `GET /metrics` serves: counted as incidents are published, so it
   * never reads the store and its counters only rise. Public so an in-process dashboard shows
   * the same numbers the scrape does.
   */
  async metricsText(): Promise<string> {
    const extra = this.metricsProvider ? await this.metricsProvider() : undefined;
    const engine = this.engineCounters?.();
    // Build identity and webhook drops are present from the first scrape even for a server
    // embedded without the service around it: the sensor summary supplies the one, this
    // server's own dispatcher the other.
    const sensor = engine?.operational?.build === undefined ? await this.sensor() : undefined;
    const operational = {
      ...engine?.operational,
      build: engine?.operational?.build ?? { version: sensor?.version ?? VERSION, configHash: sensor?.configHash ?? "", sensor: sensor?.id ?? defaultSensorId(), site: sensor?.site ?? "" },
      webhookDropped: { ...engine?.operational?.webhookDropped, management: this.webhookDropped },
    };
    const text = this.counters.render(extra, { stream_dropped_total: this.streamDroppedTotal }, this.detectorFailures?.(), { ...engine, operational });
    // Labelled by reason, which the counter renderer above does not do. The reasons are a
    // fixed set of our own words, so nothing here needs escaping.
    const refused = [
      "# HELP hackerpot_management_refused_total Management API requests refused, by reason.",
      "# TYPE hackerpot_management_refused_total counter",
      ...Object.entries(this.refused).map(([reason, count]) => `hackerpot_management_refused_total{reason="${reason}"} ${count}`),
    ].join("\n");
    const triage = `${this.triage ? this.triage.metricsText() : ""}${this.cases ? this.cases.metricsText() : ""}${this.caseSync ? this.caseSync.metricsText() : ""}`;
    const blockPush = this.blockPush ? this.blockPush.metricsText() : "";
    const playbooks = this.playbooks ? this.playbooks.metricsText() : "";
    const holds = this.holds ? this.holds.metricsText() : "";
    const archive = this.extraMetrics ? this.extraMetrics() : "";
    return `${text.endsWith("\n") ? text : `${text}\n`}${refused}\n${renderKeyExpiry(this.keyRing.expiries())}${renderReadinessMetrics(await this.readiness.report())}${triage}${blockPush}${playbooks}${holds}${archive}`;
  }

  /**
   * The exposition a tenant-bound key's `/metrics` answers: only the incident counters of its
   * own tenants, counted as their incidents were published. Nothing the process counts across
   * every tenant (engine counters, refusals, extra gauges, the live feed's drops) is included,
   * because each of those would carry other tenants' traffic. One tenant reads as a plain
   * exposition; several are written once each with a `tenant` label.
   */
  tenantMetricsText(tenants: ReadonlySet<string>): string {
    const parts = [...tenants].sort().map((tenant) => ({ name: tenant, text: (this.tenantCounters.get(tenant) ?? new IncidentCounters()).render(undefined, undefined, new Map()) }));
    if (parts.length === 1) return parts[0]!.text;
    return mergeExpositions(parts, "tenant");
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
