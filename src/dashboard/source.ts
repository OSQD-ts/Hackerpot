import https from "node:https";
import WebSocket from "ws";
import { MIN_TLS_VERSION } from "../internal/tls.js";
import { fipsTlsOptions } from "../internal/fips.js";
import type { HoneypotEngine } from "../core.js";
import type { IncidentBroker } from "../management/broker.js";
import { renderMetrics } from "../management/metrics.js";
import { computeActors, computeIoc, computeSessions, computeStats, getIncident, listIncidents } from "../management/rest.js";
import type { ActorGroup, AttackSession, IocEntry, StatsSummary } from "../management/rest.js";
import type { ManagementServer } from "../management/server.js";
import type { Incident } from "../management/types.js";
import type { HitStore } from "../types.js";
import type { EvaluationResult, Notice } from "../core.js";
import type { RequestFacts } from "../detectors/types.js";
import type { ResponsePolicy } from "../policy/index.js";
import { upgradeHit } from "../detectors/legacy.js";
import type { SensorSummary } from "../sensor.js";
import type { FleetReport } from "./merged.js";
import { inTenantScope, tenantView } from "../tenancy.js";
import type { HoneytokenView } from "../honeytokens/types.js";

/**
 * Where a dashboard reads from.
 *
 * Two kinds, one interface. An **in-process** source reads the store and hears hits from
 * the engine in the same process: the library use, and the standalone service's own
 * `[dashboard]`. A **remote** source talks to a running HackerPot's management API over
 * HTTP and its live WebSocket: the dashboard as a separate service beside the stack, which
 * holds the API key itself so the browser never sees it.
 *
 * Every method answers in the management API's own shapes, so the browser code is the same
 * whichever kind is behind it.
 */
export interface DashboardSource {
  /** One line for the header, e.g. `"this process"`. */
  readonly description: string;
  listIncidents(query: URLSearchParams): Promise<Incident[]>;
  getIncident(id: string): Promise<Incident | undefined>;
  stats(): Promise<StatsSummary>;
  sessions(ip?: string): Promise<AttackSession[]>;
  actors(fingerprint?: string): Promise<ActorGroup[]>;
  ioc(minScore: number): Promise<IocEntry[]>;
  /** Prometheus text exposition. */
  metrics(): Promise<string>;
  /** Every new incident, as it happens. Returns the way to stop. */
  subscribe(listener: (incident: Incident) => void): () => void;
  /**
   * Runs one request through the detectors without recording anything.
   *
   * Present only when the dashboard reads an engine in this process: a management API
   * serves recorded incidents and has no engine to ask. The routes that need it answer 404
   * when it is absent, rather than pretending the answer is unavailable for another reason.
   */
  evaluate?(facts: RequestFacts): Promise<EvaluationResult>;
  /** Replaces the running policy. Present only for an engine in this process. */
  applyPolicy?(policy: ResponsePolicy, by: string): void;
  /**
   * What the engine has said about itself: startup warnings, settings that would quietly do
   * nothing, and every runtime change with who made it.
   *
   * Present only for an engine in this process — the history is in memory and belongs to the
   * engine, so a management API has none to serve.
   */
  notices?(): readonly Notice[];
  /**
   * What the sensor behind this source says about itself (`GET /sensor`): identity, version,
   * uptime, config hash. Resolves `undefined` for a sensor too old to have the route. Present for
   * a management API source; the Fleet screen exists only where a source can answer this.
   */
  sensor?(): Promise<SensorSummary | undefined>;
  /** Every sensor behind a merged source, with its status and any drift. See `mergedSource`. */
  fleet?(): Promise<FleetReport>;
  /**
   * The same source as a viewer bound to `tenants` sees it: every read, every aggregate and the
   * live feed hold only incidents stamped with one of those tenants, and nothing that belongs to
   * the whole process (`evaluate`, `applyPolicy`, `notices`) is offered. A dashboard asks for
   * this for every tenant-bound viewer, and refuses such a viewer outright when the source has
   * no way to narrow, rather than show them everything.
   */
  forTenants?(tenants: readonly string[]): DashboardSource;
  /**
   * The planted-token inventory, without material. Present for an engine in this process with a
   * registry and for a management API source; the latter resolves `undefined` when the API has
   * no registry or the key lacks `honeytokens:read`.
   */
  honeytokens?(): Promise<HoneytokenView[] | undefined>;
  /** Retires one token. Present only for an engine in this process with a registry. */
  retireHoneytoken?(id: string, by: string): Promise<HoneytokenView | undefined>;
  /** Releases connections the source opened. */
  close?(): Promise<void>;
}

/** The read half every in-process source shares: the store, through the management API's own functions. */
function storeReads(store: HitStore): Pick<DashboardSource, "listIncidents" | "getIncident" | "stats" | "sessions" | "actors" | "ioc"> {
  return {
    listIncidents: (query) => listIncidents(store, query),
    getIncident: (id) => getIncident(store, id),
    stats: () => computeStats(store),
    sessions: (ip) => computeSessions(store, ip),
    actors: (fingerprint) => computeActors(store, fingerprint),
    ioc: (minScore) => computeIoc(store, minScore),
  };
}

/** A live feed that passes on only incidents stamped with one of `tenants`. */
function scopedSubscribe(subscribe: DashboardSource["subscribe"], tenants: ReadonlySet<string>): DashboardSource["subscribe"] {
  return (listener) => subscribe((incident) => {
    if (inTenantScope(incident, tenants)) listener(incident);
  });
}

export interface StoreSourceOptions {
  store: HitStore;
  /** How new incidents are heard: a broker, an engine, or any `subscribe` function. */
  subscribe: (listener: (incident: Incident) => void) => () => void;
  /**
   * Prometheus text. Default: derived from the store, so incidents recorded before the
   * dashboard started count too. A dashboard reads it on demand, not on a scrape interval.
   */
  metrics?: () => Promise<string> | string;
  /**
   * Prometheus text for a viewer bound to `tenants`. Default: derived from the tenant view of
   * the store, so it holds only those tenants' incidents.
   */
  tenantMetrics?: (tenants: ReadonlySet<string>) => Promise<string> | string;
  description?: string;
}

/** A store plus a way to hear new incidents. The building block the other in-process sources use. */
export function storeSource(options: StoreSourceOptions): DashboardSource {
  return {
    description: options.description ?? "this process",
    ...storeReads(options.store),
    metrics: async () => (options.metrics !== undefined ? options.metrics() : renderMetrics(options.store)),
    subscribe: options.subscribe,
    forTenants: (tenants) => narrowedStoreSource(options, tenants),
  };
}

/** `storeSource` as a viewer bound to `tenants` sees it: the store through a tenant view, the feed filtered. */
function narrowedStoreSource(options: StoreSourceOptions, list: readonly string[]): DashboardSource {
  const tenants = new Set(list);
  const store = tenantView(options.store, tenants);
  return {
    description: options.description ?? "this process",
    ...storeReads(store),
    metrics: async () => (options.tenantMetrics !== undefined ? options.tenantMetrics(tenants) : renderMetrics(store)),
    subscribe: scopedSubscribe(options.subscribe, tenants),
  };
}

/**
 * An engine in this process. Hears every hit the engine records, plus anything published to
 * it with `engine.publish` (the standalone service publishes its SSH, SMTP, FTP and Telnet
 * hits there).
 */
export function engineSource(engine: HoneypotEngine): DashboardSource {
  const source = storeSource({
    store: engine.store,
    subscribe: (listener) => engine.subscribe(listener),
    // The live gauges only the engine knows, beside the store's counts.
    metrics: async () => renderMetrics(engine.store, { active_blocks: (await engine.blocklist.size?.()) ?? 0, tracked_ips: engine.registry.size }, engine.counters()),
  });
  return {
    ...source,
    // The narrowed source is the store's, without the engine's own powers: a dry run, a policy
    // change and the engine's notices belong to the whole process, not to one tenant.
    // A dry run: every detector runs and the decision is real, including the proof guard,
    // but nothing is recorded, no score moves and no response is served. Reproducing a
    // complaint against the live honeypot would change the thing being investigated.
    evaluate: (facts) => engine.evaluate(facts, { recordHit: false, trackActivity: false, audit: false, blockRequiresProof: true }),
    applyPolicy: (policy, by) => void engine.reconfigure({ policy }, { by }),
    notices: () => engine.notices(),
    ...(engine.honeytokens !== undefined
      ? {
          honeytokens: async () => engine.honeytokens?.list(),
          retireHoneytoken: async (id: string) => engine.honeytokens?.retire(id),
        }
      : {}),
  };
}

/** A management server in this process: its store, its broker, and its `/metrics` counters. */
export function managementServerSource(server: ManagementServer, store: HitStore): DashboardSource {
  return storeSource({ store, subscribe: (listener) => server.broker.subscribe(listener), metrics: () => server.metricsText(), tenantMetrics: (tenants) => server.tenantMetricsText(tenants) });
}

/** A broker and the store it describes. */
export function brokerSource(broker: IncidentBroker, store: HitStore): DashboardSource {
  return storeSource({ store, subscribe: (listener) => broker.subscribe(listener) });
}

export interface ManagementApiSourceOptions {
  /** The management API's base URL, e.g. `http://10.0.0.5:9500`. */
  url: string;
  /** One of the management API's `api_keys`. Held here; never sent to a browser. */
  apiKey: string;
  /** Per-request deadline. Default 10 seconds. */
  timeoutMs?: number;
  /** Called when the live connection drops or a reconnect fails. */
  onError?: (error: unknown) => void;
  /**
   * For an `https` URL: a CA bundle to verify the management API's certificate against, and a
   * client certificate and key for one that asks for them (`client_auth`). PEM contents.
   * Unset: Node's bundled roots and no client certificate, through the global `fetch`.
   */
  tls?: { ca?: string | Buffer; cert?: string | Buffer; key?: string | Buffer };
  /**
   * Ask for only these tenants' data: every request carries `?tenant=` and the management API
   * filters it there (and refuses a tenant the key is not bound to). What `forTenants` sets.
   */
  tenants?: readonly string[];
  /**
   * Read the management API's honeytoken registry for the Honeytokens screen. Off by default,
   * so a dashboard does not grow a screen for a registry the API does not have; the key needs
   * the `honeytokens:read` scope.
   */
  honeytokens?: boolean;
}

/**
 * A source with nothing in it: what a viewer bound to tenants sees of a source holding none of
 * theirs. Every list is empty and the feed is silent.
 */
export function emptySource(description: string): DashboardSource {
  const empty: StatsSummary = { totalIncidents: 0, uniqueIps: 0, byDetector: {}, byResponse: {}, topOffenders: [] };
  return {
    description,
    listIncidents: async () => [],
    getIncident: async () => undefined,
    stats: async () => ({ ...empty, byDetector: {}, byResponse: {}, topOffenders: [] }),
    sessions: async () => [],
    actors: async () => [],
    ioc: async () => [],
    metrics: async () => "",
    subscribe: () => () => undefined,
    sensor: async () => undefined,
    forTenants: () => emptySource(description),
  };
}

/**
 * Most bytes one REST answer may carry when read through the TLS client below. The global
 * `fetch` streams; this path buffers, so it needs a ceiling of its own. The largest answer is
 * an incident listing at the dashboard's window, well under this.
 */
const MAX_TLS_RESPONSE_BYTES = 64 * 1024 * 1024;

/**
 * A `fetch`-shaped GET over `node:https` with a CA and client certificate of our choosing.
 *
 * The global `fetch` cannot be handed either without a dependency on undici's dispatcher, and
 * this project takes no new runtime dependencies for one client. So with TLS options set the
 * source makes its requests here instead, and returns a standard `Response`, so nothing past
 * this function knows which path a request took.
 */
function tlsGet(url: string, agent: https.Agent, headers: Record<string, string>, timeoutMs: number): Promise<Response> {
  return new Promise((resolve, reject) => {
    const request = https.get(url, { agent, headers }, (response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_TLS_RESPONSE_BYTES) {
          request.destroy(new Error(`management API answer for ${new URL(url).pathname} exceeded ${MAX_TLS_RESPONSE_BYTES} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        clearTimeout(deadline);
        // `Response` refuses a status outside 200–599 and a body on 204/304; neither is an
        // answer the management API gives, so both read as a failed source.
        const status = response.statusCode !== undefined && response.statusCode >= 200 && response.statusCode <= 599 ? response.statusCode : 502;
        resolve(new Response(status === 204 || status === 304 || size === 0 ? null : Buffer.concat(chunks), { status }));
      });
      response.on("error", reject);
    });
    // A deadline on the whole exchange, as `AbortSignal.timeout` gives the fetch path: a
    // socket timeout alone would let a server trickling one byte at a time hold it forever.
    const deadline = setTimeout(() => request.destroy(new Error(`management API did not answer within ${timeoutMs} ms`)), timeoutMs);
    deadline.unref();
    request.on("error", (error) => {
      clearTimeout(deadline);
      reject(error);
    });
  });
}

/** Longest a live connection waits before trying again, however many attempts have failed. */
const MAX_RECONNECT_MS = 30_000;

/**
 * A HackerPot running somewhere else, read through its management API.
 *
 * REST reads are made per request with the key in `Authorization`. The live feed is one
 * WebSocket to `/stream`, opened when the first viewer subscribes and closed when the last
 * leaves, and reopened with backoff when it drops, so one dashboard holds one connection
 * however many browsers are watching.
 */
export function managementApiSource(options: ManagementApiSourceOptions): DashboardSource {
  const base = new URL(options.url);
  if (base.protocol !== "http:" && base.protocol !== "https:") throw new Error(`management API URL must be http or https: ${options.url}`);
  // A client certificate can stand in for the key against a management API in
  // client_cert_auth_only mode; with neither there is nothing to authenticate with.
  if (options.apiKey === "" && options.tls?.cert === undefined) throw new Error("management API source needs an API key or a client certificate");
  if (options.tls !== undefined && base.protocol !== "https:") throw new Error(`management API TLS options need an https URL: ${options.url}`);
  const tlsOptions = options.tls ? { ...options.tls, minVersion: MIN_TLS_VERSION, ...fipsTlsOptions() } : undefined;
  // One agent for every REST request, so connections are reused rather than re-handshaken.
  const agent = tlsOptions ? new https.Agent({ ...tlsOptions, keepAlive: true }) : undefined;
  const authHeaders: Record<string, string> = options.apiKey !== "" ? { authorization: `Bearer ${options.apiKey}` } : {};
  const root = base.href.replace(/\/+$/, "");
  // Sent on every request, REST and the live feed alike, so no read can go out without it.
  const tenantParam = options.tenants !== undefined ? `tenant=${options.tenants.map(encodeURIComponent).join(",")}` : "";
  const scoped = (path: string): string => (tenantParam === "" ? path : `${path}${path.includes("?") ? "&" : "?"}${tenantParam}`);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const listeners = new Set<(incident: Incident) => void>();
  let socket: WebSocket | undefined;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let attempts = 0;
  let closed = false;

  async function rawGet(path: string, accept: string): Promise<Response> {
    if (agent) return tlsGet(`${root}${path}`, agent, { ...authHeaders, accept }, timeoutMs);
    const response = await fetch(`${root}${path}`, {
      headers: { ...authHeaders, accept },
      signal: AbortSignal.timeout(timeoutMs),
    });
    return response;
  }

  /**
   * Whether the management API filters by `?tenant=`. One that predates tenants ignores the
   * parameter and would answer every tenant's data, which the incident lists could be filtered
   * for here but the aggregates (stats, indicators, sessions, metrics) could not. So a narrowed
   * source asks once, with a tenant id no sensor can have: a management API that knows tenants
   * refuses it (400), an older one answers it (200), and that source is then refused rather
   * than read. A failed probe is forgotten, so it is asked again on the next read.
   */
  let tenantProbe: Promise<void> | undefined;
  function tenantSupport(): Promise<void> {
    if (tenantParam === "") return Promise.resolve();
    tenantProbe ??= (async () => {
      const response = await rawGet("/incidents?limit=1&tenant=-", "application/json");
      await response.body?.cancel();
      if (response.status === 400) return;
      if (response.status === 401 || response.status === 403 || response.status >= 500) throw new Error(`management API answered ${response.status} when asked whether it filters by tenant`);
      throw new Error(`the management API at ${base.host} does not filter by tenant (it predates tenants), so it cannot be read for a tenant-bound viewer; upgrade it, or list its tenants in [[dashboard.sources]] tenants`);
    })().catch((error: unknown) => {
      tenantProbe = undefined;
      throw error;
    });
    return tenantProbe;
  }

  async function get(unscoped: string, accept = "application/json"): Promise<Response> {
    await tenantSupport();
    return rawGet(scoped(unscoped), accept);
  }

  async function json<T>(path: string, notFoundAs?: T): Promise<T> {
    const response = await get(path);
    if (response.status === 404 && notFoundAs !== undefined) {
      await response.body?.cancel();
      return notFoundAs;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`management API answered ${response.status} for ${path}`);
    }
    return (await response.json()) as T;
  }

  function connect(): void {
    if (closed || socket !== undefined || listeners.size === 0) return;
    if (tenantParam !== "") {
      // The feed is opened only once the management API has shown it filters by tenant; until
      // then (or if it never does) this viewer hears nothing rather than every tenant.
      tenantSupport().then(open, (error: unknown) => {
        options.onError?.(error);
        scheduleReconnect();
      });
      return;
    }
    open();
  }

  function open(): void {
    if (closed || socket !== undefined || listeners.size === 0) return;
    const wsUrl = `${root.replace(/^http/, "ws")}${scoped("/stream")}`;
    const ws = new WebSocket(wsUrl, { headers: authHeaders, handshakeTimeout: timeoutMs, ...(tlsOptions ?? {}) });
    socket = ws;
    ws.on("open", () => {
      attempts = 0;
    });
    ws.on("message", (data) => {
      let message: { type?: string; incident?: Incident };
      try {
        message = JSON.parse(String(data)) as { type?: string; incident?: Incident };
      } catch {
        return;
      }
      if (message.type !== "incident" || message.incident === undefined) return;
      const incident = upgradeHit(message.incident);
      for (const listener of listeners) {
        try {
          listener(incident);
        } catch (err) {
          options.onError?.(err);
        }
      }
    });
    ws.on("error", (err) => options.onError?.(err));
    ws.on("close", () => {
      socket = undefined;
      scheduleReconnect();
    });
  }

  function scheduleReconnect(): void {
    if (closed || listeners.size === 0 || retry !== undefined) return;
    attempts += 1;
    const delay = Math.min(MAX_RECONNECT_MS, 500 * 2 ** Math.min(attempts, 10));
    retry = setTimeout(() => {
      retry = undefined;
      connect();
    }, delay);
    retry.unref();
  }

  function disconnect(): void {
    if (retry !== undefined) clearTimeout(retry);
    retry = undefined;
    socket?.terminate();
    socket = undefined;
  }

  return {
    description: `management API at ${base.host}`,
    // Upgraded on the way in: the management API may be an older honeypot's, still writing
    // detections as `detectorId` and `reason`.
    listIncidents: async (query) => (await json<{ incidents: Incident[] }>(`/incidents?${query.toString()}`)).incidents.map(upgradeHit),
    getIncident: async (id) => {
      const incident = (await json<{ incident?: Incident }>(`/incidents/${encodeURIComponent(id)}`, {})).incident;
      return incident === undefined ? undefined : upgradeHit(incident);
    },
    stats: () => json<StatsSummary>("/stats"),
    sessions: async (ip) =>
      ip === undefined ? (await json<{ sessions: AttackSession[] }>("/sessions")).sessions : [(await json<{ session?: AttackSession }>(`/sessions/${encodeURIComponent(ip)}`, {})).session].filter((s): s is AttackSession => s !== undefined),
    actors: async (fingerprint) =>
      fingerprint === undefined
        ? (await json<{ actors: ActorGroup[] }>("/actors")).actors
        : [(await json<{ actor?: ActorGroup }>(`/actors/${encodeURIComponent(fingerprint)}`, {})).actor].filter((a): a is ActorGroup => a !== undefined),
    ioc: async (minScore) => (await json<{ indicators: IocEntry[] }>(`/ioc?min_score=${minScore}`)).indicators,
    // 404 is a sensor older than the route, which is a fact about its version, not a failure.
    sensor: async () => (await json<{ sensor?: SensorSummary }>("/sensor", {})).sensor,
    // 404 (no registry there) and 403 (the key lacks honeytokens:read) both mean "none to show".
    ...(options.honeytokens === true ? { honeytokens: async (): Promise<HoneytokenView[] | undefined> => {
      const response = await get("/honeytokens");
      if (response.status === 404 || response.status === 403) {
        await response.body?.cancel();
        return undefined;
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`management API answered ${response.status} for /honeytokens`);
      }
      return ((await response.json()) as { honeytokens?: HoneytokenView[] }).honeytokens ?? [];
    } } : {}),
    metrics: async () => {
      const response = await get("/metrics", "text/plain");
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`management API answered ${response.status} for /metrics`);
      }
      return response.text();
    },
    subscribe(listener) {
      listeners.add(listener);
      connect();
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0) disconnect();
      };
    },
    // A narrowed copy holding only `tenants`. Never wider than this source already is: a source
    // narrowed once and asked again keeps only the tenants both lists name.
    forTenants(tenants) {
      const narrowed = options.tenants === undefined ? [...tenants] : tenants.filter((tenant) => options.tenants?.includes(tenant));
      if (narrowed.length === 0) return emptySource(`management API at ${base.host}`);
      return managementApiSource({ ...options, tenants: narrowed });
    },
    async close() {
      closed = true;
      listeners.clear();
      disconnect();
      agent?.destroy();
    },
  };
}

/** Anything a dashboard can be pointed at, turned into a source. */
export type DashboardSourceLike = DashboardSource | HoneypotEngine | { engine: HoneypotEngine };

export function toDashboardSource(value: DashboardSourceLike): DashboardSource {
  if ("listIncidents" in value && "subscribe" in value && "metrics" in value) return value;
  if ("engine" in value) return engineSource(value.engine);
  return engineSource(value);
}
