/**
 * `@osqd/hackerpot/client`: a typed client for the management API's `/v1` routes.
 *
 *   const client = createManagementClient({ url: "https://sensor:9500", apiKey: process.env.KEY });
 *   const { totalIncidents } = await client.stats();
 *   for await (const page of client.incidents.pages({ detector: "honeytoken", pageSize: 200 })) …
 *   for await (const message of client.stream()) …
 *
 * One method per route, answering the route's payload already unwrapped (`incidents.list()`
 * answers the array, not `{ incidents }`), with the shapes the server's own types describe. A
 * refusal or a failure is a `ManagementApiError` carrying the status and the server's sentence.
 *
 * Retries are for idempotent reads only: a GET that met a network error, a timeout, 429, 502,
 * 503 or 504 is tried again, at most `retries` more times, after `Retry-After` when the server
 * sent one (capped) and otherwise after an exponential backoff with jitter. A write is never
 * retried: planting a honeytoken twice plants two, and proposing a policy twice opens two
 * proposals. Every call has a per-attempt timeout and may carry a `deadline` for the whole call,
 * retries included, and an `AbortSignal`.
 *
 * Node 20 or later. No dependency beyond what the package already has (`ws`, for the feed).
 */
import WebSocket from "ws";
import type { ActorGroup, AttackSession, IocEntry, StatsSummary } from "../management/rest.js";
import type { Incident } from "../management/types.js";
import type { ReadinessReport } from "../management/readiness.js";
import type { SensorSummary } from "../sensor.js";
import type { OperatorLogEntry } from "../oplog.js";
import type { Suppression, SuppressionInput, TriageRecord, TriageStatus, TriageSummary } from "../triage/types.js";
import type { CaseBreachEntry, CaseListing, CaseSlaState } from "../triage/case-service.js";
import type { CaseFile, CaseSeverity, TicketSystem } from "../triage/cases.js";
import type { CaseSyncState } from "../triage/ticket-sync.js";
import type { BlockPushConnectorView, BlockPushEntryView, PendingBlockView } from "../blockpush/service.js";
import type { PlaybookRunView, PlaybookView } from "../playbooks/service.js";
import type { KitCounters, KitListing } from "../kits/service.js";
import type { PolicyVersion } from "../policy/history.js";
import type { PolicyChangeSettings, ProposalView } from "../policy/changes.js";
import type { PolicyDiff } from "../policy/spec.js";
import type { PolicyRuleConfig } from "../config/schema.js";
import type { PolicyVersionSummary } from "../management/policy-routes.js";
import type { HoneytokenKind, HoneytokenView } from "../honeytokens/types.js";
import type { CreatedHoneytoken } from "../honeytokens/admin.js";
import type { SubjectErasureReport, SubjectExportReport } from "../privacy/subjects.js";
import type { ChangeArea, ChangeView } from "../change-control/index.js";
import type { AccessGrant } from "../change-control/access.js";
import type { EffectiveConfigView } from "../management/change-routes.js";
import type { HoldQuery, HoldState, HoldView } from "../holds/index.js";
import { delay, send, TransportError, type TlsMaterial, type TransportResponse } from "./transport.js";

export type { TlsMaterial } from "./transport.js";
export type { ActorGroup, AttackSession, CreatedHoneytoken, HoneytokenView, Incident, IocEntry, OperatorLogEntry, PolicyChangeSettings, PolicyDiff, PolicyVersion, PolicyVersionSummary, ProposalView, ReadinessReport, SensorSummary, StatsSummary, SubjectErasureReport, SubjectExportReport, Suppression, SuppressionInput, TriageRecord, TriageStatus, TriageSummary };
export type { PlaybookRunView, PlaybookView };
export type { KitCounters, KitListing };
export type { AccessGrant, ChangeArea, ChangeView, EffectiveConfigView };
export type { BlockPushConnectorView, BlockPushEntryView, CaseBreachEntry, CaseFile, CaseListing, CaseSeverity, CaseSlaState, CaseSyncState, PendingBlockView, TicketSystem };

/** Default per-attempt timeout. */
const DEFAULT_TIMEOUT_MS = 10_000;
/** Longest per-attempt timeout accepted. A management read that takes longer is a stuck one. */
const MAX_TIMEOUT_MS = 300_000;
const DEFAULT_RETRIES = 2;
/** Most retries accepted: past this a client is load on a sensor that is already struggling. */
const MAX_RETRIES = 5;
const DEFAULT_RETRY_DELAY_MS = 250;
/** Longest wait between attempts, whatever `Retry-After` says. */
const MAX_RETRY_WAIT_MS = 30_000;
/** Largest answer read: a full `/incidents?limit=1000` page of large requests fits well inside. */
const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
/** Live-feed messages held for a consumer that is not reading, before they are dropped. */
const STREAM_BUFFER = 1000;
/** Pages `incidents.pages()` reads before stopping, so a cursor bug cannot loop forever. */
const MAX_PAGES = 100_000;

/**
 * How to reach and authenticate to one management API.
 * @experimental
 */
export interface ManagementClientOptions extends TlsMaterial {
  /** The management listener: `https://sensor.internal:9500`. `/v1` is added by the client. */
  url: string | URL;
  /** A management key, sent as `X-API-Key`. Give this or `token`, not both. */
  apiKey?: string | undefined;
  /** A management key, sent as `Authorization: Bearer`. The server accepts either header. */
  token?: string | undefined;
  /** Narrow every read that can be narrowed to these tenants (`?tenant=`). */
  tenant?: string | readonly string[] | undefined;
  /** Per-attempt timeout in ms, 1 to 300000. Default 10000. */
  timeoutMs?: number | undefined;
  /** Further attempts for an idempotent read, 0 to 5. Default 2. */
  retries?: number | undefined;
  /** First backoff in ms, doubled per attempt with jitter. Default 250. */
  retryDelayMs?: number | undefined;
  /** Largest answer read, in bytes. Default 64 MiB. */
  maxResponseBytes?: number | undefined;
  /** The `User-Agent` sent. Default `hackerpot-client`. */
  userAgent?: string | undefined;
}

/**
 * Per-call options.
 * @experimental
 */
export interface CallOptions {
  /** Ends the call at once, with a `ManagementApiError` of code `aborted`. */
  signal?: AbortSignal | undefined;
  /** This call's per-attempt timeout, in place of the client's. */
  timeoutMs?: number | undefined;
  /** An instant (epoch ms or a Date) after which the call gives up, retries included. */
  deadline?: number | Date | undefined;
}

/**
 * A refusal, a failure or no answer at all. `status` is the HTTP status, or 0 when there was no
 * answer (`code` then says why).
 * @experimental
 */
export class ManagementApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: "http" | "timeout" | "network" | "aborted" | "too-large" | "invalid-answer",
    readonly method: string,
    readonly path: string,
    /** The parsed answer, when it was JSON. */
    readonly body?: unknown,
  ) {
    super(message);
    this.name = "ManagementApiError";
  }
}

/** `GET /incidents` filters. @experimental */
export interface IncidentListQuery {
  since?: string | Date | undefined;
  until?: string | Date | undefined;
  ip?: string | undefined;
  detector?: string | undefined;
  sensor?: string | undefined;
  site?: string | undefined;
  /** 1 to 1000. */
  limit?: number | undefined;
}

/** `GET /oplog` filters. @experimental */
export interface OperatorLogListQuery {
  since?: string | Date | undefined;
  actor?: string | undefined;
  action?: string | undefined;
  limit?: number | undefined;
}

/** `GET /compliance/evidence`. @experimental */
export interface EvidenceBundleQuery {
  framework: "soc2" | "iso27001";
  /** Default: 90 days before `to`. */
  from?: string | Date | undefined;
  /** Default: now. */
  to?: string | Date | undefined;
}

/** `GET /triage` filters. @experimental */
export interface TriageListQuery {
  status?: TriageStatus | undefined;
  owner?: string | undefined;
  kind?: "incident" | "case" | undefined;
  limit?: number | undefined;
}

/** A triage target: an incident by id, or a case (`ip:<address>`, `actor:<fingerprint>`). @experimental */
export type TriageTarget = { incident: string } | { case: string };

/** What a status or owner change sets. @experimental */
export interface TriagePatch {
  status?: TriageStatus | undefined;
  owner?: string | undefined;
}

/** `GET /cases` filters. @experimental */
export interface CaseListQuery {
  status?: TriageStatus | undefined;
  open?: boolean | undefined;
  severity?: CaseSeverity | undefined;
  owner?: string | undefined;
  group?: string | undefined;
  tag?: string | undefined;
  limit?: number | undefined;
}

/** A new case (`POST /v1/cases`): incidents by id, implicit cases as `ip:…` or `actor:…`. @experimental */
export interface CaseDraft {
  title: string;
  severity?: CaseSeverity | undefined;
  owner?: string | undefined;
  group?: string | undefined;
  tags?: string[] | undefined;
  incidents?: string[] | undefined;
  cases?: string[] | undefined;
}

/** What a case change sets (`PATCH /v1/cases/:id`, `POST /v1/cases/bulk`). @experimental */
export interface CaseChange {
  title?: string | undefined;
  severity?: CaseSeverity | undefined;
  status?: TriageStatus | undefined;
  owner?: string | undefined;
  group?: string | undefined;
  tags?: string[] | undefined;
}

/** A case as the API answers it: the file, with where its response-time targets stand. @experimental */
export type CaseView = CaseFile & { sla: CaseSlaState };

/** A policy to put live or propose (`POST /v1/policy/proposals`). @experimental */
export interface PolicyDraft {
  rules?: PolicyRuleConfig[] | Array<Record<string, unknown>> | undefined;
  blockThreshold?: number | undefined;
  tarpitThreshold?: number | undefined;
  preset?: string | undefined;
  reason?: string | undefined;
}

/** What a policy change came to: live at once, or a proposal waiting for approval. @experimental */
export type PolicyChangeOutcome = { kind: "applied"; version: PolicyVersion; unchanged: boolean } | { kind: "proposed"; proposal: ProposalView };

/** `POST /v1/honeytokens`. @experimental */
export interface HoneytokenRequest {
  kind: HoneytokenKind;
  location?: string | undefined;
  owner?: string | undefined;
  system?: string | undefined;
  tags?: string[] | undefined;
  expires?: string | undefined;
  format?: "html" | "docx" | undefined;
  title?: string | undefined;
  engine?: "postgres" | "mysql" | undefined;
  database?: string | undefined;
  prefix?: string | undefined;
}

/** One live-feed message. @experimental */
export type StreamMessage = { type: "connected"; ts: string } | { type: "incident"; incident: Incident } | { type: "lagged"; dropped: number };

/** The live feed: iterate it, and `close()` it when done. @experimental */
export interface IncidentStream extends AsyncIterableIterator<StreamMessage> {
  close(): void;
}

/**
 * The client. Every method maps to one `/v1` route; see docs/integration/client.md.
 * @experimental
 */
export interface ManagementClient {
  health(options?: CallOptions): Promise<{ status: "ok" }>;
  /** The readiness report, also when it says unready (503 is an answer here, not an error). */
  ready(options?: CallOptions): Promise<ReadinessReport>;
  openapi(options?: CallOptions): Promise<Record<string, unknown>>;
  incidents: {
    list(query?: IncidentListQuery, options?: CallOptions): Promise<Incident[]>;
    get(id: string, options?: CallOptions): Promise<Incident>;
    /** Every matching incident, newest first, a page at a time, through `?until=`. */
    pages(query?: Omit<IncidentListQuery, "limit" | "until"> & { pageSize?: number; maxPages?: number }, options?: CallOptions): AsyncIterableIterator<Incident[]>;
    /** The same, one incident at a time. */
    each(query?: Omit<IncidentListQuery, "limit" | "until"> & { pageSize?: number; maxPages?: number }, options?: CallOptions): AsyncIterableIterator<Incident>;
  };
  sessions: { list(options?: CallOptions): Promise<AttackSession[]>; get(ip: string, options?: CallOptions): Promise<AttackSession> };
  actors: { list(options?: CallOptions): Promise<ActorGroup[]>; get(fingerprint: string, options?: CallOptions): Promise<ActorGroup> };
  stats(options?: CallOptions): Promise<StatsSummary>;
  ioc(query?: { minScore?: number }, options?: CallOptions): Promise<IocEntry[]>;
  /** `/ioc.txt`: the addresses alone. */
  iocAddresses(query?: { minScore?: number }, options?: CallOptions): Promise<string[]>;
  metrics(options?: CallOptions): Promise<string>;
  oplog(query?: OperatorLogListQuery, options?: CallOptions): Promise<OperatorLogEntry[]>;
  sensor(options?: CallOptions): Promise<SensorSummary>;
  misp(query?: { minScore?: number }, options?: CallOptions): Promise<{ Event: Record<string, unknown> }>;
  triage: {
    list(query?: TriageListQuery, options?: CallOptions): Promise<TriageSummary[]>;
    get(target: TriageTarget, options?: CallOptions): Promise<TriageRecord>;
    update(target: TriageTarget, patch: TriagePatch, options?: CallOptions): Promise<TriageRecord>;
    comment(target: TriageTarget, text: string, options?: CallOptions): Promise<TriageRecord>;
    bulk(ids: readonly string[], patch: TriagePatch, options?: CallOptions): Promise<{ updated: number; missing: number }>;
  };
  cases: {
    list(query?: CaseListQuery, options?: CallOptions): Promise<CaseListing[]>;
    get(id: string, options?: CallOptions): Promise<CaseView>;
    create(draft: CaseDraft, options?: CallOptions): Promise<CaseView>;
    update(id: string, change: CaseChange, options?: CallOptions): Promise<CaseView>;
    comment(id: string, text: string, options?: CallOptions): Promise<CaseView>;
    merge(id: string, members: { incidents?: string[]; cases?: string[]; caseFiles?: string[] }, options?: CallOptions): Promise<CaseView>;
    split(id: string, members: { incidents?: string[]; cases?: string[] }, into?: CaseDraft, options?: CallOptions): Promise<{ case: CaseView; created?: CaseView }>;
    link(id: string, other: string, remove?: boolean, options?: CallOptions): Promise<CaseView>;
    bulk(ids: readonly string[], change: CaseChange, options?: CallOptions): Promise<{ updated: number; missing: number }>;
    breaches(query?: { limit?: number }, options?: CallOptions): Promise<CaseBreachEntry[]>;
    /** Opens a ticket for the case, or links the existing one `ticket` names (an issue key, a sys_id or number). */
    linkTicket(id: string, system: TicketSystem, ticket?: string, options?: CallOptions): Promise<CaseView>;
    unlinkTicket(id: string, system: TicketSystem, options?: CallOptions): Promise<CaseView>;
    sync(options?: CallOptions): Promise<CaseSyncState>;
    pollSync(options?: CallOptions): Promise<{ polled: boolean; changes: number }>;
  };
  suppressions: {
    list(options?: CallOptions): Promise<Suppression[]>;
    create(input: SuppressionInput, options?: CallOptions): Promise<Suppression>;
    remove(id: string, options?: CallOptions): Promise<void>;
  };
  policy: {
    versions(query?: { limit?: number }, options?: CallOptions): Promise<{ versions: PolicyVersionSummary[]; live: string | null; backend: string }>;
    version(id: string, options?: CallOptions): Promise<PolicyVersion>;
    diff(from: string, to?: string, options?: CallOptions): Promise<PolicyDiff & { from: string; to: string; text: string[] }>;
    proposals(options?: CallOptions): Promise<{ proposals: ProposalView[]; settings: PolicyChangeSettings }>;
    proposal(id: string, options?: CallOptions): Promise<ProposalView>;
    propose(draft: PolicyDraft, options?: CallOptions): Promise<PolicyChangeOutcome>;
    approve(id: string, note?: string, options?: CallOptions): Promise<ProposalView>;
    reject(id: string, note?: string, options?: CallOptions): Promise<ProposalView>;
    rollback(id: string, reason?: string, options?: CallOptions): Promise<PolicyChangeOutcome>;
  };
  blockPush: {
    status(options?: CallOptions): Promise<{ connectors: BlockPushConnectorView[]; pending: number; requireApproval: boolean; approversMin: number; skipped: Record<string, number> }>;
    entries(query?: { connector?: string; limit?: number }, options?: CallOptions): Promise<BlockPushEntryView[]>;
    pending(options?: CallOptions): Promise<PendingBlockView[]>;
    nominate(address: string, reason?: string, options?: CallOptions): Promise<PendingBlockView>;
    approve(id: string, note?: string, options?: CallOptions): Promise<PendingBlockView>;
    reject(id: string, note?: string, options?: CallOptions): Promise<PendingBlockView>;
    unblock(address: string, options?: CallOptions): Promise<{ address: string; connectors: string[] }>;
    /** `/blockpush/edl.txt`: the feed's lines. */
    feed(options?: CallOptions): Promise<string[]>;
  };
  playbooks: {
    /** `/playbooks`: the loaded playbooks, their run counts, and whether this replica runs them. */
    list(options?: CallOptions): Promise<{ playbooks: PlaybookView[]; leader: boolean; approversMin: number; active: number; pendingApprovals: number; runs: Record<string, number>; stepFailures: Record<string, number>; dropped: Record<string, number> }>;
    runs(query?: { playbook?: string; status?: string; limit?: number }, options?: CallOptions): Promise<PlaybookRunView[]>;
    run(id: string, options?: CallOptions): Promise<PlaybookRunView>;
    /** Undefined when a replica that does not lead forwarded it to the one that does (202). */
    approve(run: string, step: string, note?: string, options?: CallOptions): Promise<PlaybookRunView | undefined>;
    reject(run: string, step: string, note?: string, options?: CallOptions): Promise<PlaybookRunView | undefined>;
    cancel(run: string, reason?: string, options?: CallOptions): Promise<PlaybookRunView | undefined>;
  };
  /** Change control over protected configuration areas (`admin`). @experimental */
  changes: {
    list(options?: CallOptions): Promise<{ changes: ChangeView[]; pending?: string; areas: ChangeArea[]; approversMin: number; breakGlass: boolean }>;
    get(id: string, options?: CallOptions): Promise<ChangeView>;
    claim(id: string, note: string, options?: CallOptions): Promise<ChangeView>;
    approve(id: string, note?: string, options?: CallOptions & { breakGlass?: boolean }): Promise<ChangeView>;
    reject(id: string, note?: string, options?: CallOptions): Promise<ChangeView>;
  };
  /** Time-limited elevation. Requesting and listing one's own need only a key; deciding needs `admin`. @experimental */
  access: {
    list(options?: CallOptions): Promise<{ grants: AccessGrant[]; maxDurationSeconds: number }>;
    get(id: string, options?: CallOptions): Promise<AccessGrant>;
    /** `duration`: seconds, or a string such as `"30m"`. */
    request(scope: string, duration: number | string, reason: string, options?: CallOptions): Promise<AccessGrant>;
    approve(id: string, note?: string, options?: CallOptions): Promise<AccessGrant>;
    reject(id: string, note?: string, options?: CallOptions): Promise<AccessGrant>;
    revoke(id: string, note?: string, options?: CallOptions): Promise<AccessGrant>;
  };
  /** The running configuration, every credential redacted (`admin`). @experimental */
  effectiveConfig(options?: CallOptions): Promise<EffectiveConfigView>;
  /** Deception kits (admin). Installing is `hackerpot kits install` on the sensor. @experimental */
  kits: {
    list(options?: CallOptions): Promise<KitListing[]>;
    active(options?: CallOptions): Promise<{ active: Array<{ name: string; version: string; priority: number; routes: number; honeytokens: number; keyId?: string }>; counters: KitCounters }>;
    /** Serves `version` of `kit` now; answers the `name@version` list served. */
    activate(kit: string, version: string, options?: CallOptions): Promise<string[]>;
    rollback(kit: string, options?: CallOptions): Promise<string[]>;
    deactivate(kit: string, options?: CallOptions): Promise<string[]>;
  };
  /** Legal holds (`admin`). @experimental */
  holds: {
    list(query?: { state?: HoldState }, options?: CallOptions): Promise<HoldView[]>;
    get(id: string, options?: CallOptions): Promise<HoldView>;
    set(request: { reason: string; ips?: string[]; from?: string; to?: string; case?: string; incidents?: string[]; query?: HoldQuery; expires?: string }, options?: CallOptions): Promise<HoldView>;
    lift(id: string, reason?: string, options?: CallOptions): Promise<HoldView>;
  };
  honeytokens: {
    list(options?: CallOptions): Promise<HoneytokenView[]>;
    get(id: string, options?: CallOptions): Promise<HoneytokenView>;
    /** Plants a token. The material is in this answer and nowhere else, ever. */
    plant(request: HoneytokenRequest, options?: CallOptions): Promise<CreatedHoneytoken>;
    retire(id: string, options?: CallOptions): Promise<HoneytokenView>;
  };
  compliance: {
    /**
     * `GET /compliance/evidence`: the signed evidence bundle (`.tar.gz` bytes) for a period. Check it
     * with `verifyEvidenceBundle` or `hackerpot report evidence verify`. Needs `admin`.
     * @experimental
     */
    evidence(query: EvidenceBundleQuery, options?: CallOptions): Promise<{ bytes: Buffer; sha256: string | undefined }>;
  };
  privacy: {
    export(ip: string, options?: CallOptions & { by?: string }): Promise<SubjectExportReport>;
    erase(ip: string, options?: CallOptions & { by?: string }): Promise<SubjectErasureReport>;
  };
  /** The live feed over a WebSocket, as an async iterator. */
  stream(options?: { signal?: AbortSignal; timeoutMs?: number }): IncidentStream;
}

interface RequestSpec {
  method: "GET" | "POST" | "PATCH" | "DELETE";
  path: string;
  query?: Record<string, string | number | undefined>;
  body?: unknown;
  /** The route filters by tenant, so the client's `tenant` is sent. */
  tenant?: boolean;
  /** Statuses that are answers rather than errors, besides 2xx. */
  accept?: readonly number[];
  /** Read the answer as text. */
  text?: boolean;
  /** Read the answer as bytes, with its headers. */
  binary?: boolean;
}

function wholeNumber(name: string, value: number | undefined, min: number, max: number, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) throw new TypeError(`${name} must be a whole number from ${min} to ${max}, got ${value}`);
  return value;
}

const iso = (value: string | Date | undefined): string | undefined => (value instanceof Date ? value.toISOString() : value);
const seg = (value: string): string => encodeURIComponent(value);

/**
 * A client for one management API. Refuses options it cannot honour (both `apiKey` and
 * `token`, a URL with credentials, a timeout or retry count out of range) rather than clamping
 * them.
 * @experimental
 */
export function createManagementClient(options: ManagementClientOptions): ManagementClient {
  const base = new URL(String(options.url));
  if (base.protocol !== "http:" && base.protocol !== "https:") throw new TypeError(`url must be http: or https:, got ${base.protocol}`);
  if (base.username !== "" || base.password !== "") throw new TypeError("url must not carry credentials: pass apiKey or token");
  if (options.apiKey !== undefined && options.token !== undefined) throw new TypeError("give apiKey or token, not both: the server reads one key per request");
  const secret = options.apiKey ?? options.token;
  if (secret !== undefined && (secret === "" || /[\r\n]/.test(secret))) throw new TypeError("the key is empty or contains a line break");
  const timeoutMs = wholeNumber("timeoutMs", options.timeoutMs, 1, MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
  const retries = wholeNumber("retries", options.retries, 0, MAX_RETRIES, DEFAULT_RETRIES);
  const retryDelayMs = wholeNumber("retryDelayMs", options.retryDelayMs, 1, MAX_RETRY_WAIT_MS, DEFAULT_RETRY_DELAY_MS);
  const maxBytes = wholeNumber("maxResponseBytes", options.maxResponseBytes, 1024, 1024 * 1024 * 1024, DEFAULT_MAX_RESPONSE_BYTES);
  const tenant = options.tenant === undefined ? undefined : typeof options.tenant === "string" ? options.tenant : options.tenant.join(",");
  const tls: TlsMaterial = { ca: options.ca, cert: options.cert, key: options.key };
  const prefix = `${base.pathname.replace(/\/+$/, "")}/v1`;
  const authHeaders: Record<string, string> = {};
  if (options.apiKey !== undefined) authHeaders["x-api-key"] = options.apiKey;
  if (options.token !== undefined) authHeaders["authorization"] = `Bearer ${options.token}`;
  const userAgent = options.userAgent ?? "hackerpot-client";

  const urlFor = (spec: Pick<RequestSpec, "path" | "query" | "tenant">, protocol?: string): URL => {
    const url = new URL(base.href);
    if (protocol !== undefined) url.protocol = protocol;
    url.pathname = `${prefix}${spec.path}`;
    url.search = "";
    for (const [name, value] of Object.entries(spec.query ?? {})) if (value !== undefined) url.searchParams.set(name, String(value));
    if (spec.tenant && tenant !== undefined) url.searchParams.set("tenant", tenant);
    return url;
  };

  async function call<T>(spec: RequestSpec, callOptions: CallOptions = {}): Promise<T> {
    const deadline = callOptions.deadline instanceof Date ? callOptions.deadline.getTime() : callOptions.deadline;
    const perAttempt = wholeNumber("timeoutMs", callOptions.timeoutMs, 1, MAX_TIMEOUT_MS, timeoutMs);
    const idempotent = spec.method === "GET";
    const url = urlFor(spec);
    const body = spec.body === undefined ? undefined : JSON.stringify(spec.body);
    const headers: Record<string, string> = { ...authHeaders, accept: spec.binary ? "application/gzip, application/json" : spec.text ? "text/plain, application/json" : "application/json", "user-agent": userAgent };
    if (body !== undefined) headers["content-type"] = "application/json";
    let attempt = 0;
    for (;;) {
      const remaining = deadline === undefined ? perAttempt : deadline - Date.now();
      if (remaining <= 0) throw new ManagementApiError(`${spec.method} ${spec.path}: the deadline passed`, 0, "timeout", spec.method, spec.path);
      let response: TransportResponse | undefined;
      let failure: ManagementApiError | undefined;
      let retryAfterMs: number | undefined;
      try {
        response = await send({ method: spec.method, url, headers, body, timeoutMs: Math.min(perAttempt, remaining), maxBytes, signal: callOptions.signal, ...tls });
      } catch (error) {
        const code = error instanceof TransportError ? error.code : "network";
        failure = new ManagementApiError(`${spec.method} ${spec.path}: ${(error as Error).message}`, 0, code, spec.method, spec.path);
        // An abort and an oversized answer are the caller's decisions or a fixed property of
        // the answer: trying again changes neither.
        if (code === "aborted" || code === "too-large") throw failure;
      }
      if (response !== undefined) {
        const ok = (response.status >= 200 && response.status < 300) || (spec.accept ?? []).includes(response.status);
        const type = String(response.headers["content-type"] ?? "");
        let parsed: unknown;
        if (type.includes("json") && response.body !== "") {
          try {
            parsed = JSON.parse(response.body);
          } catch {
            if (ok) throw new ManagementApiError(`${spec.method} ${spec.path}: the answer is not valid JSON`, response.status, "invalid-answer", spec.method, spec.path);
          }
        }
        if (ok) return (spec.binary ? { bytes: response.raw, headers: response.headers } : spec.text ? response.body : parsed) as T;
        const sentence = parsed !== null && typeof parsed === "object" && typeof (parsed as { error?: unknown }).error === "string" ? (parsed as { error: string }).error : `HTTP ${response.status}`;
        failure = new ManagementApiError(`${spec.method} ${spec.path}: ${response.status} ${sentence}`, response.status, "http", spec.method, spec.path, parsed);
        if (![429, 502, 503, 504].includes(response.status)) throw failure;
        const header = Number(response.headers["retry-after"]);
        if (Number.isFinite(header) && header >= 0) retryAfterMs = header * 1000;
      }
      if (!idempotent || attempt >= retries) throw failure!;
      const backoff = retryAfterMs ?? Math.random() * retryDelayMs * 2 ** attempt;
      const wait = Math.min(backoff, MAX_RETRY_WAIT_MS);
      if (deadline !== undefined && Date.now() + wait >= deadline) throw failure!;
      try {
        await delay(wait, callOptions.signal);
      } catch {
        throw new ManagementApiError(`${spec.method} ${spec.path}: the request was aborted`, 0, "aborted", spec.method, spec.path);
      }
      attempt += 1;
    }
  }

  const triagePath = (target: TriageTarget): string => ("incident" in target ? `/incidents/${seg(target.incident)}` : `/cases/${seg(target.case)}`);
  const policyOutcome = async (spec: RequestSpec, o?: CallOptions): Promise<PolicyChangeOutcome> => {
    const answer = await call<{ version?: PolicyVersion; unchanged?: boolean; proposal?: ProposalView }>(spec, o);
    if (answer.proposal !== undefined) return { kind: "proposed", proposal: answer.proposal };
    if (answer.version === undefined) throw new ManagementApiError(`${spec.method} ${spec.path}: the answer holds neither a version nor a proposal`, 200, "invalid-answer", spec.method, spec.path, answer);
    return { kind: "applied", version: answer.version, unchanged: answer.unchanged === true };
  };
  const incidentQuery = (query: IncidentListQuery = {}): Record<string, string | number | undefined> => ({
    since: iso(query.since),
    until: iso(query.until),
    ip: query.ip,
    detector: query.detector,
    sensor: query.sensor,
    site: query.site,
    limit: query.limit,
  });

  async function* pages(query: Omit<IncidentListQuery, "limit" | "until"> & { pageSize?: number; maxPages?: number } = {}, o?: CallOptions): AsyncGenerator<Incident[]> {
    const pageSize = wholeNumber("pageSize", query.pageSize, 1, 1000, 100);
    const maxPages = wholeNumber("maxPages", query.maxPages, 1, MAX_PAGES, MAX_PAGES);
    let until: string | undefined;
    // Ids already handed out at the boundary millisecond: `until` is inclusive so that
    // incidents sharing it are not skipped, and these are the ones the next page repeats.
    let boundary = new Set<string>();
    for (let page = 0; page < maxPages; page += 1) {
      // The page asks for the boundary's ids on top of a full page, so a run of incidents in
      // one millisecond longer than a page still moves forward instead of answering the same
      // page again; capped at the server's 1000.
      const limit = Math.min(1000, pageSize + boundary.size);
      const batch = await call<{ incidents: Incident[] }>({ method: "GET", path: "/incidents", query: incidentQuery({ ...query, until, limit }), tenant: true }, o);
      const fresh = batch.incidents.filter((incident) => !boundary.has(incident.id));
      if (fresh.length > 0) yield fresh;
      // A short page is the last one. A full page with nothing new means more than 1000
      // incidents share one millisecond; the cursor cannot get past it, so stop rather than loop.
      if (batch.incidents.length < limit || fresh.length === 0) return;
      const oldest = batch.incidents[batch.incidents.length - 1]!.timestamp;
      const atOldest = batch.incidents.filter((incident) => incident.timestamp === oldest).map((incident) => incident.id);
      boundary = until === oldest ? new Set([...boundary, ...atOldest]) : new Set(atOldest);
      until = oldest;
    }
  }

  async function* each(query?: Omit<IncidentListQuery, "limit" | "until"> & { pageSize?: number; maxPages?: number }, o?: CallOptions): AsyncGenerator<Incident> {
    for await (const page of pages(query, o)) yield* page;
  }

  function stream(streamOptions: { signal?: AbortSignal; timeoutMs?: number } = {}): IncidentStream {
    const url = urlFor({ path: "/stream", tenant: true }, base.protocol === "https:" ? "wss:" : "ws:");
    const ws = new WebSocket(url, {
      headers: { ...authHeaders, "user-agent": userAgent },
      handshakeTimeout: wholeNumber("timeoutMs", streamOptions.timeoutMs, 1, MAX_TIMEOUT_MS, timeoutMs),
      maxPayload: maxBytes,
      ...(url.protocol === "wss:" ? tls : {}),
    });
    const queue: StreamMessage[] = [];
    let dropped = 0;
    let ended = false;
    let failure: ManagementApiError | undefined;
    let waiting: { resolve: (result: IteratorResult<StreamMessage>) => void; reject: (error: Error) => void } | undefined;
    const wake = (): void => {
      if (waiting === undefined) return;
      const next = waiting;
      waiting = undefined;
      pull().then(next.resolve, next.reject);
    };
    ws.on("message", (data) => {
      let message: StreamMessage;
      try {
        message = JSON.parse(String(data)) as StreamMessage;
      } catch {
        return;
      }
      if (queue.length >= STREAM_BUFFER) dropped += 1;
      else queue.push(message);
      wake();
    });
    ws.on("unexpected-response", (_request, response) => {
      failure = new ManagementApiError(`GET /stream: ${response.statusCode} ${response.statusMessage ?? ""}`.trim(), response.statusCode ?? 0, "http", "GET", "/stream");
      ended = true;
      ws.terminate();
      wake();
    });
    ws.on("error", (error) => {
      failure ??= new ManagementApiError(`GET /stream: ${error.message}`, 0, "network", "GET", "/stream");
      ended = true;
      wake();
    });
    ws.on("close", () => {
      ended = true;
      wake();
    });
    const close = (): void => {
      ended = true;
      ws.close();
      wake();
    };
    streamOptions.signal?.addEventListener("abort", close, { once: true });
    async function pull(): Promise<IteratorResult<StreamMessage>> {
      if (dropped > 0) {
        const count = dropped;
        dropped = 0;
        return { value: { type: "lagged", dropped: count }, done: false };
      }
      const next = queue.shift();
      if (next !== undefined) return { value: next, done: false };
      if (failure !== undefined) {
        const error = failure;
        failure = undefined;
        throw error;
      }
      if (ended) return { value: undefined, done: true };
      return new Promise((resolve, reject) => {
        waiting = { resolve, reject };
      });
    }
    const iterator: IncidentStream = {
      next: pull,
      return: async () => {
        close();
        return { value: undefined, done: true };
      },
      close,
      [Symbol.asyncIterator]() {
        return iterator;
      },
    };
    return iterator;
  }

  return {
    health: (o) => call({ method: "GET", path: "/health" }, o),
    ready: (o) => call({ method: "GET", path: "/ready", accept: [503] }, o),
    openapi: (o) => call({ method: "GET", path: "/openapi.json" }, o),
    incidents: {
      list: async (query, o) => (await call<{ incidents: Incident[] }>({ method: "GET", path: "/incidents", query: incidentQuery(query), tenant: true }, o)).incidents,
      get: async (id, o) => (await call<{ incident: Incident }>({ method: "GET", path: `/incidents/${seg(id)}`, tenant: true }, o)).incident,
      pages,
      each,
    },
    sessions: {
      list: async (o) => (await call<{ sessions: AttackSession[] }>({ method: "GET", path: "/sessions", tenant: true }, o)).sessions,
      get: async (ip, o) => (await call<{ session: AttackSession }>({ method: "GET", path: `/sessions/${seg(ip)}`, tenant: true }, o)).session,
    },
    actors: {
      list: async (o) => (await call<{ actors: ActorGroup[] }>({ method: "GET", path: "/actors", tenant: true }, o)).actors,
      get: async (fingerprint, o) => (await call<{ actor: ActorGroup }>({ method: "GET", path: `/actors/${seg(fingerprint)}`, tenant: true }, o)).actor,
    },
    stats: (o) => call({ method: "GET", path: "/stats", tenant: true }, o),
    ioc: async (query, o) => (await call<{ indicators: IocEntry[] }>({ method: "GET", path: "/ioc", query: { min_score: query?.minScore }, tenant: true }, o)).indicators,
    iocAddresses: async (query, o) =>
      (await call<string>({ method: "GET", path: "/ioc.txt", query: { min_score: query?.minScore }, tenant: true, text: true }, o)).split("\n").filter((line) => line !== ""),
    metrics: (o) => call({ method: "GET", path: "/metrics", tenant: true, text: true }, o),
    oplog: async (query, o) =>
      (await call<{ entries: OperatorLogEntry[] }>({ method: "GET", path: "/oplog", query: { since: iso(query?.since), actor: query?.actor, action: query?.action, limit: query?.limit } }, o)).entries,
    sensor: async (o) => (await call<{ sensor: SensorSummary }>({ method: "GET", path: "/sensor", tenant: true }, o)).sensor,
    misp: (query, o) => call({ method: "GET", path: "/misp/event.json", query: { min_score: query?.minScore }, tenant: true }, o),
    triage: {
      list: async (query, o) => (await call<{ records: TriageSummary[] }>({ method: "GET", path: "/triage", query: { status: query?.status, owner: query?.owner, kind: query?.kind, limit: query?.limit } }, o)).records,
      get: async (target, o) => (await call<{ triage: TriageRecord }>({ method: "GET", path: `${triagePath(target)}/triage` }, o)).triage,
      update: async (target, patch, o) => (await call<{ triage: TriageRecord }>({ method: "PATCH", path: `${triagePath(target)}/triage`, body: patch }, o)).triage,
      comment: async (target, text, o) => (await call<{ triage: TriageRecord }>({ method: "POST", path: `${triagePath(target)}/comments`, body: { text } }, o)).triage,
      bulk: (ids, patch, o) => call({ method: "POST", path: "/triage/bulk", body: { ...patch, ids } }, o),
    },
    cases: {
      list: async (query, o) =>
        (await call<{ cases: CaseListing[] }>({ method: "GET", path: "/cases", query: { status: query?.status, open: query?.open === undefined ? undefined : String(query.open), severity: query?.severity, owner: query?.owner, group: query?.group, tag: query?.tag, limit: query?.limit } }, o)).cases,
      get: async (id, o) => (await call<{ case: CaseView }>({ method: "GET", path: `/cases/${seg(id)}` }, o)).case,
      create: async (draft, o) => (await call<{ case: CaseView }>({ method: "POST", path: "/cases", body: draft }, o)).case,
      update: async (id, change, o) => (await call<{ case: CaseView }>({ method: "PATCH", path: `/cases/${seg(id)}`, body: change }, o)).case,
      comment: async (id, text, o) => (await call<{ case: CaseView }>({ method: "POST", path: `/cases/${seg(id)}/comments`, body: { text } }, o)).case,
      merge: async (id, members, o) => (await call<{ case: CaseView }>({ method: "POST", path: `/cases/${seg(id)}/merge`, body: members }, o)).case,
      split: (id, members, into, o) => call({ method: "POST", path: `/cases/${seg(id)}/split`, body: { ...members, ...(into !== undefined ? { into } : {}) } }, o),
      link: async (id, other, remove, o) => (await call<{ case: CaseView }>({ method: "POST", path: `/cases/${seg(id)}/links`, body: { case: other, ...(remove ? { remove: true } : {}) } }, o)).case,
      bulk: (ids, change, o) => call({ method: "POST", path: "/cases/bulk", body: { ...change, ids } }, o),
      breaches: async (query, o) => (await call<{ breaches: CaseBreachEntry[] }>({ method: "GET", path: "/cases/breaches", query: { limit: query?.limit } }, o)).breaches,
      linkTicket: async (id, system, ticket, o) => (await call<{ case: CaseView }>({ method: "POST", path: `/cases/${seg(id)}/tickets`, body: { system, ...(ticket !== undefined ? { id: ticket } : {}) } }, o)).case,
      unlinkTicket: async (id, system, o) => (await call<{ case: CaseView }>({ method: "DELETE", path: `/cases/${seg(id)}/tickets/${seg(system)}` }, o)).case,
      sync: (o) => call({ method: "GET", path: "/cases/sync" }, o),
      pollSync: (o) => call({ method: "POST", path: "/cases/sync/poll" }, o),
    },
    suppressions: {
      list: async (o) => (await call<{ suppressions: Suppression[] }>({ method: "GET", path: "/suppressions" }, o)).suppressions,
      create: async (input, o) => (await call<{ suppression: Suppression }>({ method: "POST", path: "/suppressions", body: input }, o)).suppression,
      remove: async (id, o) => {
        await call({ method: "DELETE", path: `/suppressions/${seg(id)}` }, o);
      },
    },
    policy: {
      versions: (query, o) => call({ method: "GET", path: "/policy/versions", query: { limit: query?.limit } }, o),
      version: async (id, o) => (await call<{ version: PolicyVersion }>({ method: "GET", path: `/policy/versions/${seg(id)}` }, o)).version,
      diff: async (from, to, o) => (await call<{ diff: PolicyDiff & { from: string; to: string; text: string[] } }>({ method: "GET", path: "/policy/diff", query: { from, to } }, o)).diff,
      proposals: (o) => call({ method: "GET", path: "/policy/proposals" }, o),
      proposal: async (id, o) => (await call<{ proposal: ProposalView }>({ method: "GET", path: `/policy/proposals/${seg(id)}` }, o)).proposal,
      propose: (draft, o) => policyOutcome({ method: "POST", path: "/policy/proposals", body: draft, accept: [202] }, o),
      approve: async (id, note, o) => (await call<{ proposal: ProposalView }>({ method: "POST", path: `/policy/proposals/${seg(id)}/approve`, body: note === undefined ? {} : { note } }, o)).proposal,
      reject: async (id, note, o) => (await call<{ proposal: ProposalView }>({ method: "POST", path: `/policy/proposals/${seg(id)}/reject`, body: note === undefined ? {} : { note } }, o)).proposal,
      rollback: (id, reason, o) => policyOutcome({ method: "POST", path: `/policy/rollback/${seg(id)}`, body: reason === undefined ? {} : { reason } }, o),
    },
    blockPush: {
      status: (o) => call({ method: "GET", path: "/blockpush" }, o),
      entries: async (query, o) => (await call<{ entries: BlockPushEntryView[] }>({ method: "GET", path: "/blockpush/entries", query: { connector: query?.connector, limit: query?.limit } }, o)).entries,
      pending: async (o) => (await call<{ pending: PendingBlockView[] }>({ method: "GET", path: "/blockpush/pending" }, o)).pending,
      nominate: async (address, reason, o) => (await call<{ pending: PendingBlockView }>({ method: "POST", path: "/blockpush/pending", body: { address, ...(reason !== undefined ? { reason } : {}) } }, o)).pending,
      approve: async (id, note, o) => (await call<{ pending: PendingBlockView }>({ method: "POST", path: `/blockpush/pending/${seg(id)}/approve`, body: note !== undefined ? { note } : {} }, o)).pending,
      reject: async (id, note, o) => (await call<{ pending: PendingBlockView }>({ method: "POST", path: `/blockpush/pending/${seg(id)}/reject`, body: note !== undefined ? { note } : {} }, o)).pending,
      unblock: (address, o) => call({ method: "DELETE", path: `/blockpush/entries/${seg(address)}` }, o),
      feed: async (o) => (await call<string>({ method: "GET", path: "/blockpush/edl.txt", text: true }, o)).split("\n").filter((line) => line !== "" && !line.startsWith("#")),
    },
    playbooks: {
      list: (o) => call({ method: "GET", path: "/playbooks" }, o),
      runs: async (query, o) => (await call<{ runs: PlaybookRunView[] }>({ method: "GET", path: "/playbooks/runs", query: { playbook: query?.playbook, status: query?.status, limit: query?.limit } }, o)).runs,
      run: async (id, o) => (await call<{ run: PlaybookRunView }>({ method: "GET", path: `/playbooks/runs/${seg(id)}` }, o)).run,
      approve: async (run, step, note, o) => (await call<{ run?: PlaybookRunView }>({ method: "POST", path: `/playbooks/runs/${seg(run)}/steps/${seg(step)}/approve`, body: note !== undefined ? { note } : {} }, o)).run,
      reject: async (run, step, note, o) => (await call<{ run?: PlaybookRunView }>({ method: "POST", path: `/playbooks/runs/${seg(run)}/steps/${seg(step)}/reject`, body: note !== undefined ? { note } : {} }, o)).run,
      cancel: async (run, reason, o) => (await call<{ run?: PlaybookRunView }>({ method: "POST", path: `/playbooks/runs/${seg(run)}/cancel`, body: reason !== undefined ? { reason } : {} }, o)).run,
    },
    changes: {
      list: (o) => call({ method: "GET", path: "/changes" }, o),
      get: async (id, o) => (await call<{ change: ChangeView }>({ method: "GET", path: `/changes/${seg(id)}` }, o)).change,
      claim: async (id, note, o) => (await call<{ change: ChangeView }>({ method: "POST", path: `/changes/${seg(id)}/claim`, body: { note } }, o)).change,
      approve: async (id, note, o) => (await call<{ change: ChangeView }>({ method: "POST", path: `/changes/${seg(id)}/approve`, body: { ...(note !== undefined ? { note } : {}), ...(o?.breakGlass === true ? { breakGlass: true } : {}) } }, o)).change,
      reject: async (id, note, o) => (await call<{ change: ChangeView }>({ method: "POST", path: `/changes/${seg(id)}/reject`, body: note !== undefined ? { note } : {} }, o)).change,
    },
    access: {
      list: (o) => call({ method: "GET", path: "/access/grants" }, o),
      get: async (id, o) => (await call<{ grant: AccessGrant }>({ method: "GET", path: `/access/grants/${seg(id)}` }, o)).grant,
      request: async (scope, duration, reason, o) => (await call<{ grant: AccessGrant }>({ method: "POST", path: "/access/grants", body: { scope, duration, reason }, accept: [202] }, o)).grant,
      approve: async (id, note, o) => (await call<{ grant: AccessGrant }>({ method: "POST", path: `/access/grants/${seg(id)}/approve`, body: note !== undefined ? { note } : {} }, o)).grant,
      reject: async (id, note, o) => (await call<{ grant: AccessGrant }>({ method: "POST", path: `/access/grants/${seg(id)}/reject`, body: note !== undefined ? { note } : {} }, o)).grant,
      revoke: async (id, note, o) => (await call<{ grant: AccessGrant }>({ method: "POST", path: `/access/grants/${seg(id)}/revoke`, body: note !== undefined ? { note } : {} }, o)).grant,
    },
    effectiveConfig: (o) => call({ method: "GET", path: "/config/effective" }, o),
    kits: {
      list: async (o) => (await call<{ kits: KitListing[] }>({ method: "GET", path: "/kits" }, o)).kits,
      active: (o) => call({ method: "GET", path: "/kits/active" }, o),
      activate: async (kit, version, o) => (await call<{ active: string[] }>({ method: "POST", path: "/kits/activate", body: { kit, version } }, o)).active,
      rollback: async (kit, o) => (await call<{ active: string[] }>({ method: "POST", path: `/kits/${seg(kit)}/rollback` }, o)).active,
      deactivate: async (kit, o) => (await call<{ active: string[] }>({ method: "POST", path: `/kits/${seg(kit)}/deactivate` }, o)).active,
    },
    honeytokens: {
      list: async (o) => (await call<{ honeytokens: HoneytokenView[] }>({ method: "GET", path: "/honeytokens" }, o)).honeytokens,
      get: async (id, o) => (await call<{ honeytoken: HoneytokenView }>({ method: "GET", path: `/honeytokens/${seg(id)}` }, o)).honeytoken,
      plant: (request, o) => call({ method: "POST", path: "/honeytokens", body: request }, o),
      retire: async (id, o) => (await call<{ honeytoken: HoneytokenView }>({ method: "POST", path: `/honeytokens/${seg(id)}/retire` }, o)).honeytoken,
    },
    compliance: {
      evidence: async (query, o) => {
        const answer = await call<{ bytes: Buffer; headers: Record<string, string | string[] | undefined> }>({ method: "GET", path: "/compliance/evidence", query: { framework: query.framework, from: iso(query.from), to: iso(query.to) }, binary: true }, o);
        const sha256 = answer.headers["x-hackerpot-evidence-sha256"];
        return { bytes: answer.bytes, sha256: typeof sha256 === "string" ? sha256 : undefined };
      },
    },
    holds: {
      list: async (query, o) => (await call<{ holds: HoldView[] }>({ method: "GET", path: "/holds", query: { state: query?.state } }, o)).holds,
      get: async (id, o) => (await call<{ hold: HoldView }>({ method: "GET", path: `/holds/${seg(id)}` }, o)).hold,
      set: async (request, o) => (await call<{ hold: HoldView }>({ method: "POST", path: "/holds", body: request }, o)).hold,
      lift: async (id, reason, o) => (await call<{ hold: HoldView }>({ method: "DELETE", path: `/holds/${seg(id)}`, query: { reason } }, o)).hold,
    },
    privacy: {
      export: (ip, o) => call({ method: "GET", path: `/privacy/subjects/${seg(ip)}`, query: { by: o?.by }, tenant: true }, o),
      erase: (ip, o) => call({ method: "DELETE", path: `/privacy/subjects/${seg(ip)}`, query: { by: o?.by }, tenant: true, accept: [207] }, o),
    },
    stream,
  };
}
