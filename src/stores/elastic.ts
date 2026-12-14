import net from "node:net";
import { applyQuery } from "./query.js";
import type { ActiveHold, HoldCheck } from "../holds/index.js";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import { usableScore } from "./scores.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";
import { ecsStoreDocument, hitFromEcs, isEcsDocument } from "../notify/siem.js";

/** How documents are laid out in the index. */
export type ElasticSchema = "native" | "ecs";

/**
 * The mappings an ECS-schema index is created with, and the index template that carries them.
 *
 * Public so an operator who manages templates themselves (an ILM policy, a data stream, a
 * cluster where the honeypot's key may not create templates) can install exactly what the
 * store would have, rather than reverse-engineering it from a running index.
 *
 * `hackerpot.headers`, `hackerpot.detections` and the other open-ended objects are stored but
 * not indexed (`enabled: false`): their keys are attacker-chosen, and dynamically mapping
 * them would let a scanner sending a thousand distinct header names exhaust the index's
 * field limit and start failing every write.
 */
export const ECS_INDEX_MAPPINGS = {
  dynamic: false,
  properties: {
    "@timestamp": { type: "date" },
    message: { type: "text" },
    tags: { type: "keyword" },
    ecs: { properties: { version: { type: "keyword" } } },
    event: {
      properties: {
        kind: { type: "keyword" },
        category: { type: "keyword" },
        type: { type: "keyword" },
        action: { type: "keyword" },
        severity: { type: "long" },
        risk_score: { type: "float" },
        risk_score_norm: { type: "float" },
        id: { type: "keyword" },
        dataset: { type: "keyword" },
        module: { type: "keyword" },
        provider: { type: "keyword" },
        reason: { type: "keyword", ignore_above: 1024 },
      },
    },
    rule: { properties: { id: { type: "keyword" }, name: { type: "keyword" }, description: { type: "keyword", ignore_above: 1024 }, ruleset: { type: "keyword" } } },
    source: {
      properties: {
        ip: { type: "ip" },
        address: { type: "keyword" },
        as: { properties: { number: { type: "long" }, organization: { properties: { name: { type: "keyword" } } } } },
        geo: { properties: { country_iso_code: { type: "keyword" } } },
      },
    },
    url: { properties: { path: { type: "keyword", ignore_above: 2048 }, original: { type: "keyword", ignore_above: 2048 }, query: { type: "keyword", ignore_above: 2048 }, domain: { type: "keyword" } } },
    http: { properties: { request: { properties: { method: { type: "keyword" }, referrer: { type: "keyword", ignore_above: 2048 }, body: { properties: { content: { type: "text", index: false } } } } } } },
    user_agent: { properties: { original: { type: "keyword", ignore_above: 1024 } } },
    network: { properties: { protocol: { type: "keyword" }, transport: { type: "keyword" } } },
    observer: { properties: { type: { type: "keyword" }, product: { type: "keyword" }, vendor: { type: "keyword" }, version: { type: "keyword" } } },
    threat: {
      properties: {
        framework: { type: "keyword" },
        technique: { properties: { id: { type: "keyword" }, name: { type: "keyword" } } },
        tactic: { properties: { id: { type: "keyword" }, name: { type: "keyword" } } },
      },
    },
    hackerpot: {
      properties: {
        id: { type: "keyword" },
        score: { type: "integer" },
        total_score: { type: "integer" },
        responded_with: { type: "keyword" },
        detectors: { type: "keyword" },
        proof: { type: "boolean" },
        method: { type: "keyword" },
        path: { type: "keyword", ignore_above: 2048 },
        raw_path: { type: "keyword", ignore_above: 2048 },
        policy_rule: { type: "keyword" },
        reason: { type: "keyword", ignore_above: 1024 },
        downgraded_from: { type: "keyword" },
        confidence: { type: "float" },
        fingerprint: { type: "keyword" },
        marker: { type: "keyword" },
        ip_category: { type: "keyword" },
        shadow_detectors: { type: "keyword" },
        capture: { type: "text", index: false },
        actor: { type: "object", enabled: false },
        detections: { type: "object", enabled: false },
        shadow_detections: { type: "object", enabled: false },
        headers: { type: "object", enabled: false },
        enrichment: { type: "object", enabled: false },
        // Typed so a tenant filter is an exact term, not a match against analysed text.
        sensor: { properties: { id: { type: "keyword" }, site: { type: "keyword" }, tags: { type: "keyword" }, tenant: { type: "keyword" } } },
      },
    },
  },
} as const;

/** The composable index template an ECS-schema store installs for `index`. */
export function ecsIndexTemplate(index: string): Record<string, unknown> {
  return {
    index_patterns: [index],
    priority: 200,
    template: { mappings: ECS_INDEX_MAPPINGS },
    _meta: { description: "HackerPot incidents in Elastic Common Schema", managed_by: "hackerpot" },
  };
}

/** The field each schema keeps a query dimension in. */
const FIELDS: Record<ElasticSchema, { ip: string; timestamp: string; score: string; detector: string; fingerprint: string; tenant: string }> = {
  native: { ip: "ip", timestamp: "timestamp", score: "score", detector: "", fingerprint: "", tenant: "sensor.tenant" },
  ecs: { ip: "source.ip", timestamp: "@timestamp", score: "hackerpot.score", detector: "hackerpot.detectors", fingerprint: "hackerpot.fingerprint", tenant: "hackerpot.sensor.tenant" },
};

/**
 * A filter matching documents stamped with one of `tenants`, on the keyword field this store
 * maps and on the `.keyword` sub-field dynamic mapping gives an index created before tenants
 * existed. Either way the hits are filtered again locally, so this can only narrow what comes
 * back, never widen it.
 */
/** Terms on a field and on its dynamic `.keyword` sibling, so an index mapped either way matches. */
function keywordTerms(field: string, values: readonly string[]): unknown {
  return { bool: { should: [{ terms: { [field]: [...values] } }, { terms: { [`${field}.keyword`]: [...values] } }], minimum_should_match: 1 } };
}

/**
 * One active legal hold as an Elasticsearch filter matching the documents it covers, for the
 * sweep's `must_not`. Every selector a hold can carry has a field in both schemas; the ECS
 * schema keeps `source.ip` typed as an address, so a pseudonym token is left out there (an ECS
 * index cannot hold one).
 * @experimental
 */
export function holdFilter(hold: ActiveHold, schema: ElasticSchema): unknown {
  const ecs = schema === "ecs";
  const ipField = ecs ? "source.ip" : "ip";
  const ips = (values: ReadonlySet<string>): string[] => [...values].filter((value) => !ecs || net.isIP(value) !== 0);
  const ipTerms = (values: ReadonlySet<string>): unknown => (ecs ? { terms: { [ipField]: ips(values) } } : keywordTerms(ipField, [...values]));
  const idField = ecs ? "hackerpot.id" : "id";
  const fingerprintField = ecs ? "hackerpot.fingerprint" : "fingerprint";
  const filter: unknown[] = [];
  if (hold.ips !== undefined) filter.push(ipTerms(hold.ips));
  if (hold.fromMs !== undefined || hold.toMs !== undefined) {
    const range: Record<string, string> = {};
    if (hold.fromMs !== undefined) range["gte"] = new Date(hold.fromMs).toISOString();
    if (hold.toMs !== undefined) range["lte"] = new Date(hold.toMs).toISOString();
    filter.push({ range: { [ecs ? "@timestamp" : "timestamp"]: range } });
  }
  if (hold.incidents !== undefined) filter.push(keywordTerms(idField, [...hold.incidents]));
  if (hold.caseMembers !== undefined) {
    const m = hold.caseMembers;
    filter.push({ bool: { should: [keywordTerms(idField, [...m.incidents]), ipTerms(m.ips), keywordTerms(fingerprintField, [...m.actors])], minimum_should_match: 1 } });
  }
  const q = hold.query;
  if (q !== undefined) {
    if (q.fingerprint !== undefined) filter.push(keywordTerms(fingerprintField, [q.fingerprint]));
    if (q.detector !== undefined) filter.push(keywordTerms(ecs ? "hackerpot.detectors" : "detections.detector", [q.detector]));
    if (q.sensor !== undefined) filter.push(keywordTerms(ecs ? "hackerpot.sensor.id" : "sensor.id", [q.sensor]));
    if (q.site !== undefined) filter.push(keywordTerms(ecs ? "hackerpot.sensor.site" : "sensor.site", [q.site]));
    if (q.tenant !== undefined) filter.push(keywordTerms(ecs ? "hackerpot.sensor.tenant" : "sensor.tenant", [q.tenant]));
  }
  return { bool: { filter } };
}

function tenantFilter(field: string, tenants: readonly string[]): unknown {
  return { bool: { should: [{ terms: { [field]: [...tenants] } }, { terms: { [`${field}.keyword`]: [...tenants] } }], minimum_should_match: 1 } };
}

/** Reads a stored document in either schema, so an index holding both still lists cleanly. */
function decode(source: unknown): HoneypotHit {
  return upgradeHit(isEcsDocument(source) ? hitFromEcs(source) : (source as HoneypotHit));
}

export interface ElasticStoreOptions {
  /** Base URL of the cluster, e.g. "http://localhost:9200" (Elasticsearch or OpenSearch). */
  node: string;
  /** Index that hits are written to. Default "hackerpot-hits". */
  index?: string;
  /** API-key auth: sent as `Authorization: ApiKey <apiKey>`. */
  apiKey?: string;
  /** Basic auth: sent as `Authorization: Basic base64(username:password)`. Ignored if `apiKey` is set. */
  username?: string;
  password?: string;
  /** Max hits `list()` pulls back (most recent first, capped at 10000 by ES `size`). Default 1000. */
  maxHits?: number;
  /**
   * Make each write immediately searchable (`?refresh=wait_for`). Default false —
   * leave it off in production so indexing stays fast; turn it on in tests where you
   * read back what you just wrote.
   */
  refresh?: boolean;
  /**
   * Called when a request to the cluster fails. Writes never throw out of `record()`
   * — a honeypot must keep serving even if its log sink is down — so wire this to
   * your own alerting if you need to know the store is unreachable.
   */
  onError?: (error: Error) => void;
  /**
   * Per-request deadline, in ms. Default 10000.
   *
   * `scoreFor()` is on the **request path** — the engine awaits it for every request —
   * and `fetch` has no usable timeout of its own (undici's header timeout is measured
   * in minutes). A cluster that accepts the connection and then goes quiet therefore
   * held every evaluation open indefinitely, at the request rate the attacker chooses.
   * `HoneypotEngine.safeScore` is written to degrade to a score of 0 when the store
   * misbehaves, but a promise that never settles never reaches that catch. A deadline
   * is what turns a stalled cluster back into the failure the engine already handles.
   */
  timeoutMs?: number;
  /**
   * Document layout. `"native"` (the default) writes the incident as it is; `"ecs"` writes an
   * Elastic Common Schema 8.x document and installs a matching index template, so Kibana's
   * SIEM views and any ECS detection rule read it without an ingest pipeline. Reads decode
   * both, so the dashboard works either way.
   */
  schema?: ElasticSchema;
  /** Injected for tests; defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /**
   * Remove documents older than this many seconds. 0 (the default) keeps everything. How is
   * `retentionMode`'s choice.
   */
  retentionSeconds?: number;
  /**
   * `"delete_by_query"` (the default): a periodic `_delete_by_query` on `timestamp` older than
   * the retention age, which needs only write access to the index.
   *
   * `"ilm"`: install (and keep updated) an index lifecycle policy named `<index>-retention`
   * whose delete phase is the retention age, for an index template, data stream or rollover
   * alias to reference. It needs the `manage_ilm` privilege, and it is not attached to the
   * index here: ILM deletes whole indices, so on a single never-rolled index it would delete
   * every document at once when the index itself reached the age.
   */
  retentionMode?: "delete_by_query" | "ilm";
  /** How often the delete-by-query sweep runs. Default 300000 (5 minutes). */
  sweepIntervalMs?: number;
  /** Told what each retention sweep removed, when it removed anything. */
  onSweep?: (sweep: RetentionSweep) => void;
  /** Where "now" comes from for retention. Default `Date.now`. */
  now?: () => number;
  /**
   * Limits the delete-by-query sweep to documents stamped with this tenant, so that several
   * tenants' sensors writing one index can each keep their own retention (`[tenants.<id>]
   * retention_seconds`) without one tenant's sweep deleting another's records. Unset: the
   * sweep covers every document, as before.
   */
  retentionTenant?: string;
  /**
   * Legal holds: the delete-by-query sweep leaves out every document an active hold covers (a
   * `must_not` per hold, see `holdFilter`), and an erasure keeps held documents. ILM deletes
   * whole indices and cannot be told about a hold: with `retentionMode: "ilm"` a hold is not
   * honoured by retention, which the service warns about.
   * @experimental
   */
  holds?: HoldCheck;
  /**
   * Runs the retention sweep timer's ticks, when given: a cluster coordinator's `runExclusive`,
   * so with several replicas only the one holding the lease sweeps. A direct `sweep()` call is
   * never gated. @experimental
   */
  exclusive?: ExclusiveRunner;
}

/**
 * Documents one delete-by-query pass may remove. The request runs as one task on the
 * cluster; capping it keeps a backlog from becoming one long, heavy request, and the next
 * tick picks up where this one stopped.
 */
const SWEEP_MAX_DOCS = 10_000;
/** Most documents a subject export returns: the largest `size` a plain search allows. */
const MAX_SUBJECT_EXPORT = 10_000;
/**
 * Most documents one annotation may touch. A hit id is unique, so one is the expected count;
 * the bound is there for an index another writer filled with copies, and for the text-mapped
 * `id` of an old native index, whose candidates the script then refuses one by one.
 */
const MAX_ANNOTATED_DOCS = 100;

/**
 * Elasticsearch / OpenSearch-backed store — dependency-free, talking to the cluster's
 * REST API over `fetch`. Hits become searchable documents you can dashboard in Kibana
 * or OpenSearch Dashboards and retain far beyond an in-memory or file store. Scores are
 * computed with a `sum` aggregation over an IP's documents (no decay, matching
 * `MemoryStore`); use `RedisStore` instead if you want TTL-based score decay.
 */
export class ElasticStore implements HitStore {
  private readonly node: string;
  private readonly index: string;
  private readonly authHeader: string | undefined;
  private readonly maxHits: number;
  private readonly refresh: boolean;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly doFetch: typeof fetch;
  private readonly timeoutMs: number;
  private readonly schema: ElasticSchema;
  private readonly fields: (typeof FIELDS)[ElasticSchema];
  private ensured: Promise<void> | undefined;
  private readonly retentionSeconds: number;
  private readonly retentionMode: "delete_by_query" | "ilm";
  private readonly now: () => number;
  private readonly onSweep: ((sweep: RetentionSweep) => void) | undefined;
  private readonly stopSweeper: (() => void) | undefined;
  private policyInstalled = false;
  private readonly retentionTenant: string | undefined;
  private readonly holds: HoldCheck | undefined;
  /** Set once the cluster refused an annotation (401/403): reported once, then not tried again. */
  private annotateRefused = false;

  constructor(options: ElasticStoreOptions) {
    this.node = options.node.replace(/\/+$/, "");
    this.index = options.index ?? "hackerpot-hits";
    this.maxHits = Math.min(options.maxHits ?? 1000, 10_000);
    this.refresh = options.refresh ?? false;
    this.onError = options.onError;
    this.doFetch = options.fetch ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.schema = options.schema ?? "native";
    this.fields = FIELDS[this.schema];
    if (options.apiKey) {
      this.authHeader = `ApiKey ${options.apiKey}`;
    } else if (options.username !== undefined) {
      this.authHeader = `Basic ${Buffer.from(`${options.username}:${options.password ?? ""}`).toString("base64")}`;
    }
    this.retentionSeconds = Math.max(0, options.retentionSeconds ?? 0);
    this.retentionMode = options.retentionMode ?? "delete_by_query";
    this.retentionTenant = options.retentionTenant;
    this.holds = options.holds;
    this.now = options.now ?? Date.now;
    this.onSweep = options.onSweep;
    if (this.retentionSeconds > 0) {
      const report = (error: Error): void => this.onError?.(error);
      // The index is shared by every replica, so with several of them only one sweeps.
      const exclusive = options.exclusive;
      this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, () => (exclusive ? exclusive(() => this.sweep()) : this.sweep()), report);
    }
  }

  /** Stops the retention sweep. The store holds no connection of its own. */
  close(): void {
    this.stopSweeper?.();
  }

  /**
   * One retention pass. With `delete_by_query`, removes up to `SWEEP_MAX_DOCS` documents older
   * than the cutoff; with `ilm`, installs the policy once (retried on every tick until it
   * succeeds) and leaves deletion to the cluster. Throws on a cluster error, which the sweeper
   * reports; the next tick tries again.
   */
  async sweep(): Promise<RetentionSweep | undefined> {
    if (this.retentionSeconds === 0) return undefined;
    if (this.retentionMode === "ilm") {
      if (this.policyInstalled) return undefined;
      const res = await this.request("PUT", `/_ilm/policy/${this.index}-retention`, {
        policy: { phases: { hot: { min_age: "0ms", actions: {} }, delete: { min_age: `${this.retentionSeconds}s`, actions: { delete: {} } } } },
      });
      if (!res.ok) throw new Error(`ILM policy install failed: ${res.status} ${await res.text()}`);
      this.policyInstalled = true;
      return undefined;
    }
    const cutoff = new Date(this.now() - this.retentionSeconds * 1000).toISOString();
    // The schema's own timestamp field: an ECS index has `@timestamp` and no `timestamp`, and a
    // range on a field the index does not map matches nothing, so the sweep used to report
    // nothing to expire there and keep every document for ever.
    const age = { range: { [this.fields.timestamp]: { lt: cutoff } } };
    // Documents an active legal hold covers are left out of the delete.
    const held = this.holds?.hasActive() ? this.holds.active().map((hold) => holdFilter(hold, this.schema)) : [];
    const query =
      this.retentionTenant === undefined && held.length === 0
        ? age
        : { bool: { filter: [age, ...(this.retentionTenant !== undefined ? [tenantFilter(this.fields.tenant, [this.retentionTenant])] : [])], ...(held.length > 0 ? { must_not: held } : {}) } };
    const res = await this.request("POST", `/${this.index}/_delete_by_query?conflicts=proceed&max_docs=${SWEEP_MAX_DOCS}`, { query });
    // No index yet means nothing to expire.
    if (res.status === 404) return undefined;
    if (!res.ok) throw new Error(`retention delete_by_query failed: ${res.status} ${await res.text()}`);
    const json = (await res.json()) as { deleted?: number };
    const removed = Number(json.deleted) || 0;
    if (removed === 0) return undefined;
    const report: RetentionSweep = { store: "elastic", removedHits: removed, removedScores: 0, cutoff };
    this.onSweep?.(report);
    return report;
  }

  /**
   * Every document from `ip`, oldest first, up to 10 000. Unlike the other reads this one
   * throws on a cluster error: an access request answered with "nothing" because the cluster
   * was down would be a wrong answer, not a degraded one.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    await this.ensureIndex();
    // Fields and decoding by schema, as every other read does: in an ECS index the sort on
    // `timestamp` failed the export outright, and the documents need translating back.
    const res = await this.request("POST", `/${this.index}/_search`, {
      size: MAX_SUBJECT_EXPORT,
      sort: [{ [this.fields.timestamp]: "asc" }],
      track_total_hits: true,
      query: { term: { [this.fields.ip]: ip } },
    });
    if (!res.ok) throw new Error(`subject export failed: ${res.status} ${await res.text()}`);
    const json = (await res.json()) as { hits?: { total?: { value?: number } | number; hits?: Array<{ _source: unknown }> } };
    const hits = (json.hits?.hits ?? []).map((h) => decode(h._source));
    const total = typeof json.hits?.total === "number" ? json.hits.total : (json.hits?.total?.value ?? hits.length);
    return [{ store: "elastic", hits, truncated: total > hits.length }];
  }

  /**
   * Deletes every document from `ip` with `_delete_by_query`, refreshing first so documents
   * written moments ago are included. Scores are aggregations over those same documents, so
   * nothing else holds the address. Throws on a cluster error, for the reason `exportSubject`
   * does.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    // delete_by_query works on a point-in-time snapshot of what is searchable, so an
    // unrefreshed write from a moment ago would survive without this.
    const refreshed = await this.request("POST", `/${this.index}/_refresh`);
    if (refreshed.status === 404) return [{ store: "elastic", removed: 0, scores: 0 }];
    // `source.ip` in an ECS index. A term on `ip` there matched nothing, so an erasure reported
    // zero documents removed and left every one of them in place.
    const subject = { term: { [this.fields.ip]: ip } };
    // Defence in depth: `SubjectRequests` refuses an erasure of held data before it gets here.
    const held = this.holds?.hasActive() ? this.holds.active().map((hold) => holdFilter(hold, this.schema)) : [];
    const res = await this.request("POST", `/${this.index}/_delete_by_query?conflicts=proceed&refresh=true`, { query: held.length === 0 ? subject : { bool: { filter: [subject], must_not: held } } });
    if (res.status === 404) return [{ store: "elastic", removed: 0, scores: 0 }];
    if (!res.ok) throw new Error(`subject erasure failed: ${res.status} ${await res.text()}`);
    const json = (await res.json()) as { deleted?: number; failures?: unknown[]; version_conflicts?: number };
    const report: SubjectErasure = { store: "elastic", removed: Number(json.deleted) || 0, scores: 0 };
    const missed = (Array.isArray(json.failures) ? json.failures.length : 0) + (Number(json.version_conflicts) || 0);
    if (missed > 0) report.errors = [`${missed} document(s) could not be deleted; run the erasure again`];
    return [report];
  }

  /**
   * Every pseudonym in the index's `ip` field, through a paged composite aggregation, at most
   * `limit`. Native schema only: the ECS schema types `source.ip` as an IP, which a token is not.
   */
  async pseudonymTokens(limit: number): Promise<Set<string>> {
    if (this.schema !== "native") throw new Error("the ECS schema keeps source.ip typed as an IP address, which cannot hold a pseudonym; there is nothing to rekey");
    const found = new Set<string>();
    let after: Record<string, unknown> | undefined;
    while (found.size < limit) {
      const res = await this.request("POST", `/${this.index}/_search`, {
        size: 0,
        query: { prefix: { ip: "ph:" } },
        aggs: { tokens: { composite: { size: 1000, sources: [{ ip: { terms: { field: "ip" } } }], ...(after ? { after } : {}) } } },
      });
      if (res.status === 404) return found;
      if (!res.ok) throw new Error(`token listing failed: ${res.status}`);
      const json = (await res.json()) as { aggregations?: { tokens?: { buckets?: Array<{ key?: { ip?: unknown } }>; after_key?: Record<string, unknown> } } };
      const buckets = json.aggregations?.tokens?.buckets ?? [];
      for (const bucket of buckets) if (typeof bucket.key?.ip === "string" && found.size < limit) found.add(bucket.key.ip);
      after = json.aggregations?.tokens?.after_key;
      if (buckets.length === 0 || after === undefined) break;
    }
    return found;
  }

  /**
   * Rewrites `ip` from old tokens to new with `_update_by_query`, 500 tokens a request. Only the
   * `ip` field: an address quoted inside a detection summary keeps its old token. Idempotent, so
   * a run that stops part-way is finished by running it again.
   */
  async remapPseudonyms(mapping: ReadonlyMap<string, string>): Promise<{ updated: number; failures: number }> {
    if (this.schema !== "native") throw new Error("the ECS schema keeps source.ip typed as an IP address, which cannot hold a pseudonym; there is nothing to rekey");
    const entries = [...mapping];
    let updated = 0;
    let failures = 0;
    for (let i = 0; i < entries.length; i += 500) {
      const batch = Object.fromEntries(entries.slice(i, i + 500));
      const res = await this.request("POST", `/${this.index}/_update_by_query?conflicts=proceed&refresh=true`, {
        query: { terms: { ip: Object.keys(batch) } },
        script: { lang: "painless", source: "def next = params.m.get(ctx._source.ip); if (next != null) { ctx._source.ip = next } else { ctx.op = 'noop' }", params: { m: batch } },
      });
      if (res.status === 404) return { updated, failures };
      if (!res.ok) throw new Error(`rekey update_by_query failed: ${res.status}`);
      const json = (await res.json()) as { updated?: number; failures?: unknown[]; version_conflicts?: number };
      updated += Number(json.updated) || 0;
      failures += (Array.isArray(json.failures) ? json.failures.length : 0) + (Number(json.version_conflicts) || 0);
    }
    return { updated, failures };
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.authHeader) h["Authorization"] = this.authHeader;
    return h;
  }

  private async request(method: string, path: string, body?: unknown): Promise<Response> {
    const res = await this.doFetch(`${this.node}${path}`, {
      method,
      headers: this.headers(),
      signal: AbortSignal.timeout(this.timeoutMs),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return res;
  }

  /** Create the index with a mapping (ip/timestamp typed for term + range queries) once. */
  private ensureIndex(): Promise<void> {
    if (!this.ensured) {
      this.ensured = (async () => {
        if (this.schema === "ecs") return this.ensureEcsIndex();
        const res = await this.request("PUT", `/${this.index}`, {
          mappings: {
            properties: {
              ip: { type: "keyword" },
              timestamp: { type: "date" },
              method: { type: "keyword" },
              path: { type: "keyword" },
              score: { type: "integer" },
              totalScore: { type: "integer" },
              respondedWith: { type: "keyword" },
              // Typed so a dashboard or Kibana can aggregate by sensor in a new index.
              sensor: { properties: { id: { type: "keyword" }, site: { type: "keyword" }, tags: { type: "keyword" }, tenant: { type: "keyword" } } },
            },
          },
        });
        // 400 with resource_already_exists_exception is fine — someone got there first.
        if (!res.ok && res.status !== 400) {
          throw new Error(`create index failed: ${res.status} ${await res.text()}`);
        }
      })().catch((err) => {
        // Let the next call retry rather than caching a permanent failure.
        this.ensured = undefined;
        throw err instanceof Error ? err : new Error(String(err));
      });
    }
    return this.ensured;
  }

  /**
   * The ECS index: the template first, so an index rolled over or recreated by somebody else
   * still gets the mapping, then the index itself with the same mapping.
   *
   * A refused template is reported and not fatal. The key the honeypot holds is often
   * scoped to writing its own index and nothing cluster-wide, and refusing to record over a
   * missing template would trade a convenience for the evidence.
   */
  private async ensureEcsIndex(): Promise<void> {
    try {
      const template = await this.request("PUT", `/_index_template/${encodeURIComponent(this.index)}`, ecsIndexTemplate(this.index));
      if (!template.ok) throw new Error(`index template refused: ${template.status} ${await template.text()}`);
    } catch (err) {
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
    const res = await this.request("PUT", `/${this.index}`, { mappings: ECS_INDEX_MAPPINGS });
    if (!res.ok && res.status !== 400) throw new Error(`create index failed: ${res.status} ${await res.text()}`);
  }

  async record(hit: HoneypotHit): Promise<void> {
    try {
      await this.ensureIndex();
      const qs = this.refresh ? "?refresh=wait_for" : "";
      const res = await this.request("POST", `/${this.index}/_doc${qs}`, this.schema === "ecs" ? ecsStoreDocument(hit) : hit);
      if (!res.ok) throw new Error(`index failed: ${res.status} ${await res.text()}`);
    } catch (err) {
      // Never let a logging failure take down the honeypot.
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /**
   * The most recent `maxHits` hits, **oldest first** — the same order every other
   * store returns, so a caller can rely on one contract regardless of backend.
   *
   * The query itself must stay `sort: desc`: paired with `size` that is what selects
   * *which* documents come back (the newest N rather than an arbitrary N), so the
   * ordering is reversed here rather than asked for from Elasticsearch. Sorting
   * ascending server-side would return the N oldest documents in the index, which is
   * the opposite of what every caller wants.
   */
  async list(): Promise<HoneypotHit[]> {
    try {
      await this.ensureIndex();
      const res = await this.request("POST", `/${this.index}/_search`, {
        size: this.maxHits,
        sort: [{ [this.fields.timestamp]: "desc" }],
      });
      if (!res.ok) throw new Error(`search failed: ${res.status} ${await res.text()}`);
      const json = (await res.json()) as { hits?: { hits?: Array<{ _source: unknown }> } };
      return (json.hits?.hits ?? []).map((h) => decode(h._source)).reverse();
    } catch (err) {
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
      return [];
    }
  }

  /**
   * A filtered read, pushed into the search request rather than done here.
   *
   * Only `ip` and `sinceMs` are pushed down: they are the fields this store's own
   * mapping declares (`ip` as a keyword, `timestamp` as a date), so a term/range query
   * on them is exact. `detector` and `fingerprint` are left to dynamic mapping — their
   * queryable form depends on cluster settings this store does not control — so they
   * are matched here instead, over whatever the pushed-down filters already narrowed.
   * The answer is identical either way; only the volume moved over HTTP changes.
   *
   * That volume was the point: every management read previously pulled `maxHits`
   * documents (1000 by default) and filtered them in JS, so `/incidents?ip=X&limit=10`
   * transferred a thousand documents to return ten.
   */
  async query(query: HitQuery): Promise<HoneypotHit[]> {
    try {
      await this.ensureIndex();
      const f = this.fields;
      const filters: unknown[] = [];
      if (query.ip !== undefined) filters.push({ term: { [f.ip]: query.ip } });
      if (query.sinceMs !== undefined) filters.push({ range: { [f.timestamp]: { gte: new Date(query.sinceMs).toISOString() } } });
      // The ECS mapping declares the detectors and the fingerprint as keywords, so there they
      // are exact and pushed down too; the native mapping leaves them to dynamic mapping.
      if (f.detector !== "" && query.detector !== undefined) filters.push({ term: { [f.detector]: query.detector } });
      if (f.fingerprint !== "" && query.fingerprint !== undefined) filters.push({ term: { [f.fingerprint]: query.fingerprint } });
      // Pushed down so a tenant's newest records are found in an index shared with busier
      // tenants, and still matched locally (below) because the cluster's mapping decides
      // whether the term matched exactly.
      if (query.tenants !== undefined) filters.push(tenantFilter(f.tenant, query.tenants));
      // Only a limit that needs no local filtering can be applied server-side: with a
      // client-side filter still to run, `size` would cap the candidates rather than
      // the results, and the newest N matches could fall outside the newest N documents.
      // The sensor stamp is matched here too: an index created before stamps existed maps
      // `sensor` dynamically, so a term query on it depends on cluster settings as well.
      const localFilter = (f.detector === "" && query.detector !== undefined) || (f.fingerprint === "" && query.fingerprint !== undefined) || query.sensor !== undefined || query.site !== undefined || query.tenants !== undefined;
      const size = !localFilter && query.limit !== undefined && query.limit >= 0 ? Math.min(query.limit, this.maxHits) : this.maxHits;

      const res = await this.request("POST", `/${this.index}/_search`, {
        size,
        sort: [{ [f.timestamp]: "desc" }],
        ...(filters.length > 0 ? { query: { bool: { filter: filters } } } : {}),
      });
      if (!res.ok) throw new Error(`search failed: ${res.status} ${await res.text()}`);
      const json = (await res.json()) as { hits?: { hits?: Array<{ _source: unknown }> } };
      // Descending from the cluster (that is what `size` selects on), ascending out. The
      // pushed-down filters are applied again here by `applyQuery`, which is what keeps the
      // answer identical to every other store's whatever the cluster's analysis did.
      const hits = (json.hits?.hits ?? []).map((h) => decode(h._source)).reverse();
      return applyQuery(hits, query);
    } catch (err) {
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
      return [];
    }
  }

  /**
   * Adds a late field (a reputation verdict) to a document already indexed, with an
   * `_update_by_query` on the hit's id: `id` (and its dynamic `.keyword` sub-field) in the native
   * schema, `hackerpot.id` in the ECS one, where the verdict is kept under `hackerpot.reputation`
   * as `ecsStoreDocument` writes it. Documents are indexed under ids the cluster picks, so the
   * hit's own id is found by search rather than addressed directly.
   *
   * The script checks the stored id itself before it writes, so a loose match (the analysed
   * text of an old index's `id`) can never annotate another incident. A verdict that arrives
   * before the cluster's refresh made its document searchable matches nothing; the index is
   * then refreshed once and the update tried once more, which is two requests and a refresh
   * per verdict at most, and verdicts are bounded by the reputation lookups themselves.
   *
   * A key the cluster refuses the update (401/403: a key allowed to index and search but not
   * to update) is reported once, and annotation stops for the life of the store rather than
   * logging the same refusal for every verdict. Off the request path; may reject.
   * @experimental
   */
  async annotate(id: string, patch: HitAnnotation): Promise<void> {
    if (patch.reputation === undefined || this.annotateRefused || id === "") return;
    await this.ensureIndex();
    const ecs = this.schema === "ecs";
    const body = {
      query: ecs ? { term: { "hackerpot.id": id } } : { bool: { should: [{ term: { "id.keyword": id } }, { term: { id } }], minimum_should_match: 1 } },
      script: {
        lang: "painless",
        source: ecs
          ? "if (ctx._source.hackerpot == null || ctx._source.hackerpot.id != params.id) { ctx.op = 'noop' } else { ctx._source.hackerpot.reputation = params.r }"
          : "if (ctx._source.id != params.id) { ctx.op = 'noop' } else { ctx._source.reputation = params.r }",
        params: { id, r: patch.reputation },
      },
    };
    const qs = `?conflicts=proceed&max_docs=${MAX_ANNOTATED_DOCS}${this.refresh ? "&refresh=true" : ""}`;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const res = await this.request("POST", `/${this.index}/_update_by_query${qs}`, body);
      if (res.status === 404) return;
      if (res.status === 401 || res.status === 403) {
        this.annotateRefused = true;
        throw new Error(`the cluster refused an update to ${this.index} (${res.status}); reputation verdicts will reach only incidents recorded after them. Grant the key the write privilege on the index to annotate earlier ones.`);
      }
      if (!res.ok) throw new Error(`annotate update_by_query failed: ${res.status} ${await res.text()}`);
      const json = (await res.json()) as { updated?: number; noops?: number; total?: number };
      if ((Number(json.updated) || 0) > 0 || attempt === 1) return;
      const refreshed = await this.request("POST", `/${this.index}/_refresh`);
      if (!refreshed.ok) return;
    }
  }

  async scoreFor(ip: string): Promise<number> {
    try {
      await this.ensureIndex();
      const res = await this.request("POST", `/${this.index}/_search`, {
        size: 0,
        query: { term: { [this.fields.ip]: ip } },
        aggs: { total: { sum: { field: this.fields.score } } },
      });
      if (!res.ok) throw new Error(`aggregation failed: ${res.status} ${await res.text()}`);
      const json = (await res.json()) as { aggregations?: { total?: { value?: number } } };
      // Same rail as `RedisStore.scoreFor`: this is a value parsed out of a remote
      // response, and an unusable one switches blocking off rather than degrading it.
      return usableScore(json.aggregations?.total?.value);
    } catch (err) {
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
      return 0;
    }
  }

  /**
   * Readiness: `HEAD /<index>`, under a deadline of at most two seconds. 200 (the index
   * exists) and 404 (the cluster answered and the index will be created on the first write)
   * both mean reachable. Anything else fails it, 401 and 403 included: credentials the
   * cluster refuses are credentials every write will fail with.
   *
   * Not `_cluster/health`: that needs the `monitor` cluster privilege, which an API key
   * scoped to writing one index rightly lacks, so a correctly locked-down key would read as
   * a store that is down. Never throws and never calls `onError`: a probe is not a failure
   * worth a log line per scrape.
   */
  async ping(): Promise<boolean> {
    try {
      const res = await this.doFetch(`${this.node}/${this.index}`, {
        method: "HEAD",
        headers: this.headers(),
        signal: AbortSignal.timeout(Math.min(this.timeoutMs, 2_000)),
      });
      return res.ok || res.status === 404;
    } catch {
      return false;
    }
  }
}
