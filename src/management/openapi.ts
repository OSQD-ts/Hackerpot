/**
 * The management API described once, as data: every operation, its parameters, its body and
 * the schema of each answer. `buildOpenApiDocument()` turns it into an OpenAPI 3.1 document,
 * which `GET /v1/openapi.json` serves and `npm run openapi` writes to
 * `openapi/hackerpot.openapi.json`; `tests/openapi.test.ts` probes a real `ManagementServer`
 * with fixture data and validates every answer against the schema written here.
 *
 * TypeScript first, and the route table first: the scope and the tenancy of each operation are
 * not written here at all. They are looked up in `DEFAULT_ROUTE_SCOPES` with a concrete path,
 * so the document cannot say one scope while the server enforces another, and the test fails
 * for a route in the table with no operation here.
 *
 * The schemas list the fields a client may rely on and leave objects open
 * (`additionalProperties` unset): an answer may carry more than its schema names, which is
 * what lets a minor release add a field without breaking a generated client. A field a schema
 * names is checked, and a required one must be there.
 *
 * Deterministic on purpose: no version string, no host, nothing from a config. The document is
 * the same bytes for every installation of a release, which is why it can be public and why
 * the checked-in copy can be compared byte for byte.
 */
import type { JsonSchema } from "../internal/json-schema.js";
import { DEFAULT_ROUTE_SCOPES, MANAGEMENT_API_PREFIX, RouteScopes, type RouteAccess, type RouteTenancy } from "./keys.js";

export type { JsonSchema } from "../internal/json-schema.js";

/** The `info.version` of the document: the API's version, not the package's. @experimental */
export const MANAGEMENT_API_VERSION = "1.0.0";

const ref = (name: string): JsonSchema => ({ $ref: `#/components/schemas/${name}` });
const str: JsonSchema = { type: "string" };
const int: JsonSchema = { type: "integer" };
const num: JsonSchema = { type: "number" };
const bool: JsonSchema = { type: "boolean" };
const time: JsonSchema = { type: "string", format: "date-time" };
const strings: JsonSchema = { type: "array", items: str };
const looseObject: JsonSchema = { type: "object" };
const counts: JsonSchema = { type: "object", additionalProperties: int };
const obj = (properties: Record<string, JsonSchema>, required: string[] = Object.keys(properties), description?: string): JsonSchema => ({
  type: "object",
  ...(description !== undefined ? { description } : {}),
  properties,
  required,
});
const list = (items: JsonSchema): JsonSchema => ({ type: "array", items });

/**
 * Every schema an answer or a body refers to, by component name.
 * @experimental
 */
export const MANAGEMENT_SCHEMAS: Readonly<Record<string, JsonSchema>> = {
  Error: obj({ error: str }, ["error"], "Every refusal and failure: a status code and one sentence saying why."),
  Detection: obj({ detector: str, summary: str, score: num, certainty: { type: "string", enum: ["certain", "likely", "possible"] } }, ["detector", "summary", "score"]),
  SensorStamp: obj({ id: str, site: str, tenant: str, tags: strings }, ["id"]),
  Incident: obj(
    {
      id: str,
      timestamp: time,
      ip: str,
      method: str,
      path: str,
      rawPath: str,
      headers: { type: "object", additionalProperties: { type: ["string", "array"], items: str } },
      body: str,
      fingerprint: str,
      confidence: num,
      detections: list(ref("Detection")),
      shadowDetections: list(ref("Detection")),
      score: num,
      totalScore: num,
      respondedWith: str,
      rule: str,
      reason: str,
      downgradedFrom: str,
      sensor: ref("SensorStamp"),
      suppressed: str,
      alert: { const: false },
      enrichment: looseObject,
      actor: looseObject,
      honeytoken: looseObject,
      reputation: looseObject,
    },
    ["id", "timestamp", "ip", "method", "path", "headers", "detections", "score", "totalScore", "respondedWith"],
    "One captured request and what the honeypot made of it. See docs/reference/data-shapes.md.",
  ),
  TimelineEntry: obj({ timestamp: time, method: str, path: str, detectors: strings, score: num, totalScore: num, respondedWith: str }),
  Session: obj({ ip: str, score: num, incidents: int, detectors: strings, responses: strings, firstSeen: time, lastSeen: time, timeline: list(ref("TimelineEntry")) }),
  Actor: obj({ fingerprint: str, ips: strings, score: num, incidents: int, detectors: strings, firstSeen: time, lastSeen: time }),
  Stats: obj(
    { totalIncidents: int, uniqueIps: int, byDetector: counts, byResponse: counts, topOffenders: list(obj({ ip: str, score: num, incidents: int })), firstSeen: time, lastSeen: time },
    ["totalIncidents", "uniqueIps", "byDetector", "byResponse", "topOffenders"],
  ),
  IocEntry: obj({ ip: str, score: num, incidents: int, detectors: strings, firstSeen: time, lastSeen: time }),
  OperatorLogEntry: obj(
    { seq: int, ts: time, actor: str, action: str, target: str, detail: looseObject, outcome: { type: "string", enum: ["ok", "refused", "failed"] }, prev: str, hash: str },
    ["seq", "ts", "actor", "action", "outcome", "prev", "hash"],
  ),
  Sensor: obj(
    {
      id: str,
      site: str,
      tenant: str,
      tags: strings,
      version: str,
      node: str,
      startedAt: time,
      uptimeSeconds: int,
      configHash: str,
      listeners: list(obj({ name: str, address: str, protocol: str })),
      protocols: strings,
      stores: strings,
      counters: obj({ hits: int, downgrades: int, drops: int }),
      lastReload: obj({ at: time, outcome: { type: "string", enum: ["applied", "unchanged", "failed"] }, applied: strings, requiresRestart: strings }, ["at", "outcome"]),
    },
    ["id", "tags", "version", "node", "startedAt", "uptimeSeconds", "configHash", "listeners", "protocols", "stores", "counters"],
  ),
  Readiness: obj({ status: { type: "string", enum: ["ready", "unready"] }, checks: list(obj({ name: str, ok: bool })) }),
  TriageComment: obj({ id: str, author: str, at: time, text: str }),
  TriageSummary: obj(
    {
      target: str,
      kind: { type: "string", enum: ["incident", "case"] },
      status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] },
      owner: str,
      ip: str,
      detector: str,
      createdAt: time,
      updatedAt: time,
      updatedBy: str,
      commentCount: int,
    },
    ["target", "kind", "status", "createdAt", "updatedAt", "updatedBy", "commentCount"],
  ),
  TriageRecord: obj(
    {
      target: str,
      kind: { type: "string", enum: ["incident", "case"] },
      status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] },
      owner: str,
      ip: str,
      detector: str,
      createdAt: time,
      updatedAt: time,
      updatedBy: str,
      comments: list(ref("TriageComment")),
    },
    ["target", "kind", "status", "createdAt", "updatedAt", "updatedBy", "comments"],
  ),
  TriagePatch: obj({ status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }, owner: str }, []),
  CaseBreach: obj({ kind: { type: "string", enum: ["acknowledge", "resolve"] }, severity: ref("CaseSeverity"), dueAt: time, at: time, escalated: strings }),
  CaseBreachEntry: obj(
    { caseId: str, title: str, status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }, kind: { type: "string", enum: ["acknowledge", "resolve"] }, severity: ref("CaseSeverity"), dueAt: time, at: time, escalated: strings },
  ),
  CaseEvent: obj({ at: time, by: str, type: str, detail: str }, ["at", "by", "type"]),
  CaseSeverity: { type: "string", enum: ["low", "medium", "high", "critical"] },
  CaseSla: obj({ acknowledgeDue: time, resolveDue: time, remainingMs: num, breached: list({ type: "string", enum: ["acknowledge", "resolve"] }) }, ["breached"]),
  CaseSummary: obj(
    {
      id: str,
      title: str,
      severity: ref("CaseSeverity"),
      status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] },
      owner: str,
      group: str,
      tags: strings,
      tenant: str,
      incidents: strings,
      cases: strings,
      links: strings,
      mergedInto: str,
      rule: str,
      createdAt: time,
      createdBy: str,
      updatedAt: time,
      updatedBy: str,
      firstActivity: time,
      lastActivity: time,
      acknowledgedAt: time,
      resolvedAt: time,
      breaches: list(ref("CaseBreach")),
      commentCount: int,
      incidentCount: int,
      sla: ref("CaseSla"),
    },
    ["id", "title", "severity", "status", "tags", "incidents", "cases", "links", "createdAt", "updatedAt", "breaches", "sla"],
  ),
  CaseFile: obj(
    {
      id: str,
      title: str,
      severity: ref("CaseSeverity"),
      status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] },
      owner: str,
      group: str,
      tags: strings,
      tenant: str,
      incidents: strings,
      cases: strings,
      links: strings,
      mergedInto: str,
      createdAt: time,
      createdBy: str,
      updatedAt: time,
      updatedBy: str,
      breaches: list(ref("CaseBreach")),
      comments: list(ref("TriageComment")),
      timeline: list(ref("CaseEvent")),
      timelineDropped: int,
      sla: ref("CaseSla"),
    },
    ["id", "title", "severity", "status", "tags", "incidents", "cases", "links", "createdAt", "updatedAt", "breaches", "comments", "timeline", "sla"],
  ),
  CaseInput: obj(
    { title: { type: "string", maxLength: 200 }, severity: ref("CaseSeverity"), owner: str, group: str, tags: { type: "array", items: str, maxItems: 20 }, incidents: { type: "array", items: str, maxItems: 500 }, cases: strings },
    ["title"],
  ),
  CasePatch: obj(
    { title: { type: "string", maxLength: 200 }, severity: ref("CaseSeverity"), status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }, owner: str, group: str, tags: { type: "array", items: str, maxItems: 20 } },
    [],
  ),
  BlockPushEntry: obj(
    { connector: str, value: str, address: str, addedAt: int, expiresAt: int, score: num, proof: bool, detectors: strings, hit: str, state: { type: "string", enum: ["active", "queued", "removing"] } },
    ["connector", "value", "address", "addedAt", "expiresAt", "score", "proof", "detectors", "state"],
    "One address on one connector's list. Times are epoch milliseconds.",
  ),
  BlockPushConnector: obj(
    { id: str, dryRun: bool, requireProof: bool, minScore: num, ttlSeconds: int, maxEntries: int, maxCallsPerMinute: int, entries: int, queuedAdds: int, queuedRemovals: int, stats: looseObject },
    ["id", "dryRun", "requireProof", "minScore", "ttlSeconds", "maxEntries", "maxCallsPerMinute", "entries", "queuedAdds", "queuedRemovals", "stats"],
  ),
  PendingBlock: obj(
    { id: str, address: str, createdAt: time, expiresAt: time, lastSeenAt: time, score: num, proof: bool, detectors: strings, hit: str, proposedBy: str, reason: str, approvals: list(obj({ by: str, at: time })), approversMin: int },
    ["id", "address", "createdAt", "expiresAt", "lastSeenAt", "score", "proof", "detectors", "proposedBy", "reason", "approvals", "approversMin"],
    "A block waiting for approval.",
  ),
  Suppression: obj({ id: str, detector: str, path: str, address: str, fingerprint: str, reason: str, author: str, createdAt: time, expiresAt: time }, ["id", "detector", "reason", "author", "createdAt", "expiresAt"]),
  SuppressionInput: obj({ detector: str, path: str, address: str, fingerprint: str, reason: str, expiresAt: time }, ["detector", "reason", "expiresAt"]),
  PolicyRule: obj({ id: str, respondWith: str }, ["id"], "One rule, as `[[policy.rules]]` spells it in camelCase. See docs/responses/policy.md."),
  PolicySpec: obj({ blockThreshold: int, tarpitThreshold: int, preset: str, rules: list(ref("PolicyRule")) }, ["blockThreshold", "tarpitThreshold", "rules"]),
  PolicyVersionSummary: obj(
    { id: str, seq: int, createdAt: time, author: str, source: str, reason: str, hash: str, rollbackOf: str, proposal: str, approvedBy: strings, rules: int, blockThreshold: int, tarpitThreshold: int, preset: str },
    ["id", "seq", "createdAt", "author", "source", "reason", "hash", "rules", "blockThreshold", "tarpitThreshold"],
  ),
  PolicyVersion: obj(
    { id: str, seq: int, createdAt: time, author: str, source: str, reason: str, hash: str, spec: ref("PolicySpec"), rollbackOf: str, proposal: str, approvedBy: strings },
    ["id", "seq", "createdAt", "author", "source", "reason", "hash", "spec"],
  ),
  PolicyDiff: obj({ from: str, to: str, same: bool, settings: list(looseObject), added: list(looseObject), removed: list(looseObject), changed: list(looseObject), text: strings }, ["from", "to", "same", "settings", "added", "removed", "changed", "text"]),
  PolicyProposal: obj(
    {
      id: str,
      createdAt: time,
      expiresAt: time,
      author: str,
      source: str,
      reason: str,
      hash: str,
      spec: ref("PolicySpec"),
      base: str,
      rollbackOf: str,
      status: { type: "string", enum: ["pending", "approved", "rejected", "expired"] },
      approvals: list(obj({ by: str, at: time })),
      approversMin: int,
      decision: obj({ status: { type: "string", enum: ["approved", "rejected", "expired"] }, by: str, at: time, note: str, version: str }, ["status", "by", "at"]),
      version: str,
      diff: looseObject,
      diffText: strings,
      shadow: looseObject,
    },
    ["id", "createdAt", "expiresAt", "author", "source", "reason", "hash", "spec", "status", "approvals", "approversMin"],
  ),
  PolicySettings: obj({ requireApproval: bool, approversMin: int, proposalTtlMs: int, shadowMs: int, shadowSampleRate: num }),
  PolicyDraft: obj(
    { rules: list(ref("PolicyRule")), blockThreshold: { type: "integer", minimum: 0 }, tarpitThreshold: { type: "integer", minimum: 0 }, preset: str, reason: { type: "string", maxLength: 500 } },
    [],
    "A policy to put live, or to propose when four-eyes approval is on.",
  ),
  Honeytoken: obj(
    {
      id: str,
      kind: { type: "string", enum: ["aws", "database", "bearer", "url", "hostname", "document"] },
      match: { type: "string", enum: ["path", "substring", "sha256"] },
      fingerprint: str,
      location: str,
      owner: str,
      system: str,
      tags: strings,
      createdAt: time,
      expiresAt: time,
      status: { type: "string", enum: ["active", "triggered", "retired"] },
      retiredAt: time,
      firstUsedAt: time,
      lastUsedAt: time,
      uses: int,
      updatedAt: time,
    },
    ["id", "kind", "match", "fingerprint", "location", "createdAt", "status", "uses", "updatedAt"],
    "A planted token without its material.",
  ),
  HoneytokenRequest: {
    ...obj(
      {
        kind: { type: "string", enum: ["aws", "database", "bearer", "url", "hostname", "document"] },
        location: str,
        owner: str,
        system: str,
        tags: { type: "array", items: str, maxItems: 32 },
        expires: time,
        format: { type: "string", enum: ["html", "docx"] },
        title: str,
        engine: { type: "string", enum: ["postgres", "mysql"] },
        database: str,
        prefix: str,
      },
      ["kind"],
    ),
    additionalProperties: false,
  },
  CreatedHoneytoken: obj(
    { honeytoken: ref("Honeytoken"), material: { type: "object", additionalProperties: str }, snippet: str, file: obj({ name: str, contentType: str, base64: str }) },
    ["honeytoken", "material", "snippet"],
    "A token just planted, with its material: shown once, never again.",
  ),
  SubjectExport: obj({ subject: str, pseudonymized: bool, exportedAt: time, stores: list(looseObject), triage: list(ref("TriageRecord")) }, ["subject", "pseudonymized", "exportedAt", "stores"]),
  SubjectErasure: obj({ subject: str, pseudonymized: bool, erasedAt: time, stores: list(looseObject), memory: counts, errors: strings }),
  StreamMessage: {
    description: "One WebSocket message on /stream.",
    oneOf: [
      obj({ type: { const: "connected" }, ts: time }),
      obj({ type: { const: "incident" }, incident: ref("Incident") }),
      obj({ type: { const: "lagged" }, dropped: int }),
    ],
  },
};

/** A path or query parameter. */
export interface OperationParameter {
  name: string;
  in: "path" | "query";
  description: string;
  schema: JsonSchema;
  required?: boolean;
}

/** One possible answer of an operation. */
export interface OperationResponse {
  description: string;
  /** JSON answers. Omitted for a non-JSON body (see `contentType`) or none. */
  schema?: JsonSchema;
  /** Default `application/json`. */
  contentType?: string;
}

/**
 * One management operation. `path` is unversioned and uses `{name}` templates; the scope and
 * tenancy are looked up in the route table, never written here.
 * @experimental
 */
export interface ManagementOperation {
  method: "GET" | "POST" | "PATCH" | "DELETE";
  path: string;
  operationId: string;
  summary: string;
  tag: string;
  parameters?: OperationParameter[];
  body?: { schema: JsonSchema; required: boolean };
  responses: Record<number, OperationResponse>;
}

const q = (name: string, description: string, schema: JsonSchema = str): OperationParameter => ({ name, in: "query", description, schema });
const p = (name: string, description: string): OperationParameter => ({ name, in: "path", description, schema: str, required: true });
const ok = (schema: JsonSchema, description = "OK"): Record<number, OperationResponse> => ({ 200: { description, schema } });
const notFound: OperationResponse = { description: "No such resource, or the feature is off", schema: ref("Error") };
const badRequest: OperationResponse = { description: "The request is malformed", schema: ref("Error") };
const conflict: OperationResponse = { description: "The change conflicts with the current state: another tenant's incidents, or a closed or merged case", schema: ref("Error") };
const tenantParam = q("tenant", "Narrow to these tenants, comma-separated. Refused (403) when the key is not bound to every one of them.");
const TAXII_TYPE = "application/taxii+json;version=2.1";

/**
 * Every management operation, in the order the document lists them.
 * @experimental
 */
export const MANAGEMENT_OPERATIONS: readonly ManagementOperation[] = [
  { method: "GET", path: "/health", operationId: "getHealth", summary: "Liveness: the process answers", tag: "probes", responses: ok(obj({ status: { const: "ok" } })) },
  {
    method: "GET",
    path: "/ready",
    operationId: "getReady",
    summary: "Readiness: every check passes",
    tag: "probes",
    responses: { 200: { description: "Ready", schema: ref("Readiness") }, 503: { description: "Not ready", schema: ref("Readiness") } },
  },
  { method: "GET", path: "/openapi.json", operationId: "getOpenApi", summary: "This document", tag: "probes", responses: ok(looseObject, "The OpenAPI 3.1 document") },
  {
    method: "GET",
    path: "/incidents",
    operationId: "listIncidents",
    summary: "Captured incidents, most recent first",
    tag: "incidents",
    parameters: [
      q("since", "Only incidents at or after this ISO-8601 instant", time),
      q("until", "Only incidents at or before this ISO-8601 instant: the cursor for paging backwards", time),
      q("ip", "Only this source address"),
      q("detector", "Only incidents where this detector fired"),
      q("sensor", "Only incidents stamped with this sensor id"),
      q("site", "Only incidents stamped with this site"),
      q("limit", "At most this many, 1 to 1000 (default 100)", { type: "integer", minimum: 1, maximum: 1000 }),
      tenantParam,
    ],
    responses: ok(obj({ incidents: list(ref("Incident")) })),
  },
  {
    method: "GET",
    path: "/incidents/{id}",
    operationId: "getIncident",
    summary: "One incident",
    tag: "incidents",
    parameters: [p("id", "The incident id"), tenantParam],
    responses: { ...ok(obj({ incident: ref("Incident") })), 404: notFound },
  },
  { method: "GET", path: "/sessions", operationId: "listSessions", summary: "Each address's incidents as a timeline", tag: "incidents", parameters: [tenantParam], responses: ok(obj({ sessions: list(ref("Session")) })) },
  {
    method: "GET",
    path: "/sessions/{ip}",
    operationId: "getSession",
    summary: "One address's session",
    tag: "incidents",
    parameters: [p("ip", "The source address"), tenantParam],
    responses: { ...ok(obj({ session: ref("Session") })), 404: notFound },
  },
  { method: "GET", path: "/actors", operationId: "listActors", summary: "Incidents grouped by actor fingerprint", tag: "incidents", parameters: [tenantParam], responses: ok(obj({ actors: list(ref("Actor")) })) },
  {
    method: "GET",
    path: "/actors/{fingerprint}",
    operationId: "getActor",
    summary: "One actor",
    tag: "incidents",
    parameters: [p("fingerprint", "The actor fingerprint"), tenantParam],
    responses: { ...ok(obj({ actor: ref("Actor") })), 404: notFound },
  },
  {
    method: "GET",
    path: "/stream",
    operationId: "streamIncidents",
    summary: "The live feed: a WebSocket upgrade. Each message is a StreamMessage",
    tag: "incidents",
    parameters: [tenantParam],
    responses: { 101: { description: "Switching to WebSocket; messages are StreamMessage", contentType: "application/json", schema: ref("StreamMessage") } },
  },
  { method: "GET", path: "/stats", operationId: "getStats", summary: "Aggregate counts", tag: "aggregates", parameters: [tenantParam], responses: ok(ref("Stats")) },
  {
    method: "GET",
    path: "/ioc",
    operationId: "listIoc",
    summary: "Indicators: addresses with their scores",
    tag: "aggregates",
    parameters: [q("min_score", "Only addresses at or above this score", num), tenantParam],
    responses: ok(obj({ indicators: list(ref("IocEntry")) })),
  },
  {
    method: "GET",
    path: "/ioc.txt",
    operationId: "listIocText",
    summary: "Indicators as one address per line",
    tag: "aggregates",
    parameters: [q("min_score", "Only addresses at or above this score", num), tenantParam],
    responses: { 200: { description: "One address per line", contentType: "text/plain" } },
  },
  { method: "GET", path: "/metrics", operationId: "getMetrics", summary: "The Prometheus exposition", tag: "aggregates", parameters: [tenantParam], responses: { 200: { description: "Prometheus text format 0.0.4", contentType: "text/plain" } } },
  {
    method: "GET",
    path: "/oplog",
    operationId: "listOperatorLog",
    summary: "The operator log",
    tag: "operations",
    parameters: [q("since", "Only entries at or after this instant", time), q("actor", "Only this actor"), q("action", "Only this action"), q("limit", "At most this many", { type: "integer", minimum: 1 })],
    responses: { ...ok(obj({ entries: list(ref("OperatorLogEntry")) })), 404: notFound },
  },
  { method: "GET", path: "/sensor", operationId: "getSensor", summary: "This sensor: identity, version, config hash, counters", tag: "operations", parameters: [tenantParam], responses: { ...ok(obj({ sensor: ref("Sensor") })), 404: notFound } },
  {
    method: "GET",
    path: "/misp/event.json",
    operationId: "getMispEvent",
    summary: "This sensor's observations as one MISP event",
    tag: "intel",
    parameters: [q("min_score", "Only sources at or above this score", num), tenantParam],
    responses: ok(obj({ Event: looseObject })),
  },
  ...(
    [
      ["/taxii2/", "getTaxiiDiscovery", "TAXII 2.1 discovery"],
      ["/taxii2/api/", "getTaxiiApiRoot", "TAXII 2.1 API root"],
      ["/taxii2/api/collections/", "listTaxiiCollections", "TAXII 2.1 collections"],
      ["/taxii2/api/collections/{collection}/", "getTaxiiCollection", "One TAXII 2.1 collection"],
      ["/taxii2/api/collections/{collection}/objects/", "listTaxiiObjects", "A collection's STIX objects"],
      ["/taxii2/api/collections/{collection}/manifest/", "getTaxiiManifest", "A collection's manifest"],
    ] as const
  ).map(
    ([path, operationId, summary]): ManagementOperation => ({
      method: "GET",
      path,
      operationId,
      summary,
      tag: "intel",
      parameters: [...(path.includes("{collection}") ? [p("collection", "The collection id")] : []), tenantParam],
      responses: { 200: { description: "TAXII 2.1", contentType: TAXII_TYPE, schema: looseObject }, 404: notFound },
    }),
  ),
  {
    method: "GET",
    path: "/privacy/subjects/{ip}",
    operationId: "exportSubject",
    summary: "Data-subject access: every record of one address",
    tag: "privacy",
    parameters: [p("ip", "The address"), q("by", "Who the request was made for: a ticket, a DPO"), tenantParam],
    responses: { ...ok(ref("SubjectExport")), 400: badRequest, 404: notFound },
  },
  {
    method: "DELETE",
    path: "/privacy/subjects/{ip}",
    operationId: "eraseSubject",
    summary: "Data-subject erasure: every record of one address",
    tag: "privacy",
    parameters: [p("ip", "The address"), q("by", "Who the request was made for"), tenantParam],
    responses: { ...ok(ref("SubjectErasure")), 207: { description: "Erased with errors in some stores", schema: ref("SubjectErasure") }, 400: badRequest, 404: notFound },
  },
  {
    method: "GET",
    path: "/triage",
    operationId: "listTriage",
    summary: "Triage records",
    tag: "triage",
    parameters: [
      q("status", "Only this status", { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }),
      q("owner", "Only this owner"),
      q("kind", "incident or case", { type: "string", enum: ["incident", "case"] }),
      q("limit", "At most this many, up to 1000 (default 100)", { type: "integer", minimum: 1, maximum: 1000 }),
    ],
    responses: { ...ok(obj({ records: list(ref("TriageSummary")) })), 404: notFound },
  },
  {
    method: "POST",
    path: "/triage/bulk",
    operationId: "bulkTriage",
    summary: "Set status or owner on many incidents",
    tag: "triage",
    body: { schema: obj({ ids: { type: "array", items: str, maxItems: 500 }, status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }, owner: str }, ["ids"]), required: true },
    responses: { ...ok(obj({ updated: int, missing: int })), 400: badRequest, 404: notFound },
  },
  ...(["incidents", "cases"] as const).flatMap((kind): ManagementOperation[] => {
    const name = kind === "incidents" ? "Incident" : "Case";
    const param = kind === "incidents" ? p("id", "The incident id") : p("case", 'The case: "ip:<address>" or "actor:<fingerprint>"');
    const path = `/${kind}/{${param.name}}`;
    return [
      { method: "GET", path: `${path}/triage`, operationId: `get${name}Triage`, summary: `The ${name.toLowerCase()}'s triage record`, tag: "triage", parameters: [param], responses: { ...ok(obj({ triage: ref("TriageRecord") })), 404: notFound } },
      {
        method: "PATCH",
        path: `${path}/triage`,
        operationId: `update${name}Triage`,
        summary: `Set the ${name.toLowerCase()}'s status or owner`,
        tag: "triage",
        parameters: [param],
        body: { schema: ref("TriagePatch"), required: true },
        responses: { ...ok(obj({ triage: ref("TriageRecord") })), 400: badRequest, 404: notFound },
      },
      {
        method: "POST",
        path: `${path}/comments`,
        operationId: `comment${name}`,
        summary: `Comment on the ${name.toLowerCase()}`,
        tag: "triage",
        parameters: [param],
        body: { schema: obj({ text: { type: "string", maxLength: 4000 } }), required: true },
        responses: { 201: { description: "Created", schema: obj({ triage: ref("TriageRecord") }) }, 400: badRequest, 404: notFound },
      },
    ];
  }),
  {
    method: "GET",
    path: "/cases",
    operationId: "listCases",
    summary: "Explicit cases, open and severe first",
    tag: "cases",
    parameters: [
      q("status", "Only this status", { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }),
      q("open", "Only open cases", { type: "boolean" }),
      q("severity", "Only this severity", ref("CaseSeverity")),
      q("owner", "Only this owner"),
      q("group", "Only this assignee group"),
      q("tag", "Only cases with this tag"),
      q("limit", "At most this many", { type: "integer", minimum: 1 }),
    ],
    responses: { ...ok(obj({ cases: list(ref("CaseSummary")) })), 400: badRequest, 404: notFound },
  },
  {
    method: "POST",
    path: "/cases",
    operationId: "createCase",
    summary: "Open a case, optionally with incidents and implicit cases in it",
    tag: "cases",
    body: { schema: ref("CaseInput"), required: true },
    responses: { 201: { description: "Created", schema: obj({ case: ref("CaseFile") }) }, 400: badRequest, 404: notFound, 409: conflict },
  },
  {
    method: "POST",
    path: "/cases/bulk",
    operationId: "bulkCases",
    summary: "Change many cases at once",
    tag: "cases",
    body: { schema: obj({ ids: { type: "array", items: str, maxItems: 500 }, title: str, severity: ref("CaseSeverity"), status: { type: "string", enum: ["new", "acknowledged", "false_positive", "resolved"] }, owner: str, group: str, tags: strings }, ["ids"]), required: true },
    responses: { ...ok(obj({ updated: int, missing: int })), 400: badRequest, 404: notFound },
  },
  {
    method: "GET",
    path: "/cases/breaches",
    operationId: "listCaseBreaches",
    summary: "Response-time breaches across cases, most recent first",
    tag: "cases",
    parameters: [q("limit", "At most this many (default 200)", { type: "integer", minimum: 1 })],
    responses: { ...ok(obj({ breaches: list(ref("CaseBreachEntry")) })), 404: notFound },
  },
  ...((): ManagementOperation[] => {
    const param = p("caseId", 'The case id: "c_" and 16 hex characters');
    const answer = obj({ case: ref("CaseFile") });
    return [
      { method: "GET", path: "/cases/{caseId}", operationId: "getCase", summary: "One case, with its thread, timeline and targets", tag: "cases", parameters: [param], responses: { ...ok(answer), 404: notFound } },
      { method: "PATCH", path: "/cases/{caseId}", operationId: "updateCase", summary: "Change a case's fields", tag: "cases", parameters: [param], body: { schema: ref("CasePatch"), required: true }, responses: { ...ok(answer), 400: badRequest, 404: notFound, 409: conflict } },
      {
        method: "POST",
        path: "/cases/{caseId}/comments",
        operationId: "commentCaseFile",
        summary: "Comment on a case",
        tag: "cases",
        parameters: [param],
        body: { schema: obj({ text: { type: "string", maxLength: 4000 } }), required: true },
        responses: { 201: { description: "Created", schema: answer }, 400: badRequest, 404: notFound },
      },
      {
        method: "POST",
        path: "/cases/{caseId}/merge",
        operationId: "mergeIntoCase",
        summary: "Merge incidents, implicit cases and other cases into this one",
        tag: "cases",
        parameters: [param],
        body: { schema: obj({ incidents: strings, cases: strings, caseFiles: strings }, []), required: true },
        responses: { ...ok(answer), 400: badRequest, 404: notFound, 409: conflict },
      },
      {
        method: "POST",
        path: "/cases/{caseId}/split",
        operationId: "splitCase",
        summary: "Take members out of a case, optionally into a new linked one",
        tag: "cases",
        parameters: [param],
        body: { schema: obj({ incidents: strings, cases: strings, into: ref("CaseInput") }, []), required: true },
        responses: { ...ok(obj({ case: ref("CaseFile"), created: ref("CaseFile") }, ["case"])), 400: badRequest, 404: notFound, 409: conflict },
      },
      {
        method: "POST",
        path: "/cases/{caseId}/links",
        operationId: "linkCase",
        summary: "Link or unlink a related case",
        tag: "cases",
        parameters: [param],
        body: { schema: obj({ case: str, remove: bool }, ["case"]), required: true },
        responses: { ...ok(answer), 400: badRequest, 404: notFound },
      },
    ];
  })(),
  {
    method: "GET",
    path: "/blockpush",
    operationId: "getBlockPush",
    summary: "Block push: each connector's settings and counters, and the pending count",
    tag: "blockpush",
    responses: { ...ok(obj({ connectors: list(ref("BlockPushConnector")), pending: int, requireApproval: bool, approversMin: int, skipped: counts })), 404: notFound },
  },
  {
    method: "GET",
    path: "/blockpush/entries",
    operationId: "listBlockPushEntries",
    summary: "What is on each defence's list",
    tag: "blockpush",
    parameters: [q("connector", "Only this connector"), q("limit", "At most this many, up to 10000 (default 1000)", { type: "integer", minimum: 1, maximum: 10000 })],
    responses: { ...ok(obj({ entries: list(ref("BlockPushEntry")) })), 404: notFound },
  },
  {
    method: "DELETE",
    path: "/blockpush/entries/{address}",
    operationId: "unblockAddress",
    summary: "Take an address off every list now, and hold it back from being pushed again",
    tag: "blockpush",
    parameters: [p("address", "The address")],
    responses: { ...ok(obj({ address: str, connectors: strings })), 400: badRequest, 404: notFound },
  },
  { method: "GET", path: "/blockpush/pending", operationId: "listPendingBlocks", summary: "Blocks waiting for approval", tag: "blockpush", responses: { ...ok(obj({ pending: list(ref("PendingBlock")), approversMin: int })), 404: notFound } },
  {
    method: "POST",
    path: "/blockpush/pending",
    operationId: "nominateBlock",
    summary: "Nominate an address by hand; somebody else approves it",
    tag: "blockpush",
    body: { schema: obj({ address: str, reason: { type: "string", maxLength: 500 } }, ["address"]), required: true },
    responses: { 202: { description: "Waiting for approval", schema: obj({ pending: ref("PendingBlock") }) }, 400: badRequest, 403: { description: "The nomination cannot be attributed to one person, or the address may never be blocked", schema: ref("Error") }, 404: notFound, 409: conflict },
  },
  ...(["approve", "reject"] as const).map(
    (verb): ManagementOperation => ({
      method: "POST",
      path: `/blockpush/pending/{id}/${verb}`,
      operationId: `${verb}PendingBlock`,
      summary: verb === "approve" ? "Approve a pending block (a key other than the proposer's)" : "Reject a pending block",
      tag: "blockpush",
      parameters: [p("id", "The pending block's id")],
      body: { schema: obj({ note: str }, []), required: false },
      responses: { ...ok(obj({ pending: ref("PendingBlock") })), 400: badRequest, 403: { description: "The proposer cannot approve its own nomination", schema: ref("Error") }, 404: notFound, 409: conflict },
    }),
  ),
  {
    method: "GET",
    path: "/blockpush/edl.txt",
    operationId: "getBlockPushFeed",
    summary: "The plain-text blocklist a firewall polls (an EDL): one address or range per line",
    tag: "blockpush",
    responses: { 200: { description: "One entry per line, with an ETag", contentType: "text/plain" }, 304: { description: "Unchanged since the If-None-Match ETag" }, 404: notFound },
  },
  { method: "GET", path: "/suppressions", operationId: "listSuppressions", summary: "Alert suppressions", tag: "triage", responses: { ...ok(obj({ suppressions: list(ref("Suppression")) })), 404: notFound } },
  {
    method: "POST",
    path: "/suppressions",
    operationId: "createSuppression",
    summary: "Suppress alerts matching a rule",
    tag: "triage",
    body: { schema: ref("SuppressionInput"), required: true },
    responses: { 201: { description: "Created", schema: obj({ suppression: ref("Suppression") }) }, 400: badRequest, 404: notFound },
  },
  {
    method: "DELETE",
    path: "/suppressions/{id}",
    operationId: "deleteSuppression",
    summary: "Remove a suppression",
    tag: "triage",
    parameters: [p("id", "The suppression id")],
    responses: { ...ok(obj({ removed: str })), 404: notFound },
  },
  {
    method: "GET",
    path: "/policy/versions",
    operationId: "listPolicyVersions",
    summary: "Policy versions, newest first, without their rules",
    tag: "policy",
    parameters: [q("limit", "At most this many, up to 500 (default 100)", { type: "integer", minimum: 1, maximum: 500 })],
    responses: { ...ok(obj({ versions: list(ref("PolicyVersionSummary")), live: { type: ["string", "null"] }, backend: str })), 404: notFound },
  },
  {
    method: "GET",
    path: "/policy/versions/{id}",
    operationId: "getPolicyVersion",
    summary: "One version, with its rules",
    tag: "policy",
    parameters: [p("id", "The version id")],
    responses: { ...ok(obj({ version: ref("PolicyVersion") })), 404: notFound },
  },
  {
    method: "GET",
    path: "/policy/diff",
    operationId: "diffPolicyVersions",
    summary: "The difference between two versions",
    tag: "policy",
    parameters: [{ ...q("from", "The older version"), required: true }, q("to", "The newer version (default the live one)")],
    responses: { ...ok(obj({ diff: ref("PolicyDiff") })), 400: badRequest, 404: notFound },
  },
  {
    method: "GET",
    path: "/policy/proposals",
    operationId: "listPolicyProposals",
    summary: "Proposals and the approval settings",
    tag: "policy",
    responses: { ...ok(obj({ proposals: list(ref("PolicyProposal")), settings: ref("PolicySettings") })), 404: notFound },
  },
  {
    method: "GET",
    path: "/policy/proposals/{id}",
    operationId: "getPolicyProposal",
    summary: "One proposal",
    tag: "policy",
    parameters: [p("id", "The proposal id")],
    responses: { ...ok(obj({ proposal: ref("PolicyProposal") })), 404: notFound },
  },
  {
    method: "POST",
    path: "/policy/proposals",
    operationId: "proposePolicy",
    summary: "Put a policy live, or propose it when approval is required",
    tag: "policy",
    body: { schema: ref("PolicyDraft"), required: true },
    responses: {
      200: { description: "Live at once", schema: obj({ version: ref("PolicyVersion"), unchanged: bool }, ["version"]) },
      202: { description: "Waiting for approval", schema: obj({ proposal: ref("PolicyProposal") }) },
      400: badRequest,
      404: notFound,
    },
  },
  ...(["approve", "reject"] as const).map(
    (verb): ManagementOperation => ({
      method: "POST",
      path: `/policy/proposals/{id}/${verb}`,
      operationId: `${verb}PolicyProposal`,
      summary: `${verb === "approve" ? "Approve" : "Reject"} a proposal (not the proposer's own)`,
      tag: "policy",
      parameters: [p("id", "The proposal id")],
      body: { schema: obj({ note: str }, []), required: false },
      responses: { ...ok(obj({ proposal: ref("PolicyProposal") })), 400: badRequest, 404: notFound, 409: { description: "Already decided, expired, or the approver is the proposer", schema: ref("Error") } },
    }),
  ),
  {
    method: "POST",
    path: "/policy/rollback/{id}",
    operationId: "rollbackPolicy",
    summary: "Restore an earlier version's rules",
    tag: "policy",
    parameters: [p("id", "The version to restore")],
    body: { schema: obj({ reason: str }, []), required: false },
    responses: {
      200: { description: "Live at once", schema: obj({ version: ref("PolicyVersion") }) },
      202: { description: "Waiting for approval", schema: obj({ proposal: ref("PolicyProposal") }) },
      404: notFound,
    },
  },
  { method: "GET", path: "/honeytokens", operationId: "listHoneytokens", summary: "The planted-token inventory, without material", tag: "honeytokens", responses: { ...ok(obj({ honeytokens: list(ref("Honeytoken")) })), 404: notFound } },
  {
    method: "GET",
    path: "/honeytokens/{id}",
    operationId: "getHoneytoken",
    summary: "One planted token, without material",
    tag: "honeytokens",
    parameters: [p("id", "The token id")],
    responses: { ...ok(obj({ honeytoken: ref("Honeytoken") })), 404: notFound },
  },
  {
    method: "POST",
    path: "/honeytokens",
    operationId: "plantHoneytoken",
    summary: "Plant a new token; the answer carries its material, once",
    tag: "honeytokens",
    body: { schema: ref("HoneytokenRequest"), required: true },
    responses: { 201: { description: "Planted", schema: ref("CreatedHoneytoken") }, 400: badRequest, 404: notFound },
  },
  {
    method: "POST",
    path: "/honeytokens/{id}/retire",
    operationId: "retireHoneytoken",
    summary: "Stop watching a token",
    tag: "honeytokens",
    parameters: [p("id", "The token id")],
    responses: { ...ok(obj({ honeytoken: ref("Honeytoken") })), 404: notFound },
  },
];

/**
 * A concrete path for a template, to look its route up in the route table: `{id}` → `x`, and
 * `{caseId}` → a well-formed case id, because the explicit-case routes match only `c_` ids
 * (an implicit case, `ip:…`, is a triage route).
 */
export function samplePath(template: string): string {
  return template.replace(/\{caseId\}/g, "c_0000000000000000").replace(/\{[^}]+\}/g, "x");
}

/**
 * The scope and tenancy the route table gives an operation, through the same lookup the
 * server makes for a request.
 * @experimental
 */
export function operationAccess(operation: Pick<ManagementOperation, "method" | "path">, routes: RouteScopes = new RouteScopes(DEFAULT_ROUTE_SCOPES)): { access: RouteAccess; tenants: RouteTenancy } {
  return routes.lookup(operation.method, samplePath(operation.path));
}

/**
 * The OpenAPI 3.1 document for the management API. Paths are unversioned with `servers`
 * pointing at `/v1`, so a generated client calls `/v1/...`; the same routes answer without the
 * prefix as the unversioned alias.
 * @experimental
 */
export function buildOpenApiDocument(): Record<string, unknown> {
  const routes = new RouteScopes(DEFAULT_ROUTE_SCOPES);
  const paths: Record<string, Record<string, unknown>> = {};
  for (const operation of MANAGEMENT_OPERATIONS) {
    const { access, tenants } = operationAccess(operation, routes);
    const responses: Record<string, unknown> = {};
    for (const [status, answer] of Object.entries(operation.responses)) {
      const type = answer.contentType ?? "application/json";
      responses[status] = { description: answer.description, ...(answer.schema !== undefined || type !== "application/json" ? { content: { [type]: answer.schema !== undefined ? { schema: answer.schema } : {} } } : {}) };
    }
    if (access !== "public") {
      responses["401"] = { $ref: "#/components/responses/Unauthorized" };
      responses["403"] = { $ref: "#/components/responses/Forbidden" };
      responses["429"] = { $ref: "#/components/responses/Throttled" };
    }
    const entry: Record<string, unknown> = {
      operationId: operation.operationId,
      summary: operation.summary,
      tags: [operation.tag],
      ...(operation.parameters !== undefined && operation.parameters.length > 0
        ? { parameters: operation.parameters.map((param) => ({ name: param.name, in: param.in, description: param.description, required: param.required ?? param.in === "path", schema: param.schema })) }
        : {}),
      ...(operation.body !== undefined ? { requestBody: { required: operation.body.required, content: { "application/json": { schema: operation.body.schema } } } } : {}),
      responses,
      security: access === "public" ? [] : [{ bearer: [] }, { apiKey: [] }],
      "x-hackerpot-scope": access,
      "x-hackerpot-tenancy": access === "public" ? "public" : tenants,
    };
    paths[operation.path] ??= {};
    paths[operation.path]![operation.method.toLowerCase()] = entry;
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "HackerPot management API",
      version: MANAGEMENT_API_VERSION,
      description:
        "REST and a WebSocket feed over captured incidents, triage, policy versions and honeytokens, on the management listener. Every path also answers without the /v1 prefix (the unversioned alias). x-hackerpot-scope is the key scope an operation needs; x-hackerpot-tenancy says whether a tenant-bound key is filtered or refused. See docs/operations/management-api.md.",
      license: { name: "See LICENSE" },
    },
    servers: [{ url: MANAGEMENT_API_PREFIX, description: "The versioned API on this management listener" }],
    tags: [...new Set(MANAGEMENT_OPERATIONS.map((operation) => operation.tag))].map((name) => ({ name })),
    paths,
    components: {
      schemas: MANAGEMENT_SCHEMAS,
      responses: {
        Unauthorized: { description: "No key, an unknown key, an expired key or a refused client certificate", content: { "application/json": { schema: ref("Error") } } },
        Forbidden: { description: "The key lacks the scope, or is bound to tenants this route cannot be limited to", content: { "application/json": { schema: ref("Error") } } },
        Throttled: { description: "Too many failed authentications from this address; retry after Retry-After", content: { "application/json": { schema: ref("Error") } } },
      },
      securitySchemes: {
        bearer: { type: "http", scheme: "bearer", description: "Authorization: Bearer <key>" },
        apiKey: { type: "apiKey", in: "header", name: "X-API-Key" },
      },
    },
  };
}
