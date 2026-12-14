import { CaseService, type CaseIncidentRef, type CaseQuery } from "../triage/case-service.js";
import { CASE_LIMITS, isCaseSeverity, type CaseFile } from "../triage/cases.js";
import { TriageError } from "../triage/service.js";
import { isTriageStatus, TRIAGE_LIMITS } from "../triage/types.js";

/**
 * The case routes, shared by the management API (`/cases…`) and the dashboard (`/api/cases…`).
 *
 * One handler for both surfaces, so a check cannot be made on one and forgotten on the other;
 * each surface does its own authentication, scope or control check and tenant refusal first,
 * and hands this the path with its own prefix taken off.
 *
 * The paths live beside the implicit-case triage routes without colliding: an explicit case id
 * is `c_` and 16 hex characters, and an implicit one is `ip:…` or `actor:…`, so
 * `/cases/c_…/comments` is a case file's thread and `/cases/ip:…/comments` stays the triage
 * record's. Anything this handler does not claim falls through (`undefined`).
 *
 * | Method | Path | Does |
 * | --- | --- | --- |
 * | GET | `/cases` | list (`status`, `open`, `severity`, `owner`, `group`, `tag`, `limit`) |
 * | POST | `/cases` | create `{ title, severity?, owner?, group?, tags?, incidents?, cases? }` |
 * | POST | `/cases/bulk` | `{ ids, title?, severity?, status?, owner?, group?, tags? }` |
 * | GET | `/cases/breaches` | response-time breaches, most recent first |
 * | GET | `/cases/:id` | one case, with its thread, timeline and target state |
 * | PATCH | `/cases/:id` | `{ title?, severity?, status?, owner?, group?, tags? }` |
 * | POST | `/cases/:id/comments` | `{ text }` |
 * | POST | `/cases/:id/merge` | `{ incidents?, cases?, caseFiles? }` |
 * | POST | `/cases/:id/split` | `{ incidents?, cases?, into?: { title, … } }` |
 * | POST | `/cases/:id/links` | `{ case, remove? }` |
 */

/** What a surface hands the handler. @experimental */
export interface CaseRouteRequest {
  method: string;
  /** The path with the surface's prefix removed: starts with `/cases`. */
  path: string;
  search: URLSearchParams;
  /** Who is asking: a key name or a dashboard identity. Every write is attributed to it. */
  actor: string;
  /** The request body as JSON. Rejects with a `TriageError` when it is not. */
  body: () => Promise<unknown>;
  /** Looks an incident up in the surface's own hit store, for its tenant and time. */
  incident: (id: string) => Promise<{ id: string; timestamp?: string; sensor?: { tenant?: string | undefined } | undefined } | undefined>;
  /** Rewrites a case on its way out, e.g. to mask addresses on a masked dashboard. */
  shape?: (record: CaseFile) => CaseFile;
}

/** What a surface sends back. @experimental */
export interface CaseRouteAnswer {
  status: number;
  body: unknown;
}

const ID = "c_[0-9a-f]{16}";
const ONE = new RegExp(`^/cases/(${ID})$`);
const ACTION = new RegExp(`^/cases/(${ID})/(comments|merge|split|links)$`);

/**
 * True for a path this handler answers, whatever the method. A dashboard checks this first to
 * decide which section and control a request needs.
 * @experimental
 */
export function isCasePath(path: string): boolean {
  return path === "/cases" || path === "/cases/bulk" || path === "/cases/breaches" || ONE.test(path) || ACTION.test(path) || /^\/cases\/c_[^/]*(\/[a-z]+)?$/.test(path);
}

/** Incident ids from a body field, looked up; one that does not exist refuses the whole request. */
async function incidentRefs(value: unknown, lookup: CaseRouteRequest["incident"]): Promise<CaseIncidentRef[]> {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((id) => typeof id !== "string" || id === "" || id.length > 256)) throw new TriageError("incidents must be an array of incident ids");
  if (value.length > CASE_LIMITS.maxBulk) throw new TriageError(`at most ${CASE_LIMITS.maxBulk} incidents in one request, got ${value.length}`);
  const refs: CaseIncidentRef[] = [];
  for (const id of new Set(value as string[])) {
    const incident = await lookup(id);
    if (incident === undefined) throw new TriageError(`no incident with id "${id.slice(0, 64)}"`, 404);
    refs.push({ id: incident.id, tenant: incident.sensor?.tenant, at: incident.timestamp });
  }
  return refs;
}

function caseIds(value: unknown, what: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((id) => typeof id !== "string")) throw new TriageError(`${what} must be an array of case ids`);
  if (value.length > CASE_LIMITS.maxBulk) throw new TriageError(`at most ${CASE_LIMITS.maxBulk} ${what} in one request`);
  return value as string[];
}

function object(body: unknown, expected: string): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError(`expected a JSON object: ${expected}`);
  return body as Record<string, unknown>;
}

/**
 * Answers a case route, or undefined when the path is not one. Without a service every case path
 * answers 404 with the setting that turns it on.
 * @experimental
 */
export async function handleCaseRoute(request: CaseRouteRequest, cases: CaseService | undefined): Promise<CaseRouteAnswer | undefined> {
  const { method, path, search, actor } = request;
  if (!isCasePath(path)) return undefined;
  if (cases === undefined) return { status: 404, body: { error: "case management is off: set [cases] enabled = true (it needs [triage] too)" } };
  const shape = request.shape ?? ((record: CaseFile) => record);
  const full = (record: CaseFile): Record<string, unknown> => ({ ...shape(record), sla: cases.slaState(record) });
  try {
    if (path === "/cases" && method === "GET") {
      const query: CaseQuery = {};
      const status = search.get("status");
      if (status !== null) {
        if (!isTriageStatus(status)) throw new TriageError('status must be one of "new", "acknowledged", "false_positive", "resolved"');
        query.status = status;
      }
      const severity = search.get("severity");
      if (severity !== null) {
        if (!isCaseSeverity(severity)) throw new TriageError('severity must be one of "low", "medium", "high", "critical"');
        query.severity = severity;
      }
      if (search.get("open") === "1" || search.get("open") === "true") query.open = true;
      if (search.get("merged") === "1" || search.get("merged") === "true") query.merged = true;
      for (const key of ["owner", "group", "tag"] as const) {
        const value = search.get(key);
        if (value !== null) query[key] = value.slice(0, TRIAGE_LIMITS.maxFieldChars);
      }
      const limit = Number(search.get("limit") ?? "");
      query.limit = Number.isFinite(limit) && limit > 0 ? Math.min(limit, 1000) : 200;
      const listed = await cases.list(query);
      return { status: 200, body: { cases: request.shape === undefined ? listed : listed.map((entry) => ({ ...entry, ...summaryShape(shape, entry) })) } };
    }
    if (path === "/cases" && method === "POST") {
      const payload = object(await request.body(), "{ title, severity?, owner?, group?, tags?, incidents?, cases? }");
      const input = CaseService.parseInput(payload);
      const incidents = await incidentRefs(payload["incidents"], request.incident);
      const implicit = CaseService.parseImplicit(payload["cases"]);
      return { status: 201, body: { case: full(await cases.create(input, actor, { incidents, cases: implicit })) } };
    }
    if (path === "/cases/bulk" && method === "POST") {
      const payload = object(await request.body(), "{ ids, …the fields to change }");
      const ids = caseIds(payload["ids"], "ids");
      const { ids: _ids, ...rest } = payload;
      return { status: 200, body: await cases.bulk(ids, CaseService.parsePatch(rest), actor) };
    }
    if (path === "/cases/breaches" && method === "GET") {
      const limit = Number(search.get("limit") ?? "");
      return { status: 200, body: { breaches: await cases.breaches(Number.isFinite(limit) && limit > 0 ? limit : 200) } };
    }
    const one = ONE.exec(path);
    if (one) {
      const id = one[1] as string;
      if (method === "GET") return { status: 200, body: { case: full(await cases.get(id)) } };
      if (method === "PATCH") return { status: 200, body: { case: full(await cases.update(id, CaseService.parsePatch(await request.body()), actor)) } };
    }
    const action = ACTION.exec(path);
    if (action && method === "POST") {
      const id = action[1] as string;
      const verb = action[2];
      if (verb === "comments") {
        const payload = object(await request.body(), "{ text }");
        return { status: 201, body: { case: full(await cases.comment(id, payload["text"], actor)) } };
      }
      if (verb === "merge") {
        const payload = object(await request.body(), "{ incidents?, cases?, caseFiles? }");
        const incidents = await incidentRefs(payload["incidents"], request.incident);
        const implicit = CaseService.parseImplicit(payload["cases"]);
        const files = caseIds(payload["caseFiles"], "caseFiles");
        return { status: 200, body: { case: full(await cases.merge(id, { incidents, cases: implicit, caseFiles: files }, actor)) } };
      }
      if (verb === "split") {
        const payload = object(await request.body(), "{ incidents?, cases?, into? }");
        const ids = caseIds(payload["incidents"], "incidents");
        const implicit = CaseService.parseImplicit(payload["cases"]);
        const into = payload["into"] === undefined ? undefined : CaseService.parseInput(payload["into"]);
        const result = await cases.split(id, { incidents: ids.map((incident) => ({ id: incident })), cases: implicit }, actor, into);
        return { status: 200, body: { case: full(result.case), ...(result.created !== undefined ? { created: full(result.created) } : {}) } };
      }
      if (verb === "links") {
        const payload = object(await request.body(), "{ case, remove? }");
        if (typeof payload["case"] !== "string") throw new TriageError("case is required: the id of the case to link");
        return { status: 200, body: { case: full(await cases.link(id, payload["case"], actor, payload["remove"] === true)) } };
      }
    }
    if (one === null && action === null && path !== "/cases" && path !== "/cases/bulk" && path !== "/cases/breaches") return { status: 404, body: { error: 'no case with that id: a case id is "c_" and 16 hex characters' } };
    return { status: 405, body: { error: "that method is not served on this path" } };
  } catch (error) {
    if (error instanceof TriageError) return { status: error.status, body: { error: error.message } };
    throw error;
  }
}

/** The shaped fields of a listing entry: the shape works on whole cases, so it is run on a stand-in. */
function summaryShape(shape: (record: CaseFile) => CaseFile, entry: Omit<CaseFile, "comments" | "timeline">): Partial<CaseFile> {
  const shaped = shape({ ...entry, comments: [], timeline: [] });
  return { title: shaped.title, cases: shaped.cases, ...(shaped.key !== undefined ? { key: shaped.key } : {}) };
}
