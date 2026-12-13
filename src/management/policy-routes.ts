import type { PolicyActor, PolicyChanges } from "../policy/changes.js";
import { PolicyChangeError } from "../policy/changes.js";
import type { PolicyVersion } from "../policy/history.js";
import { draftSpec } from "../policy/spec.js";

/**
 * The management API's half of controlled policy changes: `/policy/versions`, `/policy/diff`,
 * `/policy/proposals` and `/policy/rollback/:id`.
 *
 * Kept out of the server's own dispatcher so the routes, their bodies and their refusals are
 * read in one place. Reads need `policy:read`, writes `policy:write` (both in
 * `DEFAULT_ROUTE_SCOPES`); the admitted key's name is who the change is attributed to and the
 * identity four-eyes approval compares, which is why each person who approves needs a key of
 * their own.
 */

/** A version without its rules, for listings. `GET /policy/versions/:id` has the rules. */
export type PolicyVersionSummary = Omit<PolicyVersion, "spec"> & { rules: number; blockThreshold: number; tarpitThreshold: number; preset?: string | undefined };

export function summarizeVersion(version: PolicyVersion): PolicyVersionSummary {
  const { spec, ...rest } = version;
  return { ...rest, rules: spec.rules.length, blockThreshold: spec.blockThreshold, tarpitThreshold: spec.tarpitThreshold, ...(spec.preset !== undefined ? { preset: spec.preset } : {}) };
}

/**
 * Who a management key is, for approval. A key's name is unique in the key ring, so it is
 * one identity — with two exceptions, where everybody holding a credential shares one name:
 * a client certificate admitted on its own, and no key at all.
 */
export function keyActor(key: string | undefined): PolicyActor {
  if (key === undefined || key === "") return { name: "", distinct: false, why: "the request carried no key to attribute it to" };
  if (key === "client-certificate") return { name: key, distinct: false, why: "every client certificate is admitted under the one name client-certificate" };
  return { name: key, distinct: true };
}

export interface PolicyRouteRequest {
  method: string;
  path: string;
  search: URLSearchParams;
  /** The admitted key's name. */
  key: string | undefined;
  /** The request body, bounded, read only for a POST. */
  body: () => Promise<string | undefined>;
}

export interface PolicyRouteAnswer {
  status: number;
  body: Record<string, unknown>;
}

/** Most versions one listing returns. */
const MAX_LIST = 500;

const ROUTES = /^\/policy\/(versions|diff|proposals|rollback)(\/.*)?$/;

/** Whether a path is one of these routes, so the server can answer them even when the feature is off. */
export function isPolicyRoute(path: string): boolean {
  return ROUTES.test(path);
}

function segment(text: string): string | undefined {
  try {
    const value = decodeURIComponent(text);
    return value.length > 0 && value.length <= 64 ? value : undefined;
  } catch {
    return undefined;
  }
}

async function jsonBody(request: PolicyRouteRequest): Promise<Record<string, unknown>> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new PolicyChangeError(400, "this endpoint takes a JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new PolicyChangeError(400, "this endpoint takes a JSON object");
  return parsed as Record<string, unknown>;
}

const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);

/**
 * Answers a policy route, or undefined when the path is not one. Never throws: refusals are
 * `{ error }` with the status the controller gave them.
 */
export async function handlePolicyRoute(request: PolicyRouteRequest, changes: PolicyChanges | undefined): Promise<PolicyRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isPolicyRoute(path)) return undefined;
  if (changes === undefined) return { status: 404, body: { error: "this management API was started without a policy history, so there are no versions or proposals here" } };
  try {
    if (method === "GET" && path === "/policy/versions") {
      const limit = Number(request.search.get("limit") ?? "");
      const versions = await changes.versions(Number.isInteger(limit) && limit > 0 ? Math.min(limit, MAX_LIST) : 100);
      return { status: 200, body: { versions: versions.map(summarizeVersion), live: changes.live?.id ?? null, backend: changes.backend } };
    }
    const versionMatch = /^\/policy\/versions\/([^/]+)$/.exec(path);
    if (method === "GET" && versionMatch) {
      const id = segment(versionMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      return { status: 200, body: { version: await changes.version(id) } };
    }
    if (method === "GET" && path === "/policy/diff") {
      const from = request.search.get("from");
      if (from === null || from === "") return { status: 400, body: { error: "name the versions to compare: ?from=<id>&to=<id> (to defaults to the live version)" } };
      const result = await changes.diff(from, request.search.get("to") ?? undefined);
      return { status: 200, body: { diff: { from: result.from.id, to: result.to.id, ...result.diff, text: result.text } } };
    }
    if (method === "GET" && path === "/policy/proposals") {
      return { status: 200, body: { proposals: await changes.proposals(), settings: changes.settings } };
    }
    const proposalMatch = /^\/policy\/proposals\/([^/]+)$/.exec(path);
    if (method === "GET" && proposalMatch) {
      const id = segment(proposalMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      return { status: 200, body: { proposal: await changes.proposal(id) } };
    }
    if (method === "POST" && path === "/policy/proposals") {
      const payload = await jsonBody(request);
      let spec: ReturnType<typeof draftSpec>;
      try {
        spec = draftSpec(payload);
      } catch (err) {
        return { status: 400, body: { error: (err as Error).message } };
      }
      const result = await changes.submit(spec, keyActor(request.key), { source: "api", ...(text(payload["reason"]) !== undefined ? { reason: text(payload["reason"])! } : {}) });
      return "applied" in result ? { status: 200, body: { version: result.applied, ...(result.unchanged ? { unchanged: true } : {}) } } : { status: 202, body: { proposal: result.proposed } };
    }
    const decideMatch = /^\/policy\/proposals\/([^/]+)\/(approve|reject)$/.exec(path);
    if (method === "POST" && decideMatch) {
      const id = segment(decideMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const note = text((await jsonBody(request))["note"]);
      const proposal = decideMatch[2] === "approve" ? await changes.approve(id, keyActor(request.key), note) : await changes.reject(id, keyActor(request.key), note);
      return { status: 200, body: { proposal } };
    }
    const rollbackMatch = /^\/policy\/rollback\/([^/]+)$/.exec(path);
    if (method === "POST" && rollbackMatch) {
      const id = segment(rollbackMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const reason = text((await jsonBody(request))["reason"]);
      const result = await changes.rollback(id, keyActor(request.key), { source: "api", ...(reason !== undefined ? { reason } : {}) });
      return "applied" in result ? { status: 200, body: { version: result.applied } } : { status: 202, body: { proposal: result.proposed } };
    }
    return { status: 405, body: { error: "no policy endpoint takes that method on that path" } };
  } catch (err) {
    if (err instanceof PolicyChangeError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
