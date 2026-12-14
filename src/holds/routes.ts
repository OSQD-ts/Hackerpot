import { HoldError, type HoldService, type HoldState } from "./index.js";

/**
 * The management API's legal hold routes, every one `admin`:
 *
 * - `GET /holds[?state=active|lifted|expired]` — every hold, newest first.
 * - `POST /holds` `{ reason, ips?, from?, to?, case?, incidents?, query?, expires? }` — set one.
 * - `GET /holds/:id` — one hold.
 * - `DELETE /holds/:id[?reason=]` — lift it (it stays on record as lifted).
 *
 * Not tenant-filtered: a hold is a legal instruction over the whole deployment's records, its
 * selector can reach any tenant's hits (a time range, a query), and lifting one releases them
 * all. So a tenant-bound key is refused by the route table, and the provider sets holds.
 */

/** @experimental */
export interface HoldRouteRequest {
  method: string;
  path: string;
  search: URLSearchParams;
  /** The admitted key's name: who set or lifted the hold. */
  key: string | undefined;
  body: () => Promise<string | undefined>;
}

/** @experimental */
export interface HoldRouteAnswer {
  status: number;
  body: Record<string, unknown>;
}

const ROUTES = /^\/holds(\/.*)?$/;

/**
 * Whether a path is one of these routes.
 * @experimental
 */
export function isHoldRoute(path: string): boolean {
  return ROUTES.test(path);
}

/** Who a hold is attributed to: the admitted key, or `management-api` for a request without one. */
const actor = (key: string | undefined): string => (key !== undefined && key !== "" ? key : "management-api");

const STATES: readonly HoldState[] = ["active", "lifted", "expired"];
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
const strings = (value: unknown, what: string): string[] | undefined => {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) throw new HoldError(400, `${what} must be an array of strings`);
  return value as string[];
};

async function jsonBody(request: HoldRouteRequest): Promise<Record<string, unknown>> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HoldError(400, "this endpoint takes a JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new HoldError(400, "this endpoint takes a JSON object");
  return parsed as Record<string, unknown>;
}

/**
 * Answers a hold route, or undefined when the path is not one. Refusals are `{ error }` with
 * their status; never throws one.
 * @experimental
 */
export async function handleHoldRoute(request: HoldRouteRequest, holds: HoldService | undefined): Promise<HoldRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isHoldRoute(path)) return undefined;
  if (holds === undefined) return { status: 404, body: { error: "legal holds are off: set [holds] enabled = true" } };
  try {
    holds.refresh();
    if (method === "GET" && path === "/holds") {
      const state = request.search.get("state") ?? undefined;
      if (state !== undefined && !STATES.includes(state as HoldState)) return { status: 400, body: { error: `state must be one of ${STATES.join(", ")}` } };
      return { status: 200, body: { holds: holds.list(state as HoldState | undefined) } };
    }
    if (method === "POST" && path === "/holds") {
      const payload = await jsonBody(request);
      const query = payload["query"];
      if (query !== undefined && (typeof query !== "object" || query === null || Array.isArray(query))) throw new HoldError(400, "query must be an object");
      const hold = await holds.set({
        reason: text(payload["reason"]) ?? "",
        by: actor(request.key),
        expiresAt: text(payload["expires"]),
        ips: strings(payload["ips"], "ips"),
        from: text(payload["from"]),
        to: text(payload["to"]),
        caseId: text(payload["case"]),
        incidents: strings(payload["incidents"], "incidents"),
        query: query as Record<string, string> | undefined,
      });
      return { status: 201, body: { hold } };
    }
    const one = /^\/holds\/([^/]+)$/.exec(path);
    if (one) {
      let id: string;
      try {
        id = decodeURIComponent(one[1]!);
      } catch {
        return { status: 404, body: { error: "not found" } };
      }
      if (method === "GET") {
        const hold = holds.get(id);
        return hold === undefined ? { status: 404, body: { error: `no hold "${id.slice(0, 64)}"` } } : { status: 200, body: { hold } };
      }
      if (method === "DELETE") {
        const reason = request.search.get("reason") ?? text((await jsonBody(request))["reason"]);
        return { status: 200, body: { hold: holds.lift(id, actor(request.key), reason) } };
      }
    }
    return { status: 405, body: { error: "method not allowed" } };
  } catch (err) {
    if (err instanceof HoldError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
