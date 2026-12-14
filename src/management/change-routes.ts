import { ChangeControlError, type ChangeActor, type ChangeArea, type ChangeControl, type ChangeView } from "../change-control/index.js";
import { parseGrantDuration, type AccessGrant, type AccessGrants } from "../change-control/access.js";
import type { ManagementScope } from "./keys.js";
import { keyActor } from "./policy-routes.js";

/**
 * The management API's change control, time-limited access and effective-configuration routes.
 *
 * - `GET /changes`, `GET /changes/:id` — pending and recent changes to protected areas (`admin`).
 * - `POST /changes/:id/claim|approve|reject` `{ note, breakGlass }` — decide one (`admin`).
 * - `GET /access/grants`, `GET /access/grants/:id` — requests and grants; an identity without
 *   `admin` sees only its own (any authenticated identity).
 * - `POST /access/grants` `{ scope, duration, reason }` — ask for elevation (any authenticated identity).
 * - `POST /access/grants/:id/approve|reject|revoke` `{ note }` — decide or end one (`admin`).
 * - `GET /config/effective` — the running configuration, every credential redacted (`admin`).
 *
 * Approving (a change or a grant) needs an identity that holds `admin` itself: a grant cannot be
 * used to approve another grant, or a change, so elevation never chains into a second pair of
 * eyes that was the first pair all along.
 */

/** @experimental */
export interface ChangeRouteRequest {
  method: string;
  path: string;
  /** The admitted identity's name. */
  key: string | undefined;
  /** The scopes the identity holds itself, without any grant. */
  scopes: ReadonlySet<ManagementScope> | undefined;
  /** The grant that admitted this request, when its own scopes did not. */
  grant: string | undefined;
  body: () => Promise<string | undefined>;
}

/** @experimental */
export interface ChangeRouteAnswer {
  status: number;
  body: Record<string, unknown>;
}

/**
 * What `GET /config/effective` answers: the configuration as `hackerpot config` prints it, with
 * every credential redacted, and what change control holds.
 * @experimental
 */
export interface EffectiveConfigView {
  /** `describeConfig` of the running configuration, as an object. */
  config: Record<string, unknown>;
  configHash: string;
  source: string;
  changeControl: { enabled: boolean; areas: ChangeArea[]; pending?: { id: string; areas: ChangeArea[]; proposedAt: string } | undefined };
}

/** @experimental */
export interface ChangeRouteDependencies {
  changeControl?: ChangeControl | undefined;
  accessGrants?: AccessGrants | undefined;
  effectiveConfig?: (() => EffectiveConfigView | Promise<EffectiveConfigView>) | undefined;
}

const ROUTES = /^\/(changes|access\/grants|config\/effective)(\/.*)?$/;

/** @experimental */
export function isChangeRoute(path: string): boolean {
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

async function jsonBody(request: ChangeRouteRequest): Promise<Record<string, unknown>> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ChangeControlError(400, "this endpoint takes a JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new ChangeControlError(400, "this endpoint takes a JSON object");
  return parsed as Record<string, unknown>;
}

const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);

function actorOf(request: ChangeRouteRequest): ChangeActor {
  return { ...keyActor(request.key), ...(request.grant !== undefined ? { grant: request.grant } : {}) };
}

function refuseElevated(request: ChangeRouteRequest, what: string): void {
  if (request.grant !== undefined) throw new ChangeControlError(403, `${what} needs an identity that holds admin itself; this request was admitted through grant ${request.grant}`);
}

const isAdmin = (request: ChangeRouteRequest): boolean => request.scopes?.has("admin") === true;
const own = (request: ChangeRouteRequest, grant: AccessGrant): boolean => request.key !== undefined && grant.identity.toLowerCase() === request.key.toLowerCase();

/**
 * Answers one of these routes, or undefined when the path is not one. Refusals are `{ error }`
 * with their status; nothing here throws them.
 * @experimental
 */
export async function handleChangeRoute(request: ChangeRouteRequest, deps: ChangeRouteDependencies): Promise<ChangeRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isChangeRoute(path)) return undefined;
  try {
    if (path === "/config/effective") {
      if (method !== "GET") return { status: 405, body: { error: "GET only" } };
      if (deps.effectiveConfig === undefined) return { status: 404, body: { error: "this server was not given its configuration to describe" } };
      return { status: 200, body: { ...(await deps.effectiveConfig()) } };
    }

    if (path === "/changes" || path.startsWith("/changes/")) {
      const control = deps.changeControl;
      if (control === undefined) return { status: 404, body: { error: "change control is off: set [change_control] enabled = true" } };
      if (method === "GET" && path === "/changes") {
        control.sweep();
        const pending = control.pending();
        return { status: 200, body: { changes: control.list(), ...(pending !== undefined ? { pending: pending.id } : {}), areas: control.areas, approversMin: control.approversMin, breakGlass: control.breakGlass } };
      }
      const one = /^\/changes\/([^/]+)$/.exec(path);
      if (method === "GET" && one) {
        const id = segment(one[1]!);
        if (id === undefined) return { status: 404, body: { error: "not found" } };
        control.sweep();
        return { status: 200, body: { change: control.get(id) } };
      }
      const decide = /^\/changes\/([^/]+)\/(claim|approve|reject)$/.exec(path);
      if (method === "POST" && decide) {
        const id = segment(decide[1]!);
        if (id === undefined) return { status: 404, body: { error: "not found" } };
        const payload = await jsonBody(request);
        const note = text(payload["note"]);
        let change: ChangeView;
        if (decide[2] === "claim") change = control.claim(id, actorOf(request), note);
        else if (decide[2] === "reject") change = control.reject(id, actorOf(request), note);
        else {
          refuseElevated(request, "approving a change");
          change = control.approve(id, actorOf(request), note, { breakGlass: payload["breakGlass"] === true });
        }
        return { status: 200, body: { change } };
      }
      return { status: 405, body: { error: "no change-control endpoint takes that method on that path" } };
    }

    const grants = deps.accessGrants;
    if (grants === undefined) return { status: 404, body: { error: "time-limited access is off: set [access] enabled = true" } };
    if (method === "GET" && path === "/access/grants") {
      const all = grants.list();
      return { status: 200, body: { grants: isAdmin(request) ? all : all.filter((grant) => own(request, grant)), maxDurationSeconds: grants.maxDurationSeconds } };
    }
    if (method === "POST" && path === "/access/grants") {
      // Asking while elevated would let a grant extend itself.
      if (request.grant !== undefined) throw new ChangeControlError(403, `this request was admitted through grant ${request.grant}; ask with the identity's own scopes`);
      const payload = await jsonBody(request);
      const scope = text(payload["scope"]);
      if (scope === undefined) return { status: 400, body: { error: 'name the scope: { "scope": "admin", "duration": "30m", "reason": "…" }' } };
      const duration = parseGrantDuration(payload["duration"]);
      if (duration === undefined) return { status: 400, body: { error: 'duration must be a number of seconds or a string such as "30m" or "2h"' } };
      return { status: 202, body: { grant: grants.request(actorOf(request), request.scopes ?? new Set(), scope, duration, text(payload["reason"])) } };
    }
    const one = /^\/access\/grants\/([^/]+)$/.exec(path);
    if (method === "GET" && one) {
      const id = segment(one[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const grant = grants.get(id);
      // Another identity's grant is "not found" rather than "forbidden": its existence is not this caller's business.
      if (!isAdmin(request) && !own(request, grant)) return { status: 404, body: { error: `no grant ${id}` } };
      return { status: 200, body: { grant } };
    }
    const decide = /^\/access\/grants\/([^/]+)\/(approve|reject|revoke)$/.exec(path);
    if (method === "POST" && decide) {
      const id = segment(decide[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      if (decide[2] === "approve") refuseElevated(request, "approving a grant");
      const note = text((await jsonBody(request))["note"]);
      const actor = actorOf(request);
      const grant = decide[2] === "approve" ? grants.approve(id, actor, note) : decide[2] === "reject" ? grants.reject(id, actor, note) : grants.revoke(id, actor, note);
      return { status: 200, body: { grant } };
    }
    return { status: 405, body: { error: "no access endpoint takes that method on that path" } };
  } catch (err) {
    if (err instanceof ChangeControlError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
