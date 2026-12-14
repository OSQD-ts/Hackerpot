import type { PolicyActor, PolicyChanges } from "../policy/changes.js";
import { PolicyChangeError } from "../policy/changes.js";
import { summarizeVersion } from "../management/policy-routes.js";
import type { DashboardIdentity } from "./types.js";

/**
 * The dashboard's half of controlled policy changes: the Policy screen's history, diffs,
 * rollback and proposals.
 *
 * Reads go with the Policy screen (`previewPolicy` or `editPolicy`); approving, rejecting and
 * rolling back are `editPolicy`, which needs authentication and, by role, an `admin`. The
 * viewer's identity is who a change is attributed to, and it is the identity four-eyes
 * approval compares, so the routes say plainly when the dashboard's authentication cannot
 * tell two people apart.
 */

/**
 * Whether a dashboard identity is provably one person. Single sign-on and forward auth name a
 * person the identity provider vouches for; a named `authorize` answer is your own check's
 * word for it. Basic auth is one account, a token is one secret, and no authentication is
 * nobody: everybody behind those is the same name.
 */
export function dashboardActor(identity: DashboardIdentity): PolicyActor {
  const name = identity.name;
  if (identity.via === "oidc" || identity.via === "saml" || identity.via === "forward-auth") return { name, distinct: name !== "" };
  if (identity.via === "authorize" && name !== "") return { name, distinct: true };
  const why =
    identity.via === "basic"
      ? "this dashboard admits everybody with one username and password, so its viewers cannot be told apart"
      : identity.via === "token"
        ? "this dashboard admits everybody with one shared token, so its viewers cannot be told apart"
        : "this dashboard does not authenticate its viewers by name";
  return { name: name !== "" ? name : "dashboard", distinct: false, why };
}

export interface DashboardPolicyRequest {
  method: string;
  path: string;
  search: URLSearchParams;
  identity: DashboardIdentity;
  /** The parsed JSON body of a POST. */
  payload: Record<string, unknown>;
}

const ROUTES = /^\/api\/policy\/(versions|diff|proposals|rollback)(\/.*)?$/;

/** Whether a path is one of these routes. */
export function isPolicyChangePath(path: string): boolean {
  return ROUTES.test(path);
}

/** Whether a path is one of the writes, which need `editPolicy`. */
export function isPolicyChangeWrite(method: string, path: string): boolean {
  return method === "POST" && (/^\/api\/policy\/proposals\/[^/]+\/(approve|reject)$/.test(path) || /^\/api\/policy\/rollback\/[^/]+$/.test(path));
}

function segment(text: string): string | undefined {
  try {
    const value = decodeURIComponent(text);
    return value.length > 0 && value.length <= 64 ? value : undefined;
  } catch {
    return undefined;
  }
}

const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);

/** Answers one route; refusals are `{ error }` with the controller's status. Never throws a refusal. */
export async function handleDashboardPolicy(request: DashboardPolicyRequest, changes: PolicyChanges): Promise<{ status: number; body: Record<string, unknown> }> {
  const { method, path } = request;
  const actor = dashboardActor(request.identity);
  try {
    if (method === "GET" && path === "/api/policy/versions") {
      const versions = await changes.versions(100);
      return {
        status: 200,
        body: {
          versions: versions.map(summarizeVersion),
          live: changes.live?.id ?? null,
          backend: changes.backend,
          settings: changes.settings,
          viewer: { name: actor.name, distinct: actor.distinct, ...(actor.why !== undefined ? { why: actor.why } : {}) },
        },
      };
    }
    const versionMatch = /^\/api\/policy\/versions\/([^/]+)$/.exec(path);
    if (method === "GET" && versionMatch) {
      const id = segment(versionMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      return { status: 200, body: { version: await changes.version(id) } };
    }
    if (method === "GET" && path === "/api/policy/diff") {
      const from = request.search.get("from");
      if (from === null || from === "") return { status: 400, body: { error: "name the versions to compare: ?from=<id>&to=<id>" } };
      const result = await changes.diff(from, request.search.get("to") ?? undefined);
      return { status: 200, body: { diff: { from: result.from.id, to: result.to.id, ...result.diff, text: result.text } } };
    }
    if (method === "GET" && path === "/api/policy/proposals") {
      return { status: 200, body: { proposals: await changes.proposals() } };
    }
    const decideMatch = /^\/api\/policy\/proposals\/([^/]+)\/(approve|reject)$/.exec(path);
    if (method === "POST" && decideMatch) {
      const id = segment(decideMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const note = text(request.payload["note"]);
      const proposal = decideMatch[2] === "approve" ? await changes.approve(id, actor, note) : await changes.reject(id, actor, note);
      return { status: 200, body: { proposal } };
    }
    const rollbackMatch = /^\/api\/policy\/rollback\/([^/]+)$/.exec(path);
    if (method === "POST" && rollbackMatch) {
      const id = segment(rollbackMatch[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const reason = text(request.payload["reason"]);
      const result = await changes.rollback(id, actor, { source: "dashboard", ...(reason !== undefined ? { reason } : {}) });
      return "applied" in result ? { status: 200, body: { version: summarizeVersion(result.applied) } } : { status: 202, body: { proposal: result.proposed } };
    }
    return { status: 405, body: { error: "no policy endpoint here takes that method" } };
  } catch (err) {
    if (err instanceof PolicyChangeError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
