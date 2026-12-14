import { keyActor } from "../management/policy-routes.js";
import { PlaybookRunError, type PlaybookService } from "./service.js";

/**
 * The management API's playbook routes.
 *
 * - `GET /playbooks` — the loaded playbooks and their run counts (`incidents:read`).
 * - `GET /playbooks/runs[?playbook=&status=&limit=]` — runs, newest first; `status=active` for the unfinished (`incidents:read`).
 * - `GET /playbooks/runs/:id` — one run, step by step (`incidents:read`).
 * - `POST /playbooks/runs/:id/steps/:step/approve|reject` `{ note }` — decide a gated step (`blocks:write`).
 * - `POST /playbooks/runs/:id/cancel` `{ reason }` — stop a run (`blocks:write`).
 *
 * Process-wide, like block push and cases: a run can nominate a block on the shared edge and
 * page the operator's on-call, so a tenant-bound key is refused by the route table. Reads carry
 * the incident's address and path, so they need what reading incidents needs. The admitted key's
 * name is who a decision is attributed to, and the identity four-eyes approval compares.
 *
 * On a replica that does not lead, reads answer the runs the leader last saved, and a decision
 * is forwarded to the leader through the shared queue and answered 202: the leader checks it and
 * records it in the operator log, exactly as if it had been made there.
 */

/** @experimental */
export interface PlaybookRouteRequest {
  method: string;
  path: string;
  search: URLSearchParams;
  /** The admitted key's name. */
  key: string | undefined;
  /** The request body, bounded, read only for a POST. */
  body: () => Promise<string | undefined>;
}

/** @experimental */
export interface PlaybookRouteAnswer {
  status: number;
  body: Record<string, unknown>;
}

const ROUTES = /^\/playbooks(\/.*)?$/;

/**
 * Whether a path is one of these routes.
 * @experimental
 */
export function isPlaybookRoute(path: string): boolean {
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

async function jsonBody(request: PlaybookRouteRequest): Promise<Record<string, unknown>> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new PlaybookRunError(400, "this endpoint takes a JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new PlaybookRunError(400, "this endpoint takes a JSON object");
  return parsed as Record<string, unknown>;
}

const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);

/**
 * Answers a playbook route, or undefined when the path is not one. Never throws a refusal: those
 * are `{ error }` with their status.
 * @experimental
 */
export async function handlePlaybookRoute(request: PlaybookRouteRequest, service: PlaybookService | undefined): Promise<PlaybookRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isPlaybookRoute(path)) return undefined;
  if (service === undefined) return { status: 404, body: { error: "playbooks are off: set [playbooks] enabled = true and name the playbook files" } };
  try {
    if (method === "GET") await service.refresh();
    if (method === "GET" && path === "/playbooks") return { status: 200, body: { playbooks: service.listPlaybooks(), leader: service.leader, approversMin: service.approversMin, ...service.counters() } };
    if (method === "GET" && path === "/playbooks/runs") {
      const limit = Number(request.search.get("limit") ?? "");
      return { status: 200, body: { runs: service.listRuns({ playbook: request.search.get("playbook") ?? undefined, status: request.search.get("status") ?? undefined, limit: Number.isInteger(limit) && limit > 0 ? limit : 100 }) } };
    }
    const one = /^\/playbooks\/runs\/([^/]+)$/.exec(path);
    if (method === "GET" && one) {
      const id = segment(one[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      return { status: 200, body: { run: service.getRun(id) } };
    }
    const decide = /^\/playbooks\/runs\/([^/]+)\/steps\/([^/]+)\/(approve|reject)$/.exec(path);
    if (method === "POST" && decide) {
      const run = segment(decide[1]!);
      const step = segment(decide[2]!);
      if (run === undefined || step === undefined) return { status: 404, body: { error: "not found" } };
      const note = text((await jsonBody(request))["note"]);
      const actor = keyActor(request.key);
      const decision = decide[3] as "approve" | "reject";
      if (service.forward({ t: "decide", run, step, decision, actor, note })) return { status: 202, body: { forwarded: true, run, step, decision } };
      return { status: 200, body: { run: decision === "approve" ? service.approve(run, step, actor, note) : service.reject(run, step, actor, note) } };
    }
    const cancel = /^\/playbooks\/runs\/([^/]+)\/cancel$/.exec(path);
    if (method === "POST" && cancel) {
      const run = segment(cancel[1]!);
      if (run === undefined) return { status: 404, body: { error: "not found" } };
      const reason = text((await jsonBody(request))["reason"]);
      const actor = keyActor(request.key);
      if (service.forward({ t: "cancel", run, actor, note: reason })) return { status: 202, body: { forwarded: true, run } };
      return { status: 200, body: { run: service.cancel(run, actor.name, reason) } };
    }
    return { status: 405, body: { error: "no playbook endpoint takes that method on that path" } };
  } catch (err) {
    if (err instanceof PlaybookRunError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
