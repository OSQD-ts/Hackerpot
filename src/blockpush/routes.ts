import { keyActor } from "../management/policy-routes.js";
import { BlockPushError, type BlockPushService } from "./service.js";
import type { EdlConnector } from "./edl.js";

/**
 * The management API's block push routes.
 *
 * - `GET /blockpush` — each connector's settings and counters, and the pending count (`blocks:read`).
 * - `GET /blockpush/entries[?connector=]` — what is on each list (`blocks:read`).
 * - `GET /blockpush/pending` — blocks waiting for approval (`blocks:read`).
 * - `POST /blockpush/pending` `{ address, reason }` — nominate an address by hand (`blocks:write`).
 * - `POST /blockpush/pending/:id/approve|reject` `{ note }` — decide one (`blocks:write`).
 * - `DELETE /blockpush/entries/:address` — take an address off every list now (`blocks:write`).
 * - `GET /blockpush/edl.txt` — the plain-text feed a firewall polls (`edl:read`).
 *
 * Every one of them is process-wide: a list on the edge is not one tenant's, so a tenant-bound
 * key is refused by the route table. The admitted key's name is who a nomination, an approval
 * or an unblock is attributed to, and the identity four-eyes approval compares.
 */

/** @experimental */
export interface BlockPushRouteRequest {
  method: string;
  path: string;
  search: URLSearchParams;
  /** The admitted key's name. */
  key: string | undefined;
  /** `If-None-Match`, for the feed. */
  ifNoneMatch?: string | undefined;
  /** The request body, bounded, read only for a POST. */
  body: () => Promise<string | undefined>;
}

/** @experimental */
export interface BlockPushRouteAnswer {
  status: number;
  /** JSON, or the feed's text when `text` is set. */
  body?: Record<string, unknown>;
  text?: string;
  headers?: Record<string, string>;
}

const ROUTES = /^\/blockpush(\/.*)?$/;

/**
 * Whether a path is one of these routes.
 * @experimental
 */
export function isBlockPushRoute(path: string): boolean {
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

async function jsonBody(request: BlockPushRouteRequest): Promise<Record<string, unknown>> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new BlockPushError(400, "this endpoint takes a JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new BlockPushError(400, "this endpoint takes a JSON object");
  return parsed as Record<string, unknown>;
}

const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);

/**
 * Answers a block push route, or undefined when the path is not one. Never throws a refusal:
 * those are `{ error }` with their status.
 * @experimental
 */
export async function handleBlockPushRoute(request: BlockPushRouteRequest, service: BlockPushService | undefined, edl: EdlConnector | undefined): Promise<BlockPushRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isBlockPushRoute(path)) return undefined;
  if (service === undefined) return { status: 404, body: { error: "block push is off: set [blockpush] enabled = true and turn on a connector" } };
  try {
    if (method === "GET" && path === "/blockpush/edl.txt") {
      if (edl === undefined) return { status: 404, body: { error: "the EDL feed is off: set [blockpush.edl] enabled = true" } };
      const feed = edl.feed();
      const headers: Record<string, string> = { ETag: feed.etag, "Last-Modified": new Date(feed.updatedAt).toUTCString(), "Cache-Control": "no-cache" };
      if (feed.signature !== undefined) headers["X-Hackerpot-Signature"] = feed.signature;
      if (request.ifNoneMatch !== undefined && request.ifNoneMatch.split(",").some((tag) => tag.trim() === feed.etag)) return { status: 304, text: "", headers };
      return { status: 200, text: feed.body, headers: { ...headers, "Content-Type": "text/plain; charset=utf-8" } };
    }
    if (method === "GET" && path === "/blockpush") {
      return { status: 200, body: { connectors: service.connectors(), pending: service.pending().length, requireApproval: service.requireApproval, approversMin: service.approversMin, skipped: service.skippedCounts() } };
    }
    if (method === "GET" && path === "/blockpush/entries") {
      const connector = request.search.get("connector") ?? undefined;
      if (connector !== undefined && !service.connectorIds.includes(connector)) return { status: 404, body: { error: `no connector "${connector}"; configured: ${service.connectorIds.join(", ")}` } };
      const limit = Number(request.search.get("limit") ?? "");
      return { status: 200, body: { entries: service.entries(connector, Number.isInteger(limit) && limit > 0 ? Math.min(limit, 10_000) : 1000) } };
    }
    if (method === "GET" && path === "/blockpush/pending") return { status: 200, body: { pending: service.pending(), approversMin: service.approversMin } };
    if (method === "POST" && path === "/blockpush/pending") {
      const payload = await jsonBody(request);
      const address = text(payload["address"]);
      if (address === undefined) return { status: 400, body: { error: "name the address: { \"address\": \"203.0.113.7\", \"reason\": \"…\" }" } };
      return { status: 202, body: { pending: service.nominate(address, keyActor(request.key), text(payload["reason"])) } };
    }
    const decide = /^\/blockpush\/pending\/([^/]+)\/(approve|reject)$/.exec(path);
    if (method === "POST" && decide) {
      const id = segment(decide[1]!);
      if (id === undefined) return { status: 404, body: { error: "not found" } };
      const note = text((await jsonBody(request))["note"]);
      const pending = decide[2] === "approve" ? service.approve(id, keyActor(request.key), note) : service.reject(id, keyActor(request.key), note);
      return { status: 200, body: { pending } };
    }
    const entry = /^\/blockpush\/entries\/([^/]+)$/.exec(path);
    if (method === "DELETE" && entry) {
      const address = segment(entry[1]!);
      if (address === undefined) return { status: 404, body: { error: "not found" } };
      return { status: 200, body: service.unblock(address, request.key ?? "management-api") };
    }
    return { status: 405, body: { error: "no block push endpoint takes that method on that path" } };
  } catch (err) {
    if (err instanceof BlockPushError) return { status: err.status, body: { error: err.message } };
    throw err;
  }
}
