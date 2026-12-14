import { KitError } from "./schema.js";
import type { DeceptionKits } from "./service.js";

/**
 * The management API's deception kit routes, all `admin` in the route table:
 *
 * - `GET /kits` — every installed kit, its versions, the active one and its history.
 * - `GET /kits/active` — the kits served now, in precedence order, and the load counters.
 * - `POST /kits/activate` `{ "kit": "name", "version": "1.2.0" }` — serve that version now.
 * - `POST /kits/:name/rollback` — go back to the version active before the current one.
 * - `POST /kits/:name/deactivate` — stop serving the kit; its versions stay installed.
 *
 * Installing is not here: a kit is read from a path on the sensor, which an API caller should
 * not be able to name. `hackerpot kits install` does it, and the next SIGHUP (or an activation
 * here) picks it up. Every route is process-wide, so a tenant-bound key is refused.
 */

/** @experimental */
export interface KitRouteRequest {
  method: string;
  path: string;
  /** The admitted key's name. */
  key: string | undefined;
  /** The request body, bounded, read only for a POST. */
  body: () => Promise<string | undefined>;
}

/** @experimental */
export interface KitRouteAnswer {
  status: number;
  body: Record<string, unknown>;
}

const ROUTES = /^\/kits(\/.*)?$/;
/** Who the operator log credits: the admitted key's name. */
const actorOf = (key: string | undefined): string => (key === undefined || key === "" ? "management" : key);
const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

/**
 * Whether a path is one of these routes.
 * @experimental
 */
export function isKitRoute(path: string): boolean {
  return ROUTES.test(path);
}

async function jsonBody(request: KitRouteRequest): Promise<Record<string, unknown> | undefined> {
  const raw = await request.body();
  if (raw === undefined || raw.trim() === "") return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Answers a kit route, or undefined when the path is not one. Never throws a refusal: those are
 * `{ error }` with their status.
 * @experimental
 */
export async function handleKitRoute(request: KitRouteRequest, kits: DeceptionKits | undefined): Promise<KitRouteAnswer | undefined> {
  const { method, path } = request;
  if (!isKitRoute(path)) return undefined;
  if (kits === undefined) return { status: 404, body: { error: "deception kits are off: set [kits] enabled = true" } };
  try {
    if (method === "GET" && path === "/kits") return { status: 200, body: { kits: kits.list() } };
    if (method === "GET" && path === "/kits/active") {
      return { status: 200, body: { active: kits.active().map((kit) => ({ name: kit.name, version: kit.version, priority: kit.priority, routes: kit.routes.length, honeytokens: kit.honeytokens.length, ...(kit.signer !== undefined ? { keyId: kit.signer.keyId } : {}) })), counters: kits.counters() } };
    }
    if (method === "POST" && path === "/kits/activate") {
      const payload = await jsonBody(request);
      if (payload === undefined) return { status: 400, body: { error: "this endpoint takes a JSON object" } };
      const name = payload["kit"];
      const version = payload["version"];
      if (typeof name !== "string" || !NAME.test(name) || typeof version !== "string" || version === "" || version.length > 64) return { status: 400, body: { error: 'name the kit and version: { "kit": "internal-wiki", "version": "1.2.0" }' } };
      const report = kits.activate(name, version, actorOf(request.key));
      return { status: 200, body: { active: report.active } };
    }
    const action = /^\/kits\/([^/]+)\/(rollback|deactivate)$/.exec(path);
    if (method === "POST" && action) {
      const name = action[1]!;
      if (!NAME.test(name)) return { status: 404, body: { error: "not found" } };
      const report = action[2] === "rollback" ? kits.rollback(name, actorOf(request.key)) : kits.deactivate(name, actorOf(request.key));
      return { status: 200, body: { active: report.active } };
    }
    return { status: 404, body: { error: "not found" } };
  } catch (err) {
    if (err instanceof KitError) return { status: 409, body: { error: err.message } };
    throw err;
  }
}
