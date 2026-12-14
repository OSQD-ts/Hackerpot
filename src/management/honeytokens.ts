/**
 * The management API's honeytoken routes.
 *
 * `GET /honeytokens` and `GET /honeytokens/:id` list the inventory without material, at the
 * `honeytokens:read` scope: where bait is planted is worth knowing to anybody planning to avoid
 * it, so it is not folded into the aggregate `stats:read`. `POST /honeytokens` plants a new
 * token and answers with its material, once; `POST /honeytokens/:id/retire` stops watching
 * one. Both writes need `admin` and are recorded in the operator log.
 *
 * A key bound to tenants lists and reads only the tokens planted for its tenants, plants only
 * for them, and retires only theirs; another tenant's token is a 404, the same as a missing one.
 */
import type http from "node:http";
import { HoneytokenGenerateError } from "../honeytokens/generate.js";
import { HoneytokenRegistryError } from "../honeytokens/registry.js";
import { createHoneytoken, HoneytokenScopeError, parseCreateRequest, retireHoneytoken, type HoneytokenAdmin } from "../honeytokens/admin.js";
import { honeytokenInScope } from "../honeytokens/types.js";

/** Largest request body the create route reads. A token request is a few hundred bytes. */
const MAX_REQUEST_BYTES = 16 * 1024;

/** @experimental */
export interface RouteAnswer {
  status: number;
  body: unknown;
}

function readJson(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const type = String(req.headers["content-type"] ?? "").toLowerCase();
    if (!type.startsWith("application/json")) {
      reject(new HoneytokenGenerateError("the request body must be application/json"));
      req.resume();
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_REQUEST_BYTES) {
        reject(new HoneytokenGenerateError(`the request body is larger than ${MAX_REQUEST_BYTES} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(new HoneytokenGenerateError("the request body is not valid JSON"));
      }
    });
    req.on("error", reject);
  });
}

/**
 * Answers a honeytoken route, or undefined when `path` is not one.
 * @experimental
 */
export async function handleHoneytokenRoute(req: http.IncomingMessage, method: string, path: string, admin: HoneytokenAdmin | undefined, by: string, tenants?: ReadonlySet<string>): Promise<RouteAnswer | undefined> {
  if (path !== "/honeytokens" && !path.startsWith("/honeytokens/")) return undefined;
  if (!admin) return { status: 404, body: { error: "the honeytoken registry is off: set [honeytokens] enabled = true" } };
  const visible = () => admin.registry.list().filter((view) => honeytokenInScope(view, tenants));
  if (path === "/honeytokens") {
    if (method === "GET") return { status: 200, body: { honeytokens: visible() } };
    if (method === "POST") {
      try {
        const created = await createHoneytoken(admin, parseCreateRequest(await readJson(req)), by, tenants);
        return { status: 201, body: created };
      } catch (err) {
        if (err instanceof HoneytokenScopeError) return { status: 403, body: { error: err.message } };
        if (err instanceof HoneytokenGenerateError || err instanceof HoneytokenRegistryError) return { status: 400, body: { error: err.message } };
        throw err;
      }
    }
    return { status: 405, body: { error: "use GET to list honeytokens or POST to plant one" } };
  }
  const retire = /^\/honeytokens\/([A-Za-z0-9_-]{1,64})\/retire$/.exec(path);
  if (retire && method === "POST") {
    const view = await retireHoneytoken(admin, retire[1]!, by, tenants);
    return view ? { status: 200, body: { honeytoken: view } } : { status: 404, body: { error: "no honeytoken with that id" } };
  }
  const one = /^\/honeytokens\/([A-Za-z0-9_-]{1,64})$/.exec(path);
  if (one && method === "GET") {
    const record = visible().find((view) => view.id === one[1]);
    return record ? { status: 200, body: { honeytoken: record } } : { status: 404, body: { error: "no honeytoken with that id" } };
  }
  return { status: 404, body: { error: "not found" } };
}
