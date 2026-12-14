/**
 * Planting and retiring tokens on an operator's behalf: one implementation behind the
 * management API, the dashboard and the command line, so all three validate the same way and
 * record the same operator-log entries.
 */
import type { OperatorLog } from "../oplog.js";
import { HoneytokenGenerateError, generateHoneytoken, type GenerateHoneytokenOptions, type GeneratedHoneytoken } from "./generate.js";
import type { HoneytokenRegistry } from "./registry.js";
import { HONEYTOKEN_KINDS, honeytokenInScope, type HoneytokenKind, type HoneytokenView } from "./types.js";

/**
 * The registry plus what `[honeytokens]` supplies to every new token.
 * @experimental
 */
export interface HoneytokenAdmin {
  registry: HoneytokenRegistry;
  /** Public URL, URL prefix, DNS zone and database host from the config. A request may not override them. */
  defaults?: Pick<GenerateHoneytokenOptions, "publicUrl" | "urlPrefix" | "dnsZone" | "databaseHost">;
  operatorLog?: OperatorLog;
}

/**
 * A token just made: its view, and the material to plant, shown once.
 * @experimental
 */
export interface CreatedHoneytoken {
  honeytoken: HoneytokenView;
  material: GeneratedHoneytoken["material"];
  snippet: string;
  file?: { name: string; contentType: string; base64: string };
}

function optionalString(body: Record<string, unknown>, key: string): string | undefined {
  const value = body[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new HoneytokenGenerateError(`${key} must be a string`);
  return value;
}

/**
 * The generation options a JSON request asks for. Only the fields an operator chooses per token
 * are read; where tokens point (the public URL, the zone, the database host) comes from the
 * config, so a caller holding an admin key still cannot aim a token at somebody else's host.
 * @experimental
 */
export function parseCreateRequest(raw: unknown): Omit<GenerateHoneytokenOptions, "publicUrl" | "urlPrefix" | "dnsZone" | "databaseHost"> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new HoneytokenGenerateError("the request body must be a JSON object");
  const body = raw as Record<string, unknown>;
  const allowed = new Set(["kind", "location", "owner", "system", "tenant", "tags", "expires", "format", "title", "engine", "database", "prefix"]);
  const unknown = Object.keys(body).filter((key) => !allowed.has(key));
  if (unknown.length > 0) throw new HoneytokenGenerateError(`unknown field "${unknown[0]!.slice(0, 40)}"`);
  const kind = body["kind"];
  if (typeof kind !== "string" || !(HONEYTOKEN_KINDS as readonly string[]).includes(kind)) throw new HoneytokenGenerateError(`kind must be one of ${HONEYTOKEN_KINDS.join(", ")}`);
  const options: Omit<GenerateHoneytokenOptions, "publicUrl" | "urlPrefix" | "dnsZone" | "databaseHost"> = { kind: kind as HoneytokenKind, location: optionalString(body, "location") ?? "" };
  const owner = optionalString(body, "owner");
  if (owner !== undefined) options.owner = owner;
  const system = optionalString(body, "system");
  if (system !== undefined) options.system = system;
  const tenant = optionalString(body, "tenant");
  if (tenant !== undefined) options.tenant = tenant;
  const tags = body["tags"];
  if (tags !== undefined) {
    if (!Array.isArray(tags) || tags.length > 32 || !tags.every((tag) => typeof tag === "string")) throw new HoneytokenGenerateError("tags must be at most 32 strings");
    options.tags = tags as string[];
  }
  const expires = optionalString(body, "expires");
  if (expires !== undefined) options.expiresAt = expires;
  const format = optionalString(body, "format");
  if (format !== undefined) {
    if (format !== "html" && format !== "docx") throw new HoneytokenGenerateError('format must be "html" or "docx"');
    options.documentFormat = format;
  }
  const title = optionalString(body, "title");
  if (title !== undefined) options.documentTitle = title;
  const engine = optionalString(body, "engine");
  if (engine !== undefined) {
    if (engine !== "postgres" && engine !== "mysql") throw new HoneytokenGenerateError('engine must be "postgres" or "mysql"');
    options.databaseEngine = engine;
  }
  const database = optionalString(body, "database");
  if (database !== undefined) options.databaseName = database;
  const prefix = optionalString(body, "prefix");
  if (prefix !== undefined) options.bearerPrefix = prefix;
  return options;
}

/**
 * Thrown when a caller bound to tenants asks for a token outside them, so a route answers 403.
 * @experimental
 */
export class HoneytokenScopeError extends Error {
  override name = "HoneytokenScopeError";
}

/**
 * Makes and registers a token, and records who did. Throws on a request that cannot make one.
 *
 * `tenants` is the caller's scope when it is bound to tenants: the token must then be planted
 * for one of them. One naming no tenant is planted for the scope's only tenant, or refused when
 * the scope has several; one naming a tenant outside the scope is refused.
 * @experimental
 */
export async function createHoneytoken(admin: HoneytokenAdmin, options: Omit<GenerateHoneytokenOptions, "publicUrl" | "urlPrefix" | "dnsZone" | "databaseHost">, by: string, tenants?: ReadonlySet<string>): Promise<CreatedHoneytoken> {
  if (tenants !== undefined) {
    if (options.tenant === undefined) {
      if (tenants.size !== 1) throw new HoneytokenGenerateError("a token planted by a caller bound to several tenants must name one: give tenant");
      options = { ...options, tenant: [...tenants][0]! };
    } else if (!tenants.has(options.tenant)) {
      throw new HoneytokenScopeError("this request may not plant tokens for a tenant outside its own");
    }
  }
  const generated = generateHoneytoken({ ...options, ...(admin.defaults ?? {}) });
  const view = await admin.registry.add(generated.record);
  // The fingerprint, never the material: the operator log is retained and forwarded.
  admin.operatorLog?.record({ actor: by, action: "honeytokens.create", target: view.id, detail: { kind: view.kind, location: view.location, fingerprint: view.fingerprint, ...(view.owner !== undefined ? { owner: view.owner } : {}), ...(view.tenant !== undefined ? { tenant: view.tenant } : {}) } });
  const created: CreatedHoneytoken = { honeytoken: view, material: generated.material, snippet: generated.snippet };
  if (generated.file) created.file = { name: generated.file.name, contentType: generated.file.contentType, base64: generated.file.bytes.toString("base64") };
  return created;
}

/**
 * Retires a token and records who did. Undefined when there is no such token, or when `tenants`
 * (a bound caller's scope) does not include the token's tenant: another tenant's token is
 * answered exactly like a missing one.
 * @experimental
 */
export async function retireHoneytoken(admin: HoneytokenAdmin, id: string, by: string, tenants?: ReadonlySet<string>): Promise<HoneytokenView | undefined> {
  const held = admin.registry.get(id);
  if (held === undefined || !honeytokenInScope(held, tenants)) return undefined;
  const before = held.status;
  const view = await admin.registry.retire(id);
  if (view && before !== "retired") admin.operatorLog?.record({ actor: by, action: "honeytokens.retire", target: id, detail: { kind: view.kind, location: view.location, fingerprint: view.fingerprint, uses: view.uses } });
  return view;
}
