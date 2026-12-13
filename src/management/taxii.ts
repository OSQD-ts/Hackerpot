/**
 * A read-only TAXII 2.1 server over this sensor's observations, mounted on the management API.
 *
 * TAXII is how threat-intel platforms (OpenCTI, MISP, Sentinel, most commercial TIPs) pull STIX
 * on a schedule. Serving it from the management listener means the same bind address, the same
 * keys and the same failed-auth budget as every other read: nothing new is exposed, only a new
 * shape of the data `/ioc` already serves. It is off unless `[intel.export] taxii = true`.
 *
 * One API root (`/taxii2/api/`) holding one collection, `hackerpot-indicators`, built per request
 * from the hit store (first-hand observations only, see `observations.ts`). Read only: there is
 * no way to add objects, and a write is answered 405. Every listing is paged (`limit`, at most
 * 1000) with an opaque `next` cursor, so a client cannot ask for an unbounded response.
 *
 * `date_added` is the object's `modified` timestamp: the moment that version of the object came
 * to exist. There is no separate record of when an object entered the collection, because the
 * collection is not stored; it is a view of the store. A consumer polling with `added_after`
 * therefore receives an indicator again whenever its source is seen again, which is the update
 * it wants.
 */
import { collectObservations, resolveIntelExportOptions, type IntelExportOptions, type ResolvedIntelExportOptions } from "../intel/observations.js";
import { buildStixObjects, type StixObject } from "../intel/stix.js";
import { uuidv5 } from "../internal/uuid.js";
import type { HitStore } from "../types.js";

/**
 * The scope every TAXII and MISP export route requires once per-key scopes exist. Until then
 * these routes take any configured management key, exactly like `/ioc`.
 *
 * @experimental
 */
export const INTEL_EXPORT_SCOPE = "ioc:read";

/** @experimental */
export const TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1";
/** @experimental */
export const STIX_MEDIA_TYPE = "application/stix+json;version=2.1";

/**
 * The collection's alias; its id is a UUID derived from this.
 *
 * @experimental
 */
export const TAXII_COLLECTION_ALIAS = "hackerpot-indicators";

/**
 * Objects per page when the client does not say, and the most it may ask for.
 *
 * @experimental
 */
export const TAXII_DEFAULT_LIMIT = 100;
/** @experimental */
export const TAXII_MAX_LIMIT = 1000;

const API_ROOT = "/taxii2/api/";

/** @experimental */
export interface TaxiiResponse {
  status: number;
  headers: Record<string, string>;
  body: unknown;
}

/** @experimental */
export interface TaxiiRequest {
  method: string;
  /** The request pathname. */
  path: string;
  search: URLSearchParams;
  /** The `Accept` header, if any. */
  accept: string | undefined;
}

/**
 * The collection's id: stable, so a client configured with it keeps working across restarts.
 *
 * @experimental
 */
export function taxiiCollectionId(): string {
  return uuidv5(`taxii-collection:${TAXII_COLLECTION_ALIAS}`);
}

function taxiiError(status: number, title: string, description?: string): TaxiiResponse {
  // TAXII's error message shape, plus the `error` sentence every other management route uses,
  // so a caller that handles one failure shape still handles this one.
  return { status, headers: { "Content-Type": TAXII_MEDIA_TYPE }, body: { title, ...(description ? { description } : {}), http_status: String(status), error: description ?? title } };
}

function ok(body: unknown, headers: Record<string, string> = {}): TaxiiResponse {
  return { status: 200, headers: { "Content-Type": TAXII_MEDIA_TYPE, ...headers }, body };
}

/**
 * Whether an `Accept` header admits the TAXII 2.1 media type. Absent, `*\/*`, `application/*`
 * and `application/taxii+json` with no version or version 2.1 all do; anything else (TAXII 2.0's
 * `application/vnd.oasis.taxii+json`, a version 2.0 parameter, `text/html`) is a 406.
 *
 * @experimental
 */
export function acceptsTaxii(accept: string | undefined): boolean {
  if (accept === undefined || accept.trim() === "") return true;
  for (const range of accept.slice(0, 1024).split(",")) {
    const [mediaRaw, ...params] = range.split(";");
    const media = mediaRaw!.trim().toLowerCase();
    let version: string | undefined;
    let quality = 1;
    for (const param of params) {
      const [name, value] = param.split("=").map((part) => part.trim().toLowerCase());
      if (name === "version") version = value;
      if (name === "q") quality = Number(value);
    }
    if (quality === 0) continue;
    if (media === "*/*" || media === "application/*") return true;
    if (media === "application/taxii+json" && (version === undefined || version === "2.1")) return true;
  }
  return false;
}

interface Entry {
  object: StixObject;
  dateAdded: string;
  version: string;
}

function entriesFor(objects: StixObject[]): Entry[] {
  const entries = objects.map((object) => {
    const version = String(object["modified"] ?? object["created"]);
    return { object, dateAdded: version, version };
  });
  // Paging walks (date_added, id), so the order has to be total and stable between requests.
  return entries.sort((a, b) => (a.dateAdded < b.dateAdded ? -1 : a.dateAdded > b.dateAdded ? 1 : a.object.id < b.object.id ? -1 : a.object.id > b.object.id ? 1 : 0));
}

const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

function cursorOf(entry: Entry): string {
  return Buffer.from(JSON.stringify([entry.dateAdded, entry.object.id]), "utf8").toString("base64url");
}

function parseCursor(raw: string): [string, string] | undefined {
  if (raw.length > 512) return undefined;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    if (Array.isArray(parsed) && parsed.length === 2 && typeof parsed[0] === "string" && typeof parsed[1] === "string") return [parsed[0], parsed[1]];
  } catch {
    // Reported by the caller as a bad `next`.
  }
  return undefined;
}

function listOf(search: URLSearchParams, name: string): string[] | undefined {
  const raw = search.get(name);
  if (raw === null) return undefined;
  return raw.split(",").map((value) => value.trim()).filter((value) => value !== "").slice(0, 100);
}

type Filtered = { entries: Entry[]; more: boolean; next?: string } | TaxiiResponse;

/** Applies `added_after`, `match[...]`, `next` and `limit`, in that order. */
function filterAndPage(all: Entry[], search: URLSearchParams): Filtered {
  let entries = all;
  const addedAfter = search.get("added_after");
  if (addedAfter !== null) {
    if (!TIMESTAMP.test(addedAfter) || !Number.isFinite(Date.parse(addedAfter))) return taxiiError(400, "Bad added_after", "added_after must be an RFC 3339 timestamp in UTC, such as 2026-01-01T00:00:00.000Z");
    const after = Date.parse(addedAfter);
    entries = entries.filter((entry) => Date.parse(entry.dateAdded) > after);
  }
  const types = listOf(search, "match[type]");
  if (types) entries = entries.filter((entry) => types.includes(entry.object.type));
  const ids = listOf(search, "match[id]");
  if (ids) entries = entries.filter((entry) => ids.includes(entry.object.id));
  const specVersions = listOf(search, "match[spec_version]");
  if (specVersions) entries = entries.filter((entry) => specVersions.includes(String(entry.object["spec_version"] ?? "2.1")));
  const versions = listOf(search, "match[version]");
  // Every object here exists in exactly one version, so `first`, `last` and `all` select it;
  // a timestamp selects it only when it names that version.
  if (versions && !versions.some((v) => v === "first" || v === "last" || v === "all")) {
    entries = entries.filter((entry) => versions.some((v) => Date.parse(v) === Date.parse(entry.version)));
  }

  const nextRaw = search.get("next");
  if (nextRaw !== null) {
    const cursor = parseCursor(nextRaw);
    if (!cursor) return taxiiError(400, "Bad next", "next is not a cursor this server issued");
    const [date, id] = cursor;
    entries = entries.filter((entry) => entry.dateAdded > date || (entry.dateAdded === date && entry.object.id > id));
  }

  let limit = TAXII_DEFAULT_LIMIT;
  const limitRaw = search.get("limit");
  if (limitRaw !== null) {
    const parsed = Number(limitRaw);
    if (!/^\d+$/.test(limitRaw) || !Number.isSafeInteger(parsed) || parsed < 1) return taxiiError(400, "Bad limit", "limit must be a positive integer");
    // The specification lets a server return fewer than asked; past the ceiling it does.
    limit = Math.min(parsed, TAXII_MAX_LIMIT);
  }
  const page = entries.slice(0, limit);
  const more = entries.length > page.length;
  return more ? { entries: page, more, next: cursorOf(page[page.length - 1]!) } : { entries: page, more };
}

function dateHeaders(entries: Entry[]): Record<string, string> {
  if (entries.length === 0) return {};
  return { "X-TAXII-Date-Added-First": entries[0]!.dateAdded, "X-TAXII-Date-Added-Last": entries[entries.length - 1]!.dateAdded };
}

function collectionResource(options: ResolvedIntelExportOptions): Record<string, unknown> {
  return {
    id: taxiiCollectionId(),
    title: `${options.sensorName} indicators`,
    description: `Source addresses the HackerPot sensor ${options.sensorName} observed attacking it, as STIX 2.1 indicators and sightings.`,
    alias: TAXII_COLLECTION_ALIAS,
    can_read: true,
    can_write: false,
    media_types: [STIX_MEDIA_TYPE],
  };
}

/**
 * Answers a request under `/taxii2/`, or returns undefined when the path is not one of this
 * server's, so the caller falls through to its own 404. The caller has already authenticated it.
 *
 * @experimental
 */
export async function handleTaxii(request: TaxiiRequest, store: HitStore, exportOptions: IntelExportOptions = {}): Promise<TaxiiResponse | undefined> {
  const path = request.path.endsWith("/") ? request.path : `${request.path}/`;
  if (!path.startsWith("/taxii2/")) return undefined;
  const options = resolveIntelExportOptions(exportOptions);

  const collectionMatch = /^\/taxii2\/api\/collections\/([^/]+)\/(?:(objects|manifest)\/(?:([^/]+)\/)?)?$/.exec(path);
  const known = path === "/taxii2/" || path === API_ROOT || path === `${API_ROOT}collections/` || collectionMatch !== null;
  if (!known) return taxiiError(404, "Not found", "no such TAXII resource");

  if (request.method !== "GET") {
    const response = taxiiError(405, "Method not allowed", "this TAXII server is read only");
    response.headers["Allow"] = "GET";
    return response;
  }
  if (!acceptsTaxii(request.accept)) return taxiiError(406, "Not acceptable", `this server speaks ${TAXII_MEDIA_TYPE}`);

  if (path === "/taxii2/") {
    return ok({
      title: `HackerPot TAXII server: ${options.sensorName}`,
      description: "First-hand observations from a HackerPot honeypot sensor. Read only.",
      default: API_ROOT,
      api_roots: [API_ROOT],
    });
  }
  if (path === API_ROOT) {
    return ok({ title: `${options.sensorName} intel`, versions: [TAXII_MEDIA_TYPE], max_content_length: 0 });
  }
  if (path === `${API_ROOT}collections/`) {
    return ok({ collections: [collectionResource(options)] });
  }

  const [, collection, resource, rawObjectId] = collectionMatch!;
  let collectionKey: string;
  try {
    collectionKey = decodeURIComponent(collection!);
  } catch {
    return taxiiError(404, "Not found", "no such collection");
  }
  if (collectionKey !== taxiiCollectionId() && collectionKey !== TAXII_COLLECTION_ALIAS) return taxiiError(404, "Not found", "no such collection");
  if (resource === undefined) return ok(collectionResource(options));
  if (resource === "manifest" && rawObjectId !== undefined) return taxiiError(404, "Not found", "no such TAXII resource");

  const sources = collectObservations(await store.list(), { minScore: options.minScore });
  let entries = entriesFor(buildStixObjects(sources, options));
  if (rawObjectId !== undefined) {
    let objectId: string;
    try {
      objectId = decodeURIComponent(rawObjectId);
    } catch {
      return taxiiError(404, "Not found", "no such object");
    }
    entries = entries.filter((entry) => entry.object.id === objectId);
    if (entries.length === 0) return taxiiError(404, "Not found", "no such object");
  }

  const page = filterAndPage(entries, request.search);
  if ("status" in page) return page;
  const envelope: Record<string, unknown> = { more: page.more };
  if (page.next !== undefined) envelope["next"] = page.next;
  if (page.entries.length > 0) {
    envelope["objects"] =
      resource === "manifest"
        ? page.entries.map((entry) => ({ id: entry.object.id, date_added: entry.dateAdded, version: entry.version, media_type: STIX_MEDIA_TYPE }))
        : page.entries.map((entry) => entry.object);
  }
  return ok(envelope, dateHeaders(page.entries));
}
