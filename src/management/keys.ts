import { createHash, timingSafeEqual } from "node:crypto";
import { tenantListProblem } from "../tenancy.js";

/**
 * Named, scoped, expiring management API keys, and the table saying which scope each route
 * needs.
 *
 * `[management] api_keys` was a flat list and every key read everything: the key a
 * Prometheus scraper held could page through captured credentials, and the key handed to a
 * reporting job could not be told apart from the operator's in any log. A structured key
 * carries a name (what a log and the operator log record), the scopes it may use, and
 * optionally a date after which it is refused. The flat list keeps working, each entry as a
 * full-access key, so no existing configuration changes meaning.
 */

/**
 * What a key may read. Small on purpose: each scope is one kind of data with one kind of
 * consumer, and `admin` implies every other.
 *
 * - `incidents:read` — captured requests: `/incidents`, `/sessions`, `/actors`, the `/stream` feed.
 * - `stats:read` — aggregate counts: `/stats`.
 * - `ioc:read` — indicators for a blocklist or a sharing feed: `/ioc`, `/ioc.txt`.
 * - `metrics:read` — the Prometheus exposition: `/metrics`.
 * - `triage:write` — working incidents: status, owner and comments on an incident or a case,
 *   and creating, changing, merging, splitting and linking explicit cases (`/cases`).
 *   Reading triage needs `incidents:read`, like the incidents it is about. The one write
 *   among the scopes, and deliberately narrow: it changes the analysts' notes and nothing the
 *   honeypot does. Creating or removing a suppression, which changes what alerts, is `admin`.
 * - `policy:read` — the policy's versions, diffs and proposals: `GET /policy/…`.
 * - `policy:write` — propose, approve, reject and roll back: `POST /policy/…`. The key's name
 *   is the identity four-eyes approval compares, so each person needs a key of their own.
 * - `honeytokens:read` — the planted-token inventory, without material: `/honeytokens`.
 * - `blocks:read` — what block push has on each defence's list and what waits for approval: `GET /blockpush…`.
 * - `blocks:write` — nominate, approve, reject and unblock: `POST`/`DELETE /blockpush…`, and
 *   approve, reject or cancel a playbook run's step: `POST /playbooks/runs/…`. Like
 *   `policy:write`, the key's name is the identity four-eyes approval compares.
 * - `edl:read` — the plain-text blocklist feed a firewall polls, and nothing else: `/blockpush/edl.txt`.
 * - `admin` — everything, including the operator log, change control, the effective
 *   configuration and any route not mapped to a scope.
 *
 * Any of these may also be held for a while through an approved grant (`[access]`, see
 * `src/change-control/access.ts`) rather than by the key itself.
 * - `tickets:sync` — ticket sync's operations: its state, a poll on demand, opening, linking and
 *   unlinking a case's Jira issue or ServiceNow incident (`/cases/sync`, `/cases/:id/tickets`).
 *   The inbound webhooks themselves hold no key: each is verified by its own shared secret.
 * - `admin` — everything, including the operator log and any route not mapped to a scope.
 */
export const MANAGEMENT_SCOPES = ["incidents:read", "stats:read", "ioc:read", "metrics:read", "triage:write", "policy:read", "policy:write", "honeytokens:read", "blocks:read", "blocks:write", "edl:read", "tickets:sync", "admin"] as const;
export type ManagementScope = (typeof MANAGEMENT_SCOPES)[number];

/** A structured key, as `[[management.keys]]` describes it. */
export interface ManagementKey {
  /** Shown in logs and in the operator log instead of the secret. Unique. */
  name: string;
  /** The secret itself. Give this or `keySha256`. */
  key?: string;
  /**
   * The SHA-256 of the secret, as 64 hex digits, so the secret itself need not sit in the
   * file: `printf %s "$KEY" | sha256sum`.
   */
  keySha256?: string;
  /** What this key may read. `admin` implies all of them. */
  scopes: ManagementScope[];
  /** ISO-8601 instant after which the key is refused. A bare date is midnight UTC at its start. */
  expires?: string;
  /**
   * The tenants this key may read. Unset: every tenant, as before tenants existed. Set: every
   * read answers only incidents stamped with one of these tenants, and a route that cannot be
   * filtered that way refuses the key. See `src/tenancy.ts`.
   */
  tenants?: string[];
  /**
   * Requests per minute this key may make. Unset: `[management] rate_limit`. 0: unlimited.
   * See `src/management/rate-limit.ts`.
   *
   * @experimental
   */
  rateLimit?: number;
}

/** A key as the server holds it: the digest only, never the secret. */
interface HeldKey {
  name: string;
  digest: Buffer;
  scopes: ReadonlySet<ManagementScope>;
  /** Epoch ms, or undefined for a key that never expires. */
  expiresAt: number | undefined;
  tenants: ReadonlySet<string> | undefined;
  rateLimit: number | undefined;
}

/** Who a request authenticated as. */
export interface AuthenticatedKey {
  name: string;
  scopes: ReadonlySet<ManagementScope>;
  /** The tenants this key is bound to, or undefined for a key that reads every tenant. */
  tenants?: ReadonlySet<string> | undefined;
  /** Its own requests-per-minute limit, when it has one. 0: unlimited. */
  rateLimit?: number | undefined;
}

export type KeyCheck =
  | { ok: true; key: AuthenticatedKey }
  /** `missing`: no key presented. `invalid`: matches no key. `expired`: matches a key past its date. */
  | { ok: false; reason: "missing" | "invalid" | "expired"; name?: string };

/** The name a flat `api_keys` entry is recorded under. Its position, never its value. */
export function legacyKeyName(index: number): string {
  return `api_keys[${index}]`;
}

/** Parses `expires`; undefined when the text is not a date. */
export function parseExpiry(text: string): number | undefined {
  const at = Date.parse(text);
  return Number.isFinite(at) ? at : undefined;
}

const sha256 = (text: string): Buffer => createHash("sha256").update(text).digest();

/**
 * The accepted keys. Built once from the config and swapped whole on reload.
 *
 * Every key is held as a SHA-256 digest, so the comparison is between two 32-byte buffers
 * whatever was presented: `timingSafeEqual` never sees two lengths, and neither the content
 * nor the length of any key leaks through how long a refusal took. Every key is compared on
 * every request, matched or not, so the time does not say which entry matched either.
 */
export class KeyRing {
  private readonly keys: HeldKey[];

  constructor(apiKeys: readonly string[] = [], keys: readonly ManagementKey[] = []) {
    const held: HeldKey[] = apiKeys.map((secret, i) => ({ name: legacyKeyName(i), digest: sha256(secret), scopes: new Set(["admin"]), expiresAt: undefined, tenants: undefined, rateLimit: undefined }));
    for (const key of keys) {
      let digest: Buffer;
      if (key.key !== undefined && key.key !== "") digest = sha256(key.key);
      else if (key.keySha256 !== undefined && /^[0-9a-f]{64}$/i.test(key.keySha256)) digest = Buffer.from(key.keySha256, "hex");
      // A key that matches nothing is a key somebody believes works. Refused here as well as
      // by the config reader, for a caller building the server from code.
      else throw new Error(`management key "${key.name}" has no secret: set key, or key_sha256 as 64 hex digits`);
      let expiresAt: number | undefined;
      if (key.expires !== undefined) {
        expiresAt = parseExpiry(key.expires);
        if (expiresAt === undefined) throw new Error(`management key "${key.name}": expires "${key.expires}" is not a date`);
      }
      let tenants: ReadonlySet<string> | undefined;
      if (key.tenants !== undefined) {
        // An empty list would bind the key to nothing: it authenticates and every read is empty,
        // which looks like a quiet sensor rather than a mistake.
        if (key.tenants.length === 0) throw new Error(`management key "${key.name}": tenants is empty; leave it out for a key that reads every tenant`);
        const problem = tenantListProblem(key.tenants);
        if (problem !== undefined) throw new Error(`management key "${key.name}": tenants ${problem}`);
        tenants = new Set(key.tenants);
      }
      if (key.rateLimit !== undefined && (!Number.isInteger(key.rateLimit) || key.rateLimit < 0)) throw new Error(`management key "${key.name}": rate_limit must be a whole number of requests per minute, 0 for unlimited`);
      held.push({ name: key.name, digest, scopes: new Set(key.scopes), expiresAt, tenants, rateLimit: key.rateLimit });
    }
    this.keys = held;
  }

  get size(): number {
    return this.keys.length;
  }

  /** Checks a presented secret. Constant time in the number of keys, whatever matches. */
  authenticate(presented: string | undefined, now: number = Date.now()): KeyCheck {
    if (presented === undefined || presented === "") return { ok: false, reason: "missing" };
    const digest = sha256(presented);
    let found: HeldKey | undefined;
    for (const key of this.keys) {
      // No early exit: the loop runs the same length for the first key, the last, and none.
      const equal = timingSafeEqual(digest, key.digest);
      if (equal && found === undefined) found = key;
    }
    if (found === undefined) return { ok: false, reason: "invalid" };
    if (found.expiresAt !== undefined && now >= found.expiresAt) return { ok: false, reason: "expired", name: found.name };
    return { ok: true, key: { name: found.name, scopes: found.scopes, ...(found.tenants !== undefined ? { tenants: found.tenants } : {}), ...(found.rateLimit !== undefined ? { rateLimit: found.rateLimit } : {}) } };
  }

  /** Names of the keys already past their date. */
  expired(now: number = Date.now()): string[] {
    return this.keys.filter((key) => key.expiresAt !== undefined && now >= key.expiresAt).map((key) => key.name);
  }

  /** Every key with an expiry, by name, for the expiry gauge. Names only: no digest leaves here. */
  expiries(): { name: string; expiresAt: number }[] {
    const out: { name: string; expiresAt: number }[] = [];
    for (const key of this.keys) if (key.expiresAt !== undefined) out.push({ name: key.name, expiresAt: key.expiresAt });
    return out;
  }

  /** Names of the keys that expire within `withinMs`, not counting those already expired. */
  expiringSoon(withinMs: number, now: number = Date.now()): string[] {
    return this.keys.filter((key) => key.expiresAt !== undefined && now < key.expiresAt && key.expiresAt - now <= withinMs).map((key) => key.name);
  }
}

/** True when this key may use a route needing `scope`. */
export function hasScope(key: AuthenticatedKey, scope: ManagementScope): boolean {
  return key.scopes.has("admin") || key.scopes.has(scope);
}

/**
 * What a route needs: a scope, nothing at all (`public`, like `/health`), or any identity that
 * authenticates whatever its scopes (`authenticated`, like asking for elevation, which is for
 * exactly the identities that lack the scope). An `authenticated` route still refuses a
 * tenant-bound key unless it says it filters.
 */
export type RouteAccess = ManagementScope | "public" | "authenticated";

/**
 * What a route does for a key bound to tenants. `filtered`: the handler reads only through the
 * request's tenant-scoped view (the store, the live feed, the per-tenant counters), so a bound
 * key is admitted and sees its own tenants' data. `refused`: the route has no way to tell one
 * tenant's data from another's, so a bound key gets 403. Unset means `refused`.
 */
export type RouteTenancy = "filtered" | "refused";

export interface RouteScope {
  /** HTTP method, upper case. `GET` also covers `HEAD`. */
  method: string;
  /** The exact pathname, or a pattern tested against it. */
  path: string | RegExp;
  access: RouteAccess;
  /**
   * How the route treats a tenant-bound key. Unset is `refused`, for the same reason an
   * unmapped route needs `admin`: a handler added without saying it filters by tenant must not
   * hand a tenant's key every tenant's data.
   */
  tenants?: RouteTenancy;
}

/**
 * Which scope each management route needs.
 *
 * Public so a route added later (a TAXII collection, a readiness probe, a privacy export)
 * declares its scope in the same table the built-in routes use, and so the documentation's
 * table can be checked against it.
 *
 * A route found in no entry needs `admin`. Failing closed is the point: a handler added
 * without a matching entry here is reachable only by full-access keys rather than by every
 * key, which is the mistake that would otherwise go unnoticed.
 */
export class RouteScopes {
  private readonly routes: RouteScope[] = [];

  constructor(routes: readonly RouteScope[] = DEFAULT_ROUTE_SCOPES) {
    for (const route of routes) this.register(route);
  }

  /** Adds a route. A later registration for the same method and path wins. */
  register(route: RouteScope): void {
    this.routes.unshift({ ...route, method: route.method.toUpperCase() });
  }

  /** The access a request needs. Unmapped routes need `admin`. */
  accessFor(method: string, pathname: string): RouteAccess {
    return this.lookup(method, pathname).access;
  }

  /**
   * The access a request needs and how it treats a tenant-bound key. An unmapped route needs
   * `admin` and refuses tenant-bound keys.
   */
  lookup(method: string, pathname: string): { access: RouteAccess; tenants: RouteTenancy } {
    const verb = method.toUpperCase() === "HEAD" ? "GET" : method.toUpperCase();
    for (const route of this.routes) {
      if (route.method !== verb) continue;
      if (typeof route.path === "string" ? route.path === pathname : route.path.test(pathname)) return { access: route.access, tenants: route.tenants ?? "refused" };
    }
    return { access: "admin", tenants: "refused" };
  }

  /** Every entry, most recently registered first. */
  list(): RouteScope[] {
    return this.routes.map((route) => ({ ...route }));
  }
}

/**
 * The built-in routes and their scopes. `/stream` is the WebSocket feed's upgrade request.
 *
 * `tenants: "filtered"` marks the routes whose handler reads only through the request's
 * tenant-scoped view; every other route refuses a tenant-bound key. The operator log and the
 * policy's history are the built-in reads left refused: the log's entries describe operators
 * and the process, and one policy serves every tenant.
 */
export const DEFAULT_ROUTE_SCOPES: readonly RouteScope[] = [
  { method: "GET", path: "/health", access: "public" },
  { method: "GET", path: "/incidents", access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: /^\/incidents\/[^/]+$/, access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: "/sessions", access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: /^\/sessions\/[^/]+$/, access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: "/actors", access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: /^\/actors\/[^/]+$/, access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: "/stream", access: "incidents:read", tenants: "filtered" },
  { method: "GET", path: "/stats", access: "stats:read", tenants: "filtered" },
  { method: "GET", path: "/ioc", access: "ioc:read", tenants: "filtered" },
  { method: "GET", path: "/ioc.txt", access: "ioc:read", tenants: "filtered" },
  // Per-tenant counters for a bound key: only the incident counters, none of the process's own.
  { method: "GET", path: "/metrics", access: "metrics:read", tenants: "filtered" },
  { method: "GET", path: "/oplog", access: "admin" },
  { method: "GET", path: "/ready", access: "public" },
  // A bound key sees the summary only of a sensor stamped with one of its tenants.
  { method: "GET", path: "/sensor", access: "stats:read", tenants: "filtered" },
  // Threat-intel exports publish the same first-hand addresses as /ioc (INTEL_EXPORT_SCOPE).
  { method: "GET", path: "/misp/event.json", access: "ioc:read", tenants: "filtered" },
  { method: "GET", path: /^\/taxii2(\/.*)?$/, access: "ioc:read", tenants: "filtered" },
  // Data-subject requests act on personal data, so they stay admin (ADMIN_ROUTES); listed so
  // the table says so rather than relying on the unmapped default. A bound key exports only its
  // tenants' records, and erases only an address whose records are all its tenants'.
  { method: "GET", path: /^\/privacy\/subjects\/[^/]+$/, access: "admin", tenants: "filtered" },
  { method: "DELETE", path: /^\/privacy\/subjects\/[^/]+$/, access: "admin", tenants: "filtered" },
  // Triage: reads go with the incidents they describe; status, owner and comments are
  // `triage:write`; suppressions change what alerts, so creating and removing them is admin.
  // Records and suppressions carry the tenant of the incident they are about, and every handler
  // passes the request's scope to the service: a bound key reads and writes only its own
  // tenants' records, opens cases for its own tenant, and creates only tenant-scoped suppressions.
  { method: "GET", path: "/triage", access: "incidents:read", tenants: "filtered" },
  { method: "POST", path: "/triage/bulk", access: "triage:write", tenants: "filtered" },
  { method: "GET", path: /^\/(incidents|cases)\/[^/]+\/triage$/, access: "incidents:read", tenants: "filtered" },
  { method: "PATCH", path: /^\/(incidents|cases)\/[^/]+\/triage$/, access: "triage:write", tenants: "filtered" },
  { method: "POST", path: /^\/(incidents|cases)\/[^/]+\/comments$/, access: "triage:write", tenants: "filtered" },
  { method: "GET", path: "/suppressions", access: "incidents:read", tenants: "filtered" },
  { method: "POST", path: "/suppressions", access: "admin", tenants: "filtered" },
  { method: "DELETE", path: /^\/suppressions\/[^/]+$/, access: "admin", tenants: "filtered" },
  // Explicit cases (src/management/case-routes.ts): the same split as triage, reads with the
  // incidents they group and writes `triage:write`. No `tenants`: a case is refused to a
  // tenant-bound key until the routes filter by the case's tenant.
  { method: "GET", path: "/cases", access: "incidents:read" },
  { method: "POST", path: "/cases", access: "triage:write" },
  { method: "POST", path: "/cases/bulk", access: "triage:write" },
  { method: "GET", path: "/cases/breaches", access: "incidents:read" },
  { method: "GET", path: /^\/cases\/c_[^/]+$/, access: "incidents:read" },
  { method: "PATCH", path: /^\/cases\/c_[^/]+$/, access: "triage:write" },
  { method: "POST", path: /^\/cases\/c_[^/]+\/(merge|split|links)$/, access: "triage:write" },
  // Ticket sync (src/triage/ticket-sync.ts). The inbound webhooks are public at this layer because
  // Jira and ServiceNow hold no management key: each delivery is verified by the system's own
  // shared secret (HMAC, JWT or a secret header), in constant time, inside a timestamp window and
  // against a nonce cache, and failures count against the peer like a refused key. Everything
  // else is `tickets:sync`, refused to a tenant-bound key like the rest of the case routes.
  { method: "POST", path: /^\/cases\/sync\/(jira|servicenow)$/, access: "public" },
  { method: "GET", path: "/cases/sync", access: "tickets:sync" },
  { method: "POST", path: "/cases/sync/poll", access: "tickets:sync" },
  { method: "POST", path: /^\/cases\/c_[^/]+\/tickets$/, access: "tickets:sync" },
  { method: "DELETE", path: /^\/cases\/c_[^/]+\/tickets\/[^/]+$/, access: "tickets:sync" },
  // Controlled policy changes (see src/management/policy-routes.ts). Reading the rules is its
  // own scope rather than stats:read: a rule can name the operator's own address ranges. One
  // policy serves every tenant of the process, so these stay refused to a bound key, reads
  // included (docs/design/decisions.md, "The policy stays process-wide").
  { method: "GET", path: "/policy/versions", access: "policy:read" },
  { method: "GET", path: /^\/policy\/versions\/[^/]+$/, access: "policy:read" },
  { method: "GET", path: "/policy/diff", access: "policy:read" },
  { method: "GET", path: "/policy/proposals", access: "policy:read" },
  { method: "GET", path: /^\/policy\/proposals\/[^/]+$/, access: "policy:read" },
  { method: "POST", path: "/policy/proposals", access: "policy:write" },
  { method: "POST", path: /^\/policy\/proposals\/[^/]+\/(approve|reject)$/, access: "policy:write" },
  { method: "POST", path: /^\/policy\/rollback\/[^/]+$/, access: "policy:write" },
  // Where bait is planted, without the bait itself. Planting and retiring change what is watched.
  // A token planted for a tenant is that tenant's; a bound key sees, plants and retires only its own.
  { method: "GET", path: "/honeytokens", access: "honeytokens:read", tenants: "filtered" },
  { method: "GET", path: /^\/honeytokens\/[^/]+$/, access: "honeytokens:read", tenants: "filtered" },
  { method: "POST", path: "/honeytokens", access: "admin", tenants: "filtered" },
  { method: "POST", path: /^\/honeytokens\/[^/]+\/retire$/, access: "admin", tenants: "filtered" },
  // The OpenAPI document describes routes, never data: the same bytes for every installation of
  // a release, with no version string and nothing from the config. Public so a code generator
  // or a gateway can read it without being handed a key (see docs/operations/management-api.md).
  { method: "GET", path: "/openapi.json", access: "public" },
  // Block push (src/blockpush/routes.ts). Process-wide lists on the operator's edge, so a
  // tenant-bound key is refused. The feed has a scope of its own: a firewall's key reads it and
  // nothing captured.
  { method: "GET", path: "/blockpush", access: "blocks:read" },
  { method: "GET", path: "/blockpush/entries", access: "blocks:read" },
  { method: "GET", path: "/blockpush/pending", access: "blocks:read" },
  { method: "POST", path: "/blockpush/pending", access: "blocks:write" },
  { method: "POST", path: /^\/blockpush\/pending\/[^/]+\/(approve|reject)$/, access: "blocks:write" },
  { method: "DELETE", path: /^\/blockpush\/entries\/[^/]+$/, access: "blocks:write" },
  { method: "GET", path: "/blockpush/edl.txt", access: "edl:read" },
  // Response playbooks (src/playbooks/routes.ts). A run can nominate a block on the shared edge and
  // page the operator's on-call, so like block push and cases a tenant-bound key is refused. Reads
  // carry incidents' addresses and paths, so they need incidents:read; deciding a gated step or
  // cancelling a run acts outside the process, so it needs blocks:write, whose key name is the
  // identity four-eyes approval compares.
  { method: "GET", path: "/playbooks", access: "incidents:read" },
  { method: "GET", path: "/playbooks/runs", access: "incidents:read" },
  { method: "GET", path: /^\/playbooks\/runs\/[^/]+$/, access: "incidents:read" },
  { method: "POST", path: /^\/playbooks\/runs\/[^/]+\/steps\/[^/]+\/(approve|reject)$/, access: "blocks:write" },
  { method: "POST", path: /^\/playbooks\/runs\/[^/]+\/cancel$/, access: "blocks:write" },
  // The auditor evidence bundle (src/compliance-bundle.ts): every key, operator and change of the
  // installation, so admin, and refused to a tenant-bound key whatever its scopes.
  { method: "GET", path: "/compliance/evidence", access: "admin" },
  // Change control and time-limited access (src/management/change-routes.ts). Process-wide, and
  // about who may change the process, so a tenant-bound key is refused on every one. Asking for
  // elevation, and reading one's own requests, is for identities without admin by design; the
  // handler shows a non-admin only its own.
  { method: "GET", path: "/changes", access: "admin" },
  { method: "GET", path: /^\/changes\/[^/]+$/, access: "admin" },
  { method: "POST", path: /^\/changes\/[^/]+\/(claim|approve|reject)$/, access: "admin" },
  { method: "GET", path: "/access/grants", access: "authenticated" },
  { method: "POST", path: "/access/grants", access: "authenticated" },
  { method: "GET", path: /^\/access\/grants\/[^/]+$/, access: "authenticated" },
  { method: "POST", path: /^\/access\/grants\/[^/]+\/(approve|reject|revoke)$/, access: "admin" },
  // The running configuration with every credential redacted, for `hackerpot config diff --live`.
  { method: "GET", path: "/config/effective", access: "admin" },
  // Deception kits (src/kits/routes.ts). What the honeypot pretends to be is process-wide, and a
  // change to it is a change to every sensor's bait, so reads and writes alike are admin and a
  // tenant-bound key is refused.
  { method: "GET", path: "/kits", access: "admin" },
  { method: "GET", path: "/kits/active", access: "admin" },
  { method: "POST", path: "/kits/activate", access: "admin" },
  { method: "POST", path: /^\/kits\/[^/]+\/(rollback|deactivate)$/, access: "admin" },
  // Legal holds (src/holds/routes.ts). A hold is an instruction over every tenant's records (a
  // time range or a query reaches them all) and lifting one releases them, so these are admin
  // and refused to a tenant-bound key.
  { method: "GET", path: "/holds", access: "admin" },
  { method: "POST", path: "/holds", access: "admin" },
  { method: "GET", path: /^\/holds\/[^/]+$/, access: "admin" },
  { method: "DELETE", path: /^\/holds\/[^/]+$/, access: "admin" },
];

/**
 * The version prefix every management route also answers under: `/v1/incidents` is
 * `/incidents`. The unprefixed paths are the unversioned alias and keep working.
 * @experimental
 */
export const MANAGEMENT_API_PREFIX = "/v1";

/**
 * A request path with the version prefix taken off, once: `/v1/incidents` → `/incidents`,
 * `/v1` → `/`, `/v1x` and `/incidents` unchanged. The server calls this before the route
 * table, the tenant check and every handler see the path, on the HTTP and the WebSocket
 * upgrade path alike, so `/v1/...` cannot be scoped or filtered differently from its alias:
 * there is one lookup, on one path. The route table lists unversioned paths only.
 *
 * Taken off once, not repeatedly: `/v1/v1/incidents` is `/v1/incidents`, which matches
 * nothing and needs `admin` like any unmapped path, rather than becoming a second spelling.
 * @experimental
 */
export function unversionedPath(pathname: string): string {
  if (pathname === MANAGEMENT_API_PREFIX) return "/";
  return pathname.startsWith(`${MANAGEMENT_API_PREFIX}/`) ? pathname.slice(MANAGEMENT_API_PREFIX.length) : pathname;
}
