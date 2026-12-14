import { MAX_SENSOR_ID_CHARS, sensorNameProblem } from "./sensor.js";
import { queryHits } from "./stores/query.js";
import type { HitQuery, HitStore, HitSummary, HitSummaryScope, HoneypotHit, SubjectExport } from "./types.js";

/**
 * Several customers on one installation: the tenant, and the filter that keeps them apart.
 *
 * A managed-security provider runs sensors for many customers and reads all of them through
 * one management and dashboard layer, and each customer's own staff read through the same
 * layer. A tenant is the customer a sensor belongs to: `[sensor] tenant` stamps it on every
 * incident that sensor records, beside the sensor's id, and nothing a request carries can
 * change it. Every reader bound to tenants (a management key with `tenants`, a dashboard
 * viewer whose groups map to tenants) sees only incidents stamped with one of theirs.
 *
 * The filter fails closed in every direction: an incident with no tenant belongs to nobody a
 * tenant-bound reader can see, an empty tenant list matches nothing, and a read that cannot be
 * filtered (the operator log, a route registered without saying it filters) is refused to a
 * tenant-bound reader rather than answered in full. See docs/operations/multi-tenancy.md.
 */

/**
 * Most tenants one key, one viewer or one `?tenant=` list may name. A binding names the few
 * customers a person or a job works for; a list of thousands is a mistake, and every read
 * compares each record against it.
 * @experimental
 */
export const MAX_TENANTS_PER_BINDING = 64;

/**
 * Most tenants whose counters one management server keeps apart for `/metrics`. Tenants come
 * from the sensor stamps of this process, never from a request, so this is far above any real
 * deployment; past it, a new tenant's incidents are not counted per tenant (the global
 * counters still count them).
 * @experimental
 */
export const MAX_COUNTED_TENANTS = 256;

/**
 * Why a tenant id is unusable, or undefined when it is fine. The same rules as a sensor id or site.
 * @experimental
 */
export function tenantNameProblem(value: string): string | undefined {
  return sensorNameProblem(value, MAX_SENSOR_ID_CHARS);
}

/**
 * Why a list of tenant ids is unusable (a bad name, a repeat, too many), or undefined.
 * @experimental
 */
export function tenantListProblem(tenants: readonly string[]): string | undefined {
  if (tenants.length > MAX_TENANTS_PER_BINDING) return `lists ${tenants.length} tenants; at most ${MAX_TENANTS_PER_BINDING} are allowed`;
  const seen = new Set<string>();
  for (const tenant of tenants) {
    const problem = tenantNameProblem(tenant);
    if (problem !== undefined) return problem;
    if (seen.has(tenant)) return `lists "${tenant}" twice`;
    seen.add(tenant);
  }
  return undefined;
}

/**
 * The tenant an incident is stamped with, if any.
 * @experimental
 */
export function tenantOf(hit: { sensor?: { tenant?: string | undefined } | undefined }): string | undefined {
  return hit.sensor?.tenant;
}

/**
 * Whether `hit` may be shown to a reader bound to `tenants`. `undefined` means unbound: every
 * incident. A hit with no tenant is never in a bound reader's scope.
 * @experimental
 */
export function inTenantScope(hit: { sensor?: { tenant?: string | undefined } | undefined }, tenants: ReadonlySet<string> | undefined): boolean {
  if (tenants === undefined) return true;
  const tenant = hit.sensor?.tenant;
  return tenant !== undefined && tenants.has(tenant);
}

/**
 * Parses a `?tenant=` value: one id or several separated by commas, each validated. Answers
 * the list, or a sentence saying what is wrong with it. The raw text is cut before it is
 * split, so a pasted page cannot become a long list.
 * @experimental
 */
export function parseTenantParam(raw: string): string[] | string {
  const tenants = [...new Set(raw.slice(0, 4096).split(",").map((part) => part.trim()).filter((part) => part !== ""))];
  if (tenants.length === 0) return "names no tenant";
  const problem = tenantListProblem(tenants);
  return problem === undefined ? tenants : problem;
}

/**
 * The scope one request reads with: a key's or a viewer's own tenants, narrowed further by
 * what the request asked for. `bound` undefined means the reader is unbound; `requested`
 * undefined means the request did not narrow. Answers the effective set (undefined for
 * everything), or `"outside"` when the request named a tenant the reader is not bound to.
 * @experimental
 */
export function effectiveTenants(bound: ReadonlySet<string> | undefined, requested: readonly string[] | undefined): ReadonlySet<string> | undefined | "outside" {
  if (requested === undefined) return bound;
  if (bound !== undefined && requested.some((tenant) => !bound.has(tenant))) return "outside";
  return new Set(requested);
}

/**
 * Replaces `{tenant}` in a sink or store setting with the tenant, or with `fallback` when there is none.
 * @experimental
 */
export function expandTenantTemplate(template: string, tenant: string | undefined, fallback = ""): string {
  return template.includes("{tenant}") ? template.split("{tenant}").join(tenant ?? fallback) : template;
}

/**
 * A read-only view of a store holding only the incidents stamped with one of `tenants`.
 *
 * Everything the management API and the dashboard compute (incident lists, sessions, actors,
 * statistics, indicators, threat-intel exports) is computed from a store; handing those
 * functions this view instead of the store is what makes every aggregate tenant-scoped without
 * each one having to remember. Every read is filtered here again after the backend answers,
 * so a backend whose own query ignored or mis-matched the tenant can return fewer records, but
 * never another tenant's.
 *
 * `scoreFor` answers 0: a per-address score is kept across every tenant the store serves, so
 * it is not something a tenant-bound reader may see. `record` and `eraseSubject` are refused:
 * a view is for reading.
 * @experimental
 */
export class TenantStoreView implements HitStore {
  readonly inner: HitStore;
  readonly tenants: ReadonlySet<string>;
  private readonly tenantList: readonly string[];

  constructor(inner: HitStore, tenants: ReadonlySet<string> | readonly string[]) {
    this.inner = inner;
    this.tenants = tenants instanceof Set ? tenants : new Set(tenants as readonly string[]);
    this.tenantList = [...this.tenants];
  }

  record(_hit: HoneypotHit): void {
    throw new Error("a tenant view of a store is read-only");
  }

  async list(): Promise<HoneypotHit[]> {
    return (await this.inner.list()).filter((hit) => inTenantScope(hit, this.tenants));
  }

  async query(query: HitQuery): Promise<HoneypotHit[]> {
    const narrowed = query.tenants === undefined ? this.tenantList : query.tenants.filter((tenant) => this.tenants.has(tenant));
    const hits = await queryHits(this.inner, { ...query, tenants: narrowed });
    const allowed = new Set(narrowed);
    return hits.filter((hit) => inTenantScope(hit, allowed));
  }

  scoreFor(_ip: string): number {
    return 0;
  }

  /** The backend's aggregates narrowed to these tenants, or undefined (and `list()`) when it has none. */
  async summarize(scope: HitSummaryScope = {}): Promise<HitSummary | undefined> {
    if (!this.inner.summarize) return undefined;
    const tenants = scope.tenants === undefined ? this.tenantList : scope.tenants.filter((tenant) => this.tenants.has(tenant));
    return this.inner.summarize({ tenants });
  }

  ping(): boolean | Promise<boolean> {
    return this.inner.ping ? this.inner.ping() : true;
  }

  async exportSubject(ip: string): Promise<SubjectExport[]> {
    if (!this.inner.exportSubject) return [];
    return (await this.inner.exportSubject(ip)).map((part) => ({ ...part, hits: part.hits.filter((hit) => inTenantScope(hit, this.tenants)) }));
  }
}

/**
 * `store` as `tenants` see it, or `store` itself for an unbound reader.
 * @experimental
 */
export function tenantView(store: HitStore, tenants: ReadonlySet<string> | undefined): HitStore {
  return tenants === undefined ? store : new TenantStoreView(store, tenants);
}
