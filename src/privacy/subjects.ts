/**
 * Data-subject requests: everything held about one address, exported or erased.
 *
 * Security logging of the addresses that probe a system is commonly done on the basis of a
 * legitimate interest, and that basis does not make the data exempt from access and erasure
 * requests; it makes them a balancing exercise somebody has to be able to act on. This is the
 * tooling for acting on one: it finds the address in every configured store and in the
 * engine's memory, and either hands the records over or removes them, with a report saying
 * what each part did. Whether a request should be honoured is the operator's call, not this
 * module's.
 *
 * Every erasure (and every export) is announced through `onPrivacyAction`, so an operator log
 * can record that it happened and who asked. When pseudonymisation is on, the event names the
 * token, never the address: an audit trail of erasures that listed each erased address in
 * clear would be the one record the erasure could not reach.
 */
import net from "node:net";
import type { HitStore, SubjectErasure, SubjectExport } from "../types.js";
import { canonicalAddress, type Pseudonymizer } from "./pseudonym.js";
import { inTenantScope } from "../tenancy.js";
import type { TriageRecord } from "../triage/types.js";
import { matchesHold, type HoldCheck } from "../holds/index.js";

/**
 * Analysts' notes that can name an address: triage records and suppressions. `TriageService`
 * fits. Handed every form the address may be stored under, since a record made from a
 * pseudonymised incident holds the token.
 */
export interface SubjectNotes {
  exportSubject(addresses: readonly string[]): Promise<TriageRecord[]>;
  eraseSubject(addresses: readonly string[]): Promise<SubjectErasure>;
}

/** What `onPrivacyAction` is told. Never carries an address in clear when pseudonymisation is on. */
export interface PrivacyActionEvent {
  /** Which request ran. */
  action: "export" | "erase";
  /** The token when pseudonymisation is on, otherwise the canonical address. */
  subject: string;
  /** Whether `subject` is a token. */
  pseudonymized: boolean;
  /** Who asked: a person, `"management-api"`, `"cli"`. */
  by: string;
  /** ISO-8601. */
  at: string;
  /** Records found (export) or removed (erase), across every store. */
  records: number;
  /** Failures reported by any part of the request. Empty means it all succeeded. */
  errors: string[];
  /** The tenants a tenant-bound request was limited to. Absent for an unbound request. */
  tenants?: string[];
}

/** In-memory state that can forget an address. The engine's `forgetAddress` fits. */
export type Forgetter = (ip: string) => Record<string, number>;

export interface SubjectRequestsOptions {
  /** The store the deployment writes to. With pseudonymisation on, the `PseudonymizingStore`. */
  store: HitStore;
  /** Present when pseudonymisation is on: events then name tokens, never addresses. */
  pseudonymizer?: Pseudonymizer | undefined;
  /** In-memory state to clear on erasure, each reporting what it dropped: the engine, a verdict tracker. */
  forget?: Forgetter[];
  /** Triage records and suppressions, erased and exported with the hits. See `SubjectNotes`. */
  triage?: SubjectNotes | undefined;
  /** Told about every export and erasure. A throwing callback is swallowed. */
  onPrivacyAction?: (event: PrivacyActionEvent) => void;
  /** Where "now" comes from. Default `Date.now`. */
  now?: () => number;
  /**
   * Legal holds: an erasure that would reach a held record, or names an address a hold names, is
   * refused with `SubjectHoldError` until the hold is lifted. Exports are unaffected.
   * @experimental
   */
  holds?: HoldCheck | undefined;
}

/** The answer to an access request. */
export interface SubjectExportReport {
  /** The token when pseudonymisation is on, otherwise the canonical address. */
  subject: string;
  pseudonymized: boolean;
  exportedAt: string;
  /** One entry per store searched. */
  stores: SubjectExport[];
  /** Triage records about the address, when triage is configured. */
  triage?: TriageRecord[];
}

/** The answer to an erasure request. */
export interface SubjectErasureReport {
  subject: string;
  pseudonymized: boolean;
  erasedAt: string;
  /** One entry per store. */
  stores: SubjectErasure[];
  /** What in-memory state dropped, by part. */
  memory: Record<string, number>;
  /** Every failure, from any store. Empty means the erasure is complete. */
  errors: string[];
}

/** Thrown for an argument that is not an address, so a route can answer 400 rather than 500. */
export class SubjectError extends Error {
  override name = "SubjectError";
}

/**
 * Thrown when a tenant-scoped erasure would reach records outside the requester's tenants, so a
 * route can answer 403. An erasure removes every record of an address in one step, and the
 * stores cannot remove one tenant's share of it, so the request is refused whole rather than
 * done in part: the provider, who reads every tenant, decides.
 */
export class SubjectScopeError extends Error {
  override name = "SubjectScopeError";
}

/**
 * Thrown when an erasure would remove records a legal hold keeps, so a route can answer 409. The
 * erasure is refused whole: a hold is lifted deliberately, by somebody who can say why, and only
 * then can the erasure run.
 * @experimental
 */
export class SubjectHoldError extends Error {
  override name = "SubjectHoldError";
  constructor(
    message: string,
    readonly holds: string[],
  ) {
    super(message);
  }
}

/** Who asked, and for a tenant-bound requester the tenants whose records it may reach. */
export interface SubjectRequestOptions {
  by?: string;
  /** Set for a tenant-bound requester. Unset: every record, as before tenants existed. */
  tenants?: readonly string[];
}

/** Runs access and erasure requests. See the module comment. */
export class SubjectRequests {
  private readonly store: HitStore;
  private readonly pseudonymizer: Pseudonymizer | undefined;
  private readonly forgetters: Forgetter[];
  private readonly triage: SubjectNotes | undefined;
  private readonly onPrivacyAction: ((event: PrivacyActionEvent) => void) | undefined;
  private readonly now: () => number;
  private readonly holds: HoldCheck | undefined;

  constructor(options: SubjectRequestsOptions) {
    this.store = options.store;
    this.pseudonymizer = options.pseudonymizer;
    this.forgetters = options.forget ?? [];
    this.triage = options.triage;
    this.onPrivacyAction = options.onPrivacyAction;
    this.now = options.now ?? Date.now;
    this.holds = options.holds;
  }

  /**
   * Refuses with `SubjectHoldError` when a legal hold keeps any of this address's records: one that
   * names the address, or one whose other selectors (a time range, a case, a query) cover a record
   * the stores hold for it. A store that cannot show an address's records, or answers a truncated
   * export, cannot prove the erasure misses every held record, so a hold that does not name the
   * address refuses it too.
   */
  private async checkHolds(ip: string): Promise<void> {
    const holds = this.holds;
    if (!holds?.hasActive()) return;
    const naming = holds.holdsNaming(ip);
    const refuse = (ids: string[]): never => {
      throw new SubjectHoldError(`this address's records are under legal hold (${ids.join(", ")}); erasure is refused until the hold is lifted (DELETE /holds/<id> or hackerpot holds lift <id>)`, ids);
    };
    if (naming.length > 0) refuse(naming);
    if (!this.store.exportSubject) refuse(holds.active().map((hold) => hold.id));
    const parts = await this.store.exportSubject!(ip);
    const ids = new Set<string>();
    for (const part of parts) for (const hit of part.hits) for (const hold of holds.active()) if (matchesHold(hold, hit)) ids.add(hold.id);
    if (ids.size === 0 && parts.some((part) => part.truncated)) for (const hold of holds.active()) ids.add(hold.id);
    if (ids.size > 0) refuse([...ids]);
  }

  /** The address in its one canonical spelling. Refuses anything that is not an IP address. */
  static address(value: string): string {
    const canonical = canonicalAddress(value);
    if (net.isIP(canonical) === 0) throw new SubjectError(`"${value.slice(0, 64)}" is not an IP address`);
    return canonical;
  }

  /** Every spelling the address may be stored under: itself, and its token when pseudonymising. */
  private forms(ip: string): string[] {
    return this.pseudonymizer ? [ip, this.pseudonymizer.pseudonym(ip)] : [ip];
  }

  /** How the subject is named in reports and events. */
  private subject(ip: string): string {
    return this.pseudonymizer ? this.pseudonymizer.pseudonym(ip) : ip;
  }

  /** Every record the configured stores hold about `address`; for a tenant-bound requester, only its tenants' records. */
  async export(address: string, options: SubjectRequestOptions = {}): Promise<SubjectExportReport> {
    const ip = SubjectRequests.address(address);
    const all = this.store.exportSubject ? await this.store.exportSubject(ip) : [];
    const allowed = options.tenants === undefined ? undefined : new Set(options.tenants);
    const stores = allowed === undefined ? all : all.map((part) => ({ ...part, hits: part.hits.filter((hit) => inTenantScope(hit, allowed)) }));
    const report: SubjectExportReport = { subject: this.subject(ip), pseudonymized: this.pseudonymizer !== undefined, exportedAt: new Date(this.now()).toISOString(), stores };
    // Triage notes carry no tenant, so a tenant-bound export holds hits only; the provider exports notes.
    if (this.triage && options.tenants === undefined) report.triage = await this.triage.exportSubject(this.forms(ip));
    this.announce({ action: "export", records: stores.reduce((sum, part) => sum + part.hits.length, 0) + (report.triage?.length ?? 0), errors: [], by: options.by ?? "unknown", subject: report.subject, ...(options.tenants !== undefined ? { tenants: [...options.tenants] } : {}) });
    return report;
  }

  /**
   * Removes `address` from every configured store and from in-memory state, and reports what
   * went. For a tenant-bound requester the address's records are read first, and the erasure is
   * refused with `SubjectScopeError` unless every one of them belongs to the requester's tenants.
   */
  async erase(address: string, options: SubjectRequestOptions = {}): Promise<SubjectErasureReport> {
    const ip = SubjectRequests.address(address);
    if (options.tenants !== undefined) {
      const allowed = new Set(options.tenants);
      if (!this.store.exportSubject) throw new SubjectScopeError("the configured store cannot show whose records an address has, so a tenant-scoped erasure cannot be checked");
      const held = await this.store.exportSubject(ip);
      if (held.some((part) => part.truncated || part.hits.some((hit) => !inTenantScope(hit, allowed)))) {
        throw new SubjectScopeError("this address also has records outside the tenants this request may reach; the erasure must be made by the provider");
      }
    }
    await this.checkHolds(ip);
    const errors: string[] = [];
    let stores: SubjectErasure[] = [];
    if (this.store.eraseSubject) {
      try {
        stores = await this.store.eraseSubject(ip);
      } catch (err) {
        errors.push(err instanceof Error ? err.message : String(err));
      }
    } else {
      errors.push("the configured store cannot erase by address");
    }
    if (this.triage) {
      try {
        stores = [...stores, await this.triage.eraseSubject(this.forms(ip))];
      } catch (err) {
        errors.push(`triage: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    for (const part of stores) for (const error of part.errors ?? []) errors.push(`${part.store}: ${error}`);
    const memory: Record<string, number> = {};
    for (const forget of this.forgetters) {
      try {
        for (const [name, count] of Object.entries(forget(ip))) memory[name] = (memory[name] ?? 0) + count;
      } catch (err) {
        errors.push(`memory: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    const report: SubjectErasureReport = {
      subject: this.subject(ip),
      pseudonymized: this.pseudonymizer !== undefined,
      erasedAt: new Date(this.now()).toISOString(),
      stores,
      memory,
      errors,
    };
    this.announce({ action: "erase", records: stores.reduce((sum, part) => sum + part.removed, 0), errors, by: options.by ?? "unknown", subject: report.subject, ...(options.tenants !== undefined ? { tenants: [...options.tenants] } : {}) });
    return report;
  }

  private announce(event: Omit<PrivacyActionEvent, "at" | "pseudonymized">): void {
    try {
      this.onPrivacyAction?.({ ...event, pseudonymized: this.pseudonymizer !== undefined, at: new Date(this.now()).toISOString() });
    } catch {
      // A failing audit hook must not turn a completed erasure into an error response.
    }
  }
}
