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
  /** Told about every export and erasure. A throwing callback is swallowed. */
  onPrivacyAction?: (event: PrivacyActionEvent) => void;
  /** Where "now" comes from. Default `Date.now`. */
  now?: () => number;
}

/** The answer to an access request. */
export interface SubjectExportReport {
  /** The token when pseudonymisation is on, otherwise the canonical address. */
  subject: string;
  pseudonymized: boolean;
  exportedAt: string;
  /** One entry per store searched. */
  stores: SubjectExport[];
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

/** Runs access and erasure requests. See the module comment. */
export class SubjectRequests {
  private readonly store: HitStore;
  private readonly pseudonymizer: Pseudonymizer | undefined;
  private readonly forgetters: Forgetter[];
  private readonly onPrivacyAction: ((event: PrivacyActionEvent) => void) | undefined;
  private readonly now: () => number;

  constructor(options: SubjectRequestsOptions) {
    this.store = options.store;
    this.pseudonymizer = options.pseudonymizer;
    this.forgetters = options.forget ?? [];
    this.onPrivacyAction = options.onPrivacyAction;
    this.now = options.now ?? Date.now;
  }

  /** The address in its one canonical spelling. Refuses anything that is not an IP address. */
  static address(value: string): string {
    const canonical = canonicalAddress(value);
    if (net.isIP(canonical) === 0) throw new SubjectError(`"${value.slice(0, 64)}" is not an IP address`);
    return canonical;
  }

  /** How the subject is named in reports and events. */
  private subject(ip: string): string {
    return this.pseudonymizer ? this.pseudonymizer.pseudonym(ip) : ip;
  }

  /** Every record the configured stores hold about `address`. */
  async export(address: string, options: { by?: string } = {}): Promise<SubjectExportReport> {
    const ip = SubjectRequests.address(address);
    const stores = this.store.exportSubject ? await this.store.exportSubject(ip) : [];
    const report: SubjectExportReport = { subject: this.subject(ip), pseudonymized: this.pseudonymizer !== undefined, exportedAt: new Date(this.now()).toISOString(), stores };
    this.announce({ action: "export", records: stores.reduce((sum, part) => sum + part.hits.length, 0), errors: [], by: options.by ?? "unknown", subject: report.subject });
    return report;
  }

  /** Removes `address` from every configured store and from in-memory state, and reports what went. */
  async erase(address: string, options: { by?: string } = {}): Promise<SubjectErasureReport> {
    const ip = SubjectRequests.address(address);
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
    this.announce({ action: "erase", records: stores.reduce((sum, part) => sum + part.removed, 0), errors, by: options.by ?? "unknown", subject: report.subject });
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
