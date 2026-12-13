/**
 * The shapes incident triage is made of, and the store interface every backend implements.
 *
 * Triage is what a SOC does with an incident after the honeypot recorded it: somebody looks,
 * says whether it is real, takes it, writes down what they found, and closes it. None of that
 * is a fact about the request, so none of it lives on the hit: the hit store is the evidence
 * and stays append-only and attacker-written, and the triage store is the analysts' own notes
 * about it, written by people holding a key or a dashboard session. Keeping them apart also
 * keeps the request path out of it entirely: nothing here is read or written while a request
 * is being answered, except the suppression list, which is matched from memory.
 */

/**
 * Where an incident stands.
 *
 * - `new` — nobody has looked yet. An incident with no triage record is `new`.
 * - `acknowledged` — somebody has it.
 * - `false_positive` — looked at, and not an attack. The number to watch per detector.
 * - `resolved` — looked at, real, and dealt with.
 * @experimental
 */
export const TRIAGE_STATUSES = ["new", "acknowledged", "false_positive", "resolved"] as const;
/** @experimental */
export type TriageStatus = (typeof TRIAGE_STATUSES)[number];

/**
 * Statuses that still need somebody, for the open-incidents gauge.
 * @experimental
 */
export const OPEN_TRIAGE_STATUSES: ReadonlySet<TriageStatus> = new Set(["new", "acknowledged"]);

/** @experimental */
export function isTriageStatus(value: unknown): value is TriageStatus {
  return typeof value === "string" && (TRIAGE_STATUSES as readonly string[]).includes(value);
}

/**
 * One note on a record's thread. The text is whatever an analyst typed: render it as text.
 * @experimental
 */
export interface TriageComment {
  id: string;
  /** A management key's name or a dashboard identity. */
  author: string;
  /** ISO-8601. */
  at: string;
  text: string;
}

/**
 * The analysts' record of one incident, or of a case grouping several.
 *
 * `target` is the key: `incident:<id>` for one incident, `case:ip:<address>` for everything
 * from one address, `case:actor:<fingerprint>` for one actor across addresses. A case is a
 * place to keep one status and one thread for a campaign, so twenty incidents from one
 * scanner are not twenty tickets.
 * @experimental
 */
export interface TriageRecord {
  target: string;
  kind: "incident" | "case";
  status: TriageStatus;
  /** Who has it. Absent when unassigned. */
  owner?: string;
  /**
   * The source address the record is about, as the hit store holds it (a pseudonym when
   * pseudonymisation is on). Kept so an erasure request for that address finds the record.
   */
  ip?: string;
  /** The incident's strongest detector, for the false-positive rate per detector. */
  detector?: string;
  /** ISO-8601. */
  createdAt: string;
  updatedAt: string;
  /** Who made the last change. */
  updatedBy: string;
  /** Oldest first, at most `maxComments`. */
  comments: TriageComment[];
}

/**
 * A record without its thread, as listings return it.
 * @experimental
 */
export type TriageSummary = Omit<TriageRecord, "comments"> & { commentCount: number };

/**
 * "Stop alerting me about this": a rule that marks matching new incidents as suppressed.
 *
 * A suppressed incident is still detected, scored, answered, recorded and counted. The only
 * things a suppression changes are that the incident carries `alert: false`, which every
 * notification path honours, and that the dashboard hides it from the default view. It can
 * never weaken detection or the proof guard, because it is applied after both have run.
 *
 * Every criterion that is present must match; `detector` is required, because "everything
 * from this address" is not a pattern, it is an allowlist entry, and that has its own
 * setting with its own warnings.
 * @experimental
 */
export interface Suppression {
  id: string;
  /** The detector id this rule is about. */
  detector: string;
  /** A path pattern: `*` matches any run of characters, everything else is literal. */
  path?: string;
  /** An address or CIDR range. */
  address?: string;
  /** An actor fingerprint, exactly. */
  fingerprint?: string;
  /** Why, in a sentence. Required. */
  reason: string;
  /** Who created it. */
  author: string;
  /** ISO-8601. */
  createdAt: string;
  /** ISO-8601. Required: a suppression nobody remembers to remove is a blind spot that lasts forever. */
  expiresAt: string;
}

/**
 * What a suppression is created from: everything but what the service fills in.
 * @experimental
 */
export type SuppressionInput = Pick<Suppression, "detector" | "reason" | "expiresAt"> & Partial<Pick<Suppression, "path" | "address" | "fingerprint">>;

/**
 * Filters for listing records.
 * @experimental
 */
export interface TriageQuery {
  status?: TriageStatus;
  /** An owner's name, or `""` for unassigned. */
  owner?: string;
  kind?: "incident" | "case";
  /** At most this many, most recently updated first. */
  limit?: number;
}

/**
 * Where triage records and suppressions are kept.
 *
 * Every method may reject; the service reports a rejection to the caller as a failed write or
 * an unavailable read, and nothing on the request path ever awaits one. Records are keyed by
 * `target`; `put` replaces a whole record, which keeps every backend's write a single
 * operation. Two analysts editing one record at the same moment: the later write wins, and
 * both writes are in the operator log.
 * @experimental
 */
export interface TriageStore {
  /** Which backend this is: `memory`, `file`, `redis`. */
  readonly kind: string;
  get(target: string): TriageRecord | undefined | Promise<TriageRecord | undefined>;
  put(record: TriageRecord): void | Promise<void>;
  /** Every record, in no particular order. Bounded by the store's own cap. */
  list(): TriageRecord[] | Promise<TriageRecord[]>;
  /** Removes records. Answers how many existed. */
  remove(targets: readonly string[]): number | Promise<number>;
  suppressions(): Suppression[] | Promise<Suppression[]>;
  putSuppression(suppression: Suppression): void | Promise<void>;
  removeSuppression(id: string): boolean | Promise<boolean>;
  /** Releases what the store holds open. */
  close?(): void | Promise<void>;
}

/**
 * Caps, public so a configuration past one can be refused rather than silently clamped.
 * @experimental
 */
export const TRIAGE_LIMITS = {
  /** Most comments one record keeps. Past it a new comment is refused, not rotated in: a thread losing its start silently is worse than one that says it is full. */
  maxComments: 200,
  /** Longest comment, in characters. A paragraph or ten; a pasted log belongs in a ticket. */
  maxCommentChars: 4000,
  /** Most records a store keeps. Past it the least recently updated closed record goes first. */
  maxRecords: 100_000,
  /** Most suppressions at once. Each is matched against every new incident, so this is also a cost bound. */
  maxSuppressions: 1000,
  /** Longest a suppression may last, in days. */
  maxSuppressionDays: 365,
  /** Most incidents one bulk change touches. */
  maxBulk: 500,
  /** Longest owner, author, reason or pattern, in characters. */
  maxFieldChars: 256,
} as const;
