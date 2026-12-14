/**
 * The shapes the block push connectors share.
 *
 * A connector is one of the operator's own defences that can hold a list of addresses to
 * refuse: a Cloudflare IP list or access rule, an AWS WAF IP set, an Azure WAF custom rule, or
 * the plain-text feed a firewall polls. The service decides *what* belongs on each list (proof,
 * score, the never-block ranges, approval, expiry, the size cap); a connector only knows how to
 * add and remove a batch of values on its vendor's API, and throws when the vendor refuses.
 */

/**
 * One address on one connector's list.
 * @experimental
 */
export interface BlockPushEntry {
  /** What is written to the vendor: the address, or the prefix the connector widens it to. */
  value: string;
  /** The address that was observed, normalised. Several may share one `value` (an IPv6 /64). */
  address: string;
  /** When it was first admitted to this list, epoch ms. */
  addedAt: number;
  /** When it is taken off again, epoch ms. Extended each time the address is seen again. */
  expiresAt: number;
  /** The address's cumulative score when it was last admitted. */
  score: number;
  /** True when a detection was proof (`certain`). */
  proof: boolean;
  /** Detectors that fired on the hit that admitted it. */
  detectors: string[];
  /** Id of the hit that admitted it, when one did. */
  hit?: string | undefined;
  /** Who approved it, when approval was required. */
  approvedBy?: string[] | undefined;
  /** A vendor's own id for the entry (a Cloudflare access rule id), kept to remove it later. */
  ref?: string | undefined;
}

/**
 * One of the operator's defences. Methods throw (or reject) when the vendor refuses; the
 * service retries a failed batch later, a bounded number of times, and never lets an error
 * reach the request path.
 * @experimental
 */
export interface BlockConnector {
  /** `cloudflare`, `aws`, `azure`, `edl`: names the connector in metrics, logs and routes. */
  readonly id: string;
  /** Most values one call may carry. The service's `batch_size` is clipped to it. */
  readonly maxBatch: number;
  /** The vendor's own ceiling on the list, when it has one. `max_entries` above it is refused at config time. */
  readonly vendorMaxEntries?: number | undefined;
  /**
   * True when the list lives in this process (the EDL feed) and is empty after a restart: the
   * state file's entries are then added again rather than trusted as already held.
   */
  readonly volatile?: boolean | undefined;
  /** What is written for an address, or undefined when this connector cannot hold it (an IPv6 address with no IPv6 set). */
  valueFor(address: string): string | undefined;
  /** Adds the entries. May return vendor ids by value, kept on the entries for `remove`. */
  add(entries: readonly BlockPushEntry[]): Promise<Record<string, string> | undefined>;
  /** Removes the entries. Removing a value the vendor no longer holds is not an error. */
  remove(entries: readonly BlockPushEntry[]): Promise<void>;
}

/**
 * The per-connector filter and limits. The service's `[blockpush]` values are the defaults; a
 * connector's own section may override any of them.
 * @experimental
 */
export interface BlockPushPolicy {
  /** Only addresses with a `certain` detection. Default true. */
  requireProof: boolean;
  /** Only addresses whose cumulative score is at least this. Default 0. */
  minScore: number;
  /** How long an entry stays, ms, counted from the last time the address was seen. */
  ttlMs: number;
  /** Most entries held; past it the least recently confirmed is removed first. */
  maxEntries: number;
  /** Decide and record everything, call no vendor. */
  dryRun: boolean;
}

/**
 * An address waiting for approval before it is pushed anywhere.
 * @experimental
 */
export interface PendingBlock {
  id: string;
  address: string;
  /** Epoch ms. */
  createdAt: number;
  /** Epoch ms after which it can no longer be approved. */
  expiresAt: number;
  /** Epoch ms of the last hit that re-confirmed it. */
  lastSeenAt: number;
  score: number;
  proof: boolean;
  detectors: string[];
  hit?: string | undefined;
  /** Who nominated it by hand, when somebody did; `system` for one a detection queued. */
  proposedBy: string;
  /** Why, in the nominator's words, or the detectors' summary. */
  reason: string;
  approvals: Array<{ by: string; at: number }>;
}

/**
 * What one connector has done, for metrics and the status route.
 * @experimental
 */
export interface ConnectorStats {
  /** Values added at the vendor (or that a dry run would have added). */
  pushed: number;
  /** Values removed, by why. */
  removed: { expired: number; evicted: number; manual: number };
  /** Calls the vendor refused or that failed in transit. */
  failed: number;
  /** Values given up on after the retry budget. */
  dropped: number;
  /** Vendor calls made. */
  calls: number;
  /** Batches held back by the per-minute call ceiling. */
  throttled: number;
}
