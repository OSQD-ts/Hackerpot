import { randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import net from "node:net";
import { IpAllowlist } from "../allowlist.js";
import { systemClock, type Clock } from "../internal/clock.js";
import { normalizeAddress } from "../internal/ip.js";
import { NO_OPERATOR_LOG, type OperatorLog } from "../oplog.js";
import type { PolicyActor } from "../policy/changes.js";
import type { HoneypotHit } from "../types.js";
import type { BlockConnector, BlockPushEntry, BlockPushPolicy, ConnectorStats, PendingBlock } from "./types.js";

/**
 * Pushing blocks out to the operator's own defences: a Cloudflare list, an AWS WAF IP set, an
 * Azure WAF custom rule, a feed a firewall polls.
 *
 * The honeypot's own block refuses an address only where the honeypot answers. A scanner caught
 * on a trap path keeps probing the real application behind the same edge at full speed, and the
 * edge is where it is cheapest to stop. This service watches recorded hits, decides which
 * addresses belong on each defence's list, and keeps those lists in step: added in batches,
 * taken off again when they expire, bounded in size, with every change in the operator log.
 *
 * What makes it safe to point at a production edge:
 *
 * - **Proof by default.** An address is pushed only when a detection was proof (`certain`): a
 *   replayed honeytoken, a tool naming itself, a trap. Scores are sums of guesses, and a guess
 *   pushed to the edge refuses a customer the whole site, not one honeypot path.
 * - **Never-block ranges.** Private, loopback, link-local, CGNAT and multicast space, the
 *   operator's own ranges, the engine's allowlist and (when the published lists are loaded)
 *   verified crawler ranges are never pushed, whatever they did.
 * - **Optional four-eyes approval.** With `requireApproval`, a candidate waits in a queue until
 *   a named person approves it; an address nominated by hand needs somebody other than the
 *   nominator. Identities that cannot be told apart cannot approve, as for policy changes.
 * - **Expiry and a ceiling.** Each entry has a time to live, extended while the address keeps
 *   attacking, and each list a maximum size past which the least recently confirmed entry is
 *   removed first. A list the honeypot fills is a list the honeypot empties.
 * - **Batched, rate-limited, fail-open.** `observe` is synchronous, never throws and never
 *   waits on a vendor: it updates in-memory state. A timer flushes batches within a per-minute
 *   call ceiling. A vendor that refuses or stalls costs a retry later, and after
 *   `maxAttempts` the batch is dropped and logged; nothing reaches the request path.
 * - **Dry run.** Everything is decided and recorded, and no vendor is called.
 *
 * Off by default. One process should push: replicas each running it would each add their own
 * entries, and each would only remove what it added.
 */

/** The never-block ranges every connector honours: space no attacker on the internet reaches you from. */
const SPECIAL_USE_RANGES = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "::/128",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
  "ff00::/8",
];

/**
 * The never-block ranges built in, as CIDR text, for documentation and tests.
 * @experimental
 */
export const BLOCK_PUSH_SPECIAL_RANGES: readonly string[] = Object.freeze([...SPECIAL_USE_RANGES]);

/**
 * Most pending approvals held, whatever the config says.
 * @experimental
 */
export const MAX_BLOCK_PUSH_PENDING = 10_000;
/**
 * Most entries one connector holds, whatever the config says.
 * @experimental
 */
export const MAX_BLOCK_PUSH_ENTRIES = 100_000;
/** Addresses named in one operator log entry; past it the entry says how many more. */
const OPLOG_ADDRESSES = 100;
/** Longest reason kept for a nomination or a rejection. */
const MAX_REASON_CHARS = 500;
/** Longest actor name recorded. */
const MAX_ACTOR_CHARS = 128;
/** Largest state file read back. */
const MAX_STATE_BYTES = 64 * 1024 * 1024;

/**
 * A refusal with the HTTP status a route answers it with.
 * @experimental
 */
export class BlockPushError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
    this.name = "BlockPushError";
  }
}

/**
 * One connector and the limits it runs under.
 * @experimental
 */
export interface BlockPushConnectorSetup {
  connector: BlockConnector;
  policy: BlockPushPolicy;
  /** Most vendor calls a minute. Past it, batches wait for the next window. */
  maxCallsPerMinute: number;
}

/** @experimental */
export interface BlockPushOptions {
  connectors: BlockPushConnectorSetup[];
  /** Queue every candidate for approval instead of pushing it. Default false. */
  requireApproval?: boolean;
  /** Approvals, from distinct named people other than a nominator, before a pending block is pushed. Default 1. */
  approversMin?: number;
  /** How long a pending block waits, and how long a rejected or unblocked address is held back, ms. Default 24 hours. */
  approvalTtlMs?: number;
  /** Most pending blocks; past it new candidates are dropped and counted. Default 1000. */
  maxPending?: number;
  /** Most values per vendor call, clipped to each connector's own maximum. Default 100. */
  batchSize?: number;
  /** How often queued changes are flushed and expiry is swept, ms. Default 5000. */
  flushIntervalMs?: number;
  /** Failed attempts before a batch is dropped. Default 5. */
  maxAttempts?: number;
  /** Ranges never pushed, besides the built-in special-use ones: the operator's own, a partner's. */
  neverBlock?: string[];
  /** The engine's allowlist, read on each candidate so a reload's changes apply. */
  isAllowlisted?: (ip: string) => boolean;
  /** True for an address inside a verified crawler's published range. */
  isCrawler?: (ip: string) => boolean;
  /** Where the lists' state is kept between restarts, so entries pushed before one still expire. Empty: memory only. */
  statePath?: string;
  operatorLog?: OperatorLog;
  clock?: Clock;
  onError?: (error: Error, connector?: string) => void;
  /** One structured line per push, removal or refusal, for the service log. */
  onEvent?: (event: Record<string, unknown>) => void;
}

/** Why a candidate was not pushed, for `hackerpot_blockpush_skipped_total`. */
type SkipReason = "not-ip" | "never-block" | "allowlisted" | "crawler" | "no-proof" | "low-score" | "unsupported" | "held-back" | "pending-full";
const SKIP_REASONS: readonly SkipReason[] = ["not-ip", "never-block", "allowlisted", "crawler", "no-proof", "low-score", "unsupported", "held-back", "pending-full"];

type RemoveReason = "expired" | "evicted" | "manual";

interface ConnectorState {
  readonly connector: BlockConnector;
  readonly policy: BlockPushPolicy;
  readonly maxCallsPerMinute: number;
  readonly batch: number;
  /** By value, least recently confirmed first: the eviction order. */
  readonly entries: Map<string, BlockPushEntry>;
  /** Values the vendor is known to hold. */
  readonly active: Set<string>;
  readonly toAdd: Set<string>;
  readonly toRemove: Map<string, { entry: BlockPushEntry; reason: RemoveReason }>;
  readonly attempts: Map<string, number>;
  calls: number[];
  busy: boolean;
  readonly stats: ConnectorStats;
}

/**
 * An entry, a pending block, a connector's summary: what the routes answer with.
 * @experimental
 */
export interface BlockPushEntryView extends BlockPushEntry {
  connector: string;
  /** `active` once the vendor holds it, `queued` before, `removing` on its way off. */
  state: "active" | "queued" | "removing";
}

/** @experimental */
export interface BlockPushConnectorView {
  id: string;
  dryRun: boolean;
  requireProof: boolean;
  minScore: number;
  ttlSeconds: number;
  maxEntries: number;
  maxCallsPerMinute: number;
  entries: number;
  queuedAdds: number;
  queuedRemovals: number;
  stats: ConnectorStats;
}

/** @experimental */
export interface PendingBlockView extends Omit<PendingBlock, "createdAt" | "expiresAt" | "lastSeenAt" | "approvals"> {
  createdAt: string;
  expiresAt: string;
  lastSeenAt: string;
  approvals: Array<{ by: string; at: string }>;
  approversMin: number;
}

/** Thrown inside a flush to end that connector's flush until the next tick; not an error to report. */
class HaltFlush extends Error {}

const cleanName = (name: string): string => name.trim().slice(0, MAX_ACTOR_CHARS);
const nameKey = (name: string): string => cleanName(name).toLowerCase();
const cleanReason = (reason: string | undefined, fallback: string): string => {
  const text = (reason ?? "").replace(/\s+/g, " ").trim();
  return (text === "" ? fallback : text).slice(0, MAX_REASON_CHARS);
};

/** @experimental */
export class BlockPushService {
  readonly requireApproval: boolean;
  readonly approversMin: number;
  private readonly approvalTtlMs: number;
  private readonly maxPending: number;
  private readonly flushIntervalMs: number;
  private readonly maxAttempts: number;
  private readonly states: ConnectorState[];
  private readonly neverBlock: IpAllowlist;
  private readonly special = new IpAllowlist(SPECIAL_USE_RANGES);
  private readonly pendingByAddress = new Map<string, PendingBlock>();
  /** Rejected or unblocked addresses, held back until the epoch ms given. Bounded by `maxPending`. */
  private readonly heldBack = new Map<string, number>();
  private readonly skipped = new Map<SkipReason, number>(SKIP_REASONS.map((reason) => [reason, 0]));
  private readonly clock: Clock;
  private readonly oplog: OperatorLog;
  private timer: ReturnType<typeof setInterval> | undefined;
  private dirty = false;
  private saving = false;
  private flushing: Promise<void> | undefined;

  constructor(private readonly options: BlockPushOptions) {
    const approversMin = options.approversMin ?? 1;
    if (!Number.isInteger(approversMin) || approversMin < 1) throw new Error(`approversMin must be a whole number of at least 1, got ${approversMin}`);
    const maxPending = options.maxPending ?? 1000;
    if (!Number.isInteger(maxPending) || maxPending < 1 || maxPending > MAX_BLOCK_PUSH_PENDING) throw new Error(`maxPending must be from 1 to ${MAX_BLOCK_PUSH_PENDING}, got ${maxPending}`);
    const batchSize = options.batchSize ?? 100;
    if (!Number.isInteger(batchSize) || batchSize < 1) throw new Error(`batchSize must be a whole number of at least 1, got ${batchSize}`);
    if (options.connectors.length === 0) throw new Error("block push needs at least one connector");
    const ids = new Set<string>();
    for (const setup of options.connectors) {
      const { connector, policy } = setup;
      if (ids.has(connector.id)) throw new Error(`two block push connectors are named "${connector.id}"`);
      ids.add(connector.id);
      if (!Number.isInteger(policy.maxEntries) || policy.maxEntries < 1 || policy.maxEntries > MAX_BLOCK_PUSH_ENTRIES) throw new Error(`${connector.id}: maxEntries must be from 1 to ${MAX_BLOCK_PUSH_ENTRIES}, got ${policy.maxEntries}`);
      // Refused rather than clipped: a list the file says holds 20000 that the vendor caps at
      // 10000 would fail on every push past the cap, quietly.
      if (connector.vendorMaxEntries !== undefined && policy.maxEntries > connector.vendorMaxEntries) throw new Error(`${connector.id}: maxEntries ${policy.maxEntries} is above what the vendor holds (${connector.vendorMaxEntries})`);
      if (!(policy.ttlMs > 0)) throw new Error(`${connector.id}: ttl must be greater than 0, or nothing pushed would ever be removed`);
      if (!Number.isInteger(setup.maxCallsPerMinute) || setup.maxCallsPerMinute < 1) throw new Error(`${connector.id}: maxCallsPerMinute must be at least 1`);
    }
    const neverBlock = new IpAllowlist(options.neverBlock ?? []);
    if (neverBlock.invalid.length > 0) throw new Error(`never-block entries are not addresses or ranges: ${neverBlock.invalid.join(", ")}`);
    this.neverBlock = neverBlock;
    this.requireApproval = options.requireApproval === true;
    this.approversMin = approversMin;
    this.approvalTtlMs = options.approvalTtlMs ?? 24 * 3_600_000;
    if (!(this.approvalTtlMs > 0)) throw new Error("approvalTtlMs must be greater than 0");
    this.maxPending = maxPending;
    this.flushIntervalMs = options.flushIntervalMs ?? 5000;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.clock = options.clock ?? systemClock;
    this.oplog = options.operatorLog ?? NO_OPERATOR_LOG;
    this.states = options.connectors.map((setup) => ({
      connector: setup.connector,
      policy: setup.policy,
      maxCallsPerMinute: setup.maxCallsPerMinute,
      batch: Math.max(1, Math.min(batchSize, setup.connector.maxBatch)),
      entries: new Map(),
      active: new Set(),
      toAdd: new Set(),
      toRemove: new Map(),
      attempts: new Map(),
      calls: [],
      busy: false,
      stats: { pushed: 0, removed: { expired: 0, evicted: 0, manual: 0 }, failed: 0, dropped: 0, calls: 0, throttled: 0 },
    }));
  }

  /** The connectors' ids, in configuration order. */
  get connectorIds(): string[] {
    return this.states.map((state) => state.connector.id);
  }

  /** Reads the state file, when there is one, and starts the flush timer. Unref'd. */
  async start(): Promise<void> {
    await this.load();
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => void this.flush(), this.flushIntervalMs);
    this.timer.unref?.();
  }

  /** Stops the timer, runs one last flush, and saves the state. */
  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.flush();
  }

  private error(error: unknown, connector?: string): void {
    try {
      this.options.onError?.(error instanceof Error ? error : new Error(String(error)), connector);
    } catch {
      /* a reporting hook that throws must not take the service with it */
    }
  }

  private event(event: Record<string, unknown>): void {
    try {
      this.options.onEvent?.({ kind: "blockpush", ...event });
    } catch {
      /* as above */
    }
  }

  private skip(reason: SkipReason): void {
    this.skipped.set(reason, (this.skipped.get(reason) ?? 0) + 1);
  }

  /** Why an address may never be pushed, or undefined when it may be. */
  private neverReason(address: string): SkipReason | undefined {
    if (this.special.allows(address) || this.neverBlock.allows(address)) return "never-block";
    if (this.options.isAllowlisted?.(address) === true) return "allowlisted";
    if (this.options.isCrawler?.(address) === true) return "crawler";
    return undefined;
  }

  private isHeldBack(address: string, now: number): boolean {
    const until = this.heldBack.get(address);
    if (until === undefined) return false;
    if (until <= now) {
      this.heldBack.delete(address);
      return false;
    }
    return true;
  }

  private holdBack(address: string, now: number): void {
    if (!this.heldBack.has(address) && this.heldBack.size >= this.maxPending) {
      for (const [held, until] of this.heldBack) if (until <= now) this.heldBack.delete(held);
      // Still full: the oldest hold goes. A hold is a courtesy, and the map must stay bounded.
      if (this.heldBack.size >= this.maxPending) this.heldBack.delete(this.heldBack.keys().next().value!);
    }
    this.heldBack.set(address, now + this.approvalTtlMs);
  }

  /**
   * Considers one recorded hit. Synchronous, never throws, never waits on a vendor: the hit
   * path calls it for every incident.
   */
  observe(hit: HoneypotHit): void {
    try {
      const address = normalizeAddress(hit.ip);
      if (net.isIP(address) === 0) {
        this.skip("not-ip");
        return;
      }
      const proof = hit.detections.some((detection) => detection.certain === true);
      const score = hit.totalScore;
      const never = this.neverReason(address);
      if (never !== undefined) {
        this.skip(never);
        return;
      }
      const now = this.clock.now();
      let firstMiss: SkipReason | undefined;
      const accepting = this.states.filter((state) => {
        if (state.policy.requireProof && !proof) {
          firstMiss ??= "no-proof";
          return false;
        }
        if (score < state.policy.minScore) {
          firstMiss ??= "low-score";
          return false;
        }
        if (state.connector.valueFor(address) === undefined) {
          firstMiss ??= "unsupported";
          return false;
        }
        return true;
      });
      if (accepting.length === 0) {
        this.skip(firstMiss ?? "no-proof");
        return;
      }
      if (this.isHeldBack(address, now)) {
        this.skip("held-back");
        return;
      }
      const candidate = { address, score, proof, detectors: hit.detections.map((detection) => detection.detector), hit: hit.id };
      if (!this.requireApproval) {
        for (const state of accepting) this.admit(state, candidate, now);
        return;
      }
      // Already pushed everywhere it would go: a fresh sighting only extends its life.
      if (accepting.every((state) => state.entries.has(state.connector.valueFor(address)!))) {
        for (const state of accepting) this.admit(state, candidate, now);
        return;
      }
      this.queuePending({ ...candidate, proposedBy: "system", reason: hit.detections.map((detection) => detection.summary).join("; ") }, now);
    } catch (err) {
      this.error(err);
    }
  }

  private queuePending(candidate: { address: string; score: number; proof: boolean; detectors: string[]; hit?: string | undefined; proposedBy: string; reason: string }, now: number): PendingBlock | undefined {
    this.sweepPending(now);
    const existing = this.pendingByAddress.get(candidate.address);
    if (existing !== undefined) {
      existing.lastSeenAt = now;
      existing.score = Math.max(existing.score, candidate.score);
      existing.proof ||= candidate.proof;
      return existing;
    }
    if (this.pendingByAddress.size >= this.maxPending) {
      // Dropped, not queued behind the others: a flood of candidates must not grow memory, and
      // an address that keeps attacking comes back on its next hit once there is room.
      this.skip("pending-full");
      return undefined;
    }
    const pending: PendingBlock = {
      id: `bp-${randomBytes(6).toString("hex")}`,
      address: candidate.address,
      createdAt: now,
      expiresAt: now + this.approvalTtlMs,
      lastSeenAt: now,
      score: candidate.score,
      proof: candidate.proof,
      detectors: candidate.detectors.slice(0, 32),
      ...(candidate.hit !== undefined ? { hit: candidate.hit } : {}),
      proposedBy: candidate.proposedBy,
      reason: cleanReason(candidate.reason, "No reason given."),
      approvals: [],
    };
    this.pendingByAddress.set(pending.address, pending);
    this.dirty = true;
    this.oplog.record({ actor: candidate.proposedBy, action: "blockpush.propose", target: pending.address, detail: { pending: pending.id, score: pending.score, proof: pending.proof, detectors: pending.detectors, reason: pending.reason } });
    this.event({ op: "propose", ip: pending.address, pending: pending.id, by: candidate.proposedBy });
    return pending;
  }

  private sweepPending(now: number): void {
    for (const [address, pending] of this.pendingByAddress) {
      if (pending.expiresAt > now) continue;
      this.pendingByAddress.delete(address);
      this.dirty = true;
      this.oplog.record({ actor: "system", action: "blockpush.expire", target: address, detail: { pending: pending.id, note: "not approved in time" } });
    }
  }

  /** Puts an address on one connector's list, or extends the life of one already there. */
  private admit(state: ConnectorState, candidate: { address: string; score: number; proof: boolean; detectors: string[]; hit?: string | undefined; approvedBy?: string[] }, now: number): void {
    const value = state.connector.valueFor(candidate.address);
    if (value === undefined) return;
    const expiresAt = now + state.policy.ttlMs;
    const existing = state.entries.get(value);
    if (existing !== undefined) {
      // To the back of the eviction order: this one was confirmed most recently.
      state.entries.delete(value);
      existing.expiresAt = Math.max(existing.expiresAt, expiresAt);
      existing.score = Math.max(existing.score, candidate.score);
      existing.proof ||= candidate.proof;
      state.entries.set(value, existing);
      this.dirty = true;
      return;
    }
    const removing = state.toRemove.get(value);
    if (removing !== undefined) state.toRemove.delete(value);
    while (state.entries.size >= state.policy.maxEntries) {
      const [oldest, entry] = state.entries.entries().next().value!;
      state.entries.delete(oldest);
      state.attempts.delete(oldest);
      state.toAdd.delete(oldest);
      // Never pushed: nothing to take off the vendor's list.
      if (state.active.has(oldest)) state.toRemove.set(oldest, { entry, reason: "evicted" });
    }
    const entry: BlockPushEntry = {
      value,
      address: candidate.address,
      addedAt: removing?.entry.addedAt ?? now,
      expiresAt,
      score: candidate.score,
      proof: candidate.proof,
      detectors: candidate.detectors.slice(0, 32),
      ...(candidate.hit !== undefined ? { hit: candidate.hit } : {}),
      ...(candidate.approvedBy !== undefined ? { approvedBy: candidate.approvedBy } : {}),
      ...(removing?.entry.ref !== undefined ? { ref: removing.entry.ref } : {}),
    };
    state.entries.set(value, entry);
    // A value on its way off that comes back is simply kept: the vendor still holds it.
    if (!state.active.has(value)) state.toAdd.add(value);
    this.dirty = true;
  }

  /** Runs one flush of every connector and the pending sweep, then saves the state. Concurrent calls share one run. */
  flush(): Promise<void> {
    if (this.flushing !== undefined) return this.flushing;
    this.flushing = (async () => {
      try {
        const now = this.clock.now();
        this.sweepPending(now);
        await Promise.all(this.states.map((state) => this.flushConnector(state)));
        await this.save();
      } catch (err) {
        this.error(err);
      } finally {
        this.flushing = undefined;
      }
    })();
    return this.flushing;
  }

  private async flushConnector(state: ConnectorState): Promise<void> {
    if (state.busy) return;
    state.busy = true;
    try {
      const now = this.clock.now();
      for (const [value, entry] of state.entries) {
        if (entry.expiresAt > now) continue;
        state.entries.delete(value);
        state.attempts.delete(value);
        state.toAdd.delete(value);
        if (state.active.has(value)) state.toRemove.set(value, { entry, reason: "expired" });
        this.dirty = true;
      }
      while (state.toRemove.size > 0 || state.toAdd.size > 0) {
        const at = this.clock.now();
        state.calls = state.calls.filter((t) => at - t < 60_000);
        if (!state.policy.dryRun && state.calls.length >= state.maxCallsPerMinute) {
          state.stats.throttled += 1;
          return;
        }
        // Removals first: they make room, and an expired entry is a block nobody decided to keep.
        if (state.toRemove.size > 0) await this.removeBatch(state, at);
        else await this.addBatch(state, at);
      }
    } catch (err) {
      if (!(err instanceof HaltFlush)) throw err;
    } finally {
      state.busy = false;
    }
  }

  private failure(state: ConnectorState, values: string[], err: unknown): string[] {
    state.stats.failed += 1;
    this.error(new Error(`${state.connector.id}: ${(err as Error)?.message ?? String(err)}`), state.connector.id);
    const dropped: string[] = [];
    for (const value of values) {
      const attempts = (state.attempts.get(value) ?? 0) + 1;
      if (attempts >= this.maxAttempts) {
        state.attempts.delete(value);
        dropped.push(value);
      } else {
        state.attempts.set(value, attempts);
      }
    }
    return dropped;
  }

  private async addBatch(state: ConnectorState, now: number): Promise<void> {
    const values = [...state.toAdd].slice(0, state.batch);
    const entries = values.map((value) => state.entries.get(value)).filter((entry): entry is BlockPushEntry => entry !== undefined);
    for (const value of values) if (!state.entries.has(value)) state.toAdd.delete(value);
    if (entries.length === 0) return;
    const dryRun = state.policy.dryRun;
    try {
      let refs: Record<string, string> | undefined;
      if (!dryRun) {
        state.calls.push(now);
        state.stats.calls += 1;
        refs = await state.connector.add(entries);
      }
      for (const entry of entries) {
        state.toAdd.delete(entry.value);
        state.attempts.delete(entry.value);
        state.active.add(entry.value);
        const ref = refs?.[entry.value];
        if (ref !== undefined) entry.ref = ref;
      }
      state.stats.pushed += entries.length;
      this.record(state, "push", entries, "ok", { dryRun });
    } catch (err) {
      const dropped = this.failure(state, entries.map((entry) => entry.value), err);
      for (const value of dropped) {
        state.toAdd.delete(value);
        state.entries.delete(value);
      }
      state.stats.dropped += dropped.length;
      this.record(state, "push", entries, "failed", { error: (err as Error)?.message?.slice(0, 300), dropped: dropped.length });
      // A refused batch waits for the next tick rather than spinning against the vendor.
      throw new HaltFlush();
    } finally {
      this.dirty = true;
    }
  }

  private async removeBatch(state: ConnectorState, now: number): Promise<void> {
    const batch = [...state.toRemove.entries()].slice(0, state.batch);
    const entries = batch.map(([, item]) => item.entry);
    const dryRun = state.policy.dryRun;
    try {
      if (!dryRun) {
        state.calls.push(now);
        state.stats.calls += 1;
        await state.connector.remove(entries);
      }
      const reasons: Record<RemoveReason, number> = { expired: 0, evicted: 0, manual: 0 };
      for (const [value, item] of batch) {
        state.toRemove.delete(value);
        state.attempts.delete(value);
        state.active.delete(value);
        reasons[item.reason] += 1;
        state.stats.removed[item.reason] += 1;
      }
      this.record(state, "remove", entries, "ok", { dryRun, reasons });
    } catch (err) {
      const dropped = this.failure(state, batch.map(([value]) => value), err);
      for (const value of dropped) {
        // Given up: the vendor may still hold it, and the operator log says so.
        state.toRemove.delete(value);
        state.active.delete(value);
      }
      state.stats.dropped += dropped.length;
      this.record(state, "remove", entries, "failed", { error: (err as Error)?.message?.slice(0, 300), dropped: dropped.length, ...(dropped.length > 0 ? { note: "dropped values may still be held by the vendor; remove them there by hand" } : {}) });
      throw new HaltFlush();
    } finally {
      this.dirty = true;
    }
  }

  private record(state: ConnectorState, op: "push" | "remove", entries: BlockPushEntry[], outcome: "ok" | "failed", extra: Record<string, unknown>): void {
    const values = entries.map((entry) => entry.value);
    const approvedBy = [...new Set(entries.flatMap((entry) => entry.approvedBy ?? []))];
    this.oplog.record({
      actor: approvedBy.at(-1) ?? "system",
      action: op === "push" ? "blockpush.push" : "blockpush.remove",
      target: state.connector.id,
      outcome,
      detail: {
        count: values.length,
        values: values.slice(0, OPLOG_ADDRESSES),
        ...(values.length > OPLOG_ADDRESSES ? { more: values.length - OPLOG_ADDRESSES } : {}),
        ...(approvedBy.length > 0 ? { approvedBy } : {}),
        ...extra,
      },
    });
    this.event({ op, connector: state.connector.id, count: values.length, outcome, ...extra });
  }

  // --- the routes' side ----------------------------------------------------------------------

  /**
   * Nominates an address by hand. It always waits for approval by somebody else, whatever
   * `requireApproval` says: a human judgement skips the proof and score filters, so it gets a
   * second human instead. The never-block ranges still apply.
   */
  nominate(addressText: string, actor: PolicyActor, reason?: string): PendingBlockView {
    const name = cleanName(actor.name);
    if (name === "") throw new BlockPushError(403, "this nomination cannot be attributed to anybody, so it is refused");
    if (!actor.distinct) throw new BlockPushError(403, `${actor.why ?? `"${name}" may be several people`}, so nobody could prove the approver is somebody else; nominate with a named management key`);
    const address = normalizeAddress(addressText);
    if (net.isIP(address) === 0) throw new BlockPushError(400, "not an IP address");
    const never = this.neverReason(address);
    if (never !== undefined) throw new BlockPushError(400, `${address} is in a never-block range (${never}), so it cannot be pushed`);
    if (this.states.every((state) => state.connector.valueFor(address) === undefined)) throw new BlockPushError(400, `no connector can hold ${address}`);
    const now = this.clock.now();
    const existing = this.pendingByAddress.get(address);
    if (existing !== undefined) throw new BlockPushError(409, `${address} is already waiting for approval as ${existing.id}`);
    const pending = this.queuePending({ address, score: 0, proof: false, detectors: [], proposedBy: name, reason: cleanReason(reason, "Nominated by hand.") }, now);
    if (pending === undefined) throw new BlockPushError(409, `${this.maxPending} blocks are already waiting; approve or reject some first`);
    return this.view(pending);
  }

  private findPending(id: string): PendingBlock {
    for (const pending of this.pendingByAddress.values()) if (pending.id === id) return pending;
    throw new BlockPushError(404, `no pending block "${id}" (it may have been decided or expired)`);
  }

  /** Approves a pending block. With enough approvals it is pushed to every connector that accepts it. */
  approve(id: string, actor: PolicyActor, note?: string): PendingBlockView {
    const now = this.clock.now();
    this.sweepPending(now);
    const pending = this.findPending(id);
    const name = cleanName(actor.name);
    const refuse = (message: string): never => {
      this.oplog.record({ actor: name || "unknown", action: "blockpush.approve", target: pending.address, outcome: "refused", detail: { pending: id, reason: message } });
      throw new BlockPushError(403, message);
    };
    if (name === "") refuse("this approval cannot be attributed to anybody, so it is refused");
    if (!actor.distinct) refuse(`${actor.why ?? `"${name}" may be several people`}, so this approval could be the nominator's own; approve with a named management key`);
    if (pending.proposedBy !== "system" && nameKey(pending.proposedBy) === nameKey(name)) refuse(`${name} nominated this block and cannot also approve it; a second person has to`);
    if (pending.approvals.some((approval) => nameKey(approval.by) === nameKey(name))) refuse(`${name} has already approved this block; it needs a different person`);
    pending.approvals.push({ by: name, at: now });
    this.dirty = true;
    this.oplog.record({ actor: name, action: "blockpush.approve", target: pending.address, detail: { pending: id, approvals: pending.approvals.length, of: this.approversMin, ...(note ? { note: cleanReason(note, "") } : {}) } });
    const view = this.view(pending);
    if (pending.approvals.length < this.approversMin) return view;
    this.pendingByAddress.delete(pending.address);
    const manual = pending.proposedBy !== "system";
    const approvedBy = pending.approvals.map((approval) => approval.by);
    for (const state of this.states) {
      // A hand nomination skips the proof and score filters (two people decided instead); one a
      // detection queued is held to them, as it would have been without approval.
      if (!manual && ((state.policy.requireProof && !pending.proof) || pending.score < state.policy.minScore)) continue;
      this.admit(state, { address: pending.address, score: pending.score, proof: pending.proof, detectors: pending.detectors, hit: pending.hit, approvedBy }, now);
    }
    this.event({ op: "approved", ip: pending.address, pending: id, by: approvedBy });
    return view;
  }

  /** Rejects a pending block. The address is held back from the queue for the approval time. */
  reject(id: string, actor: PolicyActor, note?: string): PendingBlockView {
    const now = this.clock.now();
    this.sweepPending(now);
    const pending = this.findPending(id);
    const name = cleanName(actor.name);
    if (name === "") throw new BlockPushError(403, "this rejection cannot be attributed to anybody, so it is refused");
    this.pendingByAddress.delete(pending.address);
    this.holdBack(pending.address, now);
    this.dirty = true;
    this.oplog.record({ actor: name, action: "blockpush.reject", target: pending.address, detail: { pending: id, ...(note ? { note: cleanReason(note, "") } : {}) } });
    this.event({ op: "rejected", ip: pending.address, pending: id, by: name });
    return this.view(pending);
  }

  /**
   * Takes an address off every list now, and holds it back from being pushed again for the
   * approval time: unblocking a false positive must not be undone by its next request.
   */
  unblock(addressText: string, actor: string): { address: string; connectors: string[] } {
    const address = normalizeAddress(addressText);
    if (net.isIP(address) === 0) throw new BlockPushError(400, "not an IP address");
    const now = this.clock.now();
    const touched: string[] = [];
    for (const state of this.states) {
      const value = state.connector.valueFor(address);
      if (value === undefined) continue;
      const entry = state.entries.get(value);
      if (entry === undefined) continue;
      state.entries.delete(value);
      state.attempts.delete(value);
      state.toAdd.delete(value);
      if (state.active.has(value)) state.toRemove.set(value, { entry, reason: "manual" });
      touched.push(state.connector.id);
    }
    const pending = this.pendingByAddress.get(address);
    if (pending !== undefined) this.pendingByAddress.delete(address);
    if (touched.length === 0 && pending === undefined) throw new BlockPushError(404, `${address} is on no list and waiting for no approval`);
    this.holdBack(address, now);
    this.dirty = true;
    this.oplog.record({ actor: cleanName(actor) || "unknown", action: "blockpush.unblock", target: address, detail: { connectors: touched, ...(pending !== undefined ? { pending: pending.id } : {}) } });
    this.event({ op: "unblock", ip: address, connectors: touched, by: actor });
    return { address, connectors: touched };
  }

  private view(pending: PendingBlock): PendingBlockView {
    const iso = (ms: number): string => new Date(ms).toISOString();
    return {
      ...pending,
      detectors: [...pending.detectors],
      createdAt: iso(pending.createdAt),
      expiresAt: iso(pending.expiresAt),
      lastSeenAt: iso(pending.lastSeenAt),
      approvals: pending.approvals.map((approval) => ({ by: approval.by, at: iso(approval.at) })),
      approversMin: this.approversMin,
    };
  }

  /** Pending blocks, oldest first. */
  pending(): PendingBlockView[] {
    this.sweepPending(this.clock.now());
    return [...this.pendingByAddress.values()].map((pending) => this.view(pending));
  }

  /** Entries, for one connector or every one. At most `limit`, least recently confirmed first. */
  entries(connector?: string, limit = 1000): BlockPushEntryView[] {
    const out: BlockPushEntryView[] = [];
    for (const state of this.states) {
      if (connector !== undefined && state.connector.id !== connector) continue;
      for (const entry of state.entries.values()) {
        if (out.length >= limit) return out;
        out.push({ ...entry, detectors: [...entry.detectors], connector: state.connector.id, state: state.active.has(entry.value) ? "active" : "queued" });
      }
      for (const { entry } of state.toRemove.values()) {
        if (out.length >= limit) return out;
        out.push({ ...entry, detectors: [...entry.detectors], connector: state.connector.id, state: "removing" });
      }
    }
    return out;
  }

  /** One summary per connector. */
  connectors(): BlockPushConnectorView[] {
    return this.states.map((state) => ({
      id: state.connector.id,
      dryRun: state.policy.dryRun,
      requireProof: state.policy.requireProof,
      minScore: state.policy.minScore,
      ttlSeconds: Math.round(state.policy.ttlMs / 1000),
      maxEntries: state.policy.maxEntries,
      maxCallsPerMinute: state.maxCallsPerMinute,
      entries: state.entries.size,
      queuedAdds: state.toAdd.size,
      queuedRemovals: state.toRemove.size,
      stats: { ...state.stats, removed: { ...state.stats.removed } },
    }));
  }

  /** Candidates not pushed, by reason. */
  skippedCounts(): Record<string, number> {
    return Object.fromEntries(this.skipped);
  }

  /** The Prometheus series, appended to `/metrics`. Labels are connector ids and our own words. */
  metricsText(): string {
    const lines: string[] = [];
    const series = (name: string, type: "counter" | "gauge", help: string, rows: Array<[string, number]>): void => {
      lines.push(`# HELP hackerpot_blockpush_${name} ${help}`, `# TYPE hackerpot_blockpush_${name} ${type}`);
      for (const [labels, value] of rows) lines.push(`hackerpot_blockpush_${name}${labels} ${value}`);
    };
    const by = (id: string): string => `{connector="${id}"}`;
    series("pushed_total", "counter", "Values added to a defence (or that a dry run would have added), by connector.", this.states.map((s) => [by(s.connector.id), s.stats.pushed]));
    series(
      "removed_total",
      "counter",
      "Values removed from a defence, by connector and reason.",
      this.states.flatMap((s) => (Object.entries(s.stats.removed) as Array<[string, number]>).map(([reason, n]) => [`{connector="${s.connector.id}",reason="${reason}"}`, n] as [string, number])),
    );
    series("failed_total", "counter", "Vendor calls that failed, by connector.", this.states.map((s) => [by(s.connector.id), s.stats.failed]));
    series("dropped_total", "counter", "Values given up on after the retry budget, by connector.", this.states.map((s) => [by(s.connector.id), s.stats.dropped]));
    series("calls_total", "counter", "Vendor calls made, by connector.", this.states.map((s) => [by(s.connector.id), s.stats.calls]));
    series("throttled_total", "counter", "Flushes held back by the per-minute call ceiling, by connector.", this.states.map((s) => [by(s.connector.id), s.stats.throttled]));
    series("entries", "gauge", "Entries on each defence's list, as this process tracks it.", this.states.map((s) => [by(s.connector.id), s.entries.size]));
    series("queued", "gauge", "Changes waiting to be flushed, by connector.", this.states.map((s) => [by(s.connector.id), s.toAdd.size + s.toRemove.size]));
    series("dry_run", "gauge", "1 when the connector only records what it would do.", this.states.map((s) => [by(s.connector.id), s.policy.dryRun ? 1 : 0]));
    series("pending", "gauge", "Blocks waiting for approval.", [["", this.pendingByAddress.size]]);
    series("skipped_total", "counter", "Candidates not pushed, by reason.", SKIP_REASONS.map((reason) => [`{reason="${reason}"}`, this.skipped.get(reason) ?? 0]));
    return `${lines.join("\n")}\n`;
  }

  // --- state between restarts ----------------------------------------------------------------

  private async save(): Promise<void> {
    const path = this.options.statePath;
    if (path === undefined || path === "" || !this.dirty || this.saving) return;
    this.saving = true;
    this.dirty = false;
    try {
      const doc = {
        version: 1,
        savedAt: new Date(this.clock.now()).toISOString(),
        connectors: Object.fromEntries(
          this.states.map((state) => [
            state.connector.id,
            { entries: [...state.entries.values()], active: [...state.active], removing: [...state.toRemove.entries()].map(([value, item]) => ({ value, reason: item.reason, entry: item.entry })) },
          ]),
        ),
        pending: [...this.pendingByAddress.values()],
        heldBack: [...this.heldBack.entries()],
      };
      await mkdir(dirname(path), { recursive: true });
      const tmp = `${path}.${process.pid}.tmp`;
      await writeFile(tmp, JSON.stringify(doc), { mode: 0o600 });
      await chmod(tmp, 0o600).catch(() => undefined);
      await rename(tmp, path);
    } catch (err) {
      this.dirty = true;
      this.error(new Error(`block push state ${path} could not be written: ${(err as Error).message}`));
    } finally {
      this.saving = false;
    }
  }

  private async load(): Promise<void> {
    const path = this.options.statePath;
    if (path === undefined || path === "") return;
    let text: string;
    try {
      text = await readFile(path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      this.error(new Error(`block push state ${path} could not be read (${(err as NodeJS.ErrnoException).code ?? "error"}); starting with empty lists`));
      return;
    }
    if (text.length > MAX_STATE_BYTES) {
      this.error(new Error(`block push state ${path} is larger than ${MAX_STATE_BYTES} bytes; starting with empty lists`));
      return;
    }
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch {
      this.error(new Error(`block push state ${path} is not JSON; starting with empty lists`));
      return;
    }
    if (doc === null || typeof doc !== "object" || (doc as { version?: unknown }).version !== 1) {
      this.error(new Error(`block push state ${path} is not a version 1 state file; starting with empty lists`));
      return;
    }
    const now = this.clock.now();
    const saved = doc as { connectors?: Record<string, unknown>; pending?: unknown; heldBack?: unknown };
    for (const state of this.states) {
      const raw = saved.connectors?.[state.connector.id] as { entries?: unknown; active?: unknown; removing?: unknown } | undefined;
      if (raw === undefined || raw === null || typeof raw !== "object") continue;
      // A list held in this process is empty again: everything on it is added anew, and nothing needs removing.
      const volatile = state.connector.volatile === true;
      const active = new Set(!volatile && Array.isArray(raw.active) ? raw.active.filter((value): value is string => typeof value === "string") : []);
      for (const value of active) state.active.add(value);
      for (const item of Array.isArray(raw.entries) ? raw.entries : []) {
        const entry = asEntry(item);
        if (entry === undefined) continue;
        if (state.entries.size >= state.policy.maxEntries) {
          // A lower max_entries than the file was written with: the rest come off.
          if (active.has(entry.value)) state.toRemove.set(entry.value, { entry, reason: "evicted" });
          continue;
        }
        state.entries.set(entry.value, entry);
        if (!active.has(entry.value)) state.toAdd.add(entry.value);
      }
      for (const item of !volatile && Array.isArray(raw.removing) ? raw.removing : []) {
        const record = item as { value?: unknown; reason?: unknown; entry?: unknown };
        const entry = asEntry(record.entry);
        if (entry === undefined || state.entries.has(entry.value)) continue;
        const reason: RemoveReason = record.reason === "evicted" || record.reason === "manual" ? record.reason : "expired";
        state.toRemove.set(entry.value, { entry, reason });
        state.active.add(entry.value);
      }
      // Values the vendor holds that no entry explains are taken off: nothing decided to keep them.
      for (const value of active) {
        if (!state.entries.has(value) && !state.toRemove.has(value)) state.toRemove.set(value, { entry: { value, address: value, addedAt: now, expiresAt: now, score: 0, proof: false, detectors: [] }, reason: "expired" });
      }
    }
    for (const item of Array.isArray(saved.pending) ? saved.pending : []) {
      const pending = asPending(item);
      if (pending === undefined || pending.expiresAt <= now || this.pendingByAddress.size >= this.maxPending) continue;
      this.pendingByAddress.set(pending.address, pending);
    }
    for (const item of Array.isArray(saved.heldBack) ? saved.heldBack : []) {
      if (!Array.isArray(item) || typeof item[0] !== "string" || typeof item[1] !== "number" || item[1] <= now) continue;
      if (this.heldBack.size < this.maxPending) this.heldBack.set(item[0], item[1]);
    }
  }
}

function asEntry(raw: unknown): BlockPushEntry | undefined {
  if (raw === null || typeof raw !== "object") return undefined;
  const e = raw as Record<string, unknown>;
  if (typeof e["value"] !== "string" || typeof e["address"] !== "string" || typeof e["addedAt"] !== "number" || typeof e["expiresAt"] !== "number") return undefined;
  return {
    value: e["value"],
    address: e["address"],
    addedAt: e["addedAt"],
    expiresAt: e["expiresAt"],
    score: typeof e["score"] === "number" ? e["score"] : 0,
    proof: e["proof"] === true,
    detectors: Array.isArray(e["detectors"]) ? e["detectors"].filter((d): d is string => typeof d === "string").slice(0, 32) : [],
    ...(typeof e["hit"] === "string" ? { hit: e["hit"] } : {}),
    ...(Array.isArray(e["approvedBy"]) ? { approvedBy: e["approvedBy"].filter((d): d is string => typeof d === "string") } : {}),
    ...(typeof e["ref"] === "string" ? { ref: e["ref"] } : {}),
  };
}

function asPending(raw: unknown): PendingBlock | undefined {
  if (raw === null || typeof raw !== "object") return undefined;
  const p = raw as Record<string, unknown>;
  if (typeof p["id"] !== "string" || typeof p["address"] !== "string" || typeof p["createdAt"] !== "number" || typeof p["expiresAt"] !== "number") return undefined;
  if (net.isIP(p["address"]) === 0) return undefined;
  return {
    id: p["id"],
    address: p["address"],
    createdAt: p["createdAt"],
    expiresAt: p["expiresAt"],
    lastSeenAt: typeof p["lastSeenAt"] === "number" ? p["lastSeenAt"] : p["createdAt"],
    score: typeof p["score"] === "number" ? p["score"] : 0,
    proof: p["proof"] === true,
    detectors: Array.isArray(p["detectors"]) ? p["detectors"].filter((d): d is string => typeof d === "string").slice(0, 32) : [],
    ...(typeof p["hit"] === "string" ? { hit: p["hit"] } : {}),
    proposedBy: typeof p["proposedBy"] === "string" ? p["proposedBy"] : "system",
    reason: typeof p["reason"] === "string" ? p["reason"].slice(0, MAX_REASON_CHARS) : "",
    approvals: Array.isArray(p["approvals"])
      ? p["approvals"].filter((a): a is { by: string; at: number } => a !== null && typeof a === "object" && typeof (a as { by?: unknown }).by === "string" && typeof (a as { at?: unknown }).at === "number")
      : [],
  };
}
