import { replayDecision } from "../dashboard/preview.js";
import { systemClock, type Clock } from "../internal/clock.js";
import type { HoneypotHit } from "../types.js";
import type { ResponsePolicy } from "./types.js";

/**
 * A proposed policy run beside the live one on real traffic, deciding nothing.
 *
 * The dashboard's preview replays the incidents already on screen; this answers the same
 * question about the traffic arriving while a proposal waits for approval, so the person
 * approving reads "this would have blocked 14 requests the live policy tarpitted, and here
 * they are" rather than a rule diff alone.
 *
 * It is the detector shadow mode's idea applied to the decision: the candidate sees what the
 * live policy saw and its answer is recorded, never served. Three things keep it off the
 * request path's time budget:
 *
 * - **It reads recorded hits, after the fact.** It listens to the engine's `hit` event, which
 *   carries the detections, scores and confidence the live policy decided on. A policy is pure,
 *   so the candidate's decision over those is exactly what it would have decided in place.
 * - **The listener only samples and enqueues.** One counter, one comparison and an array push;
 *   the comparison itself runs on a later turn of the event loop, in batches.
 * - **It drops rather than queues.** Past `MAX_SHADOW_QUEUE` waiting hits, new ones are counted
 *   as dropped and never compared. A flood makes the report thinner, never the process slower.
 *
 * What it cannot see is the same as the preview's: a rule matching on the live activity
 * window gets an empty one. Rules written as configuration cannot match on it, so for every
 * policy the file, the dashboard or the API can express the comparison is exact.
 */

/**
 * Hits waiting to be compared. A flood past this is counted, not queued.
 * @experimental
 */
export const MAX_SHADOW_QUEUE = 1024;
/** Hits compared per turn of the event loop. Small enough that one batch is well under a millisecond. */
const BATCH = 128;
/**
 * Changed incidents kept as examples. The counts cover the rest.
 * @experimental
 */
export const MAX_SHADOW_SAMPLES = 20;
/** Distinct responses and transitions counted by name; anything past this is counted as "other". */
const MAX_KEYS = 64;
/**
 * Longest a proposal may run in shadow: a week, the period the detector shadow mode recommends.
 * @experimental
 */
export const MAX_SHADOW_SECONDS = 7 * 86_400;

/**
 * One incident the candidate would have answered differently.
 * @experimental
 */
export interface ShadowSample {
  id: string;
  timestamp: string;
  ip: string;
  path: string;
  /** What the live policy served. */
  was: string;
  /** What the candidate would have served. */
  now: string;
  rule: string;
  reason: string;
  /** Set when the proof guard would refuse the block the candidate asked for. */
  downgradedFrom?: string;
}

/**
 * What a proposal did in shadow. Counts are since it started.
 * @experimental
 */
export interface ShadowReport {
  proposal: string;
  startedAt: string;
  endsAt: string;
  /** False once the period ended or the proposal was decided. */
  running: boolean;
  /** Fraction of hits compared, in (0, 1]. */
  sampleRate: number;
  /** Whether the candidate's blocks were judged with the proof guard on, as middleware runs. */
  blockRequiresProof: boolean;
  /** Hits the live policy decided while this ran. */
  seen: number;
  /** Hits compared (after sampling and dropping). */
  compared: number;
  /** Hits sampled but not compared because the queue was full. */
  dropped: number;
  same: number;
  differ: number;
  /** Compared hits by what the live policy served. */
  live: Record<string, number>;
  /** Compared hits by what the candidate would have served. */
  candidate: Record<string, number>;
  /** `"<live> -> <candidate>"` for every hit answered differently. */
  transitions: Record<string, number>;
  /**
   * How often the candidate asked to block a request no detection proved. With the proof guard
   * on (middleware) such a block is served as the fallback instead; standalone it would block.
   */
  unprovenBlocks: number;
  /** Predicates that threw; counted as matching nothing, as on the request path. */
  errors: number;
  samples: ShadowSample[];
}

/**
 * What the shadow listens to. `HoneypotEngine` fits.
 * @experimental
 */
export interface HitSource {
  on(event: "hit", listener: (hit: HoneypotHit) => void): () => void;
}

/** @experimental */
export interface PolicyShadowOptions {
  source: HitSource;
  candidate: ResponsePolicy;
  proposal: string;
  durationMs: number;
  /** Fraction of hits compared, in (0, 1]. Default 1. */
  sampleRate?: number;
  /** Judge the candidate's blocks with the proof guard on. Default false, as the standalone server runs. */
  blockRequiresProof?: boolean;
  unprovenBlockFallback?: string;
  clock?: Clock;
  /** Called once when the period ends on its own. */
  onFinished?: (report: ShadowReport) => void;
}

function bump(counts: Record<string, number>, key: string): void {
  const name = key in counts || Object.keys(counts).length < MAX_KEYS ? key : "other";
  counts[name] = (counts[name] ?? 0) + 1;
}

/** @experimental */
export class PolicyShadow {
  private readonly clock: Clock;
  private readonly rate: number;
  private readonly queue: HoneypotHit[] = [];
  private readonly state: ShadowReport;
  private unsubscribe: (() => void) | undefined;
  private scheduled = false;
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly options: PolicyShadowOptions) {
    this.clock = options.clock ?? systemClock;
    const rate = options.sampleRate ?? 1;
    if (!(rate > 0 && rate <= 1)) throw new Error(`a shadow sample rate must be in (0, 1], got ${rate}`);
    this.rate = rate;
    const now = this.clock.now();
    this.state = {
      proposal: options.proposal,
      startedAt: new Date(now).toISOString(),
      endsAt: new Date(now + options.durationMs).toISOString(),
      running: false,
      sampleRate: rate,
      blockRequiresProof: options.blockRequiresProof === true,
      seen: 0,
      compared: 0,
      dropped: 0,
      same: 0,
      differ: 0,
      live: {},
      candidate: {},
      transitions: {},
      unprovenBlocks: 0,
      errors: 0,
      samples: [],
    };
  }

  start(): this {
    if (this.unsubscribe !== undefined) return this;
    this.state.running = true;
    this.unsubscribe = this.options.source.on("hit", (hit) => this.observe(hit));
    this.timer = setTimeout(() => {
      this.stop();
      try {
        this.options.onFinished?.(this.report());
      } catch {
        /* a report hook that throws must not take the process with it */
      }
    }, this.options.durationMs);
    this.timer.unref?.();
    return this;
  }

  /** Stops listening. Hits already queued are still compared, so the report covers what was sampled. */
  stop(): void {
    this.unsubscribe?.();
    this.unsubscribe = undefined;
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.drain(Number.POSITIVE_INFINITY);
    this.state.running = false;
  }

  get running(): boolean {
    return this.state.running;
  }

  /** A copy of the report so far. */
  report(): ShadowReport {
    return { ...this.state, live: { ...this.state.live }, candidate: { ...this.state.candidate }, transitions: { ...this.state.transitions }, samples: [...this.state.samples] };
  }

  /** LOAD-BEARING: this runs inline on the hit path, so it samples, enqueues and returns, and allocates nothing else. */
  private observe(hit: HoneypotHit): void {
    // Only hits the engine's policy decided: a protocol honeypot's capture carries no rule.
    if (hit.rule === undefined) return;
    const seen = ++this.state.seen;
    if (this.rate < 1 && Math.floor(seen * this.rate) === Math.floor((seen - 1) * this.rate)) return;
    if (this.queue.length >= MAX_SHADOW_QUEUE) {
      this.state.dropped += 1;
      return;
    }
    this.queue.push(hit);
    this.schedule();
  }

  /** Compares one batch on a later turn of the event loop, and asks for another while hits wait. */
  private schedule(): void {
    if (this.scheduled) return;
    this.scheduled = true;
    setImmediate(() => {
      this.scheduled = false;
      this.drain(BATCH);
      if (this.queue.length > 0) this.schedule();
    }).unref?.();
  }

  private drain(limit: number): void {
    const options = { blockRequiresProof: this.options.blockRequiresProof === true, ...(this.options.unprovenBlockFallback !== undefined ? { unprovenBlockFallback: this.options.unprovenBlockFallback } : {}) };
    let done = 0;
    while (this.queue.length > 0 && done < limit) {
      const hit = this.queue.shift() as HoneypotHit;
      done += 1;
      let replayed: ReturnType<typeof replayDecision>;
      try {
        replayed = replayDecision(hit, this.options.candidate, options);
      } catch {
        this.state.errors += 1;
        continue;
      }
      if (replayed === "skipped") continue;
      if (replayed === "threw") {
        this.state.errors += 1;
        continue;
      }
      this.state.compared += 1;
      const proven = hit.detections.some((detection) => detection.certain === true);
      // Counted on the decision the candidate asked for, before any guard: the number a
      // reviewer needs is how often these rules would block on a guess.
      if (!proven && (replayed.downgradedFrom === "block" || replayed.actionId === "block")) this.state.unprovenBlocks += 1;
      bump(this.state.live, hit.respondedWith);
      bump(this.state.candidate, replayed.actionId);
      if (replayed.actionId === hit.respondedWith) {
        this.state.same += 1;
        continue;
      }
      this.state.differ += 1;
      bump(this.state.transitions, `${hit.respondedWith} -> ${replayed.actionId}`);
      if (this.state.samples.length < MAX_SHADOW_SAMPLES) {
        this.state.samples.push({
          id: hit.id,
          timestamp: hit.timestamp,
          ip: hit.ip,
          path: hit.path,
          was: hit.respondedWith,
          now: replayed.actionId,
          rule: replayed.rule,
          reason: replayed.reason,
          ...(replayed.downgradedFrom !== undefined ? { downgradedFrom: replayed.downgradedFrom } : {}),
        });
      }
    }
  }
}
