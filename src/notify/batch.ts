import http from "node:http";
import https from "node:https";
import { redactIncident } from "../management/redact.js";
import type { HoneypotHit } from "../types.js";

/**
 * The bounded batch queue the network sinks share (Splunk HEC, Kafka, OTLP logs).
 *
 * Each of them is cheaper per event in batches, so each needs a queue, and a queue in front
 * of a slow consumer is exactly what this codebase refuses to keep: "the same unbounded
 * growth moved somewhere less visible". So the queue has a hard ceiling, and the order of
 * sacrifice is written down:
 *
 * 1. **New events are dropped first** once `maxQueued` are waiting. The events already queued
 *    are older, and an incident from the start of an attack says more about it than the ten
 *    thousandth repeat.
 * 2. **A batch that keeps failing is dropped** after `maxRetries` attempts, with exponential
 *    backoff between them, so a collector that is down is not hammered and its outage cannot
 *    pin a batch in memory forever.
 *
 * Every loss is counted (`dropped` for the ceiling, `failed` for given-up batches) and the
 * first loss of an outage is reported once, not once per event, with a second report when
 * delivery recovers saying how much was lost. Exactly one flush is in flight at a time, and
 * every timer is unref'd: a sink must never be what keeps the process alive.
 */

export interface BatchQueueOptions<T> {
  /** Short name for reports, e.g. "splunk". */
  name: string;
  /** Most events sent in one batch. */
  batchSize: number;
  /** Longest an event waits for its batch to fill, in ms. */
  flushMs: number;
  /** Ceiling on queued events. Past it new events are dropped and counted. Default `batchSize * 20`. */
  maxQueued?: number;
  /** Attempts per batch before it is dropped. Default 3. */
  maxRetries?: number;
  /** First retry delay, ms, doubled per failure up to `maxBackoffMs`. Default 1000. */
  backoffMs?: number;
  /** Ceiling on the retry delay, ms. Default 30000. */
  maxBackoffMs?: number;
  /** Sends one batch. Rejecting means the batch failed and may be retried. */
  send: (batch: T[]) => Promise<void>;
  /** Where losses and recoveries are reported. */
  onError?: (error: Error) => void;
  /** Told about every batch attempt once it settles, for delivery spans. Must not throw; a throw is swallowed. */
  onDelivery?: DeliveryObserver;
}

/** One batch attempt, as `BatchQueueOptions.onDelivery` hears of it. */
export interface DeliveryAttempt {
  /** The queue's name: "splunk", "kafka", "otel logs". */
  sink: string;
  /** Events in the batch. */
  size: number;
  /** 1 for the first try. */
  attempt: number;
  /** `sent`, `retry` (will be tried again) or `dropped` (gave up after the last retry). */
  outcome: "sent" | "retry" | "dropped";
  /** Epoch ms, fractional. */
  startMs: number;
  endMs: number;
  /** Why it failed, for `retry` and `dropped`. */
  error?: string;
}

export type DeliveryObserver = (attempt: DeliveryAttempt) => void;

/** What a sink has done so far. Counters only rise. */
export interface SinkStats {
  /** Events delivered. */
  sent: number;
  /** Events dropped because the queue was full. */
  dropped: number;
  /** Events dropped because their batch failed `maxRetries` times. */
  failed: number;
  /** Events waiting now. */
  queued: number;
}

export class BatchQueue<T> {
  private readonly opts: BatchQueueOptions<T>;
  private readonly maxQueued: number;
  private readonly maxRetries: number;
  private readonly backoffMs: number;
  private readonly maxBackoffMs: number;
  private queue: T[] = [];
  private timer: NodeJS.Timeout | undefined;
  private inFlight: Promise<void> | undefined;
  /** Consecutive failures of the batch at the head, which is retried before anything newer. */
  private retry: { batch: T[]; attempts: number } | undefined;
  private backoffUntil = 0;
  private closed = false;
  private outage = false;
  private lostInOutage = 0;
  private readonly stats = { sent: 0, dropped: 0, failed: 0 };

  constructor(options: BatchQueueOptions<T>) {
    this.opts = options;
    this.maxQueued = Math.max(options.batchSize, options.maxQueued ?? options.batchSize * 20);
    this.maxRetries = Math.max(1, options.maxRetries ?? 3);
    this.backoffMs = Math.max(1, options.backoffMs ?? 1000);
    this.maxBackoffMs = Math.max(this.backoffMs, options.maxBackoffMs ?? 30_000);
  }

  /** Queues one event. Synchronous and never throws: it sits on the hit path. */
  push(item: T): void {
    if (this.closed) return;
    const waiting = this.queue.length + (this.retry?.batch.length ?? 0);
    if (waiting >= this.maxQueued) {
      this.stats.dropped += 1;
      this.lose(1, `${this.opts.name}: queue full (${this.maxQueued} events waiting); new events are being dropped, not queued`);
      return;
    }
    this.queue.push(item);
    if (this.queue.length >= this.opts.batchSize) this.kick(0);
    else this.kick(this.opts.flushMs);
  }

  /** Counters for metrics and the shutdown line. */
  snapshot(): SinkStats {
    return { ...this.stats, queued: this.queue.length + (this.retry?.batch.length ?? 0) };
  }

  /**
   * Sends what is queued, once, and stops. Bounded by the sink's own request deadline: one
   * attempt per remaining batch, no retries, because shutdown must finish.
   */
  async close(): Promise<void> {
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    await this.inFlight;
    const pending = [...(this.retry?.batch ?? []), ...this.queue];
    this.retry = undefined;
    this.queue = [];
    for (let at = 0; at < pending.length; at += this.opts.batchSize) {
      const batch = pending.slice(at, at + this.opts.batchSize);
      try {
        await this.opts.send(batch);
        this.stats.sent += batch.length;
      } catch {
        this.stats.failed += batch.length;
      }
    }
  }

  /** Arms the flush timer, unless one is due sooner or a flush is already running. */
  private kick(delayMs: number): void {
    if (this.closed || this.inFlight !== undefined) return;
    const wait = Math.max(delayMs, this.backoffUntil - Date.now(), 0);
    if (this.timer !== undefined) {
      if (wait > 0) return;
      clearTimeout(this.timer);
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.flush();
    }, wait);
    this.timer.unref?.();
  }

  private flush(): void {
    if (this.closed || this.inFlight !== undefined) return;
    const job = this.retry ?? (this.queue.length > 0 ? { batch: this.queue.splice(0, this.opts.batchSize), attempts: 0 } : undefined);
    if (job === undefined) return;
    this.retry = undefined;
    const startMs = this.opts.onDelivery !== undefined ? performance.timeOrigin + performance.now() : 0;
    // Through a resolved promise, so a `send` that throws synchronously is a failed batch
    // rather than an exception on the timer that called this.
    this.inFlight = Promise.resolve()
      .then(() => this.opts.send(job.batch))
      .then(
        () => {
          this.observe(job.batch.length, job.attempts + 1, "sent", startMs);
          this.stats.sent += job.batch.length;
          this.backoffUntil = 0;
          if (this.outage) {
            this.outage = false;
            this.opts.onError?.(new Error(`${this.opts.name}: delivering again; ${this.lostInOutage} event(s) were lost while it was failing`));
            this.lostInOutage = 0;
          }
        },
        (error: unknown) => {
          const attempts = job.attempts + 1;
          // A sender may mark a failure as one a repeat cannot fix, or say how long the far side
          // asked it to wait (Retry-After); the wait still stops at maxBackoffMs.
          const hint = (typeof error === "object" && error !== null ? error : {}) as { retryable?: unknown; retryAfterMs?: unknown };
          let delay = Math.min(this.backoffMs * 2 ** (attempts - 1), this.maxBackoffMs);
          if (typeof hint.retryAfterMs === "number" && hint.retryAfterMs > delay) delay = Math.min(hint.retryAfterMs, this.maxBackoffMs);
          this.backoffUntil = Date.now() + delay;
          const reason = error instanceof Error ? error.message : String(error);
          const final = attempts >= this.maxRetries || hint.retryable === false;
          this.observe(job.batch.length, attempts, final ? "dropped" : "retry", startMs, reason);
          if (final) {
            this.stats.failed += job.batch.length;
            this.lose(job.batch.length, `${this.opts.name}: a batch of ${job.batch.length} failed ${attempts} time(s) and was dropped (${reason})`);
          } else {
            this.retry = { batch: job.batch, attempts };
            if (!this.outage) this.opts.onError?.(new Error(`${this.opts.name}: delivery failed, retrying in ${delay}ms (${reason})`));
          }
        },
      )
      .finally(() => {
        this.inFlight = undefined;
        if (this.retry !== undefined || this.queue.length >= this.opts.batchSize) this.kick(0);
        else if (this.queue.length > 0) this.kick(this.opts.flushMs);
      });
  }

  private observe(size: number, attempt: number, outcome: DeliveryAttempt["outcome"], startMs: number, error?: string): void {
    if (this.opts.onDelivery === undefined) return;
    try {
      this.opts.onDelivery({ sink: this.opts.name, size, attempt, outcome, startMs, endMs: performance.timeOrigin + performance.now(), ...(error !== undefined ? { error } : {}) });
    } catch {
      // An observer is instrumentation; it never changes what the queue does.
    }
  }

  /** Counts a loss and reports the first one of an outage. */
  private lose(count: number, message: string): void {
    this.lostInOutage += count;
    if (this.outage) return;
    this.outage = true;
    this.opts.onError?.(new Error(message));
  }
}

export interface PostOptions {
  headers: Record<string, string>;
  /** Request deadline, ms. */
  timeoutMs: number;
  /** PEM CA bundle to trust, for a collector with a private CA. */
  ca?: string | Buffer | undefined;
}

/** Longest response body read back, so a hostile or broken collector cannot fill memory. */
const MAX_RESPONSE_BYTES = 64 * 1024;

/**
 * POSTs a body and resolves with the status and (bounded) response text.
 *
 * Written on `node:http`/`node:https` rather than `fetch` for one reason: a private CA. The
 * global `fetch` takes no `ca`, and supplying one through undici's dispatcher would make
 * undici a dependency. The deadline covers the whole exchange, connect to last byte, and the
 * socket is destroyed when it passes, so a collector that accepts and goes quiet costs one
 * timeout, not a held socket.
 */
export function postBody(url: string, body: string | Buffer, options: PostOptions): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      reject(new Error(`not a URL: ${url}`));
      return;
    }
    const secure = target.protocol === "https:";
    const payload = typeof body === "string" ? Buffer.from(body, "utf8") : body;
    const request = (secure ? https : http).request(
      target,
      {
        method: "POST",
        headers: { ...options.headers, "content-length": String(payload.length) },
        ...(secure && options.ca !== undefined ? { ca: options.ca } : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          if (size >= MAX_RESPONSE_BYTES) return;
          size += chunk.length;
          chunks.push(chunk);
        });
        response.on("end", () => {
          clearTimeout(timer);
          resolve({ status: response.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8").slice(0, MAX_RESPONSE_BYTES) });
        });
        response.on("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
      },
    );
    const timer = setTimeout(() => request.destroy(new Error(`no answer within ${options.timeoutMs}ms`)), options.timeoutMs);
    timer.unref?.();
    request.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    request.end(payload);
  });
}

/** The settings every network sink shares about what leaves the process. */
export interface OutgoingOptions {
  /** Only forward incidents whose total score is at least this. Proof always passes. Default 0. */
  minScore?: number;
  /** Strip credentials from the copy sent. Default true. */
  redact?: boolean;
  /** Send the source address as its network (`/24`, `/48`). Default false. */
  maskIp?: boolean;
  /** Told about each batch delivery attempt, for delivery spans. See `BatchQueueOptions.onDelivery`. */
  onDelivery?: DeliveryObserver;
}

/**
 * The copy of an incident a network sink may send, or undefined when it should not be sent.
 *
 * The same gate and the same redaction the syslog sink applies, from the one implementation,
 * so no destination can disagree with another about what "redacted" means.
 */
export function outgoingCopy(hit: HoneypotHit, options: OutgoingOptions): HoneypotHit | undefined {
  const proven = hit.detections.some((detection) => detection.certain === true);
  if (!proven && hit.totalScore < (options.minScore ?? 0)) return undefined;
  const credentials = options.redact !== false;
  const mask = options.maskIp === true;
  return credentials || mask ? redactIncident(hit, { credentials, maskIp: mask }) : hit;
}
