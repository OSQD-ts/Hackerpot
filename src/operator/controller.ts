/**
 * The loop that drives a reconciler: list, watch, resync, retry.
 *
 * Changes arrive through a watch; a periodic resync lists everything again, so a missed event
 * or a change outside Kubernetes (a policy edited on the sensor, a token retired from the
 * dashboard) is caught within the resync interval. Each resource is a key in a queue: one key
 * is never reconciled twice at once, a key queued while it is being reconciled runs once more
 * afterwards, and a failed reconcile is retried after a backoff that doubles from one second
 * to five minutes and resets on success.
 *
 * A status-only change is not a reason to reconcile: the reconcilers write status, and reacting
 * to their own writes would loop. A watch event is queued when the generation (the spec), the
 * finalizers or the deletion timestamp changed.
 *
 * Bounded: the queue and the timers hold one entry per resource at most, and the backoff is
 * capped.
 */
import { CRDS, setCondition, type Condition } from "./resources.js";
import { KubeError, type KubeClient, type KubeObject, type KubeResource } from "./kube.js";
import { DependencyError, type ReconcileResult } from "./reconcilers.js";

const BACKOFF_MIN_MS = 1_000;
const BACKOFF_MAX_MS = 300_000;
/** Wait after a failed list or watch before trying again. */
const WATCH_RETRY_MS = 5_000;

export interface ControllerOptions {
  kube: KubeClient;
  resource: KubeResource;
  /** One namespace, or every namespace when unset. */
  namespace?: string | undefined;
  reconcile: (object: KubeObject) => Promise<ReconcileResult>;
  /** Default 5 minutes. */
  resyncMs?: number;
  log: (event: Record<string, unknown>) => void;
}

const keyOf = (object: KubeObject): string => `${object.metadata.namespace ?? ""}/${object.metadata.name}`;
/** What, besides status, decides whether a change is worth a pass. */
const fingerprint = (object: KubeObject): string => JSON.stringify([object.metadata.generation ?? 0, object.metadata.deletionTimestamp ?? null, object.metadata.finalizers ?? []]);

export class Controller {
  private readonly queue = new Set<string>();
  private readonly running = new Set<string>();
  private readonly again = new Set<string>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly failures = new Map<string, number>();
  private readonly seen = new Map<string, string>();
  private wake: (() => void) | undefined;
  private stopped = false;
  /** Reconcile passes finished, successful or not. For tests and the log. */
  passes = 0;

  constructor(private readonly options: ControllerOptions) {}

  private get kind(): string {
    return this.options.resource.kind;
  }

  enqueue(key: string): void {
    if (this.running.has(key)) {
      this.again.add(key);
      return;
    }
    this.queue.add(key);
    this.wake?.();
  }

  private later(key: string, ms: number): void {
    clearTimeout(this.timers.get(key));
    const timer = setTimeout(() => {
      this.timers.delete(key);
      this.enqueue(key);
    }, ms);
    timer.unref?.();
    this.timers.set(key, timer);
  }

  /** Lists every resource and queues each. Answers the list's resource version, for the watch. */
  async resync(): Promise<string | undefined> {
    const listed = await this.options.kube.list(this.options.resource, this.options.namespace);
    const keys = new Set<string>();
    for (const object of listed.items) {
      const key = keyOf(object);
      keys.add(key);
      this.seen.set(key, fingerprint(object));
      this.enqueue(key);
    }
    for (const key of this.seen.keys()) if (!keys.has(key)) this.forget(key);
    return listed.metadata.resourceVersion;
  }

  private forget(key: string): void {
    this.seen.delete(key);
    this.failures.delete(key);
    clearTimeout(this.timers.get(key));
    this.timers.delete(key);
  }

  /** One pass over one key. Never throws. */
  async process(key: string): Promise<void> {
    this.running.add(key);
    const [namespace, name] = [key.slice(0, key.indexOf("/")), key.slice(key.indexOf("/") + 1)];
    try {
      const object = await this.options.kube.get(this.options.resource, namespace, name);
      if (object === undefined) {
        this.forget(key);
        return;
      }
      const result = await this.options.reconcile(object);
      this.failures.delete(key);
      if (result.requeueAfterMs !== undefined) this.later(key, result.requeueAfterMs);
    } catch (error) {
      const count = (this.failures.get(key) ?? 0) + 1;
      this.failures.set(key, count);
      const wait = Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** Math.min(count - 1, 20));
      this.options.log({ kind: "operator-reconcile-failed", resource: this.kind, key, attempt: count, retryInMs: wait, error: (error as Error).message });
      await this.reportFailure(namespace, name, error as Error).catch(() => undefined);
      this.later(key, wait);
    } finally {
      this.passes += 1;
      this.running.delete(key);
      if (this.again.delete(key)) this.enqueue(key);
    }
  }

  /** A `Reconciled=False` condition, so `kubectl describe` says why nothing happens. */
  private async reportFailure(namespace: string, name: string, error: Error): Promise<void> {
    const object = await this.options.kube.get(this.options.resource, namespace, name);
    if (object === undefined || object.metadata.deletionTimestamp !== undefined) return;
    const reason = error instanceof DependencyError ? error.reason : error instanceof KubeError ? `Kube${error.status}` : "Error";
    const conditions = setCondition((object.status as { conditions?: Condition[] } | undefined)?.conditions, {
      type: "Reconciled",
      status: "False",
      reason,
      message: error.message.slice(0, 1000),
      observedGeneration: object.metadata.generation ?? 0,
    });
    await this.options.kube.patch(this.options.resource, namespace, name, { status: { conditions } }, "status");
  }

  /** Works the queue until stopped. */
  private async work(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      const next = this.queue.values().next();
      if (next.done) {
        await new Promise<void>((resolve) => {
          this.wake = resolve;
        });
        this.wake = undefined;
        continue;
      }
      this.queue.delete(next.value);
      await this.process(next.value);
    }
  }

  /** Reconciles everything once and returns: `hackerpot operator --once`, and tests. */
  async runOnce(): Promise<void> {
    await this.resync();
    while (this.queue.size > 0) {
      const key = this.queue.values().next().value as string;
      this.queue.delete(key);
      await this.process(key);
    }
  }

  /** Lists, watches and resyncs until `signal` aborts. */
  async run(signal: AbortSignal): Promise<void> {
    const resyncMs = this.options.resyncMs ?? 300_000;
    signal.addEventListener("abort", () => this.wake?.(), { once: true });
    const worker = this.work(signal);
    let resourceVersion: string | undefined;
    let lastResync = 0;
    while (!signal.aborted && !this.stopped) {
      try {
        if (resourceVersion === undefined || Date.now() - lastResync >= resyncMs) {
          resourceVersion = await this.resync();
          lastResync = Date.now();
        }
        resourceVersion = await this.options.kube.watch(
          this.options.resource,
          this.options.namespace,
          resourceVersion,
          (event) => {
            const key = keyOf(event.object);
            if (event.type === "DELETED") {
              this.forget(key);
              return;
            }
            const next = fingerprint(event.object);
            if (this.seen.get(key) === next && event.type === "MODIFIED") return;
            this.seen.set(key, next);
            this.enqueue(key);
          },
          AbortSignal.any([signal, AbortSignal.timeout(Math.max(1000, resyncMs - (Date.now() - lastResync)))]),
        );
      } catch (error) {
        // 410 Gone: the version is too old to watch from; list again.
        resourceVersion = undefined;
        if (signal.aborted) break;
        if (!(error instanceof KubeError && error.status === 410)) {
          this.options.log({ kind: "operator-watch-failed", resource: this.kind, error: (error as Error).message });
          await new Promise((resolve) => setTimeout(resolve, WATCH_RETRY_MS).unref?.());
        }
      }
    }
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
    this.wake?.();
    await worker;
  }

  stop(): void {
    this.stopped = true;
  }
}

/** The three controllers, for one namespace or all. */
export const CONTROLLED = [CRDS.sensors, CRDS.policies, CRDS.honeytokens] as const;
