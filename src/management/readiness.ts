/**
 * Whether this process should be sent traffic right now.
 *
 * `GET /health` answers "is the process alive", which is what a restart decision needs: a
 * process that answers it is not wedged. A load balancer or a Kubernetes Service needs a
 * different question answered, "should I route to this replica", and the honest answer to
 * that is no while a listener has not bound, while the store every replica shares is
 * unreachable, and from the moment a shutdown starts, so connections drain to the replicas
 * that are staying.
 *
 * The probe is unauthenticated, so what it returns is coarse on purpose: a status and, per
 * check, a name and pass or fail. No address, host, port, error text or secret ever leaves
 * through it. A failing store is `store: false`, not the connection string and the refusal.
 */
import type { HitStore } from "../types.js";

/** One thing readiness depends on. */
export interface ReadinessCheck {
  /** Stable, coarse name: `config`, `store`, `listener:http`. Shown to unauthenticated callers. */
  name: string;
  /** True when passing. False, a rejection, a throw or running past the deadline all fail it. */
  check: () => boolean | Promise<boolean>;
  /**
   * Reuse a result for this long, in ms. Default 0: evaluated on every probe. A check that
   * reaches over the network sets this, so a probe answered every second (or an attacker
   * hammering an exposed probe) cannot turn into a command per request against the store.
   */
  cacheMs?: number;
}

export interface ReadinessReport {
  status: "ready" | "unready";
  checks: { name: string; ok: boolean }[];
}

export interface ReadinessOptions {
  /** Deadline for one check, in ms. Default 2000, so a probe with a 3 s timeout gets an answer. */
  timeoutMs?: number;
  /** Injected for tests. */
  now?: () => number;
}

/**
 * How long a store check is reused, in ms. Five seconds keeps a store answering at most one
 * readiness ping per five seconds per replica, whatever the probe rate, while a store that
 * goes away is noticed within one Kubernetes probe period (10 s by default).
 */
export const STORE_CHECK_CACHE_MS = 5_000;

/** More than this many checks is a programming error: each one runs on every probe. */
const MAX_CHECKS = 64;

interface CheckState {
  readonly spec: ReadinessCheck;
  at: number;
  ok: boolean;
  /** Set while one evaluation is running, so concurrent probes share it rather than stacking. */
  pending: Promise<boolean> | undefined;
}

/**
 * The readiness checks of one process, and the shutdown latch. Shared between every listener
 * that answers `/ready`, so the management API and the metrics listener can never disagree.
 */
export class Readiness {
  private readonly checks: CheckState[] = [];
  private readonly timeoutMs: number;
  private readonly now: () => number;
  private draining = false;

  constructor(options: ReadinessOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? 2_000;
    this.now = options.now ?? Date.now;
  }

  /** Adds a check. A name already present is replaced, so wiring a listener twice cannot double it. */
  add(check: ReadinessCheck): this {
    const existing = this.checks.findIndex((state) => state.spec.name === check.name);
    const state: CheckState = { spec: check, at: Number.NEGATIVE_INFINITY, ok: false, pending: undefined };
    if (existing !== -1) this.checks[existing] = state;
    else {
      if (this.checks.length >= MAX_CHECKS) throw new RangeError(`a readiness probe takes at most ${MAX_CHECKS} checks`);
      this.checks.push(state);
    }
    return this;
  }

  /**
   * Latches not-ready for the rest of the process's life. Call it first thing on SIGTERM:
   * every later probe answers 503, so a load balancer stops sending new connections while
   * the listeners close.
   */
  shutdown(): void {
    this.draining = true;
  }

  get shuttingDown(): boolean {
    return this.draining;
  }

  /** Every check, evaluated (or reused from cache) in parallel. Never rejects. */
  async report(): Promise<ReadinessReport> {
    const results = await Promise.all(this.checks.map((state) => this.evaluate(state)));
    const checks = this.checks.map((state, index) => ({ name: state.spec.name, ok: results[index]! }));
    checks.push({ name: "shutdown", ok: !this.draining });
    return { status: checks.every((check) => check.ok) ? "ready" : "unready", checks };
  }

  private evaluate(state: CheckState): Promise<boolean> {
    const cacheMs = state.spec.cacheMs ?? 0;
    if (cacheMs > 0 && this.now() - state.at < cacheMs) return Promise.resolve(state.ok);
    if (state.pending) return state.pending;
    const pending = this.run(state.spec).then((ok) => {
      state.ok = ok;
      state.at = this.now();
      state.pending = undefined;
      return ok;
    });
    state.pending = pending;
    return pending;
  }

  /** One check under the deadline. Fails rather than hangs: a probe that never answers is a probe timing out. */
  private run(spec: ReadinessCheck): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), this.timeoutMs);
      // A probe must never keep the process alive past its shutdown.
      timer.unref?.();
      const settle = (ok: boolean): void => {
        clearTimeout(timer);
        resolve(ok);
      };
      try {
        Promise.resolve(spec.check()).then(
          (ok) => settle(ok === true),
          () => settle(false),
        );
      } catch {
        settle(false);
      }
    });
  }
}

/**
 * The `store` check: the store's own `ping()`, reused for `STORE_CHECK_CACHE_MS`. A store
 * without one (memory, file) is local to the process and always ready.
 */
export function storeReadinessCheck(store: HitStore, cacheMs = STORE_CHECK_CACHE_MS): ReadinessCheck {
  return {
    name: "store",
    cacheMs,
    check: () => (store.ping ? store.ping() : true),
  };
}

/** The response a probe sends: 200 with the report when ready, 503 with it when not. */
export function readinessStatus(report: ReadinessReport): number {
  return report.status === "ready" ? 200 : 503;
}
