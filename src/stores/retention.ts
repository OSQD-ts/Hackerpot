/**
 * Age-based retention, shared by the stores that sweep.
 *
 * Count caps (`max_hits`) bound memory; they say nothing about time. A quiet honeypot with a
 * 10 000-record cap keeps a probe from last spring indefinitely, and a retention promise made
 * in a privacy notice ("security logs are kept for 30 days") is a promise about time. So each
 * store can also take a retention age and drop what is older on a timer.
 *
 * A sweep never runs on the request path: it is its own timer, unref'd so it never keeps a
 * process alive, never overlapping itself, and a failing sweep is reported and retried on the
 * next tick rather than thrown. Each pass is bounded (see each store), so a backlog built up
 * while retention was off is worked through over several ticks instead of in one long call.
 */

/** What one sweep removed. Reported only when it removed something. */
export interface RetentionSweep {
  /** Which backend swept: `memory`, `redis`, `elastic`, `postgres`. */
  store: string;
  /** Hit records removed. */
  removedHits: number;
  /** Per-IP score entries removed, where the store tracks them itself. */
  removedScores: number;
  /** Records older than this ISO-8601 instant were eligible. */
  cutoff: string;
}

/** How often a store sweeps when nothing else is said. Retention is measured in days; minutes are plenty. */
export const DEFAULT_SWEEP_INTERVAL_MS = 5 * 60_000;

/** Errors that came from a failed sweep, so a caller sharing one error channel can count them apart. */
const sweepFailures = new WeakSet<Error>();

/** Whether an error reported through a store's `onError` came from a retention sweep. */
export function isRetentionSweepFailure(error: unknown): boolean {
  return error instanceof Error && sweepFailures.has(error);
}

/**
 * Runs `sweep` every `intervalMs`, never two at once, never keeping the process alive.
 * Returns the way to stop.
 */
export function startSweeper(intervalMs: number, sweep: () => Promise<unknown>, onError?: (error: Error) => void): () => void {
  let running = false;
  const timer = setInterval(
    () => {
      if (running) return;
      running = true;
      sweep()
        .catch((err: unknown) => {
          const error = err instanceof Error ? err : new Error(String(err));
          sweepFailures.add(error);
          onError?.(error);
        })
        .finally(() => {
          running = false;
        });
    },
    Math.max(1000, intervalMs),
  );
  timer.unref?.();
  return () => clearInterval(timer);
}
