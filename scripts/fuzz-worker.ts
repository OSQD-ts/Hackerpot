/**
 * One fuzz target, run inside a worker thread started by scripts/fuzz.ts.
 *
 * The worker writes the iteration it is about to run into shared memory before running it, so
 * the main thread can name the input even when this thread is stuck in a loop that never yields
 * or has died of an uncaught exception or an exhausted heap.
 */
import { parentPort, workerData } from "node:worker_threads";
import { runTarget } from "../tests/fuzz/harness.js";
import { targetNamed } from "../tests/fuzz/targets/index.js";

interface WorkerInput {
  target: string;
  seed: number;
  seconds?: number;
  iterations?: number;
  from?: number;
  scalingEvery: number;
  shared: SharedArrayBuffer;
}

const input = workerData as WorkerInput;
const current = new Int32Array(input.shared);
const target = targetNamed(input.target);
if (target === undefined) throw new Error(`unknown target ${input.target}`);

const summary = await runTarget(target, {
  seed: input.seed,
  ...(input.seconds !== undefined ? { seconds: input.seconds } : {}),
  ...(input.iterations !== undefined ? { iterations: input.iterations } : {}),
  ...(input.from !== undefined ? { from: input.from } : {}),
  scalingEvery: input.scalingEvery,
  onIteration: (iteration) => {
    Atomics.store(current, 0, iteration);
    Atomics.add(current, 1, 1);
  },
  onProgress: (iterations, elapsedMs) => parentPort?.postMessage({ type: "progress", iterations, elapsedMs }),
});
parentPort?.postMessage({ type: "done", summary });
