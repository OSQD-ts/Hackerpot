#!/usr/bin/env tsx
/**
 * The fuzzer.
 *
 *   npm run fuzz                                   # every target, 60 s each
 *   npm run fuzz -- http smtp --seconds 300        # some targets, longer
 *   npm run fuzz -- --seed 20261213                # another seed (CI uses the date)
 *   npm run fuzz -- http --seed 7 --iteration 81233   # replay one input and print it
 *   npm run fuzz:smoke                             # every target for a few seconds
 *   npm run fuzz -- --list
 *
 * Each target runs in its own worker thread with a capped heap, watched from here: a worker
 * that stops advancing for `--stall` seconds is stuck in a loop that never yields, and is
 * terminated and reported as a hang; a worker that dies (an uncaught exception from a socket
 * handler, an exhausted heap) is reported as a crash. Either way the input is named, because
 * every input is a function of target, seed and iteration (see tests/fuzz/harness.ts).
 *
 * Failures are minimised and saved under tests/fuzz/corpus/<target>/, where the normal test
 * suite replays them on every run. The exit status is 1 when anything failed.
 *
 * Local only: every target runs the honeypot's own parsers and emulators in this process, over
 * in-memory sockets. Nothing is sent anywhere.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { type CorpusEntry, corpusFileName, type FuzzFailure, iterationRng, minimize, runOne, type RunSummary } from "../tests/fuzz/harness.js";
import { TARGETS, targetNamed } from "../tests/fuzz/targets/index.js";

interface Args {
  targets: string[];
  seconds: number;
  iterations: number | undefined;
  seed: number;
  iteration: number | undefined;
  jobs: number;
  memoryMb: number;
  stallSeconds: number;
  save: boolean;
  report: string | undefined;
  corpus: string;
  list: boolean;
  smoke: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = {
    targets: [],
    seconds: 60,
    iterations: undefined,
    seed: 1,
    iteration: undefined,
    jobs: 1,
    memoryMb: 1024,
    stallSeconds: 30,
    save: true,
    report: undefined,
    corpus: fileURLToPath(new URL("../tests/fuzz/corpus/", import.meta.url)),
    list: false,
    smoke: false,
  };
  const number = (flag: string, value: string | undefined): number => {
    const n = Number(value);
    if (value === undefined || !Number.isFinite(n) || n < 0) throw new Error(`${flag} needs a number`);
    return n;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--seconds") args.seconds = number(arg, argv[++i]);
    else if (arg === "--iterations") args.iterations = Math.floor(number(arg, argv[++i]));
    else if (arg === "--seed") args.seed = Math.floor(number(arg, argv[++i]));
    else if (arg === "--iteration") args.iteration = Math.floor(number(arg, argv[++i]));
    else if (arg === "--jobs") args.jobs = Math.max(1, Math.min(Math.floor(number(arg, argv[++i])), availableParallelism()));
    else if (arg === "--memory") args.memoryMb = Math.max(128, Math.floor(number(arg, argv[++i])));
    else if (arg === "--stall") args.stallSeconds = Math.max(1, number(arg, argv[++i]));
    else if (arg === "--report") args.report = argv[++i];
    else if (arg === "--corpus") args.corpus = argv[++i] ?? args.corpus;
    else if (arg === "--no-save") args.save = false;
    else if (arg === "--list") args.list = true;
    else if (arg === "--smoke") args.smoke = true;
    else if (arg.startsWith("--")) throw new Error(`unknown option ${arg}`);
    else args.targets.push(arg);
  }
  if (args.smoke && !argv.includes("--seconds")) args.seconds = 3;
  for (const name of args.targets) if (targetNamed(name) === undefined) throw new Error(`unknown target "${name}"; npm run fuzz -- --list`);
  return args;
}

const log = (line: string): void => void process.stdout.write(`${line}\n`);

/** Runs one target in a worker and returns what it found, the worker's death included. */
function runInWorker(name: string, args: Args): Promise<RunSummary> {
  const shared = new SharedArrayBuffer(8);
  const current = new Int32Array(shared);
  Atomics.store(current, 0, -1);
  // A worker does not inherit this process's TypeScript loader, so a small bootstrap registers
  // it and then imports the TypeScript entry.
  const entry = new URL("./fuzz-worker.ts", import.meta.url).href;
  const bootstrap = `import("tsx/esm/api").then(({ register }) => { register(); return import(${JSON.stringify(entry)}); });`;
  const worker = new Worker(bootstrap, {
    eval: true,
    workerData: { target: name, seed: args.seed, seconds: args.iterations === undefined ? args.seconds : undefined, iterations: args.iterations, scalingEvery: args.smoke ? 16 : 64, shared },
    resourceLimits: { maxOldGenerationSizeMb: args.memoryMb },
  });
  const started = performance.now();
  return new Promise((resolve) => {
    let settled = false;
    let lastCount = -1;
    let lastMove = performance.now();
    const failed = (kind: FuzzFailure["kind"], message: string): void => {
      if (settled) return;
      settled = true;
      clearInterval(watchdog);
      void worker.terminate();
      const iteration = Atomics.load(current, 0);
      const target = targetNamed(name)!;
      const input = iteration >= 0 ? target.generate(iterationRng(name, args.seed, iteration)) : "";
      resolve({ target: name, iterations: Atomics.load(current, 1), elapsedMs: performance.now() - started, slowestMs: 0, failures: [{ target: name, kind, message, input, seed: args.seed, iteration }] });
    };
    const watchdog = setInterval(() => {
      const count = Atomics.load(current, 1);
      if (count !== lastCount) {
        lastCount = count;
        lastMove = performance.now();
      } else if (performance.now() - lastMove > args.stallSeconds * 1000) {
        failed("hang", `no progress for ${args.stallSeconds} s; the worker was terminated`);
      }
    }, 1000);
    worker.on("message", (message: { type: string; iterations?: number; elapsedMs?: number; summary?: RunSummary }) => {
      if (message.type === "progress") log(`  ${name}: ${message.iterations} inputs, ${((message.elapsedMs ?? 0) / 1000).toFixed(0)} s`);
      else if (message.type === "done" && !settled) {
        settled = true;
        clearInterval(watchdog);
        resolve(message.summary!);
      }
    });
    worker.on("error", (error: Error) => failed("throw", `the worker died: ${error.name}: ${error.message}`.slice(0, 500)));
    worker.on("exit", (code) => {
      if (!settled) failed("throw", `the worker exited with code ${code} before finishing (heap cap ${args.memoryMb} MB)`);
    });
  });
}

function save(args: Args, failure: FuzzFailure): string {
  const dir = `${args.corpus}${failure.target}/`;
  mkdirSync(dir, { recursive: true });
  const entry: CorpusEntry = { target: failure.target, kind: failure.kind, message: failure.message, seed: failure.seed, iteration: failure.iteration, input: failure.input };
  const file = `${dir}${corpusFileName(entry)}`;
  writeFileSync(file, `${JSON.stringify(entry, null, 2)}\n`);
  return file;
}

async function replayOne(args: Args): Promise<number> {
  let status = 0;
  for (const name of args.targets.length > 0 ? args.targets : TARGETS.map((t) => t.name)) {
    const target = targetNamed(name)!;
    const input = target.generate(iterationRng(name, args.seed, args.iteration!));
    log(`${name} seed ${args.seed} iteration ${args.iteration}: ${input.length} chars`);
    log(JSON.stringify(input.length > 2000 ? `${input.slice(0, 2000)}…` : input));
    const context = target.setup ? await target.setup() : undefined;
    try {
      const result = await runOne(target, input, context, iterationRng(`${name}:scaling`, args.seed, args.iteration!));
      if (result === undefined) log("  ok");
      else {
        status = 1;
        log(`  ${result.kind}: ${result.message}`);
        if (args.save) {
          const kept = await minimize(target, input, result.kind, context);
          log(`  saved ${save(args, { target: name, kind: result.kind, message: result.message, input: kept, seed: args.seed, iteration: args.iteration! })}`);
        }
      }
    } finally {
      if (target.teardown) await target.teardown(context);
    }
  }
  return status;
}

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  if (args.list) {
    for (const target of TARGETS) log(`${target.name.padEnd(16)} ${target.description}`);
    return 0;
  }
  if (args.iteration !== undefined) return replayOne(args);

  const names = args.targets.length > 0 ? args.targets : TARGETS.map((t) => t.name);
  const budget = args.iterations !== undefined ? `${args.iterations} inputs` : `${args.seconds} s`;
  log(`fuzzing ${names.length} target(s), ${budget} each, seed ${args.seed}, ${args.jobs} at a time, heap cap ${args.memoryMb} MB per worker`);
  const summaries: RunSummary[] = [];
  const queue = [...names];
  const runNext = async (): Promise<void> => {
    for (let name = queue.shift(); name !== undefined; name = queue.shift()) {
      log(`> ${name}`);
      const summary = await runInWorker(name, args);
      summaries.push(summary);
      const rate = summary.elapsedMs > 0 ? Math.round((summary.iterations * 1000) / summary.elapsedMs) : 0;
      log(`< ${name}: ${summary.iterations} inputs in ${(summary.elapsedMs / 1000).toFixed(1)} s (${rate}/s), slowest ${summary.slowestMs.toFixed(0)} ms, ${summary.failures.length} failure(s)`);
      for (const failure of summary.failures) {
        log(`  ${failure.kind} at iteration ${failure.iteration}: ${failure.message}`);
        // Iteration -1 is a target that failed before its first input (its setup): nothing to save.
        if (args.save && failure.iteration >= 0) log(`  saved ${save(args, failure)}`);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(args.jobs, names.length) }, runNext));

  const failures = summaries.flatMap((s) => s.failures);
  const total = summaries.reduce((n, s) => n + s.iterations, 0);
  log(`done: ${total} inputs over ${summaries.length} target(s), ${failures.length} failure(s)`);
  if (args.report !== undefined) {
    writeFileSync(args.report, `${JSON.stringify({ seed: args.seed, summaries: summaries.map(({ failures: f, ...rest }) => ({ ...rest, failures: f.map(({ input, ...meta }) => ({ ...meta, inputChars: input.length })) })) }, null, 2)}\n`);
  }
  return failures.length > 0 ? 1 : 0;
}

main().then(
  (status) => process.exit(status),
  (error: Error) => {
    process.stderr.write(`fuzz: ${error.message}\n`);
    process.exit(2);
  },
);
