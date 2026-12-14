/**
 * The fuzzing harness: a small, seeded, mutational fuzzer shared by `npm run fuzz` (long runs,
 * one worker per target, scripts/fuzz.ts) and the normal test suite (corpus replay and a short
 * smoke, tests/fuzz/fuzz.test.ts).
 *
 * Every input is a pure function of `(target, seed, iteration)`: each iteration draws from its own
 * PRNG seeded by both, so a failure found at iteration 81,233 of an overnight run is reproduced
 * with `--seed S --iteration 81233` without replaying the 81,232 before it, and a watchdog that
 * only knows the iteration a stuck worker was on can still name the input that hung it.
 *
 * Inputs are strings. Byte-oriented targets (Telnet, SSH) read them as latin1, one byte per
 * character, so one mutator serves text and binary protocols alike.
 *
 * No dependency: a property-based library would add shrinking and generators, and both are
 * replaced here by what a honeypot's inputs actually look like — a seed list of real probes per
 * target, a dictionary of the tokens that break parsers, and mutations that repeat a slice many
 * times over, which is what finds super-linear behaviour.
 */

/** mulberry32: small, fast, seeded. The same generator the older fuzz suites use. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** FNV-1a over a string, for deriving per-target and per-iteration seeds. */
export function hash32(text: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/** The PRNG for one iteration of one target. */
export function iterationRng(target: string, seed: number, iteration: number): () => number {
  return mulberry32(hash32(`${target}\0${seed}\0${iteration}`));
}

export type Rng = () => number;

export const pick = <T>(rand: Rng, list: readonly T[]): T => list[Math.floor(rand() * list.length)]!;
export const int = (rand: Rng, max: number): number => Math.floor(rand() * max);

/**
 * Tokens that break naive parsers, regexes and escapers, shared by every target. Each target adds
 * a dictionary of its own (its commands, keys and delimiters).
 */
export const HOSTILE: readonly string[] = [
  "__proto__", "constructor", "prototype", "%", "%%", "%zz", "%c0%af", "%00", "\x00", "\r\n", "\n", "\r",
  "\t", "\x0b", "\x0c", "\x1b[31m", "\x7f", "\u0085", "\u2028", "\u2029", "\ufeff", "\ud800", "\udfff", "\u{1f600}",
  "../", "..\\", "%2e%2e%2f", "%252e%252e%252f", "' OR 1=1--", "<script>", "{{7*7}}", "${jndi:ldap://x}",
  "]]>", "&&", "||", "|", "^", "=", "\\", "\\\\", '"', "'", "`", "(((((", "{{{{{", "[[[[[", ":::", "@", "#",
  "*", "**", "?", "/", "//", "a".repeat(64), "0", "-1", "1e309", "NaN", "0x7fffffff", "9007199254740993",
  "true", "null", "[]", "{}",
];

export interface MutateOptions {
  /** The target's own tokens, spliced in beside `HOSTILE`. */
  dictionary?: readonly string[];
  /** Upper bound on the mutated input's length, in characters. */
  maxLength?: number;
  /** Characters a random insertion draws from: `text` covers all of UTF-16, `bytes` 0–255. */
  alphabet?: "text" | "bytes";
}

function randomChar(rand: Rng, alphabet: "text" | "bytes"): string {
  if (alphabet === "bytes") return String.fromCharCode(int(rand, 256));
  const roll = rand();
  if (roll < 0.4) return String.fromCharCode(32 + int(rand, 95));
  if (roll < 0.6) return String.fromCharCode(int(rand, 32));
  if (roll < 0.8) return String.fromCharCode(0x80 + int(rand, 0x780));
  return String.fromCharCode(int(rand, 0x10000));
}

/** Percent-encodes every character of `text`, as UTF-8 for `text` and as single bytes for `bytes`. */
function percentEncode(text: string): string {
  let out = "";
  for (const byte of Buffer.from(text, "utf8")) out += `%${byte.toString(16).padStart(2, "0")}`;
  return out;
}

/**
 * One mutation of `input`. Repetition mutations are deliberately generous (up to a few thousand
 * copies): a linear matcher shrugs them off, and a backtracking one is found by exactly them.
 */
export function mutateOnce(rand: Rng, input: string, options: MutateOptions = {}): string {
  const alphabet = options.alphabet ?? "text";
  const dictionary = options.dictionary ?? [];
  const at = int(rand, input.length + 1);
  const end = Math.min(input.length, at + 1 + int(rand, 32));
  const token = (): string => (dictionary.length > 0 && rand() < 0.6 ? pick(rand, dictionary) : pick(rand, HOSTILE));
  switch (int(rand, 12)) {
    case 0:
      return input.slice(0, at) + token() + input.slice(at);
    case 1:
      return input.slice(0, at) + input.slice(end);
    case 2:
      return input.slice(0, at) + randomChar(rand, alphabet) + input.slice(at);
    case 3: {
      if (input.length === 0) return token();
      const i = int(rand, input.length);
      return input.slice(0, i) + randomChar(rand, alphabet) + input.slice(i + 1);
    }
    case 4: {
      const slice = input.slice(at, end) || token();
      return input.slice(0, at) + slice.repeat(2 + int(rand, rand() < 0.2 ? 4000 : 40)) + input.slice(at);
    }
    case 5:
      return input.slice(0, at) + token().repeat(2 + int(rand, rand() < 0.2 ? 2000 : 30)) + input.slice(at);
    case 6:
      return input.slice(0, at) + percentEncode(input.slice(at, end)) + input.slice(end);
    case 7:
      return input.slice(0, at) + percentEncode(percentEncode(input.slice(at, end))) + input.slice(end);
    case 8: {
      const slice = input.slice(at, end);
      const flipped = rand() < 0.5 ? slice.toUpperCase() : slice.toLowerCase();
      return input.slice(0, at) + flipped + input.slice(end);
    }
    case 9:
      return input.slice(0, at);
    case 10: {
      const i = int(rand, input.length + 1);
      return input.slice(0, i) + input.slice(at, end) + input.slice(i);
    }
    default: {
      let noise = "";
      const n = 1 + int(rand, 16);
      for (let i = 0; i < n; i++) noise += randomChar(rand, alphabet);
      return input.slice(0, at) + noise + input.slice(at);
    }
  }
}

/**
 * The input for one iteration: a seed (sometimes spliced with a second one), put through one to
 * eight mutations, capped at `maxLength`. One iteration in sixteen leaves the seed alone, so the
 * well-formed path of every parser stays covered too.
 */
export function mutate(rand: Rng, seeds: readonly string[], options: MutateOptions = {}): string {
  const maxLength = options.maxLength ?? 16_384;
  let input = seeds.length > 0 ? pick(rand, seeds) : "";
  if (rand() < 1 / 16) return input;
  if (seeds.length > 1 && rand() < 0.15) {
    const other = pick(rand, seeds);
    input = input.slice(0, int(rand, input.length + 1)) + other.slice(int(rand, other.length + 1));
  }
  const rounds = 1 + int(rand, 8);
  for (let i = 0; i < rounds; i++) {
    input = mutateOnce(rand, input, options);
    if (input.length > maxLength) input = input.slice(0, maxLength);
  }
  return input;
}

// ── Targets and failures ────────────────────────────────────────────────────

/** Why an input failed. */
export type FailureKind = "throw" | "hang" | "superlinear" | "invariant";

/** A property violation a target reports by throwing. Anything else thrown counts as `throw`. */
export class InvariantError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvariantError";
  }
}

/** Throws an `InvariantError` unless `condition` holds. */
export function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new InvariantError(message);
}

export interface FuzzTarget<Context = unknown> {
  name: string;
  /** One line for `npm run fuzz -- --list` and the docs. */
  description: string;
  /** Builds the input for one iteration from that iteration's PRNG. */
  generate(rand: Rng): string;
  /**
   * Runs one input and throws on a property violation (`InvariantError`) or on anything thrown
   * past the boundary the code under test documents. May be async for targets that drive
   * sockets.
   */
  run(input: string, context: Context): void | Promise<void>;
  /** Shared state built once per process (a listener, a host key, an engine). */
  setup?(): Context | Promise<Context>;
  teardown?(context: Context): void | Promise<void>;
  /**
   * Milliseconds one input may take before it is a `hang`. Generous on purpose: the machine may
   * be busy, and the scaling check below is what finds super-linear cost reliably.
   */
  budgetMs?: number;
  /**
   * Whether to run the scaling check: an input is grown four times over by repeating a slice
   * of it, and a run that slows by far more than four times is `superlinear`. Off for targets
   * whose cost is dominated by I/O or timers.
   */
  scaling?: boolean;
}

export interface FuzzFailure {
  target: string;
  kind: FailureKind;
  message: string;
  input: string;
  seed: number;
  iteration: number;
}

/** What one run of a target did. */
export interface RunSummary {
  target: string;
  iterations: number;
  elapsedMs: number;
  failures: FuzzFailure[];
  /** The slowest input seen, for the progress line. */
  slowestMs: number;
}

const DEFAULT_BUDGET_MS = 1_000;
/** A run must be at least this slow at 4x before its growth is believed. Below it, noise wins. */
const SCALING_FLOOR_MS = 40;
/** Time at 4x over time at 1x past which a run is called super-linear. Linear is ~4. */
const SCALING_RATIO = 24;

/** Grows `input` about four times over by repeating one slice of it in place. */
export function grow(rand: Rng, input: string): string {
  if (input.length === 0) return input;
  const at = int(rand, input.length);
  const end = Math.min(input.length, at + 1 + int(rand, 64));
  const slice = input.slice(at, end);
  const copies = Math.max(1, Math.ceil((input.length * 3) / slice.length));
  return input.slice(0, end) + slice.repeat(copies) + input.slice(end);
}

function describe(error: unknown): string {
  if (error instanceof Error) return `${error.name}: ${error.message}`.slice(0, 500);
  return String(error).slice(0, 500);
}

async function timed(target: FuzzTarget, input: string, context: unknown): Promise<number> {
  const start = performance.now();
  await target.run(input, context);
  return performance.now() - start;
}

/**
 * Runs one input and classifies what happened, or returns undefined when every property held.
 * `scalingRand` turns on the scaling check for this input.
 */
export async function runOne(target: FuzzTarget, input: string, context: unknown, scalingRand?: Rng): Promise<{ kind: FailureKind; message: string } | undefined> {
  const budget = target.budgetMs ?? DEFAULT_BUDGET_MS;
  let elapsed: number;
  try {
    elapsed = await timed(target, input, context);
  } catch (error) {
    return { kind: error instanceof InvariantError ? "invariant" : "throw", message: describe(error) };
  }
  if (elapsed > budget) return { kind: "hang", message: `took ${elapsed.toFixed(0)} ms, budget ${budget} ms (${input.length} chars)` };
  if (scalingRand !== undefined && target.scaling !== false && input.length >= 64) {
    const big = grow(scalingRand, input);
    try {
      // Measured twice and the faster taken, so one garbage-collection pause is not a finding.
      const small = Math.min(await timed(target, input, context), await timed(target, input, context));
      const large = Math.min(await timed(target, big, context), await timed(target, big, context));
      if (large > SCALING_FLOOR_MS && large / Math.max(small, SCALING_FLOOR_MS / SCALING_RATIO) > SCALING_RATIO * (big.length / input.length / 4)) {
        return { kind: "superlinear", message: `${input.length} chars took ${small.toFixed(1)} ms, ${big.length} chars took ${large.toFixed(1)} ms` };
      }
    } catch (error) {
      return { kind: error instanceof InvariantError ? "invariant" : "throw", message: describe(error) };
    }
  }
  return undefined;
}

/**
 * Shrinks a failing input while it keeps failing the same way: drops halves, then quarters, and
 * so on, then single characters near the ends. Bounded in attempts so a slow target cannot turn
 * minimisation into the long part of a run. Hangs and super-linear inputs are kept as found: a
 * smaller one may be too small to show the cost.
 */
export async function minimize(target: FuzzTarget, input: string, kind: FailureKind, context: unknown, maxAttempts = 400): Promise<string> {
  if (kind === "hang" || kind === "superlinear") return input;
  let best = input;
  let attempts = 0;
  for (let chunk = Math.floor(best.length / 2); chunk >= 1 && attempts < maxAttempts; chunk = Math.floor(chunk / 2)) {
    let i = 0;
    while (i < best.length && attempts < maxAttempts) {
      const candidate = best.slice(0, i) + best.slice(i + chunk);
      attempts += 1;
      const result = await runOne(target, candidate, context);
      if (result?.kind === kind) best = candidate;
      else i += chunk;
    }
  }
  return best;
}

export interface RunOptions {
  seed: number;
  /** Stop after this many iterations. */
  iterations?: number;
  /** Stop after this many milliseconds. One of the two is required. */
  seconds?: number;
  /** First iteration number, for resuming or replaying one input. */
  from?: number;
  /** Run the scaling check on one input in this many. 0 turns it off. */
  scalingEvery?: number;
  /** Stop at the first failure (the smoke and the replay); a long run collects them all. */
  stopOnFailure?: boolean;
  /** Distinct failures kept before the run stops, so one bug does not fill the corpus. */
  maxFailures?: number;
  /** Called with the iteration about to run, before it runs (the watchdog's view). */
  onIteration?: (iteration: number) => void;
  /** Called every few seconds with progress. */
  onProgress?: (iterations: number, elapsedMs: number) => void;
  minimize?: boolean;
}

/** Runs one target until its iteration or time budget is spent. */
export async function runTarget(target: FuzzTarget, options: RunOptions): Promise<RunSummary> {
  const context = target.setup ? await target.setup() : undefined;
  const failures: FuzzFailure[] = [];
  const seen = new Set<string>();
  const start = performance.now();
  const deadline = options.seconds !== undefined ? start + options.seconds * 1000 : Number.POSITIVE_INFINITY;
  const limit = options.iterations ?? Number.POSITIVE_INFINITY;
  const scalingEvery = options.scalingEvery ?? 64;
  const maxFailures = options.maxFailures ?? 20;
  let lastProgress = start;
  let slowestMs = 0;
  let count = 0;
  try {
    for (let iteration = options.from ?? 0; count < limit && performance.now() < deadline; iteration++, count++) {
      options.onIteration?.(iteration);
      const rand = iterationRng(target.name, options.seed, iteration);
      const input = target.generate(rand);
      const t0 = performance.now();
      const result = await runOne(target, input, context, scalingEvery > 0 && iteration % scalingEvery === 0 ? rand : undefined);
      slowestMs = Math.max(slowestMs, performance.now() - t0);
      if (result !== undefined) {
        // One failure per distinct message shape (digits folded), so a bug hit a thousand
        // times is saved once.
        const key = `${result.kind}:${result.message.replace(/\d+/g, "#").split(/["([]/)[0]!.slice(0, 56)}`;
        if (!seen.has(key)) {
          seen.add(key);
          const kept = options.minimize === false ? input : await minimize(target, input, result.kind, context);
          failures.push({ target: target.name, kind: result.kind, message: result.message, input: kept, seed: options.seed, iteration });
        }
        if (options.stopOnFailure || failures.length >= maxFailures) break;
      }
      const now = performance.now();
      if (options.onProgress && now - lastProgress > 5_000) {
        lastProgress = now;
        options.onProgress(count + 1, now - start);
      }
    }
  } finally {
    if (target.teardown) await target.teardown(context);
  }
  return { target: target.name, iterations: count, elapsedMs: performance.now() - start, failures, slowestMs };
}

// ── The corpus ──────────────────────────────────────────────────────────────

/**
 * One saved input, as JSON so a string survives exactly: lone surrogates, NUL and every byte of a
 * latin1-encoded binary input round-trip through `JSON.stringify`.
 */
export interface CorpusEntry {
  target: string;
  kind: FailureKind;
  /** What it did when it was found, and what was fixed. */
  message: string;
  seed: number;
  iteration: number;
  input: string;
}

/** The file name a failure is saved under: stable for the same input, so a re-find overwrites. */
export function corpusFileName(entry: Pick<CorpusEntry, "kind" | "input">): string {
  return `${entry.kind}-${hash32(entry.input).toString(16).padStart(8, "0")}.json`;
}
