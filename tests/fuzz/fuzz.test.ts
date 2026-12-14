import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type CorpusEntry, runOne, runTarget } from "./harness.js";
import { TARGETS } from "./targets/index.js";

/**
 * The fuzzer's two halves inside the normal suite (the long runs are `npm run fuzz`; see
 * docs/testing/fuzzing.md):
 *
 * - **Replay.** Every input a run ever failed on is kept under tests/fuzz/corpus/<target>/ and
 *   run again here, on every `npm test`. Each one was a bug; this is what keeps it fixed.
 * - **Smoke.** A short, fixed-seed run of every target, so a change that breaks a property is
 *   caught before the nightly run would find it. Small on purpose: the suite stays fast, and the
 *   seed is fixed so it never finds something new on a random CI run.
 */

const CORPUS = fileURLToPath(new URL("./corpus/", import.meta.url));

function corpusOf(target: string): Array<{ file: string; entry: CorpusEntry }> {
  let files: string[];
  try {
    files = readdirSync(`${CORPUS}${target}`).filter((f) => f.endsWith(".json")).sort();
  } catch {
    return [];
  }
  return files.map((file) => ({ file, entry: JSON.parse(readFileSync(`${CORPUS}${target}/${file}`, "utf8")) as CorpusEntry }));
}

/** Inputs per target in the smoke: enough to reach every seed, few enough to stay under a second each. */
const SMOKE: Record<string, number> = { ssh: 8, http: 120, syslog: 80, telnet: 150, ftp: 150, smtp: 150 };

describe("fuzz corpus replay", () => {
  for (const target of TARGETS) {
    const entries = corpusOf(target.name);
    if (entries.length === 0) continue;
    it(`${target.name}: every saved input passes (${entries.length})`, async () => {
      const context = target.setup ? await target.setup() : undefined;
      try {
        for (const { file, entry } of entries) {
          expect(entry.target, file).toBe(target.name);
          const result = await runOne(target, entry.input, context);
          expect(result, `${target.name}/${file} (${entry.message})`).toBeUndefined();
        }
      } finally {
        if (target.teardown) await target.teardown(context);
      }
    }, 30_000);
  }

  it("every corpus directory names a target", () => {
    let dirs: string[] = [];
    try {
      dirs = readdirSync(CORPUS, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
    } catch {
      // No corpus yet.
    }
    const names = new Set(TARGETS.map((t) => t.name));
    for (const dir of dirs) expect(names.has(dir), dir).toBe(true);
  });
});

describe("fuzz smoke", () => {
  for (const target of TARGETS) {
    it(`${target.name}: a short fixed-seed run finds nothing`, async () => {
      const summary = await runTarget(target, { seed: 0x5eed, iterations: SMOKE[target.name] ?? 300, scalingEvery: 0, stopOnFailure: true, minimize: false });
      expect(summary.failures.map(({ kind, message, iteration }) => ({ kind, message, iteration }))).toEqual([]);
    }, 30_000);
  }
});
