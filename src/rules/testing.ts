import { HoneypotEngine } from "../core.js";
import { MemoryStore } from "../stores/memory.js";
import type { RequestFacts } from "../detectors/types.js";
import { packDetectors, type RulePack } from "./pack.js";
import type { RuleTest } from "./schema.js";

/**
 * Running a pack's own tests: every sample request through a real engine holding only the
 * pack's detectors, so the path is normalised and the query parsed exactly as in production,
 * and a rule that passes here matches the same requests when the pack is loaded.
 */

/** @experimental */
export interface RuleTestResult {
  name: string;
  expect: "fire" | "pass";
  rule?: string | undefined;
  ok: boolean;
  /** The pack's rules that fired on the request. */
  fired: string[];
  /** Why it failed, in words. */
  problem?: string | undefined;
}

/** @experimental */
export interface PackTestReport {
  pack: string;
  version: string;
  rules: number;
  tests: number;
  passed: number;
  failed: number;
  results: RuleTestResult[];
  /** Rules no `fire` test covers: each one ships unproven. */
  untested: string[];
}

function factsOf(test: RuleTest): RequestFacts {
  const q = test.request.path.indexOf("?");
  const path = q === -1 ? test.request.path : test.request.path.slice(0, q);
  const query: Record<string, string> = {};
  if (q !== -1) for (const [key, value] of new URLSearchParams(test.request.path.slice(q + 1))) query[key] ??= value;
  return { method: test.request.method, path, query, headers: { ...test.request.headers }, ip: test.request.ip, ...(test.request.body !== undefined ? { body: test.request.body } : {}) };
}

/**
 * Runs every test in a pack.
 * @experimental
 */
export async function runPackTests(pack: RulePack): Promise<PackTestReport> {
  const results: RuleTestResult[] = [];
  const covered = new Set<string>();
  for (const test of pack.tests) {
    // A fresh engine per test: no score, window or fingerprint carries from one sample to the next.
    const engine = new HoneypotEngine({ detectors: packDetectors([pack]), store: new MemoryStore(), enricher: null });
    const result = await engine.evaluate(factsOf(test), { recordHit: false, audit: false });
    const prefix = `${pack.name}.`;
    const fired = result.detections.map((detection) => detection.detector).filter((id) => id.startsWith(prefix)).map((id) => id.slice(prefix.length));
    let ok: boolean;
    let problem: string | undefined;
    if (test.expect === "fire") {
      ok = test.rule !== undefined ? fired.includes(test.rule) : fired.length > 0;
      if (ok) for (const id of test.rule !== undefined ? [test.rule] : fired) covered.add(id);
      else problem = test.rule !== undefined ? `rule ${test.rule} did not fire${fired.length > 0 ? ` (fired: ${fired.join(", ")})` : ""}` : "no rule fired";
    } else {
      ok = test.rule !== undefined ? !fired.includes(test.rule) : fired.length === 0;
      if (!ok) problem = `fired: ${fired.join(", ")}`;
    }
    results.push({ name: test.name, expect: test.expect, ...(test.rule !== undefined ? { rule: test.rule } : {}), ok, fired, ...(problem !== undefined ? { problem } : {}) });
  }
  const passed = results.filter((result) => result.ok).length;
  return {
    pack: pack.name,
    version: pack.version,
    rules: pack.rules.length,
    tests: results.length,
    passed,
    failed: results.length - passed,
    results,
    untested: pack.rules.map((rule) => rule.id).filter((id) => !covered.has(id)),
  };
}
