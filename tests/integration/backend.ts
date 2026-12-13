import { readFile } from "node:fs/promises";
import { describe, it } from "vitest";

/**
 * How an integration suite finds its backend, and how it declines to run without one.
 *
 * Every suite here talks to a real server — Redis, Elasticsearch, Kafka, Keycloak, a collector —
 * named by an `HP_IT_*` variable. With the variable unset the whole suite is skipped, and its
 * name says which variable would have run it, so a skipped run reads as "not configured" rather
 * than "passed". `scripts/integration-up.sh` starts every backend and writes the variables to
 * `.integration/env`. With `HP_IT_REQUIRE=1`, as CI runs it, a missing variable fails instead.
 */

/** The variable's value, or undefined when it is unset or empty. */
export function backend(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value.trim() === "" ? undefined : value.trim();
}

/**
 * `describe` when every named variable is set, otherwise a skipped suite whose title names the
 * missing ones.
 */
export function describeWith(names: string[], title: string, body: () => void): void {
  const missing = names.filter((name) => backend(name) === undefined);
  if (missing.length === 0) describe(title, body);
  else if (process.env["HP_IT_REQUIRE"] === "1") {
    // CI sets this: there a skipped suite would be a green job that tested nothing.
    describe(title, () => {
      it("has its backend configured", () => {
        throw new Error(`HP_IT_REQUIRE=1 and ${missing.join(", ")} is not set`);
      });
    });
  } else describe.skip(`${title} (skipped: set ${missing.join(", ")}; see scripts/integration-up.sh)`, body);
}

/** A name no other run shares, for indices, topics and key prefixes. */
export function unique(prefix: string): string {
  return `${prefix}-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Polls until `check` returns a value, or fails after `timeoutMs` with what it was waiting for.
 * Real backends deliver asynchronously (a collector flushes every second, a consumer joins its
 * group in its own time), so the suites wait on the observable result, never on a fixed sleep.
 */
export async function eventually<T>(what: string, check: () => Promise<T | undefined> | T | undefined, timeoutMs = 20_000, intervalMs = 250): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await check();
      if (value !== undefined) return value;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`timed out after ${timeoutMs} ms waiting for ${what}${lastError === undefined ? "" : ` (last error: ${String(lastError)})`}`);
}

/** The lines of a file a container writes to, or none while it does not exist yet. */
export async function linesOf(path: string): Promise<string[]> {
  try {
    return (await readFile(path, "utf8")).split("\n").filter((line) => line.trim() !== "");
  } catch {
    return [];
  }
}
