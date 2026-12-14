import { randomInt } from "node:crypto";
import { describe, it } from "vitest";
import type { BlockConnector, BlockPushEntry } from "../../../src/blockpush/types.js";

/**
 * How a vendor suite finds its test account, and how it declines to run without one.
 *
 * These suites talk to real third-party APIs (Cloudflare, AWS WAF, Azure WAF, PagerDuty, authentik)
 * with credentials for a test account the operator creates for the purpose. Unlike the backends
 * in tests/integration/backend.ts nothing here can be started in Docker, so `HP_IT_REQUIRE=1`
 * (which the integration CI job sets) does not apply: a vendor suite without its variables is
 * always skipped, its title naming them. `HACKERPOT_IT_VENDORS_REQUIRE=1` turns a missing variable
 * into a failure instead, for a pipeline that does hold the accounts.
 *
 * Every suite cleans up what it created, in `afterAll` as well as in the test, and only ever
 * touches the one list, set, rule or service its variables name. docs/testing/vendor-suites.md
 * lists the variables and the least privilege each account needs.
 */

export function account(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value.trim() === "" ? undefined : value.trim();
}

export function describeWithAccount(names: string[], title: string, body: () => void): void {
  const missing = names.filter((name) => account(name) === undefined);
  if (missing.length === 0) describe(title, body);
  else if (process.env["HACKERPOT_IT_VENDORS_REQUIRE"] === "1") {
    describe(title, () => {
      it("has its test account configured", () => {
        throw new Error(`HACKERPOT_IT_VENDORS_REQUIRE=1 and ${missing.join(", ")} is not set`);
      });
    });
  } else describe.skip(`${title} (skipped: set ${missing.join(", ")}; see docs/testing/vendor-suites.md)`, body);
}

/**
 * Addresses from TEST-NET-3 (203.0.113.0/24, RFC 5737): never routed, so a list entry left behind
 * by a crashed run blocks nobody. A random suffix keeps concurrent runs apart.
 */
export function testAddresses(count: number): string[] {
  const start = randomInt(1, 250 - count);
  return Array.from({ length: count }, (_, i) => `203.0.113.${start + i}`);
}

/** Entries as the block push service would hand them to a connector. */
export function entriesFor(connector: BlockConnector, addresses: readonly string[]): BlockPushEntry[] {
  const now = Date.now();
  return addresses.map((address) => ({
    value: connector.valueFor(address) ?? address,
    address,
    addedAt: now,
    expiresAt: now + 3_600_000,
    score: 100,
    proof: true,
    detectors: ["integration-test"],
  }));
}
