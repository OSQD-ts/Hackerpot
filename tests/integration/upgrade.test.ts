import { describe, expect, it } from "vitest";
import { backend } from "./backend.js";
import { runUpgradeScenario, sideFrom, sourceSide } from "./upgrade-scenario.js";

/**
 * Upgrade from the previous release to this build, and roll back, over one data directory
 * (the four phases are described in upgrade-scenario.ts). scripts/upgrade-it.sh unpacks the
 * previous tag, installs its dependencies and runs this file with HP_IT_UPGRADE_FROM set to it.
 *
 *   HP_IT_UPGRADE_FROM  the previous release: a source tree, a bin/hackerpot.mjs, or a command
 *   HP_IT_UPGRADE_TO    this side, the same forms (default: this checkout from source)
 *   HP_IT_REDIS_URL     when set, Redis joins the file store as the shared half
 *
 * Gated on HP_IT_UPGRADE_FROM alone, not on HP_IT_REQUIRE: the backends job in CI requires every
 * backend it starts, and a previous release is not one of them.
 */

const from = backend("HP_IT_UPGRADE_FROM");
const to = backend("HP_IT_UPGRADE_TO");
const suite = from !== undefined ? describe : describe.skip;
const title = from !== undefined ? "upgrade from the previous release and roll back" : "upgrade from the previous release and roll back (skipped: run scripts/upgrade-it.sh)";

suite(title, () => {
  it("keeps the data across the upgrade and the rollback", async () => {
    const lines: string[] = [];
    const log = (line: string): void => {
      lines.push(line);
      console.log(`[upgrade] ${line}`);
    };
    const report = await runUpgradeScenario({ previous: sideFrom("previous", from!), current: to !== undefined ? sideFrom("current", to) : sourceSide("current"), redisUrl: backend("HP_IT_REDIS_URL"), log });
    // Printed as evidence: which features the previous release could not run is the rollback limit.
    console.log(`[upgrade] report ${JSON.stringify(report, null, 2)}`);
    expect(report.failures, lines.join("\n")).toEqual([]);
    expect(report.incidents.D).toBeGreaterThan(report.incidents.C);
  }, 600_000);
});
