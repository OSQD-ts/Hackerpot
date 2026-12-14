import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runUpgradeScenario, sourceSide } from "./integration/upgrade-scenario.js";

// The upgrade and rollback scenario with this build on both sides: every on-disk format this
// version writes must survive a stop and a start, under the same config and under a fuller one.
// The previous release against this build is tests/integration/upgrade.test.ts
// (scripts/upgrade-it.sh).
describe("upgrade scenario, this build on both sides", () => {
  it("keeps hits, the oplog chain, cases, honeytokens and policy versions across restarts", async () => {
    const lines: string[] = [];
    const report = await runUpgradeScenario({ previous: sourceSide("previous"), current: sourceSide("current"), log: (line) => lines.push(line) });
    expect(report.failures, lines.join("\n")).toEqual([]);
    expect(report.currentOnly).toEqual([]);
    expect(report.incidents.A).toBeGreaterThanOrEqual(3);
    // The oplog check verifies a chain only when there is one: make sure the writes made one.
    expect(readFileSync(join(report.dir, "oplog", "oplog.jsonl"), "utf8").trim().split("\n").length).toBeGreaterThan(4);
    expect(report.incidents.D).toBeGreaterThan(report.incidents.C);
  }, 180_000);
});
