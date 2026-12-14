import { randomBytes } from "node:crypto";
import { expect, it } from "vitest";
import { PagerDutyAdapter } from "../../../src/notify/pagerduty.js";
import type { PagingContent } from "../../../src/notify/paging.js";
import { eventually } from "../backend.js";
import { account, describeWithAccount } from "./account.js";

/**
 * The PagerDuty adapter against the real Events API v2, on a test service's integration key:
 * a trigger, an update with the same dedup key, and a resolve. The Events API accepts or refuses
 * each call (202 or an error the adapter throws on); with HACKERPOT_IT_PAGERDUTY_API_TOKEN (a
 * read-only REST key) the test also finds the incident by its key and waits for it to be resolved.
 * The resolve runs in `finally`, so a failed assertion never leaves the test service paging.
 */

const routingKey = account("HACKERPOT_IT_PAGERDUTY_ROUTING_KEY");
const apiToken = account("HACKERPOT_IT_PAGERDUTY_API_TOKEN");

const content = (count: number): PagingContent => ({
  title: "HackerPot integration test: please ignore",
  source: "203.0.113.7",
  detectors: ["integration-test"],
  summaries: ["raised by tests/integration/vendors/pagerduty.test.ts"],
  score: 100,
  totalScore: 100,
  proven: true,
  level: "proof",
  method: "GET",
  path: "/.env",
  respondedWith: "block",
  incidentId: `it-${Date.now()}`,
  timestamp: new Date().toISOString(),
  count,
  folded: 0,
});

async function incidentStatus(key: string): Promise<string | undefined> {
  const response = await fetch(`https://api.pagerduty.com/incidents?incident_key=${encodeURIComponent(key)}&statuses[]=triggered&statuses[]=acknowledged&statuses[]=resolved`, {
    headers: { authorization: `Token token=${apiToken}`, accept: "application/vnd.pagerduty+json;version=2" },
  });
  if (!response.ok) throw new Error(`PagerDuty REST answered ${response.status}`);
  return ((await response.json()) as { incidents?: Array<{ status?: string }> }).incidents?.[0]?.status;
}

describeWithAccount(["HACKERPOT_IT_PAGERDUTY_ROUTING_KEY"], "PagerDuty Events API v2 (real API)", () => {
  const adapter = new PagerDutyAdapter({ routingKey: routingKey!, ...(account("HACKERPOT_IT_PAGERDUTY_EVENTS_URL") ? { url: account("HACKERPOT_IT_PAGERDUTY_EVENTS_URL")! } : {}) });

  it("triggers, updates and resolves one alert by its dedup key", async () => {
    const group = { key: `hackerpot-${randomBytes(12).toString("hex")}` };
    try {
      await adapter.open(group, content(1));
      await adapter.update(group, content(2));
      if (apiToken) expect(await eventually("the incident to exist", () => incidentStatus(group.key), 60_000, 3000)).toMatch(/triggered|acknowledged/);
    } finally {
      await adapter.resolve(group, { count: 2, quietMs: 0, last: content(2) });
    }
    if (apiToken) await eventually("the incident to be resolved", async () => ((await incidentStatus(group.key)) === "resolved" ? true : undefined), 60_000, 3000);
  }, 180_000);
});
