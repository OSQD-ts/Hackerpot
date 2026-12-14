import { afterAll, expect, it } from "vitest";
import { cloudflareConnector } from "../../../src/blockpush/cloudflare.js";
import type { BlockPushEntry } from "../../../src/blockpush/types.js";
import { eventually } from "../backend.js";
import { account, describeWithAccount, entriesFor, testAddresses } from "./account.js";

/**
 * The Cloudflare block push connector against the real API, in both modes: an account IP list
 * (bulk item operations, which Cloudflare applies asynchronously) and zone access rules (one rule
 * per address, removed by the id the add returned). Each test adds three TEST-NET-3 addresses,
 * reads them back with its own API call, removes them, and reads again; `afterAll` removes
 * whatever a failed test left.
 */

const API = "https://api.cloudflare.com/client/v4";
const token = account("HACKERPOT_IT_CLOUDFLARE_TOKEN");
const accountId = account("HACKERPOT_IT_CLOUDFLARE_ACCOUNT_ID");

async function cf(path: string): Promise<{ result?: unknown; success?: boolean }> {
  const response = await fetch(`${API}${path}`, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } });
  const body = (await response.json()) as { result?: unknown; success?: boolean };
  if (!response.ok || body.success === false) throw new Error(`Cloudflare GET ${path.split("?")[0]} answered ${response.status}`);
  return body;
}

describeWithAccount(["HACKERPOT_IT_CLOUDFLARE_TOKEN", "HACKERPOT_IT_CLOUDFLARE_ACCOUNT_ID", "HACKERPOT_IT_CLOUDFLARE_LIST_ID"], "Cloudflare IP list (real API)", () => {
  const listId = account("HACKERPOT_IT_CLOUDFLARE_LIST_ID")!;
  const connector = cloudflareConnector({ mode: "list", apiToken: token!, accountId: accountId!, listId, zoneId: "" });
  const entries = entriesFor(connector, testAddresses(3));
  const listed = async (): Promise<Set<string>> => {
    const answer = await cf(`/accounts/${accountId}/rules/lists/${listId}/items?per_page=500`);
    return new Set((answer.result as Array<{ ip?: string }>).map((item) => item.ip ?? ""));
  };

  afterAll(async () => {
    await connector.remove(entries).catch(() => {});
  });

  it("adds addresses to the list and removes exactly those", async () => {
    await connector.add(entries);
    await eventually("the list to hold every added address", () => check(entries, listed, true), 60_000, 2000);
    await connector.remove(entries);
    await eventually("the added addresses to be gone", () => check(entries, listed, false), 60_000, 2000);
  });
});

/** Resolves true once every entry is present (or, with `present` false, absent). */
async function check(entries: readonly BlockPushEntry[], listed: () => Promise<Set<string>>, present: boolean): Promise<true | undefined> {
  const now = await listed();
  return entries.every((entry) => now.has(entry.value) === present) ? true : undefined;
}

describeWithAccount(["HACKERPOT_IT_CLOUDFLARE_TOKEN", "HACKERPOT_IT_CLOUDFLARE_ACCOUNT_ID", "HACKERPOT_IT_CLOUDFLARE_ZONE_ID"], "Cloudflare zone access rules (real API)", () => {
  const zoneId = account("HACKERPOT_IT_CLOUDFLARE_ZONE_ID")!;
  const connector = cloudflareConnector({ mode: "access_rules", apiToken: token!, accountId: accountId!, listId: "", zoneId });
  const entries = entriesFor(connector, testAddresses(3));
  const ruled = async (): Promise<Set<string>> => {
    const values = new Set<string>();
    for (const entry of entries) {
      const answer = await cf(`/zones/${zoneId}/firewall/access_rules/rules?configuration.target=ip&configuration.value=${encodeURIComponent(entry.address)}`);
      for (const rule of answer.result as Array<{ configuration?: { value?: string } }>) if (rule.configuration?.value) values.add(rule.configuration.value);
    }
    return values;
  };

  afterAll(async () => {
    await connector.remove(entries).catch(() => {});
  });

  it("creates one rule per address, keeps their ids, and deletes them by id", async () => {
    const refs = await connector.add(entries);
    for (const entry of entries) entry.ref = refs?.[entry.value];
    expect(entries.every((entry) => typeof entry.ref === "string" && entry.ref !== "")).toBe(true);
    await eventually("a rule for every address", () => check(entries, ruled, true), 30_000, 2000);
    await connector.remove(entries);
    await eventually("every rule to be gone", () => check(entries, ruled, false), 30_000, 2000);
  });
});
