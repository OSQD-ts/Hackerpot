import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { BlockPushService } from "../src/blockpush/service.js";
import { edlConnector, type EdlConnector } from "../src/blockpush/edl.js";
import { ManagementServer } from "../src/management/server.js";
import { MemoryStore } from "../src/stores/memory.js";
import type { OperatorAction } from "../src/oplog.js";
import type { HoneypotHit } from "../src/types.js";

const KEYS = [
  { name: "reader", key: "reader-key-0123456789", scopes: ["blocks:read" as const] },
  { name: "alice", key: "alice-key-0123456789", scopes: ["blocks:write" as const] },
  { name: "bob", key: "bob-key-0123456789", scopes: ["blocks:write" as const] },
  { name: "firewall", key: "firewall-key-0123456789", scopes: ["edl:read" as const] },
  { name: "stats", key: "stats-key-0123456789", scopes: ["stats:read" as const] },
  { name: "metrics", key: "metrics-key-0123456789", scopes: ["metrics:read" as const] },
];

let server: ManagementServer;
let service: BlockPushService;
let edl: EdlConnector;
let base: string;
let oplog: OperatorAction[];

const auth = (key: string) => ({ authorization: `Bearer ${key}`, "content-type": "application/json" });

function proofHit(ip: string): HoneypotHit {
  return { id: `h-${ip}`, timestamp: new Date().toISOString(), ip, method: "GET", path: "/wp-login.php", headers: {}, detections: [{ detector: "trap", summary: "trap", score: 15, certain: true }], score: 15, totalScore: 15, respondedWith: "block" };
}

beforeEach(async () => {
  oplog = [];
  edl = edlConnector({ secret: "edl-signing-secret-1234" });
  service = new BlockPushService({
    connectors: [{ connector: edl, policy: { requireProof: true, minScore: 0, ttlMs: 3_600_000, maxEntries: 100, dryRun: false }, maxCallsPerMinute: 60 }],
    requireApproval: true,
    operatorLog: { record: (action) => void oplog.push(action) },
  });
  server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, blockPush: { service, edl } });
  await server.listen();
  const address = server.address() as { port: number };
  base = `http://127.0.0.1:${address.port}`;
});

afterEach(async () => {
  await server.close();
  await service.close();
});

describe("block push routes", () => {
  it("queues a detection, lets a blocks:write key approve it, and serves it on the EDL feed", async () => {
    service.observe(proofHit("203.0.113.5"));
    const pending = (await (await fetch(`${base}/blockpush/pending`, { headers: auth("reader-key-0123456789") })).json()) as { pending: Array<{ id: string; address: string }> };
    expect(pending.pending.map((p) => p.address)).toEqual(["203.0.113.5"]);
    // A reader cannot approve.
    expect((await fetch(`${base}/blockpush/pending/${pending.pending[0]!.id}/approve`, { method: "POST", headers: auth("reader-key-0123456789") })).status).toBe(403);
    const approved = await fetch(`${base}/blockpush/pending/${pending.pending[0]!.id}/approve`, { method: "POST", headers: auth("alice-key-0123456789"), body: JSON.stringify({ note: "trap hit" }) });
    expect(approved.status).toBe(200);
    await service.flush();

    const feed = await fetch(`${base}/blockpush/edl.txt`, { headers: { authorization: `Basic ${Buffer.from("paloalto:firewall-key-0123456789").toString("base64")}` } });
    expect(feed.status).toBe(200);
    expect(feed.headers.get("content-type")).toMatch(/^text\/plain/);
    expect(feed.headers.get("x-hackerpot-signature")).toMatch(/^sha256=/);
    expect(await feed.text()).toBe("203.0.113.5\n");
    const etag = feed.headers.get("etag")!;
    const again = await fetch(`${base}/blockpush/edl.txt`, { headers: { ...auth("firewall-key-0123456789"), "if-none-match": etag } });
    expect(again.status).toBe(304);
    expect(await again.text()).toBe("");
    expect(oplog.map((entry) => entry.action)).toEqual(["blockpush.propose", "blockpush.approve", "blockpush.push"]);
  });

  it("keeps the feed key to the feed, and every other key off it", async () => {
    expect((await fetch(`${base}/blockpush`, { headers: auth("firewall-key-0123456789") })).status).toBe(403);
    expect((await fetch(`${base}/incidents`, { headers: auth("firewall-key-0123456789") })).status).toBe(403);
    expect((await fetch(`${base}/blockpush/edl.txt`, { headers: auth("stats-key-0123456789") })).status).toBe(403);
    expect((await fetch(`${base}/blockpush/edl.txt`, { headers: { authorization: `Basic ${Buffer.from("x:wrong").toString("base64")}` } })).status).toBe(401);
    // Basic auth is the feed's alone: a working key sent as a Basic password elsewhere is not read.
    expect((await fetch(`${base}/blockpush/pending`, { headers: { authorization: `Basic ${Buffer.from("x:reader-key-0123456789").toString("base64")}` } })).status).toBe(401);
  });

  it("needs somebody other than the nominator to approve a hand nomination", async () => {
    const nominated = await fetch(`${base}/blockpush/pending`, { method: "POST", headers: auth("alice-key-0123456789"), body: JSON.stringify({ address: "203.0.113.77", reason: "credential stuffing on the VPN" }) });
    expect(nominated.status).toBe(202);
    const { pending } = (await nominated.json()) as { pending: { id: string; proposedBy: string } };
    expect(pending.proposedBy).toBe("alice");
    const self = await fetch(`${base}/blockpush/pending/${pending.id}/approve`, { method: "POST", headers: auth("alice-key-0123456789") });
    expect(self.status).toBe(403);
    expect(((await self.json()) as { error: string }).error).toMatch(/second person/);
    expect((await fetch(`${base}/blockpush/pending/${pending.id}/approve`, { method: "POST", headers: auth("bob-key-0123456789") })).status).toBe(200);
    await service.flush();
    const entries = (await (await fetch(`${base}/blockpush/entries?connector=edl`, { headers: auth("reader-key-0123456789") })).json()) as { entries: Array<{ value: string; approvedBy: string[] }> };
    expect(entries.entries).toMatchObject([{ value: "203.0.113.77", approvedBy: ["bob"] }]);
    // Unblocked by hand: off the feed on the next flush.
    expect((await fetch(`${base}/blockpush/entries/203.0.113.77`, { method: "DELETE", headers: auth("alice-key-0123456789") })).status).toBe(200);
    await service.flush();
    expect(edl.feed().body).toBe("");
  });

  it("answers refusals with their status", async () => {
    expect((await fetch(`${base}/blockpush/pending`, { method: "POST", headers: auth("alice-key-0123456789"), body: JSON.stringify({ address: "10.0.0.1" }) })).status).toBe(400);
    expect((await fetch(`${base}/blockpush/pending`, { method: "POST", headers: auth("alice-key-0123456789"), body: "[]" })).status).toBe(400);
    expect((await fetch(`${base}/blockpush/pending/bp-nope/reject`, { method: "POST", headers: auth("alice-key-0123456789") })).status).toBe(404);
    expect((await fetch(`${base}/blockpush/entries?connector=aws`, { headers: auth("reader-key-0123456789") })).status).toBe(404);
    const status = (await (await fetch(`${base}/blockpush`, { headers: auth("reader-key-0123456789") })).json()) as { connectors: Array<{ id: string }>; requireApproval: boolean };
    expect(status.connectors.map((c) => c.id)).toEqual(["edl"]);
    expect(status.requireApproval).toBe(true);
  });

  it("adds the block push series to /metrics", async () => {
    const text = await (await fetch(`${base}/metrics`, { headers: auth("metrics-key-0123456789") })).text();
    expect(text).toContain('hackerpot_blockpush_entries{connector="edl"} 0');
  });

  it("answers 404 when block push is off", async () => {
    const off = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS });
    await off.listen();
    const port = (off.address() as { port: number }).port;
    const response = await fetch(`http://127.0.0.1:${port}/blockpush`, { headers: auth("reader-key-0123456789") });
    expect(response.status).toBe(404);
    await off.close();
  });
});
