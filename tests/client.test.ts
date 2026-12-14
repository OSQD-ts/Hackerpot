import http from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createManagementClient, ManagementApiError, type StreamMessage } from "../src/client/index.js";
import { hit } from "./helpers.js";
import { ADMIN_KEY, READER_KEY, SECOND_ADMIN_KEY, startFixture, type ManagementFixture } from "./management-fixture.js";

/**
 * `@osqd/hackerpot/client` against a real ManagementServer, and against small fake servers for
 * what a healthy one never does (fail, stall, refuse).
 */

let fixture: ManagementFixture;
beforeAll(async () => {
  fixture = await startFixture({ requireApproval: true });
});
afterAll(async () => {
  await fixture.close();
});

const fakes: http.Server[] = [];
afterEach(async () => {
  while (fakes.length > 0) await new Promise((resolve) => fakes.pop()!.close(resolve));
});

async function fake(handler: http.RequestListener): Promise<string> {
  const server = http.createServer(handler);
  fakes.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

describe("the typed client against a real management API", () => {
  it("reads every kind of answer, unwrapped and typed", async () => {
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    expect(await client.health()).toEqual({ status: "ok" });
    expect((await client.ready()).status).toBe("ready");
    expect((await client.openapi())["openapi"]).toBe("3.1.0");
    const incidents = await client.incidents.list({ limit: 10 });
    expect(incidents.map((incident) => incident.id)).toEqual(["a3", "a2", "a1"]);
    expect((await client.incidents.get("a1")).path).toBe("/.env");
    expect((await client.sessions.list()).length).toBe(2);
    expect((await client.sessions.get("203.0.113.7")).incidents).toBe(2);
    expect((await client.actors.get("0123456789abcdef")).ips).toEqual(["203.0.113.7"]);
    expect((await client.stats()).totalIncidents).toBe(3);
    expect((await client.ioc()).length).toBe(2);
    expect((await client.iocAddresses()).sort()).toEqual(["198.51.100.9", "203.0.113.7"]);
    expect(await client.metrics()).toContain("hackerpot_incidents_total");
    expect((await client.oplog({ limit: 5 })).length).toBeGreaterThan(0);
    expect((await client.sensor()).version).toBeTypeOf("string");
    expect((await client.misp()).Event).toBeTypeOf("object");
  });

  it("works explicit cases: open, change, comment, link, merge, split, bulk and breaches", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    const opened = await ops.cases.create({ title: "scan wave", severity: "high", incidents: ["a3"] });
    expect(opened.id).toMatch(/^c_[0-9a-f]{16}$/);
    expect(opened.sla.breached).toEqual([]);
    const other = await ops.cases.create({ title: "related" });
    expect((await ops.cases.update(opened.id, { owner: "alice" })).owner).toBe("alice");
    expect((await ops.cases.comment(opened.id, "looking")).comments).toHaveLength(1);
    expect((await ops.cases.link(opened.id, other.id)).links).toEqual([other.id]);
    expect((await ops.cases.merge(other.id, { incidents: ["a3"] })).incidents).toContain("a3");
    const split = await ops.cases.split(other.id, { incidents: ["a3"] }, { title: "split off" });
    expect(split.created?.incidents).toEqual(["a3"]);
    expect(await ops.cases.bulk([opened.id, "c_ffffffffffffffff"], { severity: "low" })).toEqual({ updated: 1, missing: 1 });
    expect((await ops.cases.list({ severity: "low" })).map((entry) => entry.id)).toContain(opened.id);
    expect((await ops.cases.get(opened.id)).severity).toBe("low");
    // Ticket sync, against the fixture's in-memory Jira stand-in.
    const ticketed = await ops.cases.linkTicket(opened.id, "jira");
    expect(ticketed.tickets?.[0]?.key).toMatch(/^FX-/);
    expect(ticketed.sla).toBeDefined();
    expect((await ops.cases.sync()).systems.map((entry) => entry.system)).toEqual(["jira"]);
    expect(await ops.cases.pollSync()).toEqual({ polled: true, changes: 0 });
    expect((await ops.cases.unlinkTicket(opened.id, "jira")).tickets ?? []).toEqual([]);
    expect(await ops.cases.breaches()).toEqual([]);
    const missing = await ops.cases.get("c_0000000000000000").catch((error: unknown) => error);
    expect(missing).toBeInstanceOf(ManagementApiError);
    expect((missing as ManagementApiError).status).toBe(404);
  });

  it("works block push: nominate, approve with a second key, read the feed, unblock", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    const second = createManagementClient({ url: fixture.base, token: SECOND_ADMIN_KEY });
    const pending = await ops.blockPush.nominate("203.0.113.60", "trap");
    expect((await ops.blockPush.pending()).map((entry) => entry.address)).toContain("203.0.113.60");
    const own = await ops.blockPush.approve(pending.id).catch((error: unknown) => error);
    expect((own as ManagementApiError).status).toBe(403);
    await second.blockPush.approve(pending.id, "agreed");
    await fixture.blockPush.flush();
    expect((await ops.blockPush.entries()).map((entry) => entry.address)).toContain("203.0.113.60");
    expect(await ops.blockPush.feed()).toContain("203.0.113.60");
    expect((await ops.blockPush.status()).requireApproval).toBe(true);
    expect((await ops.blockPush.unblock("203.0.113.60")).address).toBe("203.0.113.60");
  });

  it("lists playbooks and runs, decides a gated step and cancels a run", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    const reader = createManagementClient({ url: fixture.base, token: READER_KEY });
    const scanned = fixture.store.list().find((entry) => entry.id === "a2")!;
    fixture.playbooks.observe({ ...scanned, id: "client-run" });
    await fixture.playbooks.tick();
    await fixture.playbooks.idle();
    expect((await reader.playbooks.list()).playbooks.map((playbook) => playbook.name)).toEqual(["proof-note"]);
    const run = (await reader.playbooks.runs({ status: "approval" })).find((candidate) => candidate.trigger.id === "client-run")!;
    expect((await reader.playbooks.run(run.id)).steps[0]!.status).toBe("approval");
    // Deciding needs blocks:write, which the reader key does not have.
    expect(((await reader.playbooks.approve(run.id, "note").catch((error: unknown) => error)) as ManagementApiError).status).toBe(403);
    expect((await ops.playbooks.approve(run.id, "note", "fine"))!.steps[0]!.approvals[0]!.by).toBe("ops");
    expect((await ops.playbooks.cancel(run.id, "enough"))!.status).toBe("cancelled");
    expect(((await ops.playbooks.reject(run.id, "note").catch((error: unknown) => error)) as ManagementApiError).status).toBe(409);
  });

  it("works deception kits: list, the active set, rollback, activate, a refusal, deactivate", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    expect((await ops.kits.list()).map((kit) => [kit.name, kit.active])).toEqual([["wiki", "1.1.0"]]);
    expect((await ops.kits.active()).active.map((kit) => kit.version)).toEqual(["1.1.0"]);
    expect(await ops.kits.rollback("wiki")).toEqual(["wiki@1.0.0"]);
    expect(await ops.kits.activate("wiki", "1.1.0")).toEqual(["wiki@1.1.0"]);
    const missing = await ops.kits.activate("wiki", "9.9.9").catch((error: unknown) => error);
    expect((missing as ManagementApiError).status).toBe(409);
    expect(await ops.kits.deactivate("wiki")).toEqual([]);
    await ops.kits.activate("wiki", "1.1.0");
  });

  it("works triage, suppressions, the policy flow with four-eyes approval, and honeytokens", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    const second = createManagementClient({ url: fixture.base, token: SECOND_ADMIN_KEY });
    expect((await ops.triage.update({ incident: "a1" }, { status: "acknowledged", owner: "alice" })).owner).toBe("alice");
    expect((await ops.triage.comment({ case: "ip:203.0.113.7" }, "seen")).comments).toHaveLength(1);
    expect((await ops.triage.get({ incident: "a1" })).status).toBe("acknowledged");
    expect(await ops.triage.bulk(["a2", "nope"], { status: "resolved" })).toEqual({ updated: 1, missing: 1 });
    expect((await ops.triage.list({ status: "resolved" })).map((record) => record.target)).toContain("incident:a2");
    const suppression = await ops.suppressions.create({ detector: "decoy-path", reason: "noise", expiresAt: new Date(Date.now() + 3_600_000).toISOString() });
    expect((await ops.suppressions.list()).map((entry) => entry.id)).toContain(suppression.id);
    await ops.suppressions.remove(suppression.id);

    const outcome = await ops.policy.propose({ rules: [{ id: "r1", match: { certain: true }, respondWith: "block" }], reason: "test" });
    expect(outcome.kind).toBe("proposed");
    if (outcome.kind !== "proposed") return;
    // The proposer cannot approve its own proposal: four-eyes, as a typed 4xx.
    const own = await ops.policy.approve(outcome.proposal.id).catch((error: unknown) => error);
    expect(own).toBeInstanceOf(ManagementApiError);
    expect((own as ManagementApiError).status).toBeGreaterThanOrEqual(400);
    const approved = await second.policy.approve(outcome.proposal.id, "fine");
    expect(approved.status).toBe("approved");
    const { live } = await ops.policy.versions();
    expect((await ops.policy.version(live!)).spec.rules).toHaveLength(1);
    expect((await ops.policy.diff("1")).added).toHaveLength(1);
    expect((await ops.policy.proposals()).settings.requireApproval).toBe(true);

    const planted = await ops.honeytokens.plant({ kind: "bearer", location: "ci secrets" });
    expect(Object.keys(planted.material).length).toBeGreaterThan(0);
    expect((await ops.honeytokens.get(planted.honeytoken.id)).kind).toBe("bearer");
    expect((await ops.honeytokens.list()).some((token) => token.id === planted.honeytoken.id)).toBe(true);
    expect((await ops.honeytokens.retire(planted.honeytoken.id)).status).toBe("retired");

    expect((await ops.privacy.export("203.0.113.7", { by: "ticket-1" })).subject).toBe("203.0.113.7");
  });

  it("fetches the evidence bundle as bytes, and says 404 when the server does not serve it", async () => {
    const off = await createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY }).compliance.evidence({ framework: "soc2" }).catch((error: unknown) => error);
    expect(off).toMatchObject({ status: 404, path: "/compliance/evidence" });
    // Bytes that are not UTF-8 arrive unchanged: the body is not decoded as text.
    const payload = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe, 0x00, 0x80]);
    let asked = "";
    const base = await fake((req, res) => {
      asked = req.url ?? "";
      res.writeHead(200, { "content-type": "application/gzip", "x-hackerpot-evidence-sha256": "ab".repeat(32) });
      res.end(payload);
    });
    const answer = await createManagementClient({ url: base, apiKey: ADMIN_KEY }).compliance.evidence({ framework: "iso27001", from: new Date("2026-11-01T00:00:00Z"), to: "2026-12-01T00:00:00.000Z" });
    expect(answer.bytes.equals(payload)).toBe(true);
    expect(answer.sha256).toBe("ab".repeat(32));
    expect(asked).toBe("/v1/compliance/evidence?framework=iso27001&from=2026-11-01T00%3A00%3A00.000Z&to=2026-12-01T00%3A00%3A00.000Z");
  });

  it("works legal holds: set, list, get, lift", async () => {
    const ops = createManagementClient({ url: fixture.base, token: ADMIN_KEY });
    const hold = await ops.holds.set({ reason: "matter 4", ips: ["192.0.2.44"], query: { detector: "decoy-path" } });
    expect(hold.state).toBe("active");
    expect((await ops.holds.list({ state: "active" })).map((h) => h.id)).toContain(hold.id);
    expect((await ops.holds.get(hold.id)).reason).toBe("matter 4");
    expect((await ops.holds.lift(hold.id, "closed")).state).toBe("lifted");
    const reader = createManagementClient({ url: fixture.base, token: READER_KEY });
    await expect(reader.holds.list()).rejects.toMatchObject({ status: 403 });
  });

  it("refuses with typed errors carrying the status and the server's sentence", async () => {
    const reader = createManagementClient({ url: fixture.base, apiKey: READER_KEY });
    const forbidden = await reader.oplog().catch((error: unknown) => error);
    expect(forbidden).toBeInstanceOf(ManagementApiError);
    expect(forbidden).toMatchObject({ status: 403, code: "http", method: "GET", path: "/oplog" });
    expect((forbidden as Error).message).toContain("admin scope");
    const missing = await reader.incidents.get("nope").catch((error: unknown) => error);
    expect(missing).toMatchObject({ status: 404 });
    const anonymous = createManagementClient({ url: fixture.base });
    await expect(anonymous.stats()).rejects.toMatchObject({ status: 401 });
  });

  it("pages backwards through incidents with ?until=, without skipping incidents sharing a millisecond", async () => {
    // Recorded in time order, as a store receives them: older ones first, then seven in one millisecond.
    for (let i = 4; i >= 0; i -= 1) await fixture.store.record(hit({ id: `older-${i}`, timestamp: new Date(Date.now() - 7_200_000 - i * 1000).toISOString(), detections: [{ detector: "paging-test", summary: "x", score: 1 }] }));
    const at = new Date(Date.now() - 3_600_000).toISOString();
    for (let i = 0; i < 7; i += 1) await fixture.store.record(hit({ id: `same-${i}`, timestamp: at, detections: [{ detector: "paging-test", summary: "x", score: 1 }] }));
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    const pages: string[][] = [];
    for await (const page of client.incidents.pages({ detector: "paging-test", pageSize: 3 })) pages.push(page.map((incident) => incident.id));
    const all = pages.flat();
    expect(new Set(all).size).toBe(all.length);
    expect(all.sort()).toEqual([...Array.from({ length: 7 }, (_, i) => `same-${i}`), ...Array.from({ length: 5 }, (_, i) => `older-${i}`)].sort());
    let count = 0;
    for await (const _incident of client.incidents.each({ detector: "paging-test", pageSize: 5 })) count += 1;
    expect(count).toBe(12);
  });

  it("streams the live feed as an async iterator, under /v1/stream", async () => {
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    const stream = client.stream();
    const seen: StreamMessage[] = [];
    const first = await stream.next();
    seen.push(first.value as StreamMessage);
    fixture.server.publish(hit({ id: "live-1" }));
    const second = await stream.next();
    seen.push(second.value as StreamMessage);
    stream.close();
    expect(seen[0]?.type).toBe("connected");
    expect(seen[1]).toMatchObject({ type: "incident", incident: { id: "live-1" } });
    expect((await stream.next()).done).toBe(true);
    const refused = createManagementClient({ url: fixture.base, apiKey: "wrong-key-000000000" }).stream();
    await expect(refused.next()).rejects.toMatchObject({ status: 401 });
  });

  it("sends ?tenant= only to routes that filter by tenant", async () => {
    const urls: string[] = [];
    const base = await fake((req, res) => {
      urls.push(req.url ?? "");
      res.setHeader("content-type", "application/json");
      res.end(req.url?.startsWith("/v1/incidents") ? '{"incidents":[]}' : '{"versions":[],"live":null,"backend":"memory"}');
    });
    const client = createManagementClient({ url: base, apiKey: "k", tenant: ["acme", "globex"] });
    await client.incidents.list();
    await client.policy.versions();
    expect(urls).toEqual(["/v1/incidents?tenant=acme%2Cglobex", "/v1/policy/versions"]);
  });
});

describe("the typed client's retries and deadlines", () => {
  it("retries an idempotent read after 503 and Retry-After, and gives up after its retries", async () => {
    let calls = 0;
    const base = await fake((_req, res) => {
      calls += 1;
      res.statusCode = calls < 3 ? 503 : 200;
      res.setHeader("content-type", "application/json");
      if (calls < 3) res.setHeader("retry-after", "0");
      res.end(calls < 3 ? '{"error":"busy"}' : '{"totalIncidents":0,"uniqueIps":0,"byDetector":{},"byResponse":{},"topOffenders":[]}');
    });
    const client = createManagementClient({ url: base, apiKey: "k", retries: 2, retryDelayMs: 1 });
    expect((await client.stats()).totalIncidents).toBe(0);
    expect(calls).toBe(3);
    calls = -10;
    await expect(createManagementClient({ url: base, apiKey: "k", retries: 1, retryDelayMs: 1 }).stats()).rejects.toMatchObject({ status: 503, message: expect.stringContaining("busy") });
    expect(calls).toBe(-8);
  });

  it("never retries a write", async () => {
    let calls = 0;
    const base = await fake((_req, res) => {
      calls += 1;
      res.statusCode = 503;
      res.end();
    });
    const client = createManagementClient({ url: base, apiKey: "k", retries: 5, retryDelayMs: 1 });
    await expect(client.honeytokens.plant({ kind: "aws" })).rejects.toMatchObject({ status: 503 });
    expect(calls).toBe(1);
  });

  it("times out a stalled request, honours a deadline across retries, and aborts on a signal", async () => {
    const base = await fake(() => {
      /* never answers */
    });
    const client = createManagementClient({ url: base, apiKey: "k", timeoutMs: 50, retries: 0 });
    await expect(client.stats()).rejects.toMatchObject({ status: 0, code: "timeout" });
    const started = Date.now();
    await expect(createManagementClient({ url: base, apiKey: "k", timeoutMs: 1000, retries: 5, retryDelayMs: 1 }).stats({ deadline: Date.now() + 120 })).rejects.toMatchObject({ code: "timeout" });
    expect(Date.now() - started).toBeLessThan(1000);
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 30);
    await expect(createManagementClient({ url: base, apiKey: "k", timeoutMs: 5000 }).stats({ signal: controller.signal })).rejects.toMatchObject({ code: "aborted" });
  });

  it("refuses an answer over its size ceiling rather than buffering it", async () => {
    const base = await fake((_req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(`{"incidents":[${'"x",'.repeat(2000)}"x"]}`);
    });
    await expect(createManagementClient({ url: base, apiKey: "k", maxResponseBytes: 1024 }).incidents.list()).rejects.toMatchObject({ code: "too-large" });
  });

  it("refuses options it cannot honour rather than clamping them", () => {
    expect(() => createManagementClient({ url: "http://x", apiKey: "a", token: "b" })).toThrow(/not both/);
    expect(() => createManagementClient({ url: "ftp://x" })).toThrow(/http/);
    expect(() => createManagementClient({ url: "http://user:pass@x" })).toThrow(/credentials/);
    expect(() => createManagementClient({ url: "http://x", timeoutMs: 0 })).toThrow(/timeoutMs/);
    expect(() => createManagementClient({ url: "http://x", retries: 9 })).toThrow(/retries/);
    expect(() => createManagementClient({ url: "http://x", apiKey: "a\nb" })).toThrow(/line break/);
  });
});
