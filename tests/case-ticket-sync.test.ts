import { createHash, createHmac } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { parseConfigText as parseToml } from "../src/config/index.js";
import { ManagementServer, type ManagementKey } from "../src/management/index.js";
import type { OperatorAction } from "../src/oplog.js";
import { MemoryStore } from "../src/stores/index.js";
import { CaseService } from "../src/triage/case-service.js";
import { cleanCase } from "../src/triage/cases.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { JiraTicketConnector, jiraQsh, jiraTime } from "../src/triage/ticket-jira.js";
import { ServiceNowTicketConnector } from "../src/triage/ticket-servicenow.js";
import { CaseTicketSync, redisWebhookNonces, type TicketConnector, type WebhookNonceRedisClient, type WebhookNonceStore } from "../src/triage/ticket-sync.js";

const parseConfigText = (text: string) => parseToml(text, "t.toml");

/**
 * Two-way ticket sync against local stand-ins for Jira and ServiceNow: the link stored on the
 * case, each direction's request shapes, webhook verification (HMAC, Connect JWT, secret header),
 * replay and time-window refusal, echo-loop prevention, polling on the leader only, and the
 * last-writer-wins conflict rule.
 */

interface Received {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function service(answer: (req: Received) => { status?: number; body?: unknown }): Promise<{ url: string; received: Received[] }> {
  const received: Received[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const entry = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      received.push(entry);
      const reply = answer(entry);
      res.writeHead(reply.status ?? 200, { "content-type": "application/json" });
      res.end(reply.body === undefined ? "" : JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, received };
}

const SECRET = "a-webhook-secret-long-enough";

/** A Jira that answers like Cloud's REST v3 for one project. */
function fakeJira(state: { status: string; transitions?: Array<{ id: string; name: string; to: { name: string } }> }) {
  return service((req) => {
    if (req.method === "POST" && req.url === "/rest/api/3/issue") return { status: 201, body: { id: "10001", key: "SOC-7" } };
    if (req.method === "GET" && req.url.endsWith("/transitions"))
      return {
        body: {
          transitions: state.transitions ?? [
            { id: "11", name: "To Do", to: { name: "To Do" } },
            { id: "21", name: "Start work", to: { name: "In Progress" } },
            { id: "31", name: "Done", to: { name: "Done" } },
          ],
        },
      };
    if (req.method === "POST" && req.url.endsWith("/transitions")) return { status: 204 };
    if (req.method === "PUT" && req.url.endsWith("/assignee")) return { status: 204 };
    if (req.method === "POST" && req.url.endsWith("/comment")) return { status: 201, body: { id: `c${Math.floor(Math.random() * 1e6)}` } };
    if (req.method === "GET" && req.url.startsWith("/rest/api/3/issue/SOC-9")) return { body: { key: "SOC-9", fields: { comment: { comments: [{ id: "500" }] } } } };
    return { status: 404, body: {} };
  });
}

function jiraConnector(url: string, extra: Partial<ConstructorParameters<typeof JiraTicketConnector>[0]> = {}): JiraTicketConnector {
  return new JiraTicketConnector({
    baseUrl: url,
    email: "bot@example.com",
    apiToken: "tok",
    project: "SOC",
    inbound: { "To Do": "new", "In Progress": "acknowledged", Done: "resolved" },
    outbound: { acknowledged: "Start work", resolved: "Done" },
    users: { alice: "acc-alice", bob: "acc-bob" },
    webhookAuth: "hmac",
    webhookSecret: SECRET,
    ...extra,
  });
}

function setup(connectors: (cases: CaseService) => TicketConnector[], options: { leader?: () => boolean; openAt?: "high"; sharedNonces?: WebhookNonceStore } = {}) {
  const store = new MemoryTriageStore();
  const actions: OperatorAction[] = [];
  let sync: CaseTicketSync | undefined;
  const cases = new CaseService({ store, operatorLog: { record: (action) => void actions.push(action) }, onChange: () => (record, change) => sync?.caseChanged(record, change) });
  sync = new CaseTicketSync({
    cases,
    connectors: connectors(cases),
    operatorLog: { record: (action) => void actions.push(action) },
    backoffMs: 1,
    ...(options.leader ? { isLeader: options.leader } : {}),
    ...(options.openAt ? { openAt: { jira: options.openAt } } : {}),
    ...(options.sharedNonces ? { sharedNonces: options.sharedNonces } : {}),
  });
  cleanups.push(() => sync?.close());
  return { cases, sync, actions, store };
}

/**
 * The one command shared nonces use, over a Map with `PX` expiry, as the cluster tests' fake
 * Redis keeps it; `down` makes it reject like a Redis that went away, `hang` never answer.
 */
class NonceRedis implements WebhookNonceRedisClient {
  readonly keys = new Map<string, number>();
  down = false;
  hang = false;
  async set(key: string, _value: string, _px: "PX", ms: number, _nx: "NX"): Promise<"OK" | null> {
    if (this.hang) return new Promise<never>(() => undefined);
    if (this.down) throw new Error("connect ECONNREFUSED");
    const until = this.keys.get(key);
    if (until !== undefined && until > Date.now()) return null;
    this.keys.set(key, Date.now() + ms);
    return "OK";
  }
}

function jiraWebhook(body: unknown, secret = SECRET, headers: Record<string, string> = {}) {
  const raw = JSON.stringify(body);
  return { headers: { "x-hub-signature": `sha256=${createHmac("sha256", secret).update(raw).digest("hex")}`, ...headers }, rawBody: raw, rawPath: "/cases/sync/jira", query: new URLSearchParams(), nowMs: Date.now() };
}

describe("ticket sync with Jira", () => {
  it("opens an issue for a case, stores the link, and pushes status, assignee and comments", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync, actions } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "Scanner on the VPN", severity: "high" }, "alice");
    const linked = await sync.link(record.id, "jira", undefined, "alice");
    expect(linked.tickets).toEqual([expect.objectContaining({ system: "jira", id: "SOC-7", key: "SOC-7", url: `${jira.url}/browse/SOC-7`, linkedBy: "alice" })]);
    expect(linked.timeline.at(-1)).toMatchObject({ type: "ticket", detail: "opened jira SOC-7" });
    expect(actions.some((a) => a.action === "case.ticket-link")).toBe(true);
    const create = JSON.parse(jira.received[0]!.body);
    expect(create.fields.labels).toEqual(["hackerpot", `hackerpot-case-${record.id}`]);
    expect(create.fields.summary).toBe("[HackerPot] Scanner on the VPN");

    await cases.update(record.id, { status: "acknowledged", owner: "bob" }, "alice");
    await cases.comment(record.id, "Looked at the source; it is a known contractor.", "alice");
    await sync.idle();
    const transition = jira.received.find((r) => r.method === "POST" && r.url.endsWith("/transitions"));
    expect(JSON.parse(transition!.body)).toEqual({ transition: { id: "21" } });
    const assignee = jira.received.find((r) => r.method === "PUT");
    expect(JSON.parse(assignee!.body)).toEqual({ accountId: "acc-bob" });
    const comment = jira.received.find((r) => r.url.endsWith("/comment"));
    const text = JSON.stringify(JSON.parse(comment!.body).body);
    expect(text).toContain("known contractor");
    expect(text).toContain(`hackerpot-origin:${record.id}/`);
    const stored = await cases.get(record.id);
    expect(stored.tickets?.[0]?.pushed).toContain(stored.comments[0]!.id);
    expect(sync.state().systems[0]!.ok.outbound).toBeGreaterThan(0);
  });

  it("links an existing issue without importing the comments already on it", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    const linked = await sync.link(record.id, "jira", "SOC-9", "alice");
    expect(linked.tickets?.[0]).toMatchObject({ id: "SOC-9", seen: ["500"] });
    await expect(sync.link(record.id, "jira", "SOC-9", "alice")).rejects.toThrow(/already has a jira ticket/);
    const unlinked = await sync.unlink(record.id, "jira", "alice");
    expect(unlinked.tickets).toBeUndefined();
  });

  it("applies a verified webhook: status, mapped assignee and a comment, attributed to the Jira user", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync, actions } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "jira", "SOC-9", "alice");
    const updated = new Date(Date.now() + 1000).toISOString().replace("Z", "+0000");
    const answer = await sync.webhook(
      "jira",
      jiraWebhook({
        timestamp: Date.now(),
        webhookEvent: "jira:issue_updated",
        user: { displayName: "Jane Analyst" },
        issue: { key: "SOC-9", fields: { status: { name: "In Progress" }, assignee: { accountId: "acc-alice" }, updated, labels: [] } },
      }),
    );
    expect(answer).toMatchObject({ status: 200, body: { case: record.id, applied: ["status", "owner"] } });
    const stored = await cases.get(record.id);
    expect(stored.status).toBe("acknowledged");
    expect(stored.owner).toBe("alice");
    expect(stored.timeline.some((e) => e.by === "jira:Jane Analyst" && e.type === "status")).toBe(true);
    expect(actions.find((a) => a.action === "cases.sync")).toMatchObject({ actor: "jira:Jane Analyst", target: record.id });
    // Applied changes are never pushed back.
    await sync.idle();
    expect(jira.received.filter((r) => r.url.endsWith("/transitions") && r.method === "POST")).toHaveLength(0);

    const commented = await sync.webhook(
      "jira",
      jiraWebhook({ timestamp: Date.now(), webhookEvent: "comment_created", user: { displayName: "Jane Analyst" }, issue: { key: "SOC-9", fields: {} }, comment: { id: "601", body: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Blocked at the edge." }] }] }, author: { displayName: "Jane Analyst" }, created: updated, updated } }),
    );
    expect(commented.body).toMatchObject({ comments: 1 });
    const withComment = await cases.get(record.id);
    expect(withComment.comments.at(-1)).toMatchObject({ author: "jira:Jane Analyst", text: "Blocked at the edge." });
    await sync.idle();
    expect(jira.received.filter((r) => r.url.endsWith("/comment"))).toHaveLength(0);
  });

  it("skips its own comments coming back, so nothing echoes", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "jira", "SOC-9", "alice");
    const answer = await sync.webhook("jira", jiraWebhook({ timestamp: Date.now(), issue: { key: "SOC-9", fields: {} }, comment: { id: "602", body: `Note — alice in HackerPot (hackerpot-origin:${record.id}/x)`, created: new Date().toISOString(), updated: new Date().toISOString() } }));
    expect(answer.body).toMatchObject({ comments: 0 });
    expect((await cases.get(record.id)).comments).toHaveLength(0);
  });

  it("refuses a bad signature, a stale delivery and a replay, and counts each", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { sync } = setup(() => [jiraConnector(jira.url)]);
    const body = { timestamp: Date.now(), issue: { key: "SOC-1", fields: { updated: new Date().toISOString() } } };
    expect((await sync.webhook("jira", jiraWebhook(body, "the-wrong-secret-entirely"))).status).toBe(401);
    expect((await sync.webhook("jira", jiraWebhook({ ...body, timestamp: Date.now() - 3_600_000 }))).status).toBe(401);
    const once = jiraWebhook(body, SECRET, { "x-atlassian-webhook-identifier": "d-1" });
    expect((await sync.webhook("jira", once)).status).toBe(200);
    expect((await sync.webhook("jira", once)).status).toBe(409);
    expect(sync.state().systems[0]!.refused).toEqual({ signature: 1, stale: 1, replay: 1 });
    expect(sync.metricsText()).toContain('hackerpot_case_sync_webhooks_refused_total{system="jira",reason="replay"} 1');
  });

  it("with [cluster], takes a delivery once across replicas through Redis, and refuses with 503 while Redis is away", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const redis = new NonceRedis();
    // Two replicas, each with its own process memory, sharing one Redis.
    const first = setup(() => [jiraConnector(jira.url)], { sharedNonces: redisWebhookNonces(redis, "hackerpot:") }).sync;
    const second = setup(() => [jiraConnector(jira.url)], { sharedNonces: redisWebhookNonces(redis, "hackerpot:") }).sync;
    const body = { timestamp: Date.now(), issue: { key: "SOC-1", fields: { updated: new Date().toISOString() } } };
    const once = jiraWebhook(body, SECRET, { "x-atlassian-webhook-identifier": "d-2" });
    expect((await first.webhook("jira", once)).status).toBe(200);
    expect((await second.webhook("jira", once)).status).toBe(409);
    expect(second.state().systems[0]!.refused).toEqual({ replay: 1 });
    // One key, hashed, with the window's expiry on it.
    expect([...redis.keys.keys()]).toEqual([expect.stringMatching(/^hackerpot:case-sync:nonce:[0-9a-f]{64}$/)]);
    expect([...redis.keys.values()][0]! - Date.now()).toBeGreaterThan(590_000);

    // Redis away: refused, retryable, counted; the retry is taken once Redis is back.
    redis.down = true;
    const retried = jiraWebhook(body, SECRET, { "x-atlassian-webhook-identifier": "d-3" });
    const refused = await first.webhook("jira", retried);
    expect(refused).toMatchObject({ status: 503, headers: { "retry-after": "30" } });
    expect(first.state().systems[0]!.refused).toEqual({ unavailable: 1 });
    expect(first.metricsText()).toContain('hackerpot_case_sync_webhooks_refused_total{system="jira",reason="unavailable"} 1');
    redis.down = false;
    expect((await first.webhook("jira", retried)).status).toBe(200);
    expect((await second.webhook("jira", retried)).status).toBe(409);
  });

  it("with [cluster], counts a Redis that does not answer as unreachable", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const redis = new NonceRedis();
    redis.hang = true;
    const { sync } = setup(() => [jiraConnector(jira.url)], { sharedNonces: redisWebhookNonces(redis, "hackerpot:") });
    const answer = await sync.webhook("jira", jiraWebhook({ timestamp: Date.now(), issue: { key: "SOC-1", fields: {} } }, SECRET, { "x-atlassian-webhook-identifier": "d-4" }));
    expect(answer.status).toBe(503);
  });

  it("verifies a Connect app's JWT with its query-string hash", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { sync } = setup(() => [jiraConnector(jira.url, { webhookAuth: "jwt" })]);
    const now = Math.floor(Date.now() / 1000);
    const sign = (claims: Record<string, unknown>, secret = SECRET): string => {
      const head = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
      const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
      return `${head}.${payload}.${createHmac("sha256", secret).update(`${head}.${payload}`).digest("base64url")}`;
    };
    const raw = JSON.stringify({ issue: { key: "SOC-1", fields: { updated: new Date().toISOString() } } });
    const qsh = jiraQsh("POST", "/v1/cases/sync/jira", new URLSearchParams());
    const request = (token: string) => ({ headers: { authorization: `JWT ${token}` }, rawBody: raw, rawPath: "/v1/cases/sync/jira", query: new URLSearchParams(), nowMs: Date.now() });
    expect((await sync.webhook("jira", request(sign({ iss: "app", iat: now, exp: now + 180, qsh, jti: "j1" })))).status).toBe(200);
    expect((await sync.webhook("jira", request(sign({ iss: "app", iat: now, exp: now + 180, qsh: "0".repeat(64), jti: "j2" })))).status).toBe(401);
    expect((await sync.webhook("jira", request(sign({ iss: "app", iat: now, exp: now + 180, qsh, jti: "j3" }, "another-secret-value")))).status).toBe(401);
    const none = `${Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url")}.${Buffer.from(JSON.stringify({ iat: now, qsh })).toString("base64url")}.`;
    expect((await sync.webhook("jira", request(none))).status).toBe(401);
    expect(createHash("sha256").update("POST&/v1/cases/sync/jira&").digest("hex")).toBe(qsh);
  });

  it("keeps a newer local change over an older ticket change, records the conflict and pushes ours back", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync, actions } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "jira", "SOC-9", "alice");
    const before = new Date(Date.now() - 60_000).toISOString();
    await cases.update(record.id, { status: "resolved" }, "alice");
    await sync.idle();
    const pushesBefore = jira.received.filter((r) => r.method === "POST" && r.url.endsWith("/transitions")).length;
    const answer = await sync.webhook("jira", jiraWebhook({ timestamp: Date.now(), user: { displayName: "Jane" }, issue: { key: "SOC-9", fields: { status: { name: "In Progress" }, updated: before } } }));
    expect(answer.body).toMatchObject({ applied: [], conflicts: ["status"] });
    const stored = await cases.get(record.id);
    expect(stored.status).toBe("resolved");
    expect(stored.timeline.at(-1)).toMatchObject({ type: "conflict", by: "system" });
    expect(actions.some((a) => a.action === "cases.sync-conflict")).toBe(true);
    await sync.idle();
    expect(jira.received.filter((r) => r.method === "POST" && r.url.endsWith("/transitions")).length).toBe(pushesBefore + 1);
    expect(sync.metricsText()).toContain('hackerpot_case_sync_conflicts_total{system="jira"} 1');

    // A newer ticket change wins.
    const later = new Date(Date.now() + 5000).toISOString();
    const won = await sync.webhook("jira", jiraWebhook({ timestamp: Date.now(), user: { displayName: "Jane" }, issue: { key: "SOC-9", fields: { status: { name: "In Progress" }, updated: later } } }));
    expect(won.body).toMatchObject({ applied: ["status"] });
    expect((await cases.get(record.id)).status).toBe("acknowledged");
  });

  it("opens a ticket by itself once a case reaches open_at", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync } = setup(() => [jiraConnector(jira.url)], { openAt: "high" });
    const low = await cases.create({ title: "low", severity: "low" }, "alice");
    const high = await cases.create({ title: "high", severity: "high" }, "alice");
    await sync.idle();
    expect((await cases.get(low.id)).tickets).toBeUndefined();
    expect((await cases.get(high.id)).tickets?.[0]).toMatchObject({ system: "jira", key: "SOC-7", linkedBy: "system" });
  });

  it("polls on the leader only, asking for a relative window, and applies what changed", async () => {
    let issues: unknown[] = [];
    const jira = await service((req) => (req.url === "/rest/api/3/search/jql" ? { body: { issues } } : req.url.includes("SOC-9") ? { body: { key: "SOC-9", fields: { comment: { comments: [] } } } } : { status: 404 }));
    let leader = false;
    const { cases, sync } = setup(() => [jiraConnector(jira.url)], { leader: () => leader });
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "jira", "SOC-9", "alice");
    expect(await sync.poll()).toEqual({ polled: false, changes: 0 });
    expect(jira.received.filter((r) => r.url.includes("search"))).toHaveLength(0);
    leader = true;
    issues = [{ key: "SOC-9", fields: { status: { name: "Done" }, updated: new Date(Date.now() + 1000).toISOString(), comment: { comments: [{ id: "700", body: "fixed upstream", author: { displayName: "Ops" }, created: new Date().toISOString() }] } } }];
    expect(await sync.poll()).toEqual({ polled: true, changes: 1 });
    const search = JSON.parse(jira.received.find((r) => r.url.includes("search"))!.body);
    expect(search.jql).toMatch(/^key in \(SOC-9\) AND updated >= "-\d+m"/);
    const stored = await cases.get(record.id);
    expect(stored.status).toBe("resolved");
    expect(stored.comments.at(-1)).toMatchObject({ author: "jira:Ops", text: "fixed upstream" });
    // The same answer again changes nothing: the comment is seen and the update time is not newer.
    expect(await sync.poll()).toEqual({ polled: true, changes: 0 });
  });

  it("counts statuses and users no mapping covers and leaves them alone", async () => {
    const jira = await fakeJira({ status: "To Do", transitions: [] });
    const { cases, sync } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "jira", "SOC-9", "alice");
    await sync.webhook("jira", jiraWebhook({ timestamp: Date.now(), issue: { key: "SOC-9", fields: { status: { name: "Triage" }, assignee: { accountId: "stranger" }, updated: new Date(Date.now() + 1000).toISOString() } } }));
    expect((await cases.get(record.id)).status).toBe("new");
    await cases.update(record.id, { status: "acknowledged", owner: "carol" }, "alice");
    await sync.idle();
    expect(sync.state().systems[0]!.unmapped).toEqual({ status: 2, owner: 2 });
  });

  it("reads Jira's offset times", () => {
    expect(jiraTime("2026-05-01T12:00:00.000+0200")).toBe("2026-05-01T10:00:00.000Z");
    expect(jiraTime("nonsense")).toBeUndefined();
  });
});

describe("ticket sync with ServiceNow", () => {
  const SYS = "0123456789abcdef0123456789abcdef";

  async function fakeServiceNow(journal: unknown[] = [], records: unknown[] = []) {
    return service((req) => {
      if (req.method === "POST" && req.url === "/api/now/table/incident") return { status: 201, body: { result: { sys_id: SYS, number: "INC0010042" } } };
      if (req.method === "PATCH") return { body: { result: {} } };
      if (req.url.startsWith("/api/now/table/sys_journal_field")) return { body: { result: journal } };
      if (req.method === "GET" && req.url.startsWith("/api/now/table/incident?")) return { body: { result: records.length > 0 ? records : [{ sys_id: SYS, number: "INC0010042" }] } };
      return { status: 404, body: {} };
    });
  }

  function connector(url: string): ServiceNowTicketConnector {
    return new ServiceNowTicketConnector({
      instance: url,
      username: "svc",
      password: "pw",
      inbound: { "1": "new", "2": "acknowledged", "6": "resolved", "8": "false_positive" },
      outbound: { new: "1", acknowledged: "2", resolved: "6", false_positive: "8" },
      users: { alice: "user-alice-sysid" },
      webhookSecret: SECRET,
    });
  }

  it("opens an incident with the case's correlation id, and resolves it with a close code", async () => {
    const sn = await fakeServiceNow();
    const { cases, sync } = setup(() => [connector(sn.url)]);
    const record = await cases.create({ title: "Credential stuffing", severity: "critical" }, "alice");
    await sync.link(record.id, "servicenow", undefined, "alice");
    const create = JSON.parse(sn.received[0]!.body);
    expect(create).toMatchObject({ correlation_id: `hackerpot-case-${record.id}`, urgency: "1", impact: "1", short_description: "[HackerPot] Credential stuffing" });
    expect((await cases.get(record.id)).tickets?.[0]).toMatchObject({ id: SYS, key: "INC0010042" });
    await cases.update(record.id, { status: "resolved" }, "alice");
    await cases.comment(record.id, "line one\nline two", "alice");
    await sync.idle();
    const patches = sn.received.filter((r) => r.method === "PATCH").map((r) => JSON.parse(r.body));
    expect(patches).toContainEqual(expect.objectContaining({ state: "6", close_code: "Resolved by caller" }));
    const note = patches.find((p) => p.work_notes !== undefined);
    expect(note.work_notes.split("\n").slice(0, 2)).toEqual(["line one", "line two"]);
    expect(note.work_notes).toContain("hackerpot-origin:");
  });

  it("verifies the secret header or the HMAC, and applies the documented payload", async () => {
    const sn = await fakeServiceNow();
    const { cases, sync } = setup(() => [connector(sn.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "servicenow", "INC0010042", "alice");
    const ts = String(Math.floor(Date.now() / 1000));
    const payload = JSON.stringify({ sys_id: SYS, number: "INC0010042", state: "2", assigned_to: "user-alice-sysid", sys_updated_on: new Date(Date.now() + 1000).toISOString().slice(0, 19).replace("T", " "), sys_updated_by: "jdoe", comment: { sys_id: "j1", value: "Taking it", sys_created_by: "jdoe" } });
    const call = (headers: Record<string, string>) => sync.webhook("servicenow", { headers, rawBody: payload, rawPath: "/cases/sync/servicenow", query: new URLSearchParams(), nowMs: Date.now() });
    expect((await call({ "x-hackerpot-secret": "not-the-secret-at-all", "x-hackerpot-timestamp": ts })).status).toBe(401);
    expect((await call({ "x-hackerpot-secret": SECRET })).status).toBe(401);
    const ok = await call({ "x-hackerpot-secret": SECRET, "x-hackerpot-timestamp": ts, "x-hackerpot-nonce": "n1" });
    expect(ok).toMatchObject({ status: 200, body: { applied: ["status", "owner"], comments: 1 } });
    const stored = await cases.get(record.id);
    expect(stored).toMatchObject({ status: "acknowledged", owner: "alice" });
    expect(stored.comments[0]).toMatchObject({ author: "servicenow:jdoe", text: "Taking it" });
    const signature = createHmac("sha256", SECRET).update(`${ts}.${payload}`).digest("hex");
    expect((await call({ "x-hackerpot-signature": `sha256=${signature}`, "x-hackerpot-timestamp": ts, "x-hackerpot-nonce": "n2" })).status).toBe(200);
    expect((await call({ "x-hackerpot-signature": `sha256=${"0".repeat(64)}`, "x-hackerpot-timestamp": ts, "x-hackerpot-nonce": "n3" })).status).toBe(401);
  });

  it("polls with an instance-side time window and reads work notes from the journal", async () => {
    const changed = { sys_id: SYS, number: "INC0010042", state: "8", assigned_to: "", sys_updated_on: new Date(Date.now() + 2000).toISOString().slice(0, 19).replace("T", " "), sys_updated_by: "jdoe" };
    const journal: unknown[] = [{ sys_id: "j0", element_id: SYS, value: "already there", sys_created_on: "2026-01-01 00:00:00", sys_created_by: "jdoe" }];
    const sn = await fakeServiceNow(journal, [changed]);
    const { cases, sync } = setup(() => [connector(sn.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    await sync.link(record.id, "servicenow", SYS, "alice");
    journal.push({ sys_id: "j9", element_id: SYS, value: "benign scanner", sys_created_on: "2026-01-01 00:01:00", sys_created_by: "jdoe" });
    expect(await sync.poll()).toMatchObject({ polled: true, changes: 1 });
    const query = sn.received.filter((r) => r.url.startsWith("/api/now/table/incident?")).at(-1)!.url;
    expect(decodeURIComponent(query)).toContain(`sys_idIN${SYS}^sys_updated_on>=javascript:gs.minutesAgoStart(`);
    const stored = await cases.get(record.id);
    expect(stored.status).toBe("false_positive");
    expect(stored.comments.map((c) => c.text)).toEqual(["benign scanner"]);
  });
});

describe("ticket sync routes and config", () => {
  const KEYS: ManagementKey[] = [
    { name: "ops", key: "ops-key-ops-key", scopes: ["tickets:sync"] },
    { name: "reader", key: "reader-key-reader", scopes: ["incidents:read"] },
  ];

  it("serves the webhook without a key, verified by its secret, and the rest at tickets:sync", async () => {
    const jira = await fakeJira({ status: "To Do" });
    const { cases, sync } = setup(() => [jiraConnector(jira.url)]);
    const record = await cases.create({ title: "x" }, "alice");
    const server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, cases, caseSync: sync });
    await server.listen();
    cleanups.push(() => server.close());
    const port = (server.address() as { port: number }).port;
    const call = async (method: string, path: string, key?: string, body?: string, headers: Record<string, string> = {}) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...headers }, ...(body !== undefined ? { body } : {}) });
      return { status: res.status, body: (await res.json()) as Record<string, any> };
    };
    expect((await call("GET", "/cases/sync", "reader-key-reader")).status).toBe(403);
    expect((await call("GET", "/cases/sync", "ops-key-ops-key")).body).toMatchObject({ systems: [{ system: "jira", openAt: "off" }] });
    const linked = await call("POST", `/v1/cases/${record.id}/tickets`, "ops-key-ops-key", JSON.stringify({ system: "jira", id: "SOC-9" }));
    expect(linked).toMatchObject({ status: 200, body: { case: { tickets: [{ key: "SOC-9" }] } } });
    const raw = JSON.stringify({ timestamp: Date.now(), user: { displayName: "Jane" }, issue: { key: "SOC-9", fields: { status: { name: "Done" }, updated: new Date(Date.now() + 1000).toISOString() } } });
    const signed = { "x-hub-signature": `sha256=${createHmac("sha256", SECRET).update(raw).digest("hex")}`, "content-type": "application/json" };
    expect((await call("POST", "/v1/cases/sync/jira", undefined, raw, signed)).body).toMatchObject({ applied: ["status"] });
    expect((await call("POST", "/cases/sync/jira", undefined, raw, { "x-hub-signature": "sha256=00" })).status).toBe(401);
    expect((await call("POST", "/cases/sync/servicenow", undefined, raw)).status).toBe(404);
    expect((await call("DELETE", `/cases/${record.id}/tickets/jira`, "ops-key-ops-key")).body.case.tickets).toBeUndefined();
    const metrics = await fetch(`http://127.0.0.1:${port}/metrics`, { headers: { authorization: "Bearer ops-key-ops-key" } });
    expect(metrics.status).toBe(403);
  });

  it("keeps the link through a store round trip", async () => {
    const record = cleanCase({
      id: "c_0123456789abcdef",
      title: "t",
      severity: "low",
      status: "new",
      createdAt: "2026-01-01T00:00:00.000Z",
      createdBy: "a",
      updatedAt: "2026-01-01T00:00:00.000Z",
      updatedBy: "a",
      tickets: [
        { system: "jira", id: "SOC-1", key: "SOC-1", linkedAt: "2026-01-01T00:00:00.000Z", linkedBy: "a", seen: ["1"], pushed: [], url: "javascript:alert(1)" },
        { system: "jira", id: "SOC-2", key: "SOC-2", linkedAt: "2026-01-01T00:00:00.000Z", linkedBy: "a" },
        { system: "pagerduty", id: "x", key: "x", linkedAt: "2026-01-01T00:00:00.000Z", linkedBy: "a" },
      ],
    });
    expect(record?.tickets).toEqual([{ system: "jira", id: "SOC-1", key: "SOC-1", linkedAt: "2026-01-01T00:00:00.000Z", linkedBy: "a", seen: ["1"], pushed: [] }]);
  });

  it("reads [cases.sync] and refuses what would not work", () => {
    const base = '[triage]\nenabled = true\n[cases]\nenabled = true\n';
    const config = parseConfigText(
      `${base}[cases.sync]\nenabled = true\npoll_seconds = 60\n[cases.sync.jira]\nenabled = true\nbase_url = "https://acme.atlassian.net"\nemail = "a@b.c"\napi_token = "t"\nproject = "SOC"\nopen_at = "high"\n[cases.sync.jira.users]\nalice = "acc-1"\n[cases.sync.jira.inbound]\n"Triage" = "acknowledged"\n`,
    );
    expect(config.cases.sync).toMatchObject({ enabled: true, pollSeconds: 60, jira: { enabled: true, openAt: "high", users: { alice: "acc-1" }, inbound: { Triage: "acknowledged" } } });
    expect(config.cases.sync.servicenow.outbound).toEqual({ new: "1", acknowledged: "2", resolved: "6", false_positive: "8" });
    expect(() => parseConfigText(`${base}[cases.sync]\nenabled = true\n`)).toThrow(/neither/);
    expect(() => parseConfigText(`${base}[cases.sync.jira.inbound]\n"Done" = "closed"\n`)).toThrow(/must be a case status/);
    expect(() => parseConfigText(`${base}[cases.sync.servicenow.outbound]\nresolved = "six"\n`)).toThrow(/state code/);
    expect(() => parseConfigText(`${base}[cases.sync.jira.users]\na = "x"\nb = "x"\n`)).toThrow(/two owners/);
    expect(() => parseConfigText(`${base}[cases.sync]\nenabled = true\n[cases.sync.jira]\nenabled = true\nbase_url = "https://a.atlassian.net"\npat = "p"\nproject = "SOC"\n`)).toThrow(/webhook_secret/);
    expect(() => parseConfigText(`${base}[cases.sync]\nnope = 1\n`)).toThrow(/unknown key/);
    expect(() => parseConfigText("[cases.sync]\nenabled = true\n[cases.sync.jira]\nenabled = true\nbase_url = \"https://a.atlassian.net\"\npat = \"p\"\nproject = \"SOC\"\nwebhook_secret = \"0123456789abcdef0\"\n")).toThrow(/\[cases\] enabled/);
  });
});
