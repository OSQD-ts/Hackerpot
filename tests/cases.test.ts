import { mkdtempSync, readFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { casesCommand, formatRemaining } from "../src/cases-cli.js";
import { createCaseService, createTriageService, parseConfigText } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { caseFromHash, countdownText, countdownTone, parseMemberList, remainingNow, sortCases } from "../src/dashboard/client/cases-logic.js";
import { availableTabs } from "../src/dashboard/client/query.js";
import type { CaseListingView } from "../src/dashboard/client/types.js";
import { startDashboard, type DashboardServer } from "../src/dashboard/index.js";
import { ManualClock } from "../src/internal/clock.js";
import { DEFAULT_ROUTE_SCOPES, ManagementServer, RouteScopes, type ManagementKey } from "../src/management/index.js";
import type { OperatorAction } from "../src/oplog.js";
import { MemoryStore } from "../src/stores/index.js";
import { CaseService, withCaseRules, type CaseRule } from "../src/triage/case-service.js";
import { cleanCase, type CaseFile } from "../src/triage/cases.js";
import { breachKey, pagingEscalation, WebhookEscalation, type CaseBreachNotice, type CaseEscalationTarget } from "../src/triage/escalation.js";
import { FileTriageStore } from "../src/triage/file.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { RedisTriageStore, type TriageRedisClient } from "../src/triage/redis.js";
import { TriageService } from "../src/triage/service.js";
import type { TriageStore } from "../src/triage/types.js";
import { hit } from "./helpers.js";

/**
 * Case management: explicit cases over the triage store, merge and split, response-time targets
 * and their escalation, assignment rules, the three backends, the routes on both surfaces, the
 * configuration, the CLI and the Cases screen's logic.
 */

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

class FakeRedis implements TriageRedisClient {
  readonly hashes = new Map<string, Map<string, string>>();
  private hash(key: string): Map<string, string> {
    let hash = this.hashes.get(key);
    if (!hash) this.hashes.set(key, (hash = new Map()));
    return hash;
  }
  async hget(key: string, field: string) {
    return this.hash(key).get(field) ?? null;
  }
  async hset(key: string, field: string, value: string) {
    this.hash(key).set(field, value);
    return 1;
  }
  async hdel(key: string, ...fields: string[]) {
    let n = 0;
    for (const field of fields) if (this.hash(key).delete(field)) n += 1;
    return n;
  }
  async hvals(key: string) {
    return [...this.hash(key).values()];
  }
  async hlen(key: string) {
    return this.hash(key).size;
  }
}

const tempDir = (): string => mkdtempSync(join(tmpdir(), "hp-cases-"));

/** A target that remembers what it was told. */
function recorder(id = "test"): CaseEscalationTarget & { told: CaseBreachNotice[] } {
  const told: CaseBreachNotice[] = [];
  return { id, told, escalate: (notice) => void told.push(notice) };
}

function service(options: Partial<ConstructorParameters<typeof CaseService>[0]> = {}): { cases: CaseService; store: TriageStore; log: OperatorAction[]; clock: ManualClock } {
  const store = options.store ?? new MemoryTriageStore();
  const log: OperatorAction[] = [];
  const clock = new ManualClock(Date.parse("2026-12-01T10:00:00Z"));
  const cases = new CaseService({ store, clock, operatorLog: { record: (a) => void log.push(a) }, ...options });
  return { cases, store, log, clock };
}

describe("explicit cases: create, change, comment", () => {
  it("opens a case with members, records a timeline, and logs every change under the actor", async () => {
    const { cases, log } = service();
    const opened = await cases.create({ title: "One scanner, three addresses", severity: "high", tags: ["scanner"] }, "ana", { incidents: [{ id: "inc-1", at: "2026-11-30T09:00:00Z" }], cases: ["ip:203.0.113.7"] });
    expect(opened.id).toMatch(/^c_[0-9a-f]{16}$/);
    expect(opened).toMatchObject({ status: "new", severity: "high", incidents: ["inc-1"], cases: ["ip:203.0.113.7"], firstActivity: "2026-11-30T09:00:00.000Z" });
    expect(opened.timeline.map((e) => e.type)).toEqual(["created", "added"]);
    const changed = await cases.update(opened.id, { status: "acknowledged", owner: "ana", group: "soc-l1" }, "ana");
    expect(changed.acknowledgedAt).toBeDefined();
    expect(changed.timeline.map((e) => e.type)).toEqual(["created", "added", "status", "assigned", "assigned"]);
    await cases.comment(opened.id, "contractor's scanner, confirmed by phone", "ana");
    expect(log.map((e) => e.action)).toEqual(["case.create", "case.update", "case.comment"]);
  });

  it("refuses bad input rather than trimming it", async () => {
    const { cases } = service({ maxIncidents: 2, maxComments: 1 });
    expect(() => CaseService.parseInput({})).toThrow(/title is required/);
    expect(() => CaseService.parseInput({ title: "x", severity: "urgent" })).toThrow(/severity/);
    expect(() => CaseService.parsePatch({})).toThrow(/nothing to change/);
    expect(() => CaseService.parseImplicit(["host:example"])).toThrow(/implicit case id/);
    const opened = await cases.create({ title: "x" }, "ana");
    await expect(cases.merge(opened.id, { incidents: [{ id: "a" }, { id: "b" }, { id: "c" }] }, "ana")).rejects.toThrow(/at most 2 incidents/);
    await cases.comment(opened.id, "one", "ana");
    await expect(cases.comment(opened.id, "two", "ana")).rejects.toThrow(/already has 1 comments/);
    await expect(cases.get("c_0000000000000000")).rejects.toThrow(/no case/);
    await expect(cases.get("../etc")).rejects.toThrow(/case id/);
  });

  it("refuses to build over a store that does not keep cases", () => {
    const bare = { kind: "custom", get: () => undefined, put: () => undefined, list: () => [], remove: () => 0, suppressions: () => [], putSuppression: () => undefined, removeSuppression: () => false } as TriageStore;
    expect(() => new CaseService({ store: bare })).toThrow(/does not keep cases/);
  });
});

describe("merge and split", () => {
  it("moves an incident out of the case that held it, and folds a whole case in", async () => {
    const { cases } = service();
    const a = await cases.create({ title: "A" }, "ana", { incidents: [{ id: "inc-1" }, { id: "inc-2" }], cases: ["actor:fp1"] });
    const b = await cases.create({ title: "B" }, "ana", { incidents: [{ id: "inc-3" }] });
    const c = await cases.create({ title: "C" }, "ana");
    await cases.link(b.id, c.id, "ana");
    // inc-2 moves from A to B.
    const merged = await cases.merge(b.id, { incidents: [{ id: "inc-2" }] }, "bo");
    expect(merged.incidents).toEqual(["inc-3", "inc-2"]);
    const afterA = await cases.get(a.id);
    expect(afterA.incidents).toEqual(["inc-1"]);
    expect(afterA.timeline.at(-1)).toMatchObject({ type: "removed", by: "bo" });
    expect(afterA.timeline.at(-1)?.detail).toContain(b.id);
    // A folds into B: its members and links move, and it is closed and marked.
    const folded = await cases.merge(b.id, { caseFiles: [a.id] }, "bo");
    expect(folded.incidents.sort()).toEqual(["inc-1", "inc-2", "inc-3"]);
    expect(folded.cases).toEqual(["actor:fp1"]);
    expect(folded.links).toEqual([c.id]);
    const gone = await cases.get(a.id);
    expect(gone).toMatchObject({ mergedInto: b.id, status: "resolved", incidents: [], cases: [] });
    await expect(cases.update(a.id, { status: "new" }, "bo")).rejects.toThrow(/merged into/);
    await expect(cases.merge(b.id, { caseFiles: [a.id] }, "bo")).rejects.toThrow(/already merged/);
    await expect(cases.merge(b.id, { caseFiles: [b.id] }, "bo")).rejects.toThrow(/itself/);
    // Merged cases leave the default listing.
    expect((await cases.list()).map((entry) => entry.id).sort()).toEqual([b.id, c.id].sort());
    expect((await cases.list({ merged: true })).length).toBe(3);
  });

  it("splits members out into a new linked case, or just takes them out", async () => {
    const { cases } = service();
    const a = await cases.create({ title: "A", severity: "critical", owner: "ana", tags: ["x"] }, "ana", { incidents: [{ id: "inc-1" }, { id: "inc-2" }, { id: "inc-3" }], cases: ["ip:198.51.100.1"] });
    const { case: rest, created } = await cases.split(a.id, { incidents: [{ id: "inc-2" }], cases: ["ip:198.51.100.1"] }, "bo", { title: "Second campaign" });
    expect(rest.incidents).toEqual(["inc-1", "inc-3"]);
    expect(created).toMatchObject({ title: "Second campaign", severity: "critical", owner: "ana", tags: ["x"], incidents: ["inc-2"], cases: ["ip:198.51.100.1"], links: [a.id] });
    expect(rest.links).toEqual([created!.id]);
    const removed = await cases.split(a.id, { incidents: [{ id: "inc-3" }] }, "bo");
    expect(removed.created).toBeUndefined();
    expect(removed.case.incidents).toEqual(["inc-1"]);
    await expect(cases.split(a.id, { incidents: [{ id: "nope" }] }, "bo")).rejects.toThrow(/none of those/);
  });

  it("keeps one tenant per case", async () => {
    const { cases } = service();
    const a = await cases.create({ title: "acme" }, "ana", { incidents: [{ id: "a-1", tenant: "acme" }] });
    expect(a.tenant).toBe("acme");
    await expect(cases.merge(a.id, { incidents: [{ id: "g-1", tenant: "globex" }] }, "ana")).rejects.toThrow(/another tenant/);
    const g = await cases.create({ title: "globex" }, "ana", { incidents: [{ id: "g-1", tenant: "globex" }] });
    await expect(cases.merge(a.id, { caseFiles: [g.id] }, "ana")).rejects.toThrow(/another tenant/);
  });

  it("links both ways and unlinks", async () => {
    const { cases } = service();
    const a = await cases.create({ title: "A" }, "ana");
    const b = await cases.create({ title: "B" }, "ana");
    await cases.link(a.id, b.id, "ana");
    expect((await cases.get(b.id)).links).toEqual([a.id]);
    await cases.link(b.id, a.id, "ana", true);
    expect((await cases.get(a.id)).links).toEqual([]);
    await expect(cases.link(a.id, a.id, "ana")).rejects.toThrow(/itself/);
  });

  it("bounds the timeline, counting what rotated out", async () => {
    const { cases } = service({ maxTimeline: 10 });
    const a = await cases.create({ title: "A" }, "ana");
    for (let i = 0; i < 12; i++) await cases.update(a.id, { title: `A${i}` }, "ana");
    const record = await cases.get(a.id);
    expect(record.timeline).toHaveLength(10);
    expect(record.timelineDropped).toBe(3);
  });

  it("changes many cases at once, skipping missing ones", async () => {
    const { cases, log } = service();
    const a = await cases.create({ title: "A" }, "ana");
    const b = await cases.create({ title: "B" }, "ana");
    expect(await cases.bulk([a.id, b.id, "c_0000000000000000"], { status: "resolved" }, "bo")).toEqual({ updated: 2, missing: 1 });
    expect((await cases.get(a.id)).resolvedAt).toBeDefined();
    expect(log.at(-1)?.action).toBe("case.bulk");
    await expect(cases.bulk(["c_0000000000000000"], { status: "resolved" }, "bo")).rejects.toThrow(/none of those/);
  });
});

describe("response-time targets", () => {
  it("records a breach once, escalates it once, and counts it", async () => {
    const target = recorder("webhook");
    const { cases, clock, log } = service({ sla: { critical: { acknowledgeMs: 15 * 60_000, resolveMs: 4 * 3_600_000 } }, escalation: [target], dashboardUrl: "https://hp.example/" });
    const opened = await cases.create({ title: "Proof from one source", severity: "critical", owner: "ana" }, "ana");
    expect(cases.slaState(opened)).toMatchObject({ acknowledgeDue: "2026-12-01T10:15:00.000Z", resolveDue: "2026-12-01T14:00:00.000Z", remainingMs: 15 * 60_000, breached: [] });
    expect(await cases.check()).toEqual({ breaches: 0, escalated: 0 });
    clock.advance(16 * 60_000);
    expect(await cases.check()).toEqual({ breaches: 1, escalated: 1 });
    expect(await cases.check()).toEqual({ breaches: 0, escalated: 0 });
    await new Promise((resolve) => setImmediate(resolve));
    expect(target.told).toHaveLength(1);
    expect(target.told[0]).toMatchObject({ caseId: opened.id, kind: "acknowledge", severity: "critical", owner: "ana", link: `https://hp.example/#cases?id=${opened.id}` });
    const record = await cases.get(opened.id);
    expect(record.breaches).toEqual([{ kind: "acknowledge", severity: "critical", dueAt: "2026-12-01T10:15:00.000Z", at: "2026-12-01T10:16:00.000Z", escalated: ["webhook"] }]);
    expect(record.timeline.slice(-2).map((e) => e.type)).toEqual(["breach", "escalated"]);
    expect(log.some((e) => e.action === "case.sla-breach")).toBe(true);
    // Acknowledging stops the first clock; the resolve clock keeps running and breaches once too.
    await cases.update(opened.id, { status: "acknowledged" }, "ana");
    clock.advance(4 * 3_600_000);
    expect((await cases.check()).breaches).toBe(1);
    expect((await cases.check()).breaches).toBe(0);
    const text = cases.metricsText();
    expect(text).toContain('hackerpot_case_sla_breaches_total{severity="critical",kind="acknowledge"} 1');
    expect(text).toContain('hackerpot_case_sla_breaches_total{severity="critical",kind="resolve"} 1');
    expect(text).toContain('hackerpot_cases_open{severity="critical"} 1');
    expect(text).toContain('hackerpot_case_escalations_total{target="webhook",outcome="sent"} 2');
  });

  it("does not breach an acknowledged or resolved case, and survives a restart without escalating again", async () => {
    const store = new MemoryTriageStore();
    const target = recorder();
    const first = service({ store, sla: { high: { acknowledgeMs: 60_000 } }, escalation: [target] });
    const done = await first.cases.create({ title: "done", severity: "high" }, "ana");
    await first.cases.update(done.id, { status: "acknowledged" }, "ana");
    const late = await first.cases.create({ title: "late", severity: "high" }, "ana");
    first.clock.advance(120_000);
    expect((await first.cases.check()).breaches).toBe(1);
    // A second process over the same store (another replica, or a restart) sees the breach.
    const second = new CaseService({ store, clock: first.clock, sla: { high: { acknowledgeMs: 60_000 } }, escalation: [target] });
    expect((await second.check()).breaches).toBe(0);
    expect(target.told.map((n) => n.caseId)).toEqual([late.id]);
  });

  it("caps escalations per hour, still recording the breach", async () => {
    const target = recorder();
    const { cases, clock } = service({ sla: { low: { acknowledgeMs: 1000 } }, escalation: [target], maxEscalationsPerHour: 1 });
    await cases.create({ title: "one", severity: "low" }, "ana");
    await cases.create({ title: "two", severity: "low" }, "ana");
    clock.advance(2000);
    expect(await cases.check()).toEqual({ breaches: 2, escalated: 1 });
    expect(target.told).toHaveLength(1);
    expect(cases.counters().escalationsSuppressed).toBe(1);
    expect((await cases.list()).every((entry) => entry.breaches.length === 1)).toBe(true);
  });

  it("leaves checking to the leader when the hook says this process is not it", async () => {
    const target = recorder();
    const { cases, clock } = service({ sla: { low: { acknowledgeMs: 1000 } }, escalation: [target], isLeader: () => false });
    await cases.create({ title: "one", severity: "low" }, "ana");
    clock.advance(2000);
    expect(await cases.check()).toEqual({ breaches: 0, escalated: 0 });
    expect(cases.counters().open.low).toBe(1);
  });

  it("reports a failing target without retrying it", async () => {
    const errors: Error[] = [];
    const failing: CaseEscalationTarget = { id: "broken", escalate: () => Promise.reject(new Error("down")) };
    const { cases, clock } = service({ sla: { low: { acknowledgeMs: 1000 } }, escalation: [failing], onError: (error) => void errors.push(error) });
    await cases.create({ title: "one", severity: "low" }, "ana");
    clock.advance(2000);
    await cases.check();
    await new Promise((resolve) => setImmediate(resolve));
    expect(errors.map((e) => e.message)).toEqual(["case escalation to broken failed: down"]);
    expect(cases.metricsText()).toContain('hackerpot_case_escalations_total{target="broken",outcome="failed"} 1');
  });

  it("refuses a target past 90 days", () => {
    expect(() => service({ sla: { low: { resolveMs: 91 * 86_400_000 } } })).toThrow(/sla.low.resolve/);
  });

  it("posts a signed breach to a webhook", async () => {
    const received: Array<{ body: string; headers: http.IncomingHttpHeaders }> = [];
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        received.push({ body, headers: req.headers });
        res.end("ok");
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise((resolve) => server.close(() => resolve())));
    const port = (server.address() as { port: number }).port;
    const hook = new WebhookEscalation({ url: `http://127.0.0.1:${port}/hook`, secret: "s3cret" });
    const notice: CaseBreachNotice = { caseId: "c_0123456789abcdef", title: "t", severity: "high", kind: "resolve", dueAt: "2026-12-01T10:00:00Z", at: "2026-12-01T10:01:00Z", status: "acknowledged", tags: [], incidents: 3 };
    await hook.escalate(notice);
    expect(received).toHaveLength(1);
    const { body, headers } = received[0]!;
    expect(JSON.parse(body)).toEqual({ type: "case-sla-breach", breach: notice });
    expect(headers["x-hackerpot-signature"]).toBe(`sha256=${createHmac("sha256", "s3cret").update(body).digest("hex")}`);
    const ts = String(headers["x-hackerpot-timestamp"]);
    expect(headers["x-hackerpot-signature-v2"]).toBe(`sha256=${createHmac("sha256", "s3cret").update(`${ts}.${body}`).digest("hex")}`);
  });

  it("opens one paging alert per breach through a named sink", () => {
    const opened: Array<{ key: string; title: string }> = [];
    const sink = { escalate: (key: string, content: { title: string }) => (opened.push({ key, title: content.title }), true) };
    const target = pagingEscalation("pagerduty", () => sink);
    const notice: CaseBreachNotice = { caseId: "c_0123456789abcdef", title: "Proof", severity: "critical", kind: "acknowledge", dueAt: "x", at: "y", status: "new", tags: [], incidents: 1 };
    target.escalate(notice);
    expect(opened).toEqual([{ key: breachKey("c_0123456789abcdef", "acknowledge"), title: "Case c_0123456789abcdef not acknowledged in time: Proof" }]);
    expect(breachKey("c_0123456789abcdef", "acknowledge")).toMatch(/^hackerpot-[0-9a-f]{24}$/);
    expect(() => pagingEscalation("jira", () => undefined).escalate(notice)).toThrow(/not running/);
  });
});

describe("assignment rules", () => {
  const rules: CaseRule[] = [
    { name: "proof", detector: ["honeytoken"], severity: "critical", owner: "ana", group: "soc-l1", tags: ["proof"] },
    { name: "loud", minScore: 50, severity: "medium", groupBy: "rule" },
    { name: "acme-edge", tenant: ["acme"], sensorTag: ["edge"], site: ["eu"], severity: "low", groupBy: "actor" },
  ];

  it("matches the first rule whose every criterion holds", () => {
    const { cases } = service({ rules });
    const base = { detectors: ["decoy-path"], site: undefined, tags: [], tenant: undefined, totalScore: 10 };
    expect(cases.matchRule({ ...base, detectors: ["decoy-path", "honeytoken"], totalScore: 90 })?.name).toBe("proof");
    expect(cases.matchRule({ ...base, totalScore: 90 })?.name).toBe("loud");
    expect(cases.matchRule({ ...base, tenant: "acme", tags: ["edge"], site: "eu" })?.name).toBe("acme-edge");
    expect(cases.matchRule({ ...base, tenant: "acme", tags: ["edge"], site: "us" })).toBeUndefined();
    expect(cases.matchRule(base)).toBeUndefined();
  });

  it("opens a case per source, joins it with the next incident, and skips suppressed incidents", async () => {
    const { cases, store } = service({ rules });
    const recorded = withCaseRules(new MemoryStore(), cases);
    await recorded.record(hit({ id: "h1", ip: "203.0.113.7", detections: [{ detector: "honeytoken", summary: "token", score: 100, certain: true }] }));
    await recorded.record(hit({ id: "h2", ip: "203.0.113.7", detections: [{ detector: "honeytoken", summary: "token", score: 100, certain: true }] }));
    await recorded.record(hit({ id: "h3", ip: "203.0.113.8", detections: [{ detector: "honeytoken", summary: "token", score: 100, certain: true }] }));
    await recorded.record(hit({ id: "h4", ip: "203.0.113.9", suppressed: "s-1", detections: [{ detector: "honeytoken", summary: "token", score: 100 }] }));
    await recorded.record(hit({ id: "h5", ip: "203.0.113.9" }));
    await cases.idle();
    const all = await store.listCases!();
    expect(all).toHaveLength(2);
    const first = all.find((c) => c.incidents.includes("h1"))!;
    expect(first).toMatchObject({ title: "proof: 203.0.113.7", severity: "critical", owner: "ana", group: "soc-l1", tags: ["proof"], rule: "proof", incidents: ["h1", "h2"], createdBy: "rule:proof" });
    expect(all.find((c) => c.incidents.includes("h3"))?.incidents).toEqual(["h3"]);
    expect(cases.counters().rules).toEqual({ proof: 3 });
    // Once the case is closed, the next match opens a new one.
    await cases.update(first.id, { status: "resolved" }, "ana");
    await recorded.record(hit({ id: "h6", ip: "203.0.113.7", detections: [{ detector: "honeytoken", summary: "token", score: 100 }] }));
    await cases.idle();
    expect((await store.listCases!()).length).toBe(3);
  });

  it("never blocks recording: a full queue drops and counts", async () => {
    const { cases } = service({ rules, maxQueue: 2 });
    for (let i = 0; i < 5; i++) cases.observe(hit({ id: `q${i}`, totalScore: 99 }));
    expect(cases.counters()).toMatchObject({ queued: 2, queueDropped: 3 });
    await cases.idle();
    expect(cases.metricsText()).toContain("hackerpot_case_rule_dropped_total 3");
  });

  it("refuses duplicate names and bad severities", () => {
    expect(() => service({ rules: [rules[0]!, rules[0]!] })).toThrow(/unique name/);
    expect(() => service({ rules: [{ name: "x", minScore: 1, severity: "urgent" as "low" }] })).toThrow(/severity/);
  });
});

describe("the backends keep cases", () => {
  const dir = tempDir();
  for (const [name, make] of [
    ["memory", (): TriageStore => new MemoryTriageStore()],
    ["redis", (): TriageStore => new RedisTriageStore({ client: new FakeRedis() })],
    ["file", (): TriageStore => new FileTriageStore({ path: join(dir, `${Math.random()}.jsonl`) })],
  ] as const) {
    it(`${name}: round-trips a case and removes it`, async () => {
      const store = make();
      const cases = new CaseService({ store });
      const opened = await cases.create({ title: "round trip", severity: "low", tags: ["t"] }, "ana", { incidents: [{ id: "i-1" }], cases: ["ip:192.0.2.1"] });
      await cases.comment(opened.id, "note", "ana");
      const back = await store.getCase!(opened.id);
      expect(back).toMatchObject({ title: "round trip", incidents: ["i-1"], cases: ["ip:192.0.2.1"], tags: ["t"] });
      expect(back?.comments).toHaveLength(1);
      expect(await store.removeCases!([opened.id])).toBe(1);
      expect(await store.listCases!()).toEqual([]);
      await store.close?.();
    });
  }

  it("file: survives a restart, and compaction keeps cases", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const first = new FileTriageStore({ path });
    const cases = new CaseService({ store: first });
    const opened = await cases.create({ title: "persisted" }, "ana");
    await cases.update(opened.id, { severity: "high" }, "ana");
    await first.compact();
    await first.close();
    const second = new FileTriageStore({ path });
    expect((await new CaseService({ store: second }).get(opened.id)).severity).toBe("high");
    expect(readFileSync(path, "utf8").split("\n").filter(Boolean)).toHaveLength(1);
  });

  it("file: seals cases with the store's key", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const key = "ab".repeat(32);
    const store = new FileTriageStore({ path, encryption: { key } });
    await new CaseService({ store }).create({ title: "secret campaign" }, "ana");
    await store.close();
    expect(readFileSync(path, "utf8")).not.toContain("secret campaign");
    expect((await new FileTriageStore({ path, encryption: { key } }).listCases())[0]?.title).toBe("secret campaign");
  });

  it("caps cases per store, dropping closed ones first", async () => {
    const store = new MemoryTriageStore({ maxCases: 2 });
    const cases = new CaseService({ store });
    const a = await cases.create({ title: "a" }, "ana");
    await cases.update(a.id, { status: "resolved" }, "ana");
    const b = await cases.create({ title: "b" }, "ana");
    const c = await cases.create({ title: "c" }, "ana");
    expect(store.listCases().map((x) => x.id).sort()).toEqual([b.id, c.id].sort());
  });

  it("skips a damaged case rather than failing the rest", () => {
    expect(cleanCase({ id: "c_zz", title: "x" })).toBeUndefined();
    const good = cleanCase({ id: "c_0123456789abcdef", title: "x", severity: "low", status: "new", createdAt: "2026-01-01T00:00:00Z", createdBy: "a", updatedAt: "2026-01-01T00:00:00Z", updatedBy: "a", incidents: ["i", 5], links: ["nope"] });
    expect(good).toMatchObject({ incidents: ["i"], links: [], tags: [], timeline: [], breaches: [] });
  });

  it("erases an address from cases, keeping the case", async () => {
    const { cases } = service();
    const opened = await cases.create({ title: "proof: 203.0.113.7" }, "ana", { cases: ["ip:203.0.113.7", "actor:fp"] });
    const report = await cases.eraseSubject(["203.0.113.7"]);
    expect(report.removed).toBe(1);
    const after = await cases.get(opened.id);
    expect(after.cases).toEqual(["actor:fp"]);
    expect(after.title).toBe("proof: [erased]");
    expect(JSON.stringify(after.timeline)).not.toContain("203.0.113.7");
  });
});

describe("the management case routes", () => {
  const KEYS: ManagementKey[] = [
    { name: "reader", key: "reader-secret-0001", scopes: ["incidents:read"] },
    { name: "triager", key: "triager-secret-001", scopes: ["incidents:read", "triage:write"] },
    { name: "scraper", key: "scraper-secret-001", scopes: ["metrics:read"] },
  ];

  async function start(withCases = true) {
    const store = new MemoryStore();
    store.record(hit({ id: "inc-1", ip: "203.0.113.7" }));
    store.record(hit({ id: "inc-2", ip: "203.0.113.8", sensor: { id: "s", tenant: "acme" } }));
    const triageStore = new MemoryTriageStore();
    const triage = new TriageService({ store: triageStore });
    const log: OperatorAction[] = [];
    const cases = new CaseService({ store: triageStore, operatorLog: { record: (a) => void log.push(a) } });
    const server = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, triage, ...(withCases ? { cases } : {}) });
    await server.listen();
    cleanups.push(() => server.close());
    const port = (server.address() as { port: number }).port;
    const call = async (method: string, path: string, key: string, body?: unknown) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method,
        headers: { authorization: `Bearer ${key}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const text = await res.text();
      return { status: res.status, body: (text.startsWith("{") ? JSON.parse(text) : text) as Record<string, any> };
    };
    return { call, log };
  }

  it("maps reads to incidents:read and writes to triage:write", () => {
    const routes = new RouteScopes(DEFAULT_ROUTE_SCOPES);
    expect(routes.accessFor("GET", "/cases")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/cases/breaches")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/cases/c_0123456789abcdef")).toBe("incidents:read");
    expect(routes.accessFor("POST", "/cases")).toBe("triage:write");
    expect(routes.accessFor("PATCH", "/cases/c_0123456789abcdef")).toBe("triage:write");
    expect(routes.accessFor("POST", "/cases/c_0123456789abcdef/merge")).toBe("triage:write");
    expect(routes.accessFor("POST", "/cases/c_0123456789abcdef/comments")).toBe("triage:write");
    expect(routes.accessFor("POST", "/cases/bulk")).toBe("triage:write");
    expect(routes.lookup("GET", "/cases").tenants).toBe("refused");
  });

  it("creates, merges, splits, links, comments and lists, under the key's name", async () => {
    const { call, log } = await start();
    expect((await call("POST", "/cases", "reader-secret-0001", { title: "x" })).status).toBe(403);
    const created = await call("POST", "/cases", "triager-secret-001", { title: "Campaign", severity: "high", incidents: ["inc-1"], cases: ["ip:203.0.113.7"] });
    expect(created.status).toBe(201);
    const id = created.body["case"].id as string;
    expect(created.body["case"]).toMatchObject({ createdBy: "triager", incidents: ["inc-1"], sla: { breached: [] } });
    expect((await call("POST", "/cases", "triager-secret-001", { title: "x", incidents: ["missing"] })).status).toBe(404);
    const merged = await call("POST", `/cases/${id}/merge`, "triager-secret-001", { incidents: ["inc-2"] });
    expect(merged.body["case"]).toMatchObject({ incidents: ["inc-1", "inc-2"], tenant: "acme" });
    const split = await call("POST", `/cases/${id}/split`, "triager-secret-001", { incidents: ["inc-2"], into: { title: "Split off" } });
    expect(split.status).toBe(200);
    const other = split.body["created"].id as string;
    expect(split.body["case"].links).toEqual([other]);
    expect((await call("POST", `/cases/${id}/links`, "triager-secret-001", { case: other, remove: true })).body["case"].links).toEqual([]);
    expect((await call("POST", `/cases/${id}/comments`, "triager-secret-001", { text: "on it" })).status).toBe(201);
    expect((await call("PATCH", `/cases/${id}`, "triager-secret-001", { status: "acknowledged" })).body["case"].status).toBe("acknowledged");
    expect((await call("POST", "/cases/bulk", "triager-secret-001", { ids: [id, other], owner: "jo" })).body).toEqual({ updated: 2, missing: 0 });
    const listed = await call("GET", "/cases?severity=high", "reader-secret-0001");
    expect(listed.body["cases"].map((c: { id: string }) => c.id).sort()).toEqual([id, other].sort());
    expect((await call("GET", `/cases/${id}`, "reader-secret-0001")).body["case"].comments).toHaveLength(1);
    expect((await call("GET", "/cases/breaches", "reader-secret-0001")).body).toEqual({ breaches: [] });
    expect((await call("GET", "/cases/c_0000000000000000", "reader-secret-0001")).status).toBe(404);
    expect(log.every((e) => e.actor === "triager")).toBe(true);
    // The implicit-case triage routes are untouched.
    expect((await call("PATCH", "/cases/ip:203.0.113.7/triage", "triager-secret-001", { status: "acknowledged" })).status).toBe(200);
    expect((await call("POST", "/cases/ip:203.0.113.7/comments", "triager-secret-001", { text: "implicit" })).status).toBe(201);
    // And the metrics carry the case series.
    const metrics = await call("GET", "/metrics", "scraper-secret-001");
    expect(String(metrics.body)).toContain('hackerpot_cases_open{severity="high"} 2');
  });

  it("answers 404 with the setting when cases are off", async () => {
    const { call } = await start(false);
    const res = await call("GET", "/cases", "reader-secret-0001");
    expect(res.status).toBe(404);
    expect(res.body["error"]).toContain("[cases] enabled");
  });
});

describe("the dashboard case routes", () => {
  const who = (name: string, role: string): Record<string, string> => ({ "x-who": `${name}:${role}` });

  async function started(options: { maskIp?: boolean; control?: boolean } = {}): Promise<{ server: DashboardServer; cases: CaseService }> {
    const store = new MemoryStore();
    store.record(hit({ id: "inc-1", ip: "203.0.113.7" }));
    const triageStore = new MemoryTriageStore();
    const triage = new TriageService({ store: triageStore });
    const cases = new CaseService({ store: triageStore });
    const server = await startDashboard(new HoneypotEngine({ enricher: null, store }), {
      port: 0,
      triage,
      cases,
      controls: { triage: options.control !== false },
      redact: { maskIp: options.maskIp === true },
      auth: {
        authorize: (request) => {
          const [name, role] = String(request.headers["x-who"] ?? "").split(":");
          return name ? { name, role: role as "viewer" | "analyst" | "admin" } : false;
        },
      },
    });
    cleanups.push(() => server.close());
    return { server, cases };
  }

  const send = (server: DashboardServer, method: string, path: string, headers: Record<string, string>, body?: unknown) =>
    fetch(`${server.url}${path}`, { method, headers: { ...headers, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

  it("lets an analyst open and work a case, a viewer only read, and tells the page cases are on", async () => {
    const { server } = await started();
    expect((await send(server, "POST", "api/cases", who("vic", "viewer"), { title: "x" })).status).toBe(403);
    const created = await send(server, "POST", "api/cases", who("ana", "analyst"), { title: "Campaign", incidents: ["inc-1"] });
    expect(created.status).toBe(201);
    const { case: opened } = (await created.json()) as { case: CaseFile };
    expect(opened.createdBy).toBe("ana");
    expect((await send(server, "POST", `api/cases/${opened.id}/comments`, who("ana", "analyst"), { text: "looking" })).status).toBe(201);
    const listed = (await (await send(server, "GET", "api/cases", who("vic", "viewer"))).json()) as { cases: Array<{ id: string }> };
    expect(listed.cases.map((c) => c.id)).toEqual([opened.id]);
    const boot = (await (await send(server, "GET", "api/bootstrap", who("vic", "viewer"))).json()) as { cases?: boolean };
    expect(boot.cases).toBe(true);
    const page = await (await send(server, "GET", "", who("ana", "analyst"))).text();
    for (const id of ["tab-cases", "pane-cases", "cases-list", "case-detail", "case-create", "cases-bulk"]) expect(page).toContain(`id="${id}"`);
  });

  it("keeps writes closed without the triage control", async () => {
    const { server } = await started({ control: false });
    expect((await send(server, "POST", "api/cases", who("ada", "admin"), { title: "x" })).status).toBe(404);
    expect((await send(server, "GET", "api/cases", who("ada", "admin"))).status).toBe(200);
  });

  it("masks addresses on a masked page", async () => {
    const { server, cases } = await started({ maskIp: true });
    const opened = await cases.create({ title: "proof: 203.0.113.7" }, "rule:proof", { cases: ["ip:203.0.113.7"] });
    const one = await (await send(server, "GET", `api/cases/${opened.id}`, who("ana", "analyst"))).text();
    expect(one).not.toContain("203.0.113.7");
    const list = await (await send(server, "GET", "api/cases", who("ana", "analyst"))).text();
    expect(list).not.toContain("203.0.113.7");
  });
});

describe("case configuration", () => {
  it("is off by default and parses targets, escalation and rules", () => {
    expect(parseConfigText("", "t.toml").cases.enabled).toBe(false);
    const config = parseConfigText(
      `[triage]\nenabled = true\n[cases]\nenabled = true\ncheck_seconds = "30s"\n[cases.sla.critical]\nacknowledge = "15m"\nresolve = "4h"\n[cases.escalation]\nwebhook_url = "https://hooks.example/case"\nmax_per_hour = 5\n[[cases.rules]]\nname = "proof"\ndetector = ["honeytoken"]\nseverity = "critical"\ngroup = "soc"\n`,
      "t.toml",
    );
    expect(config.cases).toMatchObject({ enabled: true, checkSeconds: 30, sla: { critical: { acknowledgeSeconds: 900, resolveSeconds: 14_400 } }, escalation: { webhookUrl: "https://hooks.example/case", maxPerHour: 5 } });
    expect(config.cases.rules[0]).toMatchObject({ name: "proof", detector: ["honeytoken"], severity: "critical", group: "soc", groupBy: "source" });
    const built = createCaseService(config, createTriageService(config)?.service);
    expect(built?.rules).toHaveLength(1);
    expect(built?.sla.critical).toEqual({ acknowledgeMs: 900_000, resolveMs: 14_400_000 });
  });

  it("refuses what would look configured and not be", () => {
    expect(() => parseConfigText("[cases]\nenabled = true\n", "t.toml")).toThrow(/needs \[triage\]/);
    expect(() => parseConfigText('[triage]\nenabled = true\n[cases]\nenabled = true\n[cases.escalation]\npaging = ["pagerduty"]\n', "t.toml")).toThrow(/not enabled/);
    expect(() => parseConfigText('[cases.escalation]\npaging = ["slack"]\n', "t.toml")).toThrow(/not a paging sink/);
    expect(() => parseConfigText('[[cases.rules]]\nname = "all"\nseverity = "low"\n', "t.toml")).toThrow(/matches every incident/);
    expect(() => parseConfigText('[[cases.rules]]\nname = "a"\nmin_score = 1\n[[cases.rules]]\nname = "a"\nmin_score = 2\n', "t.toml")).toThrow(/used by another rule/);
    expect(() => parseConfigText('[cases.sla.high]\nacknowledge = "2h"\nresolve = "1h"\n', "t.toml")).toThrow(/shorter than acknowledge/);
    expect(() => parseConfigText("[cases]\nmax_incidents = 99999\n", "t.toml")).toThrow(/max_incidents/);
    expect(() => parseConfigText("[cases.sla.low]\nresolve = \"91d\"\n", "t.toml")).toThrow(/90 days/);
    expect(() => parseConfigText("[cases]\nunknown = 1\n", "t.toml")).toThrow(/unknown key/);
  });
});

describe("hackerpot cases", () => {
  it("lists and shows cases from the configured file store", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const config = parseConfigText(`[triage]\nenabled = true\nstore = "file"\npath = "${path}"\n[cases]\nenabled = true\n[cases.sla.high]\nacknowledge = "1h"\n`, "t.toml");
    const store = new FileTriageStore({ path });
    const opened = await new CaseService({ store }).create({ title: "From the shell", severity: "high" }, "ana", { incidents: [{ id: "inc-9" }] });
    await store.close();
    const out: string[] = [];
    const err: string[] = [];
    const io = { out: (t: string) => void out.push(t), err: (t: string) => void err.push(t) };
    expect(await casesCommand(config, ["list", "--open"], io)).toBe(0);
    expect(out.join("")).toContain(opened.id);
    expect(out.join("")).toContain("From the shell");
    out.length = 0;
    expect(await casesCommand(config, ["show", opened.id], io)).toBe(0);
    expect(out.join("")).toContain("incidents (1): inc-9");
    expect(out.join("")).toContain("timeline:");
    out.length = 0;
    expect(await casesCommand(config, ["show", opened.id, "--json"], io)).toBe(0);
    expect(JSON.parse(out.join("")).sla.acknowledgeDue).toBeDefined();
    expect(await casesCommand(config, ["show", "c_0000000000000000"], io)).toBe(1);
    expect(await casesCommand(config, ["nope"], io)).toBe(1);
    await expect(casesCommand(parseConfigText("", "t.toml"), ["list"], io)).rejects.toThrow(/not enabled/);
    expect(formatRemaining(-90_000)).toBe("1m over");
    expect(formatRemaining(7_200_000)).toBe("2h left");
  });
});

describe("the Cases screen's logic", () => {
  const listing = (over: Partial<CaseListingView>): CaseListingView => ({
    id: "c_0000000000000000",
    title: "t",
    severity: "low",
    status: "new",
    tags: [],
    incidents: [],
    cases: [],
    links: [],
    createdAt: "2026-12-01T00:00:00Z",
    createdBy: "a",
    updatedAt: "2026-12-01T00:00:00Z",
    firstActivity: "2026-12-01T00:00:00Z",
    lastActivity: "2026-12-01T00:00:00Z",
    breaches: [],
    commentCount: 0,
    incidentCount: 0,
    sla: { breached: [] },
    ...over,
  });

  it("reads countdowns and their tone", () => {
    expect(countdownText(undefined)).toBe("no target");
    expect(countdownText(8_100_000)).toBe("2h 15m left");
    expect(countdownText(-125_000)).toBe("2m 5s over");
    expect(countdownText(3 * 86_400_000 + 7_200_000)).toBe("3d 2h left");
    expect(countdownTone(10_000, false)).toBe("soon");
    expect(countdownTone(7_200_000, false)).toBe("ok");
    expect(countdownTone(-1, false)).toBe("over");
    expect(countdownTone(7_200_000, true)).toBe("over");
    expect(countdownTone(undefined, false)).toBe("none");
    expect(remainingNow(listing({ sla: { remainingMs: 60_000, breached: [] } }), 1000, 31_000)).toBe(30_000);
  });

  it("sorts open and severe cases first, nearest target first", () => {
    const sorted = sortCases([
      listing({ id: "c_1", severity: "critical", status: "resolved" }),
      listing({ id: "c_2", severity: "low" }),
      listing({ id: "c_3", severity: "high", sla: { remainingMs: 5000, breached: [] } }),
      listing({ id: "c_4", severity: "high", sla: { remainingMs: 100, breached: [] } }),
    ]);
    expect(sorted.map((c) => c.id)).toEqual(["c_4", "c_3", "c_2", "c_1"]);
  });

  it("sorts pasted ids into incidents, implicit cases and case files", () => {
    expect(parseMemberList("inc-1, ip:203.0.113.7\ncase:actor:fp c_0123456789abcdef inc-1")).toEqual({ incidents: ["inc-1"], cases: ["ip:203.0.113.7", "actor:fp"], caseFiles: ["c_0123456789abcdef"] });
    expect(caseFromHash("#cases?id=c_0123456789abcdef")).toBe("c_0123456789abcdef");
    expect(caseFromHash("#cases")).toBeUndefined();
  });

  it("shows the Cases tab only when cases are configured and incidents are on", () => {
    const sections = { overview: true, incidents: true, statistics: true, sessions: true, actors: true, intel: true };
    expect(availableTabs(sections)).not.toContain("cases");
    expect(availableTabs(sections, false, false, true)).toContain("cases");
    expect(availableTabs({ ...sections, incidents: false }, false, false, true)).not.toContain("cases");
  });
});
