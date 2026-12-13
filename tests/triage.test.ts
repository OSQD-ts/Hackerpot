import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { MemoryBlocklist } from "../src/blocklist.js";
import { HoneypotEngine } from "../src/core.js";
import type { Detector } from "../src/detectors/types.js";
import { ManualClock } from "../src/internal/clock.js";
import { WebhookDispatcher } from "../src/management/webhooks.js";
import { NotificationHub } from "../src/notify/hub.js";
import type { NotifyEvent } from "../src/notify/types.js";
import type { OperatorAction } from "../src/oplog.js";
import { Pseudonymizer } from "../src/privacy/pseudonym.js";
import { SubjectRequests } from "../src/privacy/subjects.js";
import { MemoryStore } from "../src/stores/memory.js";
import { FileTriageStore } from "../src/triage/file.js";
import { evictionOrder, MemoryTriageStore } from "../src/triage/memory.js";
import { RedisTriageStore, type TriageRedisClient } from "../src/triage/redis.js";
import { caseSubject, incidentSubject, TriageError, TriageService } from "../src/triage/service.js";
import { globMatch, SuppressionSet, withSuppressions } from "../src/triage/suppressions.js";
import { TRIAGE_LIMITS, type Suppression, type TriageRecord, type TriageStore } from "../src/triage/types.js";
import { facts, hit } from "./helpers.js";

/**
 * Incident triage: the three stores, suppression matching and expiry, the guarantee that a
 * suppression never weakens detection or the proof guard, the alert flag the hub and webhooks
 * honour, the service's caps and operator-log records, and erasure reaching triage records.
 */

const KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DAY = 86_400_000;

function record(target: string, overrides: Partial<TriageRecord> = {}): TriageRecord {
  return { target, kind: "incident", status: "new", createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z", updatedBy: "jo", comments: [], ...overrides };
}

function rule(overrides: Partial<Suppression> = {}): Suppression {
  return { id: "r1", detector: "decoy-path", reason: "ours", author: "jo", createdAt: "2026-01-01T00:00:00.000Z", expiresAt: "2099-01-01T00:00:00.000Z", ...overrides };
}

/** The hash commands the Redis triage store uses, over a Map. */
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

const tempDir = (): string => mkdtempSync(join(tmpdir(), "hp-triage-"));

describe.each([
  ["memory", (): TriageStore => new MemoryTriageStore()],
  ["file", (): TriageStore => new FileTriageStore({ path: join(tempDir(), "triage.jsonl") })],
  ["redis", (): TriageStore => new RedisTriageStore({ client: new FakeRedis() })],
])("the %s triage store", (_name, make) => {
  it("keeps, replaces, lists and removes records", async () => {
    const store = make();
    await store.put(record("incident:a"));
    await store.put(record("incident:a", { status: "acknowledged", owner: "jo" }));
    await store.put(record("case:ip:203.0.113.7", { kind: "case" }));
    expect((await store.get("incident:a"))?.status).toBe("acknowledged");
    expect((await store.list()).map((r) => r.target).sort()).toEqual(["case:ip:203.0.113.7", "incident:a"]);
    expect(await store.remove(["incident:a", "incident:missing"])).toBe(1);
    expect(await store.get("incident:a")).toBeUndefined();
  });

  it("keeps and removes suppressions", async () => {
    const store = make();
    await store.putSuppression(rule());
    expect((await store.suppressions()).map((r) => r.id)).toEqual(["r1"]);
    expect(await store.removeSuppression("r1")).toBe(true);
    expect(await store.removeSuppression("r1")).toBe(false);
  });
});

describe("store bounds and damage", () => {
  it("evicts closed records before open ones, least recently updated first", () => {
    const records = [
      record("a", { status: "acknowledged", updatedAt: "2026-01-01T00:00:00Z" }),
      record("b", { status: "resolved", updatedAt: "2026-03-01T00:00:00Z" }),
      record("c", { status: "false_positive", updatedAt: "2026-02-01T00:00:00Z" }),
    ];
    expect(evictionOrder(records, 2)).toEqual(["c", "b"]);
    const store = new MemoryTriageStore({ maxRecords: 2 });
    for (const r of records) store.put(r);
    expect(store.list().map((r) => r.target).sort()).toEqual(["a", "b"]);
  });

  it("replays the file across a restart and skips a damaged line rather than stopping", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const first = new FileTriageStore({ path });
    await first.put(record("incident:a", { status: "resolved" }));
    await first.putSuppression(rule());
    await first.close();
    writeFileSync(path, `${readFileSync(path, "utf8")}not json\n{"op":"put","record":{"target":1}}\n`);
    const second = new FileTriageStore({ path });
    expect(second.damaged).toBe(2);
    expect(second.get("incident:a")?.status).toBe("resolved");
    expect(second.suppressions()).toHaveLength(1);
  });

  it("seals every line with the hit log's cipher when encryption is on", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const store = new FileTriageStore({ path, encryption: { key: KEY } });
    await store.put(record("incident:a", { comments: [{ id: "c", author: "jo", at: "2026-01-01T00:00:00Z", text: "contractor scanner at 203.0.113.7" }] }));
    await store.close();
    const text = readFileSync(path, "utf8");
    expect(text.startsWith("hpe1:")).toBe(true);
    expect(text).not.toContain("203.0.113.7");
    expect(new FileTriageStore({ path, encryption: { key: KEY } }).get("incident:a")?.comments[0]?.text).toContain("203.0.113.7");
    // Without the key the line is damage, not plain text read as a record.
    expect(new FileTriageStore({ path }).damaged).toBe(1);
  });

  it("compacts, and an erasure rewrites the file so the removed record is gone from disk", async () => {
    const path = join(tempDir(), "triage.jsonl");
    const store = new FileTriageStore({ path });
    for (let i = 0; i < 5; i++) await store.put(record("incident:a", { owner: `owner-${i}` }));
    await store.put(record("case:ip:198.51.100.9", { kind: "case", ip: "198.51.100.9" }));
    await store.remove(["case:ip:198.51.100.9"]);
    await store.close();
    const text = readFileSync(path, "utf8");
    expect(text).not.toContain("198.51.100.9");
    expect(text.trim().split("\n")).toHaveLength(1);
  });

  it("caps the Redis hash at max_records", async () => {
    const redis = new FakeRedis();
    const store = new RedisTriageStore({ client: redis, maxRecords: 2 });
    await store.put(record("a", { status: "resolved", updatedAt: "2026-01-01T00:00:00Z" }));
    await store.put(record("b", { status: "acknowledged", updatedAt: "2026-01-02T00:00:00Z" }));
    await store.put(record("c", { updatedAt: "2026-01-03T00:00:00Z" }));
    expect((await store.list()).map((r) => r.target).sort()).toEqual(["b", "c"]);
  });
});

describe("matching suppressions", () => {
  it("matches globs linearly, with * as any run and everything else literal", () => {
    expect(globMatch("/wp-*", "/wp-login.php")).toBe(true);
    expect(globMatch("*.php", "/a/b.php")).toBe(true);
    expect(globMatch("/a.b", "/axb")).toBe(false);
    expect(globMatch("/exact", "/exact/more")).toBe(false);
    // A pattern that would backtrack catastrophically as a regular expression is instant here.
    const started = performance.now();
    expect(globMatch("*a*a*a*a*a*a*a*a*b", "a".repeat(8000))).toBe(false);
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it("needs every criterion present to match, and stops at the expiry", () => {
    const now = Date.parse("2026-06-01T00:00:00Z");
    const set = new SuppressionSet([rule({ path: "/health*", address: "203.0.113.0/24", expiresAt: "2026-06-02T00:00:00Z" })]);
    expect(set.match(hit({ path: "/healthz", ip: "203.0.113.9" }), now)?.id).toBe("r1");
    expect(set.match(hit({ path: "/other", ip: "203.0.113.9" }), now)).toBeUndefined();
    expect(set.match(hit({ path: "/healthz", ip: "198.51.100.1" }), now)).toBeUndefined();
    expect(set.match(hit({ path: "/healthz", ip: "203.0.113.9" }), now + 2 * DAY)).toBeUndefined();
    const byActor = new SuppressionSet([rule({ fingerprint: "fp1" })]);
    expect(byActor.match(hit({ fingerprint: "fp1" }), now)).toBeDefined();
    expect(byActor.match(hit({ fingerprint: "fp2" }), now)).toBeUndefined();
  });

  it("suppresses a hit only when every detection on it is covered", () => {
    const set = new SuppressionSet([rule()]);
    const now = Date.now();
    expect(set.match(hit(), now)).toBeDefined();
    const alsoHoneytoken = hit({ detections: [{ detector: "decoy-path", summary: "", score: 10 }, { detector: "honeytoken", summary: "", score: 100, certain: true }] });
    expect(set.match(alsoHoneytoken, now)).toBeUndefined();
  });

  it("ignores a rule whose expiry does not parse", () => {
    expect(new SuppressionSet([rule({ expiresAt: "whenever" })]).size).toBe(0);
  });
});

/** A detector that is proof on every request: the only thing the proof guard needs to allow a block. */
const proof: Detector = { id: "proof", inspect: () => ({ detector: "proof", summary: "planted credential used", score: 100, certain: true }) };

describe("a suppression and the engine", () => {
  it("records, scores and blocks a suppressed hit exactly as before, and only marks it", async () => {
    const triage = new TriageService({ store: new MemoryTriageStore() });
    await triage.suppress({ detector: "proof", reason: "lab traffic", expiresAt: new Date(Date.now() + DAY).toISOString() }, "jo");
    const store = new MemoryStore();
    const blocklist = new MemoryBlocklist();
    const published: unknown[] = [];
    const engine = new HoneypotEngine({ enricher: null, detectors: [proof], blocklist, store: withSuppressions(store, triage), policy: () => "block", onHit: (h) => void published.push(h) });
    const result = await engine.evaluate(facts({ path: "/.env", ip: "203.0.113.50" }), { blockRequiresProof: true });
    expect(result.actionId).toBe("block");
    expect(result.downgradedFrom).toBeUndefined();
    const [recorded] = store.list();
    expect(recorded?.score).toBe(100);
    expect(recorded?.suppressed).toBeDefined();
    expect(recorded?.alert).toBe(false);
    // The object handed on is the one recorded: the flag reaches every sink.
    expect(published[0]).toBe(recorded);
    expect(store.scoreFor("203.0.113.50")).toBe(100);
    expect(triage.counters().suppressed).toBe(1);
  });

  it("keeps the proof guard refusing an unproven block while suppressed", async () => {
    const triage = new TriageService({ store: new MemoryTriageStore() });
    await triage.suppress({ detector: "guess", reason: "noisy", expiresAt: new Date(Date.now() + DAY).toISOString() }, "jo");
    const guess: Detector = { id: "guess", inspect: () => ({ detector: "guess", summary: "looks odd", score: 50 }) };
    const blocklist = new MemoryBlocklist();
    const engine = new HoneypotEngine({ enricher: null, detectors: [guess], blocklist, store: withSuppressions(new MemoryStore(), triage), policy: () => "block" });
    const result = await engine.evaluate(facts({ path: "/x", ip: "203.0.113.51" }), { blockRequiresProof: true });
    expect(result.downgradedFrom).toBe("block");
    expect(blocklist.isBlocked("203.0.113.51")).toBe(false);
  });
});

describe("the alert flag", () => {
  it("keeps a suppressed incident out of every hub sink and counts it", () => {
    const hub = new NotificationHub({ dedupeWindowMs: 0 });
    const seen: NotifyEvent[] = [];
    hub.add({ id: "test", notify: (event) => void seen.push(event) });
    hub.publish(hit({ alert: false, suppressed: "r1" }));
    hub.publish(hit());
    expect(seen).toHaveLength(1);
    expect(hub.withheld).toBe(1);
  });

  it("keeps a suppressed incident out of webhooks attached to the broker directly", async () => {
    const posted: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      posted.push(url);
      return new Response("ok");
    });
    try {
      const dispatcher = new WebhookDispatcher({ webhooks: [{ url: "http://127.0.0.1:9/hook" }] });
      await dispatcher.deliverIncident(hit({ alert: false }));
      expect(posted).toHaveLength(0);
      await dispatcher.deliverIncident(hit());
      expect(posted).toHaveLength(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("the triage service", () => {
  const make = (log: OperatorAction[] = [], clock = new ManualClock(Date.parse("2026-06-01T00:00:00Z"))) =>
    new TriageService({ store: new MemoryTriageStore(), operatorLog: { record: (a) => void log.push(a) }, clock, maxComments: 2, maxCommentChars: 20 });

  it("answers an untouched incident as new, and records every change under its actor", async () => {
    const log: OperatorAction[] = [];
    const triage = make(log);
    const subject = incidentSubject(hit({ id: "i1" }));
    expect((await triage.get(subject)).status).toBe("new");
    const updated = await triage.update(subject, { status: "false_positive", owner: "jo" }, "analyst-key");
    expect(updated).toMatchObject({ status: "false_positive", owner: "jo", detector: "decoy-path", ip: "203.0.113.7", updatedBy: "analyst-key" });
    await triage.update(subject, { owner: null }, "analyst-key");
    expect((await triage.get(subject)).owner).toBeUndefined();
    expect(log.map((e) => [e.actor, e.action, e.target])).toEqual([
      ["analyst-key", "triage.update", "incident:i1"],
      ["analyst-key", "triage.update", "incident:i1"],
    ]);
    expect(log[0]?.detail).toMatchObject({ before: { status: "new" }, after: { status: "false_positive", owner: "jo" } });
  });

  it("refuses bad patches by name", () => {
    expect(() => TriageService.parsePatch({ status: "closed" })).toThrow(TriageError);
    expect(() => TriageService.parsePatch({})).toThrow(/nothing to change/);
    expect(() => TriageService.parsePatch({ owner: "x".repeat(300) })).toThrow(/longer than/);
    expect(TriageService.parsePatch({ owner: "  jo\u0007 " })).toEqual({ owner: "jo" });
  });

  it("bounds comments in count and length, refusing rather than dropping", async () => {
    const log: OperatorAction[] = [];
    const triage = make(log);
    const subject = caseSubject("ip:203.0.113.7")!;
    await triage.comment(subject, "first", "jo");
    await expect(triage.comment(subject, "x".repeat(21), "jo")).rejects.toThrow(/at most 20/);
    await expect(triage.comment(subject, "   ", "jo")).rejects.toThrow(/empty/);
    const second = await triage.comment(subject, "<b>bold</b>", "jo");
    // Stored as typed: escaping is the renderer's job, and every renderer uses textContent.
    expect(second.comments[1]?.text).toBe("<b>bold</b>");
    await expect(triage.comment(subject, "third", "jo")).rejects.toThrow(/already has 2 comments/);
    // The log says somebody commented, never what.
    expect(JSON.stringify(log)).not.toContain("bold");
  });

  it("refuses out-of-range caps rather than clamping them", () => {
    expect(() => new TriageService({ store: new MemoryTriageStore(), maxComments: TRIAGE_LIMITS.maxComments + 1 })).toThrow(/maxComments/);
  });

  it("changes many incidents with one operator-log entry, within the bulk cap", async () => {
    const log: OperatorAction[] = [];
    const triage = make(log);
    const subjects = ["a", "b", "c"].map((id) => incidentSubject(hit({ id })));
    expect(await triage.bulk(subjects, { status: "acknowledged" }, "jo")).toEqual({ updated: 3 });
    expect(log.filter((e) => e.action === "triage.bulk")).toHaveLength(1);
    expect(triage.counters().open).toBe(3);
    await expect(triage.bulk([], { status: "resolved" }, "jo")).rejects.toThrow(/no incidents/);
  });

  it("counts status changes per detector for the false-positive rate, and exposes them", async () => {
    const triage = make();
    await triage.update(incidentSubject(hit({ id: "a" })), { status: "false_positive" }, "jo");
    await triage.update(incidentSubject(hit({ id: "b" })), { status: "resolved" }, "jo");
    const text = triage.metricsText();
    expect(text).toContain('hackerpot_triage_total{detector="decoy-path",status="false_positive"} 1');
    expect(text).toContain('hackerpot_triage_total{detector="decoy-path",status="resolved"} 1');
    expect(text).toContain("hackerpot_triage_open 0");
    expect(text).toContain("hackerpot_triage_suppressed_total 0");
  });

  it("validates suppressions: detector, reason and a bounded expiry are required", () => {
    const triage = make();
    const soon = new Date(Date.parse("2026-06-02T00:00:00Z")).toISOString();
    expect(() => triage.parseSuppression({ reason: "r", expiresAt: soon })).toThrow(/detector is required/);
    expect(() => triage.parseSuppression({ detector: "d", expiresAt: soon })).toThrow(/reason is required/);
    expect(() => triage.parseSuppression({ detector: "d", reason: "r" })).toThrow(/expiresAt is required/);
    expect(() => triage.parseSuppression({ detector: "d", reason: "r", expiresAt: "2026-05-01T00:00:00Z" })).toThrow(/past/);
    expect(() => triage.parseSuppression({ detector: "d", reason: "r", expiresAt: "2027-06-01T00:00:00Z" })).toThrow(/at most 90 days/);
    expect(() => triage.parseSuppression({ detector: "d", reason: "r", expiresAt: soon, address: "10.0.0.0/33" })).toThrow(/not an IP/);
    expect(() => triage.parseSuppression({ detector: "d", reason: "r", expiresAt: soon, path: "wp-login" })).toThrow(/does not start/);
    expect(triage.parseSuppression({ detector: "d", reason: "r", expiresAt: soon, path: "/wp-*", address: "203.0.113.0/24" })).toMatchObject({ path: "/wp-*", address: "203.0.113.0/24" });
  });

  it("caps the number of live suppressions, and sweeps expired ones with an operator-log entry", async () => {
    const log: OperatorAction[] = [];
    const clock = new ManualClock(Date.parse("2026-06-01T00:00:00Z"));
    const triage = new TriageService({ store: new MemoryTriageStore(), operatorLog: { record: (a) => void log.push(a) }, clock, maxSuppressions: 1 });
    const input = { detector: "decoy-path", reason: "ours", expiresAt: "2026-06-02T00:00:00.000Z" };
    const created = await triage.suppress(input, "admin");
    await expect(triage.suppress(input, "admin")).rejects.toThrow(/already 1 suppressions/);
    expect(triage.counters().suppressions).toBe(1);
    clock.advance(2 * DAY);
    expect(await triage.sweep()).toEqual({ suppressions: 1, records: 0 });
    expect(log.map((e) => e.action)).toEqual(["triage.suppress", "triage.suppression-expired"]);
    expect(log[1]).toMatchObject({ actor: "system", target: created.id });
    const h = hit();
    triage.mark(h);
    expect(h.suppressed).toBeUndefined();
  });

  it("removes a suppression and stops matching at once", async () => {
    const triage = make();
    const created = await triage.suppress({ detector: "decoy-path", reason: "ours", expiresAt: "2026-06-05T00:00:00.000Z" }, "admin");
    const marked = hit();
    triage.mark(marked);
    expect(marked.alert).toBe(false);
    expect(await triage.unsuppress(created.id, "admin")).toBe(true);
    const after = hit();
    triage.mark(after);
    expect(after.alert).toBeUndefined();
  });

  it("drops records past retention on a sweep", async () => {
    const clock = new ManualClock(Date.parse("2026-06-01T00:00:00Z"));
    const triage = new TriageService({ store: new MemoryTriageStore(), clock, retentionMs: DAY });
    await triage.update(incidentSubject(hit({ id: "old" })), { status: "acknowledged" }, "jo");
    clock.advance(2 * DAY);
    await triage.update(incidentSubject(hit({ id: "new" })), { status: "acknowledged" }, "jo");
    expect(await triage.sweep()).toEqual({ suppressions: 0, records: 1 });
    expect((await triage.list()).map((r) => r.target)).toEqual(["incident:new"]);
  });

  it("filters listings by status, owner and kind", async () => {
    const triage = make();
    await triage.update(incidentSubject(hit({ id: "a" })), { status: "acknowledged", owner: "jo" }, "jo");
    await triage.update(incidentSubject(hit({ id: "b" })), { status: "resolved" }, "jo");
    await triage.update(caseSubject("actor:fp1")!, { status: "acknowledged" }, "jo");
    expect((await triage.list({ owner: "jo" })).map((r) => r.target)).toEqual(["incident:a"]);
    expect((await triage.list({ owner: "" })).map((r) => r.target).sort()).toEqual(["case:actor:fp1", "incident:b"]);
    expect((await triage.list({ kind: "case" })).map((r) => r.target)).toEqual(["case:actor:fp1"]);
    expect((await triage.list({ status: "resolved" }))[0]).toMatchObject({ target: "incident:b", commentCount: 0 });
  });

  it("fails open when a store refuses at startup", async () => {
    const errors: Error[] = [];
    const broken = new MemoryTriageStore();
    broken.suppressions = () => {
      throw new Error("redis down");
    };
    const triage = new TriageService({ store: broken, onError: (e) => void errors.push(e) });
    await triage.start();
    await triage.close();
    expect(errors[0]?.message).toBe("redis down");
  });
});

describe("erasure reaches triage", () => {
  it("erases and exports triage records and exact-address suppressions with the hits", async () => {
    const triage = new TriageService({ store: new MemoryTriageStore() });
    await triage.update(incidentSubject(hit({ id: "a", ip: "203.0.113.7" })), { status: "acknowledged" }, "jo");
    await triage.comment(caseSubject("ip:203.0.113.7")!, "seen before", "jo");
    await triage.update(incidentSubject(hit({ id: "b", ip: "198.51.100.1" })), { status: "acknowledged" }, "jo");
    await triage.suppress({ detector: "decoy-path", reason: "ours", address: "203.0.113.7", expiresAt: new Date(Date.now() + DAY).toISOString() }, "jo");
    await triage.suppress({ detector: "decoy-path", reason: "range", address: "203.0.113.0/24", expiresAt: new Date(Date.now() + DAY).toISOString() }, "jo");
    const subjects = new SubjectRequests({ store: new MemoryStore(), triage });
    const exported = await subjects.export("203.0.113.7");
    expect(exported.triage?.map((r) => r.target).sort()).toEqual(["case:ip:203.0.113.7", "incident:a"]);
    const report = await subjects.erase("203.0.113.7");
    expect(report.stores.find((s) => s.store === "triage")).toMatchObject({ removed: 3 });
    expect((await triage.list()).map((r) => r.target)).toEqual(["incident:b"]);
    // A range is about a network, not a person, and stays.
    expect((await triage.suppressions()).map((r) => r.address)).toEqual(["203.0.113.0/24"]);
  });

  it("finds records made from pseudonymised incidents by the token", async () => {
    const pseudonymizer = new Pseudonymizer({ key: "a-pseudonym-key-of-thirty-two-chars!" });
    const token = pseudonymizer.pseudonym("203.0.113.7");
    const triage = new TriageService({ store: new MemoryTriageStore() });
    await triage.update(incidentSubject(hit({ id: "a", ip: token })), { status: "acknowledged" }, "jo");
    const report = await new SubjectRequests({ store: new MemoryStore(), triage, pseudonymizer }).erase("203.0.113.7");
    expect(report.stores.find((s) => s.store === "triage")?.removed).toBe(1);
    expect(report.subject).toBe(token);
  });
});
