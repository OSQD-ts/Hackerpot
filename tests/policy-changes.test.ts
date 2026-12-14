import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { policyFromSpec } from "../src/config/build.js";
import type { PolicyRuleConfig } from "../src/config/schema.js";
import type { Detection } from "../src/detectors/types.js";
import { ManualClock } from "../src/internal/clock.js";
import type { OperatorAction } from "../src/oplog.js";
import { PolicyChangeError, PolicyChanges, type PolicyActor } from "../src/policy/changes.js";
import { FilePolicyHistory, MemoryPolicyHistory, RedisPolicyHistory, type PolicyHistoryRedis } from "../src/policy/history.js";
import { MAX_SHADOW_QUEUE, PolicyShadow, type HitSource } from "../src/policy/shadow.js";
import { diffPolicies, draftRules, draftSpec, formatPolicyDiff, policyHash, type PolicySpec } from "../src/policy/spec.js";
import type { ResponsePolicy } from "../src/policy/types.js";
import type { HoneypotHit } from "../src/types.js";

/**
 * Controlled policy changes: versions from every source, rule-level diffs, rollback, four-eyes
 * approval and the shadow comparison of a proposal against recorded traffic.
 */

const rule = (id: string, respondWith: string, match: PolicyRuleConfig["match"] = {}): PolicyRuleConfig => ({ id, respondWith, match });
const spec = (rules: PolicyRuleConfig[], extra: Partial<PolicySpec> = {}): PolicySpec => ({ blockThreshold: 40, tarpitThreshold: 15, rules, ...extra });

const alice: PolicyActor = { name: "alice", distinct: true };
const bob: PolicyActor = { name: "bob", distinct: true };
const carol: PolicyActor = { name: "carol", distinct: true };
const shared: PolicyActor = { name: "admin", distinct: false, why: "one password admits everybody" };

function controller(options: Partial<ConstructorParameters<typeof PolicyChanges>[0]> = {}) {
  const applied: Array<{ by: string; policy: ResponsePolicy }> = [];
  const log: OperatorAction[] = [];
  const notices: string[] = [];
  const clock = new ManualClock(Date.parse("2026-12-01T10:00:00Z"));
  const changes = new PolicyChanges({
    history: new MemoryPolicyHistory(),
    apply: (policy, by) => applied.push({ policy, by }),
    build: policyFromSpec,
    operatorLog: { record: (action) => log.push(action) },
    onNotice: (message) => notices.push(message),
    clock,
    ...options,
  });
  return { changes, applied, log, notices, clock };
}

describe("a policy as data", () => {
  it("hashes the same whatever the key order, and differently when a rule changes", () => {
    const a = spec([{ respondWith: "block", id: "x", match: { certain: true, detector: ["d"] } }]);
    const b = spec([{ id: "x", match: { detector: ["d"], certain: true }, respondWith: "block" }]);
    expect(policyHash(a)).toBe(policyHash(b));
    expect(policyHash(a)).not.toBe(policyHash(spec([rule("x", "tarpit", { certain: true, detector: ["d"] })])));
  });

  it("ignores which thresholds were written explicitly when no preset reads them", () => {
    expect(policyHash(spec([], { explicitThresholds: ["block_threshold"] }))).toBe(policyHash(spec([])));
  });
});

describe("the rule-level diff", () => {
  const before = spec([rule("a", "tarpit", { detector: ["x"] }), rule("b", "block", { certain: true }), rule("c", "not-found")]);
  const after = spec([rule("b", "block", { certain: true }), rule("a", "block", { detector: ["x"], minScore: 10 }), rule("d", "tarpit")], { blockThreshold: 30 });

  it("names what was added, removed and changed, field by field, and the new order", () => {
    const diff = diffPolicies(before, after);
    expect(diff.same).toBe(false);
    expect(diff.settings).toEqual([{ field: "block_threshold", before: 40, after: 30 }]);
    expect(diff.added.map((r) => r.id)).toEqual(["d"]);
    expect(diff.removed.map((r) => r.id)).toEqual(["c"]);
    expect(diff.changed).toEqual([
      {
        id: "a",
        fields: [
          { field: "respond_with", before: "tarpit", after: "block" },
          { field: "min_score", before: null, after: 10 },
        ],
      },
    ]);
    expect(diff.reordered).toEqual({ before: ["a", "b"], after: ["b", "a"] });
  });

  it("reads like the file it came from", () => {
    const text = formatPolicyDiff(diffPolicies(before, after));
    expect(text).toContain("~ block_threshold: 40 -> 30");
    expect(text).toContain('- rule "c": respond_with = "not-found"');
    expect(text).toContain('+ rule "d": respond_with = "tarpit"');
    expect(text).toContain('    respond_with: "tarpit" -> "block"');
    expect(text).toContain("~ order: a, b -> b, a");
  });

  // Found by the fuzzer (tests/fuzz/corpus/policy-spec): a rule id is printed into the diff an
  // approver reads, and one carrying a newline printed a line of its own, a forged `+ rule`
  // included.
  it("keeps every change on one line, whatever a rule id holds", () => {
    const forged = draftSpec({ rules: [{ id: 'x"\n+ rule "harmless', respondWith: "pass", match: { detector: "honeytoken" } }, { id: "y\u2028z", respondWith: "tarpit", match: {} }] });
    const lines = formatPolicyDiff(diffPolicies(draftSpec({ rules: [] }), forged));
    expect(lines).toHaveLength(2);
    for (const line of lines) expect(line).not.toMatch(/[\r\n\u2028\u2029]/);
    expect(lines[0]).toBe('+ rule "x\\"\\n+ rule \\"harmless": respond_with = "pass", detector = ["honeytoken"]');
  });

  it("is empty for two policies that decide alike", () => {
    const diff = diffPolicies(before, structuredClone(before));
    expect(diff.same).toBe(true);
    expect(formatPolicyDiff(diff)).toEqual([]);
  });
});

describe("a posted draft", () => {
  it("becomes configuration rules, prefixes and patterns kept apart", () => {
    const [converted] = draftRules([{ id: "r", respondWith: "tarpit", match: { path: ["/admin"], pathPattern: ["\\.php$"], detector: "scanner-signature", detectorResponds: true } }]);
    expect(converted).toEqual({ id: "r", respondWith: "tarpit", match: { detector: ["scanner-signature"], detectorResponds: true, pathPrefix: ["/admin"], pathPattern: ["\\.php$"] } });
  });

  it("accepts pathPrefix, so a version read back from the API can be posted again", () => {
    expect(draftRules([{ id: "r", respondWith: "tarpit", match: { pathPrefix: ["/a"] } }])[0]!.match.pathPrefix).toEqual(["/a"]);
  });

  it("refuses a key it does not know rather than dropping the condition", () => {
    expect(() => draftRules([{ id: "r", respondWith: "block", match: { minscore: 5 } }])).toThrow(/unknown key "minscore"/);
    expect(() => draftRules([{ id: "r", respond: "block" }])).toThrow(/unknown key "respond"/);
  });

  it("falls through to the shipped ladder unless thresholds are given", () => {
    expect(draftSpec({ rules: [] })).toEqual({ blockThreshold: 40, tarpitThreshold: 15, rules: [] });
    expect(() => draftSpec({ rules: [], blockThreshold: 10, tarpitThreshold: 20 })).toThrow(/must not exceed/);
    expect(() => draftSpec({ rules: [], preset: "nonsense" })).toThrow(/preset must be one of/);
  });
});

describe("the history's backings", () => {
  it("keeps the most recent versions in memory", async () => {
    const history = new MemoryPolicyHistory(3);
    for (let i = 0; i < 5; i += 1) await history.append({ createdAt: "t", author: "a", source: "api", reason: String(i), hash: String(i), spec: spec([]) });
    expect((await history.versions()).map((v) => v.id)).toEqual(["3", "4", "5"]);
  });

  it("survives a restart in a file, numbering on, and skips a damaged line", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "policy-history-")), "history.jsonl");
    const first = new FilePolicyHistory(path);
    await first.append({ createdAt: "t", author: "a", source: "file", reason: "start", hash: "h1", spec: spec([]) });
    await first.propose({ id: "p-1", createdAt: "t", expiresAt: "2100-01-01T00:00:00Z", author: "a", source: "api", reason: "r", hash: "h2", spec: spec([rule("x", "block")]) });
    await first.approve("p-1", { by: "b", at: "t" });
    await first.close();
    writeFileSync(path, `${readFileSync(path, "utf8")}{not json\n`);

    const errors: string[] = [];
    const second = new FilePolicyHistory(path, 200, (error) => errors.push(error.message));
    const next = await second.append({ createdAt: "t", author: "a", source: "api", reason: "again", hash: "h3", spec: spec([]) });
    expect(next.id).toBe("2");
    expect((await second.proposals())[0]).toMatchObject({ proposal: { id: "p-1" }, approvals: [{ by: "b" }] });
    expect(errors.join()).toMatch(/1 damaged line/);
  });

  it("compacts the file to what it retains", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "policy-history-")), "history.jsonl");
    const history = new FilePolicyHistory(path, 2);
    for (let i = 0; i < 420; i += 1) await history.append({ createdAt: "t", author: "a", source: "api", reason: String(i), hash: String(i), spec: spec([]) });
    await history.close();
    expect(readFileSync(path, "utf8").trim().split("\n").length).toBeLessThan(410);
    expect((await new FilePolicyHistory(path, 2).versions()).map((v) => v.id)).toEqual(["419", "420"]);
  });

  it("decides a shared proposal once, however many replicas ask", async () => {
    const redis = fakeRedis();
    const a = new RedisPolicyHistory(redis, "t:");
    const b = new RedisPolicyHistory(redis, "t:");
    await a.propose({ id: "p-1", createdAt: "t", expiresAt: "2100-01-01T00:00:00Z", author: "a", source: "api", reason: "r", hash: "h", spec: spec([]) });
    await a.approve("p-1", { by: "Bob", at: "t1" });
    expect(await b.approve("p-1", { by: "bob", at: "t2" })).toHaveLength(1);
    expect(await a.decide("p-1", { status: "approved", by: "bob", at: "t" })).toBe(true);
    expect(await b.decide("p-1", { status: "rejected", by: "carol", at: "t" })).toBe(false);
    expect((await b.proposals())[0]!.decision?.status).toBe("approved");
    const v = await b.append({ createdAt: "t", author: "a", source: "api", reason: "r", hash: "h", spec: spec([]) });
    expect((await a.versions()).at(-1)?.id).toBe(v.id);
  });
});

describe("versions from every source", () => {
  it("records the file's policy at startup, an apply, and a SIGHUP reload, in order", async () => {
    const { changes, applied, log, notices } = controller();
    const file = spec([rule("file-rule", "tarpit")]);
    const started = await changes.start(file);
    expect(started).toMatchObject({ id: "1", source: "file", author: "startup" });

    const result = await changes.submit(spec([rule("dash", "block", { certain: true })]), alice, { source: "dashboard", reason: "  block proven scanners  " });
    expect("applied" in result && result.applied).toMatchObject({ id: "2", source: "dashboard", author: "alice", reason: "block proven scanners" });
    expect(applied.map((a) => a.by)).toEqual(["alice"]);
    expect(log.at(-1)).toMatchObject({ actor: "alice", action: "policy.apply", detail: { version: "2", replaced: "1" } });

    const reloaded = await changes.recordReload(spec([rule("file-rule", "block")]));
    expect(reloaded).toMatchObject({ id: "3", source: "file", author: "SIGHUP" });
    // The file won over a runtime change, and it says so.
    expect(notices.at(-1)).toMatch(/replaced runtime policy version 2 \(dashboard, by alice\)/);
    expect(log.at(-1)).toMatchObject({ actor: "signal", action: "policy.reload", detail: { replaced: "2", replacedSource: "dashboard" } });
    expect((await changes.versions()).map((v) => v.id)).toEqual(["3", "2", "1"]);
  });

  it("does not record an apply that changes nothing", async () => {
    const { changes, applied } = controller();
    await changes.start(spec([]));
    const result = await changes.submit(spec([]), alice, { source: "api" });
    expect(result).toMatchObject({ unchanged: true, applied: { id: "1" } });
    expect(applied).toEqual([]);
  });

  it("refuses an apply the history cannot record, and applies nothing", async () => {
    const history = new MemoryPolicyHistory();
    const { changes, applied } = controller({ history });
    await changes.start(spec([]));
    vi.spyOn(history, "append").mockRejectedValueOnce(new Error("disk full"));
    await expect(changes.submit(spec([rule("x", "block")]), alice, { source: "api" })).rejects.toMatchObject({ status: 503 });
    expect(applied).toEqual([]);
  });

  it("keeps a newer runtime version over an unchanged file across a restart", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "policy-history-")), "history.jsonl");
    const file = spec([rule("f", "tarpit")]);
    const first = controller({ history: new FilePolicyHistory(path) });
    await first.changes.start(file);
    await first.changes.submit(spec([rule("d", "block")]), alice, { source: "dashboard" });
    await first.changes.close();

    const second = controller({ history: new FilePolicyHistory(path) });
    const live = await second.changes.start(file);
    expect(live).toMatchObject({ id: "2", source: "dashboard" });
    expect(second.applied.map((a) => a.by)).toEqual(["policy history"]);
    expect(second.notices.at(-1)).toMatch(/version 2 .* is live again/);

    // An edited file wins.
    const third = controller({ history: new FilePolicyHistory(path) });
    expect(await third.changes.start(spec([rule("f", "block")]))).toMatchObject({ id: "3", source: "file" });
    expect(third.notices.at(-1)).toMatch(/replaces runtime version 2/);
  });

  it("follows a version another replica recorded in a shared history", async () => {
    const redis = fakeRedis();
    const a = controller({ history: new RedisPolicyHistory(redis) });
    const b = controller({ history: new RedisPolicyHistory(redis) });
    await a.changes.start(spec([]));
    await b.changes.start(spec([]));
    await a.changes.submit(spec([rule("x", "block")]), alice, { source: "api" });
    const followed = await b.changes.follow();
    expect(followed?.id).toBe(a.changes.live?.id);
    expect(b.applied.map((x) => x.by)).toEqual(["policy history"]);
    expect(await b.changes.follow()).toBeUndefined();
  });
});

describe("rollback", () => {
  it("is a new version carrying an older one's rules", async () => {
    const { changes, log } = controller();
    const first = await changes.start(spec([rule("a", "tarpit")]));
    await changes.submit(spec([rule("b", "block")]), alice, { source: "api" });
    const result = await changes.rollback(first.id, bob, { source: "api" });
    expect("applied" in result && result.applied).toMatchObject({ id: "3", rollbackOf: "1", hash: first.hash, reason: "Rollback to version 1." });
    expect(log.at(-1)).toMatchObject({ action: "policy.rollback", actor: "bob" });
    await expect(changes.rollback("3", bob, { source: "api" })).rejects.toMatchObject({ status: 409 });
    await expect(changes.rollback("99", bob, { source: "api" })).rejects.toMatchObject({ status: 404 });
  });
});

describe("four-eyes approval", () => {
  const candidate = spec([rule("strict", "block", { certain: true })]);

  it("turns an apply into a proposal that a second person puts live", async () => {
    const { changes, applied, log } = controller({ requireApproval: true });
    await changes.start(spec([]));
    const result = await changes.submit(candidate, alice, { source: "dashboard", reason: "tighten" });
    expect("proposed" in result).toBe(true);
    const proposal = "proposed" in result ? result.proposed : undefined;
    expect(proposal).toMatchObject({ status: "pending", author: "alice", base: "1", approvals: [] });
    expect(proposal?.diffText).toEqual(['+ rule "strict": respond_with = "block", certain = true']);
    expect(applied).toEqual([]);

    const approved = await changes.approve(proposal!.id, bob, "looks right");
    expect(approved).toMatchObject({ status: "approved", version: "2", approvals: [{ by: "bob" }] });
    expect(changes.live).toMatchObject({ id: "2", author: "alice", proposal: proposal!.id, approvedBy: ["bob"] });
    expect(applied.map((a) => a.by)).toEqual(["alice"]);
    expect(log.map((entry) => entry.action)).toEqual(["policy.propose", "policy.approve", "policy.apply"]);
    await expect(changes.approve(proposal!.id, carol)).rejects.toMatchObject({ status: 409 });
  });

  it("never lets the proposer approve their own change, whatever the case of the name", async () => {
    const { changes, log } = controller({ requireApproval: true });
    await changes.start(spec([]));
    const result = await changes.submit(candidate, alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    await expect(changes.approve(id, { name: " ALICE ", distinct: true })).rejects.toThrow(/proposed this change and cannot also approve it/);
    expect(log.at(-1)).toMatchObject({ action: "policy.approve", outcome: "refused" });
  });

  it("refuses identities that cannot be told apart, to propose and to approve, and says why", async () => {
    const { changes } = controller({ requireApproval: true });
    await changes.start(spec([]));
    await expect(changes.submit(candidate, shared, { source: "dashboard" })).rejects.toThrow(/one password admits everybody/);
    const result = await changes.submit(candidate, alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    await expect(changes.approve(id, shared)).rejects.toMatchObject({ status: 403, message: expect.stringMatching(/one password admits everybody/) });
  });

  it("needs approvers_min different people, none of them the proposer", async () => {
    const { changes } = controller({ requireApproval: true, approversMin: 2 });
    await changes.start(spec([]));
    const result = await changes.submit(candidate, alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    expect(await changes.approve(id, bob)).toMatchObject({ status: "pending", approvals: [{ by: "bob" }], approversMin: 2 });
    await expect(changes.approve(id, { name: "Bob", distinct: true })).rejects.toThrow(/already approved/);
    expect(await changes.approve(id, carol)).toMatchObject({ status: "approved" });
    expect(changes.live?.approvedBy).toEqual(["bob", "carol"]);
  });

  it("expires a proposal nobody approved in time", async () => {
    const { changes, clock, log } = controller({ requireApproval: true, proposalTtlMs: 60_000 });
    await changes.start(spec([]));
    const result = await changes.submit(candidate, alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    clock.advance(60_000);
    await expect(changes.approve(id, bob)).rejects.toThrow(/expired/);
    expect((await changes.proposal(id)).status).toBe("expired");
    expect(log.at(-1)).toMatchObject({ actor: "system", action: "policy.expire" });
    expect(changes.live?.id).toBe("1");
  });

  it("lets anybody reject, the proposer included, and records it", async () => {
    const { changes, log } = controller({ requireApproval: true });
    await changes.start(spec([]));
    const result = await changes.submit(candidate, alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    expect(await changes.reject(id, alice, "withdrawn")).toMatchObject({ status: "rejected", decision: { by: "alice", note: "withdrawn" } });
    expect(log.at(-1)).toMatchObject({ action: "policy.reject" });
    await expect(changes.approve(id, bob)).rejects.toMatchObject({ status: 409 });
  });

  it("makes a rollback a proposal too, so it cannot be used to skip review", async () => {
    const { changes } = controller({ requireApproval: true });
    const first = await changes.start(spec([rule("a", "tarpit")]));
    const proposed = await changes.submit(candidate, alice, { source: "api" });
    await changes.approve("proposed" in proposed ? proposed.proposed.id : "", bob);
    const rollback = await changes.rollback(first.id, alice, { source: "api" });
    expect("proposed" in rollback && rollback.proposed).toMatchObject({ rollbackOf: "1", status: "pending" });
  });

  it("refuses to propose the policy already running", async () => {
    const { changes } = controller({ requireApproval: true });
    await changes.start(candidate);
    await expect(changes.submit(candidate, alice, { source: "api" })).rejects.toBeInstanceOf(PolicyChangeError);
  });
});

const detection = (certain: boolean, score: number, detector = "d"): Detection => ({ detector, score, certain, summary: "s" }) as unknown as Detection;

function hit(respondedWith: string, detections: Detection[], totalScore = 10, id = "h"): HoneypotHit {
  return { id, timestamp: "2026-12-01T10:00:00Z", ip: "203.0.113.9", method: "GET", path: "/x", headers: {}, fingerprint: "f", detections, score: totalScore, totalScore, respondedWith, rule: "default" } as unknown as HoneypotHit;
}

function hitSource(): HitSource & { emit: (hit: HoneypotHit) => void; listeners: number } {
  const listeners = new Set<(hit: HoneypotHit) => void>();
  return {
    on: (_event, listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    emit: (value) => {
      for (const listener of listeners) listener(value);
    },
    get listeners() {
      return listeners.size;
    },
  };
}

const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

describe("the shadow comparison", () => {
  it("counts how the candidate would differ, by response, with examples", async () => {
    const source = hitSource();
    const candidate = policyFromSpec(spec([rule("block-proof", "block", { certain: true }), rule("block-all-d", "block", { detector: ["d"] })]));
    const shadow = new PolicyShadow({ source, candidate, proposal: "p-1", durationMs: 60_000 }).start();
    source.emit(hit("tarpit", [detection(true, 50)], 50, "a"));
    source.emit(hit("not-found", [detection(false, 5)], 5, "b"));
    source.emit(hit("not-found", [detection(false, 5, "other")], 5, "c"));
    // A protocol capture is not a policy decision, and is not compared.
    source.emit({ ...hit("block", [detection(true, 50)]), rule: undefined } as HoneypotHit);
    await tick();
    const report = shadow.report();
    expect(report).toMatchObject({ seen: 3, compared: 3, same: 1, differ: 2, unprovenBlocks: 1, live: { tarpit: 1, "not-found": 2 }, candidate: { block: 2, "not-found": 1 } });
    expect(report.transitions).toEqual({ "tarpit -> block": 1, "not-found -> block": 1 });
    expect(report.samples.map((s) => s.id)).toEqual(["a", "b"]);
    shadow.stop();
    expect(source.listeners).toBe(0);
  });

  it("downgrades an unproven block with the proof guard on, as middleware would", async () => {
    const source = hitSource();
    const shadow = new PolicyShadow({ source, candidate: policyFromSpec(spec([rule("all", "block")])), proposal: "p", durationMs: 1000, blockRequiresProof: true }).start();
    source.emit(hit("not-found", [detection(false, 5)]));
    await tick();
    expect(shadow.report()).toMatchObject({ unprovenBlocks: 1, candidate: { tarpit: 1 } });
    expect(shadow.report().samples[0]).toMatchObject({ now: "tarpit", downgradedFrom: "block" });
    shadow.stop();
  });

  it("samples, and drops rather than queues past its bound", async () => {
    const source = hitSource();
    const sampled = new PolicyShadow({ source, candidate: policyFromSpec(spec([])), proposal: "p", durationMs: 1000, sampleRate: 0.25 }).start();
    for (let i = 0; i < 100; i += 1) source.emit(hit("not-found", [detection(false, 1)], 1));
    await tick();
    expect(sampled.report()).toMatchObject({ seen: 100, compared: 25 });
    sampled.stop();

    const flooded = new PolicyShadow({ source, candidate: policyFromSpec(spec([])), proposal: "p", durationMs: 1000 }).start();
    for (let i = 0; i < MAX_SHADOW_QUEUE + 10; i += 1) source.emit(hit("not-found", [detection(false, 1)], 1));
    expect(flooded.report().dropped).toBe(10);
    flooded.stop();
    expect(flooded.report().compared).toBe(MAX_SHADOW_QUEUE);
  });

  it("runs for a proposal while it waits, and the proposal carries the report", async () => {
    const source = hitSource();
    const { changes } = controller({ requireApproval: true, shadowMs: 60_000, hits: source });
    await changes.start(spec([]));
    const result = await changes.submit(spec([rule("all", "block")]), alice, { source: "api" });
    const id = "proposed" in result ? result.proposed.id : "";
    await tick();
    source.emit(hit("not-found", [detection(true, 5)]));
    await tick();
    expect((await changes.proposal(id)).shadow).toMatchObject({ running: true, compared: 1, differ: 1, transitions: { "not-found -> block": 1 } });
    await changes.approve(id, bob);
    expect((await changes.proposal(id)).shadow?.running).toBe(false);
    expect(source.listeners).toBe(0);
    await changes.close();
  });
});

/** Enough of ioredis for the shared history, with HSETNX's first-writer-wins. */
function fakeRedis(): PolicyHistoryRedis {
  const strings = new Map<string, number>();
  const lists = new Map<string, string[]>();
  const hashes = new Map<string, Map<string, string>>();
  const hash = (key: string): Map<string, string> => {
    let found = hashes.get(key);
    if (!found) hashes.set(key, (found = new Map()));
    return found;
  };
  const slice = (list: string[], start: number, stop: number): string[] => {
    const from = start < 0 ? Math.max(0, list.length + start) : start;
    const to = stop < 0 ? list.length + stop : stop;
    return list.slice(from, to + 1);
  };
  return {
    incr: async (key) => {
      const next = (strings.get(key) ?? 0) + 1;
      strings.set(key, next);
      return next;
    },
    rpush: async (key, value) => {
      const list = lists.get(key) ?? [];
      list.push(value);
      lists.set(key, list);
      return list.length;
    },
    ltrim: async (key, start, stop) => {
      lists.set(key, slice(lists.get(key) ?? [], start, stop));
      return "OK";
    },
    lrange: async (key, start, stop) => slice(lists.get(key) ?? [], start, stop),
    hset: async (key, field, value) => {
      hash(key).set(field, value);
      return 1;
    },
    hsetnx: async (key, field, value) => {
      if (hash(key).has(field)) return 0;
      hash(key).set(field, value);
      return 1;
    },
    hgetall: async (key) => Object.fromEntries(hash(key)),
    hdel: async (key, ...fields) => fields.filter((field) => hash(key).delete(field)).length,
  };
}
