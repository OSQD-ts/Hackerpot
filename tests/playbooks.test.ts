import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { describe, expect, it } from "vitest";
import { ManualClock } from "../src/internal/clock.js";
import type { OperatorAction } from "../src/oplog.js";
import { handlePlaybookRoute } from "../src/playbooks/routes.js";
import { loadPlaybookFiles, parsePlaybooks, triggerHitOf, triggerMatches, type Playbook } from "../src/playbooks/schema.js";
import { dryRunPlaybook, filePlaybookState, PlaybookService, redisPlaybookShared, type PlaybookEffects, type PlaybookServiceOptions, type PlaybookStateBackend } from "../src/playbooks/service.js";
import type { HoneypotHit } from "../src/types.js";

function hit(overrides: Partial<HoneypotHit> & { proof?: boolean } = {}): HoneypotHit {
  const { proof, ...rest } = overrides;
  return {
    id: "h1",
    timestamp: "2026-12-14T10:00:00.000Z",
    ip: "203.0.113.7",
    method: "GET",
    path: "/.env",
    headers: { cookie: "secret" },
    body: "password=hunter2",
    detections: [{ detector: "aws-credentials", summary: "replayed key", score: 50, ...(proof === false ? {} : { certain: true }) }],
    score: 50,
    totalScore: 80,
    respondedWith: "block",
    rule: "proof-block",
    ...rest,
  };
}

function playbooks(toml: string): Playbook[] {
  return parsePlaybooks(parseToml(toml) as Record<string, unknown>, "test.toml");
}

const BASIC = `
[[playbooks]]
name = "proof"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "lookup"
kind = "enrich"
[[playbooks.steps]]
id = "note"
kind = "annotate"
text = "playbook {playbook} saw {ip} on {path}"
`;

/** Effects that record every call. */
function recorder(overrides: Partial<PlaybookEffects> = {}): PlaybookEffects & { calls: string[] } {
  const calls: string[] = [];
  const effects: PlaybookEffects & { calls: string[] } = {
    calls,
    async enrich(ip) {
      calls.push(`enrich ${ip}`);
      return { category: "public", reputation: "malicious", apiKey: "should-not-show" };
    },
    async openCase(input, incident) {
      calls.push(`case ${input.title} ${incident.id}`);
      return { caseId: "c_0000000000000001" };
    },
    async commentCase(caseId, text) {
      calls.push(`comment ${caseId} ${text}`);
    },
    async updateCase(caseId, patch) {
      calls.push(`update ${caseId} ${JSON.stringify(patch)}`);
    },
    async nominateBlock(ip, by) {
      calls.push(`nominate ${ip} ${by}`);
      return { pending: "bp-1" };
    },
    async page(sink, _key, alert) {
      calls.push(`page ${sink} ${alert.title}`);
    },
    async annotate(h, text) {
      calls.push(`annotate ${h.id} ${text}`);
    },
    async webhook(url, _secret, body) {
      calls.push(`webhook ${url} ${JSON.parse(body).type}`);
      return { status: 200 };
    },
    async escalate(run) {
      calls.push(`escalate ${run.playbook} ${run.status}`);
    },
    ...overrides,
  };
  return effects;
}

function memoryState(): PlaybookStateBackend & { text: string | undefined } {
  const state = {
    text: undefined as string | undefined,
    async load() {
      return state.text;
    },
    async save(text: string) {
      state.text = text;
    },
  };
  return state;
}

function service(toml: string, options: Partial<PlaybookServiceOptions> = {}): { svc: PlaybookService; clock: ManualClock; log: OperatorAction[]; effects: PlaybookEffects & { calls: string[] } } {
  const clock = new ManualClock(Date.parse("2026-12-14T10:00:00Z"));
  const log: OperatorAction[] = [];
  const effects = (options.effects as PlaybookEffects & { calls: string[] }) ?? recorder();
  const svc = new PlaybookService({ playbooks: playbooks(toml), effects, clock, operatorLog: { record: (action) => log.push(action) }, ...options });
  return { svc, clock, log, effects };
}

async function settle(svc: PlaybookService, ticks = 3): Promise<void> {
  for (let i = 0; i < ticks; i += 1) {
    await svc.tick();
    await svc.idle();
  }
}

describe("playbook files", () => {
  it("parses a playbook with every step kind", () => {
    const [playbook] = playbooks(`
[[playbooks]]
name = "all"
description = "every kind"
[playbooks.trigger]
detector = ["aws-credentials"]
dedup_by = "actor"
dedup = "6h"
[[playbooks.steps]]
id = "lookup"
kind = "enrich"
reputation = false
[[playbooks.steps]]
id = "bad"
kind = "condition"
field = "steps.lookup.category"
equals = "public"
else = "continue"
[[playbooks.steps]]
id = "open"
kind = "case"
severity = "high"
tags = ["playbook"]
[[playbooks.steps]]
id = "comment"
kind = "case"
action = "comment"
text = "seen {detectors}"
[[playbooks.steps]]
id = "block"
kind = "block"
only_if = "bad"
approval = true
[[playbooks.steps]]
id = "page"
kind = "page"
sinks = ["pagerduty"]
[[playbooks.steps]]
id = "pause"
kind = "wait"
duration = "5m"
[[playbooks.steps]]
id = "tell"
kind = "webhook"
url = "https://hooks.example.test/x?token=abc"
secret = "s3cret"
retries = 2
on_failure = "continue"
`);
    expect(playbook!.steps.map((step) => step.kind)).toEqual(["enrich", "condition", "case", "case", "block", "page", "wait", "webhook"]);
    expect(playbook!.trigger.dedupSeconds).toBe(6 * 3600);
    expect(playbook!.steps[6]!.waitSeconds).toBe(300);
  });

  it("refuses what a file must not say", () => {
    const base = (steps: string, trigger = "proof = true") => `[[playbooks]]\nname = "x"\n[playbooks.trigger]\n${trigger}\n${steps}`;
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "enrich"', ""))).toThrow(/matches every incident/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "shell"\ncommand = "rm -rf /"'))).toThrow(/kind/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "enrich"\nurl = "https://x"'))).toThrow(/unknown key.*url/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "annotate"\ntext = "{env}"'))).toThrow(/not a placeholder/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "block"\nonly_if = "nope"'))).toThrow(/not an earlier condition step/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "case"\naction = "comment"\ntext = "x"'))).toThrow(/opens the case/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "condition"\nfield = "hit.ip"\nmatches = "(a+)+$"'))).toThrow(/matches/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "wait"\nduration = "30d"'))).toThrow(/7 days/);
    expect(() => playbooks(base('[[playbooks.steps]]\nid = "a"\nkind = "webhook"\nurl = "file:///etc/passwd"'))).toThrow(/http/);
  });

  it("reads files and directories, and refuses a name used twice", () => {
    const dir = mkdtempSync(join(tmpdir(), "hp-pb-"));
    writeFileSync(join(dir, "a.toml"), BASIC);
    writeFileSync(join(dir, "b.toml"), BASIC.replace('name = "proof"', 'name = "other"'));
    expect(loadPlaybookFiles([dir]).map((p) => p.name)).toEqual(["proof", "other"]);
    writeFileSync(join(dir, "c.toml"), BASIC);
    expect(() => loadPlaybookFiles([dir])).toThrow(/defined in both/);
  });
});

describe("trigger matching", () => {
  const [playbook] = playbooks(`
[[playbooks]]
name = "t"
[playbooks.trigger]
policy_rule = ["proof-block"]
action = ["block"]
detector = ["aws-credentials", "honeytoken"]
min_score = 50
proof = true
tenant = ["acme"]
[[playbooks.steps]]
id = "a"
kind = "enrich"
`);
  const acme = { sensor: { id: "s1", tenant: "acme" } } as Partial<HoneypotHit>;

  it("matches only when every criterion holds", () => {
    expect(triggerMatches(playbook!, triggerHitOf(hit(acme)))).toBe(true);
    expect(triggerMatches(playbook!, triggerHitOf(hit()))).toBe(false);
    expect(triggerMatches(playbook!, triggerHitOf(hit({ ...acme, proof: false })))).toBe(false);
    expect(triggerMatches(playbook!, triggerHitOf(hit({ ...acme, totalScore: 10 })))).toBe(false);
    expect(triggerMatches(playbook!, triggerHitOf(hit({ ...acme, rule: "default" })))).toBe(false);
    expect(triggerMatches(playbook!, triggerHitOf(hit({ ...acme, respondedWith: "tarpit" })))).toBe(false);
    expect(triggerMatches({ ...playbook!, enabled: false }, triggerHitOf(hit(acme)))).toBe(false);
  });

  it("keeps nothing of the request's headers or body", () => {
    const kept = JSON.stringify(triggerHitOf(hit()));
    expect(kept).not.toContain("hunter2");
    expect(kept).not.toContain("cookie");
  });
});

describe("running playbooks", () => {
  it("runs the steps in order, off the request path, and records every step redacted", async () => {
    const { svc, log, effects } = service(BASIC);
    svc.observe(hit());
    // observe only queues: nothing has run yet.
    expect(effects.calls).toEqual([]);
    await settle(svc);
    expect(effects.calls).toEqual(["enrich 203.0.113.7", "annotate h1 playbook proof saw 203.0.113.7 on /.env"]);
    const [run] = svc.listRuns();
    expect(run!.status).toBe("completed");
    expect(run!.steps.map((step) => step.status)).toEqual(["ok", "ok"]);
    expect(run!.steps[0]!.output).toMatchObject({ category: "public", apiKey: "[redacted]" });
    const actions = log.map((entry) => entry.action);
    expect(actions).toEqual(["playbook.run", "playbook.step", "playbook.step", "playbook.run"]);
    expect(JSON.stringify(log)).not.toContain("should-not-show");
    expect(log.at(-1)!.detail).toMatchObject({ phase: "finished", status: "completed" });
  });

  it("does not start a run for a suppressed incident, or one no playbook matches", async () => {
    const { svc } = service(BASIC);
    svc.observe(hit({ suppressed: "s1" }));
    svc.observe(hit({ proof: false }));
    await settle(svc);
    expect(svc.listRuns()).toEqual([]);
  });

  it("stops at a condition that does not hold, and skips only_if steps", async () => {
    const toml = `
[[playbooks]]
name = "c"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "lookup"
kind = "enrich"
[[playbooks.steps]]
id = "benign"
kind = "condition"
field = "steps.lookup.reputation"
equals = "benign"
else = "continue"
[[playbooks.steps]]
id = "block"
kind = "block"
only_if = "benign"
[[playbooks.steps]]
id = "high"
kind = "condition"
field = "hit.totalScore"
gte = 1000
[[playbooks.steps]]
id = "page"
kind = "page"
sinks = ["pagerduty"]
`;
    const { svc, effects } = service(toml);
    svc.observe(hit());
    await settle(svc);
    const [run] = svc.listRuns();
    expect(run!.status).toBe("stopped");
    expect(run!.steps.map((step) => step.status)).toEqual(["ok", "ok", "skipped", "ok", "pending"]);
    expect(effects.calls).toEqual(["enrich 203.0.113.7"]);
  });

  it("opens a case and comments on the same case", async () => {
    const { svc, effects } = service(`
[[playbooks]]
name = "cases"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "open"
kind = "case"
title = "Proof from {ip}"
[[playbooks.steps]]
id = "comment"
kind = "case"
action = "comment"
text = "nominating"
[[playbooks.steps]]
id = "update"
kind = "case"
action = "update"
status = "acknowledged"
`);
    svc.observe(hit());
    await settle(svc);
    expect(effects.calls).toEqual(["case Proof from 203.0.113.7 h1", "comment c_0000000000000001 nominating", 'update c_0000000000000001 {"status":"acknowledged"}']);
    expect(svc.listRuns()[0]!.caseId).toBe("c_0000000000000001");
  });
});

describe("approval gate", () => {
  const GATED = `
[[playbooks]]
name = "gated"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "block"
kind = "block"
approval = true
[[playbooks.steps]]
id = "note"
kind = "annotate"
text = "blocked"
`;

  it("waits for distinct named approvers, then runs the step", async () => {
    const { svc, effects, log } = service(GATED, { approversMin: 2 });
    svc.observe(hit());
    await settle(svc);
    let run = svc.listRuns()[0]!;
    expect(run.status).toBe("approval");
    expect(svc.counters().pendingApprovals).toBe(1);
    expect(effects.calls).toEqual([]);
    expect(() => svc.approve(run.id, "block", { name: "", distinct: false }, "x")).toThrow(/attributed/);
    expect(() => svc.approve(run.id, "block", { name: "shared", distinct: false, why: "one dashboard password" }, "x")).toThrow(/one dashboard password/);
    svc.approve(run.id, "block", { name: "alice", distinct: true });
    expect(() => svc.approve(run.id, "block", { name: "Alice", distinct: true })).toThrow(/already approved/);
    await settle(svc);
    expect(effects.calls).toEqual([]);
    svc.approve(run.id, "block", { name: "bob", distinct: true }, "looks right");
    await settle(svc);
    run = svc.getRun(run.id);
    expect(run.status).toBe("completed");
    expect(effects.calls).toEqual(["nominate 203.0.113.7 playbook:gated", "annotate h1 blocked"]);
    expect(run.steps[0]!.approvals.map((a) => a.by)).toEqual(["alice", "bob"]);
    const approvals = log.filter((entry) => entry.action === "playbook.approve");
    expect(approvals.map((entry) => entry.outcome ?? "ok")).toEqual(["refused", "refused", "ok", "refused", "ok"]);
  });

  it("ends the run on a rejection, and on an approval that never comes", async () => {
    const { svc, clock, effects, log } = service(GATED, { approvalTtlMs: 60_000 });
    svc.observe(hit());
    svc.observe(hit({ id: "h2", ip: "198.51.100.9" }));
    await settle(svc);
    const [second, first] = svc.listRuns();
    svc.reject(first!.id, "block", { name: "carol", distinct: true }, "customer range");
    expect(svc.getRun(first!.id).status).toBe("rejected");
    expect(log.some((entry) => entry.action === "playbook.reject" && entry.actor === "carol")).toBe(true);
    clock.advance(61_000);
    await settle(svc);
    expect(svc.getRun(second!.id).status).toBe("expired");
    expect(effects.calls).toEqual([]);
  });
});

describe("retries, timeouts and failure handling", () => {
  it("retries with backoff, then follows on_failure", async () => {
    let fail = 2;
    const effects = recorder({
      async webhook() {
        if (fail-- > 0) throw new Error("connection refused");
        return { status: 204 };
      },
    });
    const { svc, clock } = service(
      `
[[playbooks]]
name = "r"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "hook"
kind = "webhook"
url = "https://hooks.example.test/in"
retries = 2
retry_delay = "10s"
`,
      { effects },
    );
    svc.observe(hit());
    await settle(svc);
    let run = svc.listRuns()[0]!;
    expect(run.status).toBe("waiting");
    expect(run.steps[0]!).toMatchObject({ status: "pending", attempts: 1, error: "connection refused" });
    clock.advance(10_000);
    await settle(svc);
    expect(svc.getRun(run.id).steps[0]!.attempts).toBe(2);
    // Twice as long after the second failure.
    clock.advance(10_000);
    await settle(svc);
    expect(svc.getRun(run.id).steps[0]!.attempts).toBe(2);
    clock.advance(10_000);
    await settle(svc);
    run = svc.getRun(run.id);
    expect(run.status).toBe("completed");
    expect(run.steps[0]!).toMatchObject({ status: "ok", attempts: 3, output: { status: 204 } });
  });

  it("times a step out, counts the failure and escalates when asked", async () => {
    const effects = recorder({ enrich: () => new Promise(() => undefined) });
    const { svc, log } = service(
      `
[[playbooks]]
name = "slow"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "lookup"
kind = "enrich"
timeout = 1
on_failure = "escalate"
[[playbooks.steps]]
id = "never"
kind = "annotate"
text = "x"
`,
      { effects },
    );
    svc.observe(hit());
    await settle(svc, 1);
    const run = svc.listRuns()[0]!;
    expect(run.status).toBe("escalated");
    expect(run.steps[0]!.error).toMatch(/did not finish within 1000ms/);
    expect(run.steps[1]!.status).toBe("pending");
    await new Promise((resolve) => setImmediate(resolve));
    expect(effects.calls).toEqual(["escalate slow escalated"]);
    expect(svc.counters().stepFailures).toEqual({ "slow|enrich": 1 });
    expect(svc.metricsText()).toContain('hackerpot_playbook_runs_total{playbook="slow",outcome="escalated"} 1');
    expect(log.find((entry) => entry.action === "playbook.run" && entry.outcome === "failed")).toBeDefined();
  });

  it("goes on past a failed step with on_failure = continue, and stops with stop", async () => {
    const effects = recorder({
      async nominateBlock() {
        throw new Error("never-block range");
      },
    });
    const toml = (onFailure: string) => `
[[playbooks]]
name = "f"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "block"
kind = "block"
on_failure = "${onFailure}"
[[playbooks.steps]]
id = "note"
kind = "annotate"
text = "after"
`;
    const a = service(toml("continue"), { effects });
    a.svc.observe(hit());
    await settle(a.svc);
    expect(a.svc.listRuns()[0]!.status).toBe("completed");
    expect(effects.calls).toEqual(["annotate h1 after"]);
    const b = service(toml("stop"), { effects });
    b.svc.observe(hit());
    await settle(b.svc);
    expect(b.svc.listRuns()[0]!).toMatchObject({ status: "failed", reason: 'step "block" failed: never-block range' });
  });
});

describe("dedup and rate limits", () => {
  it("starts one run per key while active and within the dedup window", async () => {
    const { svc, clock } = service(BASIC.replace("proof = true", 'proof = true\ndedup = "1h"'));
    svc.observe(hit());
    svc.observe(hit({ id: "h2" }));
    svc.observe(hit({ id: "h3", ip: "198.51.100.9" }));
    await settle(svc);
    expect(svc.listRuns().map((run) => run.trigger.ip).sort()).toEqual(["198.51.100.9", "203.0.113.7"]);
    expect(svc.counters().dropped["deduplicated"]).toBe(1);
    clock.advance(3_600_001);
    svc.observe(hit({ id: "h4" }));
    await settle(svc);
    expect(svc.listRuns()).toHaveLength(3);
  });

  it("drops runs past the global per-minute ceiling", async () => {
    const { svc, clock } = service(BASIC.replace("proof = true", 'proof = true\ndedup_by = "incident"'), { maxRunsPerMinute: 2 });
    for (let i = 0; i < 5; i += 1) svc.observe(hit({ id: `h${i}` }));
    await settle(svc);
    expect(svc.listRuns()).toHaveLength(2);
    expect(svc.counters().dropped["rate-limited"]).toBe(3);
    clock.advance(61_000);
    svc.observe(hit({ id: "h9" }));
    await settle(svc);
    expect(svc.listRuns()).toHaveLength(3);
  });
});

describe("leader gating and restarts", () => {
  it("runs nothing on a replica that does not lead", async () => {
    let leader = false;
    const state = memoryState();
    const { svc, effects } = service(BASIC, { isLeader: () => leader, state });
    svc.observe(hit());
    await settle(svc);
    expect(effects.calls).toEqual([]);
    expect(svc.listRuns()).toEqual([]);
    expect(state.text).toBeUndefined();
    expect(svc.metricsText()).toContain("hackerpot_playbook_leader 0");
    leader = true;
    await settle(svc);
    expect(svc.listRuns()[0]!.status).toBe("completed");
    expect(JSON.parse(state.text!).runs[0].status).toBe("completed");
  });

  it("brings incidents and decisions from every replica to the leader through the shared queue", async () => {
    const lists = new Map<string, string[]>();
    const kv = new Map<string, string>();
    const client = {
      get: async (key: string) => kv.get(key) ?? null,
      set: async (key: string, value: string) => kv.set(key, value),
      rpush: async (key: string, ...values: string[]) => {
        const list = lists.get(key) ?? [];
        list.push(...values);
        lists.set(key, list);
        return list.length;
      },
      ltrim: async () => "OK",
      lpop: async (key: string, count: number) => (lists.get(key) ?? []).splice(0, count),
    };
    const shared = redisPlaybookShared(client, "hp:", 100, (error) => {
      throw error;
    });
    const gated = BASIC.replace('kind = "enrich"', 'kind = "enrich"\napproval = true');
    const leader = service(gated, { state: shared.state, shared: shared.queue, isLeader: () => true });
    const follower = service(gated, { state: shared.state, shared: shared.queue, isLeader: () => false });
    follower.svc.observe(hit());
    await new Promise((resolve) => setImmediate(resolve));
    await settle(follower.svc);
    await settle(leader.svc);
    const run = leader.svc.listRuns()[0]!;
    expect(run.status).toBe("approval");
    // A follower reads what the leader saved, and forwards a decision rather than taking it.
    const answer = await handlePlaybookRoute({ method: "GET", path: `/playbooks/runs/${run.id}`, search: new URLSearchParams(), key: "alice", body: async () => undefined }, follower.svc);
    expect((answer!.body["run"] as { status: string }).status).toBe("approval");
    const decided = await handlePlaybookRoute({ method: "POST", path: `/playbooks/runs/${run.id}/steps/lookup/approve`, search: new URLSearchParams(), key: "alice", body: async () => "{}" }, follower.svc);
    expect(decided!.status).toBe(202);
    await new Promise((resolve) => setImmediate(resolve));
    await settle(leader.svc);
    expect(leader.svc.getRun(run.id).status).toBe("completed");
    expect(leader.log.some((entry) => entry.action === "playbook.approve" && entry.actor === "alice")).toBe(true);
    expect(follower.effects.calls).toEqual([]);
  });

  it("resumes waiting runs after a restart, and marks a step cut short as interrupted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hp-pb-state-"));
    const path = join(dir, "runs.json");
    const toml = `
[[playbooks]]
name = "w"
[playbooks.trigger]
proof = true
dedup_by = "incident"
[[playbooks.steps]]
id = "pause"
kind = "wait"
duration = "10m"
[[playbooks.steps]]
id = "note"
kind = "annotate"
text = "after the wait"
`;
    const first = service(toml, { state: filePlaybookState(path) });
    first.svc.observe(hit());
    await settle(first.svc);
    await first.svc.close();
    expect(JSON.parse(readFileSync(path, "utf8")).runs[0].status).toBe("waiting");
    // A second run whose step is mid-flight when the file is written.
    const doc = JSON.parse(readFileSync(path, "utf8"));
    doc.runs.push({ ...doc.runs[0], id: "pr-cut", status: "running", cursor: 1, steps: [{ ...doc.runs[0].steps[0], status: "ok" }, { id: "note", kind: "annotate", status: "running", attempts: 1, approvals: [] }] });
    writeFileSync(path, JSON.stringify(doc));

    const second = service(toml, { state: filePlaybookState(path), clock: first.clock });
    first.clock.advance(11 * 60_000);
    await settle(second.svc);
    const runs = second.svc.listRuns();
    expect(runs.find((run) => run.id === "pr-cut")!.status).toBe("interrupted");
    expect(runs.find((run) => run.id !== "pr-cut")!.status).toBe("completed");
    expect(second.effects.calls).toEqual(["annotate h1 after the wait"]);

    // With resume_in_flight the cut step is tried again instead.
    doc.runs = [doc.runs[1]];
    writeFileSync(path, JSON.stringify(doc));
    const third = service(toml, { state: filePlaybookState(path), resumeInFlight: true });
    await settle(third.svc);
    expect(third.svc.getRun("pr-cut")).toMatchObject({ status: "completed" });
    expect(third.svc.getRun("pr-cut").steps[1]!.attempts).toBe(2);
  });

  it("cancels a run, and records who did", async () => {
    const { svc, log } = service(BASIC.replace('kind = "enrich"', 'kind = "wait"\nduration = "1h"'));
    svc.observe(hit());
    await settle(svc);
    const run = svc.listRuns()[0]!;
    expect(svc.cancel(run.id, "dave", "false positive").status).toBe("cancelled");
    expect(() => svc.cancel(run.id, "dave")).toThrow(/already finished/);
    expect(log.some((entry) => entry.action === "playbook.cancel" && entry.actor === "dave")).toBe(true);
  });
});

describe("dry run", () => {
  it("says what would happen and touches nothing", async () => {
    const toml = `
[[playbooks]]
name = "d"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "lookup"
kind = "enrich"
[[playbooks.steps]]
id = "bad"
kind = "condition"
field = "steps.lookup.reputation"
equals = "malicious"
else = "continue"
[[playbooks.steps]]
id = "block"
kind = "block"
only_if = "bad"
approval = true
[[playbooks.steps]]
id = "tell"
kind = "webhook"
url = "https://hooks.example.test/in?token=t0p"
secret = "s"
`;
    const { svc, effects, log } = service(toml);
    const unknown = svc.dryRun("d", hit());
    expect(unknown.matched).toBe(true);
    expect(unknown.steps.map((step) => step.verdict)).toEqual(["would-run", "skipped", "skipped", "would-run"]);
    const assumed = dryRunPlaybook(svc.playbooks[0]!, triggerHitOf(hit()), { lookup: { reputation: "malicious" } });
    expect(assumed.steps.map((step) => step.verdict)).toEqual(["would-run", "holds", "would-wait-for-approval", "would-run"]);
    expect(JSON.stringify(assumed)).not.toContain("t0p");
    expect(effects.calls).toEqual([]);
    expect(log).toEqual([]);
    expect(svc.listRuns()).toEqual([]);
  });
});

describe("routes", () => {
  const request = (method: string, path: string, key = "alice", body = "{}") => ({ method, path, search: new URLSearchParams(), key, body: async () => body });

  it("answers 404 when off, lists playbooks without secrets, and decides steps", async () => {
    expect((await handlePlaybookRoute(request("GET", "/playbooks"), undefined))!.status).toBe(404);
    const { svc } = service(`
[[playbooks]]
name = "r"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "hook"
kind = "webhook"
url = "https://hooks.example.test/in?token=t0p"
secret = "very-secret"
approval = true
`);
    const listed = await handlePlaybookRoute(request("GET", "/playbooks"), svc);
    expect(listed!.status).toBe(200);
    expect(JSON.stringify(listed!.body)).not.toMatch(/very-secret|t0p/);
    svc.observe(hit());
    await settle(svc);
    const runs = await handlePlaybookRoute(request("GET", "/playbooks/runs"), svc);
    const id = (runs!.body["runs"] as Array<{ id: string }>)[0]!.id;
    expect((await handlePlaybookRoute(request("POST", `/playbooks/runs/${id}/steps/hook/approve`, ""), svc))!.status).toBe(403);
    expect((await handlePlaybookRoute(request("POST", `/playbooks/runs/${id}/steps/other/approve`), svc))!.status).toBe(409);
    expect((await handlePlaybookRoute(request("GET", "/playbooks/runs/pr-nope"), svc))!.status).toBe(404);
    expect((await handlePlaybookRoute(request("POST", `/playbooks/runs/${id}/cancel`, "bob", '{"reason":"no"}'), svc))!.body["run"]).toMatchObject({ status: "cancelled" });
  });
});
