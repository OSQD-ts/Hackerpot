import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AccessGrants, parseGrantDuration } from "../src/change-control/access.js";
import { ChangeControl, approvedChangeControl, classifyConfigDiff, diffConfigTrees, formatClassifiedDiff, type ChangeActor } from "../src/change-control/index.js";
import { describeConfig, parseConfig, parseConfigText } from "../src/config/index.js";
import { ManualClock } from "../src/internal/clock.js";
import { ManagementServer } from "../src/management/index.js";
import type { OperatorAction } from "../src/oplog.js";
import { MemoryStore } from "../src/stores/memory.js";
import { configDiffCommand } from "../src/changes-cli.js";

/**
 * Change control over protected configuration areas, time-limited elevation, and the live
 * configuration diff: what is held and what applies, who may approve, what survives a restart,
 * what a grant lets through and when it stops, and that no credential leaves in a diff or in
 * the effective configuration.
 */

const dir = (): string => mkdtempSync(join(tmpdir(), "hackerpot-change-control-"));
const person = (name: string): ChangeActor => ({ name, distinct: true });

/** A config file's parsed TOML: management keys and a detector threshold. */
const file = (keys: string[], extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  management: { enabled: true, keys: keys.map((name) => ({ name, key: `${name}-secret-0000001`, scopes: ["admin"] })) },
  ...extra,
});

function controller(options: { statePath?: string; clock?: ManualClock; breakGlass?: boolean; approversMin?: number } = {}): { control: ChangeControl; log: OperatorAction[]; statePath: string } {
  const log: OperatorAction[] = [];
  const statePath = options.statePath ?? join(dir(), "changes.json");
  const control = new ChangeControl({
    statePath,
    areas: ["auth", "stores"],
    operatorLog: { record: (action) => void log.push(action) },
    ...(options.clock ? { clock: options.clock } : {}),
    ...(options.breakGlass !== undefined ? { breakGlass: options.breakGlass } : {}),
    ...(options.approversMin !== undefined ? { approversMin: options.approversMin } : {}),
  });
  return { control, log, statePath };
}

/** One read of the file through the hold, committed, and the config the schema builds from it. */
function read(control: ChangeControl, raw: Record<string, unknown>, text = JSON.stringify(raw)): { names: string[]; held: string[]; change: string | undefined } {
  const plan = control.plan(raw, text, "hackerpot.toml");
  const config = parseConfig(plan.raw, "hackerpot.toml");
  const change = plan.commit("signal");
  return { names: config.management.keys.map((key) => key.name), held: plan.held, change: change?.id };
}

describe("change control: holding a protected change", () => {
  it("adopts the first file as approved, then holds a change to a protected area while the rest applies", () => {
    const { control, log } = controller();
    expect(read(control, file(["ops", "ops2"])).held).toEqual([]);
    expect(log.map((entry) => entry.action)).toEqual(["change.baseline"]);

    const next = read(control, file(["ops", "ops2", "intruder"], { logging: { format: "text" } }));
    // The keys keep their approved values; the logging change is untouched by the hold.
    expect(next.names).toEqual(["ops", "ops2"]);
    expect(next.held).toEqual(["auth"]);
    expect(parseConfig(control.plan(file(["ops", "ops2", "intruder"], { logging: { format: "text" } }), "x", "f").raw, "f").logging.format).toBe("text");
    const pending = control.pending()!;
    expect(pending).toMatchObject({ id: next.change, status: "pending", areas: ["auth"], approvalsNeeded: 2 });
    expect(pending.fileHash).toMatch(/^[0-9a-f]{64}$/);
    expect(log.at(-1)).toMatchObject({ action: "change.propose", target: next.change });
    // The diff names the added key and shows its secret redacted.
    expect(pending.diff).toEqual([{ path: "management.keys[2]", after: { name: "intruder", key: "«redacted»", scopes: ["admin"] } }]);
    expect(JSON.stringify(pending)).not.toContain("intruder-secret-0000001");
  });

  it("keeps one pending change for the same file, and supersedes it when the file changes again", () => {
    const { control } = controller();
    read(control, file(["ops"]));
    const first = read(control, file(["ops", "a"])).change;
    expect(read(control, file(["ops", "a"])).change).toBe(first);
    const second = read(control, file(["ops", "b"])).change;
    expect(second).not.toBe(first);
    expect(control.get(first!).status).toBe("superseded");
    // Put back: nothing to hold, and the pending change is withdrawn.
    expect(read(control, file(["ops"])).held).toEqual([]);
    expect(control.get(second!).status).toBe("withdrawn");
  });

  it("does not let the proposer approve, needs one more approval while unclaimed, and applies on approval", () => {
    const { control, log } = controller();
    read(control, file(["ops", "alice", "bob", "carol"]));
    const id = read(control, file(["ops", "alice", "bob", "carol", "dave"])).change!;
    let approved: string | undefined;
    control.whenApproved((change, actor) => (approved = `${change.id} by ${actor.name}`));

    // Unclaimed: two approvals, since nobody can say the approver is not the author.
    expect(control.approve(id, person("bob")).status).toBe("pending");
    expect(() => control.approve(id, person("bob"))).toThrow(/already approved/);
    expect(() => control.claim(id, person("bob"), "mine")).toThrow(/already approved/);
    control.claim(id, person("alice"), "adding dave for the night shift");
    expect(() => control.claim(id, person("carol"))).toThrow(/already claimed/);
    expect(() => control.approve(id, person("alice"))).toThrow(/another person must approve/);
    expect(() => control.approve(id, { name: "client-certificate", distinct: false, why: "shared" })).toThrow(/shared/);
    // Claimed: one approval from somebody else is enough, and bob already gave it; carol completes.
    expect(control.get(id).approvalsNeeded).toBe(1);
    const done = control.approve(id, person("carol"), "ok");
    expect(done.status).toBe("approved");
    expect(approved).toBe(`${id} by carol`);
    expect(log.filter((entry) => entry.action === "change.approve").at(-1)?.detail).toMatchObject({ approvedBy: ["bob", "carol"] });
    // The next read applies the file's keys: nothing is held any more.
    expect(read(control, file(["ops", "alice", "bob", "carol", "dave"]))).toMatchObject({ held: [], names: ["ops", "alice", "bob", "carol", "dave"] });
  });

  it("allows a break-glass self-approval only when configured and with a reason, and records it", () => {
    const off = controller().control;
    read(off, file(["ops"]));
    const a = read(off, file(["ops", "x"])).change!;
    off.claim(a, person("alice"));
    expect(() => off.approve(a, person("alice"), "urgent", { breakGlass: true })).toThrow(/another person must approve/);

    const { control, log } = controller({ breakGlass: true });
    read(control, file(["ops"]));
    const id = read(control, file(["ops", "x"])).change!;
    control.claim(id, person("alice"));
    expect(() => control.approve(id, person("alice"), undefined, { breakGlass: true })).toThrow(/needs a note/);
    expect(() => control.approve(id, person("bob"), "x", { breakGlass: true })).toThrow(/only for approving your own/);
    expect(control.approve(id, person("alice"), "outage: the old key leaked", { breakGlass: true }).status).toBe("approved");
    expect(log.at(-1)).toMatchObject({ action: "change.approve", detail: { breakGlass: true } });
  });

  it("records a rejection, and does not ask again for the same rejected values", () => {
    const { control, log } = controller();
    read(control, file(["ops"]));
    const id = read(control, file(["ops", "x"])).change!;
    expect(control.reject(id, person("bob"), "no").status).toBe("rejected");
    expect(log.at(-1)).toMatchObject({ action: "change.reject", target: id });
    const again = read(control, file(["ops", "x"]));
    expect(again).toMatchObject({ held: ["auth"], change: id, names: ["ops"] });
    expect(control.pending()).toBeUndefined();
  });

  it("expires a change left pending, recording it, and keeps holding the values", () => {
    const clock = new ManualClock(Date.parse("2026-01-01T00:00:00Z"));
    const { control, log } = controller({ clock });
    read(control, file(["ops"]));
    const id = read(control, file(["ops", "x"])).change!;
    clock.advance(3 * 86_400_000);
    expect(control.stats()).toMatchObject({ pending: 1, overdue: 1, oldestPendingSeconds: 3 * 86_400 });
    clock.advance(5 * 86_400_000);
    expect(control.sweep()).toBe(1);
    expect(control.get(id).status).toBe("expired");
    expect(log.at(-1)).toMatchObject({ action: "change.expire", target: id });
    expect(() => control.approve(id, person("bob"))).toThrow(/expired/);
    // Expired, not rejected: the next read proposes it again, still held.
    const next = read(control, file(["ops", "x"]));
    expect(next.held).toEqual(["auth"]);
    expect(next.change).not.toBe(id);
  });
});

describe("change control across a restart", () => {
  it("starts with the last approved values and the same pending change, from the state file", () => {
    const first = controller();
    read(first.control, file(["ops"]));
    const id = read(first.control, file(["ops", "x"])).change!;
    const mode = statSync(first.statePath).mode & 0o777;
    expect(mode).toBe(0o600);

    // A new process reading the same file and the same state.
    const second = controller({ statePath: first.statePath });
    const start = read(second.control, file(["ops", "x"]));
    expect(start).toMatchObject({ held: ["auth"], change: id, names: ["ops"] });
    // Approval after the restart still applies.
    second.control.claim(id, person("alice"));
    second.control.approve(id, person("bob"));
    const third = controller({ statePath: first.statePath });
    expect(read(third.control, file(["ops", "x"]))).toMatchObject({ held: [], names: ["ops", "x"] });
  });

  it("keeps change control on when the file turns it off, until that is approved too", () => {
    const { control, statePath } = controller();
    read(control, file(["ops"], { change_control: { enabled: true, state_path: "x" } }));
    expect(approvedChangeControl(statePath)).toMatchObject({ enabled: true });
    const off = read(control, file(["ops"], { change_control: { enabled: false } }));
    expect(off.held).toEqual(["change_control"]);
    expect(parseConfig(control.plan(file(["ops"], { change_control: { enabled: false } }), "t", "f").raw, "f").changeControl.enabled).toBe(true);
  });

  it("refuses to start from a state file it cannot read, naming the way out", () => {
    const statePath = join(dir(), "changes.json");
    writeFileSync(statePath, "{ not json");
    expect(() => controller({ statePath })).toThrow(/move it aside to adopt/);
  });

  it("holds a store change too, which also needs a restart once approved", () => {
    const { control } = controller();
    read(control, file(["ops"], { store: { file: { path: "a.jsonl" } } }));
    const plan = control.plan(file(["ops"], { store: { file: { path: "b.jsonl" } } }), "t", "f");
    expect(plan.held).toEqual(["stores"]);
    expect(parseConfig(plan.raw, "f").store.file.path).toBe("a.jsonl");
  });
});

describe("[change_control] and [access] in the file", () => {
  it("are off by default and refuse what they cannot do", () => {
    const config = parseConfig({}, "t");
    expect(config.changeControl.enabled).toBe(false);
    expect(config.access.enabled).toBe(false);
    expect(() => parseConfigText('[change_control]\nareas = ["nope"]', "t")).toThrow(/is not an area/);
    expect(() => parseConfigText('[change_control]\nstate_path = ""', "t")).toThrow(/state_path/);
    expect(() => parseConfigText("[change_control]\nsurprise = 1", "t")).toThrow(/unknown key/);
    expect(() => parseConfigText('[access]\nmax_duration = "2d"', "t")).toThrow(/max_duration/);
    expect(parseConfigText('[access]\nenabled = true\nmax_duration = "30m"', "t").access.maxDurationSeconds).toBe(1800);
  });
});

describe("time-limited access", () => {
  const ADMIN = "admin-key-000000001";
  const ADMIN2 = "admin-key-000000002";
  const READER = "reader-key-00000001";

  async function serve(clock: ManualClock): Promise<{ base: string; log: OperatorAction[]; grants: AccessGrants; close: () => Promise<void> }> {
    const log: OperatorAction[] = [];
    const operatorLog = { record: (action: OperatorAction) => void log.push(action) };
    const grants = new AccessGrants({ statePath: join(dir(), "grants.json"), maxDurationMs: 3_600_000, requestTtlMs: 600_000, operatorLog, clock });
    const server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      keys: [
        { name: "ops", key: ADMIN, scopes: ["admin"] },
        { name: "ops2", key: ADMIN2, scopes: ["admin"] },
        { name: "reader", key: READER, scopes: ["stats:read"] },
      ],
      operatorLog: { ...operatorLog, query: () => [] },
      accessGrants: grants,
    });
    await server.listen();
    const port = (server.address() as { port: number }).port;
    return { base: `http://127.0.0.1:${port}`, log, grants, close: () => server.close() };
  }

  const request = async (base: string, key: string, method: string, path: string, body?: unknown): Promise<{ status: number; data: Record<string, unknown> }> => {
    const response = await fetch(`${base}${path}`, { method, headers: { authorization: `Bearer ${key}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, data: (await response.json().catch(() => ({}))) as Record<string, unknown> };
  };

  it("elevates after another admin approves, attributes every use to the grant, and stops at expiry", async () => {
    const clock = new ManualClock(Date.now());
    const { base, log, close } = await serve(clock);
    try {
      expect((await request(base, READER, "GET", "/oplog")).status).toBe(403);
      const asked = await request(base, READER, "POST", "/access/grants", { scope: "admin", duration: "30m", reason: "incident 42" });
      expect(asked.status).toBe(202);
      const id = (asked.data["grant"] as { id: string }).id;
      // Not by the requester, and only by an admin.
      expect((await request(base, READER, "POST", `/access/grants/${id}/approve`)).status).toBe(403);
      expect((await request(base, READER, "GET", "/access/grants")).data["grants"]).toHaveLength(1);
      expect((await request(base, ADMIN, "POST", `/access/grants/${id}/approve`, { note: "go" })).status).toBe(200);

      expect((await request(base, READER, "GET", "/oplog")).status).toBe(200);
      const use = log.find((entry) => entry.action === "access.use");
      expect(use).toMatchObject({ actor: "reader", target: "/oplog", detail: { grant: id, scope: "admin", approvedBy: "ops" } });
      // Elevated to admin, but a grant cannot approve a grant: approving needs admin of one's own.
      const other = await request(base, READER, "POST", "/access/grants", { scope: "ioc:read", duration: 600, reason: "x" });
      expect(other.status).toBe(202);
      const refused = await request(base, READER, "POST", `/access/grants/${(other.data["grant"] as { id: string }).id}/approve`);
      expect(refused.status).toBe(403);
      expect(String(refused.data["error"])).toMatch(/holds admin itself|another person/);

      clock.advance(31 * 60_000);
      expect((await request(base, READER, "GET", "/oplog")).status).toBe(403);
      expect((await request(base, ADMIN, "GET", `/access/grants/${id}`)).data["grant"]).toMatchObject({ status: "expired" });
      expect(log.map((entry) => entry.action)).toEqual(expect.arrayContaining(["access.request", "access.grant", "access.use", "access.expire"]));
    } finally {
      await close();
    }
  });

  it("can be revoked early, refuses self-approval and an over-long request, and survives a restart", async () => {
    const clock = new ManualClock(Date.now());
    const { base, log, grants, close } = await serve(clock);
    try {
      expect((await request(base, READER, "POST", "/access/grants", { scope: "admin", duration: "2h", reason: "x" })).status).toBe(400);
      expect((await request(base, READER, "POST", "/access/grants", { scope: "admin", duration: "10m" })).status).toBe(400);
      expect((await request(base, ADMIN, "POST", "/access/grants", { scope: "admin", duration: "10m", reason: "x" })).status).toBe(409);
      const id = ((await request(base, READER, "POST", "/access/grants", { scope: "admin", duration: "10m", reason: "x" })).data["grant"] as { id: string }).id;
      await request(base, ADMIN2, "POST", `/access/grants/${id}/approve`);
      expect((await request(base, READER, "GET", "/oplog")).status).toBe(200);
      // The store on disk has it: a second instance honours the same grant.
      const path = (grants as unknown as { options: { statePath: string } }).options.statePath;
      const reopened = new AccessGrants({ statePath: path, maxDurationMs: 3_600_000, requestTtlMs: 600_000, clock });
      expect(reopened.covering("reader", "admin")?.id).toBe(id);
      expect(readFileSync(path, "utf8")).not.toContain(READER);

      expect((await request(base, ADMIN, "POST", `/access/grants/${id}/revoke`, { note: "done" })).status).toBe(200);
      expect((await request(base, READER, "GET", "/oplog")).status).toBe(403);
      expect(log.at(-1)).toMatchObject({ action: "auth.forbidden" });
      expect(log.some((entry) => entry.action === "access.revoke" && entry.target === id)).toBe(true);
    } finally {
      await close();
    }
  });

  it("works for a bearer token's subject the same way, by name", () => {
    const grants = new AccessGrants({ statePath: "", maxDurationMs: 3_600_000, requestTtlMs: 600_000 });
    const asked = grants.request(person("jwt:alice"), new Set(["stats:read"]), "policy:write", 600, "rollback");
    expect(() => grants.approve(asked.id, person("jwt:alice"))).toThrow(/another person/);
    grants.approve(asked.id, person("ops"));
    expect(grants.covering("jwt:alice", "policy:write")?.id).toBe(asked.id);
    expect(grants.covering("jwt:alice", "admin")).toBeUndefined();
    expect(parseGrantDuration("30m")).toBe(1800);
    expect(parseGrantDuration("soon")).toBeUndefined();
  });
});

describe("the live configuration diff", () => {
  const base = parseConfigText(['[management]\nenabled = true\nport = 9500', '[[management.keys]]\nname = "ops"\nkey = "ops-secret-value-000001"\nscopes = ["admin"]', '[store.redis]\nurl = "redis://:hunter2-pass@redis:6379"'].join("\n\n"), "a.toml");
  const next = parseConfigText(
    ['[management]\nenabled = true\nport = 9600', '[[management.keys]]\nname = "ops"\nkey = "ops-secret-value-000002"\nscopes = ["admin"]', '[store.redis]\nurl = "redis://:hunter2-pass@redis:6379"', "[policy]\nblock_threshold = 99"].join("\n\n"),
    "a.toml",
  );
  const describe_ = (config: typeof base): Record<string, unknown> => JSON.parse(describeConfig(config)) as Record<string, unknown>;

  it("marks each change hot, restart or held, and never shows a credential", () => {
    const entries = classifyConfigDiff(diffConfigTrees(describe_(base), describe_(next)), ["auth"]);
    const byPath = Object.fromEntries(entries.map((entry) => [entry.path, entry.class]));
    expect(byPath["policy.blockThreshold"]).toBe("hot");
    expect(byPath["management.port"]).toBe("restart");
    // Redacted on both sides, a rotated key does not show; a changed name would, as held.
    expect(byPath["management.keys[0].key"]).toBeUndefined();
    expect(byPath["source"]).toBeUndefined();
    const renamed = classifyConfigDiff(diffConfigTrees({ management: { keys: [{ name: "a" }] } }, { management: { keys: [{ name: "b" }] } }), ["auth"]);
    expect(renamed).toEqual([{ path: "management.keys[0].name", before: "a", after: "b", class: "held", area: "auth" }]);
    const text = formatClassifiedDiff(entries).join("\n");
    expect(text).toContain("~ policy.blockThreshold: 40 -> 99");
    expect(text).toContain("! management.port: 9500 -> 9600");
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("ops-secret-value");
  });

  it("compares a running node's effective configuration with the file over the API", async () => {
    let asked = "";
    const fakeFetch = (async (url: string, init: RequestInit) => {
      asked = `${String(url)} ${String((init.headers as Record<string, string>)["authorization"])}`;
      return new Response(JSON.stringify({ config: describe_(base), configHash: "abc", source: "a.toml", changeControl: { enabled: true, areas: ["auth"] } }), { status: 200, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
    let out = "";
    let err = "";
    const code = await configDiffCommand(["--live", "--target", "http://sensor:9500", "--api-key", "k-1"], () => next, () => Promise.resolve(next), { out: (t) => (out += t), err: (t) => (err += t), fetch: fakeFetch, env: {} });
    expect(code).toBe(1);
    expect(asked).toBe("http://sensor:9500/config/effective Bearer k-1");
    expect(out).toContain("applied by the next reload");
    expect(out).toContain("needs a restart");
    // block_threshold, and the note that it was written explicitly; the port needs a restart.
    expect(err).toMatch(/2 applied by a reload, 1 need a restart, 0 held/);
    const same = await configDiffCommand(["--live", "--target", "http://sensor:9500", "--api-key", "k-1"], () => base, () => Promise.resolve(base), { out: () => {}, err: () => {}, fetch: fakeFetch, env: {} });
    expect(same).toBe(0);
  });
});

describe("GET /config/effective", () => {
  it("answers the running configuration with every credential redacted", async () => {
    const config = parseConfigText(
      [
        '[management]\nenabled = true\napi_keys = ["legacy-admin-key-0000000001"]',
        '[[management.keys]]\nname = "ops"\nkey = "ops-secret-value-000001"\nscopes = ["admin"]',
        '[store.redis]\nurl = "redis://:hunter2-pass@redis:6379"',
        '[dashboard]\ntoken = "dashboard-token-value-0001"',
        '[[webhooks]]\nurl = "https://hooks.example.com/x"\nsecret = "webhook-hmac-secret-0001"',
        '[service_tokens.tokens]\nmonitor = "service-token-value-00001"',
      ].join("\n\n"),
      "a.toml",
    );
    const server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      apiKeys: config.management.apiKeys,
      keys: config.management.keys,
      effectiveConfig: () => ({ config: JSON.parse(describeConfig(config)) as Record<string, unknown>, configHash: "h", source: config.source, changeControl: { enabled: false, areas: [] } }),
    });
    await server.listen();
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    try {
      const response = await fetch(`${base}/config/effective`, { headers: { authorization: "Bearer ops-secret-value-000001" } });
      expect(response.status).toBe(200);
      const text = await response.text();
      for (const secret of ["legacy-admin-key-0000000001", "ops-secret-value-000001", "hunter2-pass", "dashboard-token-value-0001", "webhook-hmac-secret-0001", "service-token-value-00001"]) expect(text, secret).not.toContain(secret);
      expect(text).toContain("redis://«redacted»@redis:6379");
    } finally {
      await server.close();
    }
  });
});
