import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { ClickHouseStore, type ClickHouseStoreOptions, clickhouseParamArray, clickhouseParamString } from "../src/stores/clickhouse.js";
import { computeStats, listIncidents } from "../src/management/rest.js";
import { IncidentCounters } from "../src/management/metrics.js";
import { TenantStoreView } from "../src/tenancy.js";
import { ConfigError, createStore, parseConfigText } from "../src/config/index.js";
import { residencyReport } from "../src/residency.js";
import { type ActiveHold, type HoldCheck, matchesHold } from "../src/holds/index.js";
import { hit, portOf } from "./helpers.js";

/** A `HoldCheck` over compiled holds, as `HoldService` hands one to a store; `list` is mutable. */
function holdsOf(partial: Array<Partial<ActiveHold> & { id: string }>): HoldCheck & { list: ActiveHold[] } {
  const list: ActiveHold[] = partial.map((h) => ({ ips: undefined, fromMs: undefined, toMs: undefined, incidents: undefined, caseMembers: undefined, query: undefined, ...h }));
  return { list, isHeld: (row) => list.some((hold) => matchesHold(hold, row)), hasActive: () => list.length > 0, active: () => list, holdsNaming: () => [] };
}

/** One request the fake received: the statement, its decoded parameters and settings, the body. */
interface Recorded {
  sql: string;
  params: Record<string, string>;
  settings: Record<string, string>;
  body: string;
  auth: string | undefined;
}

interface Row {
  timestamp: string;
  id: string;
  ip: string;
  score: number;
  responded_with: string;
  detectors: string[];
  fingerprint: string;
  sensor: string;
  site: string;
  tenant: string;
  doc: string;
}

/** Undoes `clickhouseParamString`, as the server's escaped text format reads a parameter. */
function decodeParam(value: string): string {
  return value.replace(/\\(.)/g, (_, c: string) => (c === "t" ? "\t" : c === "n" ? "\n" : c === "r" ? "\r" : c === "0" ? "\0" : c));
}

/** Reads an `Array(String)` parameter literal. */
function parseArray(value: string): string[] {
  const out: string[] = [];
  const re = /'((?:[^'\\]|\\.)*)'/g;
  for (let m = re.exec(value); m !== null; m = re.exec(value)) out.push(decodeParam(m[1]!));
  return out;
}

/**
 * A ClickHouse HTTP interface that understands exactly the statements the store sends, over a
 * real socket, so what is checked is what would travel: the statement text, the `param_*` values
 * as the server would decode them, the settings, and the rows.
 */
async function fakeClickHouse(options: { user?: string; password?: string } = {}) {
  const calls: Recorded[] = [];
  const rows: Row[] = [];
  const annotations: Array<{ id: string; reputation: string }> = [];
  const migrations: number[] = [];
  const ttl = new Map<string, string>();
  const state = { failInserts: 0, stall: false, refuseDdl: false, tokens: [] as string[] };
  const stalled: http.ServerResponse[] = [];

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url ?? "/", "http://x");
      const body = Buffer.concat(chunks).toString("utf8");
      const params: Record<string, string> = {};
      const settings: Record<string, string> = {};
      for (const [k, v] of url.searchParams) {
        if (k.startsWith("param_")) params[k.slice(6)] = v;
        else if (k !== "query") settings[k] = v;
      }
      const sql = url.searchParams.get("query") ?? body;
      calls.push({ sql, params, settings, body, auth: req.headers.authorization });
      if (state.stall) {
        stalled.push(res);
        return;
      }
      if (options.user !== undefined && req.headers.authorization !== `Basic ${Buffer.from(`${options.user}:${options.password ?? ""}`).toString("base64")}`) {
        res.writeHead(516).end("Code: 516. DB::Exception: Authentication failed");
        return;
      }
      const reply = (lines: unknown[]): void => {
        res.writeHead(200, { "content-type": "application/json" }).end(lines.map((l) => `${JSON.stringify(l)}\n`).join(""));
      };
      const p = (name: string): string => decodeParam(params[name] ?? "");
      const where = (r: Row): boolean => {
        if ("ip" in params && r.ip !== p("ip")) return false;
        if ("detector" in params && !r.detectors.includes(p("detector"))) return false;
        if ("fingerprint" in params && r.fingerprint !== p("fingerprint")) return false;
        if ("sensor" in params && r.sensor !== p("sensor")) return false;
        if ("site" in params && r.site !== p("site")) return false;
        if ("tenants" in params && !parseArray(params["tenants"]!).includes(r.tenant)) return false;
        if ("since" in params && Date.parse(`${r.timestamp}Z`) < Number(params["since"])) return false;
        if ("cutoff" in params && Date.parse(`${r.timestamp}Z`) >= Number(params["cutoff"])) return false;
        if ("ids" in params && !parseArray(params["ids"]!).includes(r.id)) return false;
        // `AND NOT <held>`: a row any hold's parameters cover is left out.
        for (const i of new Set(Object.keys(params).flatMap((k) => /^h(\d+)_/.exec(k)?.[1] ?? []))) if (heldBy(Number(i), r)) return false;
        return true;
      };
      /** Whether the hold whose parameters are `h<i>_*` covers the row, as `matchesHold` would. */
      const heldBy = (i: number, r: Row): boolean => {
        const has = (what: string): boolean => `h${i}_${what}` in params;
        const arr = (what: string): string[] => parseArray(params[`h${i}_${what}`] ?? "[]");
        const at = Date.parse(`${r.timestamp}Z`);
        if (has("ips") && !arr("ips").includes(r.ip)) return false;
        if (has("from") || has("to")) {
          const parses = /^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])/.test(String((JSON.parse(r.doc) as { timestamp?: unknown }).timestamp ?? ""));
          const inside = (!has("from") || at >= Number(params[`h${i}_from`])) && (!has("to") || at <= Number(params[`h${i}_to`]));
          if (parses && !inside) return false;
        }
        if (has("ids") && !arr("ids").includes(r.id)) return false;
        if (has("case_ids") && !(arr("case_ids").includes(r.id) || arr("case_ips").includes(r.ip) || arr("case_actors").includes(r.fingerprint))) return false;
        if (has("fingerprint") && r.fingerprint !== p(`h${i}_fingerprint`)) return false;
        if (has("detector") && !r.detectors.includes(p(`h${i}_detector`))) return false;
        for (const column of ["sensor", "site", "tenant"] as const) if (has(column) && r[column] !== p(`h${i}_${column}`)) return false;
        return true;
      };
      if (sql === "SELECT 1\nFORMAT JSONEachRow" || sql === "SELECT 1") return void res.writeHead(200).end("1\n");
      if (state.refuseDdl && /^(CREATE|ALTER)/.test(sql)) return void res.writeHead(497).end("Code: 497. DB::Exception: Not enough privileges");
      if (/^(CREATE|ALTER TABLE \S+ (MODIFY|REMOVE) TTL)/.test(sql)) {
        const m = /^ALTER TABLE (\S+) (MODIFY TTL (.*)|REMOVE TTL)/.exec(sql);
        if (m) {
          if (m[3] !== undefined) ttl.set(m[1]!, m[3]);
          else ttl.delete(m[1]!);
        }
        return void res.writeHead(200).end("");
      }
      if (sql.startsWith("SELECT max(version)")) return reply([{ v: migrations.length === 0 ? 0 : Math.max(...migrations) }]);
      if (sql.startsWith("INSERT INTO `default`.`hackerpot_hits_migrations`")) {
        migrations.push(Number(params["version"]));
        return void res.writeHead(200).end("");
      }
      if (sql.startsWith("SELECT name, engine_full FROM system.tables")) {
        const out = [p("hits"), p("annotations")].map((name) => {
          const rule = ttl.get(`\`default\`.\`${name}\``);
          return { name, engine_full: `MergeTree PARTITION BY toYYYYMM(timestamp)${rule ? ` TTL ${rule}` : ""} SETTINGS index_granularity = 8192` };
        });
        return reply(out);
      }
      if (/^INSERT INTO `default`.`hackerpot_hits` /.test(sql)) {
        state.tokens.push(settings["insert_deduplication_token"] ?? "");
        if (state.failInserts > 0) {
          state.failInserts -= 1;
          return void res.writeHead(500).end("Code: 999. DB::Exception: too many parts");
        }
        for (const line of body.split("\n")) if (line.trim() !== "") rows.push(JSON.parse(line) as Row);
        return void res.writeHead(200).end("");
      }
      if (/^INSERT INTO `default`.`hackerpot_hits_annotations`/.test(sql)) {
        for (const line of body.split("\n")) if (line.trim() !== "") annotations.push(JSON.parse(line) as { id: string; reputation: string });
        return void res.writeHead(200).end("");
      }
      if (sql.startsWith("SELECT doc FROM")) {
        const asc = /ORDER BY timestamp LIMIT/.test(sql);
        const found = rows.filter(where).sort((a, b) => (asc ? a.timestamp.localeCompare(b.timestamp) : b.timestamp.localeCompare(a.timestamp)));
        return reply(found.slice(0, Number(params["limit"])).map((r) => ({ doc: r.doc })));
      }
      if (sql.startsWith("SELECT id, argMax")) {
        const ids = parseArray(params["ids"] ?? "[]");
        return reply(annotations.filter((a) => ids.includes(a.id)).map((a) => ({ id: a.id, reputation: a.reputation })));
      }
      if (sql.startsWith("SELECT sum(score)")) return reply([{ s: String(rows.filter(where).reduce((s, r) => s + r.score, 0)) }]);
      if (sql.startsWith("SELECT count() AS held")) {
        const holdsIn = new Set(Object.keys(params).flatMap((k) => /^h(\d+)_/.exec(k)?.[1] ?? []));
        return reply([{ held: String(rows.filter((r) => r.ip === p("ip") && [...holdsIn].some((i) => heldBy(Number(i), r))).length) }]);
      }
      if (sql.startsWith("SELECT count() AS n")) return reply([{ n: String(rows.filter(where).length) }]);
      if (sql.startsWith("SELECT id FROM")) return reply(rows.filter(where).slice(0, "limit" in params ? Number(params["limit"]) : undefined).map((r) => ({ id: r.id })));
      if (sql.startsWith("SELECT count() AS total")) {
        const found = rows.filter(where);
        const times = found.map((r) => Date.parse(`${r.timestamp}Z`));
        return reply([{ total: String(found.length), ips: String(new Set(found.map((r) => r.ip)).size), first: found.length ? String(Math.min(...times)) : "0", last: found.length ? String(Math.max(...times)) : "0" }]);
      }
      if (sql.startsWith("SELECT responded_with AS k")) {
        const counts = new Map<string, number>();
        for (const r of rows.filter(where)) counts.set(r.responded_with, (counts.get(r.responded_with) ?? 0) + 1);
        return reply([...counts].map(([k, n]) => ({ k, n: String(n) })));
      }
      if (sql.startsWith("SELECT arrayJoin(detectors) AS k")) {
        const counts = new Map<string, number>();
        for (const r of rows.filter(where)) for (const d of r.detectors) counts.set(d, (counts.get(d) ?? 0) + 1);
        return reply([...counts].map(([k, n]) => ({ k, n: String(n) })));
      }
      if (sql.startsWith("SELECT ip, sum(score)")) {
        const per = new Map<string, { s: number; n: number }>();
        for (const r of rows.filter(where)) {
          const e = per.get(r.ip) ?? { s: 0, n: 0 };
          e.s += r.score;
          e.n += 1;
          per.set(r.ip, e);
        }
        return reply([...per].sort((a, b) => b[1].s - a[1].s).slice(0, 10).map(([ip, e]) => ({ ip, s: e.s, n: String(e.n) })));
      }
      if (/^(DELETE FROM|ALTER TABLE \S+ DELETE WHERE) `default`?/.test(sql) || /^(DELETE FROM|ALTER TABLE)/.test(sql)) {
        if (sql.includes("`hackerpot_hits_annotations`")) {
          const ids = parseArray(params["ids"] ?? "[]");
          for (let i = annotations.length - 1; i >= 0; i -= 1) if (ids.includes(annotations[i]!.id)) annotations.splice(i, 1);
        } else {
          for (let i = rows.length - 1; i >= 0; i -= 1) if (where(rows[i]!)) rows.splice(i, 1);
        }
        return void res.writeHead(200).end("");
      }
      res.writeHead(400).end(`Code: 62. DB::Exception: the fake does not know ${sql.slice(0, 80)}`);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${portOf(server)}`,
    calls,
    rows,
    annotations,
    migrations,
    ttl,
    state,
    /** Statements, without the schema checks every store makes first. */
    statements: () => calls.map((c) => c.sql),
    close: async () => {
      for (const res of stalled) res.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

type Fake = Awaited<ReturnType<typeof fakeClickHouse>>;

const fakes: Fake[] = [];
const stores: ClickHouseStore[] = [];

async function setup(options: Partial<ClickHouseStoreOptions> = {}, fakeOptions: { user?: string; password?: string } = {}): Promise<{ fake: Fake; store: ClickHouseStore; errors: Error[] }> {
  const fake = await fakeClickHouse(fakeOptions);
  fakes.push(fake);
  const errors: Error[] = [];
  const store = new ClickHouseStore({ url: fake.url, flushIntervalMs: 60_000, onError: (e) => errors.push(e), ...options });
  stores.push(store);
  return { fake, store, errors };
}

afterEach(async () => {
  for (const store of stores.splice(0)) {
    (store as unknown as { closed: boolean }).closed = true;
    clearInterval((store as unknown as { timer: ReturnType<typeof setInterval> }).timer);
  }
  for (const fake of fakes.splice(0)) await fake.close();
});

const at = (minute: number): string => new Date(Date.UTC(2026, 11, 1, 10, minute)).toISOString();

describe("ClickHouseStore", () => {
  it("records without waiting and sends one JSONEachRow insert per batch", async () => {
    const { fake, store } = await setup();
    fake.state.stall = true;
    const started = Date.now();
    // record() returns nothing to await, even with a server that never answers.
    expect(store.record(hit({ id: "a", timestamp: at(1) }))).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(50);
    expect(store.stats().queued).toBe(1);
    fake.state.stall = false;
    await fake.close();
    fakes.splice(fakes.indexOf(fake), 1);

    const { fake: live, store: second } = await setup();
    second.record(hit({ id: "a", ip: "198.51.100.1", timestamp: at(1), detections: [{ detector: "decoy-path", summary: "x", score: 4 }, { detector: "decoy-path", summary: "y", score: 1 }], sensor: { id: "s1", site: "eu", tenant: "acme" } }));
    second.record(hit({ id: "b", timestamp: at(2) }));
    await second.flush();
    const inserts = live.calls.filter((c) => c.sql.startsWith("INSERT INTO `default`.`hackerpot_hits` "));
    expect(inserts).toHaveLength(1);
    expect(inserts[0]!.sql).toContain("FORMAT JSONEachRow");
    expect(live.rows.map((r) => r.id)).toEqual(["a", "b"]);
    const row = live.rows[0]!;
    expect(row).toMatchObject({ ip: "198.51.100.1", detectors: ["decoy-path", "decoy-path"], sensor: "s1", site: "eu", tenant: "acme", timestamp: "2026-12-01 10:01:00.000" });
    expect(JSON.parse(row.doc).id).toBe("a");
    expect(second.stats()).toMatchObject({ written: 2, queued: 0, dropped: 0, failed: 0 });
  });

  it("sends a batch as soon as batch_size rows are waiting", async () => {
    const { fake, store } = await setup({ batchSize: 2 });
    store.record(hit({ id: "1" }));
    store.record(hit({ id: "2" }));
    await store.flush();
    expect(fake.rows).toHaveLength(2);
  });

  it("drops and counts hits past max_buffered instead of growing", async () => {
    const { fake, store } = await setup({ batchSize: 2, maxBuffered: 3 });
    fake.state.stall = true;
    for (let i = 0; i < 10; i += 1) store.record(hit({ id: String(i) }));
    expect(store.stats()).toMatchObject({ queued: 3, dropped: 7 });
  });

  it("retries a failed batch under the same deduplication token, then drops it and says so", async () => {
    const { fake, store, errors } = await setup({ maxAttempts: 2 });
    let clock = 1_000_000;
    (store as unknown as { now: () => number }).now = () => clock;
    fake.state.failInserts = 5;
    store.record(hit({ id: "x" }));
    await store.flush();
    expect(store.stats()).toMatchObject({ queued: 1, failed: 0 });
    // Inside the backoff, nothing is sent.
    await store.flush();
    expect(fake.state.tokens).toHaveLength(1);
    clock += 60_000;
    await store.flush();
    expect(fake.state.tokens).toHaveLength(2);
    expect(fake.state.tokens[0]).toBe(fake.state.tokens[1]);
    expect(store.stats()).toMatchObject({ queued: 0, failed: 1, written: 0 });
    expect(errors.at(-1)?.message).toMatch(/dropped after 2 attempts/);
  });

  it("creates the tables through numbered migrations, once", async () => {
    const { fake, store } = await setup();
    await store.ensureSchema();
    const created = fake.statements().filter((s) => s.startsWith("CREATE TABLE"));
    expect(created.map((s) => /CREATE TABLE IF NOT EXISTS (\S+)/.exec(s)?.[1])).toEqual(["`default`.`hackerpot_hits_migrations`", "`default`.`hackerpot_hits`", "`default`.`hackerpot_hits_annotations`"]);
    const table = created[1]!;
    expect(table).toContain("PARTITION BY toYYYYMM(timestamp)");
    expect(table).toContain("ORDER BY (tenant, timestamp, ip)");
    expect(table).toContain("tenant LowCardinality(String)");
    expect(table).toContain("detectors Array(LowCardinality(String))");
    expect(table).toContain("ENGINE = MergeTree");
    expect(fake.migrations).toEqual([1, 2]);

    // A second process against the same server applies nothing again.
    const again = new ClickHouseStore({ url: fake.url, flushIntervalMs: 60_000 });
    stores.push(again);
    const before = fake.calls.length;
    await again.ensureSchema();
    expect(fake.statements().slice(before).filter((s) => s.startsWith("CREATE TABLE IF NOT EXISTS `default`.`hackerpot_hits`"))).toEqual([]);
  });

  it("writes into tables an operator created, with a user that may not run DDL", async () => {
    const { fake, store } = await setup();
    await store.ensureSchema();
    fake.state.refuseDdl = true;
    const errors: Error[] = [];
    const limited = new ClickHouseStore({ url: fake.url, retentionSeconds: 3600, flushIntervalMs: 60_000, onError: (e) => errors.push(e) });
    stores.push(limited);
    limited.record(hit({ id: "w" }));
    await limited.flush();
    expect(fake.rows.map((r) => r.id)).toEqual(["w"]);
    // The TTL it could not set is said, once, and did not stop the write.
    expect(errors.map((e) => e.message)).toEqual([expect.stringMatching(/retention TTL not applied.*497/)]);
  });

  it("writes ReplicatedMergeTree ON CLUSTER DDL when asked", async () => {
    const { fake, store } = await setup({ engine: "ReplicatedMergeTree", cluster: "main" });
    await store.ensureSchema();
    const hits = fake.statements().find((s) => s.startsWith("CREATE TABLE IF NOT EXISTS `default`.`hackerpot_hits` "))!;
    expect(hits).toContain("ON CLUSTER `main`");
    expect(hits).toContain("ENGINE = ReplicatedMergeTree");
    expect(fake.statements().find((s) => s.includes("hackerpot_hits_annotations"))).toContain("ReplicatedReplacingMergeTree(at)");
  });

  it("keeps the TTL in step with the retention and leaves it alone when it already is", async () => {
    const { fake, store } = await setup({ retentionSeconds: 86_400 });
    await store.ensureSchema();
    const alters = (): string[] => fake.statements().filter((s) => s.startsWith("ALTER TABLE"));
    expect(alters()).toEqual([
      "ALTER TABLE `default`.`hackerpot_hits` MODIFY TTL toDateTime(timestamp) + toIntervalSecond(86400)",
      "ALTER TABLE `default`.`hackerpot_hits_annotations` MODIFY TTL toDateTime(at) + toIntervalSecond(86400)",
    ]);
    const same = new ClickHouseStore({ url: fake.url, retentionSeconds: 86_400, flushIntervalMs: 60_000 });
    stores.push(same);
    await same.ensureSchema();
    expect(alters()).toHaveLength(2);
    const off = new ClickHouseStore({ url: fake.url, flushIntervalMs: 60_000 });
    stores.push(off);
    await off.ensureSchema();
    expect(alters().slice(2)).toEqual(["ALTER TABLE `default`.`hackerpot_hits` REMOVE TTL", "ALTER TABLE `default`.`hackerpot_hits_annotations` REMOVE TTL"]);
  });

  it("with holds on, removes the TTL and leaves retention to its own sweep", async () => {
    const { fake, store } = await setup({ retentionSeconds: 86_400, holds: holdsOf([]) });
    fake.ttl.set("`default`.`hackerpot_hits`", "toDateTime(timestamp) + toIntervalSecond(86400)");
    fake.ttl.set("`default`.`hackerpot_hits_annotations`", "toDateTime(at) + toIntervalSecond(86400)");
    await store.ensureSchema();
    expect(fake.statements().filter((s) => s.startsWith("ALTER TABLE"))).toEqual(["ALTER TABLE `default`.`hackerpot_hits` REMOVE TTL", "ALTER TABLE `default`.`hackerpot_hits_annotations` REMOVE TTL"]);
    // Without holds there is no sweep: the TTL does retention.
    const plain = (await setup({ retentionSeconds: 86_400 })).store;
    expect(await plain.sweep()).toBeUndefined();
  });

  it("sweeps expired rows and their annotations, leaving every row a hold covers", async () => {
    const now = Date.UTC(2026, 11, 3, 10, 0);
    const holds = holdsOf([
      { id: "h_ip", ips: new Set(["198.51.100.1", "ph:tok"]), fromMs: Date.UTC(2026, 11, 1, 10, 0), toMs: Date.UTC(2026, 11, 1, 10, 5) },
      { id: "h_case", caseMembers: { incidents: new Set(["inc"]), ips: new Set(["198.51.100.2"]), actors: new Set(["actor"]) } },
      { id: "h_query", query: { detector: "sqli", sensor: "s1", site: "eu", tenant: "acme", fingerprint: "fp" } },
    ]);
    const reports: unknown[] = [];
    const { fake, store } = await setup({ retentionSeconds: 86_400, holds, now: () => now, onSweep: (r) => reports.push(r) });
    const sqli = [{ detector: "sqli", summary: "x", score: 5 }];
    const rows = [
      hit({ id: "in-range", ip: "198.51.100.1", timestamp: at(2) }),
      hit({ id: "token", ip: "ph:tok", timestamp: at(3) }),
      hit({ id: "out-of-range", ip: "198.51.100.1", timestamp: at(30) }),
      hit({ id: "inc", timestamp: at(4) }),
      hit({ id: "case-ip", ip: "198.51.100.2", timestamp: at(5) }),
      hit({ id: "actor-row", fingerprint: "actor", timestamp: at(6) }),
      hit({ id: "query", detections: sqli, fingerprint: "fp", sensor: { id: "s1", site: "eu", tenant: "acme" }, timestamp: at(7) }),
      hit({ id: "query-other-site", detections: sqli, fingerprint: "fp", sensor: { id: "s1", site: "us", tenant: "acme" }, timestamp: at(8) }),
      hit({ id: "plain", timestamp: at(9) }),
      hit({ id: "recent", timestamp: new Date(now - 1000).toISOString() }),
    ];
    for (const row of rows) store.record(row);
    await store.flush();
    await store.annotate("plain", { reputation: { verdict: "malicious", providers: [] } as never });
    await store.annotate("inc", { reputation: { verdict: "malicious", providers: [] } as never });
    const report = await store.sweep();
    const expected = rows.filter((row) => Date.parse(row.timestamp) >= now - 86_400_000 || holds.isHeld(row)).map((row) => row.id);
    expect(fake.rows.map((r) => r.id).sort()).toEqual(expected.sort());
    expect(expected.sort()).toEqual(["actor-row", "case-ip", "in-range", "inc", "query", "recent", "token"]);
    expect(report).toMatchObject({ store: "clickhouse", removedHits: 3, cutoff: "2026-12-02T10:00:00.000Z" });
    expect(reports).toHaveLength(1);
    expect(fake.annotations.map((a) => a.id)).toEqual(["inc"]);
    const deletes = fake.calls.filter((c) => c.sql.startsWith("DELETE FROM"));
    expect(deletes[0]!.sql).toBe("DELETE FROM `default`.`hackerpot_hits_annotations` WHERE has({ids:Array(String)}, id)");
    expect(deletes[1]!.sql).toBe(
      "DELETE FROM `default`.`hackerpot_hits` WHERE has({ids:Array(String)}, id) AND timestamp < fromUnixTimestamp64Milli({cutoff:Int64}, 'UTC') AND NOT ((has({h0_ips:Array(String)}, ip) AND ((timestamp >= fromUnixTimestamp64Milli({h0_from:Int64}, 'UTC') AND timestamp <= fromUnixTimestamp64Milli({h0_to:Int64}, 'UTC')) OR NOT match(JSONExtractString(doc, 'timestamp'), '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])'))) OR ((has({h1_case_ids:Array(String)}, id) OR has({h1_case_ips:Array(String)}, ip) OR has({h1_case_actors:Array(String)}, fingerprint))) OR (fingerprint = {h2_fingerprint:String} AND has(detectors, {h2_detector:String}) AND sensor = {h2_sensor:String} AND site = {h2_site:String} AND tenant = {h2_tenant:String}))",
    );
    expect(deletes[1]!.params).toMatchObject({ cutoff: String(now - 86_400_000), h0_ips: "['198.51.100.1','ph:tok']", h0_from: String(Date.UTC(2026, 11, 1, 10, 0)), h2_tenant: "acme" });
    expect(fake.calls.some((c) => /198\.51|acme|sqli/.test(c.sql))).toBe(false);
  });

  it("sweeps with ALTER TABLE … DELETE in mutation mode, and skips a pass a hold cannot be put into", async () => {
    const now = Date.UTC(2026, 11, 3, 10, 0);
    const holds = holdsOf([]);
    const { fake, store, errors } = await setup({ retentionSeconds: 86_400, holds, now: () => now, eraseMode: "mutation" });
    store.record(hit({ id: "old", timestamp: at(1) }));
    store.record(hit({ id: "old2", timestamp: at(2) }));
    await store.flush();
    holds.list.push({ id: "h_bad", ips: undefined, fromMs: Number.NaN, toMs: undefined, incidents: undefined, caseMembers: undefined, query: undefined });
    expect(await store.sweep()).toBeUndefined();
    expect(await store.sweep()).toBeUndefined();
    expect(errors.filter((e) => /range does not parse/.test(e.message))).toHaveLength(1);
    expect(fake.rows).toHaveLength(2);
    const [erased] = await store.eraseSubject("203.0.113.7");
    expect(erased!.errors?.[0]).toMatch(/could not be put into a query/);
    expect(fake.rows).toHaveLength(2);
    holds.list.length = 0;
    expect(await store.sweep()).toMatchObject({ removedHits: 2 });
    expect(fake.statements().filter((s) => /^ALTER TABLE .* DELETE WHERE/.test(s))).toEqual([
      "ALTER TABLE `default`.`hackerpot_hits_annotations` DELETE WHERE has({ids:Array(String)}, id)",
      "ALTER TABLE `default`.`hackerpot_hits` DELETE WHERE has({ids:Array(String)}, id) AND timestamp < fromUnixTimestamp64Milli({cutoff:Int64}, 'UTC')",
    ]);
  });

  it("erases a subject but keeps its held rows, stored and buffered", async () => {
    const holds = holdsOf([{ id: "h_inc", incidents: new Set(["held", "held-buffered"]) }]);
    const { fake, store } = await setup({ holds });
    store.record(hit({ id: "held", ip: "198.51.100.5" }));
    store.record(hit({ id: "gone", ip: "198.51.100.5" }));
    await store.flush();
    store.record(hit({ id: "held-buffered", ip: "198.51.100.5" }));
    store.record(hit({ id: "gone-buffered", ip: "198.51.100.5" }));
    const [report] = await store.eraseSubject("198.51.100.5");
    expect(report).toEqual({ store: "clickhouse", removed: 2, scores: 0, errors: ["2 record(s) under a legal hold were kept"] });
    await store.flush();
    expect(fake.rows.map((r) => r.id).sort()).toEqual(["held", "held-buffered"]);
    expect(fake.statements().filter((s) => s.startsWith("DELETE FROM `default`.`hackerpot_hits` "))).toEqual(["DELETE FROM `default`.`hackerpot_hits` WHERE ip = {ip:String} AND NOT ((has({h0_ids:Array(String)}, id)))"]);
  });

  it("pushes every query field down as a parameter, never as SQL text", async () => {
    const { fake, store } = await setup();
    const hostile = "1.2.3.4' OR 1=1 --\t\\n";
    store.record(hit({ id: "h", ip: hostile, timestamp: at(5), fingerprint: "fp\\x", sensor: { id: "s'1", site: "eu", tenant: "t1" } }));
    store.record(hit({ id: "other", ip: "203.0.113.9", timestamp: at(6) }));
    await store.flush();
    const found = await store.query({ ip: hostile, detector: "decoy-path", fingerprint: "fp\\x", sinceMs: Date.parse(at(4)), sensor: "s'1", site: "eu", tenants: ["t1", "o'ther"], limit: 5 });
    expect(found.map((h) => h.id)).toEqual(["h"]);
    const select = fake.calls.find((c) => c.sql.startsWith("SELECT doc FROM"))!;
    expect(select.sql).toContain("ip = {ip:String}");
    expect(select.sql).toContain("has(detectors, {detector:String})");
    expect(select.sql).toContain("has({tenants:Array(String)}, tenant)");
    expect(select.sql).toContain("LIMIT {limit:UInt32}");
    // No value reached the statement text.
    for (const value of ["1.2.3.4", "fp\\x", "s'1", "o'ther", "decoy-path"]) expect(select.sql).not.toContain(value);
    expect(decodeParam(select.params["ip"]!)).toBe(hostile);
    expect(parseArray(select.params["tenants"]!)).toEqual(["t1", "o'ther"]);
    expect(select.params["limit"]).toBe("5");
  });

  it("fails a tenant filter closed: an empty list matches nothing", async () => {
    const { store } = await setup();
    store.record(hit({ id: "a", sensor: { id: "s", tenant: "t1" } }));
    await store.flush();
    expect(await store.query({ tenants: [] })).toEqual([]);
    expect((await store.query({ tenants: ["t1"] })).map((h) => h.id)).toEqual(["a"]);
  });

  it("lists newest max_hits oldest first, with hits still buffered merged in", async () => {
    const { store } = await setup({ maxHits: 3 });
    for (let i = 0; i < 4; i += 1) store.record(hit({ id: `s${i}`, timestamp: at(i) }));
    await store.flush();
    store.record(hit({ id: "buffered", timestamp: at(10) }));
    expect((await store.list()).map((h) => h.id)).toEqual(["s2", "s3", "buffered"]);
    const page = await listIncidents(store, new URLSearchParams("limit=2"));
    expect(page.map((h) => h.id)).toEqual(["buffered", "s3"]);
  });

  it("answers reads from the buffer alone while the server is down", async () => {
    const { fake, store, errors } = await setup();
    await fake.close();
    fakes.splice(fakes.indexOf(fake), 1);
    store.record(hit({ id: "only" }));
    expect((await store.list()).map((h) => h.id)).toEqual(["only"]);
    expect(errors.length).toBeGreaterThan(0);
  });

  it("sums an address's score in the server, adds what is buffered, and caches it", async () => {
    const { fake, store } = await setup({ scoreCacheMs: 60_000 });
    store.record(hit({ ip: "198.51.100.7", score: 10 }));
    store.record(hit({ ip: "198.51.100.7", score: 5 }));
    await store.flush();
    store.record(hit({ ip: "198.51.100.7", score: 2 }));
    expect(await store.scoreFor("198.51.100.7")).toBe(17);
    const sums = (): number => fake.calls.filter((c) => c.sql.startsWith("SELECT sum(score)")).length;
    expect(sums()).toBe(1);
    store.record(hit({ ip: "198.51.100.7", score: 3 }));
    expect(await store.scoreFor("198.51.100.7")).toBe(20);
    expect(sums()).toBe(1);
    expect(await store.scoreFor("198.51.100.99")).toBe(0);
  });

  it("gives up on a score lookup at score_timeout_ms and reads it as 0", async () => {
    const { fake, store, errors } = await setup({ scoreTimeoutMs: 100 });
    await store.ensureSchema();
    fake.state.stall = true;
    const started = Date.now();
    expect(await store.scoreFor("198.51.100.1")).toBe(0);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(errors.length).toBe(1);
  });

  it("computes the /stats aggregates in the server, scoped to tenants", async () => {
    const { fake, store } = await setup();
    store.record(hit({ id: "1", ip: "198.51.100.1", score: 10, timestamp: at(1), respondedWith: "decoy-content", sensor: { id: "s", tenant: "a" } }));
    store.record(hit({ id: "2", ip: "198.51.100.1", score: 5, timestamp: at(2), respondedWith: "block", sensor: { id: "s", tenant: "a" } }));
    store.record(hit({ id: "3", ip: "198.51.100.2", score: 1, timestamp: at(3), detections: [{ detector: "rate-spike", summary: "r", score: 1 }], sensor: { id: "s", tenant: "b" } }));
    await store.flush();
    const stats = await computeStats(store);
    expect(stats).toEqual({
      totalIncidents: 3,
      uniqueIps: 2,
      byDetector: { "decoy-path": 2, "rate-spike": 1 },
      byResponse: { "decoy-content": 2, block: 1 },
      topOffenders: [
        { ip: "198.51.100.1", score: 15, incidents: 2 },
        { ip: "198.51.100.2", score: 1, incidents: 1 },
      ],
      firstSeen: at(1),
      lastSeen: at(3),
    });
    // computeStats never read list(): every aggregate was a query.
    expect(fake.calls.some((c) => c.sql.startsWith("SELECT doc FROM"))).toBe(false);

    const scoped = await computeStats(new TenantStoreView(store, ["b"]));
    expect(scoped.totalIncidents).toBe(1);
    expect(scoped.topOffenders).toEqual([{ ip: "198.51.100.2", score: 1, incidents: 1 }]);
    expect(fake.calls.filter((c) => c.sql.startsWith("SELECT count() AS total")).at(-1)!.sql).toContain("has({tenants:Array(String)}, tenant)");
  });

  it("falls back to list() when the server cannot aggregate", async () => {
    const { fake, store } = await setup();
    store.record(hit({ id: "x" }));
    await fake.close();
    fakes.splice(fakes.indexOf(fake), 1);
    expect(await store.summarize()).toBeUndefined();
    expect((await computeStats(store)).totalIncidents).toBe(1);
  });

  it("merges a late annotation into the hit on read", async () => {
    const { fake, store } = await setup();
    store.record(hit({ id: "r1" }));
    await store.flush();
    await store.annotate("r1", { reputation: { verdict: "malicious", providers: [] } as never });
    expect(fake.annotations).toHaveLength(1);
    const [read] = await store.list();
    expect(read?.reputation).toEqual({ verdict: "malicious", providers: [] });
  });

  it("exports a subject oldest first, buffered hits included", async () => {
    const { store } = await setup();
    store.record(hit({ id: "e1", ip: "198.51.100.3", timestamp: at(2) }));
    store.record(hit({ id: "x", ip: "198.51.100.4", timestamp: at(1) }));
    await store.flush();
    store.record(hit({ id: "e0", ip: "198.51.100.3", timestamp: at(1) }));
    const [part] = await store.exportSubject("198.51.100.3");
    expect(part).toMatchObject({ store: "clickhouse", truncated: false });
    expect(part!.hits.map((h) => h.id)).toEqual(["e0", "e1"]);
  });

  it("erases a subject with a lightweight DELETE by parameter, annotations and buffer included", async () => {
    const { fake, store } = await setup();
    store.record(hit({ id: "d1", ip: "198.51.100.5" }));
    store.record(hit({ id: "keep", ip: "198.51.100.6" }));
    await store.flush();
    await store.annotate("d1", { reputation: { verdict: "malicious", providers: [] } as never });
    store.record(hit({ id: "d2", ip: "198.51.100.5" }));
    const [report] = await store.eraseSubject("198.51.100.5");
    expect(report).toEqual({ store: "clickhouse", removed: 2, scores: 0 });
    expect(fake.rows.map((r) => r.id)).toEqual(["keep"]);
    expect(fake.annotations).toEqual([]);
    const deletes = fake.calls.filter((c) => c.sql.startsWith("DELETE FROM"));
    expect(deletes.map((c) => c.sql)).toEqual(["DELETE FROM `default`.`hackerpot_hits_annotations` WHERE has({ids:Array(String)}, id)", "DELETE FROM `default`.`hackerpot_hits` WHERE ip = {ip:String}"]);
    expect(store.stats().queued).toBe(0);
  });

  it("erases with ALTER TABLE … DELETE in mutation mode", async () => {
    const { fake, store } = await setup({ eraseMode: "mutation", cluster: "c1" });
    store.record(hit({ id: "m", ip: "198.51.100.8" }));
    await store.flush();
    await store.eraseSubject("198.51.100.8");
    expect(fake.statements().filter((s) => s.startsWith("ALTER TABLE") && s.includes("DELETE"))).toEqual([
      "ALTER TABLE `default`.`hackerpot_hits_annotations` ON CLUSTER `c1` DELETE WHERE has({ids:Array(String)}, id)",
      "ALTER TABLE `default`.`hackerpot_hits` ON CLUSTER `c1` DELETE WHERE ip = {ip:String}",
    ]);
  });

  it("pings with the store's credentials: refused credentials are not ready", async () => {
    const { store, fake } = await setup({ username: "hp", password: "right" }, { user: "hp", password: "right" });
    expect(await store.ping()).toBe(true);
    expect(fake.calls[0]!.auth).toBe(`Basic ${Buffer.from("hp:right").toString("base64")}`);
    const wrong = new ClickHouseStore({ url: fake.url, username: "hp", password: "wrong", flushIntervalMs: 60_000 });
    stores.push(wrong);
    expect(await wrong.ping()).toBe(false);
  });

  it("ranks and buckets in the server for the volume and top-N views", async () => {
    const { fake, store } = await setup();
    await store.ensureSchema();
    // The fake does not evaluate these; what is checked is what was asked.
    await store.timeline({ bucketSeconds: 3600, sinceMs: 0, tenants: ["a"] }).catch(() => undefined);
    await store.top("path", { limit: 5 }).catch(() => undefined);
    const timeline = fake.calls.find((c) => c.sql.includes("toStartOfInterval"))!;
    expect(timeline.sql).toContain("toIntervalSecond({bucket:UInt32})");
    expect(timeline.params["bucket"]).toBe("3600");
    const top = fake.calls.find((c) => c.sql.startsWith("SELECT path AS v"))!;
    expect(top.params["limit"]).toBe("5");
  });

  it("refuses identifiers that would need quoting", () => {
    expect(() => new ClickHouseStore({ url: "http://x", table: "hits; DROP TABLE x" })).toThrow(/plain identifier/);
    expect(() => new ClickHouseStore({ url: "http://x", database: "db`" })).toThrow(/plain identifier/);
    expect(() => new ClickHouseStore({ url: "http://x", cluster: "a b" })).toThrow(/plain identifier/);
    expect(() => new ClickHouseStore({ url: "ftp://x" })).toThrow(/http/);
  });

  it("escapes parameter values for the server's text format", () => {
    expect(clickhouseParamString("a\\b\tc\nd")).toBe("a\\\\b\\tc\\nd");
    expect(clickhouseParamArray(["x'y", "z\\"])).toBe("['x\\'y','z\\\\']");
    expect(parseArray(clickhouseParamArray(["x'y", "z\\", "t\tn"]))).toEqual(["x'y", "z\\", "t\tn"]);
  });
});

describe("[store.clickhouse]", () => {
  const parse = (toml: string) => parseConfigText(toml, "test.toml");

  it("is off by default and on with a url", () => {
    expect(parse("").store.clickhouse.enabled).toBe(false);
    const config = parse('[store.clickhouse]\nurl = "https://ch.internal:8443"\nusername = "hp"\npassword = "env:CH_PASSWORD"\nretention = "30d"\nengine = "ReplicatedMergeTree"\ncluster = "main"');
    expect(config.store.clickhouse).toMatchObject({ enabled: true, url: "https://ch.internal:8443", engine: "ReplicatedMergeTree", cluster: "main", retentionSeconds: 30 * 86_400, password: "env:CH_PASSWORD" });
  });

  it("refuses what would be spliced into DDL unchecked, and half-set auth", () => {
    expect(() => parse('[store.clickhouse]\nurl = "http://ch:8123"\ntable = "hits-x"')).toThrow(ConfigError);
    expect(() => parse('[store.clickhouse]\nurl = "http://ch:8123"\ndatabase = "1db"')).toThrow(/plain identifier/);
    expect(() => parse('[store.clickhouse]\nurl = "http://ch:8123"\npassword = "x"')).toThrow(/username/);
    expect(() => parse('[store.clickhouse]\nurl = "tcp://ch:9000"')).toThrow(/http/);
    expect(() => parse('[store.clickhouse]\nurl = "http://ch:8123"\nmax_buffered = 10\nbatch_size = 100')).toThrow(/max_buffered/);
    expect(() => parse('[store.clickhouse]\nurl = "http://ch:8123"\nbogus = 1')).toThrow(ConfigError);
  });

  it("builds the store, a table per tenant with {tenant}, and refuses a tenant retention on a shared table", async () => {
    const built = createStore(parse('[sensor]\ntenant = "acme-eu"\n[store.clickhouse]\nurl = "http://127.0.0.1:1"\ntable = "hits_{tenant}"'));
    expect(built.clickhouse).toBeInstanceOf(ClickHouseStore);
    expect(built.describe).toContain("default.hits_acme_eu");
    await built.close();
    expect(() => createStore(parse('[sensor]\ntenant = "acme"\n[tenants.acme]\nretention = "7d"\n[store.clickhouse]\nurl = "http://127.0.0.1:1"\nretention = "30d"'))).toThrow(/\{tenant\}/);
    expect(() => createStore(parse('[store.clickhouse]\nurl = "http://127.0.0.1:1"\ntable = "hits_{tenant}"'))).toThrow(/\[sensor\] tenant/);
  });

  it("reports the ClickHouse host for data residency, ClickHouse Cloud regions included", () => {
    const report = residencyReport(parse('[residency]\nregion = "eu"\n[store.clickhouse]\nurl = "https://abc123.us-east-1.aws.clickhouse.cloud:8443"'));
    expect(report.endpoints).toEqual([expect.objectContaining({ section: "store.clickhouse", key: "store.clickhouse.url", host: "abc123.us-east-1.aws.clickhouse.cloud", region: "us", ok: false })]);
    const eu = residencyReport(parse('[residency]\nregion = "eu"\n[store.clickhouse]\nurl = "https://abc123.europe-west4.gcp.clickhouse.cloud:8443"'));
    expect(eu.problems).toEqual([]);
  });

  it("renders the write buffer's counters on /metrics", () => {
    const text = new IncidentCounters().render(undefined, undefined, undefined, { operational: { storeWrites: { clickhouse: { sent: 5, dropped: 2, failed: 1, queued: 3 } } } });
    expect(text).toContain('hackerpot_store_written_total{store="clickhouse"} 5');
    expect(text).toContain('hackerpot_store_dropped_total{store="clickhouse",reason="queue_full"} 2');
    expect(text).toContain('hackerpot_store_dropped_total{store="clickhouse",reason="failed"} 1');
    expect(text).toContain('hackerpot_store_queued{store="clickhouse"} 3');
  });
});

