import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { renderOperatorEntry } from "../src/management/alerts.js";
import { ManualClock } from "../src/internal/clock.js";
import {
  AUTH_FAILURE_WINDOW_MS,
  AuthFailureRecorder,
  FileOperatorLog,
  formatOperatorEntry,
  GENESIS_HASH,
  hashOperatorEntry,
  MAX_AUTH_FAILURE_ENTRIES,
  MAX_OPLOG_DETAIL_BYTES,
  rotatedOperatorLogs,
  verifyOperatorLog,
  type OperatorAction,
  type OperatorLogEntry,
} from "../src/oplog.js";

/**
 * The operator log: a hash chain that finds an edited, removed or reordered entry, survives
 * a restart and a rotation, and cannot be flooded by whoever is guessing keys.
 */

const dir = (): string => mkdtempSync(join(tmpdir(), "hackerpot-oplog-"));
const lines = (path: string): string[] => readFileSync(path, "utf8").split("\n").filter(Boolean);

function filled(path: string, count: number, clock = new ManualClock(Date.parse("2026-12-01T00:00:00Z"))): FileOperatorLog {
  const log = new FileOperatorLog({ path, clock });
  for (let i = 0; i < count; i += 1) {
    log.record({ actor: "ops", action: "policy.apply", target: "dashboard", detail: { n: i } });
    clock.advance(1000);
  }
  return log;
}

describe("the operator log chain", () => {
  it("links every entry to the one before it and verifies", () => {
    const path = join(dir(), "oplog.jsonl");
    const log = filled(path, 5);
    const entries = lines(path).map((line) => JSON.parse(line) as OperatorLogEntry);
    expect(entries[0]!.prev).toBe(GENESIS_HASH);
    expect(entries.map((e) => e.seq)).toEqual([1, 2, 3, 4, 5]);
    for (let i = 1; i < entries.length; i += 1) expect(entries[i]!.prev).toBe(entries[i - 1]!.hash);
    expect(verifyOperatorLog([path])).toEqual({ ok: true, entries: 5, head: log.chainHead, anchor: GENESIS_HASH });
  });

  it("finds an edited entry", () => {
    const path = join(dir(), "oplog.jsonl");
    filled(path, 4);
    const content = lines(path);
    content[1] = content[1]!.replace('"actor":"ops"', '"actor":"someone-else"');
    writeFileSync(path, `${content.join("\n")}\n`);
    const result = verifyOperatorLog([path]);
    expect(result.ok).toBe(false);
    expect(result.problem).toMatchObject({ line: 2, reason: expect.stringMatching(/edited/) });
    expect(result.entries).toBe(1);
  });

  it("finds a removed entry and a reordered pair", () => {
    const path = join(dir(), "oplog.jsonl");
    filled(path, 4);
    const content = lines(path);
    writeFileSync(path, `${[content[0], content[2], content[3]].join("\n")}\n`);
    expect(verifyOperatorLog([path]).problem).toMatchObject({ line: 2, reason: expect.stringMatching(/removed, inserted or reordered/) });
    writeFileSync(path, `${[content[0], content[2], content[1], content[3]].join("\n")}\n`);
    expect(verifyOperatorLog([path]).ok).toBe(false);
  });

  it("finds a rewritten entry whose hash was recomputed, by the link after it", () => {
    const path = join(dir(), "oplog.jsonl");
    filled(path, 3);
    const content = lines(path).map((line) => JSON.parse(line) as OperatorLogEntry);
    // Somebody who knows the format can rehash the entry they changed; the next entry still
    // points at the original.
    const forged = { ...content[1]!, actor: "nobody" };
    const { hash: _hash, ...rest } = forged;
    forged.hash = hashOperatorEntry(rest);
    writeFileSync(path, `${[content[0], forged, content[2]].map((e) => JSON.stringify(e)).join("\n")}\n`);
    expect(verifyOperatorLog([path]).problem).toMatchObject({ line: 3 });
  });

  it("continues the chain after a restart rather than forking it", () => {
    const path = join(dir(), "oplog.jsonl");
    filled(path, 2);
    const reopened = new FileOperatorLog({ path });
    reopened.record({ actor: "system", action: "service.start" });
    expect(verifyOperatorLog([path])).toMatchObject({ ok: true, entries: 3 });
    expect(reopened.query({ limit: 10 }).map((e) => e.seq)).toEqual([3, 2, 1]);
  });

  it("sets a damaged tail aside and starts a new chain beside it", () => {
    const d = dir();
    const path = join(d, "oplog.jsonl");
    filled(path, 2);
    appendFileSync(path, '{"seq":3,"torn');
    const errors: Error[] = [];
    const reopened = new FileOperatorLog({ path, onError: (e) => errors.push(e) });
    reopened.record({ actor: "system", action: "service.start" });
    expect(errors[0]?.message).toMatch(/damaged/);
    expect(rotatedOperatorLogs(path)).toHaveLength(1);
    expect(verifyOperatorLog([path])).toMatchObject({ ok: true, entries: 1, anchor: GENESIS_HASH });
  });

  it("bounds what one entry may carry", () => {
    const path = join(dir(), "oplog.jsonl");
    const log = new FileOperatorLog({ path });
    log.record({ actor: "x".repeat(1000), action: "policy.apply", target: "t\nforged", detail: { after: "y".repeat(100_000) } });
    const [line] = lines(path);
    expect(Buffer.byteLength(line!)).toBeLessThan(MAX_OPLOG_DETAIL_BYTES + 1000);
    const entry = JSON.parse(line!) as OperatorLogEntry;
    expect(entry.actor.length).toBeLessThanOrEqual(201);
    expect(entry.detail).toMatchObject({ truncated: true });
    expect(verifyOperatorLog([path]).ok).toBe(true);
  });

  it("never throws from record, reporting the failure instead", () => {
    const d = dir();
    const errors: Error[] = [];
    // A directory where the file should be: every append fails.
    const log = new FileOperatorLog({ path: d, onError: (e) => errors.push(e) });
    expect(() => log.record({ actor: "a", action: "b" })).not.toThrow();
    expect(errors.length).toBeGreaterThan(0);
  });
});

describe("rotation", () => {
  it("rolls at max_bytes, keeps the chain across files, and prunes past keep", () => {
    const path = join(dir(), "oplog.jsonl");
    const clock = new ManualClock(Date.parse("2026-12-01T00:00:00Z"));
    const log = new FileOperatorLog({ path, maxBytes: 2000, keep: 2, clock });
    const big = { note: "z".repeat(600) };
    for (let i = 0; i < 12; i += 1) {
      log.record({ actor: "ops", action: "policy.apply", detail: big });
      clock.advance(1000);
    }
    const rotated = rotatedOperatorLogs(path);
    expect(rotated).toHaveLength(2);
    // The kept files and the live one form one unbroken chain, anchored where pruning cut it.
    const result = verifyOperatorLog([...rotated, path]);
    expect(result.ok).toBe(true);
    expect(result.anchor).not.toBe(GENESIS_HASH);
    expect(result.head).toBe(log.chainHead);
    // A file left out of the middle is noticed.
    expect(verifyOperatorLog([rotated[0]!, path]).ok).toBe(false);
  });

  it("names rotated files so a glob sorts them oldest first", () => {
    const d = dir();
    const path = join(d, "oplog.jsonl");
    writeFileSync(`${path}.20261201T000000Z-1`, "");
    writeFileSync(`${path}.20261201T000000Z`, "");
    writeFileSync(`${path}.20261130T000000Z`, "");
    writeFileSync(`${path}.unrelated`, "");
    expect(rotatedOperatorLogs(path).map((p) => p.slice(path.length + 1))).toEqual(["20261130T000000Z", "20261201T000000Z", "20261201T000000Z-1"]);
  });
});

describe("refused-auth entries", () => {
  it("writes the first few in a window in full and summarises the rest", () => {
    const clock = new ManualClock(0);
    const recorded: OperatorAction[] = [];
    const recorder = new AuthFailureRecorder({ record: (a) => void recorded.push(a) }, clock);
    for (let i = 0; i < 5000; i += 1) recorder.record({ actor: "anonymous", action: "auth.refused", target: "/stats", peer: `198.51.100.${i % 250}` });
    expect(recorded).toHaveLength(MAX_AUTH_FAILURE_ENTRIES);
    expect(recorded[0]).toMatchObject({ outcome: "refused", detail: { peer: "198.51.100.0" } });
    clock.advance(AUTH_FAILURE_WINDOW_MS);
    recorder.record({ actor: "anonymous", action: "auth.refused", target: "/stats" });
    const summary = recorded[MAX_AUTH_FAILURE_ENTRIES]!;
    expect(summary).toMatchObject({ action: "auth.refused-summary", detail: { suppressed: 5000 - MAX_AUTH_FAILURE_ENTRIES } });
    expect((summary.detail!["peers"] as string[]).length).toBeLessThanOrEqual(20);
    expect(recorded).toHaveLength(MAX_AUTH_FAILURE_ENTRIES + 2);
  });

  it("writes the pending summary on flush", () => {
    const recorded: OperatorAction[] = [];
    const recorder = new AuthFailureRecorder({ record: (a) => void recorded.push(a) }, new ManualClock(0));
    for (let i = 0; i < MAX_AUTH_FAILURE_ENTRIES + 3; i += 1) recorder.record({ actor: "anonymous", action: "auth.refused" });
    recorder.flush();
    expect(recorded.at(-1)).toMatchObject({ action: "auth.refused-summary", detail: { suppressed: 3 } });
  });
});

describe("querying and forwarding", () => {
  it("filters by since, actor and action prefix, newest first, bounded", () => {
    const path = join(dir(), "oplog.jsonl");
    const clock = new ManualClock(Date.parse("2026-12-01T00:00:00Z"));
    const log = new FileOperatorLog({ path, clock });
    log.record({ actor: "signal", action: "config.reload" });
    clock.advance(60_000);
    log.record({ actor: "ops", action: "policy.apply" });
    clock.advance(60_000);
    log.record({ actor: "anonymous", action: "auth.refused", outcome: "refused" });
    expect(log.query({ action: "auth." }).map((e) => e.actor)).toEqual(["anonymous"]);
    expect(log.query({ actor: "ops" }).map((e) => e.action)).toEqual(["policy.apply"]);
    expect(log.query({ since: "2026-12-01T00:01:00Z" }).map((e) => e.seq)).toEqual([3, 2]);
    expect(log.query({ limit: 1 }).map((e) => e.seq)).toEqual([3]);
  });

  it("hands each written entry on, and survives a forwarder that throws", () => {
    const path = join(dir(), "oplog.jsonl");
    const seen: OperatorLogEntry[] = [];
    const errors: Error[] = [];
    const log = new FileOperatorLog({
      path,
      onEntry: (entry) => {
        seen.push(entry);
        throw new Error("collector down");
      },
      onError: (e) => errors.push(e),
    });
    log.record({ actor: "a", action: "b" });
    log.record({ actor: "a", action: "c" });
    expect(seen.map((e) => e.seq)).toEqual([1, 2]);
    expect(errors).toHaveLength(2);
    expect(verifyOperatorLog([path]).ok).toBe(true);
  });

  it("renders one line for a collector, escaped, and a chat delivery, escaped", () => {
    const path = join(dir(), "oplog.jsonl");
    const log = new FileOperatorLog({ path });
    log.record({ actor: "anonymous", action: "auth.refused", target: "/x\r\nCEF:0|forged|", outcome: "refused" });
    const entry = log.query()[0]!;
    for (const format of ["cef", "text", "json", "ecs"]) expect(formatOperatorEntry(entry, format, "1.0.0")).not.toMatch(/[\r\n]/);
    expect(formatOperatorEntry(entry, "cef", "1.0.0")).toMatch(/^CEF:0\|hackerpot\|hackerpot\|1\.0\.0\|oplog:auth\.refused\|/);
    expect(JSON.parse(formatOperatorEntry(entry, "json", "1.0.0"))).toMatchObject({ kind: "oplog", seq: 1 });
    const slack = JSON.parse(renderOperatorEntry("slack", { ...entry, actor: "<!channel>" }));
    expect(slack.text).toContain("&lt;!channel&gt;");
    const discord = JSON.parse(renderOperatorEntry("discord", entry));
    expect(discord.allowed_mentions).toEqual({ parse: [] });
    expect(JSON.parse(renderOperatorEntry("hackerpot", entry))).toMatchObject({ type: "oplog", entry: { seq: 1 } });
  });
});

describe("hackerpot oplog verify", () => {
  afterEach(() => vi.restoreAllMocks());

  const capture = async (argv: string[]): Promise<{ code: number; out: string }> => {
    let out = "";
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
      out += String(chunk);
      return true;
    });
    const code = await main(argv);
    vi.restoreAllMocks();
    return { code, out };
  };

  it("exits 0 for an intact chain and 1 for a broken one, saying where", async () => {
    const path = join(dir(), "oplog.jsonl");
    filled(path, 3);
    const intact = await capture(["oplog", "verify", path]);
    expect(intact.code).toBe(0);
    expect(intact.out).toMatch(/^intact: 3 entries in 1 file\(s\), from the first entry ever written/);
    const content = lines(path);
    content[2] = content[2]!.replace('"n":2', '"n":9');
    writeFileSync(path, `${content.join("\n")}\n`);
    const broken = await capture(["oplog", "verify", path, "--json"]);
    expect(broken.code).toBe(1);
    expect(JSON.parse(broken.out)).toMatchObject({ ok: false, entries: 2, problem: { line: 3 } });
  });

  it("reads the configured path and its rotated files when none is named, and refuses bad arguments", async () => {
    const d = dir();
    const path = join(d, "oplog.jsonl");
    filled(path, 2);
    const config = join(d, "hackerpot.toml");
    writeFileSync(config, `[oplog]\npath = ${JSON.stringify(path)}\n`);
    const fromConfig = await capture(["oplog", "verify", "-c", config]);
    expect(fromConfig.code).toBe(0);
    expect(fromConfig.out).toContain("2 entries");
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    expect(await main(["oplog", "check"])).toBe(2);
    expect(await main(["oplog", "verify", "--strict", path])).toBe(2);
    expect(stderr).toHaveBeenCalled();
    expect(existsSync(path)).toBe(true);
  });
});
