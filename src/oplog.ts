import { createHash } from "node:crypto";
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, statSync, unlinkSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { systemClock, type Clock } from "./internal/clock.js";

/**
 * The operator log: an append-only, tamper-evident record of what operators did.
 *
 * Not the audit (`src/audit.ts`), which watches the shape of attack traffic. This records the
 * other side: a policy applied from the dashboard, a SIGHUP reload and what it changed, a key
 * refused at the management API, the service starting and stopping. The question it answers
 * is "who changed what, and when", asked after something went wrong, so it has to survive the
 * person who changed it wanting it to say something else.
 *
 * Each line is one JSON entry carrying the SHA-256 of the entry before it, and its own hash
 * over its content and that link. Editing, inserting or deleting a line breaks every hash
 * after it, and `verifyOperatorLog` (or `hackerpot oplog verify`) says where. A chain cannot
 * prove its own tail was not cut off: anything that keeps a copy of recent hashes elsewhere,
 * such as the syslog collector entries are forwarded to, closes that gap.
 */

/** What happened, as a caller reports it. */
export interface OperatorAction {
  /**
   * Who: a management key's name, a dashboard viewer's identity, `signal` for a SIGHUP or a
   * shutdown signal, `system` for the process itself, `anonymous` for a caller that did not
   * authenticate.
   */
  actor: string;
  /** Dotted verb: `config.reload`, `policy.replace`, `auth.refused`, `service.start`. */
  action: string;
  /** What it acted on: a config path, a route, an engine part. */
  target?: string | undefined;
  /** A small summary, before/after where there is one. Bounded when written. */
  detail?: Record<string, unknown> | undefined;
  /** Default `ok`. */
  outcome?: OperatorOutcome | undefined;
}

export type OperatorOutcome = "ok" | "refused" | "failed";

/** One line of the file. */
export interface OperatorLogEntry {
  /** Position in the chain, counted from 1 across rotations. */
  seq: number;
  /** ISO-8601. */
  ts: string;
  actor: string;
  action: string;
  target?: string;
  detail?: Record<string, unknown>;
  outcome: OperatorOutcome;
  /** `hash` of the entry before this one; 64 zeros for the first entry ever written. */
  prev: string;
  /** SHA-256 over this entry's other fields and `prev`. */
  hash: string;
}

/**
 * Anything that records operator actions.
 *
 * Public so a feature that changes something on an operator's behalf (an erasure, a login)
 * records it through the same interface the built-in actions use, without knowing whether a
 * file sits behind it. `record` never throws.
 */
export interface OperatorLog {
  record(action: OperatorAction): void;
}

/** Filters for `FileOperatorLog.query` and `GET /oplog`. */
export interface OperatorLogQuery {
  /** Only entries at or after this ISO timestamp. */
  since?: string;
  actor?: string;
  /** An exact action, or a prefix ending in `.` (`auth.`). */
  action?: string;
  /** Most recent N. Default 100, at most `MAX_OPLOG_QUERY`. */
  limit?: number;
}

/** The `prev` of the very first entry. */
export const GENESIS_HASH = "0".repeat(64);

/** Most entries one query returns, and how many the in-memory tail keeps for answering it. */
export const MAX_OPLOG_QUERY = 1000;

/**
 * Ceiling on one entry's `detail`, serialised. A policy can be large, and a before/after of
 * two of them would otherwise make one line of the log the size of the config file. Past
 * this the detail is replaced by its first bytes and a note.
 */
export const MAX_OPLOG_DETAIL_BYTES = 4096;

/** Ceiling on actor, action and target, in characters. Some of them quote a client. */
const MAX_FIELD_CHARS = 200;

/** How much of the live file is read back at startup to find the chain head and the tail. */
const TAIL_READ_BYTES = 1024 * 1024;

const cap = (text: string): string => (text.length > MAX_FIELD_CHARS ? `${text.slice(0, MAX_FIELD_CHARS)}…` : text);

/** JSON with every object's keys sorted, so a hash does not depend on key order. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonical(v))).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value as Record<string, unknown>)
      .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** The hash an entry should carry: over everything but `hash` itself, `prev` included. */
export function hashOperatorEntry(entry: Omit<OperatorLogEntry, "hash"> | OperatorLogEntry): string {
  const { hash: _hash, ...rest } = entry as OperatorLogEntry;
  return createHash("sha256").update(canonical(rest)).digest("hex");
}

/** Bounds a detail object; never throws on a value JSON cannot serialise. */
function boundDetail(detail: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (detail === undefined) return undefined;
  let text: string;
  try {
    text = JSON.stringify(detail);
  } catch {
    return { note: "detail could not be serialised" };
  }
  if (Buffer.byteLength(text, "utf8") <= MAX_OPLOG_DETAIL_BYTES) return JSON.parse(text) as Record<string, unknown>;
  return { truncated: true, excerpt: Buffer.from(text, "utf8").subarray(0, MAX_OPLOG_DETAIL_BYTES - 64).toString("utf8").replace(/�$/, "") };
}

/** Builds the next entry in a chain. Pure apart from the hash. */
export function chainEntry(action: OperatorAction, prev: string, seq: number, ts: string): OperatorLogEntry {
  const entry: Omit<OperatorLogEntry, "hash"> = { seq, ts, actor: cap(action.actor || "unknown"), action: cap(action.action || "unknown"), outcome: action.outcome ?? "ok", prev };
  if (action.target !== undefined) entry.target = cap(action.target);
  const detail = boundDetail(action.detail);
  if (detail !== undefined) entry.detail = detail;
  return { ...entry, hash: hashOperatorEntry(entry) };
}

export interface OperatorLogVerification {
  ok: boolean;
  /** Entries read and checked. */
  entries: number;
  /** Hash of the last entry that verified, for comparing against a copy kept elsewhere. */
  head: string | undefined;
  /**
   * `prev` of the first entry. `GENESIS_HASH` when the chain starts in what was given; any
   * other value means older files were rotated away, which the chain itself cannot rule out.
   */
  anchor: string | undefined;
  /** Where it broke. */
  problem?: { file: string; line: number; reason: string };
}

/**
 * Checks one chain, given as files oldest first (a rotated file before the live one).
 * Each entry must parse, hash to what it claims, link to the entry before it, and continue
 * its sequence number. The first entry of the first file is taken as the anchor.
 * `onEntry` is handed each entry once it has verified, for a caller that also needs the
 * hashes by position (checking time-stamp anchors, `src/oplog-anchor.ts`).
 */
export function verifyOperatorLog(files: readonly string[], options: { onEntry?: (entry: OperatorLogEntry) => void } = {}): OperatorLogVerification {
  let prev: string | undefined;
  let seq: number | undefined;
  let anchor: string | undefined;
  let entries = 0;
  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (error) {
      return { ok: false, entries, head: prev, anchor, problem: { file, line: 0, reason: `cannot read: ${(error as Error).message}` } };
    }
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      if (line === "" && i === lines.length - 1) break;
      const fail = (reason: string): OperatorLogVerification => ({ ok: false, entries, head: prev, anchor, problem: { file, line: i + 1, reason } });
      let entry: OperatorLogEntry;
      try {
        entry = JSON.parse(line) as OperatorLogEntry;
      } catch {
        return fail("not a JSON entry");
      }
      if (entry === null || typeof entry !== "object" || typeof entry.hash !== "string" || typeof entry.prev !== "string" || typeof entry.seq !== "number") return fail("not an operator log entry");
      if (hashOperatorEntry(entry) !== entry.hash) return fail("content does not match its hash: the entry was edited");
      if (prev === undefined) anchor = entry.prev;
      else if (entry.prev !== prev) return fail("does not link to the entry before it: an entry was removed, inserted or reordered");
      if (seq !== undefined && entry.seq !== seq + 1) return fail(`sequence jumps from ${seq} to ${entry.seq}`);
      prev = entry.hash;
      seq = entry.seq;
      entries += 1;
      options.onEntry?.(entry);
    }
  }
  return { ok: true, entries, head: prev, anchor };
}

/** Rotated siblings of a live file, oldest first. */
export function rotatedOperatorLogs(path: string): string[] {
  const dir = dirname(path);
  const base = basename(path);
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((name) => name.startsWith(`${base}.`) && /^\d{8}T\d{6}Z(-\d+)?$/.test(name.slice(base.length + 1)))
    .sort((a, b) => {
      const [ta, na] = a.slice(base.length + 1).split("-");
      const [tb, nb] = b.slice(base.length + 1).split("-");
      return ta! < tb! ? -1 : ta! > tb! ? 1 : Number(na ?? 0) - Number(nb ?? 0);
    })
    .map((name) => join(dir, name));
}

export interface FileOperatorLogOptions {
  /** The live file. Created, with its directory, if missing. */
  path: string;
  /** Rotate when the live file would pass this many bytes. 0 never rotates. Default 16 MiB. */
  maxBytes?: number;
  /** Rotated files kept beside the live one. 0 keeps every one. Default 10. */
  keep?: number;
  /** Called with each entry once it is on disk: forwarding to syslog, a webhook. Never awaited. */
  onEntry?: (entry: OperatorLogEntry) => void;
  /** Where a failure to write, rotate or forward is reported. Recording never throws. */
  onError?: (error: Error) => void;
  clock?: Clock;
}

/**
 * The operator log on disk: JSONL, hash-chained, rotated by size.
 *
 * Writes are synchronous, which this codebase refuses on the request path and accepts here on
 * purpose. Nothing here runs per honeypot request: entries come from operators, signals, and
 * refused management calls, and the last are bounded upstream (see `AuthFailureRecorder`). A
 * synchronous append is what makes the order on disk the order of the chain, and leaves an
 * entry written before the action it records returns.
 *
 * Rotated files are renamed with a UTC timestamp and kept uncompressed, so `verify` can read
 * a chain across them; the first entry of each new file links to the last of the one before.
 */
export class FileOperatorLog implements OperatorLog {
  readonly path: string;
  private readonly maxBytes: number;
  private readonly keep: number;
  private readonly onEntry: ((entry: OperatorLogEntry) => void) | undefined;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly clock: Clock;
  private head = GENESIS_HASH;
  private seq = 0;
  private size = 0;
  private failedWrites = 0;
  /** The most recent entries, for `query`. Bounded by `MAX_OPLOG_QUERY`. */
  private readonly tail: OperatorLogEntry[] = [];

  constructor(options: FileOperatorLogOptions) {
    this.path = options.path;
    this.maxBytes = Math.max(0, options.maxBytes ?? 16 * 1024 * 1024);
    this.keep = Math.max(0, options.keep ?? 10);
    this.onEntry = options.onEntry;
    this.onError = options.onError;
    this.clock = options.clock ?? systemClock;
    this.resume();
  }

  /** Hash of the newest entry: the value worth keeping a copy of somewhere else. */
  get chainHead(): string {
    return this.head;
  }

  /** `seq` of the newest entry; 0 before the first. With `chainHead`, what an anchor records. */
  get chainSeq(): number {
    return this.seq;
  }

  /**
   * Entries that could not be written (a full disk, a revoked permission), for
   * `hackerpot_oplog_write_errors_total`. A failing forwarder is not counted here: the entry
   * was written.
   */
  get writeErrors(): number {
    return this.failedWrites;
  }

  record(action: OperatorAction): void {
    try {
      const entry = chainEntry(action, this.head, this.seq + 1, new Date(this.clock.now()).toISOString());
      const line = `${JSON.stringify(entry)}\n`;
      const bytes = Buffer.byteLength(line, "utf8");
      if (this.maxBytes > 0 && this.size > 0 && this.size + bytes > this.maxBytes) this.rotate();
      appendFileSync(this.path, line, { mode: 0o600 });
      this.size += bytes;
      this.head = entry.hash;
      this.seq = entry.seq;
      this.tail.push(entry);
      if (this.tail.length > MAX_OPLOG_QUERY) this.tail.shift();
      try {
        this.onEntry?.(entry);
      } catch (error) {
        this.onError?.(error as Error);
      }
    } catch (error) {
      this.failedWrites += 1;
      this.onError?.(error as Error);
    }
  }

  /** Recent entries, newest first, from the tail kept in memory (which survives a restart). */
  query(filter: OperatorLogQuery = {}): OperatorLogEntry[] {
    const limit = Math.min(Math.max(1, Math.floor(filter.limit ?? 100) || 100), MAX_OPLOG_QUERY);
    const since = filter.since !== undefined ? Date.parse(filter.since) : Number.NaN;
    const out: OperatorLogEntry[] = [];
    for (let i = this.tail.length - 1; i >= 0 && out.length < limit; i -= 1) {
      const entry = this.tail[i]!;
      if (Number.isFinite(since) && Date.parse(entry.ts) < since) continue;
      if (filter.actor !== undefined && entry.actor !== filter.actor) continue;
      if (filter.action !== undefined && !(filter.action.endsWith(".") ? entry.action.startsWith(filter.action) : entry.action === filter.action)) continue;
      out.push(entry);
    }
    return out;
  }

  /** Picks up the chain where the live file ends, so a restart continues it rather than forking it. */
  private resume(): void {
    try {
      mkdirSync(dirname(this.path), { recursive: true });
      if (!existsSync(this.path)) return;
      this.size = statSync(this.path).size;
      if (this.size === 0) return;
      const start = Math.max(0, this.size - TAIL_READ_BYTES);
      const buffer = Buffer.alloc(this.size - start);
      const fd = openSync(this.path, "r");
      try {
        readSync(fd, buffer, 0, buffer.length, start);
      } finally {
        closeSync(fd);
      }
      const lines = buffer.toString("utf8").split("\n").filter(Boolean);
      // Reading from the middle of the file can start mid-line; that first fragment is skipped.
      if (start > 0) lines.shift();
      // A line that does not parse stays in the list as `undefined`, so a damaged last line is seen as one.
      const entries = lines.map((line): OperatorLogEntry | undefined => {
        try {
          const parsed = JSON.parse(line) as OperatorLogEntry | null;
          return parsed !== null && typeof parsed === "object" && typeof parsed.hash === "string" && typeof parsed.seq === "number" ? parsed : undefined;
        } catch {
          return undefined;
        }
      });
      const last = entries[entries.length - 1];
      if (last === undefined || hashOperatorEntry(last) !== last.hash) {
        // A torn or damaged last line. Appending after it would chain onto something nobody
        // can verify, so the file is set aside whole and a fresh chain starts beside it.
        this.onError?.(new Error(`operator log ${this.path}: the last entry is damaged; the file was rotated aside and a new chain started`));
        this.rotate();
        return;
      }
      this.head = last.hash;
      this.seq = last.seq;
      for (const entry of entries.slice(-MAX_OPLOG_QUERY)) if (entry !== undefined) this.tail.push(entry);
    } catch (error) {
      this.onError?.(error as Error);
    }
  }

  private rotate(): void {
    const stamp = new Date(this.clock.now()).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
    let target = `${this.path}.${stamp}`;
    for (let n = 1; existsSync(target); n += 1) target = `${this.path}.${stamp}-${n}`;
    renameSync(this.path, target);
    this.size = 0;
    if (this.keep === 0) return;
    const rotated = rotatedOperatorLogs(this.path);
    for (const old of rotated.slice(0, Math.max(0, rotated.length - this.keep))) {
      try {
        unlinkSync(old);
      } catch (error) {
        this.onError?.(error as Error);
      }
    }
  }
}

/** Individual refused-auth entries written per window; past it they are only counted. */
export const MAX_AUTH_FAILURE_ENTRIES = 10;
/** The window those are counted in. */
export const AUTH_FAILURE_WINDOW_MS = 60_000;

/**
 * Records refused management calls without letting the caller flood the log.
 *
 * A refused key is worth an entry: it is somebody holding a stale credential, or somebody
 * guessing. But whoever is guessing chooses the rate, and an entry per guess would let them
 * rotate the real record out of the log. So the first `MAX_AUTH_FAILURE_ENTRIES` refusals in
 * a window are written in full, and the rest are counted and written as one summary entry
 * when the window ends. What goes first is the per-guess detail, which is the least useful
 * part of a guessing run; that a run happened, and how large it was, is always kept.
 */
export class AuthFailureRecorder {
  private windowStart = 0;
  private written = 0;
  private suppressed = 0;
  private readonly peers = new Set<string>();
  private timer: NodeJS.Timeout | undefined;

  constructor(
    private readonly log: OperatorLog,
    private readonly clock: Clock = systemClock,
  ) {}

  record(action: OperatorAction & { peer?: string }): void {
    const now = this.clock.now();
    if (now - this.windowStart >= AUTH_FAILURE_WINDOW_MS) {
      this.flush();
      this.windowStart = now;
    }
    if (this.written < MAX_AUTH_FAILURE_ENTRIES) {
      this.written += 1;
      const { peer, ...rest } = action;
      this.log.record({ ...rest, detail: { ...(peer !== undefined ? { peer } : {}), ...(rest.detail ?? {}) }, outcome: rest.outcome ?? "refused" });
      return;
    }
    this.suppressed += 1;
    // Distinct sources in the summary, bounded: the addresses are the caller's to vary.
    if (action.peer !== undefined && this.peers.size < 20) this.peers.add(action.peer);
    if (this.timer === undefined) {
      this.timer = setTimeout(() => this.flush(), Math.max(0, this.windowStart + AUTH_FAILURE_WINDOW_MS - now));
      this.timer.unref?.();
    }
  }

  /** Writes the summary for the window so far, if anything was held back. Call at shutdown. */
  flush(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    if (this.suppressed > 0) {
      this.log.record({
        actor: "anonymous",
        action: "auth.refused-summary",
        detail: { suppressed: this.suppressed, windowSeconds: AUTH_FAILURE_WINDOW_MS / 1000, peers: [...this.peers] },
        outcome: "refused",
      });
    }
    this.written = 0;
    this.suppressed = 0;
    this.peers.clear();
  }
}

/** An operator log that records nothing, for when none is configured. */
export const NO_OPERATOR_LOG: OperatorLog = { record: () => {} };

/**
 * One entry as a single-line message for a log collector: `cef` for a SIEM, `text` as
 * key=value, and the entry itself as JSON for any other format, so a collector format added
 * later still receives something whole. Every field is escaped for a line-oriented format: a
 * target or an actor can quote a client.
 */
export function formatOperatorEntry(entry: OperatorLogEntry, format: string, version: string): string {
  if (format === "json") return JSON.stringify({ kind: "oplog", ...entry });
  const control = (value: string): string =>
    value.replace(/[\u0000-\u001f\u007f]/g, (ch) => (ch === "\n" ? "\\n" : ch === "\r" ? "\\r" : ""));
  if (format === "text") {
    const fields: Record<string, string> = { kind: "oplog", ts: entry.ts, seq: String(entry.seq), actor: entry.actor, action: entry.action, outcome: entry.outcome };
    if (entry.target !== undefined) fields["target"] = entry.target;
    if (entry.detail !== undefined) fields["detail"] = JSON.stringify(entry.detail);
    fields["hash"] = entry.hash;
    // The link as well as the hash, so a collector can check continuity without the file.
    fields["prev"] = entry.prev;
    return Object.entries(fields)
      .map(([k, v]) => `${k}=${/[\s"=]/.test(v) ? JSON.stringify(control(v)) : control(v)}`)
      .join(" ");
  }
  const header = (value: string): string => control(value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|"));
  const ext = (value: string): string => control(value.replace(/\\/g, "\\\\").replace(/=/g, "\\="));
  const severity = entry.outcome === "ok" ? 3 : 5;
  const fields: Record<string, string> = { rt: String(Date.parse(entry.ts)), suser: entry.actor, act: entry.action, outcome: entry.outcome, cn1Label: "seq", cn1: String(entry.seq), cs1Label: "hash", cs1: entry.hash, cs3Label: "prev", cs3: entry.prev };
  if (entry.target !== undefined) fields["cs2Label"] = "target";
  if (entry.target !== undefined) fields["cs2"] = entry.target;
  if (entry.detail !== undefined) fields["msg"] = JSON.stringify(entry.detail);
  const extension = Object.entries(fields)
    .map(([k, v]) => `${k}=${ext(v)}`)
    .join(" ");
  return `CEF:0|hackerpot|hackerpot|${header(version)}|oplog:${header(entry.action)}|${header(`${entry.action} by ${entry.actor}`)}|${severity}|${extension}`;
}
