import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { appendFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { RecordCipher, type RecordCipherOptions } from "../stores/cipher.js";
import { cleanRecord, cleanSuppression } from "./clean.js";
import { cleanCase, type CaseFile } from "./cases.js";
import { MemoryTriageStore } from "./memory.js";
import type { Suppression, TriageRecord, TriageStore } from "./types.js";

/**
 * Triage kept in an append-only JSON Lines file, so it survives a restart.
 *
 * Each change is one line: a record replaced, records removed, a suppression added or
 * removed. Startup replays the file into memory and every read is answered from there, so the
 * file is only ever appended to while running. Appending forever would make a record edited a
 * thousand times cost a thousand lines, so once the file holds well over twice the lines the
 * live state needs it is compacted: the current state is written to a temporary file and
 * renamed over the old one, which is atomic on every filesystem this runs on.
 *
 * With `[store.file] encrypt` on, every line is sealed with the same cipher and the same keys
 * as the hit log (`hpe1:` lines, see `stores/cipher.ts`): an analyst's note that "this is our
 * contractor's scanner at 203.0.113.7" is no less sensitive than the hit it is about.
 *
 * Writes are queued in order on one promise chain, never synchronous: a burst of bulk
 * acknowledgements must not stall the process that is also answering attackers.
 */

/** @experimental */
export interface FileTriageStoreOptions {
  path: string;
  /** Most records kept. Default 10000. */
  maxRecords?: number;
  /** Most explicit cases kept. Default 5000. @experimental */
  maxCases?: number;
  /** Same shape and same keys as the file store's encryption. */
  encryption?: RecordCipherOptions;
  /** Reported write and compaction failures. */
  onError?: (error: Error) => void;
}

type Line = { op: "format"; format: string } | { op: "put"; record: TriageRecord } | { op: "remove"; targets: string[] } | { op: "suppress"; suppression: Suppression } | { op: "unsuppress"; id: string } | { op: "case"; case: CaseFile } | { op: "uncase"; ids: string[] };

/**
 * The format marker a later version may write as the file's first line. This version does not
 * write it, but reads it as a no-op, so a file that carries it still opens after a rollback.
 */
export const TRIAGE_FILE_FORMAT = "hackerpot-triage/1";

/** Lines past the live state's own size before a compaction is worth it. */
const COMPACT_SLACK = 1000;

/** @experimental */
export class FileTriageStore implements TriageStore {
  readonly kind: string = "file";
  readonly path: string;
  private readonly memory: MemoryTriageStore;
  private readonly cipher: RecordCipher | undefined;
  private readonly onError: ((error: Error) => void) | undefined;
  private lines = 0;
  private chain: Promise<void> = Promise.resolve();
  /** Lines that would not open or parse at startup. They are dropped at the next compaction. */
  readonly damaged: number;

  constructor(options: FileTriageStoreOptions) {
    this.path = options.path;
    this.memory = new MemoryTriageStore({ ...(options.maxRecords !== undefined ? { maxRecords: options.maxRecords } : {}), ...(options.maxCases !== undefined ? { maxCases: options.maxCases } : {}) });
    this.onError = options.onError;
    const encryption = options.encryption;
    this.cipher = encryption && (encryption.key !== undefined || (encryption.oldKeys?.length ?? 0) > 0) ? new RecordCipher(encryption) : undefined;
    mkdirSync(dirname(this.path), { recursive: true });
    this.damaged = this.replay();
  }

  /** Startup only: reads the whole file once, before anything is served. */
  private replay(): number {
    if (!existsSync(this.path)) return 0;
    let damaged = 0;
    for (const raw of readFileSync(this.path, "utf8").split("\n")) {
      if (raw.trim() === "") continue;
      this.lines += 1;
      const text = this.cipher ? this.cipher.open(raw) : raw.startsWith("hpe1:") ? undefined : raw;
      let line: Line | undefined;
      try {
        line = text === undefined ? undefined : (JSON.parse(text) as Line);
      } catch {
        line = undefined;
      }
      if (!this.apply(line)) damaged += 1;
    }
    return damaged;
  }

  private apply(line: Line | undefined): boolean {
    if (line === undefined || typeof line !== "object" || line === null) return false;
    if (line.op === "format") return line.format === TRIAGE_FILE_FORMAT;
    if (line.op === "put") {
      const record = cleanRecord(line.record);
      if (record === undefined) return false;
      this.memory.put(record);
    } else if (line.op === "remove") {
      if (!Array.isArray(line.targets)) return false;
      this.memory.remove(line.targets.filter((t): t is string => typeof t === "string"));
    } else if (line.op === "suppress") {
      const rule = cleanSuppression(line.suppression);
      if (rule === undefined) return false;
      this.memory.putSuppression(rule);
    } else if (line.op === "unsuppress") {
      if (typeof line.id !== "string") return false;
      this.memory.removeSuppression(line.id);
    } else if (line.op === "case") {
      const record = cleanCase(line.case);
      if (record === undefined) return false;
      this.memory.putCase(record);
    } else if (line.op === "uncase") {
      if (!Array.isArray(line.ids)) return false;
      this.memory.removeCases(line.ids.filter((id): id is string => typeof id === "string"));
    } else return false;
    return true;
  }

  private encode(line: Line): string {
    const json = JSON.stringify(line);
    return this.cipher ? this.cipher.seal(json) : json;
  }

  /** Appends one line, after every write queued before it. Resolves when it is on disk. */
  private write(line: Line): Promise<void> {
    const text = `${this.encode(line)}\n`;
    const next = this.chain.then(async () => {
      await appendFile(this.path, text, "utf8");
      this.lines += 1;
      if (this.lines > 2 * this.liveLines() + COMPACT_SLACK) await this.compactNow();
    });
    // The chain itself never rejects, so one failed write does not fail every later one.
    this.chain = next.catch((error: unknown) => this.onError?.(error instanceof Error ? error : new Error(String(error))));
    return next;
  }

  private liveLines(): number {
    return this.memory.list().length + this.memory.suppressions().length + this.memory.caseCount;
  }

  private async compactNow(): Promise<void> {
    const lines = [...this.memory.list().map((record): Line => ({ op: "put", record })), ...this.memory.suppressions().map((suppression): Line => ({ op: "suppress", suppression })),
      ...this.memory.listCases().map((record): Line => ({ op: "case", case: record })),
    ];
    const temporary = `${this.path}.compact`;
    await writeFile(temporary, lines.map((line) => `${this.encode(line)}\n`).join(""), { encoding: "utf8", mode: 0o600 });
    await rename(temporary, this.path);
    this.lines = lines.length;
  }

  /** Rewrites the file as the live state now, after any queued writes. Also drops lines no key opens. */
  compact(): Promise<void> {
    const next = this.chain.then(() => this.compactNow());
    this.chain = next.catch((error: unknown) => this.onError?.(error instanceof Error ? error : new Error(String(error))));
    return next;
  }

  get(target: string): TriageRecord | undefined {
    return this.memory.get(target);
  }

  async put(record: TriageRecord): Promise<void> {
    this.memory.put(record);
    await this.write({ op: "put", record });
  }

  list(): TriageRecord[] {
    return this.memory.list();
  }

  async remove(targets: readonly string[]): Promise<number> {
    const removed = this.memory.remove(targets);
    if (removed > 0) {
      await this.write({ op: "remove", targets: [...targets] });
      // An erasure has to reach the disk, not only stop being read: the removed records'
      // earlier lines are still in the file until it is rewritten.
      await this.compact();
    }
    return removed;
  }

  suppressions(): Suppression[] {
    return this.memory.suppressions();
  }

  async putSuppression(suppression: Suppression): Promise<void> {
    this.memory.putSuppression(suppression);
    await this.write({ op: "suppress", suppression });
  }

  async removeSuppression(id: string): Promise<boolean> {
    const removed = this.memory.removeSuppression(id);
    if (removed) await this.write({ op: "unsuppress", id });
    return removed;
  }

  getCase(id: string): CaseFile | undefined {
    return this.memory.getCase(id);
  }

  async putCase(record: CaseFile): Promise<void> {
    this.memory.putCase(record);
    await this.write({ op: "case", case: record });
  }

  listCases(): CaseFile[] {
    return this.memory.listCases();
  }

  async removeCases(ids: readonly string[]): Promise<number> {
    const removed = this.memory.removeCases(ids);
    if (removed > 0) {
      await this.write({ op: "uncase", ids: [...ids] });
      // As with records: a removal (an erasure, a retention sweep) has to reach the disk.
      await this.compact();
    }
    return removed;
  }

  /** Waits for every queued write. */
  async close(): Promise<void> {
    await this.chain;
  }
}
