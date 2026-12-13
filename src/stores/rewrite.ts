/**
 * Line-by-line reading and rewriting of the file store's segments, live or archived,
 * plain or gzip-compressed.
 *
 * Erasing one address, re-encrypting under a new key and decrypting for export all come down
 * to the same operation: walk every line of a segment and keep, change or drop it. The
 * rewrite goes to a temporary sibling and is renamed over the original only once it is
 * complete, so a crash, a full disk or a kill mid-way leaves the original intact rather than
 * a half-written segment that has lost the records after the failure point.
 *
 * The rewritten file keeps the original's modification time. Archive pruning
 * (`max_archive_age_seconds`) goes by mtime, so a rewrite that refreshed it would quietly
 * extend the life of every archive it touched: an erasure that made the remaining data live
 * longer is the opposite of what was asked for.
 */
import { createReadStream, createWriteStream, existsSync, renameSync, statSync, unlinkSync, utimesSync, chmodSync } from "node:fs";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { createGunzip, createGzip } from "node:zlib";

/** True for a segment written gzip-compressed. */
export function isCompressed(path: string): boolean {
  return path.endsWith(".gz");
}

function source(path: string): Readable {
  const raw = createReadStream(path);
  return isCompressed(path) ? raw.pipe(createGunzip()) : raw;
}

/** Calls `onLine` for every line of a segment, decompressing when needed. Empty lines are skipped. */
export async function forEachLine(path: string, onLine: (line: string) => void | false): Promise<void> {
  if (!existsSync(path)) return;
  const input = source(path);
  const lines = createInterface({ input, crlfDelay: Number.POSITIVE_INFINITY });
  try {
    for await (const line of lines) {
      if (line === "") continue;
      if (onLine(line) === false) break;
    }
  } finally {
    lines.close();
    input.destroy();
  }
}

export interface RewriteResult {
  /** Lines written back unchanged or changed. */
  kept: number;
  /** Lines dropped. */
  removed: number;
  /** Lines written back with different content. */
  changed: number;
  /** True when the file on disk was replaced. A pass that changed nothing leaves it alone. */
  rewritten: boolean;
}

/**
 * Rewrites one segment. `transform` returns the line to write (the same string to keep it, a
 * different one to change it) or `undefined` to drop it. The original is replaced atomically
 * and only when something actually changed.
 */
export async function rewriteSegment(path: string, transform: (line: string) => string | undefined): Promise<RewriteResult> {
  const result: RewriteResult = { kept: 0, removed: 0, changed: 0, rewritten: false };
  if (!existsSync(path)) return result;
  const before = statSync(path);
  const temp = `${path}.rewrite-${process.pid}-${Date.now()}.tmp`;
  const file = createWriteStream(temp, { mode: before.mode & 0o777 });
  const gzip = isCompressed(path) ? createGzip() : undefined;
  const sink: Writable = gzip ?? file;
  if (gzip) gzip.pipe(file);
  const write = (text: string): Promise<void> | undefined => (sink.write(text) ? undefined : new Promise<void>((resolve) => sink.once("drain", () => resolve())));

  try {
    const input = source(path);
    const lines = createInterface({ input, crlfDelay: Number.POSITIVE_INFINITY });
    try {
      for await (const line of lines) {
        if (line === "") continue;
        const out = transform(line);
        if (out === undefined) {
          result.removed += 1;
          continue;
        }
        if (out !== line) result.changed += 1;
        result.kept += 1;
        await write(`${out}\n`);
      }
    } finally {
      lines.close();
      input.destroy();
    }
    sink.end();
    await finished(file);
  } catch (err) {
    file.destroy();
    if (existsSync(temp)) unlinkSync(temp);
    throw err;
  }

  if (result.removed === 0 && result.changed === 0) {
    unlinkSync(temp);
    return result;
  }
  chmodSync(temp, before.mode & 0o777);
  utimesSync(temp, before.atime, before.mtime);
  renameSync(temp, path);
  result.rewritten = true;
  return result;
}
