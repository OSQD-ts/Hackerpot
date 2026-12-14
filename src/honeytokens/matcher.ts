/**
 * Finding planted tokens in a request, in time that does not grow with the number planted.
 *
 * The configured `[detectors.honeytoken] tokens` are few and are matched with `includes()`, one
 * scan of every haystack per token. A registry is different: an operator planting a token in
 * every repository, wiki page and CI secret store ends up with hundreds, and a scan per token
 * per header would make the cost of a clean request grow with the size of the bait inventory.
 * So the registry is matched three ways, each bounded per request whatever its size:
 *
 * - `path` tokens (URL and document tokens) are one map lookup on the path segment after the
 *   configured prefix.
 * - `substring` tokens (an AWS access key id, a database password, a hostname) go through a
 *   multi-pattern rolling hash: every token is at least `MIN_SUBSTRING_TOKEN_CHARS` long, the
 *   hash of its first that-many characters is a key in one map, and each haystack is walked once
 *   with the hash rolled a character at a time. A hash hit is confirmed with `startsWith`. The
 *   walk costs the same for one token or ten thousand.
 * - `sha256` tokens (bearer tokens) are never held in clear. Candidates of the generated shape
 *   are pulled out of the haystack with one regular expression and each is hashed and looked up.
 *
 * Each haystack is scanned up to `MAX_SCAN_CHARS`, the convention for attacker-controlled input
 * here; a token past that point of a very large body is not seen, which is the price of a scan
 * whose worst case is fixed.
 */
import { createHash } from "node:crypto";
import type { HoneytokenRecord } from "./types.js";

/**
 * Shortest substring token the registry accepts, and the rolling hash's window.
 * @experimental
 */
export const MIN_SUBSTRING_TOKEN_CHARS = 12;

/**
 * Longest stretch of any one haystack that is scanned. See the module comment.
 * @experimental
 */
export const MAX_SCAN_CHARS = 16_384;

/** The shape generated bearer tokens have, so hash-only tokens can be found by candidate. */
const BEARER_CANDIDATE = /(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9]{1,15}_[A-Za-z0-9]{32}(?![A-Za-z0-9])/g;

const BASE = 31;

/**
 * Bits in the filter in front of the prefix map: a rolling hash is looked up in the map only
 * when its bit is set. 2^20 bits is 128 KiB, and with the most tokens a registry holds fewer
 * than one position in a hundred reaches the map, which is what keeps a large body cheap.
 */
const FILTER_BITS = 20;
const FILTER_MASK = (1 << FILTER_BITS) - 1;

/** @experimental */
export interface TokenMatch {
  record: HoneytokenRecord;
  /** Offsets of the matched material inside the scanned text. */
  start: number;
  end: number;
}

/** @experimental */
export function sha256Hex(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/**
 * The short, non-reversible id shown wherever a token is mentioned instead of its material.
 * @experimental
 */
export function tokenFingerprint(material: string): string {
  return sha256Hex(`hackerpot-honeytoken\0${material}`).slice(0, 12);
}

/** BASE^(window-1) mod 2^32, for removing the character leaving the window. */
function power(window: number): number {
  let p = 1;
  for (let i = 1; i < window; i++) p = Math.imul(p, BASE);
  return p;
}

const HIGH = power(MIN_SUBSTRING_TOKEN_CHARS);

function hashPrefix(text: string): number {
  let h = 0;
  for (let i = 0; i < MIN_SUBSTRING_TOKEN_CHARS; i++) h = (Math.imul(h, BASE) + text.charCodeAt(i)) | 0;
  return h;
}

/**
 * An immutable index over the watched tokens. The registry builds a new one whenever its set
 * changes and swaps it in whole, so a request always sees one consistent set.
 * @experimental
 */
export class HoneytokenMatcher {
  private readonly paths = new Map<string, HoneytokenRecord>();
  private readonly prefixes = new Map<number, HoneytokenRecord[]>();
  /** One bit per `hash & FILTER_MASK` of a watched prefix. Allocated only when there are any. */
  private filter: Uint8Array | undefined;
  private readonly digests = new Map<string, HoneytokenRecord>();
  readonly size: number;

  constructor(
    records: Iterable<HoneytokenRecord>,
    /** The path prefix URL and document tokens are served under, e.g. `/t/`. */
    readonly urlPrefix: string = "/t/",
  ) {
    let size = 0;
    const everywhere = new Map<number, HoneytokenRecord[]>();
    SCRUB_INDEX.set(this, { everywhere, digests: this.digests });
    for (const record of records) {
      if (record.match === "path" && record.value !== undefined) this.paths.set(record.value, record);
      else if (record.match === "substring" && record.value !== undefined && record.value.length >= MIN_SUBSTRING_TOKEN_CHARS) {
        const key = hashPrefix(record.value);
        this.filter ??= new Uint8Array((FILTER_MASK + 1) >>> 3);
        this.filter[(key & FILTER_MASK) >>> 3]! |= 1 << (key & 7);
        const bucket = this.prefixes.get(key);
        if (bucket) bucket.push(record);
        else this.prefixes.set(key, [record]);
      } else if (record.match === "sha256" && record.sha256 !== undefined) this.digests.set(record.sha256, record);
      else continue;
      if (record.value !== undefined && record.value.length >= MIN_SUBSTRING_TOKEN_CHARS) {
        const key = hashPrefix(record.value);
        const bucket = everywhere.get(key);
        if (bucket) bucket.push(record);
        else everywhere.set(key, [record]);
      }
      size++;
    }
    this.size = size;
  }

  get empty(): boolean {
    return this.size === 0;
  }

  /** The URL or document token this path requests, if any. */
  matchPath(path: string): HoneytokenRecord | undefined {
    if (this.paths.size === 0 || !path.startsWith(this.urlPrefix)) return undefined;
    const rest = path.slice(this.urlPrefix.length);
    const end = rest.search(/[/?#.]/);
    return this.paths.get(end === -1 ? rest : rest.slice(0, end));
  }

  /** The first substring or hash token inside `text`. */
  scan(text: string): TokenMatch | undefined {
    if (text.length === 0) return undefined;
    const limit = Math.min(text.length, MAX_SCAN_CHARS);
    if (this.prefixes.size > 0 && limit >= MIN_SUBSTRING_TOKEN_CHARS) {
      const found = this.scanSubstrings(text, limit, 0);
      if (found) return found;
    }
    if (this.digests.size > 0 && text.includes("_")) {
      const window = limit === text.length ? text : text.slice(0, limit);
      BEARER_CANDIDATE.lastIndex = 0;
      for (let m = BEARER_CANDIDATE.exec(window); m !== null; m = BEARER_CANDIDATE.exec(window)) {
        const record = this.digests.get(sha256Hex(m[0]));
        if (record) return { record, start: m.index, end: m.index + m[0].length };
      }
    }
    return undefined;
  }

  private scanSubstrings(text: string, limit: number, from: number): TokenMatch | undefined {
    const window = MIN_SUBSTRING_TOKEN_CHARS;
    if (limit - from < window) return undefined;
    // The window is walked as bytes, one per UTF-16 unit (latin1 keeps the offsets), rather than
    // with charCodeAt: a body the engine assembled from pieces reaches here as a string V8 reads
    // through an indirection on every character, which made the walk four times slower in the
    // engine than in isolation. A unit above 255 loses its high byte, which can only add a hash
    // hit, and every hit is confirmed against the string itself.
    const codes = Buffer.from(from === 0 && limit === text.length ? text : text.slice(from, limit), "latin1");
    const end = codes.length;
    let h = 0;
    for (let i = 0; i < window; i++) h = (Math.imul(h, BASE) + codes[i]!) | 0;
    const filter = this.filter!;
    for (let at = 0; ; at++) {
      const bucket = (filter[(h & FILTER_MASK) >>> 3]! & (1 << (h & 7))) === 0 ? undefined : this.prefixes.get(h);
      if (bucket !== undefined) {
        const start = from + at;
        for (const record of bucket) {
          if (text.startsWith(record.value!, start)) return { record, start, end: start + record.value!.length };
        }
      }
      const next = at + window;
      if (next >= end) return undefined;
      h = (Math.imul(h - Math.imul(codes[at]!, HIGH), BASE) + codes[next]!) | 0;
    }
  }

  /** `path` with a URL or document token's secret segment replaced by its fingerprint. */
  scrubPath(path: string): string {
    const record = this.matchPath(path);
    if (!record || record.value === undefined) return path;
    const at = this.urlPrefix.length;
    return `${path.slice(0, at)}[honeytoken ${record.fingerprint}]${path.slice(at + record.value.length)}`;
  }

  /**
   * `text` with every watched token replaced by `[honeytoken <fingerprint>]`, so the material
   * never reaches a store, a log line or a sink through the captured request that replayed it.
   *
   * Unlike `scan()`, this reads the whole text and replaces every occurrence: it runs only on a
   * hit a token already caused, so its cost is not on a clean request, and a copy past the scan
   * window or the thirty-third copy of a token is as secret as the first. URL and document tokens
   * are removed too wherever their material appears, not only at the start of the path.
   */
  scrub(text: string): string {
    const index = SCRUB_INDEX.get(this)!;
    if (index.everywhere.size === 0 && index.digests.size === 0) return text;
    const found = findAll(index, text);
    if (found.length === 0) return text;
    found.sort((a, b) => a.start - b.start || b.end - a.end);
    let out = "";
    let at = 0;
    for (const match of found) {
      if (match.start < at) continue;
      out += `${text.slice(at, match.start)}[honeytoken ${match.record.fingerprint}]`;
      at = match.end;
    }
    return out + text.slice(at);
  }
}

/**
 * What `scrub()` reads, kept beside the class rather than in it so the published declaration of
 * `HoneytokenMatcher` stays what it was: every token with material in clear, `path` tokens
 * included, by the hash of its first `MIN_SUBSTRING_TOKEN_CHARS` characters, and the hashed
 * tokens. Apart from the detection index so detection is unchanged: a URL token is used by
 * requesting its path, not by mentioning it.
 */
interface ScrubIndex {
  everywhere: Map<number, HoneytokenRecord[]>;
  digests: Map<string, HoneytokenRecord>;
}

const SCRUB_INDEX = new WeakMap<HoneytokenMatcher, ScrubIndex>();

/**
 * `value` with `matcher.scrub()` applied to every string inside it, for detection metadata.
 * Returns the same object when nothing changed. Plain objects and arrays only, to a fixed depth.
 * Internal: not part of the package's exports.
 */
export function scrubDeep(matcher: HoneytokenMatcher, value: unknown, depth = 0): unknown {
  if (typeof value === "string") return matcher.scrub(value);
  if (depth >= 8 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    let changed = false;
    const out = value.map((item) => {
      const scrubbed = scrubDeep(matcher, item, depth + 1);
      if (scrubbed !== item) changed = true;
      return scrubbed;
    });
    return changed ? out : value;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return value;
  let changed = false;
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    const scrubbed = scrubDeep(matcher, item, depth + 1);
    if (scrubbed !== item) changed = true;
    out[key] = scrubbed;
  }
  return changed ? out : value;
}

/** Every occurrence of every token in `text`, overlapping ones included, unsorted. */
function findAll(index: ScrubIndex, text: string): TokenMatch[] {
  const out: TokenMatch[] = [];
  const window = MIN_SUBSTRING_TOKEN_CHARS;
  if (index.everywhere.size > 0 && text.length >= window) {
    // The same rolling hash as `scanSubstrings`, over the whole text.
    const codes = Buffer.from(text, "latin1");
    let h = 0;
    for (let i = 0; i < window; i++) h = (Math.imul(h, BASE) + codes[i]!) | 0;
    for (let at = 0; ; at++) {
      const bucket = index.everywhere.get(h);
      if (bucket !== undefined) {
        let best: HoneytokenRecord | undefined;
        for (const record of bucket) if (text.startsWith(record.value!, at) && (best === undefined || record.value!.length > best.value!.length)) best = record;
        if (best !== undefined) out.push({ record: best, start: at, end: at + best.value!.length });
      }
      const next = at + window;
      if (next >= codes.length) break;
      h = (Math.imul(h - Math.imul(codes[at]!, HIGH), BASE) + codes[next]!) | 0;
    }
  }
  if (index.digests.size > 0 && text.includes("_")) {
    BEARER_CANDIDATE.lastIndex = 0;
    for (let m = BEARER_CANDIDATE.exec(text); m !== null; m = BEARER_CANDIDATE.exec(text)) {
      const record = index.digests.get(sha256Hex(m[0]));
      if (record) out.push({ record, start: m.index, end: m.index + m[0].length });
    }
  }
  return out;
}
