/**
 * Keyed pseudonyms for source addresses.
 *
 * An address is personal data in most of the world, and a honeypot keeps a great many of
 * them for weeks. Detection, scoring, the blocklist and the firewall all need the real
 * address, and they keep it in memory, where it lives for minutes. What is written to disk,
 * to Redis, to Elasticsearch or to somebody else's SIEM lives for months, and that is where a
 * pseudonym earns its keep: a stable token that still lets an analyst follow one source
 * through every record, correlate it across replicas and count it, without the record itself
 * naming anybody.
 *
 * The token is HMAC-SHA256 over the canonical address under a key the operator holds, so
 * the same address always yields the same token (replicas sharing the key agree, and an
 * operator who is asked about a known address can find it with `hackerpot privacy pseudonym`),
 * while somebody holding only the data cannot reverse it. A plain hash would not do: the IPv4
 * space is small enough to hash exhaustively in minutes, so an unkeyed digest is a lookup
 * table away from the address.
 *
 * The format is meant to be recognised at a glance and never mistaken for an address:
 * `ph:` then 16 base32 characters (80 bits of MAC), optionally prefixed by the network kept in
 * clear when `keep_prefix_v4` / `keep_prefix_v6` ask for one: `ph:203.0.113.0/24~K3F…`.
 */
import { createHmac } from "node:crypto";
import net from "node:net";
import type { Detection } from "../detectors/types.js";
import type { HoneypotHit } from "../types.js";

/** Every pseudonym starts with this, so a reader can tell a token from an address. */
export const PSEUDONYM_PREFIX = "ph:";

/** Bytes of MAC kept: 80 bits, 16 base32 characters. Collisions need ~2^40 addresses. */
const MAC_BYTES = 10;

/** Shortest key accepted. HMAC takes any length; a short one is a guessable one. */
export const MIN_PSEUDONYM_KEY_LENGTH = 16;

/**
 * Addresses whose token is remembered, so the request path does not compute an HMAC per
 * lookup for the same attacker. About 120 bytes an entry, so the cap costs ~1.2 MB.
 */
const CACHE_ENTRIES = 10_000;

/** Header names that carry client or proxy addresses, pseudonymised along with `ip`. */
const ADDRESS_HEADERS = new Set(["x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip", "true-client-ip", "x-client-ip", "x-cluster-client-ip", "fastly-client-ip"]);

/** Candidate address shapes inside free text. Each candidate is confirmed with `net.isIP`. */
const IPV4_IN_TEXT = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
const IPV6_IN_TEXT = /(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![0-9a-f:])/gi;

/** Longest free-text value scanned for addresses. Detection summaries are short; this is a backstop. */
const MAX_SCAN_CHARS = 16 * 1024;

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32, no padding. */
export function base32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(buffer << (5 - bits)) & 31];
  return out;
}

/** A pseudonym anywhere in text: `ph:`, an optional clear network and `~`, then 16 base32 characters. */
export const PSEUDONYM_TOKENS = /ph:(?:[0-9a-fA-F.:]{2,45}\/\d{1,3}~)?[A-Z2-7]{16}(?![A-Z2-7])/g;

/** Text with every token found in `mapping` replaced by its new token; the same string when none was. */
export function remapPseudonymText(text: string, mapping: ReadonlyMap<string, string>): string {
  if (mapping.size === 0 || !text.includes(PSEUDONYM_PREFIX)) return text;
  return text.replace(PSEUDONYM_TOKENS, (token) => mapping.get(token) ?? token);
}

/** True when `value` is already a pseudonym rather than an address. */
export function isPseudonym(value: string): boolean {
  return value.startsWith(PSEUDONYM_PREFIX);
}

/** The eight 16-bit groups of an IPv6 address, or undefined. Accepts an embedded IPv4 tail. */
function ipv6Groups(address: string): number[] | undefined {
  if (net.isIPv6(address) === false) return undefined;
  let text = address.toLowerCase();
  const zone = text.indexOf("%");
  if (zone !== -1) text = text.slice(0, zone);
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (tail) {
    const [a, b, c, d] = tail[1]!.split(".").map(Number) as [number, number, number, number];
    text = `${text.slice(0, tail.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, rest] = text.split("::") as [string, string | undefined];
  const left = head === "" ? [] : head.split(":");
  const right = rest === undefined || rest === "" ? [] : rest.split(":");
  const fill = rest === undefined ? 0 : 8 - left.length - right.length;
  const groups = [...left, ...Array.from({ length: fill }, () => "0"), ...right].map((group) => Number.parseInt(group, 16));
  return groups.length === 8 && groups.every((group) => Number.isInteger(group) && group >= 0 && group <= 0xffff) ? groups : undefined;
}

/** The shortest conventional spelling of eight groups (longest zero run collapsed). */
function compressIpv6(groups: number[]): string {
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j += 1;
    if (j - i > bestLength && j - i > 1) {
      bestStart = i;
      bestLength = j - i;
    }
    i = j;
  }
  const hex = groups.map((group) => group.toString(16));
  if (bestStart === -1) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
}

/**
 * One spelling per address, so `::ffff:203.0.113.7`, `203.0.113.7` and an IPv6 address
 * written with or without zero compression each yield one token. Anything that is not an
 * address comes back trimmed and lower-cased: protocol listeners report `"unknown"` for a
 * socket that closed early, and that still deserves a stable token.
 */
export function canonicalAddress(value: string): string {
  const trimmed = value.trim();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed);
  const candidate = mapped ? mapped[1]! : trimmed;
  if (net.isIPv4(candidate)) return candidate.split(".").map((octet) => String(Number(octet))).join(".");
  const groups = ipv6Groups(candidate);
  if (groups) return compressIpv6(groups);
  return candidate.toLowerCase();
}

/** The network part of an address at `bits`, as `addr/bits`, or undefined when it is not an address. */
export function networkOf(address: string, bitsV4: number, bitsV6: number): string | undefined {
  if (net.isIPv4(address)) {
    if (bitsV4 <= 0) return undefined;
    const octets = address.split(".").map(Number);
    const value = ((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0;
    const mask = bitsV4 >= 32 ? 0xffffffff : (0xffffffff << (32 - bitsV4)) >>> 0;
    const masked = (value & mask) >>> 0;
    return `${[masked >>> 24, (masked >>> 16) & 255, (masked >>> 8) & 255, masked & 255].join(".")}/${bitsV4}`;
  }
  const groups = ipv6Groups(address);
  if (!groups || bitsV6 <= 0) return undefined;
  const masked = groups.map((group, index) => {
    const start = index * 16;
    if (bitsV6 >= start + 16) return group;
    if (bitsV6 <= start) return 0;
    return group & (0xffff << (16 - (bitsV6 - start))) & 0xffff;
  });
  return `${compressIpv6(masked)}/${bitsV6}`;
}

/**
 * Every address inside a network written `addr/bits` (the clear prefix of a token), or undefined
 * when it is not a network or holds more than `max` addresses. For `hackerpot privacy rekey`,
 * which can only translate a token whose address it can name: a kept /24 leaves 256 candidates.
 */
export function networkHosts(network: string, max: number): string[] | undefined {
  const slash = network.lastIndexOf("/");
  if (slash === -1) return undefined;
  const address = network.slice(0, slash);
  const bits = Number(network.slice(slash + 1));
  if (!Number.isInteger(bits)) return undefined;
  if (net.isIPv4(address)) {
    if (bits < 0 || bits > 32 || 2 ** (32 - bits) > max) return undefined;
    const octets = address.split(".").map(Number);
    const base = ((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0;
    const out: string[] = [];
    for (let i = 0; i < 2 ** (32 - bits); i += 1) {
      const value = (base + i) >>> 0;
      out.push(`${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`);
    }
    return out;
  }
  const groups = ipv6Groups(address);
  // Only networks whose free bits sit inside the last group: anything wider is past any sane `max`.
  if (!groups || bits < 112 || bits > 128 || 2 ** (128 - bits) > max) return undefined;
  const out: string[] = [];
  for (let i = 0; i < 2 ** (128 - bits); i += 1) out.push(compressIpv6([...groups.slice(0, 7), (groups[7]! + i) & 0xffff]));
  return out;
}

export interface PseudonymizerOptions {
  /** The secret. At least 16 characters; every replica writing to shared data must use the same one. */
  key: string;
  /** Leading IPv4 bits kept in clear in front of the token. 0 keeps none. Default 0. */
  keepPrefixV4?: number;
  /** Leading IPv6 bits kept in clear in front of the token. 0 keeps none. Default 0. */
  keepPrefixV6?: number;
  /**
   * Keys used before `key`, newest first. Nothing is written under them; `previousPseudonyms()`
   * gives the tokens they made, so lookups can still find history written before a rotation.
   */
  previousKeys?: readonly string[];
}

/** Most previous keys honoured. Each one is an extra lookup per score read during a rotation. */
export const MAX_PREVIOUS_PSEUDONYM_KEYS = 4;

/** Turns addresses into stable keyed tokens. See the module comment. */
export class Pseudonymizer {
  /** Short public id of the key, safe to log: replicas that print different ids disagree on the key. */
  readonly keyId: string;
  private readonly key: Buffer;
  private readonly keepV4: number;
  private readonly keepV6: number;
  private readonly cache = new Map<string, string>();
  /** One pseudonymiser per previous key, with the same prefixes, so their tokens match what they wrote. */
  readonly previous: readonly Pseudonymizer[];

  constructor(options: PseudonymizerOptions) {
    if (typeof options.key !== "string" || options.key.length < MIN_PSEUDONYM_KEY_LENGTH) {
      throw new Error(`the pseudonymisation key must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
    }
    const keepV4 = options.keepPrefixV4 ?? 0;
    const keepV6 = options.keepPrefixV6 ?? 0;
    if (!Number.isInteger(keepV4) || keepV4 < 0 || keepV4 > 32) throw new Error(`keepPrefixV4 must be an integer from 0 to 32, got ${String(keepV4)}`);
    if (!Number.isInteger(keepV6) || keepV6 < 0 || keepV6 > 128) throw new Error(`keepPrefixV6 must be an integer from 0 to 128, got ${String(keepV6)}`);
    // Domain separation: the configured secret is never used directly, so the same string
    // reused as a file-store key or an API key yields nothing related here.
    this.key = createHmac("sha256", options.key).update("hackerpot/pseudonym/v1").digest();
    this.keyId = base32(createHmac("sha256", this.key).update("key-id").digest().subarray(0, 5));
    this.keepV4 = keepV4;
    this.keepV6 = keepV6;
    const previousKeys = options.previousKeys ?? [];
    if (previousKeys.length > MAX_PREVIOUS_PSEUDONYM_KEYS) throw new Error(`at most ${MAX_PREVIOUS_PSEUDONYM_KEYS} previous pseudonymisation keys are honoured, got ${previousKeys.length}`);
    if (previousKeys.includes(options.key)) throw new Error("a previous pseudonymisation key must not be the current key");
    this.previous = previousKeys.map((key) => new Pseudonymizer({ key, keepPrefixV4: keepV4, keepPrefixV6: keepV6 }));
  }

  /**
   * The tokens the previous keys gave this address, newest key first. Empty without previous
   * keys, and for a value that already is a token (a token cannot be translated between keys).
   */
  previousPseudonyms(address: string): string[] {
    if (this.previous.length === 0 || isPseudonym(address)) return [];
    return this.previous.map((older) => older.pseudonym(address));
  }

  /** The current token followed by every previous one: every name this address may be stored under. */
  allPseudonyms(address: string): string[] {
    return [this.pseudonym(address), ...this.previousPseudonyms(address)];
  }

  /** The token for one address. A value that already is a token is returned unchanged. */
  pseudonym(address: string): string {
    if (isPseudonym(address)) return address;
    const cached = this.cache.get(address);
    if (cached !== undefined) return cached;
    const canonical = canonicalAddress(address);
    const mac = base32(createHmac("sha256", this.key).update(canonical).digest().subarray(0, MAC_BYTES));
    const network = networkOf(canonical, this.keepV4, this.keepV6);
    const token = network !== undefined ? `${PSEUDONYM_PREFIX}${network}~${mac}` : `${PSEUDONYM_PREFIX}${mac}`;
    // Cleared rather than evicted entry by entry: a miss costs one HMAC, so the simplest
    // bound is the right one.
    if (this.cache.size >= CACHE_ENTRIES) this.cache.clear();
    this.cache.set(address, token);
    return token;
  }

  /** Every address inside a piece of free text replaced by its token. */
  text(value: string): string {
    if (value.length > MAX_SCAN_CHARS) return value;
    return value
      .replace(IPV4_IN_TEXT, (match) => (net.isIPv4(match) ? this.pseudonym(match) : match))
      .replace(IPV6_IN_TEXT, (match) => (match.length > 2 && net.isIPv6(match) ? this.pseudonym(match) : match));
  }

  /**
   * The copy of a hit that may be persisted or sent: `ip` replaced, addresses inside the
   * forwarding headers replaced, and addresses named in detection summaries and metadata
   * (repeat-actor lists the other addresses an actor used) replaced. The caller's object is
   * never changed, because the engine still answers the request with the real address.
   */
  hit(hit: HoneypotHit): HoneypotHit {
    if (isPseudonym(hit.ip)) return hit;
    const out: HoneypotHit = { ...hit, ip: this.pseudonym(hit.ip) };
    let headers: HoneypotHit["headers"] | undefined;
    for (const [name, value] of Object.entries(hit.headers ?? {})) {
      if (value === undefined || !ADDRESS_HEADERS.has(name.toLowerCase())) continue;
      headers ??= { ...hit.headers };
      headers[name] = Array.isArray(value) ? value.map((entry) => this.text(entry)) : this.text(value);
    }
    if (headers) out.headers = headers;
    out.detections = hit.detections.map((detection) => this.detection(detection));
    if (hit.shadowDetections) out.shadowDetections = hit.shadowDetections.map((detection) => this.detection(detection));
    return out;
  }

  private detection(detection: Detection): Detection {
    const out: Detection = { ...detection, summary: this.text(detection.summary) };
    if (detection.metadata) out.metadata = this.walk(detection.metadata, 0) as Record<string, unknown>;
    return out;
  }

  /** Strings anywhere in a small JSON value, rewritten. Depth-capped: metadata is shallow by convention. */
  private walk(value: unknown, depth: number): unknown {
    if (typeof value === "string") return this.text(value);
    if (depth >= 4 || value === null || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map((entry) => this.walk(entry, depth + 1));
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, entry]) => [key, this.walk(entry, depth + 1)]));
  }
}
