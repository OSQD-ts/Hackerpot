/**
 * What this sensor saw, per source address: the input every threat-intel export is built from.
 *
 * Built from the hit store and nothing else, which is what keeps every export first-hand. An
 * address learned from a peer's feed is written to a blocklist, answered at the door and never
 * recorded as a hit (see `tests/ioc-first-hand.test.ts`), so it cannot appear here and cannot be
 * republished in a STIX bundle, a TAXII collection or a MISP event as if this sensor had seen it.
 * The builders downstream take these observations, never a list of addresses, so there is no
 * argument through which hearsay could be handed to them.
 */
import net from "node:net";
import { certaintyOf, type Certainty } from "../evidence.js";
import type { HoneypotHit } from "../types.js";

/** The traffic light an export is marked with, in TLP 2.0 names. */
export type TlpLevel = "clear" | "green" | "amber" | "amber+strict" | "red";

/** Every TLP level an export accepts, for validating a configured value. */
export const TLP_LEVELS: readonly TlpLevel[] = ["clear", "green", "amber", "amber+strict", "red"];

/** How long an exported indicator stays valid after the address was last seen: 30 days. */
export const DEFAULT_INDICATOR_TTL_SECONDS = 2_592_000;

/**
 * The longest indicator TTL accepted: ten years. Public so a configured value past it is refused
 * rather than overflowing a date; an indicator nobody revisits for a decade is not intelligence.
 */
export const MAX_INDICATOR_TTL_SECONDS = 315_360_000;

/** The score at or above which a MISP attribute is marked `to_ids` (fit for automated blocking). */
export const DEFAULT_TO_IDS_SCORE = 40;

/**
 * Most source addresses one export carries, highest score first. Public so a consumer sizing
 * an import knows the ceiling; the rest of the retained window is the lower-scored tail.
 */
export const MAX_EXPORT_SOURCES = 10_000;

export interface IntelExportOptions {
  /** Names the sensor in every export, and seeds every exported id. Default `"hackerpot"`. */
  sensorName?: string;
  /** Traffic Light Protocol marking. Default `"amber"`. */
  tlp?: TlpLevel;
  /** STIX `valid_until` is last seen plus this. Default 30 days. */
  indicatorTtlSeconds?: number;
  /** Only sources whose cumulative score is at least this. Default 0. */
  minScore?: number;
  /** MISP `to_ids` is true at or above this cumulative score. Default 40. */
  toIdsScore?: number;
  /** Serve the read-only TAXII 2.1 API on the management listener. Default false. */
  taxii?: boolean;
}

/** `IntelExportOptions` with every default filled in. */
export type ResolvedIntelExportOptions = Required<IntelExportOptions>;

/**
 * Fills in the defaults, and throws on a value that would produce an invalid export: an empty
 * sensor name, an unknown TLP level, or a TTL that is not a positive number of seconds within
 * `MAX_INDICATOR_TTL_SECONDS`. Structural mistakes surface at construction, not on the first pull.
 */
export function resolveIntelExportOptions(options: IntelExportOptions = {}): ResolvedIntelExportOptions {
  const ttl = options.indicatorTtlSeconds;
  if (ttl !== undefined && (!Number.isFinite(ttl) || ttl <= 0 || ttl > MAX_INDICATOR_TTL_SECONDS)) {
    throw new RangeError(`intel export: indicatorTtlSeconds must be greater than 0 and at most ${MAX_INDICATOR_TTL_SECONDS}, got ${ttl}`);
  }
  if (options.sensorName !== undefined && options.sensorName.trim() === "") throw new RangeError("intel export: sensorName must not be empty");
  if (options.tlp !== undefined && !TLP_LEVELS.includes(options.tlp)) throw new RangeError(`intel export: unknown TLP level "${String(options.tlp)}"`);
  return {
    sensorName: options.sensorName ?? "hackerpot",
    tlp: options.tlp ?? "amber",
    indicatorTtlSeconds: options.indicatorTtlSeconds ?? DEFAULT_INDICATOR_TTL_SECONDS,
    minScore: options.minScore ?? 0,
    toIdsScore: options.toIdsScore ?? DEFAULT_TO_IDS_SCORE,
    taxii: options.taxii ?? false,
  };
}

/** One source address, as this sensor observed it. */
export interface ObservedSource {
  /** The address, with an IPv4-mapped IPv6 form (`::ffff:192.0.2.1`) written as IPv4. */
  ip: string;
  /** Cumulative score across the retained incidents. */
  score: number;
  incidents: number;
  /** The detectors that fired, sorted. */
  detectors: string[];
  /** Earliest and latest incident, ISO 8601 with milliseconds and `Z`. */
  firstSeen: string;
  lastSeen: string;
  /** The strongest certainty any one finding reached. */
  certainty: Certainty;
}

const CERTAINTY_RANK: Record<Certainty, number> = { weak: 0, moderate: 1, strong: 2, certain: 3 };

/** Detector names go into labels, tags and patterns downstream; anything outside this shape is left out. */
const DETECTOR_NAME = /^[A-Za-z0-9._-]{1,64}$/;

/** The address as exports write it, or undefined when it is not one. */
export function normalizeIp(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(raw);
  const ip = mapped ? mapped[1]! : raw;
  const version = net.isIP(ip);
  if (version === 0) return undefined;
  return version === 6 ? ip.toLowerCase() : ip;
}

export interface CollectOptions {
  /** Only sources whose cumulative score is at least this. Default 0. */
  minScore?: number;
  /** At most this many sources, highest score first. Default and ceiling `MAX_EXPORT_SOURCES`. */
  maxSources?: number;
}

/**
 * Aggregates hits into one observation per source address, highest score first (address order
 * breaks ties, so the same store always exports in the same order).
 *
 * A damaged record is skipped rather than allowed to poison the export: a hit whose address
 * does not parse or whose timestamp is not a date contributes nothing, and a non-finite score
 * counts as zero. A `NaN` here would otherwise reach a STIX `confidence` or a MISP threshold
 * and decide, silently, whether an address is fit for automated blocking.
 */
export function collectObservations(hits: Iterable<HoneypotHit>, options: CollectOptions = {}): ObservedSource[] {
  const minScore = options.minScore ?? 0;
  const maxSources = Math.min(Math.max(0, Math.floor(options.maxSources ?? MAX_EXPORT_SOURCES)), MAX_EXPORT_SOURCES);
  const perIp = new Map<string, { score: number; incidents: number; detectors: Set<string>; first: number; last: number; certainty: Certainty }>();
  for (const hit of hits) {
    const ip = normalizeIp(hit?.ip);
    if (ip === undefined) continue;
    const at = Date.parse(hit.timestamp);
    if (!Number.isFinite(at)) continue;
    const score = Number.isFinite(hit.score) ? hit.score : 0;
    const entry = perIp.get(ip) ?? { score: 0, incidents: 0, detectors: new Set<string>(), first: at, last: at, certainty: "weak" as Certainty };
    entry.score += score;
    entry.incidents += 1;
    if (at < entry.first) entry.first = at;
    if (at > entry.last) entry.last = at;
    if (typeof hit.confidence === "number" && hit.confidence >= 1) entry.certainty = "certain";
    for (const detection of Array.isArray(hit.detections) ? hit.detections : []) {
      if (detection === null || typeof detection !== "object") continue;
      if (typeof detection.detector === "string" && DETECTOR_NAME.test(detection.detector)) entry.detectors.add(detection.detector);
      const certainty = certaintyOf(detection);
      if (CERTAINTY_RANK[certainty] > CERTAINTY_RANK[entry.certainty]) entry.certainty = certainty;
    }
    perIp.set(ip, entry);
  }
  return [...perIp.entries()]
    .filter(([, e]) => e.score >= minScore)
    .map(([ip, e]) => ({
      ip,
      score: e.score,
      incidents: e.incidents,
      detectors: [...e.detectors].sort(),
      firstSeen: new Date(e.first).toISOString(),
      lastSeen: new Date(e.last).toISOString(),
      certainty: e.certainty,
    }))
    .sort((a, b) => b.score - a.score || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0))
    .slice(0, maxSources);
}
