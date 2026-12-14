import { createHash } from "node:crypto";
import { hostname } from "node:os";
import type { HackerpotConfig } from "./config/schema.js";
import { VERSION } from "./version.js";

/**
 * Which sensor recorded an incident, when several are run.
 *
 * One honeypot answers "what happened here". A fleet of them, each on its own address or in
 * its own network, answers "what happened across all of them" only if every incident says
 * where it was caught: an address that probed three sensors is a campaign, the same address
 * in three stores with nothing to tell them apart is three unrelated rows. So a sensor stamps
 * its identity on every hit it records, the stamp travels with the hit into every log line,
 * store, syslog message and webhook, and a dashboard reading several sensors can say which
 * row came from which.
 *
 * The stamp is set by the process, never by a request. An attacker can write anything into
 * a path or a header; nothing it sends can change the `sensor` on the incident it caused.
 */

/** The identity stamped on every hit. `site` and `tags` are absent when not configured. */
export interface SensorStamp {
  /** This sensor's name. Unique within a fleet; the machine's hostname by default. */
  id: string;
  /** Where it runs: a region, a datacentre, a network zone. Sensors in one site are expected to share a config. */
  site?: string | undefined;
  /** Short labels grouping sensors across sites (`edge`, `dmz`, `canary`). Sensors sharing a tag are expected to share a config. */
  tags?: readonly string[] | undefined;
  /**
   * The customer this sensor belongs to, when one installation serves several. Everything a
   * tenant-bound reader sees is filtered on this field, so it is set by the process like the
   * rest of the stamp and never by a request. See docs/operations/multi-tenancy.md.
   */
  tenant?: string | undefined;
}

/**
 * The longest sensor id or site accepted. Long enough for a fully qualified hostname's first
 * labels or a `region-zone-role-n` scheme; short enough that the stamp stays a few dozen bytes on
 * every stored hit and fits a CEF `dvchost` without crowding a 1024-byte syslog message.
 */
export const MAX_SENSOR_ID_CHARS = 64;
/**
 * Most tags one sensor may carry. Every tag is copied onto every hit, so the cap bounds what the
 * stamp adds to each stored record: 16 tags of 32 characters is at most about 600 bytes, against
 * a hit that already carries its headers.
 */
export const MAX_SENSOR_TAGS = 16;
/** Longest single tag. A tag is a label, not a description. */
export const MAX_SENSOR_TAG_CHARS = 32;

/**
 * What an id, a site and a tag may contain: letters, digits, and `.`, `_`, `:`, `-` after the
 * first character. Enough for a hostname or a `eu-west-1:edge` scheme, and nothing that needs
 * escaping in a log line, a CEF field, a Prometheus label or a URL query.
 */
export const SENSOR_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

/** Why a sensor id, site or tag is unusable, or undefined when it is fine. */
export function sensorNameProblem(value: string, max: number): string | undefined {
  if (value.length > max) return `"${value.slice(0, 20)}…" is longer than ${max} characters`;
  if (!SENSOR_NAME_PATTERN.test(value)) return `"${value}" may contain only letters, digits and . _ : - (and must start with a letter or digit)`;
  return undefined;
}

/** Why a tag list is unusable, or undefined when it is fine. */
export function sensorTagsProblem(tags: readonly string[]): string | undefined {
  if (tags.length > MAX_SENSOR_TAGS) return `lists ${tags.length} tags; at most ${MAX_SENSOR_TAGS} are allowed, because every tag is copied onto every incident`;
  const seen = new Set<string>();
  for (const tag of tags) {
    const problem = sensorNameProblem(tag, MAX_SENSOR_TAG_CHARS);
    if (problem !== undefined) return problem;
    if (seen.has(tag)) return `lists "${tag}" twice`;
    seen.add(tag);
  }
  return undefined;
}

/**
 * The machine's hostname as a sensor id: cut to the length cap and to the characters an id may
 * hold, so a default can never fail the validation a configured id has to pass. Falls back to
 * `"hackerpot"` for a hostname with nothing usable in it.
 */
export function defaultSensorId(name: string = hostname()): string {
  const cleaned = name.replace(/[^A-Za-z0-9._:-]/g, "-").replace(/^[^A-Za-z0-9]+/, "").slice(0, MAX_SENSOR_ID_CHARS);
  return cleaned === "" ? "hackerpot" : cleaned;
}

/**
 * The stamp a `[sensor]` section describes. An empty id means the hostname. Frozen, because
 * one object is shared by every hit the process records.
 */
export function sensorStamp(settings: { id: string; site: string; tags: readonly string[]; tenant?: string | undefined }): Readonly<SensorStamp> {
  const stamp: SensorStamp = { id: settings.id === "" ? defaultSensorId() : settings.id };
  if (settings.site !== "") stamp.site = settings.site;
  if (settings.tags.length > 0) stamp.tags = Object.freeze([...settings.tags]);
  if (settings.tenant !== undefined && settings.tenant !== "") stamp.tenant = settings.tenant;
  return Object.freeze(stamp);
}

// ---- the config hash ---------------------------------------------------------------

/**
 * Key names whose values are secrets, matched case-insensitively on the key alone so a
 * credential added to any section later is covered without anyone remembering a path. Broader
 * than `describeConfig`'s list on purpose: over-matching here only makes the hash slightly less
 * sensitive to a change, while under-matching would let a secret move the hash, and a hash that
 * moves with a secret is an oracle for guessing it.
 */
const SECRET_KEY = /secret|password|passphrase|token|api_?key|private|credential|^key$|^keys$|hostkey|encryption|^headers$/i;

/**
 * Per-machine facts that differ between sensors running the same configuration. `deprecations`
 * describes how a file was spelled, not what it configures: a sensor still using a deprecated
 * key runs the same configuration as one using its replacement.
 */
const PER_SENSOR_KEYS = new Set(["source", "sensor", "deprecations"]);

/** What a secret is rendered as: whether it is set, and for a list how many entries, never what it is. */
function secretMarker(value: unknown): unknown {
  if (typeof value === "string") return value === "" ? "" : "<secret>";
  if (Array.isArray(value)) return `<secret x${value.length}>`;
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.keys(value).sort().map((key) => [key, "<secret>"]));
  return value;
}

/**
 * A URL reduced to scheme, host and port. The userinfo is a credential, and the path and query
 * often are too: a Slack or Discord webhook URL *is* its secret, and a feed URL may carry its key
 * in the query string.
 */
function urlOrigin(value: string): string {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}`;
  } catch {
    return "<unparseable url>";
  }
}

/** Any value written as `scheme://…`, under whatever key: feed lists hold URLs without saying so in their name. */
const URL_LIKE = /^[a-z][a-z0-9+.-]*:\/\//i;

function canonicalValue(key: string, value: unknown, depth: number): unknown {
  if (value instanceof RegExp) return `/${value.source}/${value.flags}`;
  if (key !== "" && SECRET_KEY.test(key)) return secretMarker(value);
  if (typeof value === "string" && URL_LIKE.test(value)) return urlOrigin(value);
  if (Array.isArray(value)) return value.map((entry) => canonicalValue("", entry, depth + 1));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const name of Object.keys(value).sort()) {
      if (depth === 0 && PER_SENSOR_KEYS.has(name)) continue;
      if (depth === 1 && key === "dashboard" && name === "instance") continue;
      const entry = (value as Record<string, unknown>)[name];
      if (entry === undefined || typeof entry === "function") continue;
      out[name] = canonicalValue(name, entry, depth + 1);
    }
    return out;
  }
  return value;
}

/**
 * The secret-free rendering of an effective configuration that {@link configHash} digests.
 *
 * Keys are sorted at every level, so the order a file happened to be written in does not
 * matter. Left out: where the file was read from (`source`), the sensor's own identity
 * (`[sensor]`) and `[dashboard] instance`, because those are expected to differ between sensors
 * running the same configuration. Reduced: every value under a key whose name says it is a
 * secret (passwords, tokens, API keys, HMAC secrets, private and host keys, header tables)
 * becomes a marker saying only whether it is set, and every URL becomes its scheme, host and
 * port. Exported so the rendering can be inspected, and tested, rather than taken on trust.
 */
export function canonicalConfig(config: HackerpotConfig): string {
  return JSON.stringify(canonicalValue("", config, 0));
}

/**
 * SHA-256 over {@link canonicalConfig}, as lowercase hex.
 *
 * Two sensors with the same effective configuration have the same hash whatever their hostname,
 * file path or secrets, which is what lets a fleet view flag the one sensor in a site that is
 * running something else. Secrets cannot move it, so it cannot be used to confirm a guessed key,
 * and nothing secret can be recovered from it.
 */
export function configHash(config: HackerpotConfig): string {
  return createHash("sha256").update(canonicalConfig(config)).digest("hex");
}

// ---- the summary GET /sensor answers ------------------------------------------------

/** One listener this sensor has bound. */
export interface SensorListener {
  /** The config section that owns it: `server`, `ssh`, `management`… */
  name: string;
  /** `host:port`, as bound. */
  address: string;
  /** What is spoken on it: `http`, `ssh`, `ftp`, `telnet`, `smtp`, `tcp`. */
  protocol: string;
}

/** How the most recent reload went. */
export interface SensorReload {
  at: string;
  /** `applied` changed something; `unchanged` found nothing to change; `failed` kept the running config. */
  outcome: "applied" | "unchanged" | "failed";
  /** Sections applied, when it applied anything. */
  applied?: string[];
  /** Sections that changed but need a restart. */
  requiresRestart?: string[];
  /** Why it failed. */
  error?: string;
}

/**
 * What one sensor says about itself: `GET /sensor` on the management API, and the Fleet screen's
 * row for it. Nothing in it is secret: the config is represented by its hash, listeners by their
 * bind address, stores by their kind.
 */
export interface SensorSummary {
  id: string;
  site?: string;
  /** The tenant this sensor's incidents are stamped with, when one is configured. */
  tenant?: string;
  tags: string[];
  /** The package version this sensor runs. */
  version: string;
  /** `process.version`. */
  node: string;
  startedAt: string;
  uptimeSeconds: number;
  /** See {@link configHash}. */
  configHash: string;
  listeners: SensorListener[];
  /** The distinct protocols across `listeners`. */
  protocols: string[];
  /** Store backends in use: `memory`, `file`, `redis`, `elastic`, `postgres`. */
  stores: string[];
  counters: {
    /** Incidents this process recorded since it started, every protocol together. */
    hits: number;
    /** Blocks the proof guard refused. */
    downgrades: number;
    /** Outbound messages dropped rather than queued: syslog, webhooks and live-feed viewers together. */
    drops: number;
  };
  lastReload?: SensorReload;
}

export interface SensorStatusOptions {
  stamp: SensorStamp;
  config: HackerpotConfig;
  /** Default the system clock. */
  now?: () => number;
}

/**
 * The bookkeeping behind {@link SensorSummary}: counters that only rise, the start time, and the
 * last reload. In memory and a handful of numbers, so it costs nothing to keep on.
 */
export class SensorStatus {
  readonly stamp: SensorStamp;
  readonly startedAt: number;
  private hash: string;
  private hitCount = 0;
  private downgradeCount = 0;
  private reload: SensorReload | undefined;
  private readonly now: () => number;

  constructor(options: SensorStatusOptions) {
    this.stamp = options.stamp;
    this.now = options.now ?? Date.now;
    this.startedAt = this.now();
    this.hash = configHash(options.config);
  }

  /** Counts one recorded hit. */
  recordHit(hit: { downgradedFrom?: string | undefined }): void {
    this.hitCount += 1;
    if (hit.downgradedFrom !== undefined) this.downgradeCount += 1;
  }

  /** Notes a reload's outcome, and the configuration now running when it applied. */
  recordReload(reload: Omit<SensorReload, "at">, running?: HackerpotConfig): void {
    this.reload = { at: new Date(this.now()).toISOString(), ...reload };
    if (running !== undefined) this.hash = configHash(running);
  }

  get configHash(): string {
    return this.hash;
  }

  summary(live: { listeners: SensorListener[]; stores: string[]; drops: number }): SensorSummary {
    const summary: SensorSummary = {
      id: this.stamp.id,
      tags: [...(this.stamp.tags ?? [])],
      version: VERSION,
      node: process.version,
      startedAt: new Date(this.startedAt).toISOString(),
      uptimeSeconds: Math.max(0, Math.floor((this.now() - this.startedAt) / 1000)),
      configHash: this.hash,
      listeners: live.listeners,
      protocols: [...new Set(live.listeners.map((listener) => listener.protocol))].sort(),
      stores: [...live.stores],
      counters: { hits: this.hitCount, downgrades: this.downgradeCount, drops: live.drops },
    };
    if (this.stamp.site !== undefined) summary.site = this.stamp.site;
    if (this.stamp.tenant !== undefined) summary.tenant = this.stamp.tenant;
    if (this.reload !== undefined) summary.lastReload = this.reload;
    return summary;
  }
}

/** One line for the startup log and the CLI: who this sensor is and what it runs. */
export function describeSensor(stamp: SensorStamp, hash: string): string {
  const parts = [`sensor ${stamp.id}`];
  if (stamp.site !== undefined) parts.push(`site ${stamp.site}`);
  if (stamp.tenant !== undefined) parts.push(`tenant ${stamp.tenant}`);
  if (stamp.tags !== undefined && stamp.tags.length > 0) parts.push(`tags ${stamp.tags.join(",")}`);
  parts.push(`config ${hash.slice(0, 12)}`);
  return parts.join(" · ");
}
