import { withDeadline } from "../internal/async.js";
import type { ActorGroup, AttackSession, IocEntry, StatsSummary } from "../management/rest.js";
import type { Incident } from "../management/types.js";
import type { SensorSummary } from "../sensor.js";
import { emptySource, type DashboardSource } from "./source.js";
import { inTenantScope } from "../tenancy.js";

/**
 * Several sensors read as one.
 *
 * A fleet of honeypots is most useful read together: an address that probed three sensors in
 * ten minutes is a campaign, and only a view across all three shows it. This source asks each
 * sensor's own source the same question, waits a bounded time for each, and merges what came
 * back into the one answer the page already knows how to draw — the management API's own
 * shapes, so nothing in the browser has to know it is looking at more than one process.
 *
 * Three rules, each for the reason a fleet view fails in practice:
 *
 * 1. **One sensor down never blanks the page.** A source that errors or misses its deadline is
 *    left out of that answer and marked on the Fleet screen; the rest are merged and shown.
 *    Only when *no* source answers does a read fail, so the page reports the outage instead of
 *    an empty fleet.
 * 2. **Every row says where it came from.** A row from a sensor old enough not to stamp itself
 *    is stamped with the source's configured name on the way through.
 * 3. **Everything is bounded.** Sources are asked a few at a time, each read has a deadline, and
 *    every merged list is capped, so the cost of a page load is set by this dashboard's config
 *    rather than by how much the fleet has recorded.
 *
 * How each aggregate is combined, and why: counts are summed (an incident on two sensors is
 * two incidents); scores take the **maximum** rather than the sum, because a score is one
 * sensor's suspicion measured against that sensor's own thresholds, and adding three sensors'
 * scores would show an address past a block threshold that no sensor ever reached; address and
 * detector sets are unioned. `uniqueIps` in the stats is the sum of each sensor's count, so an
 * address seen by two sensors is counted twice there — the indicator list is where addresses
 * are deduplicated. `topOffenders` is merged from each sensor's own top ten, so an address
 * eleventh everywhere can be missing from it.
 */

/**
 * One sensor behind a merged source.
 *
 * @experimental
 */
export interface MergedSourceMember {
  /** Shown on rows that carry no stamp of their own, and on the Fleet screen. */
  name: string;
  source: DashboardSource;
  /** Where it is, for the Fleet screen: a host and port, never a URL with a path or credentials in it. */
  endpoint?: string;
  /**
   * The tenants this sensor's data belongs to, as the operator configured them. For a viewer
   * bound to tenants, a member listing none of theirs is not asked at all (and is not on their
   * Fleet screen); one listing only theirs is read as it is; anything else, and a member that
   * lists nothing, is read through its source's `forTenants`, and left out when it has none.
   */
  tenants?: readonly string[];
}

/** @experimental */
export interface MergedSourceOptions {
  sources: readonly MergedSourceMember[];
  /** Deadline for one source to answer one read. Default 5000 ms. */
  timeoutMs?: number;
  /** Sources asked at once. Default 4. */
  maxConcurrency?: number;
  /** Called with each source's failure, already naming the source. */
  onError?: (error: unknown) => void;
  /** Default the system clock. */
  now?: () => number;
  /**
   * The tenants the viewer reading this source is bound to. Set by `forTenants`, which also
   * narrows each member; here it is the last check, on every row the lists and the live feed
   * return. Unset: every row.
   */
  viewerTenants?: readonly string[];
}

/**
 * Most rows any merged list returns. Sessions, actors and indicators are each a whole store's
 * aggregate; across the 32 sources a dashboard may read that could otherwise be hundreds of
 * thousands of objects for one page load. The page draws far fewer than this.
 *
 * @experimental
 */
export const MAX_MERGED_ROWS = 10_000;
/**
 * Most timeline steps one merged session keeps: the most recent ones.
 *
 * @experimental
 */
export const MAX_MERGED_TIMELINE = 1_000;
/**
 * How long without a successful read before a sensor counts as down rather than degraded. Long
 * enough that one slow answer during a page load is a blip, short enough that a sensor which has
 * stopped answering is called what it is within a few refreshes.
 *
 * @experimental
 */
export const DOWN_AFTER_MS = 5 * 60_000;

/**
 * Up: its last read succeeded. Degraded: its last read failed but one succeeded recently. Down: nothing recently.
 *
 * @experimental
 */
export type SensorHealth = "up" | "degraded" | "down";

/**
 * One sensor's row on the Fleet screen.
 *
 * @experimental
 */
export interface FleetMember {
  name: string;
  endpoint?: string;
  status: SensorHealth;
  lastSuccessAt?: string;
  lastFailureAt?: string;
  /** The most recent failure, in the source's own words. */
  lastError?: string;
  /** What `GET /sensor` answered. Absent when the sensor is down or too old to have the route. */
  sensor?: SensorSummary;
  /** The groups (`site eu-west`, `tag edge`) in which this sensor's config hash is not the one most of the group runs. */
  drift: string[];
  /** True when this sensor runs an older version than the newest in the fleet. */
  versionSkew: boolean;
}

/**
 * One site or tag whose sensors do not all run the same configuration.
 *
 * @experimental
 */
export interface DriftFinding {
  /** `site eu-west` or `tag edge`. */
  group: string;
  /** Config hash → the sensors running it, the most common first. */
  hashes: Array<{ hash: string; sensors: string[] }>;
}

/**
 * What `/api/fleet` answers.
 *
 * @experimental
 */
export interface FleetReport {
  generatedAt: string;
  members: FleetMember[];
  drift: DriftFinding[];
  /** Version → the sensors running it, newest first. More than one entry is version skew. */
  versions: Array<{ version: string; sensors: string[] }>;
}

interface Health {
  lastSuccess?: number;
  lastFailure?: number;
  lastError?: string;
  lastOk: boolean;
}

/**
 * A source shared with the merged source it came from, as a narrowed copy holds it: closing the
 * copy must not close a connection the full source still uses.
 */
function borrowed(source: DashboardSource): DashboardSource {
  const view = Object.create(source) as DashboardSource;
  Object.defineProperty(view, "close", { value: undefined, enumerable: true });
  return view;
}

/** Runs `work` over `items`, at most `limit` at a time, keeping the input order in the result. */
async function settleLimited<T, R>(items: readonly T[], limit: number, work: (item: T) => Promise<R>): Promise<Array<PromiseSettledResult<R>>> {
  const results: Array<PromiseSettledResult<R>> = new Array(items.length);
  let next = 0;
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const index = next++;
      try {
        results[index] = { status: "fulfilled", value: await work(items[index] as T) };
      } catch (reason) {
        results[index] = { status: "rejected", reason };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, lane));
  return results;
}

/**
 * A row from a sensor that does not stamp itself, stamped with the name it was configured under,
 * and with the member's tenant when the operator gave it exactly one and the row has none.
 */
function tagged(incident: Incident, member: MergedSourceMember): Incident {
  const tenant = member.tenants?.length === 1 ? member.tenants[0] : undefined;
  if (incident.sensor === undefined) return { ...incident, sensor: tenant !== undefined ? { id: member.name, tenant } : { id: member.name } };
  if (incident.sensor.tenant === undefined && tenant !== undefined) return { ...incident, sensor: { ...incident.sensor, tenant } };
  return incident;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function minIso(a: string, b: string): string {
  return a < b ? a : b;
}
function maxIso(a: string, b: string): string {
  return a > b ? a : b;
}

/**
 * Stats from several sensors as one summary. See the module comment for what each field means merged.
 *
 * @experimental
 */
export function mergeStats(parts: readonly StatsSummary[]): StatsSummary {
  const byDetector: Record<string, number> = {};
  const byResponse: Record<string, number> = {};
  const offenders = new Map<string, { score: number; incidents: number }>();
  let totalIncidents = 0;
  let uniqueIps = 0;
  let firstSeen: string | undefined;
  let lastSeen: string | undefined;
  for (const part of parts) {
    totalIncidents += part.totalIncidents;
    uniqueIps += part.uniqueIps;
    for (const [name, count] of Object.entries(part.byDetector)) byDetector[name] = (byDetector[name] ?? 0) + count;
    for (const [name, count] of Object.entries(part.byResponse)) byResponse[name] = (byResponse[name] ?? 0) + count;
    for (const entry of part.topOffenders) {
      const seen = offenders.get(entry.ip) ?? { score: 0, incidents: 0 };
      seen.score = Math.max(seen.score, entry.score);
      seen.incidents += entry.incidents;
      offenders.set(entry.ip, seen);
    }
    if (part.firstSeen !== undefined) firstSeen = firstSeen === undefined ? part.firstSeen : minIso(firstSeen, part.firstSeen);
    if (part.lastSeen !== undefined) lastSeen = lastSeen === undefined ? part.lastSeen : maxIso(lastSeen, part.lastSeen);
  }
  const summary: StatsSummary = {
    totalIncidents,
    uniqueIps,
    byDetector,
    byResponse,
    topOffenders: [...offenders.entries()]
      .map(([ip, entry]) => ({ ip, score: entry.score, incidents: entry.incidents }))
      .sort((a, b) => b.score - a.score || b.incidents - a.incidents)
      .slice(0, 10),
  };
  if (firstSeen !== undefined && lastSeen !== undefined) {
    summary.firstSeen = firstSeen;
    summary.lastSeen = lastSeen;
  }
  return summary;
}

/**
 * Indicators keyed by address: incidents summed, the highest score, detectors unioned, the widest time span.
 *
 * @experimental
 */
export function mergeIoc(parts: ReadonlyArray<readonly IocEntry[]>): IocEntry[] {
  const byIp = new Map<string, { score: number; incidents: number; detectors: Set<string>; firstSeen: string; lastSeen: string }>();
  for (const part of parts) {
    for (const entry of part) {
      const seen = byIp.get(entry.ip);
      if (seen === undefined) {
        byIp.set(entry.ip, { score: entry.score, incidents: entry.incidents, detectors: new Set(entry.detectors), firstSeen: entry.firstSeen, lastSeen: entry.lastSeen });
        continue;
      }
      seen.score = Math.max(seen.score, entry.score);
      seen.incidents += entry.incidents;
      for (const detector of entry.detectors) seen.detectors.add(detector);
      seen.firstSeen = minIso(seen.firstSeen, entry.firstSeen);
      seen.lastSeen = maxIso(seen.lastSeen, entry.lastSeen);
    }
  }
  return [...byIp.entries()]
    .map(([ip, e]) => ({ ip, score: e.score, incidents: e.incidents, detectors: [...e.detectors].sort(), firstSeen: e.firstSeen, lastSeen: e.lastSeen }))
    .sort((a, b) => b.score - a.score || b.incidents - a.incidents)
    .slice(0, MAX_MERGED_ROWS);
}

/**
 * Sessions keyed by address: one timeline in time order, its most recent steps kept.
 *
 * @experimental
 */
export function mergeSessions(parts: ReadonlyArray<readonly AttackSession[]>): AttackSession[] {
  const byIp = new Map<string, AttackSession & { detectorSet: Set<string>; responseSet: Set<string> }>();
  for (const part of parts) {
    for (const session of part) {
      const seen = byIp.get(session.ip);
      if (seen === undefined) {
        byIp.set(session.ip, { ...session, timeline: [...session.timeline], detectorSet: new Set(session.detectors), responseSet: new Set(session.responses) });
        continue;
      }
      seen.score = Math.max(seen.score, session.score);
      seen.incidents += session.incidents;
      for (const detector of session.detectors) seen.detectorSet.add(detector);
      for (const response of session.responses) seen.responseSet.add(response);
      seen.firstSeen = minIso(seen.firstSeen, session.firstSeen);
      seen.lastSeen = maxIso(seen.lastSeen, session.lastSeen);
      seen.timeline.push(...session.timeline);
    }
  }
  const merged: AttackSession[] = [];
  for (const { detectorSet, responseSet, ...session } of byIp.values()) {
    const timeline = session.timeline.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    merged.push({
      ...session,
      detectors: [...detectorSet].sort(),
      responses: [...responseSet].sort(),
      timeline: timeline.length > MAX_MERGED_TIMELINE ? timeline.slice(timeline.length - MAX_MERGED_TIMELINE) : timeline,
    });
  }
  return merged.sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen)).slice(0, MAX_MERGED_ROWS);
}

/**
 * Actors keyed by fingerprint: addresses and detectors unioned, incidents summed, the highest score.
 *
 * @experimental
 */
export function mergeActors(parts: ReadonlyArray<readonly ActorGroup[]>): ActorGroup[] {
  const byFingerprint = new Map<string, { ips: Set<string>; score: number; incidents: number; detectors: Set<string>; firstSeen: string; lastSeen: string }>();
  for (const part of parts) {
    for (const actor of part) {
      const seen = byFingerprint.get(actor.fingerprint);
      if (seen === undefined) {
        byFingerprint.set(actor.fingerprint, { ips: new Set(actor.ips), score: actor.score, incidents: actor.incidents, detectors: new Set(actor.detectors), firstSeen: actor.firstSeen, lastSeen: actor.lastSeen });
        continue;
      }
      for (const ip of actor.ips) seen.ips.add(ip);
      seen.score = Math.max(seen.score, actor.score);
      seen.incidents += actor.incidents;
      for (const detector of actor.detectors) seen.detectors.add(detector);
      seen.firstSeen = minIso(seen.firstSeen, actor.firstSeen);
      seen.lastSeen = maxIso(seen.lastSeen, actor.lastSeen);
    }
  }
  return [...byFingerprint.entries()]
    .map(([fingerprint, e]) => ({ fingerprint, ips: [...e.ips].sort(), score: e.score, incidents: e.incidents, detectors: [...e.detectors].sort(), firstSeen: e.firstSeen, lastSeen: e.lastSeen }))
    .sort((a, b) => b.ips.length - a.ips.length || b.score - a.score)
    .slice(0, MAX_MERGED_ROWS);
}

/** Escapes a Prometheus label value: backslash, quote, and the line breaks that would end a sample. */
function labelValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r");
}

/**
 * Several Prometheus expositions as one, each sample labelled `sensor="<name>"`.
 *
 * Concatenating them would repeat every `# HELP`/`# TYPE` line and every series name, which a
 * scraper rejects and the page would add up wrong. So each metric family is written once, its
 * metadata from the first sensor that had it, followed by every sensor's samples told apart by
 * the label. A sample that already carries a `sensor` label keeps its own.
 *
 * `label` names the label added (`sensor` unless told otherwise; the management API's
 * per-tenant `/metrics` uses `tenant`).
 * @experimental
 */
export function mergeExpositions(parts: ReadonlyArray<{ name: string; text: string }>, label = "sensor"): string {
  const labelName = /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(label) ? label : "sensor";
  const hasLabel = new RegExp(`(^|,)\\s*${labelName}=`);
  const families = new Map<string, { meta: string[]; samples: string[] }>();
  const order: string[] = [];
  const family = (name: string): { meta: string[]; samples: string[] } => {
    let entry = families.get(name);
    if (entry === undefined) {
      entry = { meta: [], samples: [] };
      families.set(name, entry);
      order.push(name);
    }
    return entry;
  };
  for (const part of parts) {
    const label = `${labelName}="${labelValue(part.name)}"`;
    let current = "";
    const metaSeen = new Set<string>();
    for (const raw of part.text.split("\n")) {
      const line = raw.trim();
      if (line === "") continue;
      const meta = /^#\s+(HELP|TYPE)\s+([a-zA-Z_:][a-zA-Z0-9_:]*)/.exec(line);
      if (meta !== null) {
        current = meta[2] as string;
        const entry = family(current);
        const kind = meta[1] as string;
        if (!metaSeen.has(`${kind} ${current}`) && !entry.meta.some((existing) => existing.startsWith(`# ${kind} `))) entry.meta.push(line);
        metaSeen.add(`${kind} ${current}`);
        continue;
      }
      if (line.startsWith("#")) continue;
      const sample = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(.*)$/.exec(line);
      if (sample === null) continue;
      const [, name, labels, value] = sample as unknown as [string, string, string | undefined, string];
      // A histogram's `_bucket`, `_sum` and `_count` samples belong to the family declared above them.
      const owner = current !== "" && name.startsWith(current) ? current : name;
      const inner = labels === undefined ? "" : labels.slice(1, -1);
      const withSensor = hasLabel.test(inner) ? inner : inner === "" ? label : `${label},${inner}`;
      family(owner).samples.push(`${name}{${withSensor}} ${value}`);
    }
  }
  const out: string[] = [];
  for (const name of order) {
    const entry = families.get(name) as { meta: string[]; samples: string[] };
    out.push(...entry.meta, ...entry.samples);
  }
  return out.length === 0 ? "" : `${out.join("\n")}\n`;
}

/** Compares dotted versions numerically, so 0.10.0 is newer than 0.9.3. Anything unparseable sorts as zero. */
function compareVersions(a: string, b: string): number {
  const parse = (value: string): number[] => value.split(/[.+-]/).slice(0, 3).map((part) => Number.parseInt(part, 10) || 0);
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i += 1) {
    const diff = (x[i] ?? 0) - (y[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Configuration drift and version skew across a fleet.
 *
 * Sensors are grouped by site and by each tag; a group whose members report more than one
 * config hash has drifted. Grouping is what makes the comparison meaningful: two sites are
 * expected to differ, two sensors in one site are not. Within a drifted group the hash most of
 * it runs is taken as the intended one, and the sensors running anything else are the ones
 * flagged; on a tie every member is flagged, because there is no majority to call correct.
 * Sensors that did not report a summary are left out — a sensor that is down is a status, not
 * a drift.
 *
 * @experimental
 */
export function detectDrift(members: ReadonlyArray<{ name: string; sensor?: SensorSummary | undefined }>): {
  drift: DriftFinding[];
  flagged: Map<string, string[]>;
  versions: Array<{ version: string; sensors: string[] }>;
  behind: Set<string>;
} {
  const groups = new Map<string, Array<{ name: string; hash: string }>>();
  const add = (group: string, name: string, hash: string): void => {
    const list = groups.get(group) ?? [];
    list.push({ name, hash });
    groups.set(group, list);
  };
  const byVersion = new Map<string, string[]>();
  for (const member of members) {
    const sensor = member.sensor;
    if (sensor === undefined) continue;
    if (sensor.site !== undefined) add(`site ${sensor.site}`, member.name, sensor.configHash);
    for (const tag of sensor.tags) add(`tag ${tag}`, member.name, sensor.configHash);
    byVersion.set(sensor.version, [...(byVersion.get(sensor.version) ?? []), member.name]);
  }
  const drift: DriftFinding[] = [];
  const flagged = new Map<string, string[]>();
  for (const [group, list] of [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const byHash = new Map<string, string[]>();
    for (const { name, hash } of list) byHash.set(hash, [...(byHash.get(hash) ?? []), name]);
    if (byHash.size < 2) continue;
    const hashes = [...byHash.entries()].map(([hash, sensors]) => ({ hash, sensors: sensors.sort() })).sort((a, b) => b.sensors.length - a.sensors.length || a.hash.localeCompare(b.hash));
    drift.push({ group, hashes });
    const tie = hashes.length > 1 && hashes[0]?.sensors.length === hashes[1]?.sensors.length;
    for (const [index, entry] of hashes.entries()) {
      if (index === 0 && !tie) continue;
      for (const name of entry.sensors) flagged.set(name, [...(flagged.get(name) ?? []), group]);
    }
  }
  const versions = [...byVersion.entries()].map(([version, sensors]) => ({ version, sensors: sensors.sort() })).sort((a, b) => compareVersions(b.version, a.version));
  const newest = versions[0]?.version;
  const behind = new Set<string>();
  if (newest !== undefined) for (const entry of versions.slice(1)) for (const name of entry.sensors) behind.add(name);
  return { drift, flagged, versions, behind };
}

/**
 * Several sources as one `DashboardSource`. See the module comment for how each read is merged
 * and what happens when a source is down.
 *
 * The result has no `evaluate`, `applyPolicy` or `notices`: those belong to one engine, and
 * there is no single engine behind a fleet to ask. It adds `fleet()`, the per-sensor status the
 * Fleet screen draws.
 *
 * @experimental
 */
export function mergedSource(options: MergedSourceOptions): DashboardSource & { fleet(): Promise<FleetReport> } {
  if (options.sources.length === 0) throw new Error("a merged source needs at least one source");
  const names = new Set<string>();
  for (const member of options.sources) {
    if (names.has(member.name)) throw new Error(`two sources are named "${member.name}"; every source needs its own name`);
    names.add(member.name);
  }
  const members = [...options.sources];
  const timeoutMs = options.timeoutMs ?? 5000;
  const concurrency = Math.max(1, options.maxConcurrency ?? 4);
  const now = options.now ?? Date.now;
  const health = new Map<string, Health>(members.map((member) => [member.name, { lastOk: false }]));
  const viewer = options.viewerTenants === undefined ? undefined : new Set(options.viewerTenants);
  /** The last check on a row: a viewer bound to tenants sees only rows stamped with one of them. */
  const visible = (row: Incident): boolean => inTenantScope(row, viewer);

  function note(name: string, error?: unknown): void {
    const entry = health.get(name) as Health;
    if (error === undefined) {
      entry.lastSuccess = now();
      entry.lastOk = true;
    } else {
      entry.lastFailure = now();
      entry.lastError = message(error);
      entry.lastOk = false;
      options.onError?.(new Error(`source "${name}": ${entry.lastError}`));
    }
  }

  /** Asks every source, a few at a time, each against the deadline. Throws only when none answered. */
  async function fanOut<T>(what: string, read: (member: MergedSourceMember) => Promise<T>): Promise<Array<{ member: MergedSourceMember; value: T }>> {
    const settled = await settleLimited(members, concurrency, (member) => withDeadline(read(member), timeoutMs, `source "${member.name}"`));
    const answered: Array<{ member: MergedSourceMember; value: T }> = [];
    const failures: string[] = [];
    settled.forEach((result, index) => {
      const member = members[index] as MergedSourceMember;
      if (result.status === "fulfilled") {
        note(member.name);
        answered.push({ member, value: result.value });
      } else {
        note(member.name, result.reason);
        failures.push(`${member.name}: ${message(result.reason)}`);
      }
    });
    if (answered.length === 0) throw new Error(`no source answered ${what} (${failures.join("; ")})`);
    return answered;
  }

  function status(name: string): SensorHealth {
    const entry = health.get(name) as Health;
    if (entry.lastOk) return "up";
    if (entry.lastSuccess !== undefined && now() - entry.lastSuccess < DOWN_AFTER_MS) return "degraded";
    return "down";
  }

  return {
    description: `${members.length} sources: ${members.map((member) => member.name).join(", ")}`,

    async listIncidents(query) {
      const wantedSensor = query.get("sensor") ?? undefined;
      const limitParam = Number(query.get("limit") ?? 100);
      const limit = Number.isFinite(limitParam) && limitParam > 0 ? Math.min(Math.floor(limitParam), MAX_MERGED_ROWS) : 100;
      const answered = await fanOut("the incident list", (member) => {
        // A source configured under the name asked for holds only that sensor's rows, whatever its
        // own stamp says, so it is asked without the filter; the rest filter by their stamps.
        if (wantedSensor !== undefined && member.name === wantedSensor) {
          const own = new URLSearchParams(query);
          own.delete("sensor");
          return member.source.listIncidents(own);
        }
        return member.source.listIncidents(query);
      });
      const rows: Incident[] = [];
      for (const { member, value } of answered) {
        for (const incident of value) {
          const row = tagged(incident, member);
          if (!visible(row)) continue;
          if (wantedSensor !== undefined && member.name !== wantedSensor && row.sensor?.id !== wantedSensor) continue;
          rows.push(row);
        }
      }
      return rows.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)).slice(0, limit);
    },

    async getIncident(id) {
      const answered = await fanOut("the incident lookup", (member) => member.source.getIncident(id));
      for (const { member, value } of answered) {
        if (value === undefined) continue;
        const row = tagged(value, member);
        if (visible(row)) return row;
      }
      return undefined;
    },

    async stats() {
      return mergeStats((await fanOut("the stats", (member) => member.source.stats())).map((entry) => entry.value));
    },

    async sessions(ip) {
      return mergeSessions((await fanOut("the sessions", (member) => member.source.sessions(ip))).map((entry) => entry.value));
    },

    async actors(fingerprint) {
      return mergeActors((await fanOut("the actors", (member) => member.source.actors(fingerprint))).map((entry) => entry.value));
    },

    async ioc(minScore) {
      return mergeIoc((await fanOut("the indicators", (member) => member.source.ioc(minScore))).map((entry) => entry.value));
    },

    async metrics() {
      return mergeExpositions((await fanOut("the metrics", (member) => member.source.metrics())).map((entry) => ({ name: entry.member.name, text: entry.value })));
    },

    subscribe(listener) {
      const stops = members.map((member) =>
        member.source.subscribe((incident) => {
          const row = tagged(incident, member);
          if (visible(row)) listener(row);
        }),
      );
      return () => {
        for (const stop of stops) stop();
      };
    },

    async fleet() {
      const settled = await settleLimited(members, concurrency, (member) =>
        withDeadline(member.source.sensor ? member.source.sensor() : Promise.resolve(undefined), timeoutMs, `source "${member.name}"`),
      );
      const rows: Array<{ member: MergedSourceMember; sensor?: SensorSummary }> = settled.map((result, index) => {
        const member = members[index] as MergedSourceMember;
        if (result.status === "fulfilled") {
          note(member.name);
          return result.value === undefined ? { member } : { member, sensor: result.value };
        }
        note(member.name, result.reason);
        return { member };
      });
      const { drift, flagged, versions, behind } = detectDrift(rows.map((row) => ({ name: row.member.name, sensor: row.sensor })));
      return {
        generatedAt: new Date(now()).toISOString(),
        members: rows.map(({ member, sensor }) => {
          const entry = health.get(member.name) as Health;
          const row: FleetMember = { name: member.name, status: status(member.name), drift: flagged.get(member.name) ?? [], versionSkew: behind.has(member.name) };
          if (member.endpoint !== undefined) row.endpoint = member.endpoint;
          if (entry.lastSuccess !== undefined) row.lastSuccessAt = new Date(entry.lastSuccess).toISOString();
          if (entry.lastFailure !== undefined) row.lastFailureAt = new Date(entry.lastFailure).toISOString();
          if (entry.lastError !== undefined) row.lastError = entry.lastError;
          if (sensor !== undefined) row.sensor = sensor;
          return row;
        }),
        drift,
        versions,
      };
    },

    forTenants(tenants) {
      const wanted = new Set(viewer === undefined ? tenants : tenants.filter((tenant) => viewer.has(tenant)));
      const scoped: MergedSourceMember[] = [];
      for (const member of members) {
        if (member.tenants !== undefined && member.tenants.length > 0) {
          const shared = member.tenants.filter((tenant) => wanted.has(tenant));
          // None of the viewer's tenants is here: not asked, not on their Fleet screen.
          if (shared.length === 0) continue;
          // Everything here is the viewer's, by the operator's word: read as it is, so a sensor
          // that predates tenants can still serve the one customer it belongs to.
          if (shared.length === member.tenants.length) {
            scoped.push({ ...member, source: borrowed(member.source) });
            continue;
          }
          if (member.source.forTenants !== undefined) scoped.push({ ...member, tenants: shared, source: member.source.forTenants(shared) });
          continue;
        }
        // Nothing said: only a source that can narrow itself is read, and only narrowed.
        if (member.source.forTenants !== undefined) scoped.push({ ...member, source: member.source.forTenants([...wanted]) });
      }
      if (scoped.length === 0 || wanted.size === 0) return emptySource(`0 sources for ${[...wanted].join(", ") || "no tenant"}`);
      const narrowed: MergedSourceOptions = { ...options, sources: scoped, viewerTenants: [...wanted] };
      return mergedSource(narrowed);
    },

    async close() {
      await Promise.all(members.map((member) => member.source.close?.().catch((error: unknown) => options.onError?.(error))));
    },
  };
}
