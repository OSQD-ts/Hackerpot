import { createHash } from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { HoneypotHit } from "../types.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, type SinkStats } from "./batch.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * What PagerDuty, Opsgenie, ServiceNow and Jira share: turning a stream of incidents into a
 * handful of alerts and tickets a person can act on.
 *
 * A SIEM sink forwards every incident and lets the SIEM decide; a pager cannot. One scanner
 * produces hundreds of incidents a minute, and an on-call rotation that is paged for each of
 * them mutes the integration by the second night. So these sinks do not forward incidents,
 * they keep **groups**: incidents that share a dedup key (the source and the detector family by
 * default) are one alert, opened once and updated a bounded number of times, and a group that
 * goes quiet for `resolveAfterMs` is resolved. The dedup key is stable across restarts, so the
 * service on the other end deduplicates too: PagerDuty's `dedup_key`, Opsgenie's `alias`,
 * ServiceNow's `correlation_id`, and a Jira label.
 *
 * The bounds, and the order of sacrifice:
 *
 * 1. **Repeats inside an open group are folded**, not sent: at most `maxUpdates` follow-ups per
 *    group per `updateWindowMs`, and each says how many were folded since the last one.
 * 2. **New alerts past `maxPerHour` are suppressed**, and once the hour rolls a single follow-up
 *    says how many were. A storm of distinct sources is exactly when a pager must not ring three
 *    hundred times, and exactly when somebody needs to be told it happened.
 * 3. **Groups are capped at `maxGroups`**; the one seen least recently is forgotten first (and
 *    never resolved, because a resolve storm is a storm too). An address attacking now is never
 *    the one evicted.
 * 4. **Requests ride a {@link BatchQueue} of single jobs**: at most `maxQueued` waiting, new jobs
 *    dropped first, a failing job retried with backoff and then dropped, every loss counted.
 *
 * Nothing here is on the request path. `notify` is synchronous, never throws, and only queues.
 *
 * What a group is keyed on is computed from the copy that leaves the process, after redaction,
 * masking and pseudonymisation, so the key can never say more about a source than the alert
 * itself does.
 */

/**
 * How incidents are folded into one alert.
 * @experimental
 */
export type PagingGroupBy = "source" | "source_detector" | "actor" | "detector";

/**
 * The three levels every service's severity or priority is mapped from.
 * @experimental
 */
export type PagingLevel = "proof" | "high" | "low";

/** @experimental */
export interface PagingSinkOptions extends OutgoingOptions {
  /** Only incidents carrying proof (`certain`) open alerts. Default true: a pager is for proof. */
  proofOnly?: boolean;
  /** Total score at which an unproven incident counts as `high` rather than `low`. Default 40. */
  highScore?: number;
  /** What one alert covers. Default `source_detector`. */
  groupBy?: PagingGroupBy;
  /** New alerts and updates per hour, across every group; past it one summary follows. 0 = no cap. Default 20. */
  maxPerHour?: number;
  /** Follow-ups on one open group per `updateWindowMs`. 0 sends none. Default 3. */
  maxUpdates?: number;
  /** The window `maxUpdates` counts over, ms. Default one hour. */
  updateWindowMs?: number;
  /** Resolve a group after this long without an incident, ms. 0 never resolves. Default 0. */
  resolveAfterMs?: number;
  /** Forget a group after this long without an incident, ms. Default 24 hours. */
  groupTtlMs?: number;
  /** Most groups remembered. Default 1000. */
  maxGroups?: number;
  /** The dashboard's public URL; each alert links to the incident there. */
  dashboardUrl?: string;
  /** Per-request deadline, ms. Default 10000. */
  timeoutMs?: number;
  /** Attempts per request before it is dropped. Default 3. */
  maxRetries?: number;
  /** First retry delay, ms, doubled per failure. Default 1000. */
  backoffMs?: number;
  /** Requests waiting at most; past it new ones are dropped and counted. Default 100. */
  maxQueued?: number;
  /** Where losses, recoveries and refusals are reported. Never throws into the caller. */
  onError?: (error: Error) => void;
}

/**
 * What a paging sink has done so far, on top of the queue's counters.
 * @experimental
 */
export interface PagingSinkStats extends SinkStats {
  /** Incidents that would have opened or updated an alert but were over `maxPerHour`. */
  suppressed: number;
  /** Incidents folded into an open group without a request of their own. */
  folded: number;
  /** Groups opened. */
  opened: number;
  /** Groups resolved after `resolveAfterMs` of silence. */
  resolved: number;
}

/**
 * One alert's identity as every service sees it.
 * @experimental
 */
export interface PagingGroupRef {
  /** Stable across restarts: `hackerpot-` and 24 hex characters. Safe as a Jira label. */
  key: string;
  /** The remote record once known: a ServiceNow `sys_id`, a Jira issue key. */
  remoteId?: string | undefined;
}

/**
 * What an alert says. Every string is raw; each service escapes for its own format.
 * @experimental
 */
export interface PagingContent {
  /** A short title: what fired, from where. Plain text, already clipped. */
  title: string;
  /** The source address, its network, or its pseudonym, whichever left the process. */
  source: string;
  /** Detector ids that fired, strongest first. */
  detectors: string[];
  /** Each detection's own one-line summary, clipped. Attacker-influenced: they quote the request. */
  summaries: string[];
  /** This request's points. */
  score: number;
  /** The source's running score after it. */
  totalScore: number;
  proven: boolean;
  level: PagingLevel;
  method: string;
  /** The request path, clipped. Attacker-written. */
  path: string;
  respondedWith: string;
  incidentId: string;
  timestamp: string;
  sensor?: string | undefined;
  site?: string | undefined;
  /** The incident on the dashboard, when a public URL is configured. */
  link?: string | undefined;
  /** Incidents this group has seen, this one included. */
  count: number;
  /** Incidents folded into the group since its last request. */
  folded: number;
}

/**
 * What a resolve says.
 * @experimental
 */
export interface PagingResolution {
  /** Incidents the group saw. */
  count: number;
  /** How long it was quiet before being resolved, ms. */
  quietMs: number;
  /** The last incident's content. */
  last: PagingContent;
}

/**
 * One service's half of a paging sink. Each method is one queued job; a rejection is a failed
 * attempt, retried with backoff and then dropped.
 * @experimental
 */
export interface PagingAdapter {
  /** Short name: `pagerduty`, `opsgenie`, `servicenow`, `jira`. */
  readonly id: string;
  /** Opens the alert, or finds the open one with this key. Resolves with the remote id, when there is one. */
  open(group: PagingGroupRef, content: PagingContent): Promise<string | undefined>;
  /** Adds to an open alert. */
  update(group: PagingGroupRef, content: PagingContent): Promise<void>;
  /** Resolves, closes, or comments, as the service and its settings allow. */
  resolve(group: PagingGroupRef, resolution: PagingResolution): Promise<void>;
  /** The one follow-up after an hour over `maxPerHour`. */
  suppressed(count: number, windowMs: number, key: string): Promise<void>;
}

const HOUR_MS = 3_600_000;
/**
 * Longest title any service is sent. Opsgenie's `message` stops at 130.
 * @experimental
 */
export const MAX_TITLE_CHARS = 120;
/**
 * Longest attacker-influenced value (a path, a summary) carried into an alert.
 * @experimental
 */
export const MAX_VALUE_CHARS = 256;
/** Most detection summaries in one alert. */
const MAX_SUMMARIES = 5;

interface GroupState extends PagingGroupRef {
  count: number;
  lastSeen: number;
  updates: number;
  updateWindowStart: number;
  folded: number;
  last: PagingContent;
}

interface PagingJob {
  run: () => Promise<void>;
}

/**
 * Whether the hub marked this incident as not worth an alert.
 *
 * Incident triage may set `alert: false` on an incident it suppresses; nothing pages for one.
 * Read structurally, so a sink built against an older hit shape keeps working.
 * @experimental
 */
export function alertSuppressed(hit: HoneypotHit): boolean {
  return (hit as { alert?: unknown }).alert === false;
}

/** @experimental */
export class PagingSink implements NotifySink {
  readonly id: string;
  private readonly adapter: PagingAdapter;
  private readonly opts: PagingSinkOptions;
  private readonly queue: BatchQueue<PagingJob>;
  private readonly groups = new Map<string, GroupState>();
  private readonly groupBy: PagingGroupBy;
  private readonly maxPerHour: number;
  private readonly maxUpdates: number;
  private readonly updateWindowMs: number;
  private readonly resolveAfterMs: number;
  private readonly groupTtlMs: number;
  private readonly maxGroups: number;
  private windowStart: number | undefined;
  private windowSent = 0;
  private windowSuppressed = 0;
  private windowTimer: NodeJS.Timeout | undefined;
  private sweeper: NodeJS.Timeout | undefined;
  private closed = false;
  private readonly counts = { suppressed: 0, folded: 0, opened: 0, resolved: 0 };

  constructor(adapter: PagingAdapter, options: PagingSinkOptions = {}) {
    this.adapter = adapter;
    this.id = adapter.id;
    this.opts = options;
    this.groupBy = options.groupBy ?? "source_detector";
    this.maxPerHour = Math.max(0, options.maxPerHour ?? 20);
    this.maxUpdates = Math.max(0, options.maxUpdates ?? 3);
    this.updateWindowMs = Math.max(1, options.updateWindowMs ?? HOUR_MS);
    this.resolveAfterMs = Math.max(0, options.resolveAfterMs ?? 0);
    this.groupTtlMs = Math.max(this.resolveAfterMs, options.groupTtlMs ?? 24 * HOUR_MS, 1000);
    this.maxGroups = Math.max(1, options.maxGroups ?? 1000);
    this.queue = new BatchQueue<PagingJob>({
      name: adapter.id,
      batchSize: 1,
      flushMs: 1,
      maxQueued: Math.max(1, options.maxQueued ?? 100),
      maxRetries: options.maxRetries ?? 3,
      backoffMs: options.backoffMs ?? 1000,
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      send: (batch) => Promise.all(batch.map((job) => job.run())).then(() => undefined),
    });
  }

  notify(event: NotifyEvent): void {
    // Incidents only: an anomaly or a hub error is not an attack, and a pager is not a log.
    if (event.incident !== undefined && (event.type === "hit" || event.type === "downgrade")) this.send(event.incident);
  }

  /** Folds one incident into its group, queuing a request when one is due. Never throws. */
  send(hit: HoneypotHit): void {
    if (this.closed) return;
    try {
      if (alertSuppressed(hit)) return;
      const proven = hit.detections.some((detection) => detection.certain === true);
      if (this.opts.proofOnly !== false && !proven) return;
      const outgoing = outgoingCopy(hit, this.opts);
      if (outgoing === undefined) return;
      const now = Date.now();
      this.rollWindow(now);
      const key = groupKey(outgoing, this.groupBy);
      const existing = this.groups.get(key);
      if (existing === undefined) {
        if (!this.spend(now)) return;
        const content = pagingContent(outgoing, { highScore: this.opts.highScore ?? 40, dashboardUrl: this.opts.dashboardUrl, count: 1, folded: 0 });
        const group: GroupState = { key, count: 1, lastSeen: now, updates: 0, updateWindowStart: now, folded: 0, last: content };
        this.remember(group);
        this.counts.opened += 1;
        this.queue.push({ run: () => this.openJob(group, content) });
        this.armSweeper();
        return;
      }
      existing.count += 1;
      existing.lastSeen = now;
      // Re-inserted so the map's order is least recently seen first, which is what eviction reads.
      this.groups.delete(key);
      this.groups.set(key, existing);
      if (now - existing.updateWindowStart >= this.updateWindowMs) {
        existing.updateWindowStart = now;
        existing.updates = 0;
      }
      const content = pagingContent(outgoing, { highScore: this.opts.highScore ?? 40, dashboardUrl: this.opts.dashboardUrl, count: existing.count, folded: existing.folded });
      existing.last = content;
      if (existing.updates >= this.maxUpdates || !this.spend(now)) {
        existing.folded += 1;
        this.counts.folded += 1;
        return;
      }
      existing.updates += 1;
      existing.folded = 0;
      this.queue.push({ run: () => this.updateJob(existing, content) });
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  stats(): PagingSinkStats {
    return { ...this.queue.snapshot(), ...this.counts };
  }

  /** Groups open now. */
  get openGroups(): number {
    return this.groups.size;
  }

  /** Stops the timers and sends what is queued, once. Open groups are left open on the far side. */
  close(): Promise<void> {
    this.closed = true;
    if (this.windowTimer) clearTimeout(this.windowTimer);
    if (this.sweeper) clearInterval(this.sweeper);
    this.windowTimer = undefined;
    this.sweeper = undefined;
    return this.queue.close();
  }

  private async openJob(group: GroupState, content: PagingContent): Promise<void> {
    const remote = await this.adapter.open(group, content);
    if (remote !== undefined) group.remoteId = remote;
  }

  private async updateJob(group: GroupState, content: PagingContent): Promise<void> {
    // An open that failed for good left no remote id; finding or opening it again is the update.
    if (group.remoteId === undefined && this.needsRemoteId()) {
      await this.openJob(group, content);
      return;
    }
    await this.adapter.update(group, content);
  }

  /** PagerDuty and Opsgenie address an alert by its key alone; the ticketing services need the record. */
  private needsRemoteId(): boolean {
    return this.adapter.id === "servicenow" || this.adapter.id === "jira";
  }

  /** Takes one request from the hour's budget, or counts a suppression and arranges the summary. */
  private spend(now: number): boolean {
    if (this.maxPerHour === 0) return true;
    if (this.windowStart === undefined) this.windowStart = now;
    if (this.windowSent < this.maxPerHour) {
      this.windowSent += 1;
      return true;
    }
    this.windowSuppressed += 1;
    this.counts.suppressed += 1;
    if (this.windowTimer === undefined) {
      this.windowTimer = setTimeout(() => {
        this.windowTimer = undefined;
        this.rollWindow(Date.now());
      }, Math.max(0, this.windowStart + HOUR_MS - now));
      this.windowTimer.unref?.();
    }
    return false;
  }

  /** Starts a new hour once the last one is over, sending the one summary of what it suppressed. */
  private rollWindow(now: number): void {
    if (this.windowStart === undefined || now - this.windowStart < HOUR_MS) return;
    const suppressed = this.windowSuppressed;
    this.windowStart = suppressed > 0 ? now : undefined;
    this.windowSent = 0;
    this.windowSuppressed = 0;
    if (suppressed > 0 && !this.closed) {
      // The summary is the new hour's first request: a storm that continues still has a budget.
      this.windowSent = 1;
      const key = `hackerpot-suppressed-${Math.floor(now / HOUR_MS)}`;
      this.queue.push({ run: () => this.adapter.suppressed(suppressed, HOUR_MS, key) });
    }
  }

  private remember(group: GroupState): void {
    while (this.groups.size >= this.maxGroups) {
      const oldest = this.groups.keys().next().value;
      if (oldest === undefined) break;
      this.groups.delete(oldest);
    }
    this.groups.set(group.key, group);
  }

  /** One interval for every group: a timer per group is a timer per attacker. */
  private armSweeper(): void {
    if (this.sweeper !== undefined || this.closed) return;
    const horizon = this.resolveAfterMs > 0 ? this.resolveAfterMs : this.groupTtlMs;
    const every = Math.min(60_000, Math.max(250, Math.floor(horizon / 4)));
    this.sweeper = setInterval(() => this.sweep(), every);
    this.sweeper.unref?.();
  }

  private sweep(): void {
    const now = Date.now();
    this.rollWindow(now);
    for (const group of [...this.groups.values()]) {
      const quiet = now - group.lastSeen;
      if (this.resolveAfterMs > 0 && quiet >= this.resolveAfterMs) {
        this.groups.delete(group.key);
        this.counts.resolved += 1;
        const resolution: PagingResolution = { count: group.count, quietMs: quiet, last: group.last };
        this.queue.push({ run: () => this.adapter.resolve(group, resolution) });
      } else if (quiet >= this.groupTtlMs) {
        this.groups.delete(group.key);
      }
    }
    if (this.groups.size === 0 && this.sweeper !== undefined) {
      clearInterval(this.sweeper);
      this.sweeper = undefined;
    }
  }
}

// ---- grouping and content -------------------------------------------------------------

/** The strongest detection: proof first, then score. Ties keep the detector's own order. */
function strongest(hit: HoneypotHit): HoneypotHit["detections"][number] | undefined {
  let best: HoneypotHit["detections"][number] | undefined;
  for (const detection of hit.detections) {
    if (best === undefined) best = detection;
    else if ((detection.certain === true) !== (best.certain === true)) {
      if (detection.certain === true) best = detection;
    } else if (detection.score > best.score) best = detection;
  }
  return best;
}

/**
 * The stable dedup key for an incident.
 *
 * Hashed so it fits every service's identifier rules (a Jira label takes no spaces, an Opsgenie
 * alias stops at 512) and so it is the same after a restart. It is computed from the outgoing
 * copy, so it reveals nothing the alert does not.
 * @experimental
 */
export function groupKey(hit: HoneypotHit, groupBy: PagingGroupBy): string {
  const top = strongest(hit);
  const family = top === undefined ? "none" : (top.family ?? top.detector);
  let material: string;
  if (groupBy === "source") material = `source:${hit.ip}`;
  else if (groupBy === "detector") material = `family:${family}`;
  else if (groupBy === "actor") material = `actor:${hit.actor?.name ?? hit.fingerprint ?? hit.ip}`;
  else material = `source:${hit.ip}|family:${family}`;
  return `hackerpot-${createHash("sha256").update(material).digest("hex").slice(0, 24)}`;
}

/**
 * The severity level every service maps from.
 * @experimental
 */
export function pagingLevel(hit: HoneypotHit, highScore: number): PagingLevel {
  if (hit.detections.some((detection) => detection.certain === true)) return "proof";
  return hit.totalScore >= highScore ? "high" : "low";
}

/**
 * The alert's content, from the copy that leaves the process.
 * @experimental
 */
export function pagingContent(hit: HoneypotHit, options: { highScore: number; dashboardUrl?: string | undefined; count: number; folded: number }): PagingContent {
  const ordered = [...hit.detections].sort((a, b) => Number(b.certain === true) - Number(a.certain === true) || b.score - a.score);
  const detectors = [...new Set(ordered.map((detection) => detection.detector))];
  const proven = ordered.some((detection) => detection.certain === true);
  const what = detectors.slice(0, 3).join(", ") || "incident";
  const where = hit.sensor?.id ? ` on ${hit.sensor.id}` : "";
  const content: PagingContent = {
    title: plainText(`HackerPot: ${proven ? "proof, " : ""}${what} from ${hit.ip}${where}`, MAX_TITLE_CHARS),
    source: hit.ip,
    detectors,
    summaries: ordered.slice(0, MAX_SUMMARIES).map((detection) => plainText(`${detection.detector}: ${detection.summary}`, MAX_VALUE_CHARS)),
    score: hit.score,
    totalScore: hit.totalScore,
    proven,
    level: pagingLevel(hit, options.highScore),
    method: plainText(hit.method, 16),
    path: plainText(hit.path, MAX_VALUE_CHARS),
    respondedWith: hit.respondedWith,
    incidentId: hit.id,
    timestamp: hit.timestamp,
    count: options.count,
    folded: options.folded,
  };
  if (hit.sensor?.id) content.sensor = hit.sensor.id;
  if (hit.sensor?.site) content.site = hit.sensor.site;
  const link = dashboardLink(options.dashboardUrl, hit.id);
  if (link !== undefined) content.link = link;
  return content;
}

/**
 * The incident on the dashboard. The Incidents screen is the `#incidents` tab; the id rides
 * after it so the link names the incident it was raised for.
 * @experimental
 */
export function dashboardLink(publicUrl: string | undefined, incidentId: string): string | undefined {
  if (publicUrl === undefined || publicUrl === "") return undefined;
  return `${publicUrl.replace(/\/+$/, "")}/#incidents?id=${encodeURIComponent(incidentId)}`;
}

/**
 * The lines every text body is built from, in order. Each value raw: the caller escapes.
 * @experimental
 */
export function contentLines(content: PagingContent): Array<[label: string, value: string]> {
  const lines: Array<[string, string]> = [
    ["Source", content.source],
    ["Detectors", content.detectors.join(", ")],
    ["Score", `${content.score} (running total ${content.totalScore})`],
    ["Proof", content.proven ? "yes" : "no"],
    ["Request", `${content.method} ${content.path}`],
    ["Response", content.respondedWith],
    ["Incident", `${content.incidentId} at ${content.timestamp}`],
  ];
  if (content.sensor !== undefined) lines.push(["Sensor", content.site !== undefined ? `${content.sensor} (site ${content.site})` : content.sensor]);
  if (content.count > 1) lines.push(["Incidents in this alert", String(content.count)]);
  if (content.folded > 0) lines.push(["Folded since the last update", String(content.folded)]);
  for (const summary of content.summaries) lines.push(["Finding", summary]);
  if (content.link !== undefined) lines.push(["Dashboard", content.link]);
  return lines;
}

/**
 * A sentence for a resolve.
 * @experimental
 */
export function resolutionText(resolution: PagingResolution): string {
  return `No incident from this group for ${Math.round(resolution.quietMs / 1000)}s; ${resolution.count} incident(s) in all. Resolved by HackerPot.`;
}

/**
 * A sentence for the rate-cap summary.
 * @experimental
 */
export function suppressedText(count: number, windowMs: number): string {
  return `HackerPot: ${count} more alert(s) suppressed in the last ${Math.round(windowMs / 60_000)} minutes by max_per_hour. Check the dashboard for the incidents behind them.`;
}

// ---- escaping ---------------------------------------------------------------------------

/** C0 and C1 controls, DEL, and the bidirectional overrides that reorder what a reader sees. */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]+/g;

/**
 * One line of plain text: controls and bidi overrides out, clipped with an ellipsis.
 * @experimental
 */
export function plainText(value: string, max: number): string {
  const flat = String(value ?? "").replace(UNSAFE, " ").replace(/\s{2,}/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, Math.max(0, max - 1))}…` : flat;
}

/**
 * Plain text for a ServiceNow field. Journal fields render `[code]…[/code]` as HTML when the
 * instance allows it, which turns a quoted path into markup; the tag is broken so it never is.
 * @experimental
 */
export function serviceNowText(value: string, max = MAX_VALUE_CHARS): string {
  return plainText(value, max).replace(/\[(\/?)code\]/gi, "($1code)");
}

/**
 * Jira wiki markup (Data Center), escaped. Every character the renderer gives meaning to gets a
 * backslash, so `[~admin]` is not a mention, `{html}` is not a macro, `|` does not start a table
 * cell and `!x.png!` is not an image; `://` is broken so a quoted URL is not turned into a link.
 * @experimental
 */
export function jiraWikiText(value: string, max = MAX_VALUE_CHARS): string {
  return plainText(value, max)
    .replace(/[\\*_\-+^~?{}[\]|!#@]/g, (ch) => `\\${ch}`)
    .replace(/:\/\//g, ":\\/\\/");
}

/**
 * An Atlassian Document Format document: one paragraph per line, text nodes only. Safe by construction.
 * @experimental
 */
export function adfDocument(paragraphs: readonly string[]): Record<string, unknown> {
  const content = paragraphs
    .map((text) => plainText(text, 2 * MAX_VALUE_CHARS))
    .filter((text) => text !== "")
    .map((text) => ({ type: "paragraph", content: [{ type: "text", text }] }));
  return { type: "doc", version: 1, content: content.length > 0 ? content : [{ type: "paragraph", content: [{ type: "text", text: "HackerPot" }] }] };
}

// ---- HTTP -------------------------------------------------------------------------------

/** @experimental */
export interface PagingRequestOptions {
  method: "GET" | "POST" | "PUT" | "PATCH";
  headers?: Record<string, string>;
  /** A JSON value is serialised and sent as `application/json`; a string is sent as it is. */
  body?: unknown;
  /** Request deadline, ms, connect to last byte. */
  timeoutMs: number;
  /** PEM CA bundle, for a private ServiceNow or Jira Data Center. */
  ca?: string | Buffer | undefined;
}

/** Longest response read back: a hostile or broken server cannot fill memory. */
const MAX_RESPONSE_BYTES = 256 * 1024;

/**
 * One HTTP exchange with a deadline, on `node:http`/`node:https` for the same reason as
 * `postBody`: the global `fetch` takes no private CA without undici as a dependency. Resolves
 * with any status; the caller decides which ones are failures.
 * @experimental
 */
export function pagingRequest(url: string, options: PagingRequestOptions): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      reject(new Error("not a URL"));
      return;
    }
    const secure = target.protocol === "https:";
    const headers: Record<string, string> = { accept: "application/json", ...options.headers };
    let payload: Buffer | undefined;
    if (options.body !== undefined) {
      payload = Buffer.from(typeof options.body === "string" ? options.body : JSON.stringify(options.body), "utf8");
      if (headers["content-type"] === undefined) headers["content-type"] = "application/json";
      headers["content-length"] = String(payload.length);
    }
    const request = (secure ? https : http).request(
      target,
      { method: options.method, headers, ...(secure && options.ca !== undefined ? { ca: options.ca } : {}) },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          if (size >= MAX_RESPONSE_BYTES) return;
          size += chunk.length;
          chunks.push(chunk);
        });
        response.on("end", () => {
          clearTimeout(timer);
          resolve({ status: response.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8").slice(0, MAX_RESPONSE_BYTES) });
        });
        response.on("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
      },
    );
    const timer = setTimeout(() => request.destroy(new Error(`no answer within ${options.timeoutMs}ms`)), options.timeoutMs);
    timer.unref?.();
    request.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    request.end(payload);
  });
}

/**
 * Throws a failure naming the service and the status, never the response body (it may echo credentials).
 * @experimental
 */
export function expectOk(service: string, what: string, response: { status: number }): void {
  if (response.status >= 200 && response.status < 300) return;
  const hint =
    response.status === 401 || response.status === 403
      ? "; check the credentials and their permissions"
      : response.status === 429
        ? "; rate limited by the service"
        : response.status === 404
          ? "; check the URL, project or record"
          : "";
  throw new Error(`${service}: ${what} answered ${response.status}${hint}`);
}

/**
 * Parses a JSON response, or undefined.
 * @experimental
 */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Removes userinfo and query from a URL for a log line.
 * @experimental
 */
export function displayUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname === "/" ? "" : parsed.pathname}`;
  } catch {
    return "<invalid url>";
  }
}
