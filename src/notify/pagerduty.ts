import {
  contentLines,
  expectOk,
  type PagingAdapter,
  type PagingContent,
  type PagingGroupRef,
  type PagingLevel,
  type PagingResolution,
  PagingSink,
  type PagingSinkOptions,
  pagingRequest,
  plainText,
  resolutionText,
  suppressedText,
} from "./paging.js";
import { VERSION } from "../version.js";

/**
 * PagerDuty through the Events API v2.
 *
 * One `trigger` per group, keyed by `dedup_key`, so PagerDuty folds the follow-ups into the same
 * alert even after a restart here; a `resolve` with the same key closes it when the group has
 * been quiet for `resolveAfterMs`. The routing key is an integration key, not a user token: it
 * can raise and resolve alerts on one service and nothing else.
 */

/**
 * PagerDuty's own severities.
 * @experimental
 */
export type PagerDutySeverity = "critical" | "error" | "warning" | "info";

/** @experimental */
export interface PagerDutySinkOptions extends PagingSinkOptions {
  /** The Events API v2 integration key of the service to page. */
  routingKey: string;
  /** The enqueue endpoint. Default `https://events.pagerduty.com/v2/enqueue`; EU accounts use `events.eu.pagerduty.com`. */
  url?: string;
  /** Severity per level. Default proof `critical`, high `error`, low `warning`. */
  severity?: Partial<Record<PagingLevel, PagerDutySeverity>>;
  /** `payload.component`. Default empty. */
  component?: string;
  /** `payload.group`. Default empty. */
  group?: string;
  /** PEM CA bundle, for a proxy in front of PagerDuty. */
  ca?: string | Buffer;
}

/** @experimental */
export const PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue";
const DEFAULT_SEVERITY: Record<PagingLevel, PagerDutySeverity> = { proof: "critical", high: "error", low: "warning" };
/** `payload.summary` stops at 1024 characters. */
const MAX_SUMMARY_CHARS = 1024;

/** @experimental */
export class PagerDutyAdapter implements PagingAdapter {
  readonly id = "pagerduty";
  private readonly opts: PagerDutySinkOptions;
  private readonly url: string;
  private readonly severity: Record<PagingLevel, PagerDutySeverity>;

  constructor(options: PagerDutySinkOptions) {
    if (options.routingKey === "") throw new Error("PagerDutySink: a routing key is required");
    const url = options.url ?? PAGERDUTY_EVENTS_URL;
    if (!/^https?:\/\//i.test(url)) throw new Error("PagerDutySink: url must be an http(s) URL");
    this.opts = options;
    this.url = url;
    this.severity = { ...DEFAULT_SEVERITY, ...options.severity };
  }

  async open(group: PagingGroupRef, content: PagingContent): Promise<undefined> {
    await this.post(this.trigger(group.key, content));
    return undefined;
  }

  async update(group: PagingGroupRef, content: PagingContent): Promise<void> {
    // A trigger with an open alert's key is appended to it, which is the update.
    await this.post(this.trigger(group.key, content));
  }

  async resolve(group: PagingGroupRef, resolution: PagingResolution): Promise<void> {
    await this.post({ routing_key: this.opts.routingKey, event_action: "resolve", dedup_key: group.key, payload: { summary: resolutionText(resolution), source: "hackerpot", severity: "info" } });
  }

  async suppressed(count: number, windowMs: number, key: string): Promise<void> {
    await this.post({
      routing_key: this.opts.routingKey,
      event_action: "trigger",
      dedup_key: key,
      client: "HackerPot",
      payload: { summary: suppressedText(count, windowMs), source: "hackerpot", severity: "warning", class: "rate-cap", custom_details: { suppressed: count } },
    });
  }

  /** The trigger event. Every string is plain text; JSON does the escaping. */
  trigger(key: string, content: PagingContent): Record<string, unknown> {
    const details: Record<string, string> = {};
    for (const [label, value] of contentLines(content)) {
      const name = label.toLowerCase().replace(/[^a-z0-9]+/g, "_");
      details[name] = details[name] === undefined ? value : `${details[name]}\n${value}`;
    }
    const payload: Record<string, unknown> = {
      summary: plainText(content.title, MAX_SUMMARY_CHARS),
      source: content.sensor ?? "hackerpot",
      severity: this.severity[content.level],
      timestamp: content.timestamp,
      class: content.detectors[0] ?? "incident",
      custom_details: details,
    };
    if (this.opts.component) payload["component"] = this.opts.component;
    if (this.opts.group) payload["group"] = this.opts.group;
    const event: Record<string, unknown> = { routing_key: this.opts.routingKey, event_action: "trigger", dedup_key: key, client: `HackerPot ${VERSION}`, payload };
    if (content.link !== undefined) {
      event["client_url"] = content.link;
      event["links"] = [{ href: content.link, text: "Incident on the HackerPot dashboard" }];
    }
    return event;
  }

  private async post(body: Record<string, unknown>): Promise<void> {
    const response = await pagingRequest(this.url, { method: "POST", body, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
    expectOk("pagerduty", "the Events API", response);
  }
}

/**
 * A PagerDuty sink: the shared grouping and bounds, with the Events API v2 on the far side.
 * @experimental
 */
export class PagerDutySink extends PagingSink {
  constructor(options: PagerDutySinkOptions) {
    super(new PagerDutyAdapter(options), options);
  }
}
