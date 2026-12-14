import { createHash, createHmac } from "node:crypto";
import { systemClock, type Clock } from "../internal/clock.js";
import type { PagingContent, PagingLevel } from "../notify/paging.js";
import type { CaseBreachKind, CaseSeverity } from "./cases.js";

/**
 * Telling somebody that a case missed its response-time target.
 *
 * A breach is noticed by `CaseService.check()` on its timer, recorded on the case, and then
 * handed to each configured target exactly once. Two kinds of target ship: an HTTP webhook
 * (`[cases.escalation] webhook`), signed like the incident webhooks, and a paging sink the
 * deployment already runs (`[cases.escalation] paging = ["pagerduty"]`), which opens one alert
 * per breach through that sink's own queue, retries and caps.
 *
 * Nothing here is on the request path: the timer drives it, and every target is fire-and-forget
 * from the service's point of view, with failures reported through `onError`.
 */

/**
 * What a target is told about one breach. Everything here was written by the service or an
 * analyst, none of it by an attacker, but the title is free text all the same: render it as text.
 * @experimental
 */
export interface CaseBreachNotice {
  caseId: string;
  title: string;
  severity: CaseSeverity;
  kind: CaseBreachKind;
  /** ISO-8601: when the target ran out. */
  dueAt: string;
  /** ISO-8601: when the breach was noticed. */
  at: string;
  status: string;
  owner?: string | undefined;
  group?: string | undefined;
  tags: string[];
  tenant?: string | undefined;
  incidents: number;
  /** The case on the dashboard, when `[dashboard] public_url` is set. */
  link?: string | undefined;
}

/**
 * Somewhere a breach is sent. `escalate` may return before delivery: a rejection or a throw is
 * reported, never retried by the service (the target retries on its own terms).
 * @experimental
 */
export interface CaseEscalationTarget {
  /** Short name for the case's record and the metrics: `webhook`, `pagerduty`. */
  readonly id: string;
  escalate(notice: CaseBreachNotice): void | Promise<void>;
}

/** @experimental */
export interface WebhookEscalationOptions {
  url: string;
  /** HMAC-SHA256 secret. Signs the body as `X-Hackerpot-Signature` and `<timestamp>.<body>` as `X-Hackerpot-Signature-V2`. */
  secret?: string | undefined;
  /** Per-attempt deadline. Default 10000 ms. */
  timeoutMs?: number;
  /** Attempts before giving up. Default 3. */
  maxRetries?: number;
  clock?: Clock;
}

const RETRYABLE = new Set([408, 425, 429]);

/**
 * POSTs `{"type":"case-sla-breach","breach":{…}}` to one URL.
 * @experimental
 */
export class WebhookEscalation implements CaseEscalationTarget {
  readonly id = "webhook";
  private readonly options: WebhookEscalationOptions;
  private readonly clock: Clock;

  constructor(options: WebhookEscalationOptions) {
    this.options = options;
    this.clock = options.clock ?? systemClock;
  }

  escalate(notice: CaseBreachNotice): Promise<void> {
    return this.post(JSON.stringify({ type: "case-sla-breach", breach: notice }));
  }

  private async post(body: string): Promise<void> {
    const { url, secret } = this.options;
    const attempts = Math.max(1, this.options.maxRetries ?? 3);
    const timeoutMs = Math.max(1, this.options.timeoutMs ?? 10_000);
    let failure: Error = new Error("not sent");
    for (let attempt = 1; attempt <= attempts; attempt++) {
      const headers: Record<string, string> = { "Content-Type": "application/json", "User-Agent": "hackerpot-webhook" };
      if (secret) {
        // Signed per attempt, so a retry after a backoff is not rejected as stale.
        const timestamp = String(Math.floor(this.clock.now() / 1000));
        headers["X-Hackerpot-Signature"] = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
        headers["X-Hackerpot-Timestamp"] = timestamp;
        headers["X-Hackerpot-Signature-V2"] = `sha256=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
      }
      try {
        const response = await fetch(url, { method: "POST", headers, body, signal: AbortSignal.timeout(timeoutMs) });
        await response.body?.cancel().catch(() => undefined);
        if (response.ok) return;
        failure = new Error(`case escalation webhook answered HTTP ${response.status}`);
        if (response.status >= 400 && response.status < 500 && !RETRYABLE.has(response.status)) break;
      } catch (error) {
        failure = error instanceof Error ? error : new Error(String(error));
      }
      if (attempt < attempts) await new Promise((resolve) => setTimeout(resolve, 500 * 2 ** (attempt - 1)).unref());
    }
    // The case service reports the rejection; reporting it here too would say it twice.
    throw failure;
  }
}

/**
 * The paging alert for a breach: one per case and kind, keyed so a repeat (another replica, a
 * restart before the breach was recorded) finds the same alert rather than opening a second.
 * @experimental
 */
export function breachPagingContent(notice: CaseBreachNotice): PagingContent {
  const level: PagingLevel = notice.severity === "critical" ? "proof" : notice.severity === "high" ? "high" : "low";
  const what = notice.kind === "acknowledge" ? "not acknowledged in time" : "not resolved in time";
  return {
    title: `Case ${notice.caseId} ${what}: ${notice.title}`.slice(0, 120),
    source: notice.tenant !== undefined ? `tenant ${notice.tenant}` : "case",
    detectors: [],
    summaries: [`${notice.severity} case, due ${notice.dueAt}${notice.owner !== undefined ? `, owner ${notice.owner}` : ""}${notice.group !== undefined ? `, group ${notice.group}` : ""}`],
    score: 0,
    totalScore: 0,
    proven: false,
    level,
    method: "",
    path: "",
    respondedWith: "",
    incidentId: notice.caseId,
    timestamp: notice.at,
    link: notice.link,
    count: notice.incidents,
    folded: 0,
  };
}

/** The stable paging key for one breach. */
export function breachKey(caseId: string, kind: CaseBreachKind): string {
  return `hackerpot-${createHash("sha256").update(`case:${caseId}:${kind}`).digest("hex").slice(0, 24)}`;
}

/**
 * A paging sink as an escalation target. Takes the sink lazily, by name, so the case service can
 * be built before the sinks are.
 * @experimental
 */
export function pagingEscalation(id: string, sink: () => { escalate(key: string, content: PagingContent): boolean } | undefined): CaseEscalationTarget {
  return {
    id,
    escalate(notice) {
      const target = sink();
      if (target === undefined) throw new Error(`paging sink "${id}" is not running`);
      if (!target.escalate(breachKey(notice.caseId, notice.kind), breachPagingContent(notice))) throw new Error(`paging sink "${id}" is closed`);
    },
  };
}
