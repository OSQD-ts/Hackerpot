import type { HoneypotHit } from "../types.js";
import type { OperatorLogEntry } from "../oplog.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, postBody, type SinkStats } from "./batch.js";
import { type SiemRecordFormat, siemRecord } from "./siem.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * Splunk's HTTP Event Collector as a sink.
 *
 * Syslog reaches Splunk too, but through a forwarder somebody has to run and a 1024-byte
 * ceiling that cuts a structured record in half. HEC takes JSON over HTTPS straight into an
 * index, with the token deciding where it lands, and batches cheaply: one request carries
 * many events, concatenated, which is what `/services/collector/event` expects.
 *
 * Bounded like every other network sink here, through {@link BatchQueue}: a full queue drops
 * new events and counts them, a failing batch is retried with backoff and then dropped, and
 * nothing waits on Splunk on the request path.
 */

export interface SplunkHecSinkOptions extends OutgoingOptions {
  /** Base URL of the collector, e.g. `https://splunk.example.com:8088`. */
  url: string;
  /** The HEC token. Sent as `Authorization: Splunk <token>`. */
  token: string;
  /** Index to write to. Empty leaves it to the token's default index. `{tenant}` is filled per incident; see `splunkIndexFor`. */
  index?: string;
  /** `source` on every event. Default "hackerpot". */
  source?: string;
  /** `sourcetype` on every event. Default "hackerpot:incident". */
  sourcetype?: string;
  /** `host` on every event. Empty leaves it to Splunk. */
  host?: string;
  /** What each event's `event` field holds. Default "json". */
  format?: SiemRecordFormat;
  /** Events per request. Default 100. */
  batchSize?: number;
  /** Longest an event waits for its batch, ms. Default 2000. */
  flushMs?: number;
  /** Ceiling on queued events. Default `batchSize * 20`. */
  maxQueued?: number;
  /** Per-request deadline, ms. Default 10000. */
  timeoutMs?: number;
  /** PEM CA bundle to trust, for a collector behind a private CA. */
  ca?: string | Buffer;
  /** Include the attacker-controlled request body. Default false. */
  includeBody?: boolean;
  /** Where losses and recoveries are reported. Never throws into the caller. */
  onError?: (error: Error) => void;
}

/** The endpoint path a HEC base URL is extended with. */
const HEC_PATH = "/services/collector/event";

export class SplunkHecSink implements NotifySink {
  readonly id = "splunk";
  private readonly opts: SplunkHecSinkOptions;
  private readonly endpoint: string;
  private readonly queue: BatchQueue<string>;
  /** Read on every send, so a rotated token takes effect on the next batch. See `setToken`. */
  private token: string;

  constructor(options: SplunkHecSinkOptions) {
    if (!/^https?:\/\//i.test(options.url)) throw new Error(`SplunkHecSink: url must be an http(s) URL, got "${options.url}"`);
    if (options.token === "") throw new Error("SplunkHecSink: a HEC token is required");
    this.opts = options;
    this.token = options.token;
    // A URL already naming the endpoint is accepted as it is, so both spellings work.
    const base = options.url.replace(/\/+$/, "");
    this.endpoint = base.endsWith(HEC_PATH) ? base : `${base}${HEC_PATH}`;
    const timeoutMs = options.timeoutMs ?? 10_000;
    this.queue = new BatchQueue<string>({
      name: "splunk",
      batchSize: Math.max(1, options.batchSize ?? 100),
      flushMs: Math.max(1, options.flushMs ?? 2000),
      ...(options.maxQueued !== undefined ? { maxQueued: options.maxQueued } : {}),
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      ...(options.onDelivery !== undefined ? { onDelivery: options.onDelivery } : {}),
      send: async (batch) => {
        const response = await postBody(this.endpoint, batch.join("\n"), {
          headers: { "content-type": "application/json", authorization: `Splunk ${this.token}` },
          timeoutMs,
          ca: options.ca,
        });
        if (response.status < 200 || response.status >= 300) throw new Error(hecRefusal(response.status, response.text));
      },
    });
  }

  /**
   * Swaps the HEC token in place, for a rotation (a SIGHUP or a secrets refresh). The queue is
   * kept: rebuilding the sink would drop the events it holds, which is why the rest of
   * `[splunk]` needs a restart and the token does not.
   */
  setToken(token: string): void {
    if (token === "") throw new Error("SplunkHecSink: a HEC token is required");
    this.token = token;
  }

  notify(event: NotifyEvent): void {
    // A collector receives incidents, as with syslog: an anomaly or a hub error is not a
    // record of an attack, and inventing one would put an event in the index no detector made.
    if (event.incident !== undefined) this.send(event.incident);
  }

  /** Queues one incident. Never throws and never returns a promise. */
  send(hit: HoneypotHit): void {
    try {
      const outgoing = outgoingCopy(hit, this.opts);
      if (outgoing === undefined) return;
      const time = Date.parse(outgoing.timestamp);
      const envelope: Record<string, unknown> = {
        ...(Number.isFinite(time) ? { time: time / 1000 } : {}),
        source: this.opts.source ?? "hackerpot",
        sourcetype: this.opts.sourcetype ?? "hackerpot:incident",
        event: siemRecord(this.opts.format ?? "json", outgoing, { includeBody: this.opts.includeBody === true }),
      };
      if (this.opts.index) {
        const index = splunkIndexFor(this.opts.index, hit.sensor?.tenant);
        if (index !== "") envelope["index"] = index;
      }
      if (this.opts.host) envelope["host"] = this.opts.host;
      this.queue.push(JSON.stringify(envelope));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /**
   * Queues one operator log entry (`[oplog] ship`), as its own sourcetype, `hackerpot:oplog`.
   * The event is the entry exactly as written, `seq`, `hash` and `prev` included, plus
   * `kind: "oplog"`, so a search can recompute each hash and check every link. A tenant index
   * pattern routes it to the token's default index: an operator action belongs to no tenant.
   * Never throws.
   *
   * @experimental
   */
  sendOperatorEntry(entry: OperatorLogEntry): void {
    try {
      const time = Date.parse(entry.ts);
      const envelope: Record<string, unknown> = {
        ...(Number.isFinite(time) ? { time: time / 1000 } : {}),
        source: this.opts.source ?? "hackerpot",
        sourcetype: "hackerpot:oplog",
        event: { kind: "oplog", ...entry },
      };
      if (this.opts.index) {
        const index = splunkIndexFor(this.opts.index, undefined);
        if (index !== "") envelope["index"] = index;
      }
      if (this.opts.host) envelope["host"] = this.opts.host;
      this.queue.push(JSON.stringify(envelope));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  stats(): SinkStats {
    return this.queue.snapshot();
  }

  close(): Promise<void> {
    return this.queue.close();
  }
}

/** What a refusal from HEC means, in the words of its own error codes. */
function hecRefusal(status: number, text: string): string {
  let code: number | undefined;
  try {
    code = (JSON.parse(text) as { code?: number }).code;
  } catch {
    // Not HEC's JSON: a proxy in front of it answered.
  }
  if (status === 401 || status === 403 || code === 2 || code === 4) return `Splunk HEC refused the token (${status}); check [splunk] token and that it is enabled`;
  if (code === 7) return "Splunk HEC refused the index: the token is not allowed to write to it";
  if (status === 503 || code === 9) return "Splunk HEC is busy (server queue full)";
  if (status === 400) return `Splunk HEC rejected the batch as malformed (code ${code ?? "?"})`;
  return `Splunk HEC answered ${status}`;
}

/**
 * The HEC index for one incident: `index` with `{tenant}` replaced by the incident's tenant,
 * so one sink can route each customer's incidents to an index of their own (`hp-{tenant}`).
 * The tenant is lowercased and anything Splunk does not allow in an index name becomes `_`.
 * An incident with no tenant gets `""`, which leaves it to the token's default index rather
 * than writing it into some tenant's.
 */
export function splunkIndexFor(index: string, tenant: string | undefined): string {
  if (!index.includes("{tenant}")) return index;
  if (tenant === undefined) return "";
  return index.split("{tenant}").join(tenant.toLowerCase().replace(/[^a-z0-9_-]/g, "_"));
}
