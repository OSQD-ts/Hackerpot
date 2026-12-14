import type { HoneypotHit } from "../types.js";
import type { OperatorLogEntry } from "../oplog.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, type SinkStats } from "./batch.js";
import { cloudFetch, type GoogleServiceAccount, GoogleServiceAccountTokenSource, type TokenSource } from "./cloud-auth.js";
import { expectOk } from "./paging.js";
import { type SiemRecordFormat, siemRecord } from "./siem.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * Google Security Operations (Chronicle) through its ingestion API.
 *
 * Two shapes, chosen by `mode`:
 *
 * - `udm` (the default): each incident is mapped to a UDM event here and sent to
 *   `/v2/udmevents:batchCreate`, so it is searchable and the YARA-L rules in
 *   `integrations/chronicle/` match it without a parser.
 * - `unstructured`: each incident's record (json, ecs or ocsf) is sent as a log line to
 *   `/v2/unstructuredlogentries:batchCreate` under the operator's log type, for a deployment that
 *   keeps its own parser.
 *
 * Authorised by an OAuth token a service account gets by signing a JWT with its key; the key
 * never leaves the process. The regional endpoint decides where the data lands, and the
 * residency check reads the region from it.
 *
 * Bounded through {@link BatchQueue} like the other network sinks; the API takes at most 1 MB a
 * call, so a batch is cut by size as well as by count.
 */

/** @experimental */
export type ChronicleMode = "udm" | "unstructured";

/**
 * The regions the ingestion API is served from, by the prefix of its host name.
 * @experimental
 */
export const CHRONICLE_REGIONS = ["us", "europe", "europe-west2", "europe-west3", "europe-west6", "europe-west9", "europe-west12", "asia-southeast1", "asia-south1", "asia-northeast1", "australia-southeast1", "me-central2", "me-west1", "northamerica-northeast2"] as const;

/**
 * The ingestion endpoint of a region: `us` is the unprefixed host.
 * @experimental
 */
export function chronicleEndpoint(region: string): string {
  return region === "us" ? "https://malachiteingestion-pa.googleapis.com" : `https://${region}-malachiteingestion-pa.googleapis.com`;
}

/** @experimental */
export interface ChronicleSinkOptions extends OutgoingOptions {
  /** The Chronicle customer id (a UUID). */
  customerId: string;
  /** A region from {@link CHRONICLE_REGIONS}. Default `us`. Ignored when `endpoint` is set. */
  region?: string;
  /** Overrides the regional endpoint: a private gateway, or a fake in a test. */
  endpoint?: string;
  /** The service account. */
  account?: GoogleServiceAccount;
  /** A token source to use instead of the service account: for tests, or workload identity the caller holds. */
  tokens?: TokenSource;
  /** Default `udm`. */
  mode?: ChronicleMode;
  /** For `unstructured`: the log type the entries carry. */
  logType?: string;
  /** For `unstructured`: what each line holds. Default "json". */
  format?: SiemRecordFormat;
  /** Sent as `namespace` on every entry/event when set. */
  namespace?: string;
  /** Events per request. Default 200. */
  batchSize?: number;
  /** Longest an event waits, ms. Default 5000. */
  flushMs?: number;
  maxQueued?: number;
  timeoutMs?: number;
  includeBody?: boolean;
  onError?: (error: Error) => void;
}

const MAX_REQUEST_BYTES = 1_000_000;
const PROTOCOLS: Record<string, string> = { SSH: "SSH", FTP: "FTP", SMTP: "SMTP", TELNET: "TELNET" };
const AUTH_DETECTORS = /-auth-bruteforce$/;

/**
 * One incident as a UDM event: the fields the shipped YARA-L rules read, and `additional`
 * for what UDM has no home for.
 * @experimental
 */
export function chronicleUdmEvent(hit: HoneypotHit): Record<string, unknown> {
  const protocol = PROTOCOLS[hit.method.toUpperCase()];
  const proof = hit.detections.some((detection) => detection.certain === true);
  const severity = proof ? "HIGH" : hit.totalScore >= 40 ? "MEDIUM" : "LOW";
  const eventType = protocol === undefined ? "NETWORK_HTTP" : hit.detections.some((detection) => AUTH_DETECTORS.test(detection.detector)) ? "USER_LOGIN" : "NETWORK_CONNECTION";
  const additional: Record<string, string> = { proof: String(proof), total_score: String(hit.totalScore) };
  if (hit.honeytoken !== undefined) {
    additional["honeytoken_id"] = hit.honeytoken.id;
    additional["honeytoken_kind"] = hit.honeytoken.kind;
  }
  if (hit.fingerprint !== undefined) additional["fingerprint"] = hit.fingerprint;
  if (hit.sensor?.tenant !== undefined) additional["tenant"] = hit.sensor.tenant;
  if (hit.sensor?.site !== undefined) additional["site"] = hit.sensor.site;
  const event: Record<string, unknown> = {
    metadata: { event_timestamp: hit.timestamp, event_type: eventType, product_name: "HackerPot", vendor_name: "OSQD", product_event_type: "hit", product_log_id: hit.id },
    principal: { ip: [hit.ip] },
    target: { ...(hit.sensor?.id !== undefined ? { hostname: hit.sensor.id } : {}), url: hit.path.slice(0, 2048) },
    network: { application_protocol: protocol ?? "HTTP", ...(protocol === undefined ? { http: { method: hit.method } } : {}) },
    security_result: (hit.detections.length > 0 ? hit.detections : [undefined]).map((detection) => ({
      ...(detection !== undefined ? { rule_name: detection.detector, summary: detection.summary.slice(0, 512) } : {}),
      severity,
      risk_score: hit.totalScore,
    })),
    additional,
  };
  return event;
}

/**
 * One operator-log entry as a UDM `GENERIC_EVENT`; a block push entry names its target address.
 * @experimental
 */
export function chronicleOperatorEvent(entry: OperatorLogEntry): Record<string, unknown> {
  const target = entry.target ?? "";
  const address = /^[0-9a-f.:]+(?:\/\d{1,3})?$/i.test(target) && (target.includes(".") || target.includes(":")) ? target.replace(/\/\d+$/, "") : undefined;
  return {
    metadata: { event_timestamp: entry.ts, event_type: "GENERIC_EVENT", product_name: "HackerPot", vendor_name: "OSQD", product_event_type: entry.action, product_log_id: String(entry.seq) },
    principal: { user: { userid: entry.actor } },
    ...(address !== undefined ? { target: { ip: [address] } } : {}),
    additional: { oplog_target: target, outcome: String(entry.outcome), hash: entry.hash },
  };
}

/** @experimental */
export class ChronicleSink implements NotifySink {
  readonly id = "chronicle";
  private readonly opts: ChronicleSinkOptions;
  private readonly base: string;
  private readonly tokens: TokenSource;
  private readonly queue: BatchQueue<string>;
  private readonly mode: ChronicleMode;
  private readonly timeoutMs: number;

  constructor(options: ChronicleSinkOptions) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(options.customerId)) throw new Error("ChronicleSink: customer_id must be the Chronicle customer UUID");
    const region = options.region ?? "us";
    if (options.endpoint === undefined && !(CHRONICLE_REGIONS as readonly string[]).includes(region)) throw new Error(`ChronicleSink: region must be one of ${CHRONICLE_REGIONS.join(", ")}`);
    if (options.endpoint !== undefined && !/^https?:\/\//i.test(options.endpoint)) throw new Error("ChronicleSink: endpoint must be an http(s) URL");
    this.mode = options.mode ?? "udm";
    if (this.mode === "unstructured" && !/^[A-Z0-9_]{1,64}$/.test(options.logType ?? "")) throw new Error("ChronicleSink: unstructured mode needs log_type, an upper-case log type such as HACKERPOT");
    if (options.tokens === undefined && options.account === undefined) throw new Error("ChronicleSink: service-account credentials are required");
    this.opts = options;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.base = (options.endpoint ?? chronicleEndpoint(region)).replace(/\/+$/, "");
    this.tokens = options.tokens ?? new GoogleServiceAccountTokenSource({ account: options.account as GoogleServiceAccount, timeoutMs: this.timeoutMs });
    this.queue = new BatchQueue<string>({
      name: "chronicle",
      batchSize: Math.max(1, options.batchSize ?? 200),
      flushMs: Math.max(1, options.flushMs ?? 5000),
      ...(options.maxQueued !== undefined ? { maxQueued: options.maxQueued } : {}),
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      ...(options.onDelivery !== undefined ? { onDelivery: options.onDelivery } : {}),
      send: (batch) => this.post(batch),
    });
  }

  notify(event: NotifyEvent): void {
    if (event.incident !== undefined) this.send(event.incident);
  }

  /** Queues one incident. Never throws and never returns a promise. */
  send(hit: HoneypotHit): void {
    try {
      const outgoing = outgoingCopy(hit, this.opts);
      if (outgoing === undefined) return;
      if (this.mode === "udm") this.queue.push(JSON.stringify(chronicleUdmEvent(outgoing)));
      else this.queue.push(JSON.stringify(this.entry(JSON.stringify(siemRecord(this.opts.format ?? "json", outgoing, { includeBody: this.opts.includeBody === true })), outgoing.timestamp)));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /** Queues one operator-log entry (`[oplog] ship`). Never throws. @experimental */
  sendOperatorEntry(entry: OperatorLogEntry): void {
    try {
      if (this.mode === "udm") this.queue.push(JSON.stringify(chronicleOperatorEvent(entry)));
      else this.queue.push(JSON.stringify(this.entry(JSON.stringify({ kind: "oplog", ...entry }), entry.ts)));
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

  private entry(text: string, at: string): Record<string, unknown> {
    const ms = Date.parse(at);
    return { log_text: text, ...(Number.isFinite(ms) ? { ts_epoch_microseconds: String(ms * 1000) } : {}) };
  }

  /** Sends one batch, in as many requests as the 1 MB limit needs. */
  private async post(batch: string[]): Promise<void> {
    let chunk: string[] = [];
    let size = 256;
    for (const item of batch) {
      const bytes = Buffer.byteLength(item, "utf8") + 1;
      if (bytes + 256 > MAX_REQUEST_BYTES) {
        this.opts.onError?.(new Error("chronicle: an event is over the API's 1 MB limit and was dropped"));
        continue;
      }
      if (size + bytes > MAX_REQUEST_BYTES && chunk.length > 0) {
        await this.request(chunk);
        chunk = [];
        size = 256;
      }
      chunk.push(item);
      size += bytes;
    }
    if (chunk.length > 0) await this.request(chunk);
  }

  private async request(items: string[]): Promise<void> {
    const namespace = this.opts.namespace !== undefined && this.opts.namespace !== "" ? `,"namespace":${JSON.stringify(this.opts.namespace)}` : "";
    const [path, body] =
      this.mode === "udm"
        ? ["/v2/udmevents:batchCreate", `{"customer_id":${JSON.stringify(this.opts.customerId)}${namespace},"events":[${items.join(",")}]}`]
        : ["/v2/unstructuredlogentries:batchCreate", `{"customer_id":${JSON.stringify(this.opts.customerId)},"log_type":${JSON.stringify(this.opts.logType)}${namespace},"entries":[${items.join(",")}]}`];
    const token = await this.tokens.token();
    const response = await cloudFetch(`${this.base}${path}`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body }, this.timeoutMs);
    if (response.status === 401) this.tokens.invalidate();
    expectOk("chronicle", "the ingestion API", response);
  }
}
