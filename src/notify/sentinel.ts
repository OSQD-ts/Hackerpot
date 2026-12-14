import type { HoneypotHit } from "../types.js";
import type { OperatorLogEntry } from "../oplog.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, type SinkStats } from "./batch.js";
import { cloudFetch, EntraTokenSource, type TokenSource } from "./cloud-auth.js";
import { expectOk } from "./paging.js";
import { type SiemRecordFormat, siemRecord } from "./siem.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * Microsoft Sentinel through the Azure Monitor Logs Ingestion API.
 *
 * Each batch is one `POST {endpoint}/dataCollectionRules/{dcr}/streams/{stream}` carrying a JSON
 * array of rows, authorised by an Entra ID token from the client-credentials grant. The data
 * collection rule (DCR) decides the table: the shipped template in
 * `integrations/sentinel/dcr-table.json` creates `HackerPot_CL` with one column per field
 * {@link sentinelRow} writes, so the analytics rules beside it query columns, not JSON.
 *
 * Bounded like every other network sink here, through {@link BatchQueue}: a full queue drops new
 * events and counts them, a failing batch is retried with backoff and then dropped, and nothing
 * waits on Azure on the request path. A batch is also cut by size, because the API refuses a
 * call over 1 MB: rows past the limit go in the next request of the same flush.
 */

/** @experimental */
export interface SentinelSinkOptions extends OutgoingOptions {
  /** The data collection endpoint, e.g. `https://hp-abcd.westeurope-1.ingest.monitor.azure.com`. */
  endpoint: string;
  /** The DCR's immutable id, `dcr-` and 32 hex characters. */
  dcrImmutableId: string;
  /** Default `Custom-HackerPot_CL`. */
  stream?: string;
  /** Entra ID: the directory (tenant) id and the app registration's credentials. */
  tenantId: string;
  clientId: string;
  clientSecret: string;
  /** Default `https://login.microsoftonline.com`. */
  authorityUrl?: string;
  /** Default `https://monitor.azure.com/.default`. */
  scope?: string;
  /** What the `Record` column holds. Default "json". */
  format?: SiemRecordFormat;
  /** Rows per request. Default 200. */
  batchSize?: number;
  /** Longest a row waits for its batch, ms. Default 5000. */
  flushMs?: number;
  /** Ceiling on queued rows. Default `batchSize * 20`. */
  maxQueued?: number;
  /** Per-request deadline, ms. Default 10000. */
  timeoutMs?: number;
  includeBody?: boolean;
  /** A token source to use instead of Entra ID: for tests, or a managed identity the caller holds. */
  tokens?: TokenSource;
  onError?: (error: Error) => void;
}

/** The API's own limit on one call's body. */
const MAX_REQUEST_BYTES = 1_000_000;
/** @experimental */
export const SENTINEL_API_VERSION = "2023-01-01";
/** @experimental */
export const SENTINEL_DEFAULT_STREAM = "Custom-HackerPot_CL";
const PROTOCOLS: Record<string, string> = { SSH: "ssh", FTP: "ftp", SMTP: "smtp", TELNET: "telnet" };

/**
 * One incident as a `HackerPot_CL` row. Every column is always present, empty when it does not
 * apply, so a DCR that declares them all never sees a row without one.
 * @experimental
 */
export function sentinelRow(hit: HoneypotHit, format: SiemRecordFormat, includeBody: boolean): Record<string, unknown> {
  return {
    TimeGenerated: hit.timestamp,
    Kind: "hit",
    IncidentId: hit.id,
    SrcIp: hit.ip,
    Method: hit.method,
    Path: hit.path.slice(0, 2048),
    Protocol: PROTOCOLS[hit.method.toUpperCase()] ?? "http",
    Detectors: hit.detections.map((detection) => detection.detector),
    Reasons: hit.detections.map((detection) => detection.summary.slice(0, 512)),
    Score: hit.score,
    TotalScore: hit.totalScore,
    Proof: hit.detections.some((detection) => detection.certain === true),
    Fingerprint: hit.fingerprint ?? "",
    HoneytokenId: hit.honeytoken?.id ?? "",
    HoneytokenKind: hit.honeytoken?.kind ?? "",
    Sensor: hit.sensor?.id ?? "",
    Site: hit.sensor?.site ?? "",
    Tenant: hit.sensor?.tenant ?? "",
    Action: "",
    Actor: "",
    Target: "",
    Record: siemRecord(format, hit, { includeBody }),
  };
}

/**
 * One operator-log entry as a row (`Kind = "oplog"`): block push, case and policy actions reach
 * the analytics rules this way. `Record` is the entry exactly as written, hash and link included.
 * @experimental
 */
export function sentinelOperatorRow(entry: OperatorLogEntry): Record<string, unknown> {
  return {
    TimeGenerated: entry.ts,
    Kind: "oplog",
    IncidentId: String(entry.seq),
    SrcIp: "",
    Method: "",
    Path: "",
    Protocol: "",
    Detectors: [],
    Reasons: [],
    Score: 0,
    TotalScore: 0,
    Proof: false,
    Fingerprint: "",
    HoneytokenId: "",
    HoneytokenKind: "",
    Sensor: "",
    Site: "",
    Tenant: "",
    Action: entry.action,
    Actor: entry.actor,
    Target: entry.target ?? "",
    Record: { kind: "oplog", ...entry },
  };
}

/** @experimental */
export class SentinelSink implements NotifySink {
  readonly id = "sentinel";
  private readonly opts: SentinelSinkOptions;
  private readonly url: string;
  private readonly tokens: TokenSource;
  private readonly queue: BatchQueue<string>;
  private readonly timeoutMs: number;

  constructor(options: SentinelSinkOptions) {
    if (!/^https?:\/\//i.test(options.endpoint)) throw new Error(`SentinelSink: endpoint must be an http(s) URL, got "${options.endpoint}"`);
    if (!/^dcr-[0-9a-f]{32}$/i.test(options.dcrImmutableId)) throw new Error("SentinelSink: dcr_immutable_id must be the rule's immutable id, dcr- and 32 hex characters");
    const stream = options.stream ?? SENTINEL_DEFAULT_STREAM;
    if (!/^(Custom|Microsoft)-[A-Za-z0-9_]{1,200}$/.test(stream)) throw new Error(`SentinelSink: stream must be a DCR stream name such as ${SENTINEL_DEFAULT_STREAM}`);
    this.opts = options;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.tokens =
      options.tokens ??
      new EntraTokenSource({
        tenantId: options.tenantId,
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        timeoutMs: this.timeoutMs,
        ...(options.authorityUrl !== undefined ? { authorityUrl: options.authorityUrl } : {}),
        ...(options.scope !== undefined ? { scope: options.scope } : {}),
      });
    this.url = `${options.endpoint.replace(/\/+$/, "")}/dataCollectionRules/${encodeURIComponent(options.dcrImmutableId)}/streams/${encodeURIComponent(stream)}?api-version=${SENTINEL_API_VERSION}`;
    this.queue = new BatchQueue<string>({
      name: "sentinel",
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
      this.queue.push(JSON.stringify(sentinelRow(outgoing, this.opts.format ?? "json", this.opts.includeBody === true)));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /** Queues one operator-log entry (`[oplog] ship`). Never throws. @experimental */
  sendOperatorEntry(entry: OperatorLogEntry): void {
    try {
      this.queue.push(JSON.stringify(sentinelOperatorRow(entry)));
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

  /** Sends one batch, in as many requests as the 1 MB limit needs. */
  private async post(batch: string[]): Promise<void> {
    let chunk: string[] = [];
    let size = 2;
    for (const row of batch) {
      const bytes = Buffer.byteLength(row, "utf8") + 1;
      // One row over the limit alone cannot be sent at all; it is dropped rather than failing its batch forever.
      if (bytes + 2 > MAX_REQUEST_BYTES) {
        this.opts.onError?.(new Error("sentinel: a row is over the API's 1 MB limit and was dropped"));
        continue;
      }
      if (size + bytes > MAX_REQUEST_BYTES && chunk.length > 0) {
        await this.request(chunk);
        chunk = [];
        size = 2;
      }
      chunk.push(row);
      size += bytes;
    }
    if (chunk.length > 0) await this.request(chunk);
  }

  private async request(rows: string[]): Promise<void> {
    const token = await this.tokens.token();
    const response = await cloudFetch(this.url, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: `[${rows.join(",")}]` }, this.timeoutMs);
    if (response.status === 401) this.tokens.invalidate();
    // 204 is the documented answer; any 2xx is accepted.
    expectOk("sentinel", "the Logs Ingestion API", response);
  }
}
