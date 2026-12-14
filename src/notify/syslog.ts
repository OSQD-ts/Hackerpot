import dgram from "node:dgram";
import { redactIncident } from "../management/redact.js";
import net from "node:net";
import tls from "node:tls";
import { MIN_TLS_VERSION } from "../internal/tls.js";
import { fipsTlsOptions } from "../internal/fips.js";
import type { HoneypotHit } from "../types.js";
import { syslogLine } from "./formats.js";
import { formatTextLine } from "../internal/logfmt.js";
import { ecsFormat, leefFormat, ocsfFormat } from "./siem.js";

/**
 * Ships incidents to a syslog collector — the sink every SIEM already has an input
 * for, and the one that needs no HTTP endpoint standing up to receive it.
 *
 * Deliberately NOT part of the management API. Webhooks live there because they are
 * an operator-facing feature of an operator-facing service, but syslog forwarding is
 * plumbing: a deployment should be able to ship to its SIEM without also exposing a
 * REST API over its captured attacker data. So this attaches to whatever feeds it —
 * an `IncidentBroker`, or the standalone service's hit path directly.
 *
 * Three rules the transport holds, all for the same reason — this is fed by attacker
 * traffic, at a rate the attacker chooses:
 *
 * 1. **One message per line, always.** Syslog is line-framed. A newline inside a
 *    captured value would end our record and let whatever follows be read as a
 *    separate event, with a source IP of the attacker's choosing, indistinguishable
 *    from a real detection. The formatters escape; this strips again anyway.
 * 2. **Bounded messages.** RFC 3164 only obliges a receiver to accept 1024 bytes, and
 *    a UDP datagram beyond the path MTU is silently lost — so a captured payload is
 *    truncated rather than allowed to turn into a message nobody receives.
 * 3. **Drop, never queue.** When the TCP collector is down, messages are discarded and
 *    the loss is reported. A queue in front of an unavailable consumer is just
 *    unbounded memory growth moved somewhere less visible — the same call the webhook
 *    dispatcher and the firewall enforcer make.
 *
 * Framing differs by transport, on purpose. TCP keeps the newline framing it always used
 * (RFC 6587's non-transparent framing), because that is what every collector configured
 * for it today is parsing; changing it would break them silently. TLS is a new transport
 * with a standard of its own, RFC 5425, which mandates octet counting — `MSG-LEN SP MSG` —
 * so it uses that. The one-line rule still applies inside the frame: octet counting would
 * carry a newline safely, but a collector that re-emits records line by line would not.
 */

/** TLS settings for `protocol: "tls"` (RFC 5425). */
export interface SyslogTlsOptions {
  /** CA bundle the collector's certificate is verified against. Default: Node's bundled roots. */
  ca?: string | Buffer;
  /** Client certificate, for a collector that requires one. Needs `key`. */
  cert?: string | Buffer;
  /** Private key for `cert`. */
  key?: string | Buffer;
  /** Name the collector's certificate must carry. Default: `host`, when it is a name rather than an address. */
  servername?: string;
  /**
   * Verify the collector's certificate. Default true.
   *
   * Off, the connection is encrypted to whoever answers — which on a network an attacker
   * shares is the attacker. It exists for a first test against a collector with a
   * self-signed certificate, and the service says so loudly when it is off.
   */
  rejectUnauthorized?: boolean;
  /**
   * How long a connection may take to finish its handshake, in ms. Default 10000.
   *
   * A collector that accepts the TCP connection and then never answers the TLS hello would
   * otherwise hold the sink in "connecting" indefinitely: nothing errors, nothing reconnects,
   * and every message is dropped against a socket that will never be ready.
   */
  handshakeTimeoutMs?: number;
}

/** Which rendering goes inside the syslog envelope. */
export type SyslogMessageFormat = "cef" | "json" | "text" | "ecs" | "leef" | "ocsf";

export interface SyslogSinkOptions {
  /** Collector address. */
  host: string;
  /** Collector port. Default 514, or 6514 for TLS. */
  port?: number;
  /**
   * Transport. UDP is fire-and-forget; TCP reconnects and reports what it drops; TLS is TCP
   * encrypted, with RFC 5425 octet-counting framing. Default "udp".
   */
  protocol?: "udp" | "tcp" | "tls";
  /** Certificates and verification for `protocol: "tls"`. Ignored otherwise. */
  tls?: SyslogTlsOptions;
  /** How the message inside the envelope is rendered. Default "cef" — what a SIEM parses natively. */
  format?: SyslogMessageFormat;
  /** Syslog facility (0-23). Default 13 (log audit). */
  facility?: number;
  /** Syslog severity (0-7). Default 4 (warning). */
  severity?: number;
  /** Hostname written into the syslog header. Default "hackerpot". */
  hostname?: string;
  /** Only forward incidents whose total score is at least this. Default 0 (everything). */
  minScore?: number;
  /** Ceiling on one rendered message, in bytes. Default 1024 (the RFC 3164 floor). */
  maxBytes?: number;
  /**
   * TCP only: most bytes allowed to sit unflushed in the socket before messages are
   * dropped instead of written. Default 1048576 (1 MB).
   *
   * "Drop, never queue" covered a collector that was *down* — no socket, so nothing to
   * queue into. It did not cover the collector that is connected and simply not reading,
   * which is the more common failure (a wedged SIEM ingester, a stalled TLS terminator,
   * a full receive window). `socket.write()` returns false there and Node buffers the
   * message in `writableBuffer` regardless, so the queue we refused to keep was being
   * kept for us, in the same process, growing at the rate the attacker chooses. This is
   * the same bound applied where it actually binds.
   */
  maxQueuedBytes?: number;
  /** Include the attacker-controlled request body in the message. Default false. */
  includeBody?: boolean;
  /**
   * Send the source address as its network (`/24`, `/48`) rather than in full. Default false.
   *
   * Usually wrong for a SIEM, which is your own and exists to answer "who did this" — the
   * setting is here for a collector that is somebody else's, or one whose retention policy
   * you would rather not hand full addresses to.
   */
  maskIp?: boolean;
  /**
   * Strip credentials from the copy sent to the collector. Default true.
   *
   * The same redaction the dashboard and webhooks apply, and for a stronger reason: a SIEM
   * is where a captured password gets indexed, retained for years under a compliance policy,
   * and read by more people than ever touch the honeypot. Detection and the store still keep
   * everything — only the copy that leaves the process is reduced.
   */
  redact?: boolean;
  /** Surfaces a transport failure. Never throws into the caller regardless. */
  onError?: (error: Error) => void;
}

const DEFAULT_PORT = 514;
/** RFC 5425's registered port for syslog over TLS. */
const DEFAULT_TLS_PORT = 6514;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 1024;
/** The shortest a free-text field is clipped to while fitting a JSON message under the ceiling. */
const MIN_FIELD_CHARS = 4;
const DEFAULT_MAX_QUEUED_BYTES = 1024 * 1024;
const RECONNECT_BASE_MS = 500;
const RECONNECT_MAX_MS = 30_000;

/**
 * Truncates to a byte budget without splitting a UTF-8 character.
 *
 * Cutting mid-sequence would emit a lone continuation byte, which is what turns a
 * captured non-ASCII payload into mojibake in the SIEM — or, on a strict parser,
 * into a rejected record.
 */
export function truncateBytes(text: string, maxBytes: number): string {
  const buf = Buffer.from(text, "utf8");
  if (buf.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString("utf8");
}

/** `text` cut to `max` characters with a visible `…`, never inside a surrogate pair. */
function clip(text: string, max: number): string {
  if (text.length <= max) return text;
  let end = Math.max(0, max - 1);
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  return `${text.slice(0, end)}…`;
}

/** Final framing guard: whatever the formatters did, one message is one line. */
function oneLine(text: string): string {
  return text.replace(/[\r\n]+/g, " ");
}

export class SyslogSink {
  private readonly opts: SyslogSinkOptions;
  private readonly port: number;
  private readonly protocol: "udp" | "tcp" | "tls";
  /** Replaced by `setTls()` on a reload; read when the next connection is opened. */
  private tlsOptions: SyslogTlsOptions;
  private readonly format: SyslogMessageFormat;
  private readonly minScore: number;
  private readonly maxBytes: number;
  private readonly includeBody: boolean;
  private readonly redact: boolean;
  private readonly maskIp: boolean;
  private readonly maxQueuedBytes: number;

  private udp: dgram.Socket | undefined;
  private tcp: net.Socket | undefined;
  private handshakeTimer: NodeJS.Timeout | undefined;
  private tcpReady = false;
  private reconnectTimer: NodeJS.Timeout | undefined;
  private reconnectAttempt = 0;
  private closed = false;
  private unsubscribe: (() => void) | undefined;

  /** Messages discarded because the TCP collector was unavailable. */
  private dropped = 0;
  /** So a flood reports the outage once, not once per lost message. */
  private outageReported = false;

  constructor(options: SyslogSinkOptions) {
    this.opts = options;
    this.protocol = options.protocol ?? "udp";
    this.port = options.port ?? (this.protocol === "tls" ? DEFAULT_TLS_PORT : DEFAULT_PORT);
    this.tlsOptions = { ...options.tls };
    this.format = options.format ?? "cef";
    this.minScore = options.minScore ?? 0;
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    this.includeBody = options.includeBody ?? false;
    this.redact = options.redact !== false;
    this.maskIp = options.maskIp === true;
    this.maxQueuedBytes = Math.max(0, options.maxQueuedBytes ?? DEFAULT_MAX_QUEUED_BYTES);
  }

  /**
   * Opens the transport ahead of the first incident.
   *
   * Optional but worth calling at startup for TCP: the connection is otherwise opened
   * by the first `send()`, which is then dropped for want of a ready socket — so the
   * first thing an attacker does is the one event that never reaches the SIEM. Calling
   * this also surfaces an unreachable collector at startup rather than mid-attack.
   * A no-op for UDP, which has nothing to establish.
   */
  start(): void {
    if (this.closed || this.protocol === "udp") return;
    this.connectTcp();
  }

  /**
   * Replaces the TLS certificates, for a reload. The open connection keeps the ones it was
   * made with — it is already authenticated, and tearing it down would drop messages for
   * nothing — and the next connection uses these.
   */
  setTls(options: SyslogTlsOptions): void {
    this.tlsOptions = { ...options };
  }

  /** Subscribe to a broker. Returns nothing; use `detach()` to stop. */
  attach(broker: { subscribe: (listener: (incident: HoneypotHit) => void) => () => void }): void {
    this.unsubscribe = broker.subscribe((incident) => this.send(incident));
  }

  detach(): void {
    this.unsubscribe?.();
    this.unsubscribe = undefined;
  }

  /**
   * Ships one incident. Never throws and never returns a promise: it sits directly on
   * the hit path, where a rejection would become an unhandled rejection an attacker
   * triggers at will just by probing.
   */
  send(hit: HoneypotHit): void {
    if (this.closed) return;
    if (hit.totalScore < this.minScore) return;
    try {
      // Reduced on the way out, exactly as for the dashboard and for webhooks.
      const outgoing = this.redact || this.maskIp ? redactIncident(hit, { credentials: this.redact, maskIp: this.maskIp }) : hit;
      const line = truncateBytes(oneLine(this.render(outgoing)), this.maxBytes);
      if (this.protocol === "udp") this.sendUdp(line);
      else this.sendTcp(line);
    } catch (err) {
      this.opts.onError?.(err as Error);
    }
  }

  /**
   * Ships a message that is not an incident, such as an operator log entry, in the same
   * envelope and over the same transport, with the same one-line and size guards. `minScore`
   * does not apply. Never throws.
   */
  sendMessage(message: string, timestamp: string = new Date().toISOString()): void {
    if (this.closed) return;
    try {
      const options: Parameters<typeof syslogLine>[1] = { message };
      if (this.opts.hostname !== undefined) options.host = this.opts.hostname;
      if (this.opts.facility !== undefined) options.facility = this.opts.facility;
      if (this.opts.severity !== undefined) options.severity = this.opts.severity;
      // With a message given, the envelope reads nothing from the incident but its timestamp.
      const line = truncateBytes(oneLine(syslogLine({ timestamp } as HoneypotHit, options)), this.maxBytes);
      if (this.protocol === "udp") this.sendUdp(line);
      else this.sendTcp(line);
    } catch (err) {
      this.opts.onError?.(err as Error);
    }
  }

  /** Releases the transport. Safe to call when nothing was ever opened. */
  async close(): Promise<void> {
    this.closed = true;
    this.detach();
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.clearHandshakeTimer();
    this.tcp?.destroy();
    this.tcp = undefined;
    this.tcpReady = false;
    const udp = this.udp;
    this.udp = undefined;
    if (!udp) return;
    await new Promise<void>((resolve) => udp.close(() => resolve()));
  }

  /** Messages lost so far because the collector was unreachable. */
  get droppedCount(): number {
    return this.dropped;
  }

  private render(hit: HoneypotHit): string {
    const options: Parameters<typeof syslogLine>[1] = {};
    if (this.opts.hostname !== undefined) options.host = this.opts.hostname;
    if (this.opts.facility !== undefined) options.facility = this.opts.facility;
    if (this.opts.severity !== undefined) options.severity = this.opts.severity;

    if (this.format === "cef") {
      // syslogLine defaults its message to the CEF line, which already escapes the
      // attacker-controlled fields for a line-oriented format.
      return syslogLine(hit, options);
    }
    if (this.format === "leef") {
      options.message = leefFormat(hit, { includeBody: this.includeBody, maxFieldChars: this.fieldBudget() });
      return syslogLine(hit, options);
    }
    if (this.format === "ecs" || this.format === "ocsf") {
      // The structured formats are clipped field by field until the whole line fits, because
      // the final truncation in `send` cuts a JSON document into something no parser
      // accepts. Each pass halves the per-field budget, down to 16 characters, which fits an
      // ordinary incident well inside the 2048-byte floor the config enforces for these
      // formats. Measured on the finished line, envelope included, in bytes, since the ceiling
      // is in bytes and a captured value can be three bytes a character, or six once JSON
      // escapes it: a path of `%00`s decodes to NULs, each written `\u0000`, and sixteen of
      // them in every field that quotes the path still overran. Past 16 the budget goes on
      // down to 4, a record clipped hard but still JSON; only an incident with dozens of
      // detections can overrun that.
      const format = this.format === "ecs" ? ecsFormat : ocsfFormat;
      let budget = this.fieldBudget();
      let line = "";
      for (let pass = 0; pass < 8; pass += 1) {
        options.message = format(hit, { includeBody: this.includeBody, maxFieldChars: budget });
        line = syslogLine(hit, options);
        if (Buffer.byteLength(oneLine(line), "utf8") <= this.maxBytes || budget <= MIN_FIELD_CHARS) break;
        budget = Math.max(MIN_FIELD_CHARS, Math.floor(budget / 2));
      }
      return line;
    }
    if (this.format === "json") {
      // The same reasoning as ECS and OCSF: a JSON line cut at the ceiling is not JSON, and the
      // path and body are the attacker's to make long, so a request could otherwise choose to
      // reach the SIEM as an unparseable record. Sent whole when it fits; past the ceiling the
      // free-text fields are clipped, halving each pass, until it does.
      let budget = Number.POSITIVE_INFINITY;
      let line = "";
      for (let pass = 0; pass < 9; pass += 1) {
        options.message = JSON.stringify(this.event(hit, budget));
        line = syslogLine(hit, options);
        if (Buffer.byteLength(oneLine(line), "utf8") <= this.maxBytes || budget <= MIN_FIELD_CHARS) break;
        budget = pass === 0 ? this.fieldBudget() : Math.max(MIN_FIELD_CHARS, Math.floor(budget / 2));
      }
      return line;
    }
    options.message = formatTextLine(this.event(hit));
    return syslogLine(hit, options);
  }

  /**
   * Characters one free-text field may take in the structured formats: a share of the
   * message ceiling, so the handful of attacker-sized fields (path, User-Agent, summary,
   * reason) fit together with the fixed fields. Below the ceiling it changes nothing; at
   * 1024 bytes it keeps a long path from pushing the closing brace past the cut.
   */
  private fieldBudget(): number {
    return Math.max(32, Math.floor(this.maxBytes / 8));
  }

  /** The field set the json/text renderings carry — the same shape the standalone log emits. */
  private event(hit: HoneypotHit, maxFieldChars = Number.POSITIVE_INFINITY): Record<string, unknown> {
    const c = (text: string): string => clip(text, maxFieldChars);
    const event: Record<string, unknown> = {
      ts: hit.timestamp,
      kind: "hit",
      id: hit.id,
      ip: hit.ip,
      method: c(hit.method),
      path: c(hit.path),
      score: hit.score,
      totalScore: hit.totalScore,
      respondedWith: hit.respondedWith,
      detectors: c(hit.detections.map((d) => d.detector).join(",")),
    };
    if (hit.sensor !== undefined) {
      event["sensor"] = hit.sensor.id;
      if (hit.sensor.site !== undefined) event["site"] = hit.sensor.site;
      if (hit.sensor.tenant !== undefined) event["tenant"] = hit.sensor.tenant;
    }
    if (this.includeBody && hit.body !== undefined) event["body"] = c(hit.body);
    return event;
  }

  private sendUdp(line: string): void {
    if (!this.udp) {
      // An IPv6 literal needs a udp6 socket; a hostname resolves either way through
      // udp4's dual-stack lookup, which is the common case.
      this.udp = dgram.createSocket(net.isIPv6(this.opts.host) ? "udp6" : "udp4");
      this.udp.on("error", (err) => this.opts.onError?.(err));
      // Never let a fire-and-forget socket hold the process open at shutdown.
      this.udp.unref();
    }
    const payload = Buffer.from(line, "utf8");
    this.udp.send(payload, 0, payload.length, this.port, this.opts.host, (err) => {
      if (err) this.opts.onError?.(err);
    });
  }

  private sendTcp(line: string): void {
    if (!this.tcp) this.connectTcp();
    if (!this.tcpReady || !this.tcp) {
      this.reportDrop(`syslog ${this.opts.host}:${this.port} unavailable — messages are being dropped, not queued`);
      return;
    }
    // A connected-but-not-reading collector is still a consumer we must not queue for:
    // past the ceiling the message goes on the floor, exactly as it would if the
    // collector were down. See `maxQueuedBytes`.
    if (this.tcp.writableLength > this.maxQueuedBytes) {
      this.reportDrop(
        `syslog ${this.opts.host}:${this.port} is not draining — ${this.tcp.writableLength} bytes unflushed, messages are being dropped, not queued`,
      );
      return;
    }
    // RFC 5425 octet counting for TLS: the length is in bytes, not characters. TCP keeps
    // its newline framing; see the module comment.
    if (this.protocol === "tls") this.tcp.write(`${Buffer.byteLength(line, "utf8")} ${line}`);
    else this.tcp.write(`${line}\n`);
  }

  /** Counts one dropped message, reporting the outage once rather than once per loss. */
  private reportDrop(message: string): void {
    this.dropped += 1;
    if (this.outageReported) return;
    this.outageReported = true;
    this.opts.onError?.(new Error(message));
  }

  private connectTcp(): void {
    if (this.closed || this.tcp) return;
    const socket = this.protocol === "tls" ? this.connectTls() : net.connect({ host: this.opts.host, port: this.port });
    this.tcp = socket;
    // Attach before anything else can emit: an 'error' with no listener is rethrown
    // as an uncaughtException, and a refused connection to a collector that is simply
    // down would then take the honeypot with it.
    socket.on("error", (err) => {
      this.opts.onError?.(err);
      this.teardownTcp();
    });
    socket.on("close", () => this.teardownTcp());
    // For TLS the socket is only usable once the handshake has verified the collector;
    // `connect` fires before that, and a message written then would go to an unverified peer.
    socket.on(this.protocol === "tls" ? "secureConnect" : "connect", () => {
      this.clearHandshakeTimer();
      this.tcpReady = true;
      this.reconnectAttempt = 0;
      if (this.dropped > 0 && this.outageReported) {
        this.opts.onError?.(new Error(`syslog ${this.opts.host}:${this.port} reconnected — ${this.dropped} message(s) were dropped while it was down`));
      }
      this.outageReported = false;
    });
    // The collector connection must never be the reason the process stays alive.
    socket.unref();
  }

  /**
   * Opens the TLS connection, armed with a handshake deadline. A stalled handshake is torn
   * down like any other failure, so it reconnects with backoff and its messages count as
   * dropped rather than waiting on a socket that will never become ready.
   */
  private connectTls(): tls.TLSSocket {
    const options = this.tlsOptions;
    const servername = options.servername ?? (net.isIP(this.opts.host) === 0 ? this.opts.host : undefined);
    const socket = tls.connect({
      host: this.opts.host,
      port: this.port,
      minVersion: MIN_TLS_VERSION,
      ...fipsTlsOptions(),
      rejectUnauthorized: options.rejectUnauthorized !== false,
      ...(servername !== undefined && servername !== "" ? { servername } : {}),
      ...(options.ca !== undefined ? { ca: options.ca } : {}),
      ...(options.cert !== undefined ? { cert: options.cert } : {}),
      ...(options.key !== undefined ? { key: options.key } : {}),
    });
    const timeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    this.handshakeTimer = setTimeout(() => {
      this.handshakeTimer = undefined;
      if (this.tcp !== socket || this.tcpReady) return;
      this.opts.onError?.(new Error(`syslog ${this.opts.host}:${this.port}: TLS handshake did not finish within ${timeoutMs} ms`));
      this.teardownTcp();
    }, timeoutMs);
    this.handshakeTimer.unref?.();
    return socket;
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer) clearTimeout(this.handshakeTimer);
    this.handshakeTimer = undefined;
  }

  private teardownTcp(): void {
    this.clearHandshakeTimer();
    this.tcp?.destroy();
    this.tcp = undefined;
    this.tcpReady = false;
    if (this.closed || this.reconnectTimer) return;
    // Exponential backoff, capped: a collector that is down for an hour must not be
    // dialled thousands of times, and the honeypot must not care that it is down.
    const delay = Math.min(RECONNECT_BASE_MS * 2 ** this.reconnectAttempt, RECONNECT_MAX_MS);
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      this.connectTcp();
    }, delay);
    this.reconnectTimer.unref?.();
  }
}
