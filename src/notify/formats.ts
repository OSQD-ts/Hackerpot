import type { HoneypotHit } from "../types.js";
import { VERSION } from "../version.js";

const PRODUCT = "hackerpot";
const PRODUCT_VERSION = VERSION;

/** CEF severity 0–10, derived from the IP's cumulative score (block ≈ 10, tarpit range ≈ 7). */
function severity(hit: HoneypotHit): number {
  return Math.max(1, Math.min(10, Math.round(hit.totalScore / 5)));
}

/**
 * Neutralizes the line-structure characters in a value bound for a CEF field.
 *
 * Every value that reaches this formatter is attacker-chosen: the request path, the
 * User-Agent, and the detector `reason` strings that quote them back (`sensitive-file`
 * emits the path verbatim, `scanner-signature` the UA, `header-anomaly` the request
 * target). CEF is a **line-oriented** format — a SIEM splits its input on newlines and
 * reads each line as one event — so a raw CR or LF anywhere in the line lets the
 * attacker close our event and open one of their own: `GET /a\r\nCEF:0|…|src=9.9.9.9`
 * forges a whole second incident, with a source IP of their choosing, in the operator's
 * SIEM. Nothing downstream can tell it from a real detection.
 *
 * Only `\n` was escaped, and only in the extension half — so a bare `\r` passed through
 * both halves, and the header half (which carries the detector id and the reason)
 * escaped neither. Both are handled here, in one pass, along with the remaining C0
 * control characters, which corrupt a log line just as effectively without carrying any
 * information worth keeping.
 */
function cefEscapeControl(value: string): string {
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  return value.replace(/[\u0000-\u001f\u007f]/g, (ch) => {
    if (ch === "\n") return "\\n";
    if (ch === "\r") return "\\r";
    if (ch === "\t") return "\\t";
    return "";
  });
}

function cefEscapeHeader(value: string): string {
  return cefEscapeControl(value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|"));
}
function cefEscapeExt(value: string): string {
  return cefEscapeControl(value.replace(/\\/g, "\\\\").replace(/=/g, "\\="));
}

/**
 * Formats an incident as an ArcSight **CEF** (Common Event Format) line — the
 * lingua franca for SIEM ingestion (Splunk, QRadar, ArcSight, Elastic). Pair with
 * `syslogLine` to ship it over syslog, or write it to a file your SIEM tails.
 */
export function cefFormat(hit: HoneypotHit): string {
  const detectors = hit.detections.map((d) => d.detector).join(",");
  const name = hit.detections[0]?.summary ?? "honeypot hit";
  const ext: Record<string, string> = {
    src: hit.ip,
    requestMethod: hit.method,
    request: hit.path,
    act: hit.respondedWith,
    cs1Label: "detectors",
    cs1: detectors,
    cn1Label: "score",
    cn1: String(hit.totalScore),
    externalId: hit.id,
    rt: String(Date.parse(hit.timestamp)),
  };
  // The sensor that caught it, in CEF's own field for the reporting device, with the site and
  // tags beside it. Last, so a stamp can only ever be what a byte cap truncates, never the
  // fields above it.
  if (hit.sensor !== undefined) {
    ext["dvchost"] = hit.sensor.id;
    if (hit.sensor.site !== undefined) {
      ext["cs2Label"] = "site";
      ext["cs2"] = hit.sensor.site;
    }
    if (hit.sensor.tags !== undefined && hit.sensor.tags.length > 0) {
      ext["cs3Label"] = "sensorTags";
      ext["cs3"] = hit.sensor.tags.join(",");
    }
    if (hit.sensor.tenant !== undefined) {
      ext["cs4Label"] = "tenant";
      ext["cs4"] = hit.sensor.tenant;
    }
  }
  const extStr = Object.entries(ext)
    .map(([k, v]) => `${k}=${cefEscapeExt(v)}`)
    .join(" ");
  const header = `CEF:0|${PRODUCT}|${PRODUCT}|${PRODUCT_VERSION}|${cefEscapeHeader(hit.detections[0]?.detector ?? "hit")}|${cefEscapeHeader(name)}|${severity(hit)}`;
  return `${header}|${extStr}`;
}

export interface SyslogOptions {
  /** Hostname in the syslog header. Default "hackerpot". */
  host?: string;
  /** Syslog facility (0–23). Default 13 (log audit). */
  facility?: number;
  /** Syslog severity (0–7). Default 4 (warning). */
  severity?: number;
  /** The message to wrap. Defaults to the incident's CEF line. */
  message?: string;
}

/**
 * Wraps a message (a CEF line by default) in an RFC 3164 syslog envelope —
 * `<PRI>TIMESTAMP HOST hackerpot: MESSAGE` — ready to send to a syslog collector
 * over UDP/TCP. Provide your own `message` to ship something other than CEF.
 */
export function syslogLine(hit: HoneypotHit, options: SyslogOptions = {}): string {
  const facility = options.facility ?? 13;
  const sev = options.severity ?? 4;
  const pri = facility * 8 + sev;
  const host = options.host ?? PRODUCT;
  const d = new Date(hit.timestamp);
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const ts = `${months[d.getMonth()]} ${String(d.getDate()).padStart(2, " ")} ${d.toTimeString().slice(0, 8)}`;
  const message = options.message ?? cefFormat(hit);
  return `<${pri}>${ts} ${host} ${PRODUCT}: ${message}`;
}
