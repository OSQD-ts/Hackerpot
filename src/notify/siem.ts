import type { Detection } from "../detectors/types.js";
import type { IpEnrichment } from "../enrichment.js";
import type { HoneypotHit } from "../types.js";
import { VERSION } from "../version.js";

/**
 * Incidents in the three shapes SIEMs ask for by name: Elastic Common Schema, IBM QRadar's
 * LEEF and OCSF.
 *
 * CEF was the only structured rendering, which every SIEM can parse and none of them prefers.
 * Elastic indexes ECS without an ingest pipeline, QRadar's DSM editor reads LEEF without a
 * custom parser, and the OCSF-native lakes (Security Lake, and the products feeding them)
 * refuse anything else. A deployment had to write the translation itself, and a hand-written
 * translation is where an unescaped `|` turns into a forged field.
 *
 * Every formatter here is pure, and every value it reads is attacker-influenced: the path,
 * the User-Agent, the detector summaries that quote them back, a captured shell command. The
 * JSON formats are safe by construction (`JSON.stringify` escapes); LEEF is escaped field by
 * field, with the header and the attributes handled separately because they break on
 * different characters. Every free-text field is clipped to {@link SiemFormatOptions.maxFieldChars},
 * because a sink with a byte ceiling truncates the whole record otherwise, and a truncated
 * JSON document is not a smaller document but an unparseable one.
 *
 * Redaction is not done here, exactly as for `cefFormat`: each sink redacts on the way out
 * through `redactIncident`, because the choice is per destination.
 */

/** ECS version the documents declare in `ecs.version`. */
export const ECS_VERSION = "8.11.0";
/** OCSF schema version the events declare in `metadata.version`. */
export const OCSF_VERSION = "1.3.0";

const PRODUCT = "HackerPot";
const VENDOR = "OSQD";

/** Default ceiling on one free-text field, in characters. Room for any real path or User-Agent. */
const DEFAULT_MAX_FIELD_CHARS = 2048;

export interface SiemFormatOptions {
  /** Carry the attacker-controlled request body. Default false: it is what overruns a record. */
  includeBody?: boolean;
  /**
   * Longest free-text field, in characters. Default 2048. A longer value is cut, never split
   * inside a surrogate pair, and ends in `…` so the cut is visible.
   */
  maxFieldChars?: number;
}

/** The method a protocol honeypot records in place of an HTTP verb. */
const PROTOCOL_METHODS: Record<string, string> = { SSH: "ssh", FTP: "ftp", SMTP: "smtp", TELNET: "telnet" };

/** Lower-cased protocol name for a protocol-honeypot incident, or undefined for HTTP. */
function protocolOf(hit: HoneypotHit): string | undefined {
  return PROTOCOL_METHODS[hit.method.toUpperCase()];
}

function clip(text: string, max: number): string {
  if (text.length <= max) return text;
  let end = Math.max(0, max - 1);
  // Never leave half a surrogate pair: a lone high surrogate is invalid UTF-16 and turns
  // into U+FFFD, or a rejected document, on a strict parser.
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  return `${text.slice(0, end)}…`;
}

function header(hit: HoneypotHit, name: string): string | undefined {
  const value = hit.headers[name];
  if (value === undefined) return undefined;
  return Array.isArray(value) ? value[0] : value;
}

/** CEF's 1–10 severity, the same derivation `cefFormat` uses, so the formats agree. */
export function siemSeverity(hit: HoneypotHit): number {
  const score = Number.isFinite(hit.totalScore) ? hit.totalScore : 0;
  return Math.max(1, Math.min(10, Math.round(score / 5)));
}

function proven(hit: HoneypotHit): boolean {
  return hit.detections.some((detection) => detection.certain === true);
}

/** The one-sentence description of an incident: the first detection's summary. */
function summaryOf(hit: HoneypotHit): string {
  return hit.detections[0]?.summary ?? "honeypot hit";
}

/** A MITRE ATT&CK technique, with the tactic it is filed under. */
export interface AttackTechnique {
  techniqueId: string;
  techniqueName: string;
  tacticId: string;
  tacticName: string;
}

const EXPLOIT: AttackTechnique = { techniqueId: "T1190", techniqueName: "Exploit Public-Facing Application", tacticId: "TA0001", tacticName: "Initial Access" };
const SCANNING: AttackTechnique = { techniqueId: "T1595", techniqueName: "Active Scanning", tacticId: "TA0043", tacticName: "Reconnaissance" };
const WORDLIST: AttackTechnique = { techniqueId: "T1595.003", techniqueName: "Wordlist Scanning", tacticId: "TA0043", tacticName: "Reconnaissance" };
const BRUTE_FORCE: AttackTechnique = { techniqueId: "T1110", techniqueName: "Brute Force", tacticId: "TA0006", tacticName: "Credential Access" };

/**
 * Detector ids that name an ATT&CK technique without stretching it.
 *
 * Deliberately short. A detector that flags a header anomaly or a replayed marker says
 * something about a client, not about a technique, and labelling it with the nearest
 * technique would put an analyst's pivot on a claim nothing supports. Unlisted detectors
 * carry no `threat` block at all, which is the honest answer.
 */
const ATTACK_BY_DETECTOR: Record<string, AttackTechnique> = {
  "payload-injection": EXPLOIT,
  "nosql-injection": EXPLOIT,
  "crlf-injection": EXPLOIT,
  "prototype-pollution": EXPLOIT,
  "insecure-deserialization": EXPLOIT,
  "ssrf-probe": EXPLOIT,
  "web-shell": EXPLOIT,
  "host-header-injection": EXPLOIT,
  "scanner-signature": SCANNING,
  "sensitive-file": SCANNING,
  "decoy-path": SCANNING,
  "path-bruteforce": WORDLIST,
  "credential-bruteforce": BRUTE_FORCE,
};

/** The ATT&CK techniques an incident's detections name, deduplicated, in detection order. */
export function attackTechniques(hit: HoneypotHit): AttackTechnique[] {
  const seen = new Map<string, AttackTechnique>();
  for (const detection of hit.detections) {
    const id = detection.detector;
    // The protocol honeypots name their findings `<protocol>-<finding>`.
    const technique = ATTACK_BY_DETECTOR[id] ?? (/-auth-bruteforce$/.test(id) ? BRUTE_FORCE : /^(ssh|ftp|telnet)-scan$/.test(id) ? SCANNING : undefined);
    if (technique !== undefined && !seen.has(technique.techniqueId)) seen.set(technique.techniqueId, technique);
  }
  return [...seen.values()];
}

function splitPath(path: string): { path: string; query?: string } {
  const at = path.indexOf("?");
  return at === -1 ? { path } : { path: path.slice(0, at), query: path.slice(at + 1) };
}

function asSource(hit: HoneypotHit, enrichment: IpEnrichment | undefined): Record<string, unknown> {
  const source: Record<string, unknown> = { ip: hit.ip, address: hit.ip };
  if (enrichment?.asn !== undefined || enrichment?.org !== undefined) {
    const as: Record<string, unknown> = {};
    if (enrichment.asn !== undefined) as["number"] = enrichment.asn;
    if (enrichment.org !== undefined) as["organization"] = { name: enrichment.org };
    source["as"] = as;
  }
  if (enrichment?.country !== undefined) source["geo"] = { country_iso_code: enrichment.country };
  return source;
}

interface EcsBuild {
  max: number;
  includeBody: boolean;
  /** The store's lossless mode: every field, unclipped, headers and full detections included. */
  full: boolean;
}

function buildEcs(hit: HoneypotHit, build: EcsBuild): Record<string, unknown> {
  const c = (text: string): string => (build.full ? text : clip(text, build.max));
  const protocol = protocolOf(hit);
  const techniques = attackTechniques(hit);
  const first = hit.detections[0];
  const blocked = hit.respondedWith === "block";

  const event: Record<string, unknown> = {
    kind: "alert",
    category: protocol === undefined ? ["intrusion_detection", "web"] : ["intrusion_detection", "network"],
    type: blocked ? ["denied", "info"] : ["info"],
    action: hit.respondedWith,
    severity: siemSeverity(hit),
    risk_score: hit.totalScore,
    risk_score_norm: Math.max(0, Math.min(100, hit.totalScore)),
    id: hit.id,
    dataset: "hackerpot.incident",
    module: "hackerpot",
    provider: protocol ?? "http",
  };
  if (hit.reason !== undefined) event["reason"] = c(hit.reason);

  const doc: Record<string, unknown> = {
    "@timestamp": hit.timestamp,
    ecs: { version: ECS_VERSION },
    message: c(summaryOf(hit)),
    event,
    observer: { type: "honeypot", product: PRODUCT, vendor: VENDOR, version: VERSION, ...(hit.sensor ? { name: c(hit.sensor.id), hostname: c(hit.sensor.id) } : {}) },
    source: asSource(hit, hit.enrichment),
    tags: ["hackerpot", ...(proven(hit) ? ["proof"] : [])],
  };

  if (first !== undefined) {
    doc["rule"] = { id: c(first.detector), name: c(first.detector), description: c(first.summary), ruleset: "hackerpot" };
  }

  if (protocol === undefined) {
    const { path, query } = splitPath(hit.path);
    const url: Record<string, unknown> = { path: c(path), original: c(hit.rawPath ?? hit.path) };
    if (query !== undefined) url["query"] = c(query);
    const host = header(hit, "host");
    if (host !== undefined) url["domain"] = c(host);
    doc["url"] = url;
    const request: Record<string, unknown> = { method: c(hit.method) };
    const referrer = header(hit, "referer");
    if (referrer !== undefined) request["referrer"] = c(referrer);
    if ((build.includeBody || build.full) && hit.body !== undefined) request["body"] = { content: c(hit.body) };
    doc["http"] = { request };
    const ua = header(hit, "user-agent");
    if (ua !== undefined) doc["user_agent"] = { original: c(ua) };
  } else {
    doc["network"] = { protocol, transport: "tcp" };
  }

  if (techniques.length > 0) {
    doc["threat"] = {
      framework: "MITRE ATT&CK",
      technique: { id: techniques.map((t) => t.techniqueId), name: techniques.map((t) => t.techniqueName) },
      tactic: { id: [...new Set(techniques.map((t) => t.tacticId))], name: [...new Set(techniques.map((t) => t.tacticName))] },
    };
  }

  const hp: Record<string, unknown> = {
    id: hit.id,
    score: hit.score,
    total_score: hit.totalScore,
    responded_with: hit.respondedWith,
    detectors: hit.detections.map((d) => c(d.detector)),
    proof: proven(hit),
    detections: build.full ? hit.detections : hit.detections.map((d) => leanDetection(d, c)),
  };
  // `path` and `method` are repeated here so a document always carries them, whichever
  // ECS block (url/http for HTTP, network for a protocol) the incident maps to.
  hp["method"] = c(hit.method);
  hp["path"] = c(hit.path);
  if (hit.rawPath !== undefined) hp["raw_path"] = c(hit.rawPath);
  if (hit.rule !== undefined) hp["policy_rule"] = c(hit.rule);
  if (hit.reason !== undefined) hp["reason"] = c(hit.reason);
  if (hit.downgradedFrom !== undefined) hp["downgraded_from"] = hit.downgradedFrom;
  if (hit.confidence !== undefined) hp["confidence"] = hit.confidence;
  if (hit.fingerprint !== undefined) hp["fingerprint"] = c(hit.fingerprint);
  if (hit.marker !== undefined) hp["marker"] = c(hit.marker);
  if (hit.actor !== undefined) hp["actor"] = hit.actor;
  if (hit.enrichment !== undefined) hp["ip_category"] = hit.enrichment.category;
  if (hit.shadowDetections !== undefined && hit.shadowDetections.length > 0) {
    hp["shadow_detectors"] = hit.shadowDetections.map((d) => c(d.detector));
    if (build.full) hp["shadow_detections"] = hit.shadowDetections;
  }
  if (protocol !== undefined && (build.includeBody || build.full) && hit.body !== undefined) hp["capture"] = c(hit.body);
  if (build.full) {
    hp["headers"] = hit.headers;
    if (hit.enrichment !== undefined) hp["enrichment"] = hit.enrichment;
  }
  // Where a used honeytoken was planted, by fingerprint: never the material.
  if (hit.honeytoken !== undefined) {
    const t = hit.honeytoken;
    hp["honeytoken"] = { id: c(t.id), kind: t.kind, location: c(t.location), fingerprint: c(t.fingerprint), ...(t.owner !== undefined ? { owner: c(t.owner) } : {}) };
  }
  // Third-party context. ECS's `threat.enrichments` describes indicator matches from a feed,
  // which these are not (nobody's indicator matched; somebody's opinion was asked), so the
  // verdict sits under `hackerpot.*` instead. Names no address.
  if (hit.reputation !== undefined) hp["reputation"] = hit.reputation;
  if (hit.sensor !== undefined) {
    // The stamp is the process's own setting, not attacker input, so it is copied whole; `labels`
    // carries the site and tags as ECS keywords for filtering.
    hp["sensor"] = hit.sensor;
    const labels: Record<string, string> = {};
    if (hit.sensor.site !== undefined) labels["site"] = hit.sensor.site;
    if (hit.sensor.tags !== undefined && hit.sensor.tags.length > 0) labels["sensor_tags"] = hit.sensor.tags.join(",");
    if (hit.sensor.tenant !== undefined) labels["tenant"] = hit.sensor.tenant;
    if (Object.keys(labels).length > 0) doc["labels"] = labels;
  }
  doc["hackerpot"] = hp;
  return doc;
}

function leanDetection(detection: Detection, c: (text: string) => string): Record<string, unknown> {
  const out: Record<string, unknown> = { detector: c(detection.detector), summary: c(detection.summary), score: detection.score };
  if (detection.certain !== undefined) out["certain"] = detection.certain;
  if (detection.family !== undefined) out["family"] = c(detection.family);
  return out;
}

/**
 * An incident as an Elastic Common Schema 8.x document.
 *
 * `event.kind` is `alert`, because every incident is something a detector fired on;
 * `observer.type` is `honeypot`. HackerPot's own fields (score, detections, the response
 * served, the policy rule) live under `hackerpot.*`, where ECS asks custom fields to go.
 * See docs/reference/field-mappings.md for the whole mapping.
 */
export function ecsDocument(hit: HoneypotHit, options: SiemFormatOptions = {}): Record<string, unknown> {
  return buildEcs(hit, { max: options.maxFieldChars ?? DEFAULT_MAX_FIELD_CHARS, includeBody: options.includeBody === true, full: false });
}

/** {@link ecsDocument} as one line of JSON, ready for syslog, a log file or a Kafka record. */
export function ecsFormat(hit: HoneypotHit, options: SiemFormatOptions = {}): string {
  return JSON.stringify(ecsDocument(hit, options));
}

/**
 * The lossless ECS document `ElasticStore` writes with `schema: "ecs"`.
 *
 * Unlike {@link ecsDocument} nothing is clipped and the headers, the body, the full
 * detections and the enrichment are kept, under `hackerpot.*` where ECS has no field for
 * them: a store is not a sink, and {@link hitFromEcs} must be able to give the incident
 * back exactly as it was recorded.
 */
export function ecsStoreDocument(hit: HoneypotHit): Record<string, unknown> {
  return buildEcs(hit, { max: Number.POSITIVE_INFINITY, includeBody: true, full: true });
}

function obj(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}
function str(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}
function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/** True when a stored document is in the ECS shape rather than the native one. */
export function isEcsDocument(doc: unknown): boolean {
  const d = obj(doc);
  return typeof d["@timestamp"] === "string" && typeof d["hackerpot"] === "object" && d["hackerpot"] !== null;
}

/**
 * The incident an ECS store document describes: the inverse of {@link ecsStoreDocument}.
 *
 * Read defensively, because the index is something other writers can reach: a missing or
 * mistyped field becomes its empty value rather than a throw, and a score that is not a
 * finite number becomes 0 rather than the `NaN` that would silently switch blocking off.
 */
export function hitFromEcs(doc: unknown): HoneypotHit {
  const d = obj(doc);
  const hp = obj(d["hackerpot"]);
  const source = obj(d["source"]);
  const request = obj(obj(d["http"])["request"]);
  const url = obj(d["url"]);
  const detections = Array.isArray(hp["detections"]) ? (hp["detections"] as unknown[]).filter((x): x is Detection => typeof obj(x)["detector"] === "string") : [];
  const hit: HoneypotHit = {
    id: str(hp["id"]) ?? str(obj(d["event"])["id"]) ?? "",
    timestamp: str(d["@timestamp"]) ?? "",
    ip: str(source["ip"]) ?? "",
    method: str(hp["method"]) ?? str(request["method"]) ?? "",
    path: str(hp["path"]) ?? str(url["path"]) ?? "",
    headers: obj(hp["headers"]) as HoneypotHit["headers"],
    detections,
    score: num(hp["score"]) ?? 0,
    totalScore: num(hp["total_score"]) ?? 0,
    respondedWith: str(hp["responded_with"]) ?? str(obj(d["event"])["action"]) ?? "",
  };
  const body = str(obj(request["body"])["content"]) ?? str(hp["capture"]);
  if (body !== undefined) hit.body = body;
  const rawPath = str(hp["raw_path"]);
  if (rawPath !== undefined) hit.rawPath = rawPath;
  const rule = str(hp["policy_rule"]);
  if (rule !== undefined) hit.rule = rule;
  const reason = str(hp["reason"]);
  if (reason !== undefined) hit.reason = reason;
  const downgraded = str(hp["downgraded_from"]);
  if (downgraded !== undefined) hit.downgradedFrom = downgraded;
  const confidence = num(hp["confidence"]);
  if (confidence !== undefined) hit.confidence = confidence;
  const fingerprint = str(hp["fingerprint"]);
  if (fingerprint !== undefined) hit.fingerprint = fingerprint;
  const marker = str(hp["marker"]);
  if (marker !== undefined) hit.marker = marker;
  if (hp["actor"] !== undefined && typeof obj(hp["actor"])["name"] === "string") hit.actor = hp["actor"] as HoneypotHit["actor"];
  if (hp["enrichment"] !== undefined && typeof obj(hp["enrichment"])["category"] === "string") hit.enrichment = hp["enrichment"] as IpEnrichment;
  if (Array.isArray(hp["shadow_detections"])) hit.shadowDetections = hp["shadow_detections"] as Detection[];
  if (typeof obj(hp["sensor"])["id"] === "string") hit.sensor = hp["sensor"] as NonNullable<HoneypotHit["sensor"]>;
  if (typeof obj(hp["honeytoken"])["id"] === "string") hit.honeytoken = hp["honeytoken"] as NonNullable<HoneypotHit["honeytoken"]>;
  if (typeof obj(hp["reputation"])["verdict"] === "string") hit.reputation = hp["reputation"] as NonNullable<HoneypotHit["reputation"]>;
  return hit;
}

// ── LEEF ────────────────────────────────────────────────────────────────────

/** The attribute delimiter LEEF 2.0 lets a source declare. `^` never appears in a field name. */
const LEEF_DELIMITER = "^";

/**
 * Control characters, made visible. LEEF is line-framed exactly as CEF is, so a raw CR or LF
 * would end the event and let the rest be read as a second one with a source of the
 * attacker's choosing; tab is QRadar's default delimiter, so it is escaped too.
 */
function leefEscapeControl(value: string): string {
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  return value.replace(/[\u0000-\u001f\u007f]/g, (ch) => {
    if (ch === "\n") return "\\n";
    if (ch === "\r") return "\\r";
    if (ch === "\t") return "\\t";
    return "";
  });
}

/** A header field: a `|` would close the field early and shift every field after it. */
function leefEscapeHeader(value: string): string {
  return leefEscapeControl(value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|"));
}

/**
 * An attribute value: the declared delimiter would end the attribute and start a forged one.
 * `=` needs no escape: QRadar splits attributes on the delimiter first and then each on its
 * first `=`, so a later `=` stays inside the value it arrived in.
 */
function leefEscapeValue(value: string): string {
  return leefEscapeControl(value.replace(/\\/g, "\\\\").split(LEEF_DELIMITER).join(`\\${LEEF_DELIMITER}`));
}

/**
 * Formats an incident as an IBM QRadar **LEEF 2.0** event:
 * `LEEF:2.0|OSQD|HackerPot|<version>|<detector>|^|devTime=…^src=…^…`.
 *
 * The delimiter is declared in the header (`^`), as LEEF 2.0 allows, rather than left at the
 * tab default, so a tab inside a captured value cannot split an attribute. Keys QRadar
 * predefines (`devTime`, `src`, `sev`, `cat`, `url`, `usrName`-style names) are used where
 * one fits; the rest are HackerPot's own, listed in docs/reference/field-mappings.md.
 */
export function leefFormat(hit: HoneypotHit, options: SiemFormatOptions = {}): string {
  const max = options.maxFieldChars ?? DEFAULT_MAX_FIELD_CHARS;
  const c = (text: string): string => clip(text, max);
  const protocol = protocolOf(hit);
  const attrs: Array<[string, string]> = [
    ["devTime", String(Date.parse(hit.timestamp) || 0)],
    ["src", hit.ip],
    ["sev", String(siemSeverity(hit))],
    ["cat", c(hit.detections[0]?.detector ?? "hit")],
    ["proto", protocol === undefined ? "HTTP" : protocol.toUpperCase()],
    ["requestMethod", c(hit.method)],
    ["url", c(hit.path)],
    ["action", c(hit.respondedWith)],
    ["detectors", c(hit.detections.map((d) => d.detector).join(","))],
    ["score", String(hit.score)],
    ["totalScore", String(hit.totalScore)],
    ["proof", String(proven(hit))],
    ["externalId", c(hit.id)],
    ["reason", c(summaryOf(hit))],
  ];
  const ua = header(hit, "user-agent");
  if (protocol === undefined && ua !== undefined) attrs.push(["userAgent", c(ua)]);
  if (hit.rule !== undefined) attrs.push(["policyRule", c(hit.rule)]);
  if (hit.downgradedFrom !== undefined) attrs.push(["downgradedFrom", c(hit.downgradedFrom)]);
  if (hit.fingerprint !== undefined) attrs.push(["fingerprint", c(hit.fingerprint)]);
  if (hit.sensor !== undefined) {
    attrs.push(["identHostName", c(hit.sensor.id)]);
    if (hit.sensor.site !== undefined) attrs.push(["site", c(hit.sensor.site)]);
    if (hit.sensor.tags !== undefined && hit.sensor.tags.length > 0) attrs.push(["sensorTags", c(hit.sensor.tags.join(","))]);
  }
  if (options.includeBody === true && hit.body !== undefined) attrs.push(["body", c(hit.body)]);
  const eventId = leefEscapeHeader(c(hit.detections[0]?.detector ?? "hit"));
  const head = `LEEF:2.0|${VENDOR}|${PRODUCT}|${VERSION}|${eventId}|${LEEF_DELIMITER}|`;
  return head + attrs.map(([key, value]) => `${key}=${leefEscapeValue(value)}`).join(LEEF_DELIMITER);
}

// ── OCSF ────────────────────────────────────────────────────────────────────

/** OCSF severity_id from the 1–10 scale: Low, Medium, High, Critical. */
function ocsfSeverity(hit: HoneypotHit): { id: number; name: string } {
  const sev = siemSeverity(hit);
  if (sev >= 9) return { id: 5, name: "Critical" };
  if (sev >= 7) return { id: 4, name: "High" };
  if (sev >= 4) return { id: 3, name: "Medium" };
  return { id: 2, name: "Low" };
}

/**
 * OCSF risk_level_id, on the same bands as the severity, so a finding never reads as
 * "Critical" severity with "Low" risk: both come from the same cumulative score.
 */
function ocsfRiskLevel(hit: HoneypotHit): { id: number; name: string } {
  if (!(hit.totalScore > 0)) return { id: 0, name: "Info" };
  const sev = siemSeverity(hit);
  if (sev >= 9) return { id: 4, name: "Critical" };
  if (sev >= 7) return { id: 3, name: "High" };
  if (sev >= 4) return { id: 2, name: "Medium" };
  return { id: 1, name: "Low" };
}

function ocsfConfidence(confidence: number | undefined): Record<string, unknown> {
  if (confidence === undefined || !Number.isFinite(confidence)) return {};
  const id = confidence >= 1 ? 3 : confidence >= 0.5 ? 2 : 1;
  return { confidence_id: id, confidence: ["", "Low", "Medium", "High"][id], confidence_score: Math.round(Math.max(0, Math.min(1, confidence)) * 100) };
}

/**
 * An incident as an OCSF 1.x **Detection Finding** (`class_uid` 2004).
 *
 * Detection Finding rather than HTTP Activity (4002), on purpose: an incident is not a record
 * of traffic, it is a verdict a detector reached about traffic, and only requests that tripped
 * something become incidents at all. HTTP Activity is for logging requests whether or not
 * anything is wrong with them, and filing a verdict there would lose the analytic, the
 * severity and the confidence, which are the point. The request itself travels as the
 * finding's evidence. See docs/reference/field-mappings.md.
 */
export function ocsfEvent(hit: HoneypotHit, options: SiemFormatOptions = {}): Record<string, unknown> {
  const max = options.maxFieldChars ?? DEFAULT_MAX_FIELD_CHARS;
  const c = (text: string): string => clip(text, max);
  const protocol = protocolOf(hit);
  const time = Date.parse(hit.timestamp) || 0;
  const severity = ocsfSeverity(hit);
  const risk = ocsfRiskLevel(hit);
  const first = hit.detections[0];
  const techniques = attackTechniques(hit);

  const srcEndpoint: Record<string, unknown> = { ip: hit.ip };
  if (hit.enrichment?.asn !== undefined || hit.enrichment?.org !== undefined) {
    const as: Record<string, unknown> = {};
    if (hit.enrichment.asn !== undefined) as["number"] = hit.enrichment.asn;
    if (hit.enrichment.org !== undefined) as["name"] = hit.enrichment.org;
    srcEndpoint["autonomous_system"] = as;
  }
  if (hit.enrichment?.country !== undefined) srcEndpoint["location"] = { country: hit.enrichment.country };

  const evidence: Record<string, unknown> = { src_endpoint: srcEndpoint };
  if (protocol === undefined) {
    const { path, query } = splitPath(hit.path);
    const url: Record<string, unknown> = { path: c(path), url_string: c(hit.rawPath ?? hit.path) };
    if (query !== undefined) url["query_string"] = c(query);
    const host = header(hit, "host");
    if (host !== undefined) url["hostname"] = c(host);
    const request: Record<string, unknown> = { http_method: c(hit.method), url };
    const ua = header(hit, "user-agent");
    if (ua !== undefined) request["user_agent"] = c(ua);
    const referrer = header(hit, "referer");
    if (referrer !== undefined) request["referrer"] = c(referrer);
    evidence["http_request"] = request;
  } else {
    evidence["connection_info"] = { protocol_name: "tcp" };
  }
  if (options.includeBody === true && hit.body !== undefined) evidence["data"] = { body: c(hit.body) };

  const findingInfo: Record<string, unknown> = {
    uid: c(hit.id),
    title: c(summaryOf(hit)),
    types: hit.detections.map((d) => c(d.detector)),
    created_time: time,
    product_uid: "hackerpot",
  };
  if (hit.reason !== undefined) findingInfo["desc"] = c(hit.reason);
  if (first !== undefined) findingInfo["analytic"] = { uid: c(first.detector), name: c(first.detector), type_id: 1, type: "Rule" };
  if (techniques.length > 0) {
    findingInfo["attacks"] = techniques.map((t) => ({
      version: "15",
      technique: { uid: t.techniqueId, name: t.techniqueName },
      tactic: { uid: t.tacticId, name: t.tacticName },
    }));
  }

  const unmapped: Record<string, unknown> = {
    score: hit.score,
    total_score: hit.totalScore,
    responded_with: c(hit.respondedWith),
    proof: proven(hit),
    method: c(hit.method),
    path: c(hit.path),
    detections: hit.detections.map((d) => leanDetection(d, c)),
  };
  if (protocol !== undefined) unmapped["protocol"] = protocol;
  if (hit.rule !== undefined) unmapped["policy_rule"] = c(hit.rule);
  if (hit.downgradedFrom !== undefined) unmapped["downgraded_from"] = hit.downgradedFrom;
  if (hit.fingerprint !== undefined) unmapped["fingerprint"] = c(hit.fingerprint);

  return {
    activity_id: 1,
    activity_name: "Create",
    category_uid: 2,
    category_name: "Findings",
    class_uid: 2004,
    class_name: "Detection Finding",
    type_uid: 200401,
    type_name: "Detection Finding: Create",
    time,
    severity_id: severity.id,
    severity: severity.name,
    status_id: 1,
    status: "New",
    message: c(summaryOf(hit)),
    metadata: {
      version: OCSF_VERSION,
      uid: c(hit.id),
      product: { name: PRODUCT, vendor_name: VENDOR, version: VERSION },
      ...(hit.sensor?.tags !== undefined && hit.sensor.tags.length > 0 ? { labels: hit.sensor.tags.map(c) } : {}),
    },
    ...(hit.sensor ? { device: { type_id: 0, name: c(hit.sensor.id), hostname: c(hit.sensor.id), ...(hit.sensor.site !== undefined ? { region: c(hit.sensor.site) } : {}) } } : {}),
    finding_info: findingInfo,
    risk_score: hit.totalScore,
    risk_level_id: risk.id,
    risk_level: risk.name,
    ...ocsfConfidence(hit.confidence),
    evidences: [evidence],
    observables: [{ name: "evidences[0].src_endpoint.ip", type_id: 2, type: "IP Address", value: hit.ip }],
    unmapped,
  };
}

/** {@link ocsfEvent} as one line of JSON. */
export function ocsfFormat(hit: HoneypotHit, options: SiemFormatOptions = {}): string {
  return JSON.stringify(ocsfEvent(hit, options));
}

// ── Native JSON and the shared dispatcher ───────────────────────────────────

/** What a sink can be asked to send. */
export type SiemRecordFormat = "json" | "ecs" | "ocsf";

/**
 * The native record the json sinks carry: the same field set the JSON log and the syslog
 * `json` format emit, with the free text clipped.
 */
export function nativeRecord(hit: HoneypotHit, options: SiemFormatOptions = {}): Record<string, unknown> {
  const max = options.maxFieldChars ?? DEFAULT_MAX_FIELD_CHARS;
  const c = (text: string): string => clip(text, max);
  const record: Record<string, unknown> = {
    ts: hit.timestamp,
    kind: "hit",
    id: c(hit.id),
    ip: hit.ip,
    method: c(hit.method),
    path: c(hit.path),
    score: hit.score,
    totalScore: hit.totalScore,
    respondedWith: c(hit.respondedWith),
    detectors: hit.detections.map((d) => c(d.detector)),
    reasons: hit.detections.map((d) => c(d.summary)),
    proof: proven(hit),
  };
  if (hit.rule !== undefined) record["rule"] = c(hit.rule);
  if (hit.downgradedFrom !== undefined) record["downgradedFrom"] = hit.downgradedFrom;
  if (hit.fingerprint !== undefined) record["fingerprint"] = c(hit.fingerprint);
  if (hit.honeytoken !== undefined) record["honeytoken"] = { id: c(hit.honeytoken.id), kind: hit.honeytoken.kind, location: c(hit.honeytoken.location), fingerprint: c(hit.honeytoken.fingerprint) };
  if (hit.reputation !== undefined) record["reputation"] = hit.reputation.verdict;
  if (options.includeBody === true && hit.body !== undefined) record["body"] = c(hit.body);
  return record;
}

/** The record one incident becomes in `format`, as an object ready to serialise. */
export function siemRecord(format: SiemRecordFormat, hit: HoneypotHit, options: SiemFormatOptions = {}): Record<string, unknown> {
  if (format === "ecs") return ecsDocument(hit, options);
  if (format === "ocsf") return ocsfEvent(hit, options);
  return nativeRecord(hit, options);
}

/**
 * A service log event as an ECS document, for `[logging] format = "ecs"`.
 *
 * The log carries more than incidents (startup, reload, errors), so this maps whatever event
 * it is given: `kind` becomes `event.action`, a `hit` becomes `event.kind: alert` and every
 * other kind `event`, the fields ECS has a home for move there, and the rest go under
 * `hackerpot.*` unchanged.
 */
export function ecsLogEvent(event: Record<string, unknown>): Record<string, unknown> {
  const { ts, kind, ip, method, path, ...rest } = event;
  const action = typeof kind === "string" ? kind : "event";
  const doc: Record<string, unknown> = {
    "@timestamp": typeof ts === "string" ? ts : new Date().toISOString(),
    ecs: { version: ECS_VERSION },
    event: {
      kind: action === "hit" ? "alert" : "event",
      action,
      dataset: "hackerpot.log",
      module: "hackerpot",
      ...(action.endsWith("-error") ? { outcome: "failure" } : {}),
    },
    observer: { type: "honeypot", product: PRODUCT, vendor: VENDOR, version: VERSION },
  };
  if (typeof ip === "string") doc["source"] = { ip };
  const protocol = typeof method === "string" ? PROTOCOL_METHODS[method.toUpperCase()] : undefined;
  if (protocol !== undefined) {
    // A protocol honeypot records its finding where an HTTP hit has a path, which is not a URL.
    doc["network"] = { protocol };
    rest["method"] = method;
    if (path !== undefined) rest["path"] = path;
  } else {
    if (typeof method === "string") doc["http"] = { request: { method } };
    if (typeof path === "string") doc["url"] = { path };
  }
  if (Object.keys(rest).length > 0) doc["hackerpot"] = rest;
  return doc;
}
