/**
 * The output formats every captured value is written through: CEF and LEEF (line-framed), ECS,
 * OCSF and the native record (JSON), the syslog envelope and its framing, and the STIX and MISP
 * intel exports.
 *
 * Every string field of a hit is treated as hostile here, the operator's own (detector names,
 * sensor stamp) included: a formatter's escaping must not depend on which fields happen to be
 * attacker-controlled today.
 *
 * An input is a hit written as fields separated by U+0001, so mutations land inside fields and
 * across their boundaries alike.
 */
import { isIP } from "node:net";
import { buildMispEvent, buildMispFeed } from "../../../src/intel/misp.js";
import { collectObservations, resolveIntelExportOptions } from "../../../src/intel/observations.js";
import { buildStixBundle } from "../../../src/intel/stix.js";
import { cefFormat, syslogLine } from "../../../src/notify/formats.js";
import { ecsFormat, leefFormat, ocsfFormat, siemRecord } from "../../../src/notify/siem.js";
import { SyslogSink, type SyslogMessageFormat } from "../../../src/notify/syslog.js";
import type { HoneypotHit } from "../../../src/types.js";
import { check, type FuzzTarget, hash32, InvariantError, mutate } from "../harness.js";

const SEP = "\u0001";

/** A hit from fields: path, user-agent, summary, detector, method, body, ip, sensor, site, tenant, rule, timestamp, score. */
export function hitOf(input: string): HoneypotHit {
  const f = input.split(SEP);
  const field = (i: number, fallback: string): string => f[i] ?? fallback;
  // Scores come from the engine and are always finite; the strings around them are what is fuzzed.
  const parsedScore = Number(field(12, "10"));
  const score = Number.isFinite(parsedScore) ? parsedScore : 0;
  const detectors = field(3, "decoy-path").split(",");
  const hit: HoneypotHit = {
    id: `fuzz-${hash32(input).toString(16)}`,
    timestamp: field(11, "2026-12-13T10:00:00.000Z"),
    ip: field(6, "203.0.113.9"),
    method: field(4, "GET"),
    path: field(0, "/"),
    headers: { "user-agent": field(1, "curl/8.4.0"), host: field(9, "example.com") },
    body: f[5],
    detections: detectors.map((detector, i) => ({ detector, summary: i === 0 ? field(2, "probe") : `${field(2, "probe")} #${i}`, score, certain: i % 2 === 0 })),
    score,
    totalScore: score * 2,
    respondedWith: field(13, "tarpit"),
    rule: f[10],
    fingerprint: field(14, "abcdef0123456789"),
    sensor: { id: field(7, "edge-1"), site: f[8], tenant: f[9], tags: f[15] === undefined ? undefined : f[15].split(",") },
  };
  return hit;
}

const SEEDS = [
  ["/.env", "curl/8.4.0", "probe for a bait path /.env", "decoy-path", "GET", "", "203.0.113.9", "edge-1", "eu-west", "acme", "default", "2026-12-13T10:00:00.000Z", "15", "tarpit", "fp1", "edge,dmz"].join(SEP),
  ["/a|b\\c=d^e", "Mozilla/5.0 (X11)\r\nCEF:0|forged|", "summary with | pipes ^ carets = equals \\ backslashes", "scanner-signature,payload-injection", "POST", "{\"a\":\"\\u0000\"}\n\n", "2001:db8::1", "sensor|1", "site^x", "t=1", "rule\nx", "2026-12-13T10:00:00Z", "45", "block"].join(SEP),
  ["/\u2028\u2029\u0085", "\u001b[31mred\u001b[0m", "\ud800 lone \udfff", "x", "\u0000", "\u{1f600}".repeat(400), "::ffff:192.0.2.1", "", "", "", "", "not a date", "NaN"].join(SEP),
  ["/" + "é".repeat(3000), "ua", "s", "d1,d2,d3,d4,d5,d6,d7,d8,d9,d10,d11,d12", "GET", "b".repeat(5000), "198.51.100.1", "s", "", "", "", "+275760-09-13T00:00:00.000Z", "1e308"].join(SEP),
];

const DICTIONARY = [SEP, "|", "^", "=", "\\", "\r", "\n", "\r\n", "\t", "\u0000", "\u007f", "\u2028", '"', "'", "{", "}", "[", "]", "\ud83d", "\ude00", "é", "CEF:0|", "LEEF:2.0|", "<13>", "1e308", "-0", "Infinity"];

/** C0 controls and DEL: what a line-framed format must never carry raw. */
const RAW_CONTROL = /[\u0000-\u001f\u007f]/;

/** `text` split on `separator` where it is not escaped by a backslash. */
function splitUnescaped(text: string, separator: string): string[] {
  const out: string[] = [];
  let current = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "\\") {
      current += ch + (text[i + 1] ?? "");
      i += 1;
    } else if (ch === separator) {
      out.push(current);
      current = "";
    } else current += ch;
  }
  out.push(current);
  return out;
}

/** The first `count` pipe-ended header fields and the rest of the line, or undefined if short. */
function headerFields(line: string, count: number): string[] | undefined {
  const fields: string[] = [];
  let current = "";
  let i = 0;
  for (; i < line.length && fields.length < count; i++) {
    const ch = line[i]!;
    if (ch === "\\") {
      current += ch + (line[i + 1] ?? "");
      i += 1;
    } else if (ch === "|") {
      fields.push(current);
      current = "";
    } else current += ch;
  }
  return fields.length === count ? [...fields, line.slice(i)] : undefined;
}

function checkJson(text: string, what: string): void {
  check(!/[\r\n]/.test(text), `${what} is more than one line`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new InvariantError(`${what} is not valid JSON: ${(error as Error).message}`);
  }
  check(parsed !== null && typeof parsed === "object", `${what} is not a JSON object`);
}

export const siemTarget: FuzzTarget = {
  name: "siem",
  description: "CEF, LEEF, ECS, OCSF and native records: one line, no raw control characters, valid JSON, delimiters escaped",
  budgetMs: 250,
  generate: (rand) => mutate(rand, SEEDS, { dictionary: DICTIONARY, maxLength: 24_000 }),
  run(input) {
    const hit = hitOf(input);
    for (const [name, line] of [
      ["CEF", cefFormat(hit)],
      ["LEEF", leefFormat(hit, { includeBody: true })],
    ] as const) {
      check(!RAW_CONTROL.test(line), `${name} line carries a raw control character`);
    }
    // CEF: seven header fields, each ended by an unescaped pipe, then the extension.
    const cef = headerFields(cefFormat(hit), 7);
    check(cef !== undefined && cef[0] === "CEF:0" && /^\d+$/.test(cef[6]!), "CEF header fields shifted");
    // LEEF: six header fields, the last declaring `^`, then attributes split on an unescaped `^`.
    const leef = leefFormat(hit, { includeBody: true });
    const head = headerFields(leef, 6);
    check(head !== undefined && head[0] === "LEEF:2.0" && head[5] === "^", "LEEF header fields shifted");
    for (const attribute of splitUnescaped(head![6]!, "^")) check(/^[A-Za-z]+=/.test(attribute), `LEEF attribute without a key: ${JSON.stringify(attribute.slice(0, 40))}`);
    checkJson(ecsFormat(hit, { includeBody: true }), "ECS document");
    checkJson(ocsfFormat(hit, { includeBody: true }), "OCSF event");
    for (const format of ["json", "ecs", "ocsf"] as const) checkJson(JSON.stringify(siemRecord(format, hit)), `${format} record`);
    check(!/[\r\n]/.test(syslogLine(hit)), "syslog envelope is more than one line");
  },
};

interface SyslogContext {
  sinks: Array<{ format: SyslogMessageFormat; maxBytes: number; sink: SyslogSink; lines: string[] }>;
}

export const syslogTarget: FuzzTarget<SyslogContext> = {
  name: "syslog",
  description: "Syslog framing: one message per line, within max_bytes, valid UTF-8, JSON formats still JSON when they fit",
  budgetMs: 500,
  generate: (rand) => mutate(rand, SEEDS, { dictionary: DICTIONARY, maxLength: 24_000 }),
  setup() {
    const sinks: SyslogContext["sinks"] = [];
    for (const format of ["cef", "leef", "json", "text", "ecs", "ocsf"] as const) {
      for (const maxBytes of [480, 2048, 8192]) {
        if ((format === "ecs" || format === "ocsf") && maxBytes < 2048) continue;
        const lines: string[] = [];
        const sink = new SyslogSink({ host: "127.0.0.1", protocol: "udp", format, maxBytes, includeBody: true, onError: (error) => lines.push(`!error ${String(error)}`) });
        // Capture instead of sending: framing is what is under test, not the network.
        (sink as unknown as { sendUdp(line: string): void }).sendUdp = (line: string) => lines.push(line);
        sinks.push({ format, maxBytes, sink, lines });
      }
    }
    return { sinks };
  },
  run(input, ctx) {
    const hit = hitOf(input);
    for (const entry of ctx.sinks) {
      entry.lines.length = 0;
      entry.sink.send(hit);
      entry.sink.sendMessage(`operator log: ${hit.path}`, hit.timestamp);
      for (const line of entry.lines) {
        check(!line.startsWith("!error"), `${entry.format} sink failed: ${line}`);
        check(!/[\r\n]/.test(line), `${entry.format} message is more than one line`);
        const bytes = Buffer.from(line, "utf8");
        check(bytes.length <= entry.maxBytes, `${entry.format} message is ${bytes.length} bytes, over ${entry.maxBytes}`);
        check(!line.includes("\ufffd") || input.includes("\ufffd") || /[\ud800-\udfff]/.test(input), `${entry.format} truncation split a UTF-8 character`);
      }
      // A structured message must still parse after framing. Only an incident with dozens of
      // detections may overrun (documented in SyslogSink.render), so the check is held to
      // incidents with a few, and the fields no formatter clips to real sizes: the address
      // parses as one, and ids, timestamps, action and rule names and the sensor stamp are the
      // engine's or the operator's, not the client's.
      const ordinary = hit.detections.length <= 4 && isIP(hit.ip) !== 0 && JSON.stringify(hit.sensor ?? {}).length <= 100 && hit.id.length <= 40 && hit.timestamp.length <= 30 && hit.respondedWith.length <= 32 && (hit.rule ?? "").length <= 64 && (hit.fingerprint ?? "").length <= 64 && JSON.stringify(hit.headers).length <= 200;
      if ((entry.format === "ecs" || entry.format === "ocsf" || entry.format === "json") && ordinary && entry.lines[0] !== undefined) {
        const line = entry.lines[0];
        const message = line.slice(line.indexOf(" hackerpot: ") + " hackerpot: ".length);
        checkJson(message, `${entry.format} syslog message (max_bytes ${entry.maxBytes})`);
      }
    }
  },
};

const INTEL_SEEDS = [
  ["203.0.113.9|2026-12-13T10:00:00.000Z|15|decoy-path,scanner-signature|0.5", "2001:db8::1|2026-12-12T10:00:00Z|60|honeytoken|1", "::ffff:198.51.100.2|2026-12-11T00:00:00Z|5|x y,ok-name|0"].join("\u0002"),
  ["10.0.0.1|+275760-09-13T00:00:00.000Z|1e308|a|2", "10.0.0.1|-271821-04-20T00:00:00.000Z|1e308|b|", "fe80::1%eth0|2026-01-01|NaN||"].join("\u0002"),
  ["not-an-ip|2026|1|d|1", "1.2.3.4|garbage|1|d|1", "1.2.3.4|2026-12-13T10:00:00Z|-5|__proto__,constructor|0.9"].join("\u0002"),
];

/** Hits for the intel exports: records separated by U+0002, fields `ip|timestamp|score|detectors|confidence`. */
function intelHits(input: string): HoneypotHit[] {
  return input.split("\u0002").map((record, i) => {
    const [ip = "", timestamp = "", score = "0", detectors = "", confidence = ""] = record.split("|");
    return {
      id: `h${i}`,
      timestamp,
      ip,
      method: "GET",
      path: "/",
      headers: {},
      detections: detectors.split(",").map((detector) => ({ detector, summary: "s", score: Number(score), certain: confidence === "1" })),
      score: Number(score),
      totalScore: Number(score),
      respondedWith: "tarpit",
      ...(confidence !== "" ? { confidence: Number(confidence) } : {}),
    } as HoneypotHit;
  });
}

export const intelTarget: FuzzTarget = {
  name: "intel",
  description: "STIX 2.1 and MISP exports from damaged hit records: no throw, valid JSON, only parsed addresses and well-formed patterns",
  budgetMs: 500,
  generate: (rand) => mutate(rand, INTEL_SEEDS, { dictionary: ["\u0002", "|", ",", ":", ".", "::", "%", "'", "]", "1e308", "-1", "NaN", "Z", "+275760", "T"], maxLength: 8_192 }),
  run(input) {
    const hits = intelHits(input);
    const sources = collectObservations(hits);
    const options = resolveIntelExportOptions({ sensorName: "fuzz-sensor" });
    const bundle = buildStixBundle(sources, options);
    const text = JSON.stringify(bundle);
    checkJson(text, "STIX bundle");
    for (const object of bundle.objects) {
      if (object.type !== "indicator") continue;
      check(/^\[ipv[46]-addr:value = '[0-9A-Fa-f.:%A-Za-z-]+'\]$/.test(String(object["pattern"])), `malformed STIX pattern ${String(object["pattern"]).slice(0, 80)}`);
      for (const key of ["created", "modified", "valid_from", "valid_until"]) check(!Number.isNaN(Date.parse(String(object[key]))), `indicator ${key} is not a date`);
      check(typeof object["confidence"] === "number" && Number.isFinite(object["confidence"]), "indicator confidence is not a finite number");
    }
    const event = buildMispEvent(sources, options);
    checkJson(JSON.stringify(event), "MISP event");
    for (const attribute of event.Event.Attribute) check(/^-?\d+$/.test(attribute.timestamp), `MISP timestamp ${attribute.timestamp} is not an integer`);
    const feed = buildMispFeed(sources, options);
    checkJson(JSON.stringify(feed), "MISP feed");
  },
};
