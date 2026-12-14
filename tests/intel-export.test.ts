import { describe, expect, it } from "vitest";
import {
  DETECTOR_ATTACK_TECHNIQUES,
  TLP_MARKING_IDS,
  buildMispEvent,
  buildMispFeed,
  buildStixBundle,
  collectObservations,
  resolveIntelExportOptions,
  stixConfidence,
  type StixObject,
} from "../src/index.js";
import { buildDetectors, defaultConfig } from "../src/config/index.js";
import { uuidv5 } from "../src/internal/uuid.js";
import { hit } from "./helpers.js";

/**
 * The STIX 2.1 and MISP builders: structure checked against the specification rules that can be
 * checked locally, ids that do not move between exports, and the confidence and `to_ids` rules
 * the documentation states.
 */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const STIX_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PATTERN = /^\[(ipv4-addr|ipv6-addr):value = '([0-9a-fA-F.:]+)'\]$/;

const options = resolveIntelExportOptions({ sensorName: "sensor-1" });

const hits = [
  hit({ ip: "203.0.113.7", timestamp: "2026-11-01T10:00:00.000Z", score: 10, detections: [{ detector: "decoy-path", summary: "probe", score: 10 }] }),
  hit({ ip: "203.0.113.7", timestamp: "2026-11-02T11:30:00.123Z", score: 30, detections: [{ detector: "payload-injection", summary: "sqli", score: 30 }] }),
  hit({ ip: "::ffff:198.51.100.9", timestamp: "2026-11-03T08:00:00Z", score: 50, detections: [{ detector: "honeytoken", summary: "replayed", score: 50, certain: true }] }),
  hit({ ip: "2001:DB8::5", timestamp: "2026-11-04T08:00:00.000Z", score: 2, detections: [{ detector: "jwt-weakness", summary: "alg none", score: 2 }] }),
];

/** The STIX 2.1 rules a bundle can be checked against without a validator library. */
function validateBundle(bundle: { type: string; id: string; objects: StixObject[] }): string[] {
  const problems: string[] = [];
  const fail = (object: StixObject | undefined, message: string): void => void problems.push(`${object?.id ?? "bundle"}: ${message}`);
  if (bundle.type !== "bundle") fail(undefined, "type is not bundle");
  if (!/^bundle--/.test(bundle.id) || !UUID.test(bundle.id.slice(8))) fail(undefined, "bad bundle id");
  const ids = new Set(bundle.objects.map((o) => o.id));
  if (ids.size !== bundle.objects.length) fail(undefined, "duplicate object ids");
  const refOk = (ref: unknown): boolean => typeof ref === "string" && (ids.has(ref) || ref.startsWith("marking-definition--"));
  for (const o of bundle.objects) {
    const [prefix, uuid] = o.id.split("--");
    if (prefix !== o.type || !uuid || !UUID.test(uuid)) fail(o, "id is not <type>--<uuid>");
    if (o["spec_version"] !== "2.1") fail(o, "spec_version is not 2.1");
    if (typeof o["created"] !== "string" || !STIX_TIMESTAMP.test(o["created"])) fail(o, "created is not a millisecond UTC timestamp");
    if (o.type !== "marking-definition") {
      if (typeof o["modified"] !== "string" || !STIX_TIMESTAMP.test(o["modified"])) fail(o, "modified is not a millisecond UTC timestamp");
      else if (o["modified"] < (o["created"] as string)) fail(o, "modified precedes created");
    }
    for (const ref of (o["object_marking_refs"] as unknown[] | undefined) ?? []) if (!ids.has(ref as string)) fail(o, `marking ${String(ref)} is not in the bundle`);
    if (o["created_by_ref"] !== undefined && !refOk(o["created_by_ref"])) fail(o, "created_by_ref does not resolve");
    switch (o.type) {
      case "identity":
      case "attack-pattern":
        if (typeof o["name"] !== "string" || o["name"] === "") fail(o, "name is required");
        break;
      case "indicator": {
        const match = PATTERN.exec(String(o["pattern"]));
        if (!match) fail(o, `pattern ${String(o["pattern"])} is not an address comparison`);
        if (o["pattern_type"] !== "stix") fail(o, "pattern_type is not stix");
        if (!STIX_TIMESTAMP.test(String(o["valid_from"]))) fail(o, "valid_from");
        if (!STIX_TIMESTAMP.test(String(o["valid_until"])) || String(o["valid_until"]) <= String(o["valid_from"])) fail(o, "valid_until must follow valid_from");
        const confidence = o["confidence"] as number;
        if (!Number.isInteger(confidence) || confidence < 0 || confidence > 100) fail(o, "confidence out of range");
        const types = o["indicator_types"] as string[];
        if (!Array.isArray(types) || types.some((t) => !["malicious-activity", "anomalous-activity"].includes(t))) fail(o, "indicator_types");
        break;
      }
      case "sighting":
        if (!refOk(o["sighting_of_ref"])) fail(o, "sighting_of_ref does not resolve");
        if (String(o["last_seen"]) < String(o["first_seen"])) fail(o, "last_seen precedes first_seen");
        if (!Number.isInteger(o["count"]) || (o["count"] as number) < 0 || (o["count"] as number) > 999_999_999) fail(o, "count out of range");
        for (const ref of o["where_sighted_refs"] as string[]) if (!refOk(ref) || !ref.startsWith("identity--")) fail(o, "where_sighted_refs");
        break;
      case "relationship":
        if (typeof o["relationship_type"] !== "string") fail(o, "relationship_type");
        if (!refOk(o["source_ref"]) || !refOk(o["target_ref"])) fail(o, "relationship refs do not resolve");
        break;
      case "marking-definition":
        break;
      default:
        fail(o, `unexpected type ${o.type}`);
    }
  }
  return problems;
}

describe("collecting observations", () => {
  it("aggregates per address, normalises the address and keeps the strongest certainty", () => {
    const sources = collectObservations(hits);
    expect(sources.map((s) => s.ip)).toEqual(["198.51.100.9", "203.0.113.7", "2001:db8::5"]);
    const repeat = sources.find((s) => s.ip === "203.0.113.7")!;
    expect(repeat).toMatchObject({ score: 40, incidents: 2, detectors: ["decoy-path", "payload-injection"], firstSeen: "2026-11-01T10:00:00.000Z", lastSeen: "2026-11-02T11:30:00.123Z", certainty: "strong" });
    expect(sources[0]!.certainty).toBe("certain");
  });

  it("skips damaged records instead of letting them poison the export", () => {
    const sources = collectObservations([
      hit({ ip: "not an address" }),
      hit({ ip: "203.0.113.1", timestamp: "yesterday" }),
      hit({ ip: "203.0.113.2", score: Number.NaN, detections: [null as never, { detector: "<script>", summary: "x", score: 1 }] }),
    ]);
    expect(sources).toHaveLength(1);
    expect(sources[0]).toMatchObject({ ip: "203.0.113.2", score: 0, detectors: [] });
  });

  it("filters by score and caps the number of sources", () => {
    expect(collectObservations(hits, { minScore: 40 }).map((s) => s.ip)).toEqual(["198.51.100.9", "203.0.113.7"]);
    expect(collectObservations(hits, { maxSources: 1 })).toHaveLength(1);
  });
});

describe("the STIX 2.1 bundle", () => {
  it("passes the structural rules of the specification", () => {
    const bundle = buildStixBundle(collectObservations(hits), options);
    expect(validateBundle(bundle)).toEqual([]);
    const types = bundle.objects.map((o) => o.type);
    expect(types.filter((t) => t === "indicator")).toHaveLength(3);
    expect(types.filter((t) => t === "sighting")).toHaveLength(3);
    expect(types[0]).toBe("marking-definition");
    expect(types[1]).toBe("identity");
  });

  // Found by the fuzzer (tests/fuzz/corpus/intel): a record dated near the last instant a Date
  // holds pushed valid_until past it, and toISOString threw out of the whole export.
  it("exports a record dated at the end of time instead of throwing", () => {
    const last = [hit({ ip: "192.0.2.10", timestamp: "+275760-09-13T00:00:00.000Z", score: 10, detections: [{ detector: "decoy-path", summary: "probe", score: 10 }] })];
    const bundle = buildStixBundle(collectObservations(last), options);
    const indicator = bundle.objects.find((o) => o.type === "indicator")!;
    expect(indicator["valid_until"]).toBe("+275760-09-13T00:00:00.000Z");
  });

  it("writes IPv4 and IPv6 patterns, valid_until as last seen plus the TTL", () => {
    const bundle = buildStixBundle(collectObservations(hits), { ...options, indicatorTtlSeconds: 3600 });
    const indicators = bundle.objects.filter((o) => o.type === "indicator");
    expect(indicators.map((o) => o["pattern"])).toEqual(["[ipv4-addr:value = '198.51.100.9']", "[ipv4-addr:value = '203.0.113.7']", "[ipv6-addr:value = '2001:db8::5']"]);
    const repeat = indicators[1]!;
    expect(repeat["valid_from"]).toBe("2026-11-01T10:00:00.000Z");
    expect(repeat["valid_until"]).toBe("2026-11-02T12:30:00.123Z");
  });

  it("gives every object a stable id, so a re-export is the same objects", () => {
    const first = buildStixBundle(collectObservations(hits), options);
    const second = buildStixBundle(collectObservations([...hits].reverse()), options);
    expect(second).toEqual(first);
    expect(first.objects[1]!.id).toBe(`identity--${uuidv5("identity:sensor-1")}`);
    // A different sensor publishes different indicators for the same address.
    const other = buildStixBundle(collectObservations(hits), { ...options, sensorName: "sensor-2" });
    expect(other.objects.find((o) => o.type === "indicator")!.id).not.toBe(first.objects.find((o) => o.type === "indicator")!.id);
  });

  it("updates an indicator in place when its source is seen again", () => {
    const before = buildStixBundle(collectObservations(hits), options).objects.find((o) => o["pattern"] === "[ipv4-addr:value = '203.0.113.7']")!;
    const later = [...hits, hit({ ip: "203.0.113.7", timestamp: "2026-11-09T00:00:00.000Z", score: 5 })];
    const after = buildStixBundle(collectObservations(later), options).objects.find((o) => o["pattern"] === "[ipv4-addr:value = '203.0.113.7']")!;
    expect(after.id).toBe(before.id);
    expect(after["created"]).toBe(before["created"]);
    expect(after["modified"]).toBe("2026-11-09T00:00:00.000Z");
  });

  it("marks everything with the configured TLP 2.0 marking definition", () => {
    for (const tlp of ["clear", "green", "amber", "amber+strict", "red"] as const) {
      const bundle = buildStixBundle(collectObservations(hits), { ...options, tlp });
      const marking = bundle.objects[0]!;
      expect(marking.id).toBe(TLP_MARKING_IDS[tlp]);
      expect(marking["name"]).toBe(`TLP:${tlp.toUpperCase()}`);
      for (const o of bundle.objects.filter((x) => x.type === "indicator" || x.type === "sighting")) expect(o["object_marking_refs"]).toEqual([TLP_MARKING_IDS[tlp]]);
    }
    expect(TLP_MARKING_IDS.amber).toBe("marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421");
  });

  it("derives confidence from certainty and score, and only proof reaches 95", () => {
    expect(stixConfidence({ certainty: "certain", score: 1 })).toBe(95);
    expect(stixConfidence({ certainty: "weak", score: 0 })).toBe(20);
    expect(stixConfidence({ certainty: "moderate", score: 25 })).toBe(50);
    expect(stixConfidence({ certainty: "strong", score: 10_000 })).toBe(85);
    const bundle = buildStixBundle(collectObservations(hits), options);
    const byPattern = (ip: string): StixObject => bundle.objects.find((o) => o["pattern"] === `[${ip.includes(":") ? "ipv6" : "ipv4"}-addr:value = '${ip}']`)!;
    expect(byPattern("198.51.100.9")["indicator_types"]).toEqual(["malicious-activity"]);
    expect(byPattern("2001:db8::5")["indicator_types"]).toEqual(["anomalous-activity"]);
  });

  it("links only mapped detectors to ATT&CK techniques", () => {
    const bundle = buildStixBundle(collectObservations(hits), options);
    const patterns = bundle.objects.filter((o) => o.type === "attack-pattern");
    expect(patterns.map((o) => (o["external_references"] as Array<{ external_id: string }>)[0]!.external_id)).toEqual(["T1190", "T1595.003"]);
    const relationships = bundle.objects.filter((o) => o.type === "relationship");
    expect(relationships).toHaveLength(2);
    expect(relationships.every((r) => r["relationship_type"] === "indicates")).toBe(true);
  });

  it("maps only detectors that exist", () => {
    const known = new Set(buildDetectors(defaultConfig()).map((d) => d.id));
    const protocolFindings = ["ssh-scan", "ftp-scan", "telnet-scan", "ssh-auth-bruteforce", "ftp-auth-bruteforce", "telnet-auth-bruteforce", "smtp-auth-bruteforce"];
    for (const detector of Object.keys(DETECTOR_ATTACK_TECHNIQUES)) {
      expect(known.has(detector) || protocolFindings.includes(detector), detector).toBe(true);
    }
  });

  it("is a valid, empty bundle when nothing was observed", () => {
    const bundle = buildStixBundle([], options);
    expect(validateBundle(bundle)).toEqual([]);
    expect(bundle.objects.map((o) => o.type)).toEqual(["marking-definition", "identity"]);
  });
});

describe("export options", () => {
  it("refuses values that would produce an invalid export", () => {
    expect(() => resolveIntelExportOptions({ indicatorTtlSeconds: 0 })).toThrow(RangeError);
    expect(() => resolveIntelExportOptions({ indicatorTtlSeconds: Number.NaN })).toThrow(RangeError);
    expect(() => resolveIntelExportOptions({ sensorName: " " })).toThrow(RangeError);
    expect(() => resolveIntelExportOptions({ tlp: "white" as never })).toThrow(RangeError);
    expect(resolveIntelExportOptions()).toEqual({ sensorName: "hackerpot", tlp: "amber", indicatorTtlSeconds: 2_592_000, minScore: 0, toIdsScore: 40, taxii: false });
  });
});

describe("the MISP event", () => {
  it("lists each address as ip-src, with to_ids only at or above the threshold", () => {
    const { Event } = buildMispEvent(collectObservations(hits), options);
    expect(UUID.test(Event.uuid)).toBe(true);
    expect(Event.Tag).toEqual([{ name: "tlp:amber", colour: "#ffc000" }]);
    expect(Event.distribution).toBe("0");
    expect(Event.threat_level_id).toBe("1");
    expect(Event.date).toBe("2026-11-01");
    expect(Event.timestamp).toBe(String(Date.parse("2026-11-04T08:00:00.000Z") / 1000));
    const byValue = Object.fromEntries(Event.Attribute.map((a) => [a.value, a]));
    expect(byValue["198.51.100.9"]!.to_ids).toBe(true);
    expect(byValue["203.0.113.7"]!.to_ids).toBe(true);
    expect(byValue["2001:db8::5"]!.to_ids).toBe(false);
    for (const attribute of Event.Attribute) {
      expect(attribute).toMatchObject({ type: "ip-src", category: "Network activity", distribution: "5" });
      expect(attribute.comment).toContain(`first seen ${attribute.first_seen}, last seen ${attribute.last_seen}`);
    }
    expect(byValue["203.0.113.7"]!.Tag.map((t) => t.name)).toEqual([
      'hackerpot:detector="decoy-path"',
      'hackerpot:detector="payload-injection"',
      'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"',
      'misp-galaxy:mitre-attack-pattern="Wordlist Scanning - T1595.003"',
    ]);
  });

  it("keeps the event and attribute uuids across exports", () => {
    const first = buildMispEvent(collectObservations(hits), options);
    const second = buildMispEvent(collectObservations([...hits].reverse()), options);
    expect(second).toEqual(first);
  });

  it("follows the TLP with the distribution", () => {
    expect(buildMispEvent([], { ...options, tlp: "clear" }).Event.distribution).toBe("3");
    expect(buildMispEvent([], { ...options, tlp: "green" }).Event.distribution).toBe("1");
    expect(buildMispEvent([], { ...options, tlp: "red" }).Event.distribution).toBe("0");
  });

  it("lays out a static feed: a manifest keyed by event uuid, the event, and hashes", () => {
    const feed = buildMispFeed(collectObservations(hits), options);
    const [uuid] = Object.keys(feed.manifest);
    expect(feed.events.map((e) => e.uuid)).toEqual([uuid]);
    expect(feed.manifest[uuid!]).toMatchObject({ info: feed.events[0]!.event.Event.info, Orgc: { name: "sensor-1" }, Tag: [{ name: "tlp:amber" }] });
    expect(feed.hashes.trim().split("\n")).toHaveLength(3);
    for (const line of feed.hashes.trim().split("\n")) expect(line).toMatch(new RegExp(`^[0-9a-f]{32},${uuid}$`));
  });
});
