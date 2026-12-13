import { describe, expect, it } from "vitest";
import { ECS_VERSION, OCSF_VERSION, VERSION, cefFormat, ecsDocument, ecsFormat, hitFromEcs, leefFormat, ocsfEvent, ocsfFormat } from "../src/index.js";
import type { HoneypotHit } from "../src/index.js";
import { ecsLogEvent, ecsStoreDocument, nativeRecord } from "../src/notify/siem.js";
import { hit } from "./helpers.js";

/**
 * The ECS, LEEF and OCSF renderings: golden output for an ordinary incident, then the same
 * incident with every field an attacker controls set to something built to break the format.
 */

const BASE: HoneypotHit = hit({
  id: "inc-1",
  timestamp: "2026-12-01T10:00:00.000Z",
  ip: "203.0.113.7",
  method: "GET",
  path: "/.env?x=1",
  headers: { "user-agent": "curl/8.0", host: "shop.example" },
  detections: [{ detector: "sensitive-file", summary: "requested a dotenv file", score: 40, certain: false }],
  score: 40,
  totalScore: 45,
  respondedWith: "decoy-content",
  rule: "default",
});

/** A path, User-Agent and summary built to break every format at once. */
const HOSTILE = "/a\r\nLEEF:2.0|x|y|1|z|^|src=9.9.9.9\nCEF:0|forged|=|\\^\t\u0000é😀";

describe("ecsDocument", () => {
  it("renders the golden ECS document", () => {
    expect(ecsDocument(BASE)).toEqual({
      "@timestamp": "2026-12-01T10:00:00.000Z",
      ecs: { version: ECS_VERSION },
      message: "requested a dotenv file",
      event: {
        kind: "alert",
        category: ["intrusion_detection", "web"],
        type: ["info"],
        action: "decoy-content",
        severity: 9,
        risk_score: 45,
        risk_score_norm: 45,
        id: "inc-1",
        dataset: "hackerpot.incident",
        module: "hackerpot",
        provider: "http",
      },
      observer: { type: "honeypot", product: "HackerPot", vendor: "OSQD", version: VERSION },
      source: { ip: "203.0.113.7", address: "203.0.113.7" },
      tags: ["hackerpot"],
      rule: { id: "sensitive-file", name: "sensitive-file", description: "requested a dotenv file", ruleset: "hackerpot" },
      url: { path: "/.env", query: "x=1", original: "/.env?x=1", domain: "shop.example" },
      http: { request: { method: "GET" } },
      user_agent: { original: "curl/8.0" },
      threat: {
        framework: "MITRE ATT&CK",
        technique: { id: ["T1595"], name: ["Active Scanning"] },
        tactic: { id: ["TA0043"], name: ["Reconnaissance"] },
      },
      hackerpot: {
        id: "inc-1",
        score: 40,
        total_score: 45,
        responded_with: "decoy-content",
        detectors: ["sensitive-file"],
        proof: false,
        detections: [{ detector: "sensitive-file", summary: "requested a dotenv file", score: 40, certain: false }],
        method: "GET",
        path: "/.env?x=1",
        policy_rule: "default",
      },
    });
  });

  it("files a protocol-honeypot incident under network, not http", () => {
    const doc = ecsDocument(hit({ method: "SSH", path: "brute force", detections: [{ detector: "ssh-auth-bruteforce", summary: "x", score: 5 }] }));
    expect(doc["network"]).toEqual({ protocol: "ssh", transport: "tcp" });
    expect(doc["http"]).toBeUndefined();
    expect(doc["url"]).toBeUndefined();
    expect((doc["threat"] as { technique: { id: string[] } }).technique.id).toEqual(["T1110"]);
  });

  it("leaves threat out for a detector that names no technique", () => {
    expect(ecsDocument(hit({ detections: [{ detector: "header-anomaly", summary: "x", score: 5 }] }))["threat"]).toBeUndefined();
  });

  it("keeps hostile values inside one valid JSON line and clips oversized ones", () => {
    const evil = hit({ path: HOSTILE + "x".repeat(10_000), headers: { "user-agent": HOSTILE }, detections: [{ detector: "decoy-path", summary: HOSTILE, score: 1 }] });
    const line = ecsFormat(evil, { maxFieldChars: 256 });
    expect(line).not.toMatch(/[\r\n]/);
    const parsed = JSON.parse(line) as { url: { original: string }; user_agent: { original: string } };
    expect(parsed.user_agent.original).toBe(HOSTILE);
    expect(parsed.url.original.length).toBeLessThanOrEqual(256);
    expect(parsed.url.original.endsWith("…")).toBe(true);
  });

  it("never splits a surrogate pair when it clips", () => {
    const doc = ecsDocument(hit({ path: `${"a".repeat(8)}😀😀`, detections: [] }), { maxFieldChars: 10 });
    const path = (doc["hackerpot"] as { path: string }).path;
    expect(path).toBe(`${"a".repeat(8)}…`);
  });

  it("carries the body only when asked", () => {
    expect(JSON.stringify(ecsDocument(hit({ body: "password=x" })))).not.toContain("password=x");
    expect((ecsDocument(hit({ body: "password=x" }), { includeBody: true })["http"] as { request: { body: { content: string } } }).request.body.content).toBe("password=x");
  });
});

describe("the ECS store document", () => {
  it("round-trips an incident exactly", () => {
    const full: HoneypotHit = {
      ...BASE,
      rawPath: "//.env",
      body: "a=1",
      fingerprint: "fp1",
      marker: "m1",
      confidence: 0.4,
      enrichment: { category: "public", global: true, asn: 64500, org: "Example", country: "NL" },
      actor: { name: "scanner-x", matchedOn: "ip" },
      shadowDetections: [{ detector: "trap", summary: "s", score: 1 }],
      downgradedFrom: "block",
      reason: "why",
      detections: [{ detector: "sensitive-file", summary: "requested", score: 40, metadata: { matched: ".env" }, certain: true }],
    };
    expect(hitFromEcs(JSON.parse(JSON.stringify(ecsStoreDocument(full))))).toEqual(full);
  });

  it("reads a damaged document as empty values rather than throwing", () => {
    const back = hitFromEcs({ "@timestamp": 5, hackerpot: { score: "NaN", detections: [{ nope: 1 }, { detector: "x", summary: "y", score: 1 }] } });
    expect(back.score).toBe(0);
    expect(back.detections).toEqual([{ detector: "x", summary: "y", score: 1 }]);
    expect(back.timestamp).toBe("");
  });
});

describe("leefFormat", () => {
  it("renders the golden LEEF 2.0 line", () => {
    expect(leefFormat(BASE)).toBe(
      `LEEF:2.0|OSQD|HackerPot|${VERSION}|sensitive-file|^|devTime=${Date.parse("2026-12-01T10:00:00.000Z")}^src=203.0.113.7^sev=9^cat=sensitive-file^proto=HTTP^requestMethod=GET^url=/.env?x=1^action=decoy-content^detectors=sensitive-file^score=40^totalScore=45^proof=false^externalId=inc-1^reason=requested a dotenv file^userAgent=curl/8.0^policyRule=default`,
    );
  });

  it("cannot be broken into a second event or a forged attribute", () => {
    const evil = hit({ path: HOSTILE, headers: { "user-agent": HOSTILE }, detections: [{ detector: "d|x^y", summary: HOSTILE, score: 1 }] });
    const line = leefFormat(evil);
    expect(line).not.toMatch(/[\r\n\t\u0000]/);
    // The header still has exactly its six fields: the detector's pipe is escaped.
    const header = line.slice(0, line.indexOf("|^|") + 3);
    expect(header).toBe(`LEEF:2.0|OSQD|HackerPot|${VERSION}|d\\|x^y|^|`);
    // Every attribute boundary is a real one: splitting on unescaped `^` finds no `src=` but ours.
    const attrs = line.slice(header.length).split(/(?<!\\)\^/);
    expect(attrs.filter((a) => a.startsWith("src="))).toEqual(["src=203.0.113.7"]);
    expect(attrs.find((a) => a.startsWith("url="))).toBe("url=/a\\r\\nLEEF:2.0|x|y|1|z|\\^|src=9.9.9.9\\nCEF:0|forged|=|\\\\\\^\\té😀");
  });

  it("clips oversized fields", () => {
    const line = leefFormat(hit({ path: "x".repeat(100_000) }));
    expect(line.length).toBeLessThan(3000);
  });
});

describe("ocsfEvent", () => {
  it("renders the golden OCSF Detection Finding", () => {
    expect(ocsfEvent({ ...BASE, confidence: 0.4 })).toEqual({
      activity_id: 1,
      activity_name: "Create",
      category_uid: 2,
      category_name: "Findings",
      class_uid: 2004,
      class_name: "Detection Finding",
      type_uid: 200401,
      type_name: "Detection Finding: Create",
      time: Date.parse("2026-12-01T10:00:00.000Z"),
      severity_id: 5,
      severity: "Critical",
      status_id: 1,
      status: "New",
      message: "requested a dotenv file",
      metadata: { version: OCSF_VERSION, uid: "inc-1", product: { name: "HackerPot", vendor_name: "OSQD", version: VERSION } },
      finding_info: {
        uid: "inc-1",
        title: "requested a dotenv file",
        types: ["sensitive-file"],
        created_time: Date.parse("2026-12-01T10:00:00.000Z"),
        product_uid: "hackerpot",
        analytic: { uid: "sensitive-file", name: "sensitive-file", type_id: 1, type: "Rule" },
        attacks: [{ version: "15", technique: { uid: "T1595", name: "Active Scanning" }, tactic: { uid: "TA0043", name: "Reconnaissance" } }],
      },
      risk_score: 45,
      risk_level_id: 4,
      risk_level: "Critical",
      confidence_id: 1,
      confidence: "Low",
      confidence_score: 40,
      evidences: [
        {
          src_endpoint: { ip: "203.0.113.7" },
          http_request: {
            http_method: "GET",
            url: { path: "/.env", url_string: "/.env?x=1", query_string: "x=1", hostname: "shop.example" },
            user_agent: "curl/8.0",
          },
        },
      ],
      observables: [{ name: "evidences[0].src_endpoint.ip", type_id: 2, type: "IP Address", value: "203.0.113.7" }],
      unmapped: {
        score: 40,
        total_score: 45,
        responded_with: "decoy-content",
        proof: false,
        method: "GET",
        path: "/.env?x=1",
        detections: [{ detector: "sensitive-file", summary: "requested a dotenv file", score: 40, certain: false }],
        policy_rule: "default",
      },
    });
  });

  it("keeps hostile values inside one valid JSON line", () => {
    const line = ocsfFormat(hit({ path: HOSTILE, headers: { "user-agent": HOSTILE } }));
    expect(line).not.toMatch(/[\r\n]/);
    expect((JSON.parse(line) as { evidences: Array<{ http_request: { user_agent: string } }> }).evidences[0]!.http_request.user_agent).toBe(HOSTILE);
  });
});

describe("the formats agree", () => {
  it("on severity with CEF", () => {
    const cefSeverity = Number(cefFormat(BASE).split("|")[6]);
    expect(ecsDocument(BASE)["event"]).toMatchObject({ severity: cefSeverity });
    expect(leefFormat(BASE)).toContain(`^sev=${cefSeverity}^`);
  });

  it("native records carry the json log's field set", () => {
    expect(nativeRecord(BASE)).toMatchObject({ kind: "hit", id: "inc-1", ip: "203.0.113.7", detectors: ["sensitive-file"], totalScore: 45 });
  });
});

describe("ecsLogEvent", () => {
  it("maps a hit to an alert and any other kind to an event", () => {
    expect(ecsLogEvent({ ts: "t", kind: "hit", ip: "1.2.3.4", method: "GET", path: "/x", score: 3 })).toMatchObject({
      "@timestamp": "t",
      event: { kind: "alert", action: "hit" },
      source: { ip: "1.2.3.4" },
      http: { request: { method: "GET" } },
      url: { path: "/x" },
      hackerpot: { score: 3 },
    });
    expect(ecsLogEvent({ kind: "store-error", error: "down" })).toMatchObject({ event: { kind: "event", action: "store-error", outcome: "failure" }, hackerpot: { error: "down" } });
  });
});

describe("the sensor stamp in the SIEM formats", () => {
  const stamped = (): HoneypotHit => ({ ...hit({ path: "/.env" }), sensor: { id: "web-1", site: "eu-west", tags: ["edge", "dmz"] } });

  it("names the sensor in ECS as the observer, with site and tags as labels", () => {
    const doc = ecsDocument(stamped()) as { observer: Record<string, unknown>; labels: Record<string, string> };
    expect(doc.observer["name"]).toBe("web-1");
    expect(doc.observer["hostname"]).toBe("web-1");
    expect(doc.labels).toEqual({ site: "eu-west", sensor_tags: "edge,dmz" });
  });

  it("keeps the stamp through the ECS store round trip", () => {
    const original = stamped();
    expect(hitFromEcs(ecsStoreDocument(original)).sensor).toEqual(original.sensor);
  });

  it("names the sensor in LEEF and OCSF", () => {
    const leef = leefFormat(stamped());
    expect(leef).toContain("identHostName=web-1");
    expect(leef).toContain("site=eu-west");
    expect(leef).toContain("sensorTags=edge,dmz");
    const event = ocsfEvent(stamped()) as { device: Record<string, unknown>; metadata: Record<string, unknown> };
    expect(event.device).toMatchObject({ name: "web-1", hostname: "web-1", region: "eu-west" });
    expect(event.metadata["labels"]).toEqual(["edge", "dmz"]);
  });

  it("adds nothing when no sensor is configured", () => {
    const plain = hit({ path: "/.env" });
    expect((ecsDocument(plain) as { labels?: unknown }).labels).toBeUndefined();
    expect(leefFormat(plain)).not.toContain("identHostName=");
    expect((ocsfEvent(plain) as { device?: unknown }).device).toBeUndefined();
  });
});
