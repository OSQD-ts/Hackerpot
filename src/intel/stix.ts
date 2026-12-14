/**
 * STIX 2.1: this sensor's observations as objects a threat-intel platform imports directly.
 *
 * Pure: observations in, objects out, no I/O and no clock. Every id is a name-based UUID
 * (sensor plus address), so exporting the same store twice yields the same objects, and an
 * address seen again later is the same indicator with a newer `modified` rather than a second
 * indicator. That is what lets a TAXII consumer poll without accumulating duplicates.
 *
 * Per source address the bundle carries an `indicator` (the address as a STIX pattern, valid
 * from first sight until last sight plus the configured TTL), a `sighting` of it by the sensor's
 * `identity` (first and last seen, how many incidents), and an `indicates` relationship to each
 * ATT&CK technique the detectors honestly evidence (see `techniques.ts`). Everything is marked
 * with one TLP 2.0 marking definition.
 */
import { createHash } from "node:crypto";
import { uuidv5 } from "../internal/uuid.js";
import type { ObservedSource, ResolvedIntelExportOptions, TlpLevel } from "./observations.js";
import { techniquesFor, techniqueUrl, type AttackTechnique } from "./techniques.js";

/** The OASIS TLP 2.0 extension every TLP 2.0 marking definition carries. */
export const TLP_2_EXTENSION_ID = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d";

/**
 * The standard TLP 2.0 marking-definition ids, as published by OASIS in
 * cti-stix-common-objects (extension-definition-specifications/tlp-2.0). Public so a consumer
 * can filter on them without copying the UUIDs out of the documentation.
 */
export const TLP_MARKING_IDS: Readonly<Record<TlpLevel, string>> = Object.freeze({
  clear: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
  green: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
  amber: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
  "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
  red: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
});

/**
 * `created`/`modified` for the objects whose content never depends on traffic: the identity and
 * the attack patterns. A fixed instant, so they are byte-identical on every export.
 */
const STATIC_TIMESTAMP = "2024-01-01T00:00:00.000Z";

/** Largest `count` a STIX sighting may carry. */
const MAX_SIGHTING_COUNT = 999_999_999;

/** The largest time value a `Date` represents (ECMA-262 §21.4.1.1). */
const MAX_DATE_MS = 8.64e15;

export type StixObject = { type: string; id: string } & Record<string, unknown>;

export interface StixBundle {
  type: "bundle";
  id: string;
  objects: StixObject[];
}

/** The TLP 2.0 marking-definition object, exactly as OASIS publishes it. */
export function tlpMarkingDefinition(tlp: TlpLevel): StixObject {
  return {
    type: "marking-definition",
    spec_version: "2.1",
    id: TLP_MARKING_IDS[tlp],
    created: "2022-10-01T00:00:00.000Z",
    name: `TLP:${tlp.toUpperCase()}`,
    extensions: { [TLP_2_EXTENSION_ID]: { extension_type: "property-extension", tlp_2_0: tlp } },
  };
}

/** The sensor's `identity` id: the same sensor name always names the same identity. */
export function stixIdentityId(sensorName: string): string {
  return `identity--${uuidv5(`identity:${sensorName}`)}`;
}

/** The `indicator` id for an address seen by a sensor. */
export function stixIndicatorId(sensorName: string, ip: string): string {
  return `indicator--${uuidv5(`indicator:${sensorName}:${ip}`)}`;
}

function attackPatternId(technique: AttackTechnique): string {
  // Not sensor-scoped and carries no `created_by_ref`: two sensors describe T1595 identically,
  // so a platform receiving both stores one attack pattern rather than one per sensor.
  return `attack-pattern--${uuidv5(`attack-pattern:${technique.id}`)}`;
}

/**
 * STIX `confidence` (0-100) for one source.
 *
 * Proof (a `certain` finding: a replayed honeytoken, a protocol violation no client emits) is
 * 95. Anything short of proof starts from its strongest certainty (weak 20, moderate 40,
 * strong 60) and gains 5 per 10 points of cumulative score, at most 25, so repetition raises
 * confidence but suspicion alone tops out at 85 and never looks like proof.
 */
export function stixConfidence(source: Pick<ObservedSource, "certainty" | "score">): number {
  if (source.certainty === "certain") return 95;
  const base = source.certainty === "strong" ? 60 : source.certainty === "moderate" ? 40 : 20;
  const bonus = Math.min(25, Math.floor(Math.max(0, source.score) / 10) * 5);
  return base + bonus;
}

/** `malicious-activity` for proof or strong evidence, `anomalous-activity` for the rest. */
function indicatorType(source: ObservedSource): string {
  return source.certainty === "certain" || source.certainty === "strong" ? "malicious-activity" : "anomalous-activity";
}

function patternFor(ip: string): string {
  // `normalizeIp` guarantees a bare IPv4 or IPv6 address, so there is no quote to escape.
  return `[${ip.includes(":") ? "ipv6-addr" : "ipv4-addr"}:value = '${ip}']`;
}

/**
 * Every STIX object for these observations, in a stable order: the marking definition, the
 * sensor identity, the attack patterns, then per source its indicator, sighting and
 * relationships. What a TAXII collection serves and a bundle wraps.
 */
export function buildStixObjects(sources: readonly ObservedSource[], options: Pick<ResolvedIntelExportOptions, "sensorName" | "tlp" | "indicatorTtlSeconds">): StixObject[] {
  const marking = TLP_MARKING_IDS[options.tlp];
  const markingRefs = [marking];
  const identityId = stixIdentityId(options.sensorName);
  const ttlMs = options.indicatorTtlSeconds * 1000;

  const identity: StixObject = {
    type: "identity",
    spec_version: "2.1",
    id: identityId,
    created: STATIC_TIMESTAMP,
    modified: STATIC_TIMESTAMP,
    name: options.sensorName,
    identity_class: "system",
    description: "HackerPot honeypot sensor. Everything it publishes was observed attacking it first-hand.",
    object_marking_refs: markingRefs,
  };

  const techniques = new Map<string, AttackTechnique>();
  const perSource: StixObject[] = [];
  for (const source of sources) {
    const indicatorId = stixIndicatorId(options.sensorName, source.ip);
    // Clamped to the last instant a Date can hold: a record dated near it (a damaged store line
    // is enough) would otherwise push the expiry past it and throw out of the whole export.
    const validUntil = new Date(Math.min(Date.parse(source.lastSeen) + ttlMs, MAX_DATE_MS)).toISOString();
    const detectorsText = source.detectors.length > 0 ? ` Detectors: ${source.detectors.join(", ")}.` : "";
    perSource.push({
      type: "indicator",
      spec_version: "2.1",
      id: indicatorId,
      created_by_ref: identityId,
      created: source.firstSeen,
      modified: source.lastSeen,
      name: `${source.ip} attacking ${options.sensorName}`,
      description: `${source.incidents} incident${source.incidents === 1 ? "" : "s"} between ${source.firstSeen} and ${source.lastSeen}, cumulative score ${source.score}.${detectorsText}`,
      indicator_types: [indicatorType(source)],
      pattern: patternFor(source.ip),
      pattern_type: "stix",
      pattern_version: "2.1",
      valid_from: source.firstSeen,
      valid_until: validUntil,
      confidence: stixConfidence(source),
      labels: ["honeypot", ...source.detectors],
      object_marking_refs: markingRefs,
    });
    perSource.push({
      type: "sighting",
      spec_version: "2.1",
      id: `sighting--${uuidv5(`sighting:${options.sensorName}:${source.ip}`)}`,
      created_by_ref: identityId,
      created: source.firstSeen,
      modified: source.lastSeen,
      first_seen: source.firstSeen,
      last_seen: source.lastSeen,
      count: Math.min(source.incidents, MAX_SIGHTING_COUNT),
      sighting_of_ref: indicatorId,
      where_sighted_refs: [identityId],
      object_marking_refs: markingRefs,
    });
    for (const technique of techniquesFor(source.detectors)) {
      techniques.set(technique.id, technique);
      const targetId = attackPatternId(technique);
      perSource.push({
        type: "relationship",
        spec_version: "2.1",
        id: `relationship--${uuidv5(`relationship:${indicatorId}:indicates:${targetId}`)}`,
        created_by_ref: identityId,
        created: source.firstSeen,
        modified: source.lastSeen,
        relationship_type: "indicates",
        source_ref: indicatorId,
        target_ref: targetId,
        object_marking_refs: markingRefs,
      });
    }
  }

  const attackPatterns: StixObject[] = [...techniques.values()]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((technique) => ({
      type: "attack-pattern",
      spec_version: "2.1",
      id: attackPatternId(technique),
      created: STATIC_TIMESTAMP,
      modified: STATIC_TIMESTAMP,
      name: technique.name,
      external_references: [{ source_name: "mitre-attack", external_id: technique.id, url: techniqueUrl(technique) }],
      kill_chain_phases: [{ kill_chain_name: "mitre-attack", phase_name: technique.tactic }],
    }));

  return [tlpMarkingDefinition(options.tlp), identity, ...attackPatterns, ...perSource];
}

/**
 * A STIX 2.1 bundle of these observations. The bundle id is derived from the objects' ids and
 * versions, so an unchanged store exports a byte-identical bundle.
 */
export function buildStixBundle(sources: readonly ObservedSource[], options: Pick<ResolvedIntelExportOptions, "sensorName" | "tlp" | "indicatorTtlSeconds">): StixBundle {
  const objects = buildStixObjects(sources, options);
  const digest = createHash("sha256").update(`ttl:${options.indicatorTtlSeconds}\n`);
  for (const object of objects) digest.update(`${object.id}|${String(object["modified"] ?? object["created"] ?? "")}\n`);
  return { type: "bundle", id: `bundle--${uuidv5(`bundle:${digest.digest("hex")}`)}`, objects };
}
