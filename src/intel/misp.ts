/**
 * MISP: this sensor's observations as a MISP event, and as a static MISP feed.
 *
 * One event per sensor, with one `ip-src` attribute per source address. The event's uuid is
 * derived from the sensor name and each attribute's from sensor plus address, so a MISP
 * instance pulling the feed again updates the same event in place instead of importing a new
 * copy each time. `to_ids` (the flag MISP uses to decide what goes to an IDS or a blocklist
 * export) is set only at or above the configured score: a single weak probe stays visible for
 * correlation without being pushed into somebody's firewall.
 *
 * Pure, like the STIX builder: no I/O, no clock. Writing the feed to disk is the CLI's job.
 */
import { createHash, getFips } from "node:crypto";
import { fipsMode } from "../internal/fips.js";
import { uuidv5 } from "../internal/uuid.js";
import type { ObservedSource, ResolvedIntelExportOptions, TlpLevel } from "./observations.js";
import { techniquesFor } from "./techniques.js";

export interface MispTag {
  name: string;
  colour?: string;
}

export interface MispAttribute {
  uuid: string;
  type: "ip-src";
  category: "Network activity";
  value: string;
  to_ids: boolean;
  /** `"5"`: inherit the event's distribution. */
  distribution: "5";
  comment: string;
  timestamp: string;
  first_seen: string;
  last_seen: string;
  Tag: MispTag[];
}

export interface MispEvent {
  uuid: string;
  info: string;
  date: string;
  threat_level_id: "1" | "2" | "3";
  analysis: "1";
  distribution: "0" | "1" | "3";
  timestamp: string;
  publish_timestamp: string;
  published: false;
  Orgc: { name: string; uuid: string };
  Tag: MispTag[];
  Attribute: MispAttribute[];
}

/** One entry of a MISP feed's `manifest.json`, keyed there by event uuid. */
export interface MispManifestEntry {
  Orgc: { name: string; uuid: string };
  Tag: MispTag[];
  info: string;
  date: string;
  analysis: string;
  threat_level_id: string;
  timestamp: string;
}

export interface MispFeed {
  /** `manifest.json`: every event in the feed, keyed by uuid. */
  manifest: Record<string, MispManifestEntry>;
  /** `<uuid>.json`, one per event. */
  events: Array<{ uuid: string; event: { Event: MispEvent } }>;
  /** `hashes.csv`: `md5(value),event uuid` per attribute, which MISP uses to correlate a feed before fetching it. */
  hashes: string;
}

/** The MISP `tlp` taxonomy tag and its conventional colour. */
const TLP_TAGS: Record<TlpLevel, MispTag> = {
  clear: { name: "tlp:clear", colour: "#ffffff" },
  green: { name: "tlp:green", colour: "#33ff00" },
  amber: { name: "tlp:amber", colour: "#ffc000" },
  "amber+strict": { name: "tlp:amber+strict", colour: "#ffc000" },
  red: { name: "tlp:red", colour: "#ff2b2b" },
};

/**
 * MISP distribution follows the marking, so an instance that honours one honours the other:
 * TLP:CLEAR may go to all communities, TLP:GREEN to this community, anything stricter stays
 * with your organisation.
 */
const DISTRIBUTION: Record<TlpLevel, MispEvent["distribution"]> = { clear: "3", green: "1", amber: "0", "amber+strict": "0", red: "0" };

/** The date used when there is nothing to date the event by: an empty export. */
const EMPTY_DATE = "2024-01-01";

function epochSeconds(iso: string): string {
  return String(Math.floor(Date.parse(iso) / 1000));
}

type MispOptions = Pick<ResolvedIntelExportOptions, "sensorName" | "tlp" | "toIdsScore">;

/** The uuid of a sensor's MISP event. */
export function mispEventUuid(sensorName: string): string {
  return uuidv5(`misp-event:${sensorName}`);
}

function attributeFor(source: ObservedSource, options: MispOptions): MispAttribute {
  const tags: MispTag[] = source.detectors.map((detector) => ({ name: `hackerpot:detector="${detector}"` }));
  for (const technique of techniquesFor(source.detectors)) tags.push({ name: `misp-galaxy:mitre-attack-pattern="${technique.name} - ${technique.id}"` });
  return {
    uuid: uuidv5(`misp-attribute:${options.sensorName}:${source.ip}`),
    type: "ip-src",
    category: "Network activity",
    value: source.ip,
    to_ids: source.score >= options.toIdsScore,
    distribution: "5",
    comment: `first seen ${source.firstSeen}, last seen ${source.lastSeen}; ${source.incidents} incident${source.incidents === 1 ? "" : "s"}, score ${source.score}, certainty ${source.certainty}`,
    timestamp: epochSeconds(source.lastSeen),
    first_seen: source.firstSeen,
    last_seen: source.lastSeen,
    Tag: tags,
  };
}

/** A MISP event (the `{ Event }` document MISP imports) for these observations. */
export function buildMispEvent(sources: readonly ObservedSource[], options: MispOptions): { Event: MispEvent } {
  const attributes = sources.map((source) => attributeFor(source, options));
  let first: string | undefined;
  let last: string | undefined;
  for (const source of sources) {
    if (first === undefined || source.firstSeen < first) first = source.firstSeen;
    if (last === undefined || source.lastSeen > last) last = source.lastSeen;
  }
  const anyProof = sources.some((source) => source.certainty === "certain" && source.score >= options.toIdsScore);
  const anyToIds = attributes.some((attribute) => attribute.to_ids);
  const timestamp = last !== undefined ? epochSeconds(last) : "0";
  return {
    Event: {
      uuid: mispEventUuid(options.sensorName),
      info: `HackerPot sensor ${options.sensorName}: source addresses observed attacking it`,
      date: first !== undefined ? first.slice(0, 10) : EMPTY_DATE,
      threat_level_id: anyProof ? "1" : anyToIds ? "2" : "3",
      // Ongoing: the sensor keeps observing, and the event grows with it.
      analysis: "1",
      distribution: DISTRIBUTION[options.tlp],
      timestamp,
      publish_timestamp: timestamp,
      published: false,
      Orgc: { name: options.sensorName, uuid: uuidv5(`misp-org:${options.sensorName}`) },
      Tag: [TLP_TAGS[options.tlp]],
      Attribute: attributes,
    },
  };
}

/** A static MISP feed (`manifest.json`, `<uuid>.json`, `hashes.csv`) a MISP instance can subscribe to. */
export function buildMispFeed(sources: readonly ObservedSource[], options: MispOptions): MispFeed {
  // MISP's feed format indexes attributes by MD5 and by nothing else, so the feed cannot be
  // written without it; FIPS mode refuses rather than write a feed MISP would read wrongly.
  // So does a Node whose OpenSSL runs a FIPS provider with [security] fips left off: the
  // provider refuses MD5 itself, and its "digital envelope routines::unsupported" says nothing
  // about why (found running the suite under the OpenSSL 3.1.2 FIPS provider, scripts/fips-it.sh).
  if (fipsMode() || providerInFipsMode()) {
    throw new Error("the MISP feed format indexes values with MD5, which FIPS mode does not allow (nor does this Node's FIPS provider); export a single MISP event (--format misp) or STIX instead");
  }
  const event = buildMispEvent(sources, options);
  const { uuid, Orgc, Tag, info, date, analysis, threat_level_id, timestamp } = event.Event;
  const hashes = event.Event.Attribute.map((attribute) => `${createHash("md5").update(attribute.value).digest("hex")},${uuid}\n`).join("");
  return {
    manifest: { [uuid]: { Orgc, Tag, info, date, analysis, threat_level_id, timestamp } },
    events: [{ uuid, event }],
    hashes,
  };
}

function providerInFipsMode(): boolean {
  try {
    return getFips() === 1;
  } catch {
    return false;
  }
}
