# Intel export

Publishing what this sensor saw as STIX 2.1, over TAXII 2.1, and as MISP events and feeds.

← [Documentation](../index.md) · [Operations](index.md)

---

`/ioc.txt` is the right shape for a firewall. A threat-intel platform (OpenCTI, MISP, a SIEM's
TI module) wants more: when an address was first and last seen, how sure the sensor is, what it
was doing, and how far the information may travel. hackerpot publishes the same observations in
the formats those platforms import:

| Route or command | Format | For |
| --- | --- | --- |
| `hackerpot export --format stix` | a STIX 2.1 bundle | a one-off import, a file drop |
| `GET /taxii2/…` (opt-in) | TAXII 2.1 over the same bundle | a platform that polls on a schedule |
| `GET /misp/event.json` | a MISP event | a MISP instance, or a script that pushes to one |
| `hackerpot export --format misp` | the same event, as a file | |
| `hackerpot export --format misp-feed` | a static MISP feed directory | a MISP instance subscribed to a feed URL |

## Only first-hand observations are published

Every export is built from the hit store and nothing else, the same rule as
[`/ioc`](management-api.md#the-ioc-feed-publishes-first-hand-observations-only). An address
ingested from a peer's feed is blocked at the door without a recorded hit, so it never reaches a
STIX indicator, a TAXII page or a MISP attribute. Republishing hearsay as an observation would let
one poisoned feed spread across every platform that trusts this sensor, with this sensor's name on
it. `tests/taxii.test.ts` pins this for every export the way `tests/ioc-first-hand.test.ts` does
for `/ioc.txt`. See [threat intel](threat-intel.md).

The source address is whatever the honeypot recorded. If `trust_proxy` is wrong, a forged
`X-Forwarded-For` puts a victim's address into your exports; see
[the client IP](../integration/client-ip.md) before publishing to anyone else.

## Configuration

```toml
[intel.export]
sensor_name = "edge-fra-1"     # names the sensor and seeds every exported id
tlp = "amber"                  # clear, green, amber, amber+strict, red
indicator_ttl_seconds = 2592000  # indicators stay valid 30 days after the last sighting
min_score = 0                  # only addresses at or above this cumulative score
to_ids_score = 40              # MISP to_ids only at or above this
taxii = false                  # serve TAXII on the management listener
```

Changing any of these needs a restart; a SIGHUP names `intel.export` as refused. The
management API must be enabled for the routes; the CLI works without it.

**Choose `sensor_name` once.** Every id is derived from it, so a renamed sensor is, to every
consumer, a new sensor publishing new indicators beside the old ones until those expire.

## STIX 2.1

A bundle holds, in this order:

| Object | One per | Carries |
| --- | --- | --- |
| `marking-definition` | bundle | the TLP 2.0 marking, exactly as OASIS publishes it |
| `identity` | bundle | the sensor: `name` = `sensor_name`, `identity_class` `system` |
| `attack-pattern` | technique evidenced | ATT&CK id, name, URL and tactic, see [the technique table](#attck-techniques) |
| `indicator` | source address | `pattern` `[ipv4-addr:value = '…']` or `[ipv6-addr:value = '…']`, `pattern_type` `stix`, `valid_from` first seen, `valid_until` last seen plus the TTL, `confidence`, `indicator_types`, the detectors as `labels` |
| `sighting` | source address | the sensor sighted the indicator: `first_seen`, `last_seen`, `count` of incidents |
| `relationship` | address and technique | `indicates`, from the indicator to the attack pattern |

Everything but the attack patterns is marked with the TLP marking and created by the sensor
identity. Attack patterns carry no creator, so two sensors describe T1595 with the same object.

### Ids are stable

Ids are name-based UUIDs (version 5): the indicator for an address is derived from
`sensor_name` and the address, the sighting likewise, the identity from `sensor_name`. An
unchanged store exports a byte-identical bundle, bundle id included. An address seen again keeps
its indicator id and `created`, and gets a later `modified`, which is how STIX expresses a new
version of the same object. A platform polling every hour therefore updates one indicator per
address rather than accumulating copies.

The cost: `created` is the earliest retained incident. When the store's retention drops an
address's oldest incidents, the next export carries a later `created` for the same id, which
strict STIX versioning does not allow. Most platforms take the newest `modified` and move on. A
retention window longer than `indicator_ttl_seconds` avoids it. Changing `tlp` or the TTL also
alters objects without a new `modified`.

### Confidence

| Strongest evidence for the address | `confidence` | `indicator_types` |
| --- | --- | --- |
| proof (a `certain` finding: a replayed honeytoken, a protocol violation no client emits) | 95 | `malicious-activity` |
| strong | 60, plus 5 per 10 points of cumulative score, at most 85 | `malicious-activity` |
| moderate | 40, plus the same, at most 65 | `anomalous-activity` |
| weak | 20, plus the same, at most 45 | `anomalous-activity` |

Certainty is the [evidence model's](../concepts/scoring.md) per-finding certainty. Repetition
raises confidence, but suspicion alone never reaches the value proof gets.

### TLP

Markings use the **TLP 2.0** marking definitions OASIS publishes in `cti-stix-common-objects`
(extension `extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d`), not the TLP 1.0 ids
built into the STIX 2.1 specification:

| `tlp` | marking definition |
| --- | --- |
| `clear` | `marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487` |
| `green` | `marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb` |
| `amber` (default) | `marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421` |
| `amber+strict` | `marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003` |
| `red` | `marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1` |

The marking-definition object is included in every bundle, so a consumer that does not know the
extension still sees `name: "TLP:AMBER"`. Exported as `TLP_MARKING_IDS`.

## ATT&CK techniques

A detector is mapped only where its finding on its own is honest evidence of the technique. A
consumer pivots on these, so an overclaim would be a false statement in somebody else's threat
model. Unmapped detectors still produce indicators, without a technique. The table lives in
`src/intel/techniques.ts` and is exported as `DETECTOR_ATTACK_TECHNIQUES`.

| Detectors | Technique |
| --- | --- |
| `decoy-path`, `sensitive-file`, `path-bruteforce` | T1595.003 Wordlist Scanning |
| `scanner-signature` | T1595.002 Vulnerability Scanning |
| `ssh-scan`, `ftp-scan`, `telnet-scan` | T1595 Active Scanning |
| `credential-bruteforce`, `ssh-auth-bruteforce`, `ftp-auth-bruteforce`, `telnet-auth-bruteforce`, `smtp-auth-bruteforce` | T1110 Brute Force |
| `payload-injection`, `nosql-injection`, `insecure-deserialization`, `prototype-pollution`, `ssrf-probe`, `crlf-injection` | T1190 Exploit Public-Facing Application |

Deliberately not mapped: `honeytoken` (a replayed bait credential is proof of intent, but which
technique depends on where it was read), `jwt-weakness`, `web-shell` (probing for a shell is not
installing one), the header and client anomaly detectors, and the volume detectors.

## TAXII 2.1

With `taxii = true` the management API serves a read-only TAXII 2.1 server, on the same listener
and behind the same API keys and failed-auth limit as every other route. Send the key as
`Authorization: Bearer` or `X-API-Key`.

| Path | Returns |
| --- | --- |
| `GET /taxii2/` | discovery: `api_roots: ["/taxii2/api/"]` |
| `GET /taxii2/api/` | the API root: `versions`, `max_content_length: 0` |
| `GET /taxii2/api/collections/` | one collection |
| `GET /taxii2/api/collections/{id}/` | the collection: id a fixed UUID, alias `hackerpot-indicators`, `can_read: true`, `can_write: false` |
| `GET /taxii2/api/collections/{id}/objects/` | an envelope of STIX objects |
| `GET /taxii2/api/collections/{id}/objects/{object-id}/` | one object |
| `GET /taxii2/api/collections/{id}/manifest/` | `id`, `date_added`, `version`, `media_type` per object |

`{id}` is the collection's UUID or its alias. Responses are
`application/taxii+json;version=2.1`. An `Accept` header that admits neither that type,
`application/taxii+json` without a version, nor `*/*` is answered `406`. A `POST`, `PUT` or
`DELETE` is `405` with `Allow: GET`: there is no way to add objects.

The objects and manifest endpoints take `added_after`, `limit` (default 100, at most 1000; larger
values are lowered), `next`, `match[type]`, `match[id]`, `match[version]` and
`match[spec_version]`. A page with more after it carries `more: true` and a `next` cursor; every
non-empty page carries `X-TAXII-Date-Added-First` and `X-TAXII-Date-Added-Last`. An empty result is
`{ "more": false }`. Errors use TAXII's error shape plus the `error` sentence every other route
uses: `{ "title": …, "description": …, "http_status": "400", "error": … }`.

`date_added` is the object's `modified` timestamp. The collection is a view of the store, not a
stored collection, so there is no separate record of when an object entered it; using the
version's own time means a client polling with `added_after` receives an indicator again whenever
its source is seen again, which is the update it wants. The collection applies
`[intel.export] min_score`.

```bash
curl -H "Authorization: Bearer $KEY" -H "Accept: application/taxii+json;version=2.1" \
  "http://127.0.0.1:9500/taxii2/api/collections/hackerpot-indicators/objects/?match[type]=indicator&limit=500"
```

Every request builds the collection from the store's retained window, like `/ioc`, so the cost is
the same as an `/ioc` read. At most `MAX_EXPORT_SOURCES` (10,000) addresses, highest score first,
are in any export.

## MISP

`GET /misp/event.json` (`?min_score=` overrides the configured minimum) returns one event per
sensor:

- **`ip-src` attributes**, one per address, category `Network activity`, with a comment carrying
  first seen, last seen, the incident count, the score and the certainty, plus MISP's own
  `first_seen` and `last_seen`.
- **`to_ids`** is true only at or above `to_ids_score`. A single weak probe stays visible for
  correlation without being pushed into an IDS or blocklist export.
- **Tags**: the event carries `tlp:<level>`; each attribute carries `hackerpot:detector="<id>"` for
  each detector that fired, and `misp-galaxy:mitre-attack-pattern="<name> - <id>"` for each mapped
  technique.
- **Distribution** follows the TLP: `clear` goes to all communities (3), `green` to this community
  (1), anything stricter stays with your organisation (0). Attributes inherit (5).
- **Threat level**: high when an address with proof is above `to_ids_score`, medium when any
  attribute is `to_ids`, low otherwise. Analysis is "ongoing", since the sensor keeps observing.

The event uuid is derived from `sensor_name` and each attribute's from the sensor and the address,
so re-importing updates in place.

### A static feed

`hackerpot export --format misp-feed --out <dir>` writes the layout MISP's feed subscription reads:

| File | |
| --- | --- |
| `manifest.json` | every event in the feed, keyed by uuid |
| `<uuid>.json` | the event |
| `hashes.csv` | `md5(value),event uuid` per attribute; because the format requires MD5, [FIPS mode](fips.md) refuses the feed (a single event still works) |

Serve the directory over HTTPS (any static file server) and add it in MISP under *Sync Actions →
Feeds* as a feed in *MISP Feed* format. Run the export from a timer: files are written through a
temporary name and renamed, and the manifest last, so a subscriber never reads a half-written
file or a manifest naming an event that is not there yet.

## In code

```ts
import { buildMispEvent, buildStixBundle, collectObservations, resolveIntelExportOptions } from "@osqd/hackerpot";

const options = resolveIntelExportOptions({ sensorName: "edge-fra-1", tlp: "green" });
const sources = collectObservations(await store.list(), { minScore: 10 });
const bundle = buildStixBundle(sources, options);
const misp = buildMispEvent(sources, options);
```

The builders are pure: observations in, documents out, no clock and no I/O. They take
observations collected from hits rather than a list of addresses, so there is no argument through
which an ingested address could be handed to them. `ManagementServer` takes the same settings as
`intelExport: { sensorName, tlp, indicatorTtlSeconds, minScore, toIdsScore, taxii }`;
`handleTaxii(request, store, options)` answers a TAXII request for a listener of your own.

## Related

- [Management API](management-api.md) — the listener, the keys, and `/ioc`
- [Threat intel](threat-intel.md) — consuming feeds, and why ingested addresses are never republished
- [The CLI](../testing/cli.md#export) — `hackerpot export`
- [Configuration](../reference/configuration.md#intelexport) — `[intel.export]`
- [Data shapes](../reference/data-shapes.md#intel-exports) — the documents, briefly
