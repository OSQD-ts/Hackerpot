# Running many sensors

Which sensor saw what, how each one describes itself, and one dashboard over all of them.

← [Documentation](../index.md) · [Operations](index.md)

---

One honeypot shows what reached one address. Several, in different networks and regions, show
campaigns: the address that probed three sensors in ten minutes, the exploit that arrived in one site
an hour before the others. That only works if every incident says which sensor recorded it, and if
you can tell whether the sensors are running the configuration you think they are.

## Sensor identity

```toml
[sensor]
id = "web-eu-1"        # empty: the hostname
site = "eu-west"       # empty: none
tags = ["edge", "dmz"] # at most 16
tenant = "acme"        # empty: none; the customer this sensor belongs to
```

Or `SENSOR_ID`, `SENSOR_SITE`, `SENSOR_TAGS` (comma-separated) and `SENSOR_TENANT` from the
[environment](../reference/environment.md). Names are letters, digits and `. _ : -`, starting with a
letter or digit; an id or site is at most 64 characters, a tag at most 32. A bad value is a startup
error naming the key. A tenant follows the id's rules; it is what readers bound to tenants are
filtered by, see [multiple customers on one installation](multi-tenancy.md). With nothing set the id is the machine's hostname, cleaned to the same
alphabet, so even an unconfigured fleet has rows that say where they came from.

The identity is set by the service, never read from a request: an attacker cannot make an incident
claim another sensor. Changing it needs a restart, because every listener stamps the identity it was
built with.

In code, pass the stamp to the engine and to each protocol honeypot:

```ts
import { HoneypotEngine, sensorStamp } from "@osqd/hackerpot";

const sensor = sensorStamp({ id: "web-eu-1", site: "eu-west", tags: ["edge"] });
const engine = new HoneypotEngine({ sensor /* , ... */ });
```

A config without `sensor` stamps nothing, and every shape stays exactly as before.

## Where the identity appears

Every incident carries `sensor: { id, site?, tags?, tenant? }`, from the HTTP engine and every protocol
honeypot alike. From there:

| Destination | What it carries |
| --- | --- |
| [Service log](../reference/data-shapes.md#the-service-log) | `sensor` and `site` on every `hit` line, and on the `startup` line with `tags` and `configHash` |
| [Stores](stores.md) | the whole stamp, stored with the incident; the Elasticsearch mapping indexes `sensor.id`, `sensor.site` and `sensor.tags` as keywords |
| [Management API](management-api.md) | the stamp on every incident; `?sensor=` and `?site=` filter `/incidents` |
| [Syslog, JSON and text](alert-sinks.md) | `sensor` and `site` fields |
| [CEF](alert-sinks.md) | `dvchost=<id>`, `cs2Label=site cs2=<site>`, `cs3Label=sensorTags cs3=<tags, comma-separated>` |
| [Webhooks](webhooks.md) | the stamp on the incident in the body |
| [Slack and Discord](alert-sinks.md) | a `sensor: <id> (<site>)` line |
| [The dashboard](dashboard.md) | the sensor on each row, `sensor:` and `site:` in the search box, grouping by sensor |

## `GET /sensor`

The [management API](management-api.md) describes the process behind it. It needs a key with
`stats:read`, like the statistics.

```json
{
  "sensor": {
    "id": "web-eu-1", "site": "eu-west", "tags": ["edge"],
    "version": "1.4.0", "node": "v22.11.0",
    "startedAt": "2026-12-01T08:00:00.000Z", "uptimeSeconds": 86400,
    "configHash": "3f9c…",
    "listeners": [{ "name": "server", "address": "0.0.0.0:8080" }],
    "protocols": ["ssh"],
    "stores": ["file"],
    "counters": { "hits": 1204, "downgrades": 3, "drops": 0 },
    "lastReload": { "at": "2026-12-01T12:00:00.000Z", "outcome": "applied", "applied": ["detectors"] }
  }
}
```

`counters.drops` is everything a sink threw away rather than queue: syslog, the live feed and
webhooks. `lastReload` is absent until the first `SIGHUP`; its `outcome` is `applied`, `unchanged`
or `failed` (with `error`). The full shape is in
[data shapes](../reference/data-shapes.md#get-sensor). The same summary, shortened, is printed on
the startup line, and `hackerpot config` and `hackerpot check` write it to standard error:

```
sensor web-eu-1 · site eu-west · tags edge · config 3f9c0a1b2c3d
```

### The config hash

A SHA-256 over the effective configuration, so two sensors meant to be configured alike can be
compared without either one showing its secrets. It is computed from the configuration after
defaults, file and environment are combined, written canonically: keys sorted at every level, no
whitespace. Before hashing:

- **Secrets are replaced by a marker.** Any key whose name says it holds one (`secret`, `password`,
  `passphrase`, `token`, `api_key`, `private`, `credential`, `key`/`keys`, `hostkey`, `encryption`,
  and webhook `headers`) is replaced by `<secret>`, or `<secret xN>` for a list of N. Changing a
  password does not change the hash; adding a second management key does.
- **URLs are reduced to scheme and host.** A store, webhook or feed URL counts by where it points,
  never by the credentials or token it may carry in its path or query.
- **What is meant to differ per sensor is left out:** the `[sensor]` section itself, the path of the
  config file, and the dashboard's `instance` label.

Everything else is included: listeners, detectors, policy, responses, stores, notifiers, the
management API and dashboard settings. A reload that is applied updates the hash; one that needs a
restart for part of its change keeps the old hash, because the process is still running the old
configuration.

## One dashboard for the fleet

`hackerpot dashboard` reads several management APIs as one:

```toml
[dashboard]
source_timeout_ms = 5000
max_concurrent_sources = 4

[[dashboard.sources]]
name = "eu-1"
management_url = "http://10.0.1.5:9500"
# api_key from DASHBOARD_SOURCE_EU_1_API_KEY

[[dashboard.sources]]
name = "us-1"
management_url = "http://10.0.2.5:9500"
```

Or on the command line, repeated, which replaces the list in the file:

```sh
DASHBOARD_SOURCE_EU_1_API_KEY=… DASHBOARD_SOURCE_US_1_API_KEY=… \
  hackerpot dashboard --source eu-1=http://10.0.1.5:9500 --source us-1=http://10.0.2.5:9500
```

Each source's key comes from `api_key` or from `DASHBOARD_SOURCE_<NAME>_API_KEY` (the name
upper-cased, `-` as `_`); a source with neither is a startup error naming the variable. At most 32
sources, and `management_url` cannot be combined with them. `hackerpot serve` reads its own process
and ignores the list, with a warning. In code, `mergedSource()` does the same over any
[dashboard sources](dashboard.md#several-sensors-at-once).

Give each source a key that can read incidents and statistics; the dashboard only reads through it.

### How the merge reads

- **Bounded.** At most `max_concurrent_sources` sensors are asked at once, each read has
  `source_timeout_ms` to answer, and every merged list is capped at 10 000 rows (a session's
  timeline at its latest 1 000 steps).
- **One sensor down never blanks the page.** A sensor that errors or misses its deadline is left out
  of that answer, and the page names it in a notice. A read fails with `502` only when no sensor
  answered.
- **Every row says where it came from.** A row from a sensor too old to stamp itself gets the
  source's name as its sensor id.
- **Incidents** are merged and re-sorted newest first. Filtering by `sensor:` asks only the matching
  source.
- **Counts are summed.** An incident recorded by two sensors is two incidents.
- **Scores take the highest**, never the sum: a score is one sensor's suspicion against its own
  thresholds, and adding them would show an address past a block threshold no sensor reached.
- **Addresses and detectors are unioned** in indicators, actors and sessions. `uniqueIps` in the
  statistics is the sum of each sensor's count, so an address seen by two sensors counts twice there;
  the indicator list is where addresses are deduplicated. Top offenders are merged from each sensor's
  own top ten.
- **Metrics** are concatenated with a `sensor="<name>"` label on every series.
- **Tenants.** A source may list the `tenants` it holds. For a viewer bound to tenants, the merge
  skips sources holding none of theirs, reads sources holding only theirs as they are, narrows the
  rest with `?tenant=`, and the Fleet screen lists only the sensors it read for them. See
  [multiple customers on one installation](multi-tenancy.md#dashboard-sources).

### Status, drift and skew

The [Fleet screen](dashboard.md#fleet) shows each sensor as:

| Status | Means |
| --- | --- |
| up | its last read succeeded |
| degraded | its last read failed, but one succeeded within the last five minutes |
| down | nothing has succeeded for five minutes, or ever |

**Config drift** is flagged within a group of sensors that should match: each site, and each tag.
The hash most of the group runs is taken as the group's, and every sensor running another is named;
when no hash has a majority, every sensor in the group is named. Sensors with no site or tags are
not compared. **Version skew** names the versions in the fleet when there is more than one, and
which sensors are behind the newest.

## Related

- [The dashboard](dashboard.md) — the Fleet screen and the merged source
- [Management API](management-api.md) — `GET /sensor` and the `?sensor=` filter
- [Configuration](../reference/configuration.md#sensor) — `[sensor]` and `[[dashboard.sources]]`
- [Data shapes](../reference/data-shapes.md) — the stamp on an incident and the `/sensor` body
- [Runtime changes](runtime-changes.md) — why the identity needs a restart
- [Multiple customers on one installation](multi-tenancy.md) — the tenant in the stamp, and who reads it
