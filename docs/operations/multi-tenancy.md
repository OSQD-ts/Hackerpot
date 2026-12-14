# Multiple customers on one installation

Tenants: each customer's sensors stamp their incidents, and each customer's staff see only theirs.

← [Documentation](../index.md) · [Operations](index.md)

---

A managed-security provider runs honeypots for many customers. Each customer's traffic is caught by
sensors that belong to that customer, and two groups of people read the results: the provider's own
analysts, who look across every customer, and each customer's security staff, who must see their own
incidents and nothing of anybody else's. HackerPot supports that shape with one setting on the sensor
and one binding on each reader. A deployment that sets neither behaves exactly as it always has.

## The shape

```
  acme's sensors ──┐  [sensor] tenant = "acme"
                   ├──► management APIs ──► one dashboard ──► provider analysts (every tenant)
globex's sensors ──┘  [sensor] tenant = "globex"     │
                                                     ├──► acme's staff     (acme only)
                                                     └──► globex's staff   (globex only)
```

- **A tenant** is the customer a sensor belongs to. `[sensor] tenant` (or `SENSOR_TENANT`) stamps it
  on every incident the sensor records, beside the sensor id, from every listener. Like the rest of
  the [sensor identity](fleet.md#sensor-identity) it is set by the process, never by a request, and
  changing it needs a restart.
- **A reader** is unbound (every tenant: every key, account and session that existed before) or
  bound to a list of tenants. A bound reader sees only incidents stamped with one of its tenants, on
  every route, in every aggregate and in every live feed.
- An incident **with no tenant** belongs to no tenant: only unbound readers see it.

Run one process (or several) per tenant. Tenant ids follow the sensor id's rules: letters, digits and
`. _ : -`, starting with a letter or digit, at most 64 characters.

```toml
[sensor]
id = "acme-edge-1"
site = "eu-west"
tenant = "acme"
```

## Binding readers

### Management API keys

```toml
[[management.keys]]
name = "acme-soc"
key_sha256 = "<64 hex digits>"
scopes = ["incidents:read", "stats:read", "ioc:read", "metrics:read"]
tenants = ["acme"]
```

A key with `tenants` reads only those tenants' data. What each route does with it:

| Route | For a key bound to tenants |
| --- | --- |
| `/incidents`, `/incidents/:id`, `/sessions`, `/sessions/:ip`, `/actors`, `/actors/:fp` | only its tenants' incidents; another tenant's id or address is a `404` |
| `/stats` | counts, detectors, responses and top offenders computed from its tenants' incidents alone |
| `/ioc`, `/ioc.txt`, `/misp/event.json`, `/taxii2/…` | indicators from its tenants' incidents alone |
| `/metrics` | its tenants' incident counters (counted as they were published); none of the process-wide series. Several tenants are labelled `tenant="…"` |
| `/stream` | only its tenants' incidents |
| `/sensor` | the summary only when the sensor's own tenant is one of the key's; else `404` |
| `/privacy/subjects/:ip` (`admin`) | an export holds only its tenants' records; an erasure is refused (`403`) when the address also has records outside its tenants |
| `/triage`, `/incidents/:id/triage`, `/cases/:case/triage`, `…/comments`, `/triage/bulk` | only its tenants' records, read and written; another tenant's incident, or a record written before tenants, is a `404`. A case is the key's own tenant's (see [below](#triage-suppressions-and-planted-tokens)) |
| `/suppressions` | only suppressions scoped to its tenants; one it creates is always scoped to one of them, never unscoped |
| `/honeytokens`, `/honeytokens/:id`, `…/retire` | only tokens planted for its tenants; one it plants is planted for one of them |
| `/policy/…` | refused (`403`): one policy serves every tenant of the process |
| `/oplog` | refused (`403`): operator log entries describe operators and the process, not one tenant |
| any other route | refused (`403`) unless its route-table entry says `tenants: "filtered"` |

Any key may also add `?tenant=acme` (or `?tenant=acme,globex`) to narrow a read. For an unbound key
that is a filter; for a bound key it must name only tenants the key is bound to, or the request is
refused with `403` rather than quietly answered with the key's own tenants. A route that cannot be
narrowed answers `?tenant=` with `400`.

The decision is made once, in the same place the key and its scope are checked, for the REST routes
and the WebSocket upgrade alike. A route added to the table later without `tenants: "filtered"`
refuses a bound key, so a new handler cannot hand one tenant's key every tenant's data by forgetting
the filter. See [the management API](management-api.md#tenants).

### Dashboard viewers

The one Basic or token account:

```toml
[dashboard]
username = "acme"
password = "…"
role = "viewer"
tenants = ["acme"]
```

Single sign-on and forward auth map provider groups to tenants, from the same claim or header as the
roles. `"*"` names the provider's own staff, who read every tenant. With any entry in the table, a
person in none of its groups is refused rather than shown every tenant:

```toml
[dashboard.oidc.tenants]           # or [dashboard.forward_auth.tenants]
"*" = ["soc-analysts"]
acme = ["acme-security"]
globex = ["globex-security"]
```

An `authorize` hook may answer `{ name, role, tenants }`. See
[single sign-on](single-sign-on.md#tenants).

For a viewer bound to tenants, every screen reads a narrowed copy of the dashboard's source: lists,
statistics, sessions, actors, indicators, metrics, the live feed and the counts hold only their
tenants' incidents, and the Fleet screen lists only their tenants' sensors. The page names only the
sources they can read. The controls that act on the whole engine (trying a request, replacing the
policy) and the engine's notices are not offered, and the shared saved-filter list is neither shown
nor written. Triage, suppressions and the honeytoken registry are offered as the viewer's role
allows, holding and changing only their tenants' records, exactly as for a bound key. The policy's
history is refused. A dashboard whose source cannot be narrowed refuses a bound viewer outright.

### Triage, suppressions and planted tokens

Each carries a tenant, so a customer's analysts can work their own incidents through the shared
installation:

- **Triage records** take the tenant of the incident they are about (`sensor.tenant`). A record
  written before tenants has none and is shown only to unbound readers; when an unbound analyst
  next edits it, it takes its incident's tenant.
- **Cases** are kept per tenant: a bound reader's `ip:<address>` case is stored as
  `case@<tenant>:ip:<address>`, apart from every other tenant's thread on the same scanner and from
  the installation-wide `case:ip:<address>` an unbound reader opens. A reader bound to several
  tenants names one with `?tenant=`; an unbound reader can open a tenant's case the same way.
- **Suppressions** may name a `tenant`, and then cover only incidents stamped with it. An unscoped
  suppression covers every tenant's incidents, so only an unbound administrator creates, sees or
  removes one. A bound key naming no tenant gets one scoped to its tenant (it must name one when
  bound to several).
- **Planted tokens** may name the `tenant` they were planted for (`tenant` in `POST /honeytokens`,
  `--tenant` on `hackerpot tokens new`). Bound readers see and retire only theirs. Matching is not
  scoped: a token is watched on every sensor, because whoever stole it chooses where to replay it.

Every write is checked against the record already stored as well as the incident, and a batch with
one record outside the reader's tenants changes nothing at all.

### Dashboard sources

A dashboard over many sensors says which tenants each source holds:

```toml
[[dashboard.sources]]
name = "acme-eu"
management_url = "https://10.0.1.5:9500"
tenants = ["acme"]

[[dashboard.sources]]
name = "shared-eu"
management_url = "https://10.0.1.9:9500"   # holds several tenants
```

For a bound viewer, a source listing none of their tenants is not asked at all; one listing only
theirs is read as it is (so a sensor that predates tenants can still serve the one customer it
belongs to); any other source, and one that lists nothing, is read with `?tenant=`. A management API
that predates tenants would ignore that parameter and answer every tenant's data, so the dashboard
asks it once whether it filters, and leaves it out of a bound viewer's answers when it does not.

The dashboard's own key for a source is usually unbound (the provider reads everything). A key bound
to the source's tenants works too, and is a second wall.

## Per-tenant settings

Kept small on purpose. Everything not listed here is global to the process.

| Setting | What it does |
| --- | --- |
| `[[webhooks]] tenants = ["acme"]` | deliver only acme's incidents: one customer's channel. Such a webhook gets no traffic anomalies and no operator log entries, which belong to no tenant |
| `[splunk] index = "hp-{tenant}"` | each incident to its tenant's index (lowercased; characters an index name cannot hold become `_`); an incident with no tenant goes to the token's default index |
| `[tenants.<id>] retention = "90d"` | replaces every store's `retention` on the sensor whose tenant is `<id>`, so one shared file can give each tenant its own retention. An Elasticsearch index shared by several tenants is swept per tenant |
| `[store.redis] tenant_namespacing = true` | hit log and scores under `<key_prefix><tenant>:`, so tenants sharing one Redis keep apart and a Redis ACL can be written per tenant |
| `[store.file] path = "data/hits-{tenant}.jsonl"` | each tenant's sensors write their own file |
| privacy requests | scoped to the requesting key's tenants, as above |

`tenant_namespacing` and a `{tenant}` path need a tenant: without one the service refuses to start,
rather than write "everybody's" data under a prefix meant for one. Turning namespacing on starts an
empty prefix; the old keys stay where they were.

Elasticsearch maps `sensor.tenant` (native) and `hackerpot.sensor.tenant` (ECS, also as
`labels.tenant`) as keywords. Syslog, CEF (`cs4Label=tenant`), the JSON log line, the SIEM sinks and
webhooks all carry the tenant.

## What is not isolated

- **Scores and blocks inside one process.** Several tenants' listeners in one process share
  per-address scores, the blocklist and the engine's memory. An attacker suspicious at one tenant's
  listener is suspicious at the other's. That is often what you want; it is also why one process per
  tenant is the shape to run when tenants must not influence each other at all.
- **Shared stores, unless separated.** Tenants writing one Redis without `tenant_namespacing` share
  per-address scores. The Redis blocklist has its own `[blocklist] key_prefix`; give each tenant its
  own if their blocks must not meet.
- **The operator log, the engine's controls, saved filters, the policy.** Refused to bound readers,
  never filtered. One policy serves every tenant of a process, and its rules can name the
  operator's own address ranges, so even its version list is not a bound reader's to read (see
  [decisions](../design/decisions.md#the-policy-stays-process-wide)).
- **Triage counters.** The `hackerpot_triage_*` series on `/metrics` count across tenants and are
  not part of a bound key's exposition.
- **Per-tenant branding.** One dashboard has one title.

## Related

- [Running many sensors](fleet.md) — the sensor stamp, `/sensor`, and one dashboard over a fleet
- [Management API](management-api.md#tenants) — `?tenant=`, bound keys, the route table
- [Single sign-on](single-sign-on.md#tenants) — groups to tenants
- [Privacy](privacy.md#tenants) — scoped access and erasure
- [Threat model](../concepts/threat-model.md#one-customer-reading-anothers-incidents) — what a tenant's staff can and cannot reach
- [Design decisions](../design/decisions.md#tenants-are-stamped-by-sensors-and-filtered-at-one-gate)
- [Configuration](../reference/configuration.md#sensor) — every key above
