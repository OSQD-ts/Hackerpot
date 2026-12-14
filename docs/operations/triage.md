# Incident triage

Status, owner and comments on incidents and cases, and suppressions for traffic you already know about.

← [Documentation](../index.md) · [Operations](index.md)

---

An incident list nobody works through stops being read. Triage lets analysts say what they did
with each incident: acknowledged it, closed it as a false positive, resolved it. It keeps who
owns it and a short comment thread, and a **suppression** stops known traffic from alerting
while it is still recorded and scored.

Triage is off by default and changes nothing about detection. Turn it on with `[triage]`:

```toml
[triage]
enabled = true
store = "file"                  # memory | file | redis
path = "data/triage.jsonl"      # store = "file"; sealed with [store.file] encrypt when that is on
max_records = 10000             # triage records kept; closed ones are evicted first
max_comments = 50               # per incident or case
max_comment_chars = 2000
max_suppressions = 200          # live suppressions at once
max_suppression_days = 90       # longest expiry a suppression may have
retention = 0                   # drop records not updated for this long, e.g. "30d"; 0 keeps them
refresh_seconds = 10            # how often suppressions are re-read from a shared store
```

`[triage]` needs a restart to change.

## The model

A **triage record** belongs to an incident (`incident:<id>`) or to a **case**, a running thread
about one source: `case:ip:<address>` or `case:actor:<fingerprint>`. An incident with no record
is `new`.

These implicit cases follow one address or one actor. For a campaign across several, with a
severity, an assignee group, a timeline and response-time targets, open an
[explicit case](cases.md).

| Field | Meaning |
| --- | --- |
| `status` | `new`, `acknowledged`, `false_positive` or `resolved`. `new` and `acknowledged` are open |
| `owner` | who is on it, free text up to 256 characters |
| `comments` | `{ id, author, at, text }`, oldest first, at most `max_comments` of at most `max_comment_chars` each |
| `createdAt`, `updatedAt`, `updatedBy` | when, and which key or dashboard user, last changed it |
| `detector`, `ip` | copied from the incident when the record is made, for metrics and erasure |
| `tenant` | the incident's `sensor.tenant`, or the tenant a case was opened for. Absent on records written before tenants or about unstamped incidents. *Experimental* |

A comment thread that is full refuses the next comment (409) rather than dropping an old one.
Comments are stored as typed and rendered as text, never as markup.

## Suppressions

A suppression says "this detector, on this traffic, is expected until this date":

| Field | Required | Meaning |
| --- | --- | --- |
| `detector` | yes | the detector id it covers |
| `path` | no | a glob on the request path: `*` matches any run of characters, everything else is literal. Starts with `/` or `*` |
| `address` | no | an IP address or CIDR |
| `fingerprint` | no | an actor fingerprint |
| `reason` | yes | why, up to 1024 characters |
| `expiresAt` | yes | an instant in the future, at most `max_suppression_days` away |
| `tenant` | no | only incidents stamped with this tenant. A reader bound to tenants always gets one (its own); unscoped suppressions are for unbound administrators only. *Experimental* |

Every criterion given must match. A hit is suppressed only when **every** detection on it is
covered: a decoy-path hit from your uptime checker can be suppressed, but if the same request also
replays a honeytoken it is not.

A suppressed hit is still **recorded, scored and answered** exactly as before. It gets two
fields: `suppressed` (the suppression's id) and `alert: false`. Suppressions are applied after
detection, scoring and the policy, so they cannot weaken the [proof guard](../concepts/the-guard.md)
or stop a block.

- The [notification hub](alert-sinks.md) and [webhooks](webhooks.md) skip incidents with
  `alert: false`; the hub counts them as `withheld`.
- The dashboard hides suppressed incidents unless **Show suppressed** is pressed.
- Expired suppressions are removed by the next sweep (every `refresh_seconds`), with an
  operator-log entry from `system`. At most `max_suppressions` are live at once.

Matching is done in memory on the request path; a store that cannot be read leaves the last
known list in force, and a store that never answered means no suppressions. The path matcher is
linear in the path length and refuses paths over 8192 characters.

## Who may do what

| | Management API scope | Dashboard role and control |
| --- | --- | --- |
| Read triage and suppressions | `incidents:read` | any role that sees incidents |
| Change status, owner, comment, bulk acknowledge | `triage:write` | analyst or admin, with `[dashboard.controls] triage` |
| Create or remove suppressions | `admin` | admin, with `[dashboard.controls] suppress`, and authentication on |

Every change is recorded in the [operator log](operator-log.md) under the key's name or the
dashboard user:

| Action | Target | Detail |
| --- | --- | --- |
| `triage.update` | the record | `before` and `after` status and owner |
| `triage.bulk` | `<n> incidents` | the change, and the first 50 targets |
| `triage.comment` | the record | the comment id and its length, never its text |
| `triage.suppress` | the suppression id | the suppression |
| `triage.unsuppress` | the suppression id | |
| `triage.suppression-expired` | the suppression id | the detector and expiry; actor `system` |

## Management API

| Route | Scope | Answers |
| --- | --- | --- |
| `GET /triage?status=&owner=&kind=&limit=` | `incidents:read` | `{ records }`, summaries without comments; `limit` up to 1000, default 100; `owner=` (empty) means unowned |
| `POST /triage/bulk` `{ ids, status?, owner? }` | `triage:write` | `{ updated, missing }`, at most 500 ids |
| `GET /incidents/:id/triage`, `GET /cases/:case/triage` | `incidents:read` | `{ triage }` |
| `PATCH /incidents/:id/triage`, `PATCH /cases/:case/triage` `{ status?, owner? }` | `triage:write` | `{ triage }`; `owner: null` clears it |
| `POST /incidents/:id/comments`, `POST /cases/:case/comments` `{ text }` | `triage:write` | 201 `{ triage }` |
| `GET /suppressions` | `incidents:read` | `{ suppressions }` |
| `POST /suppressions` | `admin` | 201 `{ suppression }` |
| `DELETE /suppressions/:id` | `admin` | `{ removed }` |

`:case` is `ip:<address>` or `actor:<fingerprint>`. With triage off every route answers 404.

## Tenants

On an installation serving [several customers](multi-tenancy.md), every route above is served to a
key bound to tenants, filtered to its tenants, and the dashboard does the same for a bound viewer:

- Lists, reads and writes see only records whose `tenant` is one of the reader's. Another tenant's
  incident, and a record with no tenant, is a `404`, for writes as for reads; a bulk change naming
  another tenant's incident counts it as `missing`, and the service refuses a whole batch rather
  than writing part of it if any stored record in it is outside the reader's tenants.
- A case is the reader's own tenant's: `ip:203.0.113.7` from a key bound to `acme` is stored as
  `case@acme:ip:203.0.113.7`, so two customers' analysts never share one thread. A key bound to
  several tenants adds `?tenant=`; an unbound key without it reaches the installation-wide
  `case:ip:…`, and with `?tenant=acme` acme's.
- A suppression created by a bound reader is scoped to its tenant (it names one with `tenant` when
  bound to several, and one outside its tenants is a `403`). It sees and removes only those.
- An unbound analyst's edit of an old record without a tenant stamps it with its incident's.
Bad input answers 400 naming the field; a full comment thread or the suppression cap answers 409.

```sh
curl -X PATCH -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"status":"false_positive","owner":"jo"}' https://sensor:9100/incidents/abc/triage
```

## Dashboard

With `[triage]` on, the Incidents screen shows a status chip on every row and a triage panel in
the detail view: status buttons, owner with **Assign to me**, and the comment thread. The toolbar
filters by status (`open` is new or acknowledged) and owner (mine, unowned), and **Acknowledge
page** marks every incident on the page in one change. The Statistics screen gains a
**noisy detectors** table: per detector, how many incidents were triaged, how many were false
positives, and how many a suppression covered. Admins with the `suppress` control get a
**Suppressions** screen, and a "suppress this" form in the incident detail.

```toml
[dashboard.controls]
triage = true     # analysts and admins change status, owner and comments
suppress = true   # admins create and remove suppressions; needs authentication
```

Writes go through the dashboard's same-origin and JSON checks like every other control.

## Stores

- `memory` keeps records in the process; they are gone on restart. The service warns when the
  management API is on with a memory triage store.
- `file` is an append-only JSONL log, replayed at start and compacted when it grows past twice the
  live records. When `[store.file] encrypt` is on every line is sealed with the same key. A line
  that does not parse is skipped and counted, not fatal.
- `redis` keeps two hashes, `<prefix>triage:records` and `<prefix>triage:suppressions`, on
  `[store.redis]`. Several sensors sharing it share suppressions, picked up within
  `refresh_seconds`.

`max_records` evicts closed records (false positive, resolved) before open ones, least recently
updated first.

## Privacy

[Access and erasure requests](privacy.md) cover triage: an export lists the records about the
address (by its pseudonym too, when pseudonymisation is on), and an erasure removes them, the
case for that address, and suppressions naming exactly that address. A CIDR suppression is about
a network and stays. `retention` drops records not updated for that long; set it alongside the
hit store's retention.

## Metrics

| Series | Type | Meaning |
| --- | --- | --- |
| `hackerpot_triage_total{detector,status}` | counter | status changes, by the incident's detector: the false-positive rate per detector |
| `hackerpot_triage_open` | gauge | triaged records that are `new` or `acknowledged` |
| `hackerpot_triage_suppressed_total` | counter | hits a suppression covered |
| `hackerpot_triage_suppressions` | gauge | live suppressions |

They are counted in this process and appear on `/metrics` when triage is on.

## In code

```ts
import { FileTriageStore, TriageService, withSuppressions } from "hackerpot";

const triage = new TriageService({ store: new FileTriageStore({ path: "data/triage.jsonl" }), operatorLog });
await triage.start();
const engine = new HoneypotEngine({ store: withSuppressions(store, triage) });
// ManagementServer({ ..., triage }), startDashboard(engine, { triage, controls: { triage: true } })
```

`withSuppressions(store, marker)` marks each hit before the inner store records it, so the
stored record and every sink see the same flags.

## Related

- [Case management](cases.md) — explicit cases, merge and split, response-time targets, assignment rules
- [The dashboard](dashboard.md) — roles and controls
- [Management API](management-api.md) — scoped keys and `triage:write`
- [The operator log](operator-log.md) — where every triage change is recorded
- [Metrics](metrics.md) — the triage series
- [Privacy and data governance](privacy.md) — erasure and retention
- [Configuration](../reference/configuration.md) — `[triage]`
