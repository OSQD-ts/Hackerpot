# Legal holds

Keeping named hits out of retention, expiry, erasure and rekey while a matter needs them.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental, off by default. Retention by age and erasure on request are what a privacy programme
asks for; a preservation letter, a litigation hold or a law-enforcement request asks for the
opposite on a few records. A legal hold names those records, says why, who set it and until when,
and every path that deletes data skips them until the hold is lifted or expires.

```toml
[holds]
enabled = true
path = "data/holds.json"
```

```bash
hackerpot holds set --ip 203.0.113.7 --from 2026-11-01 --reason "preservation letter, matter 2026-114" --by counsel
hackerpot holds list
hackerpot holds lift h_5f0c2a9e1b7d3c44 --reason "matter closed" --by counsel
```

## What a hold names

A hold holds a hit when the hit matches **every** part the hold names:

| Part | CLI | API field | Matches |
| --- | --- | --- | --- |
| addresses | `--ip` (repeatable) | `ips` | the hit's address, written as an address or as the [pseudonym](privacy.md#pseudonymisation) the store shows; an address also matches its current and previous pseudonyms |
| time range | `--from`, `--to` | `from`, `to` | the hit's timestamp, inclusive at both ends; either end may be open |
| case | `--case` | `case` | an incident, address or actor of an explicit [case](cases.md), read when the hold is set |
| incidents | `--incident` (repeatable) | `incidents` | the hit's id |
| query | `--fingerprint`, `--detector`, `--sensor`, `--site`, `--tenant` | `query` | the hit's fingerprint, a detector that fired on it, its sensor id, site or tenant |

A hold must name at least one part and must give a reason. `--expires` (`expires`) ends it on its
own; a hold without one lasts until it is lifted. A case hold takes the case's members as they are
when it is set: incidents added to the case afterwards are not held until a new hold is set.

## What skips held data

| Path | With a hold |
| --- | --- |
| Memory store retention | held hits stay at the head of the buffer. The `max_hits` count cap still applies |
| File store pruning | a rolled segment holding a held record is never pruned, by count or by age |
| Redis retention | an expired, held entry is moved to `<key_prefix>held` (atomically, in the same script that pops it) instead of being removed; each later sweep releases entries no hold covers any more. The `max_hits` cap on the hit log still applies to entries not yet moved |
| Elasticsearch retention | the `delete_by_query` sweep carries a `must_not` clause per hold. With `ilm = true` whole indices are deleted and holds cannot be honoured: the service logs a `holds.elastic_ilm` warning |
| Postgres retention | an expired partition holding a row a hold covers is not dropped: its other rows are deleted (10,000 a pass, the condition `NOT (…)` built from every hold as bind parameters) and the partition is dropped on a later pass, once nothing in it is held. Partitions with nothing held are dropped as before. Tenant retention and erasure carry the same condition |
| ClickHouse retention | with `[holds]` enabled the table TTL is removed, since a TTL drops parts whatever they hold, and a sweep every five minutes deletes rows past the age that no hold covers, with their annotations, in the configured `erase_mode` (10,000 a pass). Erasure carries the same condition |
| [Archive](archive.md) expiry | an object a hold may cover is never deleted by `expire_after`, and `delete_local` keeps a held segment |
| Object lifecycle rules | with `[archive] object_legal_hold = true` the vendor's own legal hold (S3 `legal-hold`, Cloud Storage `temporaryHold`, Azure `legalhold`) is placed on every object a hold may cover and released when no hold does; this also stops a bucket lifecycle rule |
| Erasure | refused, see below |
| `hackerpot privacy rekey` | a pseudonym a hold names, and every token on a held file-store record, is not moved. With a hold by time, case or query active, Redis and Elasticsearch are not rekeyed at all, because their held records cannot be told apart there |

Matching an archived object is conservative: an object is treated as held when its time span
overlaps the hold's range and its address index names a held address (or has no index). Objects
are never downloaded to decide.

## Erasure of held data

An erasure (`DELETE /privacy/subjects/<address>`, `hackerpot privacy erase`) is refused before any
store is touched when a hold names the address, or when any of the address's records (as the
stores export them) matches a hold, by time range, case or query:

```
HTTP/1.1 409 Conflict
{"error":"this address's records are under legal hold (h_5f0c2a9e1b7d3c44); erasure is refused until the hold is lifted (DELETE /holds/<id> or hackerpot holds lift <id>)","holds":["h_5f0c2a9e1b7d3c44"]}
```

The CLI exits 1 with the same sentence. A store that cannot export by address, or an export cut
short at its limit, is refused whenever any hold is active: it cannot be shown that nothing held
would go. As a second line, each store's own erasure keeps a held record even when called directly,
and says so in its report: `N record(s) under a legal hold were kept`.

## Managing holds

Over the [management API](management-api.md), `admin` scope only. Holds cover every tenant's data,
so a [tenant-bound key](multi-tenancy.md) is refused:

| Route | |
| --- | --- |
| `GET /holds?state=active\|lifted\|expired` | every hold, newest first |
| `POST /holds` | set one: `{ "reason", "ips", "from", "to", "case", "incidents", "query", "expires" }`; `by` is the key's name. 201 |
| `GET /holds/<id>` | one hold |
| `DELETE /holds/<id>?reason=` | lift it; 409 when already lifted |

The [typed client](../integration/client.md) has `holds.list`, `get`, `set` and `lift`.

A hold is never deleted: lifting records `liftedAt`, `liftedBy` and the reason, so the file is the
history. Each change is an [operator-log](operator-log.md) entry, `hold.set` or `hold.lift`, with
the reason and the number of addresses, incidents and case members, never the addresses
themselves. A hold set with the CLI while the service runs reaches the operator log when the
service next reads the file (within 30 seconds), marked `"source": "file"`; the CLI also prints
the entry on stderr.

`/metrics` carries `hackerpot_holds{state="active|lifted|expired"}`.

## Storage

The holds are one JSON file (`hackerpot-holds/1`), written atomically with mode 0600 and read by
the service, every replica and the CLI. A replica re-reads it when it changes. A file that cannot
be read stops the service at startup and is reported on every later read: it is never taken to
mean "no holds". At most 10,000 holds, each naming at most 10,000 addresses or incidents. Back it
up with the rest of the installation's state.

## For other stores

A store added outside this package reads the holds through `HoldCheck`
(`import type { HoldCheck } from "@osqd/hackerpot"`):

```ts
interface HoldCheck {
  isHeld(hit: HoneypotHit): boolean;        // a hit an active hold covers
  hasActive(): boolean;                     // cheap: skip all hold work when false
  active(): readonly ActiveHold[];          // the compiled holds, to push down as a filter
  holdsNaming(ip: string): string[];        // hold ids naming this address, for erasure
}
```

A retention sweep that can express a hold as a query (`active()`: addresses, time range,
incidents, case members, query fields) excludes it there, as the Elasticsearch, Postgres and
ClickHouse stores do; one that cannot reads candidates and skips those `isHeld` accepts. A record
whose timestamp does not parse is inside every range, as `isHeld` treats it. The Postgres and
ClickHouse stores delete nothing while a hold cannot be translated (a range that does not parse;
for ClickHouse, holds naming more members than fit in one request's parameters) and log it once.

## Related

- [Archive to object storage](archive.md) — expiry and the vendor's legal hold
- [Privacy and data governance](privacy.md) — retention, erasure and rekey
- [The operator log](operator-log.md) — `hold.set` and `hold.lift`
- [Command line](../testing/cli.md#holds) — `hackerpot holds`
