# High availability

Several replicas of one service behind a load balancer: what they share, what only one of them
does, and what happens when that one stops.

← [Documentation](../index.md) · [Operations](index.md)

---

Two or more copies of `hackerpot serve` behind one load balancer keep the honeypot answering
through a node drain, a crash or a rolling upgrade. `[store.redis]` already makes them judge an
attacker together: scores, blocks, triage, the honeytoken registry and the policy history are
shared. What it did not stop is every replica running the same timers. Without `[cluster]`, three
replicas mean three pages for every attack, three resolves for every quiet alert, three hourly
summaries, and three retention sweeps racing over one hit log, each writing its own operator-log
entry.

```toml
[store.redis]
enabled = true
url = "redis://redis:6379"

[cluster]
enabled = true
# lease_ms = 15000   # how long the lease lasts without renewal
# renew_ms = 5000    # how often the leader renews and the others poll; at most half of lease_ms
# replica_id = ""    # empty: host name, process id and a random suffix; HACKERPOT_REPLICA_ID overrides
```

`[cluster]` is off by default and needs `[store.redis]`; turning it on without Redis is refused at
startup. It adds no dependency and no server: everything rides the connection the store already
opened. Every key is in [configuration](../reference/configuration.md#cluster).

## The leader lease

One replica holds a lease and runs the jobs that must happen once; the others skip those ticks.

- **Taken** with `SET <prefix>cluster:leader <token> PX lease_ms NX`: exactly one replica gets it.
- **Renewed** every `renew_ms` by a script that extends the key only while it still holds this
  replica's token, so a replica that stalled past its lease can never extend somebody else's.
- **Fenced**: the token carries a number from `INCR <prefix>cluster:leader:fence`, larger for
  every lease ever granted. The jobs below are idempotent or claim their own work, so they only
  report it; it is there for a job of your own that writes somewhere a stale leader could too.
- **Given up promptly**: a replica believes it leads only until `lease_ms` minus a small margin
  after its last successful renewal was *sent*. One that cannot reach Redis stops running the jobs
  before its key can expire on the server, so two replicas never run them at once.
- **Released** on a clean shutdown (SIGTERM), so a rolling upgrade hands over within one
  `renew_ms`, not one lease.

After a crash, a follower takes over within `lease_ms + renew_ms` (20 s with the defaults). In
that window the once-only jobs do not run at all: a sweep or a resolve comes a few seconds late,
never twice. Gaining and losing the lease is logged (`kind: "cluster-leader"`) and written to the
[operator log](operator-log.md) as `cluster.lease-acquired` and `cluster.lease-lost`.

**Leadership never affects readiness.** A follower serves traffic exactly like the leader;
`/ready` checks the listeners and the store, not the lease.

## Which jobs run once, and which on every replica

| Job | Where it runs | Why |
| --- | --- | --- |
| Redis hit-log retention sweep | the leader | the log is one list in Redis; one sweep per tick, one `retention.sweep` entry |
| Elasticsearch retention sweep (delete-by-query, or installing the ILM policy) | the leader | the index is shared |
| Triage sweep: expired suppressions, records past `[triage] retention` | the leader, with `store = "redis"` | the store is shared; a `file` or `memory` triage store belongs to its process and sweeps there |
| Paging: resolving quiet groups, forgetting old ones, the hourly suppressed summary | the leader | see [shared paging groups](#shared-paging-groups) |
| Case response-time checks and breach escalation | the leader | a breach is escalated once; see [case management](cases.md#several-replicas) |
| Scheduled [restore drills](backup.md#automated-restore-drills) | the leader | one drill per schedule is the assurance; each replica drilling the same bundle would only multiply the load |
| Memory and file store retention | every replica | each holds its own data |
| Triage suppression refresh | every replica | each matches incidents against its own copy of the list |
| Policy history follow | every replica | each must put the newest shared version live in its own engine |
| Policy proposal expiry | every replica | a decision is claimed with `HSETNX`, so exactly one replica records it, and every replica must stop its own shadow comparison |
| Secret refresh | every replica | each process holds the resolved values it uses |
| Honeytoken registry refresh and use counts | every replica | refresh reads into the process; use counts are `HINCRBY`, already exact across replicas |
| Crawler range refresh, the traffic audit, OTLP metric push | every replica | each describes its own process |

## Shared paging groups

With `[cluster]` on, the [paging and ticketing](paging.md) sinks keep their groups in Redis under
`<prefix>paging:<sink>:` instead of in each process:

- **A group is opened once.** The first incident of a group does `SET …g:<key> … NX`; only the
  replica that gets `OK` sends the open. The others count the incident into the group.
- **Follow-ups are bounded across replicas.** Each group's updates are an `INCR` counter per fixed
  `update_window_seconds` window (a window every replica agrees on without a shared start time; in
  memory the window starts at the first update). The folded count and the running incident count
  are shared, so an update says how many incidents the group saw on every replica.
- **The hourly cap is shared.** `max_per_hour` is one `INCR` counter per clock hour that every
  replica spends from. In memory the hour starts at the first alert.
- **The leader sweeps.** Resolving a group quiet for `resolve_after_seconds` is claimed with `ZREM`
  on the set of active groups, and last hour's summary with `SET … NX`, so even two replicas that
  both believe they lead for a moment send each once.
- **The remote record is shared.** A ServiceNow `sys_id` or Jira issue key the opener received is
  stored with the group, so an update sent from another replica edits the same ticket.

**Failing open.** A Redis error on an incident falls back to that replica's own in-memory groups
for that incident, logged and counted in `hackerpot_paging_shared_fallbacks_total`. An outage can
therefore page once per replica, which is the failure chosen over not paging at all. At most 1000
incidents per sink are waiting on Redis at once; past that, new ones are folded without a request
and counted as folded.

## Metrics

Present when `[cluster]` is on:

| Metric | Type | |
| --- | --- | --- |
| `hackerpot_cluster_leader` | gauge | 1 on the replica holding the lease, 0 on the others. `sum(hackerpot_cluster_leader)` should be 1 |
| `hackerpot_cluster_lease_acquired_total` | counter | leases this replica acquired |
| `hackerpot_cluster_lease_lost_total` | counter | leases lost: taken over, or expired while Redis was unreachable. A clean release is not counted |
| `hackerpot_cluster_jobs_skipped_total` | counter | once-only job ticks skipped because another replica leads |
| `hackerpot_cluster_redis_errors_total` | counter | lease calls to Redis that failed or timed out |
| `hackerpot_paging_shared_fallbacks_total` | counter | shared paging calls that failed and fell back to this replica alone |

Worth alerting on: `sum(hackerpot_cluster_leader) == 0` for longer than `lease_ms + renew_ms`
(nobody runs the sweeps: Redis is unreachable from every replica), and `increase(hackerpot_cluster_lease_lost_total[15m]) > 3`
(the lease flaps: `renew_ms` is too close to Redis latency, or `lease_ms` too short).

## Kubernetes

The [Helm chart](../integration/kubernetes.md#more-than-one-replica) refuses `replicaCount` above 1
without Redis, and sets `HACKERPOT_REPLICA_ID` to the pod name, so the lease and its log lines
name the pod. Add `[cluster] enabled = true` to `config` alongside `[store.redis]`. A
`podDisruptionBudget` keeps one replica serving through a node drain; the lease moves with it.

## What it does not do

- It does not make Redis highly available. With Redis down, every replica still serves and
  records what it can (see [a store never takes the honeypot down](stores.md#a-store-never-takes-the-honeypot-down)),
  nobody leads, and paging falls back to each replica. Run Redis with Sentinel or a managed
  service if that matters.
- It does not share in-process state such as the activity windows behind rate detectors, the
  traffic audit or the live feed; each replica reports its own on `/metrics` and the feed.
- A separate `hackerpot dashboard` process holds no lease. With a Redis triage store it still
  sweeps on its own timer, as before; that is harmless, because each removal is claimed with
  `HDEL` and only the replica that removed a suppression records its expiry.

## Related

- [Stores](stores.md#redisstore) — what the Redis store shares
- [Paging and ticketing](paging.md) — groups, caps and resolves
- [Metrics](metrics.md) — every series
- [Design decisions](../design/decisions.md#several-replicas-one-leader-for-the-once-only-jobs) — why a lease and not a scheduler
