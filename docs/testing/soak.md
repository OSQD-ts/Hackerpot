# Soak testing

Several replicas sharing Redis, held at a steady rate for hours, and judged against limits.

← [Documentation](../index.md) · [Testing](index.md)

---

[`npm run load`](../operations/performance.md#running-it) answers how fast one process is. A soak
answers what a short run cannot: whether a cluster of them stays healthy over hours. Memory that
creeps, file descriptors that leak, a sink that quietly loses events, two replicas that both think
they lead: none of these show in twenty seconds.

## Running it

```bash
npm run soak                                            # 3 replicas, 2 minutes, 50 requests/s
npm run soak -- --replicas 3 --hours 8 --rate 200       # overnight
npm run soak -- --minutes 10 --rate 100 --chaos         # kill the leader mid-run, restart it
npm run soak -- --limits ./my-limits.json --out ./soak-results
npm run soak -- --help
```

| Option | Default | |
| --- | --- | --- |
| `--replicas n` | 3 | replicas to start, 1 to 8 |
| `--hours h` / `--minutes m` | 2 minutes | how long to measure, after the warm-up; at most a week |
| `--rate r` | 50 | requests a second across all replicas, at most 2,000 |
| `--interval s` | duration / 30, between 5 and 60 | how often a line is printed and the report rewritten |
| `--warmup s` | 5 | traffic before measuring starts |
| `--chaos` | off | kill a replica with SIGKILL mid-run and restart it |
| `--chaos-at s`, `--chaos-down s` | 40 % of the run, 5 | when, and for how long |
| `--limits file` | [`scripts/soak-limits.json`](../../scripts/soak-limits.json) | what passes |
| `--redis url` | see below | the Redis to share |
| `--max-hits n` | 5000 | `[store.redis] max_hits` for the replicas |
| `--out dir` | `.soak/<time>/` (gitignored) | where the report goes |

Run it under `nice` on a shared machine. The exit code is 0 when every judged check passed, 1 when
one failed, and 0 with a `soak skipped:` line when there is no Redis.

### Redis

The replicas share one Redis with `[cluster]` on, as a real deployment does. The harness takes the
first of `--redis`, `HP_IT_REDIS_URL` (the variable the [integration suite](integration.md) uses,
printed by `npm run integration:up`) and `REDIS_URL`. With none set and `redis-server` on `PATH`, it
starts a private, memory-only server on a free port (no snapshot, no AOF, 256 MB, refusing writes
rather than evicting) and stops it afterwards. With none of those, the run is skipped with a
message saying so. Every key it writes is under a prefix naming its process and start time, and is
removed at the end.

## What it does

It starts N copies of the service from source, each with a generated configuration: the Redis
store and `[cluster]` (with a 3 s lease renewed every second, so a handover takes seconds rather
than the production default's 20), the metrics listener, the management API, the dashboard, the
FTP, SMTP and telnet honeypots, and a `[splunk]` sink pointing at a HEC endpoint inside the harness.
Requests go round-robin to the replicas that are up, as a load balancer would, at a fixed rate:
requests are started on a clock, not when the previous one finishes, so a slow replica shows as
latency rather than as a lower rate.

| Traffic | Weight | What it is |
| --- | --- | --- |
| `benign` | 55 | the [corpus](corpus.md)'s human requests and ordinary pages, from 5,000 addresses |
| `attack` | 20 | every single request of the corpus's hostile cases, from 500 attacker addresses |
| `canary` | 4 | a decoy probe (`/.env`) from an address used once, one per sequence number |
| `protocol` | 7 | an FTP, SMTP or telnet login session |
| `management` | 7 | `/incidents`, `/stats`, `/metrics`, `/health` on the management API |
| `dashboard` | 7 | `/api/incidents`, `/api/stats`, `/api/counts` on the dashboard |

Corpus cases that need controlled DNS, a pinned source address, HTTP/2 or pacing are left out, the
same exclusions as `npm run simulate:corpus`.

### What it records

Each interval, a progress line per replica and a row in the report:

- latency p50, p95, p99 and max per kind of traffic, the rate achieved, errors;
- per replica: resident memory, heap used and total, event-loop delay (p50, p99, max), open handles
  and file descriptors, CPU, whether it holds the lease;
- the store's errors (`hackerpot_store_errors_total`) and the hit log's length in Redis;
- the sinks' queue and drops (`hackerpot_sink_queued`, `hackerpot_sink_dropped_total`), the events
  the notification hub held back from its alerting sinks (`hackerpot_notify_suppressed_total`; the
  Splunk sink the soak reads is not behind those bounds), and what the HEC endpoint received;
- the live feed's and webhooks' drops;
- who leads, polled once a second.

Heap, event-loop delay, handles and descriptors are what only the process can see. A small module,
[`scripts/soak-probe.mjs`](../../scripts/soak-probe.mjs), is loaded into each replica with
`--import` and reports them over the IPC channel; its timer and the channel are unreferenced, so it
never keeps a replica alive or delays its shutdown. CPU and resident memory come from `/proc`.

The Redis store has no write queue to measure: each hit is one `MULTI` awaited before the response,
and the only queue is ioredis's offline queue during a disconnect, bounded by
`max_retries_per_request`. A write that fails is counted in `hackerpot_store_errors_total`, which
is what the report shows as the store's drops.

### Canaries: checking that no hit is lost

Counting incidents cannot prove none were lost: the log is trimmed at `max_hits`, a refused request
records nothing by design, and a restarted replica forgets its counters. So the harness sends
canaries: each from its own address in `100.64.0.0/10`, never used twice, so it is never refused for
an earlier canary's score and can be found by address alone. A canary a replica answered must be in
Redis, because the store write completes before the response is sent, and must reach the sink.

Every interval it reads the retained part of the hit log and settles the canaries sent more than
five seconds earlier:

- **answered and in both**: fine;
- **unanswered**: in flight to a replica that was killed, or failed; not a loss, since nobody was told
  it was recorded;
- **missing from the store**: lost, unless `hackerpot_store_errors_total` explains it. A canary older
  than the oldest retained hit is counted as unverifiable rather than lost; raise `--max-hits` if
  that number is large;
- **missing from the sink**: lost, unless a counted sink drop or the hub's suppression explains it, or
  it was answered by a replica killed before its sink flushed (a sink's queue is in memory).

The notification hub in front of every sink holds back repeats of one address inside a 60 s window
and everything past 200 events a window, by design (see
[alert sinks](../operations/alert-sinks.md#the-bounds-that-keep-alerting-from-becoming-the-outage)).
At soak rates the ceiling is reached within seconds, so most canaries never reach the sink and the
sink check can only bound the loss, not prove there was none. The report says how many were held
back.

### Chaos

With `--chaos`, at `--chaos-at` seconds the current leader (or any replica, if none leads) is taken
out of the rotation, killed with SIGKILL, and restarted `--chaos-down` seconds later on the same
ports. The report records when a new leader was seen: with the soak's lease that should be within
`lease_ms + renew_ms` (4 s) plus a poll, the window
[high availability](../operations/high-availability.md#the-leader-lease) documents. Requests in
flight to the killed replica are counted as chaos errors, not as the service's errors.

## Pass or fail

The limits file is JSON; unknown keys are refused, so a misspelt limit cannot pass silently. Copy
[`scripts/soak-limits.json`](../../scripts/soak-limits.json) and change what you need:

| Key | Default | Fails when |
| --- | --- | --- |
| `memoryGrowthMbPerHour` | 50 | a replica's resident memory grows faster than this, as a least-squares slope over its longest lifetime after warm-up |
| `minSecondsForSlope` | 1800 | below this many measured seconds, the slope is reported but not judged: a warming heap's first minutes say nothing about a day |
| `p99Ms` | 250 for HTTP, 2000 for protocol, management and dashboard | the whole run's p99 for a kind exceeds its ceiling |
| `maxErrorRate` | 0.001 | more than this fraction of requests failed, outside the chaos window |
| `maxUnexplainedDrops` | 0 | canaries are missing beyond what store errors, sink drops, hub suppression and the chaos window explain |
| `maxSimultaneousLeaders` | 1 | more replicas hold the lease at once. One poll with two is forgiven (the observer reads replicas one after another during a handover); two consecutive polls are a split brain |
| `maxLeaderlessMs` | 10000 | the cluster goes this long without a leader once the first was elected |
| `eventLoopP99Ms` | 200 | any replica's event-loop delay p99 in any interval exceeds this |
| `maxFdGrowth` | 64 | a replica gains this many file descriptors between its first measured interval and its last |
| `warmupIntervals` | 1 | intervals at the start of each lifetime left out of the slope and growth checks |

## The report

`soak-report.json` and `soak-report.md` in `--out`, rewritten after every interval, so a run that
dies (or that you stop with Ctrl-C) still leaves what it measured. The markdown leads with the
verdict and each check, then latency over the run, the canaries, leadership and chaos, each
replica's trend, and a row per interval. The replicas' generated configurations sit beside them;
the keys in them are random per run.

## A long run

For a real soak, use a machine that is not doing anything else, give it hours, and keep the rate
at what you expect in production with headroom:

```bash
nice -n 10 npm run soak -- --replicas 3 --hours 8 --rate 200 --chaos --out ./soak-8h
```

Eight hours at 200 requests a second is 5.8 million requests. Each replica stays near its
steady-state memory (see the [capacity table](../operations/performance.md#several-replicas-sharing-redis)),
so 3 replicas need about 1 GB plus Redis; the harness itself stays under 200 MB, because latency is
kept in fixed-size reservoirs and canaries are forgotten once settled. Canary addresses repeat
after about four million (six days at the default mix and 200 requests a second); past that, a
repeated address can carry an earlier canary's score.

## Related

- [Performance](../operations/performance.md) — one process under load, and the capacity table
- [High availability](../operations/high-availability.md) — the lease and its failover window
- [Integration tests](integration.md) — the same components against real backends
