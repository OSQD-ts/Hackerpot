# Performance

What one HackerPot process sustained in a load test, what three replicas on one Redis did in short
soak runs, how to run both yourself, and how to size and limit a deployment.

← [Documentation](../index.md) · [Operations](index.md)

---

> These numbers were measured on one machine, on one day, while other work was running on it.
> They describe that machine, not a guarantee. Run `npm run load` on your own hardware before you
> size anything from them.

## Running it

```bash
npm run load                                     # 20 s, 8 connections, against a fresh service
npm run load -- --duration 60 --connections 32   # capped at 120 s and 64 connections
npm run load -- --traces                         # the same with [otel] traces on at 5 %
npm run load -- --target http://127.0.0.1:4004   # HTTP only, against something already running
npm run load -- --json                           # the summary as JSON
```

`scripts/load.ts` starts the shipped service from source (`src/standalone.ts`) with a generated
configuration: a memory store, the [metrics listener](metrics.md#a-listener-for-metrics-only), and
the FTP and SMTP honeypots. It drives the service over real sockets with keep-alive connections and
this mix, by weight:

| Traffic | Weight | What it is |
| --- | --- | --- |
| `clean` | 70 | browser requests to ordinary pages, from 5,000 addresses in `10.0.0.0/8` |
| `probe` | 15 | decoy paths (`/.env`, `/wp-login.php`, `/.git/config`…) with scanner agents |
| `payload` | 10 | SQL injection, XSS, traversal, command injection, SSRF in the query string |
| `login` | 5 | one failed FTP or SMTP login per connection: banner, credential, quit |

Every simulated client gets its own address through `X-Forwarded-For`, which the generated
configuration trusts from `127.0.0.1` only. That keeps the test honest about blocking: each of the
500 attacker addresses scores, gets blocked and is then refused cheaply (`403`), as it would be in
production, and no clean visitor is blocked by somebody else's score. The tarpit answers at once
(`[responses.tarpit] delay_ms = 0`): a tarpit holding a probe for eight seconds is the honeypot
working, and timing it would time the delay. The service logs a line per hit, as it would in
production; the load generator reads and discards them.

It reports p50, p95, p99 and maximum latency per kind of traffic, throughput, the error rate (a
socket error, a deadline, or a 5xx on clean traffic), the service's own evaluation-time histogram,
and the service's resident memory and CPU from `/proc`. Latency samples are kept in a fixed
reservoir and every request has a 10-second deadline, so the generator stays bounded too. On a
shared machine, run it under `nice`.

## Measured

**Machine.** Intel Core Ultra 9 185H (22 logical cores), 30 GB, Linux 7.0, Node 22.22.1, the
service run from source through `tsx`. The load generator ran on the same machine, under
`nice -n 10`. Other jobs were running throughout (a load average between 6 and 19 on 22 cores), so
each configuration was run more than once and the spread is reported. 5 s warm-up, then 20 s
measured, 2026-12-13.

| Connections | Throughput | Clean p50 / p95 / p99 | Probe p50 / p95 / p99 | Login p50 / p95 | Errors | Service RSS peak | Service CPU |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 1,530 req/s | 0.16 / 0.47 / 0.73 ms | 0.11 / 0.37 / 0.78 ms | 2.8 / 42.5 ms | 0 | 164 MB | 22 % of a core |
| 8 | 5,710 req/s | 0.26 / 0.93 / 1.51 ms | 0.19 / 0.83 / 1.37 ms | 5.1 / 43.7 ms | 0 | 192 MB | 76 % |
| 8, machine busy | 2,690 req/s | 0.73 / 5.6 / 10.6 ms | 0.64 / 5.6 / 11.2 ms | 41 / 62 ms | 0 | 176 MB | 68 % |
| 32 | 11,360 req/s | 1.30 / 2.90 / 4.69 ms | 1.28 / 2.88 / 4.59 ms | 33 / 52 ms | 0 | 205 MB | 104 % |

The evaluation itself, from the service's own `hackerpot_evaluation_duration_ms` histogram, stayed
at or under 0.1 ms at the median and 0.25 ms at p99 in every undisturbed run: almost all of a
request's latency is the HTTP server, the socket and queueing, not detection.

What to read from it:

- **One process is bounded by one core.** At 32 connections the service used a whole core and
  latency grew with queueing rather than with work. Throughput past that point needs more
  processes, not more connections.
- **The run marked "machine busy"** is the same configuration as the row above it, measured while
  other jobs took most of the machine: half the throughput and six times the tail. That is what a
  noisy neighbour does to a honeypot, and why the numbers above are a description, not a promise.
- **Logins** cost a connection each, and about half of them showed a 40 ms step at p95. That is the
  TCP delayed-acknowledgement interval interacting with the emulators' multi-line replies, not
  processing time; a real attacker's login costs the same.
- **Memory** settled between 160 and 205 MB resident, including the `tsx` loader the test runs
  under (the built `dist/` is smaller). It grows with what the process remembers, all of it capped:
  the memory store's `max_hits`, the activity windows, at most 100,000 addresses for the IP gauges,
  10,000 for the refusal sampler.
- **Errors**: none in any run.

### Tracing cost

The same 8-connection run, alternated with tracing on (`[otel] traces = true`, the default 5 %,
spans exported to a local collector that discards them):

| Run | Throughput | Clean p50 / p95 / p99 | Service RSS peak | Service CPU |
| --- | --- | --- | --- | --- |
| off | 5,710 req/s | 0.26 / 0.93 / 1.51 ms | 192 MB | 76 % |
| traces at 5 % | 5,790 req/s | 0.25 / 0.86 / 1.48 ms | 198 MB | 76 % |
| traces at 5 % (second run) | 5,350 req/s | 0.34 / 1.07 / 1.77 ms | 205 MB | 82 % |

The difference sits inside the run-to-run spread on this machine. Every probe in this mix that rests
on proof is traced (proof is always kept), so the traced runs exported far more than 5 % of
requests. The [performance guard](../testing/index.md) measures the same thing without the network:
`npm run bench:guard` has a traced clean request and a traced probe, both inside the untraced
budgets.

## Several replicas sharing Redis

`npm run soak` ([soak testing](../testing/soak.md)) runs several replicas on one Redis with
`[cluster]` on, behind a round-robin balancer inside the harness, at a fixed rate with a mix of
benign and corpus attack traffic, decoy-probe canaries, FTP/SMTP/telnet sessions, management API
reads and dashboard queries (by weight 55 / 20 / 4 / 7 / 7 / 7), and records latency, memory,
event-loop delay, descriptors, store and sink losses and leadership per interval.

> **Short runs only.** These are runs of 90 to 150 seconds on a shared laptop, not soaks. They show
> what a cluster does in its first minutes, not whether it holds for a day: memory slopes over two
> minutes are reported by the harness but deliberately not judged. Run the long version below
> before relying on any of this.

**Machine.** Intel Core Ultra 9 185H (22 logical cores), 30 GB, Linux 7.0, Node 22.22.1; three
replicas run from source through `tsx`, a private `redis-server` 7, the harness on the same machine
under `nice -n 10`. Other jobs were running throughout, with a load average between 10 and 35 on 22
cores. `[store.redis] max_hits = 5000`, the soak's 3 s lease renewed every second, 5 s warm-up,
2026-12-14.

| Run | Rate | Benign p50 / p95 / p99 | Attack p99 | Protocol p99 | Management / dashboard p99 | Errors | Peak RSS per replica | Worst event-loop p99 | Canaries lost from the store | Leader handover |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 90 s, leader killed at 36 s | 40 req/s | 3.9 / 6.4 / 13.1 ms | 25 ms | 91 ms | 54 / 31 ms | 0 of 3,600 | 168–172 MB | 36 ms | 0 of 140 | 3.0 s |
| 150 s, leader killed at 60 s, machine busy | 200 req/s | 5.0 / 555 / 1,040 ms | 1,160 ms | 1,047 ms | 856 / 988 ms | 34 of 30,000 | 301–321 MB | 396 ms | 0 of 1,148 | 3.1 s |
| the same run, the 45 s before the kill | 200 req/s | 3.0 / 27–45 / 85–87 ms (all traffic) | | | | 0 | 174–191 MB | 45 ms | 0 | |
| 90 s, no chaos | 400 req/s | 2.8 / 69 / 167 ms | 96 ms | 225 ms | 168 / 203 ms | 0 of 36,000 | 277–349 MB | 76 ms | 0 of 1,515 | |

What to read from it:

- **No hit was lost from the store**, in any run, including a leader killed with SIGKILL: every canary
  a replica answered was in Redis. The store write is awaited before the response, so the only
  incidents a crash can lose are those of requests the client never got an answer to.
- **One leader at a time, and a handover inside its window.** No poll ever saw two leaders, and after
  each SIGKILL a new leader was seen 3.0 to 3.1 s later, inside the soak lease's `lease_ms + renew_ms`
  of 4 s. With the production defaults (15 s, 5 s) that window is 20 s.
- **The 200 req/s run** went through a burst of load from other jobs on the machine (the load average
  passed 30) at the moment the killed replica was restarting and compiling under `tsx`: its latency
  tail is the machine's, as the 45 s before the kill show. Its 34 errors were connection resets on
  reused keep-alive sockets; the harness now retries such a request once and counts it, as a load
  balancer does.
- **Latency grows with the retained log.** In the 400 req/s run the Redis hit log reached `max_hits`
  at about 60 s, and interval p99 rose from 87 ms in the first 15 s to 168 ms by 75 s. The management
  `/stats` and the dashboard's statistics read the whole retained log per call, so their cost scales
  with `max_hits`. Size `max_hits` to what you read, not only to what Redis can hold, and confirm
  with a long run.
- **Memory** rose from about 200 to 280–350 MB per replica over these minutes, while the hit log
  filled and the heaps warmed. Whether it levels off is what the hours-long run is for.
- **The SIEM sink received every canary at 40 req/s, and few at 200 or 400.** The notification hub
  in front of every sink passes at most 200 events a minute per replica
  ([by design](alert-sinks.md#the-bounds-that-keep-alerting-from-becoming-the-outage)); the rest is
  now counted in `hackerpot_notify_suppressed_total`, added after these runs found the loss
  invisible on `/metrics`. Since then the SIEM and log-shipping sinks are no longer behind that
  ceiling ([alert sinks](alert-sinks.md#the-bounds-that-keep-alerting-from-becoming-the-outage)):
  they receive every incident, and only their own queue bounds what they drop.

To reproduce, and to run the soak this table is not:

```bash
nice -n 10 npm run soak -- --replicas 3 --minutes 1.5 --rate 40 --chaos     # the first row
nice -n 10 npm run soak -- --replicas 3 --minutes 1.5 --rate 400            # the last row
nice -n 10 npm run soak -- --replicas 3 --hours 8 --rate 200 --chaos --out ./soak-8h   # a real soak
```

The long run judges the memory slope (after 30 minutes), p99 per kind, the error rate, unexplained
losses, one leader at a time and event-loop delay against
[`scripts/soak-limits.json`](../../scripts/soak-limits.json), and writes `soak-report.md` and
`soak-report.json` after every interval.

## Sizing and limits

Starting points, to be checked against your own `npm run load`:

| | Recommendation |
| --- | --- |
| CPU | One core per process. A sensor answering the internet at a few hundred requests a second uses a small fraction of it; past several thousand a second, run more replicas behind the load balancer, with [Redis](stores.md) so they share scores and blocks |
| Memory | Request 256 MB and limit 512 MB per process (the Helm chart's defaults are 128 Mi requested, 512 Mi limit). Raise the limit with `[store.memory] max_hits` or a large `[engine]` activity window, not with traffic: everything keyed by a client is capped |
| Connections | Put the honeypot behind a proxy or load balancer that caps concurrent connections per client; the tarpit, drip-feed and large-payload actions each have their own `max_concurrent`, and the protocol listeners `max_connections` |
| Store | For more than one replica, Redis; the hit log is bounded by `[store.redis] max_hits`. Watch `HackerpotStoreErrors` and the `store` readiness check |
| Sinks | Each SIEM sink drops rather than queues past `max_queued`; size `batch_size` and `max_queued` to your collector, and alert on [`HackerpotSinkDropping`](alerts.md#hackerpotsinkdropping) |
| Tracing | Leave `trace_sample_ratio` at 0.05 or below on a public sensor; proof incidents are kept regardless |

Watch the [Operations dashboard](alerts.md#the-dashboards)'s evaluation-time panel: if p99 rises
while traffic does not, something on the request path got slower, which is exactly what
`bench:guard` exists to catch before a release.

## Related

- [Metrics](metrics.md) — `hackerpot_evaluation_duration_ms` and every other series
- [Alerts](alerts.md) — the rules and dashboards that watch a running deployment
- [Alert sinks](alert-sinks.md#traces) — what tracing records
- [Kubernetes](../integration/kubernetes.md) — resource requests, replicas and Redis in the chart
- [Soak testing](../testing/soak.md) — several replicas on one Redis, for hours
