# Performance

What one HackerPot process sustained in a load test, how to run it yourself, and how to size and
limit a deployment.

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
