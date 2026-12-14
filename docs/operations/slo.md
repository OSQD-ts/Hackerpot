# Service levels

HackerPot's own service-level objectives: what it promises about itself, how that is measured, and
what happens when the promise is being broken.

← [Documentation](../index.md) · [Operations](index.md)

---

A honeypot that catches an attacker and tells nobody for an hour has failed at the one thing
operators run it for. The [alerts](alerts.md) say when a part is broken; these objectives say how
well the whole is doing, and how much room is left before it is not good enough.

Every objective is measured from series HackerPot exports ([metrics](metrics.md)), turned into
error ratios by recording rules, and watched by burn-rate alerts. All of it is generated, with the
rest of the monitoring pack, by `scripts/monitoring.mjs`: the targets below are the `SLOS` table at
the top of its service-level section, the one place to change them. Edit it, run
`node scripts/monitoring.mjs`, and the plain rule file, the Helm `PrometheusRule` and the
**HackerPot / Service levels** dashboard all follow.

## The objectives

Each over a rolling 30 days.

| SLO | Objective | Indicator | Good events / all events |
| --- | --- | --- | --- |
| [`webhook-delivery`](#webhook-delivery) | 99.5% | webhook alerts accepted by the receiver | `hackerpot_alert_deliveries_total{channel="webhook",outcome="ok"}` / all outcomes |
| [`paging-delivery`](#paging-delivery) | 99.9% | paging and ticketing requests accepted by the service | `hackerpot_sink_sent_total` / sent + `hackerpot_sink_dropped_total{reason=~"failed\|queue_full"}`, for `pagerduty`, `opsgenie`, `servicenow`, `jira` |
| [`alert-latency`](#alert-latency) | 99% within 60 s | seconds from the incident to its alert being accepted, retries included | `hackerpot_alert_delivery_seconds_bucket{le="60"}` / `_count` |
| [`ingest-latency`](#ingest-latency) | 99% within 250 ms | seconds to write an incident to the hit store | `hackerpot_store_write_duration_seconds_bucket{le="0.25"}` / `_count` |
| [`management-availability`](#management-availability) | 99.9% | management API requests answered without a 5xx | `hackerpot_management_request_duration_seconds_count` without `code="5xx"` / all |
| [`management-latency`](#management-latency) | 99% within 500 ms | seconds to answer a management API request | `hackerpot_management_request_duration_seconds_bucket{le="0.5"}` / `_count` |
| [`sensor-freshness`](#sensor-freshness) | 99.5% | scrape intervals in which a sensor answered and was ready | `up * hackerpot_ready`, averaged over time and sensors |

What is deliberately not counted:

- **Alerts held back on purpose.** A deduplicated or throttled webhook, and a page over a sink's
  `max_per_hour`, did what it was configured to do; they count as neither good nor bad.
- **Refusals.** A 401, 403 or 429 from the management API is the API working, and counts as good
  for availability.
- **Failed store writes** are not in the ingest ratio, which measures how long the writes that
  happen take. A failing store already raises [`HackerpotStoreErrors`](alerts.md#hackerpotstoreerrors).
- **The dashboard.** It reads the engine directly or through the management API, which is measured.
- **The honeypot's own answers to attackers.** Their timing is a decoy's choice (tarpits, drip
  feeds), not a service level; evaluation time is on the overview dashboard.

## How it is computed

Three histograms and a counter were added for this, each with a closed label set so the number of
series never depends on traffic:

| Series | Labels | Observed |
| --- | --- | --- |
| `hackerpot_alert_delivery_seconds` | `channel`: `webhook`, `paging` | when a receiver accepts an incident's webhook, or a paging service accepts the first alert of a group, measured from the incident's own timestamp. Buckets 0.5 s to 600 s |
| `hackerpot_alert_deliveries_total` | `channel="webhook"`, `outcome`: `ok`, `failed` | each incident webhook: accepted, or given up on (retries spent, refused, dropped at the in-flight cap) |
| `hackerpot_management_request_duration_seconds` | `code`: `2xx`, `3xx`, `4xx`, `5xx`, `other` | every management API request, when its response finishes. Buckets 5 ms to 5 s |
| `hackerpot_store_write_duration_seconds` | none | each incident the engine writes, from handing it over to the store accepting it. Buckets 1 ms to 5 s |

None of them is observed per request to the honeypot: the store write is once per incident, the
deliveries are already off the request path, and the management API is not what attackers reach.
`npm run bench:guard` holds the request path to its budgets with them in place.

For every SLO and each window (5m, 30m, 1h, 6h, 3d, 30d) a recording rule writes the error ratio,
by scrape job:

```
hackerpot:slo_error_ratio:rate1h{job="hackerpot",slo="webhook-delivery"}
```

`sensor-freshness` reads a per-minute series recorded first, `hackerpot:sensor_up_and_ready`, so its
30-day window reads one sample a minute rather than every scrape.

## Burn-rate alerts

Two alerts per SLO, multi-window and multi-burn-rate as the Google SRE workbook describes. The
burn rate is the error ratio divided by the error budget (`1 − objective`): 1 spends the budget in
exactly 30 days.

| Alert | Fires when | For | Severity | Means |
| --- | --- | --- | --- | --- |
| `HackerpotSlo<Name>FastBurn` | the 1h **and** 5m ratios exceed 14.4× the budget | 2m | `critical` | 2% of the month's budget gone in an hour: page |
| `HackerpotSlo<Name>SlowBurn` | the 6h **and** 30m ratios exceed 6× the budget | 15m | `warning` | 5% gone in six hours: a ticket for working hours |

The long window makes an alert significant; the short one makes it stop soon after the burn does.
`<Name>` is the SLO's name in Pascal case: `HackerpotSloWebhookDeliveryFastBurn`. Every alert's
`runbook_url` points at its SLO's section below.

An SLO with no events in a window (no webhooks configured, no paging sink, nobody calling the
management API) has no ratio there and cannot fire.

## Error budget policy

The budget is what the objective leaves: 0.5% of webhook deliveries in 30 days, 0.1% of paging
requests, and so on. The **Service levels** dashboard shows what is left of each.

- **More than half left.** Ship as usual. Planned work that risks the budget (a store migration, a
  Redis upgrade, a new paging service) goes ahead.
- **Less than half left.** Risky changes to the affected part wait for review by whoever is on
  call; anything that touches delivery or the store gets a rollback plan written down first.
- **Exhausted, or a fast burn has paged.** Changes to the affected part stop, except fixes for the
  cause and rollbacks. The next working day starts with the cause, and the review is written before
  the freeze lifts. A burn caused by a receiver you do not run (a webhook endpoint down, a paging
  service incident) is still recorded: the alerts did not arrive, whoever was at fault.
- **Changing an objective** is a decision, not a fix: write down why in the commit that changes
  `scripts/monitoring.mjs`, and never loosen one in the middle of a burn to make an alert stop.

## Runbooks

### `webhook-delivery`

Incident webhooks are failing: refused by the receiver, timing out after every retry, or dropped at
a hook's `max_in_flight`. The `webhook-error` lines in the service log name the URL and the reason.

1. A 4xx (`not retried: the receiver refused`): the receiver rejects the payload or the signature.
   Check its own log, and whether a secret or `format` changed.
2. Timeouts and 5xx: the receiver is down or slow. If it cannot be fixed quickly, move alerts to a
   second hook or a paging sink meanwhile.
3. Drops at the cap ([`HackerpotWebhookDropping`](alerts.md#hackerpotwebhookdropping) fires too):
   the receiver is slower than incidents arrive. Raise `max_in_flight`, add `dedupe_window_seconds`,
   or raise `min_score` on that hook.

### `paging-delivery`

Requests to PagerDuty, Opsgenie, ServiceNow or Jira fail after every retry, or their queue is full.
[`HackerpotSinkDropping`](alerts.md#hackerpotsinkdropping) names the sink and the reason;
`<sink>-error` log lines say why. Check the service's status page and the credential (a rotated
routing key, an expired API token), and that the host can reach it. A full queue during an attack
means the sink is slower than the groups it opens: lower the incidents that page (`proof_only`,
`min_score`) rather than raising `max_queued` without bound.

### `alert-latency`

Alerts arrive, late. The dashboard's delivery latency panel shows which channel. Late webhooks are
usually retries after timeouts (the receiver slows down before it fails: see `webhook-delivery`);
late pages are usually a queue backing up behind a slow service. A latency burn with no failures is
the early warning of a delivery burn.

### `ingest-latency`

Writing incidents to the store has slowed. With the file store: a slow or full disk (check I/O
wait, and [`HackerpotStoreErrors`](alerts.md#hackerpotstoreerrors)), or encryption on a starved
CPU. With Redis or Elasticsearch: the backend's latency, or the network to it. A slow store also
shows as evaluation time rising on the overview dashboard, and past two seconds as readiness
failing.

### `management-availability`

The management API is answering 5xx. The `management-error` lines in the service log say what
threw. Usually a backend the route reads (the store, the triage store, Redis) is failing; the
readiness checks on the operations dashboard show which. A burst after a deploy points at the
deploy: roll back and read the log.

### `management-latency`

The management API is slow. Heavy queries are the usual cause: large `limit`s on `/incidents`, wide
`/stats` windows over a big file store, or many dashboards polling at once. Check who is calling
(the operator log's actor on refused calls, the access pattern on the proxy) and whether the store
itself is slow (`ingest-latency`).

### `sensor-freshness`

Sensors are not answering scrapes or not ready. [`HackerpotSensorDown`](alerts.md#hackerpotsensordown)
and [`HackerpotNotReady`](alerts.md#hackerpotnotready) say which; follow their runbooks. A slow burn
across many sensors with no single one down is flapping: restarts (OOM kills, failing probes) or a
readiness check that comes and goes, usually the store.

## Related

- [Alerts](alerts.md) — the rest of the monitoring pack, and the dashboards
- [Metrics](metrics.md) — every series the indicators read
- [Backup and restore](backup.md#automated-restore-drills) — recovery time and point objectives, checked by drills
- [Performance](performance.md) — what one process sustains, for setting the latency objectives
