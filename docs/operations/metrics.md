# Metrics

The Prometheus exposition, the series worth alerting on, and the shipped monitoring pack.

← [Documentation](../index.md) · [Operations](index.md)

---

`GET /metrics` on the [management API](management-api.md), authenticated like every endpoint but
`/health` and `/ready`:

```yaml
scrape_configs:
  - job_name: hackerpot
    authorization: { credentials: "a-long-random-string" }
    static_configs: [{ targets: ["127.0.0.1:9500"] }]
```

**Scrape it from somewhere only your scraper can reach.** The per-detector series describe how
detection behaves, which is exactly what someone tuning a scanner would like to read.

## A listener for metrics only

Scraping through the management API means standing up a REST API over every captured request, a
live feed, and an API key the scraper has to hold. A Prometheus server needs none of that.
`[metrics]` serves the same exposition at one path and nothing else, so it can sit on a network the
management API never should:

```toml
[metrics]
enabled = true
host = "0.0.0.0"                     # the honeypot's own network, not the public one
port = 9502
allowed_clients = ["10.0.0.0/24"]    # your Prometheus; anyone else is disconnected unanswered
```

```yaml
scrape_configs:
  - job_name: hackerpot
    static_configs: [{ targets: ["honeypot:9502"] }]
```

It is counted from published incidents like the management API's own `/metrics`, so both report the
same numbers. Any path but `path`, `/health` and `/ready` is a 404, and any method but `GET` and
`HEAD` a 405. In the library, `new MetricsListener({ broker, engineCounters: () => engine.counters(),
gauges, readiness })`.

## Probes without the management API

The metrics listener also answers `GET /health` (`{ "status": "ok" }`) and `GET /ready`, the same
readiness report the [management API](management-api.md#readiness) serves, from the same checks.
A deployment that never enables the management API still gets a real readiness probe:

```yaml
livenessProbe:  { httpGet: { path: /health, port: 9502 } }
readinessProbe: { httpGet: { path: /ready,  port: 9502 } }
```

They live here rather than on a `[server] health_port` of their own. Like the counters they carry
nothing captured, so they can share the network this listener already sits on, and an exporter
answering its own probes on its metrics port is the shape operators already expect. A separate port
would be one more listener to bind, firewall and keep out of the public Service, for no information
the metrics port does not already give away. There is one thing to know: `allowed_clients` applies
to the probes too, so either list the address your probes come from or leave it empty and keep the
port private by network policy, as the [Helm chart](../integration/kubernetes.md) does. If `path` is
set to `/health` or `/ready`, the metrics win at that path, so no existing scrape target changes
meaning.

### Over TLS, with scraper certificates

```toml
[metrics]
enabled = true
host = "0.0.0.0"
tls_cert = "/etc/hackerpot/tls/metrics.pem"
tls_key = "/etc/hackerpot/tls/metrics.key"
tls_ca = "/etc/hackerpot/tls/scrapers-ca.pem"
client_auth = "require"              # "none" (default) | "optional" | "require"
```

```yaml
scrape_configs:
  - job_name: hackerpot
    scheme: https
    tls_config: { ca_file: ca.pem, cert_file: prometheus.pem, key_file: prometheus.key }
    static_configs: [{ targets: ["honeypot:9502"] }]
```

The same keys as [the management API](management-api.md#tls-and-client-certificates). This listener
takes no API key, so under `require` a certificate verified against `tls_ca` is the scraper's only
credential, checked before anything is answered; under `optional` a scraper without one is served
and one whose certificate does not verify is disconnected unanswered, like a peer outside
`allowed_clients`. Certificates are re-read on SIGHUP without re-binding. Bound beyond loopback
without TLS the listener starts and warns. In the library, pass `tls: { cert, key, ca?, clientAuth? }`.

## What is exposed

| Series | Type | |
| --- | --- | --- |
| `hackerpot_incidents_total` | counter | incidents recorded |
| `hackerpot_incidents_by_detector{detector}` | counter | incidents in which each detector fired |
| `hackerpot_incidents_by_response{response}` | counter | incidents by the response served |
| `hackerpot_unique_ips` | gauge | distinct source addresses seen (at most 100,000 remembered) |
| `hackerpot_top_offender_score` | gauge | the highest cumulative score of any one address |
| `hackerpot_downgrades_total` | counter | blocks the [proof guard](../concepts/the-guard.md) refused |
| `hackerpot_detector_failures_total{detector}` | counter | detector runs that threw or timed out |
| `hackerpot_proven_total` | counter | incidents resting on at least one detection that is [proof](../concepts/the-guard.md) |
| `hackerpot_shadow_firings_total{detector}` | counter | findings from [shadowed](../detection/shadow-mode.md) detectors — present only when something is shadowed, and counted apart from `incidents_by_detector` because a shadowed finding decided nothing |
| `hackerpot_score` | histogram | the address's cumulative score when each incident was recorded, bucketed at 5, 10, 15, 20, 30, 40, 60 and 100 — around the tarpit and block lines, where "how close does traffic run to a block?" is answered |
| `hackerpot_refused_blocked_total` | counter | requests refused because their address was already blocked. A refusal runs no detector and records no incident, so this is the only place a block's effect shows; the service also logs a `refused` line, at most once a minute per address |
| `hackerpot_bypassed_total{reason}` | counter | requests exempted from detection — `allowlist`, `service-token` or `ignored-path` (`ignorePaths`) — counted once, at the front end that decided it. Every reason is present from the first scrape |
| `hackerpot_evaluation_duration_ms` | histogram | time spent evaluating a request, per evaluation (a request whose body is inspected is evaluated twice), bucketed at bothandlerjs's own bounds from 0.05 to 100 ms |
| `hackerpot_stream_dropped_total` | counter | live-feed incidents dropped for viewers that stopped reading |
| `hackerpot_management_refused_total{reason}` | counter | management API requests refused: `unauthenticated` (no or wrong key), `expired`, `forbidden` (a valid key outside its [scopes](management-api.md#scoped-keys)), `throttled` (the failed-auth backoff), `rate_limited` (a spent [request budget](management-api.md#request-budgets)). Management API only; every reason is present from the first scrape |
| `hackerpot_sink_sent_total{sink}` | counter | events a [SIEM sink](alert-sinks.md#the-bounds-every-siem-sink-holds) delivered (`splunk`, `kafka`, `sentinel`, `chronicle`, `otel`, and the [paging sinks](paging.md) `pagerduty`, `opsgenie`, `servicenow`, `jira`); present once any sink is configured |
| `hackerpot_sink_dropped_total{sink,reason}` | counter | events a sink dropped: `queue_full` before sending (for `syslog`, the collector unavailable or not draining), `failed` after every retry, `rate_capped` (paging sinks) not sent because the sink was over its `max_per_hour` |
| `hackerpot_sink_queued{sink}` | gauge | events waiting in a sink's queue |
| `hackerpot_triage_total{detector,status}` | counter | [triage](triage.md) status changes by the incident's detector; with `[triage]` on |
| `hackerpot_triage_open` | gauge | triage records that are `new` or `acknowledged` |
| `hackerpot_triage_suppressed_total` | counter | hits a [suppression](triage.md#suppressions) covered: recorded and scored, not alerted |
| `hackerpot_triage_suppressions` | gauge | live suppressions |
| `hackerpot_blockpush_pushed_total{connector}`, `_removed_total{connector,reason}`, `_failed_total{connector}`, `_dropped_total{connector}`, `_calls_total{connector}`, `_throttled_total{connector}` | counter | [block push](../responses/block-push.md): addresses added and removed (`expired`, `evicted`, `manual`), vendor calls that failed, batches dropped after `max_attempts`, calls made, flushes held back by `max_calls_per_minute`. With `[blockpush]` on; management API only |
| `hackerpot_blockpush_entries{connector}`, `_queued{connector}`, `_dry_run{connector}`, `hackerpot_blockpush_pending` | gauge | entries on each list, changes waiting for the next flush, 1 for a dry-run connector, candidates awaiting approval |
| `hackerpot_playbook_runs_total{playbook,outcome}` | counter | [playbook](../responses/playbooks.md) runs finished, by outcome: `completed`, `stopped` (a condition ended it), `failed`, `escalated`, `rejected`, `expired` (nobody approved in time), `cancelled`, `interrupted` (a step was running when the process stopped). With `[playbooks]` on; management API only |
| `hackerpot_playbook_step_failures_total{playbook,kind}` | counter | steps that failed after their retries, by step kind |
| `hackerpot_playbook_triggers_dropped_total{reason}` | counter | incidents that matched a playbook and started no run: `deduplicated`, `rate-limited` (`max_runs_per_minute`), `active-full` (`max_active`), `queue-full` (`max_queue`) |
| `hackerpot_playbook_active_runs`, `hackerpot_playbook_pending_approvals`, `hackerpot_playbook_leader` | gauge | unfinished runs, steps waiting for approval, and 1 on the replica that runs playbooks |
| `hackerpot_blockpush_skipped_total{reason}` | counter | hits not pushed, by the first test they failed (`no-proof`, `never-block`, `allowlisted`, `crawler`, `low-score`, `unsupported`, `held-back`, `pending-full`, `not-ip`) |
| `hackerpot_case_sync_operations_total{system,direction,outcome}`, `_conflicts_total{system}`, `_webhooks_refused_total{system,reason}`, `_unmapped_total{system,field}` | counter | [ticket sync](cases.md#sync-metrics): exchanges with Jira or ServiceNow (`inbound`, `outbound`; `ok`, `failed`), ticket changes that lost a conflict, refused webhooks (`signature`, `stale`, `replay`, `malformed`), status or owner values no table maps. With `[cases.sync]` on; management API only |
| `hackerpot_case_sync_lag_seconds{system}`, `_last_success_timestamp_seconds{system}`, `hackerpot_case_sync_queued` | gauge | how old the last applied ticket change was when it arrived, the last exchange that succeeded, pushes waiting |
| `hackerpot_archive_uploaded_total`, `_uploaded_bytes_total`, `_failed_total`, `_dropped_total`, `_lost_total`, `_expired_total` | counter | the [archive tier](archive.md#metrics-and-alerts): segments and bytes stored, failed attempts, segments not queued (queue full), segments pruned before upload, objects expired. With `[archive]` on; management API only |
| `hackerpot_archive_queue`, `hackerpot_archive_lag_seconds`, `hackerpot_archive_last_success_timestamp_seconds` | gauge | segments queued, the age of the oldest segment not yet uploaded, the last upload as a Unix time |
| `hackerpot_holds{state}` | gauge | [legal holds](legal-holds.md) by `active`, `lifted`, `expired`. With `[holds]` on; management API only |
| `hackerpot_build_info{version,config_hash,sensor,site}` | gauge | always 1: the running version, the [configuration hash](fleet.md#status-drift-and-skew), the sensor id and its site, for joining any series to a sensor and spotting version skew and configuration drift. Standalone; an embedded `ManagementServer` reports its own version and sensor id with an empty hash |
| `hackerpot_ready` | gauge | 1 while `/ready` would answer 200, 0 otherwise; on the management API, the metrics listener and the OTLP push |
| `hackerpot_readiness_check{check}` | gauge | each [readiness](management-api.md#readiness) check, 1 passing and 0 failing, by the same coarse names `/ready` shows (`store`, `listener:http`, `shutdown`) |
| `hackerpot_management_key_expiry_seconds{key}` | gauge | seconds until each `[[management.keys]]` entry with `expires` stops working, negative once it has; by key name, never a secret or digest. Keys that never expire have no series. Management API only |
| `hackerpot_webhook_dropped_total{source}` | counter | webhook deliveries dropped at a hook's in-flight cap: `webhooks` for top-level `[[webhooks]]`, `management` for `[[management.webhooks]]` |
| `hackerpot_notify_suppressed_total{reason}` | counter | experimental: events the [notification hub](alert-sinks.md#the-bounds-that-keep-alerting-from-becoming-the-outage) held back from its alerting sinks (paging, webhooks, chat), `dedupe` (a repeat of one address and response inside the 60 s window) or `ceiling` (past 200 events a window). No sink's own `hackerpot_sink_dropped_total` sees these. The log-shipping sinks (syslog, Splunk, Kafka, OTel logs, Sentinel, Chronicle) are not behind these bounds and got every event; their losses are in `hackerpot_sink_dropped_total`. Zero while no alerting sink is configured. Standalone; present from the first scrape, both reasons |
| `hackerpot_store_errors_total` | counter | store operations that failed: a hit not recorded, a prior score not read, a connection lost. Standalone; present from the first scrape |
| `hackerpot_store_written_total{store}` | counter | hits a queued store wrote (`postgres`, `clickhouse`); present once one is configured. *Experimental* |
| `hackerpot_store_dropped_total{store,reason}` | counter | hits a queued store dropped: `queue_full` before writing, `failed` after every retry, `rejected` (Postgres only) when the database refused the row itself and the rest of its batch was written without it |
| `hackerpot_store_queued{store}` | gauge | hits waiting in a queued store's write queue |
| `hackerpot_retention_sweep_failures_total` | counter | [retention](privacy.md#retention) sweeps that failed and will be retried next tick. Standalone |
| `hackerpot_cluster_leader` | gauge | 1 on the replica holding the [cluster lease](high-availability.md#the-leader-lease), 0 on the others; never feeds `/ready`. With `[cluster]` on |
| `hackerpot_cluster_lease_acquired_total`, `hackerpot_cluster_lease_lost_total` | counter | leases this replica acquired, and lost (taken over, or expired while Redis was unreachable). With `[cluster]` on |
| `hackerpot_cluster_jobs_skipped_total`, `hackerpot_cluster_redis_errors_total` | counter | once-only job ticks skipped because another replica leads; lease calls that failed. With `[cluster]` on |
| `hackerpot_paging_shared_fallbacks_total` | counter | [shared paging](high-availability.md#shared-paging-groups) calls to Redis that failed, each falling back to this replica's own groups. With `[cluster]` on |
| `hackerpot_backup_drill_runs_total{outcome}` | counter | experimental: [restore drills](backup.md#automated-restore-drills) this process ran, `ok` or `failed`. With `[backup.drill]` on; a follower in a cluster stays at zero |
| `hackerpot_backup_drill_interval_seconds`, `hackerpot_backup_drill_rto_target_seconds`, `hackerpot_backup_drill_rpo_target_seconds` | gauge | experimental: the schedule and the targets drills are checked against (`0` when unset). With `[backup.drill]` on |
| `hackerpot_backup_drill_last_run_timestamp_seconds`, `hackerpot_backup_drill_last_success_timestamp_seconds`, `hackerpot_backup_drill_success` | gauge | experimental: when the last drill (and the last that passed) started, and whether the last passed (1) or failed (0). Present once a drill has run here |
| `hackerpot_backup_drill_restore_seconds`, `hackerpot_backup_drill_ready_seconds`, `hackerpot_backup_drill_recovery_seconds`, `hackerpot_backup_drill_backup_age_seconds` | gauge | experimental: the last drill's restore time, its isolated service's time to ready, their sum (what the RTO is checked against), and the drilled bundle's age (the RPO) |
| `hackerpot_alert_delivery_seconds{channel}` | histogram | experimental: seconds from an incident to its successful delivery, `webhook` (top-level and `[[management.webhooks]]`) or `paging` (a page opened). Buckets 0.5 s to 10 min. The [alert-latency SLO](slo.md) reads it |
| `hackerpot_alert_deliveries_total{channel,outcome}` | counter | experimental: webhook deliveries that ended, `ok` or `failed` (retries exhausted, refused, or dropped at the in-flight cap). `channel="webhook"` only; paging availability comes from `hackerpot_sink_sent_total` and `hackerpot_sink_dropped_total` |
| `hackerpot_management_request_duration_seconds{code}` | histogram | experimental: management API request durations by status class, `2xx` to `5xx` (or `other`). Buckets 5 ms to 5 s |
| `hackerpot_store_write_duration_seconds` | histogram | experimental: how long recording one hit in the store took, successful writes only (failures count in `hackerpot_store_errors_total`). Buckets 1 ms to 5 s |
| `hackerpot_oplog_write_errors_total` | counter | [operator-log](operator-log.md) entries that could not be written; present when `[oplog] path` is set |
| `hackerpot_kits_active` | gauge | experimental: [deception kits](../detection/deception-kits.md) served now. With `[kits]` on |
| `hackerpot_kit_load_failures_total` | counter | experimental: kit loads refused (failed verification or validation); the version already running, if any, was kept. With `[kits]` on |
| `hackerpot_kit_changes_total` | counter | experimental: kit activations, rollbacks and deactivations applied through the API since start. With `[kits]` on |
| `hackerpot_dashboard_refusals_total{kind,reason}` | counter | experimental: the standalone service's dashboard refusing a [SAML](single-sign-on.md#saml-20) sign-in (`kind="saml"`, reason `signature`, `wrapping`, `audience`, `replay`, `expired`, `unsigned`, `sha1`, `encrypted`, `state`, `no-role`, ...), a [SCIM](scim.md) request (`kind="scim"`, `token` or the HTTP status), or a sign-in the SCIM directory turned away (`kind="directory"`, `not-provisioned`, `inactive`, `ambiguous`, `unavailable`). Present while the dashboard runs; series appear with their first refusal |
| `hackerpot_change_pending`, `hackerpot_change_pending_oldest_seconds`, `hackerpot_change_pending_overdue`, `hackerpot_change_held_areas` | gauge | experimental: [change control](change-control.md): changes to protected areas waiting for approval, how long the oldest has waited (0 when none), how many are past `[change_control] alert_after` (the `HackerpotChangePendingTooLong` alert), and how many protected areas run their approved values because the file says otherwise. Standalone, with `[change_control]` on |
| `hackerpot_access_grants_active`, `hackerpot_access_requests_pending` | gauge | experimental: [time-limited access](change-control.md#time-limited-access) grants in force and requests waiting. Standalone, with `[access]` on |
| `hackerpot_active_blocks` | gauge | standalone: current blocklist size |
| `hackerpot_tracked_ips` | gauge | standalone: addresses with an activity window |

Any gauge you pass as `metrics: () => ({ name: value })` to `ManagementServer` is emitted as
`hackerpot_<name>`. `hackerpot_detector_failures_total` needs `detectorFailures: () =>
engine.detectorFailures`; the standalone service wires both.

## Counted in memory, not read from the store

The counters are incremented once per incident as it is published, so a scrape never reads the
store. That matters twice. A scrape used to read the whole retained hit log every fifteen seconds.
And the "counters" used to fall whenever retention trimmed old hits, which Prometheus reads as a
counter reset, so `rate()` and every alert built on it were wrong.

Now they only rise until the process restarts, which Prometheus handles as an ordinary reset.
Label values are escaped (a CR or LF would end the sample and forge another).

`renderMetrics(store, extra)` still renders from a store, for callers without a management server;
its numbers fall with retention.

## The two worth alerting on

**`hackerpot_downgrades_total`** — blocks the proof guard refused. A rising count means scores are
reaching the block threshold on evidence that proves nothing. In middleware mode that is the shape
of detectors adding up on real visitors, which is precisely how people get blocked when the guard
is off. It is the guard's own report card.

```yaml
- alert: HackerpotBlocksWithoutProof
  expr: increase(hackerpot_downgrades_total[15m]) > 20
```

**`hackerpot_detector_failures_total`** — detection is degraded. The cause is usually a resolver
(`crawler-verification`) or a custom detector, not the traffic.

```yaml
- alert: HackerpotDetectorFailing
  expr: sum by (detector) (increase(hackerpot_detector_failures_total[10m])) > 0
```

The [traffic audit](audit.md) raises both as anomalies too, with a baseline and a cooldown, which is
often the better alert: a counter cannot tell you a number is *unusual*.

A third is worth having once a SIEM sink is configured: **`hackerpot_sink_dropped_total`**, because
a sink that drops rather than queues is only safe if the drops are watched.

```yaml
- alert: HackerpotSinkDropping
  expr: sum by (sink, reason) (increase(hackerpot_sink_dropped_total[15m])) > 0
```

## The monitoring pack

These three, and the rest of 41 alert rules (14 of them [service level](slo.md) burn-rate
alerts), ship ready to load: a Prometheus rule file with `promtool` unit tests, four Grafana
dashboards (overview, operations, fleet, service levels), and both again as optional Helm
templates. Every series an alert reads exists from the first scrape, at zero, so a rule has
something to evaluate before the first failure rather than only after it. Each rule links its
runbook; [alerts](alerts.md) has the rules, the dashboards and every runbook.

| Alert | Reads |
| --- | --- |
| `HackerpotSensorDown`, `HackerpotSensorsAbsent` | `up` |
| `HackerpotNotReady`, `HackerpotReadinessCheckFailing` | `hackerpot_ready`, `hackerpot_readiness_check` |
| `HackerpotBlocksWithoutProof`, `HackerpotDetectorFailing` | `hackerpot_downgrades_total`, `hackerpot_detector_failures_total` |
| `HackerpotSinkDropping`, `HackerpotWebhookDropping`, `HackerpotLiveFeedDropping` | `hackerpot_sink_dropped_total`, `hackerpot_webhook_dropped_total`, `hackerpot_stream_dropped_total` |
| `HackerpotManagementRefusalsSpiking`, `HackerpotManagementKeyBruteForce` | `hackerpot_management_refused_total` |
| `HackerpotManagementKeyExpiringSoon`, `HackerpotManagementKeyExpired` | `hackerpot_management_key_expiry_seconds` |
| `HackerpotStoreErrors`, `HackerpotStoreDropping`, `HackerpotRetentionSweepFailing`, `HackerpotOperatorLogWriteErrors` | `hackerpot_store_errors_total`, `hackerpot_store_dropped_total`, `hackerpot_retention_sweep_failures_total`, `hackerpot_oplog_write_errors_total` |
| `HackerpotStoreErrors`, `HackerpotRetentionSweepFailing`, `HackerpotOperatorLogWriteErrors` | `hackerpot_store_errors_total`, `hackerpot_retention_sweep_failures_total`, `hackerpot_oplog_write_errors_total` |
| `HackerpotKitLoadFailing` | `hackerpot_kit_load_failures_total` |
| `HackerpotVersionSkew`, `HackerpotConfigDrift` | `hackerpot_build_info` |
| `HackerpotBackupDrillFailing`, `HackerpotBackupDrillOverdue`, `HackerpotBackupDrillRtoMissed`, `HackerpotBackupDrillRpoMissed` | `hackerpot_backup_drill_*` |
| `HackerpotSlo<Name>FastBurn`, `HackerpotSlo<Name>SlowBurn` | the [service level](slo.md) recording rules over the histograms above, the paging sinks' `hackerpot_sink_*` counters, `hackerpot_ready` and `up` |

## Pushed over OTLP

```toml
[otel]
endpoint = "http://otel-collector:4318"
interval_ms = 60000
```

With `[otel]` enabled the same series are pushed to `<endpoint>/v1/metrics` every `interval_ms`, as
OTLP/HTTP JSON, with no OpenTelemetry SDK involved. They are not counted twice: the exporter renders
the Prometheus exposition this page describes and re-shapes it, so a series means the same thing
whichever way it is collected.

| Prometheus | OTLP |
| --- | --- |
| counter | `sum`, monotonic, cumulative (temporality 2), `startTimeUnixNano` the process start |
| gauge | `gauge` |
| histogram | explicit-bucket `histogram`, cumulative; Prometheus's cumulative bucket counts are turned back into per-bucket counts, and `+Inf` becomes the last bucket |
| labels | data-point attributes |

Metric names are kept as they are (`hackerpot_incidents_total`), so a dashboard written against the
scrape reads the push too, readiness gauges included. The resource carries `service.name = "hackerpot"` and `service.version`,
plus `resource_attributes`. A push still running when the next is due is skipped rather than
doubled; a failed push is reported once per outage and not retried, since the next carries the same
cumulative totals. Incidents themselves go to `/v1/logs`; see
[alert sinks](alert-sinks.md#opentelemetry).

## Traces

With `[otel] traces = true`, spans go to `<endpoint>/v1/traces` beside the metrics: one tree per
evaluated request (detectors, policy, the proof guard, the action), one span per protocol session,
per sink delivery and per management request. Proof incidents and failed deliveries are always
kept, the rest at `trace_sample_ratio` (default 0.05), and an attacker's `traceparent` is never
adopted. The span catalogue and the trust rules are on [alert sinks](alert-sinks.md#traces); what
it costs is on [performance](performance.md#tracing-cost). The span queue's own counters appear
here as `sink="otel_traces"`.

## Related

- [Alerts](alerts.md) — the shipped rules, dashboards and runbooks
- [Performance](performance.md) — measured throughput, latency and sizing
- [The audit](audit.md) — anomalies rather than counts
- [Alert sinks](alert-sinks.md#opentelemetry) — incidents over OTLP, and the sinks whose drops are counted here
- [Management API](management-api.md) — the other place `/metrics` lives
- [Edge bans](edge-bans.md) — turning `verdict` lines into firewall bans
- [The proof guard](../concepts/the-guard.md) — what `downgrades_total` counts
- [Incident triage](triage.md) — the triage and suppression series
