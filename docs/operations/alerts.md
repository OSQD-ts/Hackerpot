# Alerts

The shipped Prometheus alert rules, Grafana dashboards, and a runbook for every alert.

← [Documentation](../index.md) · [Operations](index.md)

---

HackerPot ships a monitoring pack rather than leaving every operator to write the same rules from
the [metrics page](metrics.md):

| File | What it is |
| --- | --- |
| [`deploy/monitoring/prometheus/hackerpot.rules.yml`](../../deploy/monitoring/prometheus/hackerpot.rules.yml) | 27 alert rules in eight groups, each with a `runbook_url` linking its section below, and the [service-level](slo.md) recording rules and 14 burn-rate alerts, whose runbooks are in [service levels](slo.md) |
| [`deploy/monitoring/prometheus/hackerpot.rules.test.yml`](../../deploy/monitoring/prometheus/hackerpot.rules.test.yml) | `promtool test rules` cases: each alert fires where it should and stays quiet under its threshold |
| [`deploy/monitoring/grafana/`](../../deploy/monitoring/grafana) | four dashboards: **Overview**, **Operations**, **Fleet**, **Service levels** |
| Helm `prometheusRule.enabled` | the same rules as a `PrometheusRule` for the Prometheus Operator |
| Helm `grafanaDashboards.enabled` | the same dashboards as a ConfigMap labelled for the Grafana sidecar |

All of it is generated from one place, `scripts/monitoring.mjs`, so the plain file and the chart
cannot drift; `node scripts/monitoring.mjs --check` (run by the test suite) fails when either is
stale.

## Installing the rules

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/rules/hackerpot.rules.yml
```

```bash
promtool check rules deploy/monitoring/prometheus/hackerpot.rules.yml
promtool test rules deploy/monitoring/prometheus/hackerpot.rules.test.yml
```

The availability and fleet rules select the scrape job with `job=~".*hackerpot.*"`; edit it if
your job is named otherwise. Every other rule reads HackerPot's own series and needs no selector.
With the Helm chart, `prometheusRule.jobSelector` sets it, and empty means the internal Service's
name, which is the job the chart's ServiceMonitor produces:

```bash
helm upgrade hackerpot deploy/helm/hackerpot --reuse-values \
  --set serviceMonitor.enabled=true --set prometheusRule.enabled=true \
  --set prometheusRule.labels.release=kube-prometheus-stack
```

`labels` is whatever your Prometheus's `ruleSelector` matches.

## The dashboards

Import the JSON files in Grafana (Dashboards → New → Import), or set `grafanaDashboards.enabled=true`
in the chart for a sidecar that watches for `grafana_dashboard: "1"`. Each picks its data source from
a `datasource` variable, so nothing needs a UID edited, and narrows with `job` and `instance`
variables.

| Dashboard | Panels |
| --- | --- |
| **HackerPot / Overview** | incidents per minute, the share resting on proof, blocks the guard refused, distinct sources; incidents by detector and by response; proof against suspicion; the guard and the blocklist; the top offender score per sensor and the top detectors; the score heatmap; evaluation time p50/p95/p99 |
| **HackerPot / Operations** | readiness per instance and failing checks; store, retention-sweep and operator-log failures; detector failures; sink sent, dropped and queued; webhook and live-feed drops; exemptions; refused management requests by reason; management key expiry |
| **HackerPot / Service levels** | error budget left over 30 days per [SLO](slo.md); 1-hour and 6-hour burn rates against the paging and ticket lines; alert delivery latency, webhook deliveries, store write latency, management API latency and answers by class; the last restore drill, its age, recovery time against the RTO and backup age against the RPO. Needs the recording rules |
| **HackerPot / Fleet** | sensors up, versions running, sites with configuration drift, sensors not ready; one row per sensor from `hackerpot_build_info` (id, site, version, config hash); scrape and readiness timelines; incidents, guard refusals, sink drops and evaluation p95 per sensor |

Two things are deliberately not on them. **Top sources by address**: an address is not a metric
label, because a label per attacker is unbounded cardinality and personal data in a time-series
database; the panel shows the top offender *score* per sensor, and the addresses are one click away
in the [dashboard](dashboard.md) or `GET /stats`. **Latency per store backend or per route**: the
store write and management request histograms carry no backend or route label, so their series
stay a fixed handful whatever the deployment.

The fleet view joins on `hackerpot_build_info{version,config_hash,sensor,site}`, a gauge that is
always 1: `count by (version)` is version skew and `count by (site, config_hash)` configuration
drift, the same comparison the [fleet view](fleet.md#status-drift-and-skew) makes.

## Severities

| Severity | Meaning |
| --- | --- |
| `critical` | something is broken now and somebody should look: a sensor down, a gap in the audit trail, a key being guessed |
| `warning` | degraded: detection, delivery or storage is losing something, or will soon |
| `info` | worth knowing, often expected: a rollout in progress, a viewer behind, a key past its date |

## Availability

### HackerpotSensorDown

`up == 0` for 5 minutes: Prometheus cannot scrape the sensor.

1. Is the process running? `kubectl get pods`, `systemctl status hackerpot`, or the container's
   state. A crash loop's last log lines say why; a `ConfigError` names the key.
2. Is the metrics port reachable from Prometheus? `[metrics] allowed_clients` disconnects any peer
   it does not list without an answer, which a scraper sees as a failed scrape, and the chart's
   NetworkPolicy admits only `networkPolicy.internalFrom`.
3. Under TLS with `client_auth = "require"`, a scraper whose certificate expired or no longer
   verifies is disconnected the same way.

### HackerpotSensorsAbsent

No target matching the job has existed for 15 minutes: the scrape configuration or service
discovery lost every sensor, so every other rule here is silently evaluating nothing. Check the job
name against the rule's selector, the ServiceMonitor's labels against your Prometheus's
`serviceMonitorSelector`, and that the internal Service still has endpoints.

### HackerpotNotReady

The sensor has answered `/ready` with 503 for 5 minutes, so a load balancer or Kubernetes Service is
routing around it. `hackerpot_readiness_check` (and the Operations dashboard) names the failing
check; see the next alert. A replica that is shutting down reports `shutdown` and is expected to.

### HackerpotReadinessCheckFailing

One check has failed for 5 minutes:

- `store` — the shared store (Redis, Elasticsearch) is unreachable or slower than the two-second
  check deadline. Detection still runs on every replica, but scores and blocks are no longer shared
  and hits are not recorded; see [HackerpotStoreErrors](#hackerpotstoreerrors).
- `listener:<name>` — a listener has not bound or has closed: a port already in use, or a privileged
  port without the capability. The startup log has the bind error.

## Detection

### HackerpotBlocksWithoutProof

More than 20 blocks in 15 minutes were refused by the [proof guard](../concepts/the-guard.md) for
lack of a certain detection. Scores are reaching the block threshold on evidence that proves
nothing, which in middleware mode is the shape of detectors adding up on real visitors.

1. Open the score heatmap on the Overview dashboard: is traffic bunching just under the block line?
2. Find the downgraded incidents (`downgradedFrom` on the hit, `GET /incidents`), and which detectors
   they rest on. One detector firing on a page your site really serves is the usual cause.
3. Shadow the detector or raise its threshold before raising the block threshold; the guard is
   doing its job, and the alert is the report card.

### HackerpotDetectorFailing

A detector threw or timed out in the last 10 minutes, so it was skipped for those requests and
detection is degraded. The `engine-error` log line names it and the error. The usual causes are a
DNS resolver behind `crawler-verification` that stopped answering (the timeout is
`[engine] detector_timeout_ms`) or a custom detector; the traffic is rarely at fault, since a
built-in detector that throws on crafted input is a bug worth [reporting](../../SECURITY.md).

## Delivery

### HackerpotSinkDropping

A notification sink dropped events in the last 15 minutes. Sinks drop rather than queue, so this is
where their losses show.

- `reason="queue_full"` — events arrived faster than the sink delivered them, or the collector is
  down and the queue reached `max_queued`. For `syslog`, the collector is unavailable or not
  draining. Check the collector, then `batch_size` and `max_queued`.
- `reason="failed"` — a batch failed every retry. The sink's own log kind (`splunk-error`,
  `kafka-error`, `otel-error`) has the collector's answer: a revoked token, a full index, a TLS
  error. `sink="otel_traces"` is the span queue, which drops before the log queue ever would.

### HackerpotWebhookDropping

Webhook deliveries were dropped because a hook already had its in-flight cap of deliveries waiting:
the receiver is slow or down. `source="webhooks"` is the top-level `[[webhooks]]`,
`source="management"` the `[[management.webhooks]]`. The `webhook-error` log line names the URL.
Nothing is lost from the store or the other sinks.

### HackerpotLiveFeedDropping

Incidents have been dropped for live-feed viewers for 15 minutes: a dashboard or WebSocket client
stopped reading and is being skipped rather than buffered. Nothing is lost from the store. A
client that keeps falling behind is disconnected after 20 seconds over the ceiling; a persistent
alert is usually a script reading the feed too slowly.

## Management API

### HackerpotManagementRefusalsSpiking

Refused management requests have run above 10 a minute for 10 minutes. `GET /oplog?action=auth.`
(or the operator log file) lists each refusal with the key name it claimed and the peer address.

- One peer, `unauthenticated` or `expired`: a client with a stale key. Rotate it.
- Many peers, or `unauthenticated` from somewhere that should not reach the API: the management
  port is exposed. It should be on loopback or a private network, never the public side.
- `forbidden` is not counted here: that is a working key missing a [scope](management-api.md#scoped-keys).

### HackerpotManagementKeyBruteForce

A peer passed 20 failed authentications in a minute and is being throttled (`429`). That is not a
misconfigured client; it is something trying keys. Find the peer in the operator log
(`auth.refused`), block it at the network, and check that the management port is not reachable
from where it came. Keys are compared as SHA-256 digests in constant time, so the throttle is what
stands between a guesser and the key space; a long random key makes it irrelevant.

A working credential that spent its [request budget](management-api.md#request-budgets) does not
fire this alert: it is counted as `rate_limited` and recorded as `auth.throttled`, naming the key or
`jwt:<subject>`. That is a client going too fast (a job in a loop, or a leaked key being drained):
find what holds the credential, raise its `rate_limit` if the load is legitimate, revoke it if not.

### HackerpotManagementKeyExpiringSoon

A `[[management.keys]]` entry expires within seven days (the label names it; the secret is never
exported). Issue a replacement, deploy it to whatever uses the old key, then remove the old entry.
A SIGHUP reloads keys without a restart.

### HackerpotManagementKeyExpired

A key is past its `expires` date and every request with it is refused as `expired`. Remove it from
the configuration once nothing uses it; if something still does, the refusals alert will say so.

### HackerpotChangePendingTooLong

The config file changes a [protected area](change-control.md#protected-areas) and the change has
waited past `[change_control] alert_after` without being approved or rejected. The node runs the last
approved values while its file says something else, so whoever reads the file is misled until somebody
decides. `hackerpot changes list` shows it, `hackerpot changes show <id>` its diff; approve it with a
second admin's key, reject it, or put the file back (which withdraws it). Left alone it expires at
`pending_ttl`, and the next reload proposes it again.

## Storage

### HackerpotStoreErrors

Store operations failed in the last 10 minutes: hits not recorded, prior scores read as zero, or the
connection lost. Detection keeps running, because a store outage must degrade detection and never
take down the site, but the record of it does not, and replicas stop sharing scores and blocks. The
`store-error` and `engine-error` (source `store`) log lines carry the error. Check the store's
health and the network path, then readiness, which fails on the same cause.

### HackerpotStoreDropping

A store that writes through a queue, the [Postgres store](stores.md#postgresstore) or the
[ClickHouse store](stores.md#writes-never-wait), dropped hits in the last 15 minutes. It queues rather than make a request wait on the database, so this is where its
losses show; detection, scoring and the other stores are unaffected.

- `reason="queue_full"` — hits arrived faster than batches were written, or the database is down
  and the queue reached `max_queued`. The `store-error` lines say which. Check the database and
  `statement_timeout_ms`, then `batch_size` and `max_queued`.
- `reason="failed"` — a batch failed every retry: the database refused the connection, timed out,
  or needs a migration (`hackerpot store status`).
- `reason="rejected"` — the database refused one row itself (a data error) and the rest of its
  batch was written without it. The `store-error` line names the hit id; report it, since every
  value the store writes should be storable.

On ClickHouse, a "too many parts" refusal in the server's log means inserts are too small or too
frequent: raise `batch_size`. Raise `max_buffered` only to ride out short outages, since the buffer
is held in the sensor's memory.

### HackerpotRetentionSweepFailing

More than three [retention](stores.md) sweeps failed in an hour. Sweeps run every five minutes and a
failure is retried on the next tick, so an occasional one is noise; a run of them means records
older than the retention age are being kept past it, which can break a retention promise made in a
privacy notice. The `store-error` log lines carry the cause, usually the store itself.

### HackerpotOperatorLogWriteErrors

The [operator log](operator-log.md) could not append an entry: operator actions are happening
without being recorded, and the hash chain has a gap where they should be. Usually a full disk, a
changed permission, or a volume remounted read-only. The `oplog-error` log line has the error. Fix
the cause, then run `hackerpot oplog verify` to see where the chain resumes.

### HackerpotKitLoadFailing

A [deception kit](../detection/deception-kits.md) in the store's active set was refused in the last
15 minutes: on a SIGHUP, at startup, or on an activation through the API. Nothing stopped: the
version of that kit already running is still served, and a kit that was not running is simply not
started, so what attackers see is the last good set. What the store names as active is not what
runs, though, so the rollout has stalled. The `kit-load-failed` log line and the `kit.load` entry in
the [operator log](operator-log.md) name the kit and the reason: a file changed on disk after
installation, a signer no longer in `[kits] signers`, or a version that no longer validates. `GET
/kits` shows a `running` version beside `active` for such a kit. Fix the cause and send SIGHUP, or
roll the store back with `hackerpot kits rollback <name>`.

### HackerpotOperatorLogAnchorFailing

More than two requests to the [time-stamping authority](operator-log.md#anchoring-with-a-time-stamping-authority)
failed in three hours. The chain is still written and verifiable; what is missing is the outside
proof that would show it rewritten or cut short, so entries since the last anchor are only as safe
as the copies [shipped](operator-log.md#shipping-to-a-siem) elsewhere. The `oplog-anchor-error` log
line says why: the authority unreachable (network, proxy), refusing the request (status and its
text), or answering with a token that does not verify against `ca_file` (the authority changed its
certificate chain: update the bundle, keeping the old one for verifying older anchors). Once fixed,
`hackerpot oplog anchor` anchors at once.

### HackerpotArchiveLagging

A segment the file store rolled has waited more than an hour to reach the [archive tier](archive.md)'s
bucket (`hackerpot_archive_lag_seconds`). Uploads run one at a time with backoff, so a large segment
or a slow link can take minutes; an hour means they are failing. The `archive-error` log lines say
why: credentials refused (`403`, an expired key or a missing permission such as `s3:PutObject`,
`s3:PutObjectRetention` with write-once on), the bucket unreachable, or write-once refused because
the bucket was created without Object Lock (S3), object retention (Cloud Storage) or version-level
immutability (Azure). While segments wait they are kept on disk past the store's own pruning, up
to `max_pending_segments`; fix the cause before that runs out, and the queue drains on its own.

### HackerpotArchiveLosingSegments

The file store pruned segments the [archive tier](archive.md) never uploaded
(`hackerpot_archive_lost_total`): more than `max_pending_segments` were waiting, so the disk won over
the archive. The archive now has a gap, which `hackerpot archive verify` does not show (the chain
is intact; the segments were simply never stored), so note it with the time range from the
`archive-error` lines. Fix the uploads (see above), and raise `max_pending_segments` if the disk can
hold more while the bucket is away.

## Several replicas and cases

### HackerpotClusterNoLeader

Every replica with [`[cluster]`](high-availability.md) on has reported itself a follower for five
minutes. Nothing breaks on the request path, but the once-only jobs (the Redis and Elasticsearch
retention sweeps, the triage sweep, paging resolves and the hourly summary, case response-time
checks) run nowhere. Check that the replicas reach `[store.redis]`:
`hackerpot_cluster_redis_errors_total` rises on each, and their `cluster-error` log lines say why.

### HackerpotClusterSplitLeadership

More than one replica in a job has reported holding the lease for two minutes. A handover shows two
for one scrape at most. Longer means the replicas do not share a lease: different Redis servers,
databases or `[store.redis] key_prefix` values. They then each run the once-only jobs, so expect
doubled retention entries and pages. Put them on one Redis and prefix, or give them different jobs.

### HackerpotClusterRedisErrors

Lease calls (`hackerpot_cluster_redis_errors_total`) or shared paging-group calls
(`hackerpot_paging_shared_fallbacks_total`) failed more than five times in ten minutes on one
replica. A replica that cannot renew stops leading before its lease could expire, so jobs pause
rather than run twice; paging falls back to the replica's own groups, so an alert may arrive once
per replica. Fix the Redis connection; nothing needs restarting.

### HackerpotCaseEscalationFailing

A [case](cases.md) missed a response-time target and its escalation to the webhook or paging sink
named in `target` failed. The breach is written to the case before anybody is told and is not
escalated again, so open the dashboard's Cases screen (or `GET /v1/cases/breaches`) and handle it by
hand. The `cases-error` log line says why the target refused.

### HackerpotPlaybookFailing

Three or more runs of the [playbook](../responses/playbooks.md) named in `playbook` ended `failed`,
`escalated` or `interrupted` within an hour. `GET /v1/playbooks/runs?playbook=<name>` shows which step
failed and its `error`; the operator log has a `playbook.step` entry with `outcome` `failed` for each,
and the service log a `playbook` line with `op` `retry` for every attempt before that. Usually the
step's target refuses: a webhook host answering 4xx or 5xx, a paging sink that is closed, block push
refusing an address in a never-block range, the case store unreachable. Fix the target, or set the
step's `on_failure = "continue"` if the rest of the playbook should run without it, then
`hackerpot playbooks test` the file against an incident from the failing runs. `interrupted` runs
mean the process stopped mid-step; whether that step took effect is unknown, so check its target by
hand.
### HackerpotCaseSyncFailing

[Ticket sync](cases.md#ticket-sync) has had nothing but failures with the system in `system` for
half an hour: pushes to the ticket and webhook deliveries or polls from it. Cases and their tickets
are drifting apart. The `cases-sync-error` log lines say why: a 401 or 403 is the account or its
token (`api_token`, `password`, `client_secret`), a 404 a project, table or workflow that changed, a
timeout the network. `GET /v1/cases/sync` shows the counters and the last success per system.
Nothing is lost on this side: a push is retried `max_retries` times and then dropped, and the next
change to the case pushes its current values again; polling reads from its last good window.

### HackerpotCaseSyncLagging

The last change applied from a ticket was more than 15 minutes old when it arrived. Either webhooks
are not reaching `POST /cases/sync/<system>` (check the system's delivery log, and
`hackerpot_case_sync_webhooks_refused_total` for refusals: `signature` is a wrong secret, `stale`
a clock or a delivery retried past `webhook_window_seconds`), or polling is off or slow
(`poll_seconds`, and only the cluster leader polls). The gauge holds the lag of the last change
applied, so it clears with the next timely one.

## Fleet

### HackerpotVersionSkew

Sensors have reported more than one version for an hour. Expected while a rollout is in progress; a
sensor still on the old version an hour later missed it. The Fleet dashboard's identity table shows
which.

### HackerpotConfigDrift

Sensors in one site have reported different configuration hashes for 30 minutes. The hash leaves
out each sensor's own identity and every secret, so two sensors that should match and do not are
running different settings: one was edited by hand, or missed a deploy. `GET /sensor` on each shows
the hash; compare their `hackerpot config` output to find the difference.

## Backups

### HackerpotBackupDrillFailing

The last [restore drill](backup.md#automated-restore-drills) failed a check. Read the newest
`backup.drill` entry in the operator log (`GET /oplog?action=backup.drill&limit=1` on the management
API, or the last such line of the file): `detail.failed` names each check and why. Then:

- **bundle**: no bundle in `[backup.drill] dir`, or the newest is unreadable. Check the backup job
  ran and writes there, and that the service's user can read it.
- **restore**: the bundle does not verify (damaged, cut short, altered) or its key cannot be opened
  (a static key no longer in `old_keys`, a KMS key this host cannot use). Run
  `hackerpot backup restore <bundle>` for the full message; take a fresh backup and keep the old key.
- **oplog**, **hits**, **keys**: what was restored does not match the manifest or does not open with
  the configured keys. Treat it as a damaged backup.
- **config** or **service**: the isolated service would not start on the restore. Run
  `hackerpot backup drill --keep` and start it yourself with `hackerpot serve -c <target>/drill.toml`
  to see why.

Until a drill passes there is no evidence the backups can be restored.

### HackerpotBackupDrillOverdue

`[backup.drill]` is on and no replica has drilled for two schedule intervals, or none has drilled
since starting. Drills run on the cluster leader only: check `HackerpotClusterNoLeader`, then the
leader's log for `backup-drill-error` lines or a drill still running (one at a time; a hung
isolated service is killed after `ready_timeout`). Run `hackerpot backup drill` by hand meanwhile.

### HackerpotBackupDrillRtoMissed

Restore plus time-to-ready took longer than `rto_seconds`. The drill's `restoreSeconds` and
`readySeconds` say which half grew: a larger bundle (consider dropping `--hits` from the bundle the
drill reads and backing up the hit store separately), a slower scratch volume, or a service that
starts slowly (secret providers, a key service, a large registry). Either recovery got slower or
the objective needs revisiting with whoever set it.

### HackerpotBackupDrillRpoMissed

The newest bundle the drill found was older than `rpo_seconds` when it ran: the backup job stopped,
fails, or writes somewhere other than `[backup.drill] dir`. Check the job's own log and schedule; a
restore now would lose more data than the objective allows.

## Related

- [Service levels](slo.md) — the SLOs, their burn-rate alerts and runbooks
- [Backup and restore](backup.md#automated-restore-drills) — the drills the backup alerts watch
- [Metrics](metrics.md) — every series these rules read
- [Fleet](fleet.md) — the same drift and skew, in the dashboard
- [Performance](performance.md) — measured throughput and sizing
- [Alert sinks](alert-sinks.md#traces) — traces, and the sinks whose drops are alerted on
- [Kubernetes](../integration/kubernetes.md) — the chart that can install all of this
