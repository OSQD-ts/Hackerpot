# Operations

What to watch, and where each signal goes.

← [Documentation](../index.md)

---

A honeypot that nobody reads is a log file. This section is about getting what hackerpot sees
to the people and systems that act on it, without that path becoming something an attacker can
exploit.

## Where incidents go

```
                                 ┌──► store ──► management API (REST) ──► your tools, the dashboard
                                 │         └──► /metrics ──────────────► Prometheus
  engine / protocol honeypots ───┤
                                 ├──► onHit / service log ─────────────► your log pipeline
                                 ├──► live feed (WebSocket, SSE) ──────► dashboard, your consumers
                                 ├──► webhooks ────────────────────────► your endpoint, Slack, Discord
                                 └──► syslog ──────────────────────────► your SIEM
```

| Page | For |
| --- | --- |
| [The dashboard](dashboard.md) | a person watching: feed, statistics, sessions, actors, indicators |
| [Embedding it](embedding.md) | the dashboard inside an admin page you already have |
| [Single sign-on](single-sign-on.md) | the dashboard behind OpenID Connect, SAML 2.0 or a forward-auth proxy, with roles |
| [SCIM provisioning](scim.md) | the identity provider keeps who may sign in to the dashboard; deactivating somebody ends their sessions |
| [Management API](management-api.md) | programs reading incidents: REST and a live WebSocket |
| [Webhooks](webhooks.md) | pushing incidents to an endpoint, signed, deduplicated, throttled |
| [Alert sinks](alert-sinks.md) | Slack, Discord, and syslog or CEF for a SIEM |
| [Paging and ticketing](paging.md) | PagerDuty, Opsgenie, ServiceNow and Jira: one alert per attack, deduplicated, capped, resolved after silence |
| [Metrics](metrics.md) | Prometheus counters and the two series worth alerting on |
| [Alerts](alerts.md) | the shipped Prometheus rules and Grafana dashboards, with a runbook for every alert |
| [Service levels](slo.md) | HackerPot's own SLOs: alert delivery, ingest, the management API and sensor freshness, with burn-rate alerts and an error budget policy |
| [Performance](performance.md) | what one process sustained in a measured load test, and how to size and limit it |
| [The traffic audit](audit.md) | anomalies: when traffic changes shape, and probe campaigns |
| [Stores](stores.md) | where incidents and scores live, and how long |
| [Privacy and data governance](privacy.md) | pseudonymised addresses, retention by age, access and erasure requests, encryption at rest |
| [Secrets and key rotation](secrets.md) | secrets from files, the environment, Vault and the cloud secret managers; rotating each without downtime |
| [Backup and restore](backup.md) | a verified, sealed bundle of what the installation keeps, and the restore drill |
| [Archive to object storage](archive.md) | rolled segments in S3, Cloud Storage or Azure Blob, sealed, with a signed manifest chain and optional write-once retention |
| [Legal holds](legal-holds.md) | named hits kept out of retention, expiry, erasure and rekey until the hold is lifted |
| [Backup and restore](backup.md) | a verified, sealed bundle of what the installation keeps, and the restore drill, scheduled against an RTO and RPO |
| [Data residency](residency.md) | refusing endpoints outside the region data must stay in, and what that check cannot prove |
| [Threat intel](threat-intel.md) | consuming other honeypots' indicator feeds |
| [Reputation lookups](reputation.md) | what AbuseIPDB and GreyNoise say about a source, as context on its incidents |
| [Intel export](intel-export.md) | publishing this sensor's observations as STIX, TAXII and MISP |
| [Firewall enforcement](firewall.md) | pushing blocks out to iptables, nftables or a WAF |
| [Edge bans](edge-bans.md) | banning at the firewall from the log, with fail2ban, while the honeypot stays isolated |
| [Runtime changes](runtime-changes.md) | changing configuration without a restart |
| [The operator log](operator-log.md) | who changed what: reloads, policy edits, refused keys, hash-chained |
| [Change control](change-control.md) | a second person approves changes to keys, block push, privacy and stores; time-limited admin access; `config diff --live` |
| [Incident triage](triage.md) | status, owner and comments on incidents, and expiring suppressions for known traffic |
| [High availability](high-availability.md) | several replicas of one service behind a load balancer: a leader lease for the once-only jobs, paging groups shared in Redis |
| [Case management](cases.md) | explicit cases with merge and split, response-time targets that escalate, and assignment rules |
| [Running many sensors](fleet.md) | sensor identity on every incident, `/sensor`, and one dashboard over the fleet |
| [Multiple customers on one installation](multi-tenancy.md) | tenants stamped by sensors, keys and dashboard viewers bound to tenants, per-tenant settings |
| [Supply chain](supply-chain.md) | SLSA Level 3 provenance, cosign signatures, SBOMs, reproducible builds, and how to verify each |
| [FIPS mode](fips.md) | FIPS 140-3 approved cryptography only, refusing to start without a validated provider |
| [Compliance evidence](compliance.md) | `hackerpot report compliance`: an evidence pack for SOC 2 and ISO 27001 auditors; `hackerpot report evidence`: a signed, verifiable evidence bundle for an audit period |

## What to alert on

Most of what hackerpot records is not worth waking anyone for: the internet probes every
address constantly. Three things are:

1. **A replayed honeytoken or a sprung trap.** Somebody read bait and used it. Route
   `min_score` high on a [webhook](webhooks.md), or match `detector` in `onHit`. A token from the
   [registry](../detection/honeytoken-registry.md) also logs a `honeytoken` line naming where it
   was planted.
2. **`hackerpot_downgrades_total` rising** (or the audit's `downgrade-spike`). Scores are
   reaching the block threshold without proof: in middleware mode, the shape of detectors adding
   up on real visitors. See [metrics](metrics.md).
3. **`hackerpot_detector_failures_total` rising** (or `detector-failures`). Detection is
   degraded, usually because of a resolver or a custom detector.

And one worth a look during working hours: the audit's **`probe-campaign`**, many unrelated
addresses starting to probe a path nothing probed before, which is what a newly published
exploit looks like from inside a honeypot.

## Keep the operator surfaces private

Everything in this section except syslog and webhooks is a listener, and every one of them
shows captured attacker data: addresses, request bodies, credentials an attacker tried, and
which detector fired on what. For an attacker probing your deployment that is a map of what to
avoid next.

- The **management API** binds `127.0.0.1` by default and requires an API key on everything
  but `/health` and `/ready`; [scoped keys](management-api.md#scoped-keys) limit what each key reads.
- The **dashboard** is a separate listener, binds `127.0.0.1` by default, and refuses to start
  on any other address without authentication.
- **Never** put either on the attacker-facing interface. A typical shape: the honeypot faces the
  internet behind [nginx](../integration/nginx.md), and your services read `:9500` over a
  private network.

## The service log

The standalone service writes one JSON object per event to stdout (`[logging] format = "text"`
for key=value lines, with control characters escaped; `"ecs"` for one
[Elastic Common Schema](../reference/field-mappings.md#the-ecs-log-format) document per event). The kinds:

| Kind | When |
| --- | --- |
| `startup` | once, with every listener, the store, detectors, responses and policy |
| `hit` | every incident; headers and body only with `include_headers` / `include_body` |
| `shadow` | a [shadowed detector](../detection/shadow-mode.md) fired |
| `anomaly` | the [audit](audit.md) raised one |
| `port-touch`, `port-scan` | the [sentinel](../protocols/port-scan.md) |
| `intel`, `crawler-ranges` | a feed or range refresh |
| `reload`, `reload-requires-restart`, `reload-failed` | [SIGHUP](runtime-changes.md) |
| `tls-reload`, `tls-reload-failed` | [certificates re-read on SIGHUP](runtime-changes.md#certificates) |
| `warning` | a weak service token, an enforced intel feed, an operator listener bound beyond loopback without TLS, syslog TLS without verification, a [deprecated config key](../start/stability.md#deprecation) (`what` is `config.deprecated`) |
| `dashboard-access` | a dashboard sign-in, sign-out, refused sign-in or refused control, with who; see [single sign-on](single-sign-on.md#auditing-access) |
| `retention` | a retention sweep removed records; see [privacy](privacy.md#retention) |
| `privacy` | an access or erasure request ran; names the token, never the address, when pseudonymising |
| `secret-refresh-failed` | a secret reference could not be read on a reload or refresh; names the key, and the value in use was kept |
| `secrets-rotated` | `[secrets] refresh_seconds` found rotated values; names the keys, what was applied and what needs a restart |
| `honeytoken` | a [registered token](../detection/honeytoken-registry.md) was used: id, kind, fingerprint, where it was planted, the address and the incident; never the material |
| `oplog-anchor` | the [operator log](operator-log.md#anchoring-with-a-time-stamping-authority) head was time-stamped: `seq`, `head`, `genTime` |
| `archive` | the [archive tier](archive.md) uploaded a segment (`event: uploaded`), recovered its chain head from the bucket, or placed and released vendor legal holds |
| `oplog-anchor-error`, `archive-error`, `holds-error`, `engine-error`, `store-error`, `enforce-error`, `management-error`, `oplog-error`, `syslog-error`, `splunk-error`, `kafka-error`, `otel-error`, `protocol-error`, `dashboard-error`, `intel-error`, `crawler-ranges-error` | a failure the service absorbed |
| `shutdown` | a signal |
| `sinks` | at shutdown, the delivery counts of every configured [alert sink](alert-sinks.md#the-bounds-every-siem-sink-holds) |

A swallowed failure is the invisible kind: a store that rejects every write leaves the honeypot
looking healthy while recording nothing. The service logs every one, and that is deliberately
not configurable.

## Related

- [Threat model](../concepts/threat-model.md) — why each surface is bounded the way it is
- [Configuration](../reference/configuration.md) — `[management]`, `[dashboard]`, `[syslog]`, `[audit]`
