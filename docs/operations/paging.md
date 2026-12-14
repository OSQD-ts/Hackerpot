# Paging and ticketing

PagerDuty, Opsgenie, ServiceNow and Jira: one alert per attack, not one per request.

← [Documentation](../index.md) · [Operations](index.md)

---

A SIEM sink forwards every incident and lets the SIEM decide what matters. A pager cannot work
that way. One scanner produces hundreds of incidents a minute, and an on-call rotation paged for
each of them mutes the integration by the second night. So the four sinks here do not forward
incidents: they keep **groups**. Incidents that share a dedup key are one alert or one ticket,
opened once, updated a bounded number of times, and resolved when the group goes quiet.

Every sink is off by default, sits behind the [notification hub](alert-sinks.md#where-alerts-are-delivered-from)
(so it gets the hub's dedupe and ceiling too), and never touches the request path.

## What opens an alert

By default **only proof opens an alert**: a replayed honeytoken, a sprung trap, a protocol
violation no real client produces. That is the one thing in a honeypot worth waking somebody for.
Set `proof_only = false` to page on score as well; then an incident needs a running score of at
least `min_score`, and proof still always passes.

Each incident is given a level, which each service maps to its own severity or priority:

| Level | When | PagerDuty | Opsgenie | ServiceNow urgency / impact |
| --- | --- | --- | --- | --- |
| `proof` | any detection is proof | `critical` | `P1` | `1` / `2` |
| `high` | running score at least `high_score` (40) | `error` | `P2` | `2` / `2` |
| `low` | otherwise | `warning` | `P3` | `3` / `3` |

Jira priorities are names that differ per site, so `[jira] priority` is empty by default and the
project's default priority applies until you map them.

An incident marked `alert: false` by incident triage never pages, whatever its score.

## Grouping a burst into one alert

Every alert carries a **dedup key**, a hash of what `group_by` names:

| `group_by` | One alert per |
| --- | --- |
| `"source_detector"` (default) | source address and detector family |
| `"source"` | source address |
| `"actor"` | actor label, else actor fingerprint, else address: one actor across rotating addresses |
| `"detector"` | detector family: a distributed campaign against one bait is one alert |

The key is `hackerpot-` and 24 hex characters, the same after a restart, and each service is told it
in its own terms: PagerDuty's `dedup_key`, Opsgenie's `alias`, ServiceNow's `correlation_id`, and a
Jira label. So the service deduplicates too, and a restart here adds to the alert already open
rather than opening a second. The key is computed from the copy that leaves the process, after
redaction, `mask_ip` and pseudonymisation, so it never says more about a source than the alert does.

Inside an open group, follow-ups are bounded: at most `max_updates` (3) per `update_window` (an
hour), as a re-trigger (PagerDuty), a note (Opsgenie), a work note (ServiceNow) or a comment (Jira).
The rest are counted, and the next follow-up says how many were folded into it.

Groups are remembered for `group_ttl` (24 hours) of silence, at most `max_groups` (1000) of them;
past that the group seen least recently is forgotten first, so an address attacking now is never the
one evicted. A forgotten group is not resolved: a resolve storm is a storm too.

## The hourly cap

`max_per_hour` (20) bounds new alerts and follow-ups together, across every group. Past it nothing
more is sent until the hour ends, and then **one** follow-up says how many were suppressed: a
PagerDuty `warning`, an Opsgenie `P3`, a ServiceNow incident or a Jira issue, keyed
`hackerpot-suppressed-<hour>`. A storm of distinct sources is exactly when a pager must not ring
three hundred times, and exactly when somebody needs to be told it happened. Suppressions are counted
in [`hackerpot_sink_dropped_total{sink, reason="rate_capped"}`](metrics.md#what-is-exposed).
`max_per_hour = 0` removes the cap.

## Resolving after silence

`resolve_after` (off by default) resolves a group once that long has passed without an incident
from it:

| Service | On resolve |
| --- | --- |
| PagerDuty | a `resolve` event with the dedup key |
| Opsgenie | the alert is closed by alias |
| ServiceNow | a work note; with `auto_close = true` the incident is set to state 6 with `close_code` |
| Jira | a comment; with `auto_close = true` the transition named `close_transition` is run |

Tickets are never closed unless you say so: a ticket belongs to the people working it, and an
attacker going quiet is not the same as the incident being dealt with.

## What an alert says

A short title (`HackerPot: proof, honeytoken from 203.0.113.7 on edge-1`), then the source (or its
pseudonym, or its network with `mask_ip`), the detectors, the score and running score, whether it is
proof, the method and path, the response, the incident id and time, the sensor and site when
configured, how many incidents the group has seen, each detection's one-line summary, and a link to
the incident on the dashboard when [`[dashboard] public_url`](../reference/configuration.md#dashboard)
is set.

Never the request body, never headers, and credentials are scrubbed from the summaries (`redact = true`).
Every attacker-written value is clipped, stripped of control characters and bidirectional overrides,
and escaped for the format it lands in:

| Service | Format | Escaping |
| --- | --- | --- |
| PagerDuty, Opsgenie | JSON, plain text | controls stripped; JSON escapes the rest |
| ServiceNow | plain text | controls stripped; `[code]` tags broken so a journal field cannot render markup |
| Jira Cloud | Atlassian Document Format | text nodes only, inert by construction |
| Jira Data Center | wiki markup | every character the renderer acts on is backslash-escaped, so `[~admin]` is not a mention, `{html}` not a macro, and `://` is broken so a quoted URL is not a link |

With [`[privacy] scope`](privacy.md) including `"sinks"`, addresses are pseudonymised before any of
these sinks sees them.

## Delivery

Requests go out one at a time from a queue of at most `max_queued` (100). A full queue drops new
requests first; a failing request is retried `max_retries` (3) times with backoff from one second and
then dropped. A request the service refused as wrong (a `4xx` other than 401, 408, 409, 425 and 429:
PagerDuty's `400 invalid event`, a Jira field error, a ServiceNow data policy) is dropped at once,
because sending it again cannot succeed. A `Retry-After` on a `429` or `503` is waited out, up to 30
seconds, before the next attempt. Each vendor's documented request and answer shapes are pinned by
contract tests (`tests/paging-contract.test.ts`). Every loss is counted in `hackerpot_sink_dropped_total{sink}` (`queue_full`, `failed`)
and reported once per outage under the sink's own log kind (`pagerduty-error`, `opsgenie-error`,
`servicenow-error`, `jira-error`). Every request has a deadline, `timeout_ms`. `ca` names a PEM bundle
for a private ServiceNow or Jira Data Center, read at startup.

The startup line names each sink, where it sends and how it is bounded, without a key, token or
password. None of the four reloads on SIGHUP: each holds its open groups, and a rebuild would forget
which alerts are open and page for all of them again. A reload names them as needing a restart.

## PagerDuty

```toml
[pagerduty]
enabled = true
resolve_after = "30m"
# routing key from PAGERDUTY_ROUTING_KEY
```

Create an **Events API v2** integration on the service to page and use its integration key as the
routing key. It can raise and resolve alerts on that one service and nothing else. EU service regions
set `url = "https://events.eu.pagerduty.com/v2/enqueue"`. `component` and `group` fill the payload
fields of the same name; `severity` maps the levels.

## Opsgenie

```toml
[opsgenie]
enabled = true
region = "eu"
responders = ["team:SecOps"]
tags = ["honeypot"]
# API key from OPSGENIE_API_KEY
```

Create an **API** integration and use its key. Responders are `team:<name>`, `user:<username>`,
`escalation:<name>` or `schedule:<name>`; empty leaves routing to the integration. `priority` maps the
levels to `P1`–`P5`; proven alerts are tagged `proof`.

## ServiceNow

```toml
[servicenow]
instance = "acme"                 # acme.service-now.com, or a full URL
username = "hackerpot.integration"
assignment_group = "Security Operations"
caller = "hackerpot.integration"
# password from SERVICENOW_PASSWORD
```

The integration user needs to read and write the `incident` table (the `itil` role, or a narrower one
of your own). OAuth client credentials replace basic auth: set `client_id`, and `client_secret` (or
`SERVICENOW_CLIENT_SECRET`), with the client-credentials grant enabled for that OAuth application. A
token is fetched from `/oauth_token.do` and renewed a minute before it expires.

Before opening an incident the sink asks once per group for an active incident with the group's
`correlation_id`, and works on that one if it exists. `urgency` and `impact` map the levels;
`category` defaults to `security`; `table` can name a table of your own with the same fields.

## Jira

```toml
[jira]
base_url = "https://acme.atlassian.net"
email = "secops-bot@acme.example"
project = "SEC"
issue_type = "Task"
labels = ["honeypot"]
priority = { proof = "Highest", high = "High" }
fields = { customfield_10010 = "{source}" }
# api_token from JIRA_API_TOKEN
```

**Cloud** (the default) uses REST v3 with an Atlassian account email and an API token. **Data
Center** (`deployment = "datacenter"`) uses REST v2 with a personal access token in `pat` (or
`JIRA_PAT`), or a user name in `email` with a password in `api_token`.

Every issue carries the labels configured, `hackerpot`, and the group's key. Before creating, the
sink searches **once per group** for an unresolved issue in the project with that label; the group
then remembers the issue key, so Jira is not queried per incident. Follow-ups are comments, at most
`max_updates` per `update_window`; an open issue is commented on, never reopened or duplicated.

`fields` sets extra fields from templates with `{source}`, `{detectors}`, `{score}`, `{total_score}`,
`{level}`, `{sensor}`, `{site}`, `{incident}`, `{link}` and `{group}`. Values are strings, so map text
fields; a select or user field needs a shape this does not build.

## In code

```ts
import { NotificationHub, PagerDutySink, JiraSink } from "hackerpot";

const hub = new NotificationHub();
hub.add(new PagerDutySink({ routingKey: process.env.PAGERDUTY_ROUTING_KEY!, resolveAfterMs: 30 * 60_000 }));
hub.add(new JiraSink({ baseUrl: "https://acme.atlassian.net", email, apiToken, project: "SEC" }));
```

With several replicas behind a load balancer, each keeps its own groups and pages for the same
attack; `[cluster] enabled = true` moves the groups into Redis so an attack opens one alert across
every replica, the hourly cap is shared, and only one replica resolves and summarises. See
[high availability](high-availability.md#shared-paging-groups).

`PagingSink` takes any `PagingAdapter` (`open`, `update`, `resolve`, `suppressed`), so another
service gets the same grouping, cap and queue by writing those four requests.

## Related

- [Alert sinks](alert-sinks.md) — the hub, syslog and the SIEM sinks these sit beside
- [Webhooks](webhooks.md) — chat channels, signed and throttled
- [Privacy](privacy.md) — pseudonymised addresses in what is sent
- [Metrics](metrics.md#what-is-exposed) — the sink counters
- [Configuration](../reference/configuration.md#paging-and-ticketing) — every key
- [Environment](../reference/environment.md#paging-and-ticketing) — the secrets
