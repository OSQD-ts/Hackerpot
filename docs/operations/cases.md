# Case management

Explicit cases on top of triage: merge and split, response-time targets with escalation, and
assignment rules that open cases by themselves.

← [Documentation](../index.md) · [Operations](index.md)

---

[Triage](triage.md) gives every incident a status and every source an implicit case
(`case:ip:<address>`, `case:actor:<fingerprint>`). That covers "twenty incidents from one
scanner". It does not cover a campaign that changed addresses and fingerprints, or three addresses
an analyst knows are one contractor's scanner. An **explicit case** is a file somebody opens and
puts things into: single incidents, whole implicit cases, links to related cases. It carries what a
SOC queue needs on top of a triage record: a title, a severity, an owner and an assignee group,
tags, a timeline, and response-time targets that escalate when they pass.

Cases are off by default and change nothing about detection. They live in the triage store, so
they need `[triage]` on:

```toml
[triage]
enabled = true
store = "redis"            # cases share the triage backend and its encryption

[cases]
enabled = true
max_cases = 5000           # closed cases are evicted first
max_incidents = 500        # per case; past it an add is refused
max_timeline = 200         # per case; past it the oldest events rotate out, counted
check_seconds = 60         # how often targets are checked

[cases.sla.critical]
acknowledge = "15m"
resolve = "4h"

[cases.sla.high]
acknowledge = "1h"
resolve = "1d"

[cases.escalation]
webhook_url = "https://hooks.example/hackerpot-sla"
webhook_secret = "env:CASES_WEBHOOK_SECRET"
paging = ["pagerduty"]     # running paging sinks, by name
max_per_hour = 30

[[cases.rules]]
name = "proof-from-tokens"
detector = ["honeytoken"]
severity = "critical"
group = "soc-l1"
tags = ["credentials"]
```

`[cases]` needs a restart to change. Every key is in [configuration](../reference/configuration.md#cases).

## The model

| Field | Meaning |
| --- | --- |
| `id` | `c_` and 16 hex characters |
| `title` | one line, up to 200 characters |
| `severity` | `low`, `medium`, `high` or `critical`; decides the targets |
| `status` | the triage statuses: `new`, `acknowledged`, `false_positive`, `resolved`. `new` and `acknowledged` are open |
| `owner`, `group` | who has it, and the team it is queued for |
| `tags` | up to 20 short labels |
| `tenant` | the tenant of the incidents in it; set by the first one and never mixed |
| `incidents` | incident ids. An incident is in at most one open case |
| `cases` | implicit case ids: `ip:<address>`, `actor:<fingerprint>` |
| `links` | related cases, both ways |
| `mergedInto` | set on a case folded into another; it is closed and kept for its history |
| `rule`, `key` | the assignment rule that opened it, and what it grouped on |
| `firstActivity`, `lastActivity` | the earliest incident time or event, and the latest |
| `acknowledgedAt`, `resolvedAt` | when it first left `new`, and when it was last closed |
| `breaches` | targets that passed: `{ kind, severity, dueAt, at, escalated }` |
| `timeline` | `{ at, by, type, detail }`, oldest first, written by the service |
| `comments` | the thread, with the same caps as triage (`[triage] max_comments`, `max_comment_chars`) |

The timeline records `created`, `title`, `severity`, `status`, `assigned`, `tags`, `added`,
`removed`, `merged`, `merged_into`, `split`, `linked`, `unlinked`, `comment` (its length, not its
text), `breach` and `escalated`. `by` is the key name, the dashboard user, `rule:<name>` or
`system`. The [operator log](operator-log.md) records the same changes, hash-chained.

## Merge, split, link

- **Merge** puts incidents and implicit cases into a case. Whatever another open case held moves
  here, and that case's timeline says where it went. Merging whole cases (`caseFiles`) moves all
  their members and links over; each folded case is closed with `mergedInto` and kept.
- **Split** takes members out. With `into` they become a new case, inheriting severity, owner,
  group, tags and tenant, and linked to this one both ways; without it they simply leave.
- **Link** relates two cases without moving anything.

A case does not mix tenants: an incident or case of another tenant is refused (409). A full case
refuses an add (409) rather than dropping old members.

## Response-time targets

Each severity may have a time to **acknowledge** (the case leaves `new`) and a time to **resolve**
(it is resolved or closed as a false positive), counted from when the case was opened. A
resolve target shorter than the acknowledge target is refused at startup.

Every `check_seconds` the service looks for targets that passed. A breach is:

1. **recorded on the case**, once per case and kind, with a `breach` timeline event;
2. **counted**, in `hackerpot_case_sla_breaches_total{severity,kind}`;
3. **escalated once**, to every configured target, while the hourly budget (`max_per_hour`)
   lasts. Past it the breach is still recorded and counted (`hackerpot_case_escalations_suppressed_total`), not sent.

The breach is written to the case **before** anybody is told. A restart, or a second replica
reading the same store, sees it and does not escalate it again; a crash between the two loses the
escalation and keeps the breach, which the dashboard still shows. A failed delivery is logged as
`cases-error` and counted, never retried by the case service (each target retries on its own
terms).

Escalation targets:

- **Webhook** (`webhook_url`): a POST of `{"type":"case-sla-breach","breach":{…}}` with the
  case id, title, severity, kind, due and noticed times, status, owner, group, tags, tenant,
  incident count and, with `[dashboard] public_url`, a link to `#cases?id=<id>`. With
  `webhook_secret` it carries `X-Hackerpot-Signature` (the body) and `X-Hackerpot-Signature-V2`
  over `<timestamp>.<body>` with `X-Hackerpot-Timestamp`, like the [incident webhooks](webhooks.md).
  Three attempts, `timeout_ms` each; a 4xx other than 408, 425 and 429 is not retried.
- **Paging sinks** (`paging = ["pagerduty", "opsgenie", "servicenow", "jira"]`): each named sink
  must be enabled. A breach opens one alert through that sink's own queue, retries and caps,
  keyed `hackerpot-<hash of case and kind>` so the service on the other side deduplicates. A
  critical case maps to the sink's proof level, high to high, the rest to low. It takes nothing
  from the sink's own `max_per_hour`.

### Several replicas

With [`[cluster]`](high-availability.md) on, only the replica holding the lease checks targets
and escalates; the others keep their gauges. Without it, every process that has cases checks:
the breach-on-the-case rule keeps a later check from escalating again, but two replicas checking
in the same instant can both escalate. In code, `CaseService` takes the same decision through
its `isLeader()` hook. `hackerpot dashboard` always passes `false`, so a separate dashboard never
escalates.

## Assignment rules

`[[cases.rules]]` open cases from recorded incidents:

| Key | Meaning |
| --- | --- |
| `name` | required, unique: letters, digits, `_`, `.`, `-` |
| `detector` | any of the incident's detectors is one of these |
| `site` | the sensor's `[sensor] site` is one of these |
| `sensor_tag` | any of the sensor's tags is one of these |
| `tenant` | the sensor's tenant is one of these |
| `min_score` | the incident's running score is at least this |
| `severity`, `owner`, `group`, `tags`, `title` | what the case gets; `title` defaults to `<name>: <what it grouped on>` |
| `group_by` | `source` (default: one open case per address), `actor` (per fingerprint, else address) or `rule` (one for everything the rule matches) |

Every criterion given must match, a list matches any of its entries, and the first matching rule
wins. A rule with no criterion at all is refused, because it would file every incident. The next
matching incident joins the rule's open case for the same group (and tenant); once that case is
closed, the next match opens a new one. A full case takes no more from its rule.

Rules run **off the request path**. Recording an incident copies a handful of its fields into a
bounded queue (`max_queue`) and returns; the queue is worked on a later tick, one incident at a
time. A full queue drops and counts (`hackerpot_case_rule_dropped_total`). Suppressed incidents are
skipped: somebody already said not to be told about them.

## Who may do what

| | Management API scope | Dashboard role and control |
| --- | --- | --- |
| List and read cases, breaches | `incidents:read` | any role that sees incidents |
| Create, change, comment, merge, split, link, bulk | `triage:write` | analyst or admin, with `[dashboard.controls] triage` |

Cases reuse the triage scopes rather than adding a `cases:*` pair: a case is triage of several
incidents at once, and somebody who may close an incident as a false positive may put it in a
case. Tenant-bound keys and dashboard viewers are refused (403): cases carry a `tenant` but the
routes do not filter by it yet. See [multi-tenancy](multi-tenancy.md).

Operator-log actions: `case.create`, `case.update` (before and after), `case.bulk`,
`case.comment` (id and length only), `case.merge`, `case.split`, `case.link`, `case.unlink`, and
`case.sla-breach` from `system`; with [ticket sync](#ticket-sync), `case.ticket-link`,
`case.ticket-unlink`, `cases.sync` and `cases.sync-conflict`.

## Management API

| Route | Scope | Answers |
| --- | --- | --- |
| `GET /cases?status=&open=1&severity=&owner=&group=&tag=&merged=1&limit=` | `incidents:read` | `{ cases }`: summaries with `commentCount`, `incidentCount` and `sla` (`acknowledgeDue`, `resolveDue`, `remainingMs`, `breached`); open first, then by severity. `limit` up to 1000, default 200 |
| `POST /cases` `{ title, severity?, owner?, group?, tags?, incidents?, cases? }` | `triage:write` | 201 `{ case }`; an incident id that does not exist refuses the request (404) |
| `POST /cases/bulk` `{ ids, title?, severity?, status?, owner?, group?, tags? }` | `triage:write` | `{ updated, missing }`, at most 500 ids |
| `GET /cases/breaches?limit=` | `incidents:read` | `{ breaches }`, most recent first |
| `GET /cases/:id` | `incidents:read` | `{ case }` with timeline, comments and `sla` |
| `PATCH /cases/:id` `{ title?, severity?, status?, owner?, group?, tags? }` | `triage:write` | `{ case }`; `owner: null`, `group: null` clear them |
| `POST /cases/:id/comments` `{ text }` | `triage:write` | 201 `{ case }` |
| `POST /cases/:id/merge` `{ incidents?, cases?, caseFiles? }` | `triage:write` | `{ case }` |
| `POST /cases/:id/split` `{ incidents?, cases?, into?: { title, severity?, owner?, group?, tags? } }` | `triage:write` | `{ case, created? }` |
| `POST /cases/:id/links` `{ case, remove? }` | `triage:write` | `{ case }` |

`:id` is always `c_…`, so these never collide with the implicit-case triage routes
(`/cases/ip:…/triage`, `/cases/actor:…/comments`), which keep working as before. With cases off
every case route answers 404 naming `[cases] enabled`.

```sh
curl -X POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"title":"Contractor scanner","severity":"low","cases":["ip:203.0.113.7","ip:203.0.113.8"]}' \
  https://sensor:9100/cases
```

## Ticket sync

Experimental. Analysts often work a case in two places: here, and in the SOC's Jira project or
ServiceNow queue. `[cases.sync]` keeps the two in step, both ways: the **status** (through mapping
tables, because neither a Jira workflow nor ServiceNow's state codes are the four case statuses),
the **assignee** (through a user table; somebody not in it is left alone and counted), **comments**,
and **closure**, with the link stored on the case (`tickets: [{ system, id, key, url, linkedAt, … }]`,
at most one per system).

```toml
[cases.sync]
enabled = true
poll_seconds = 120                 # 0: webhooks only

[cases.sync.jira]
enabled = true
base_url = "https://acme.atlassian.net"
email = "soc-bot@example.com"
api_token = "env:JIRA_SYNC_TOKEN"
project = "SOC"
open_at = "high"                   # open an issue by itself for open cases at or above high
webhook_secret = "env:JIRA_SYNC_WEBHOOK_SECRET"

[cases.sync.jira.users]
alice = "5b10ac8d82e05b22cc7d4ef5"  # case owner → Jira account id (user name on Data Center)
```

Each system has its own connection settings rather than borrowing `[jira]` or `[servicenow]`: the
paging sinks file incidents into one project with one account, and the case queue is usually another
project. Both can run at once.

### Mapping

| | Case → ticket (`outbound`) | Ticket → case (`inbound`) |
| --- | --- | --- |
| Jira | case status → the **transition** to run, found by its name or by the status it leads to; with no entry, any transition into a status `inbound` maps back to it | status name → case status, without regard to case |
| ServiceNow | case status → `state` code; a resolving code (6, 7) is sent with `close_code` and `close_notes`, which the incident table requires | `state` code → case status |

The defaults cover the stock workflows: Jira `To Do`/`Open`/`Backlog` → `new`, `In Progress`/`In
Review` → `acknowledged`, `Done`/`Closed`/`Resolved` → `resolved`, `Won't Do` → `false_positive`;
ServiceNow 1 → `new`, 2 and 3 → `acknowledged`, 6 and 7 → `resolved`, 8 → `false_positive`, and back
`new` 1, `acknowledged` 2, `resolved` 6, `false_positive` 8. A value either table does not cover is
left alone and counted in `hackerpot_case_sync_unmapped_total{system,field}`, never guessed. Writing
a table replaces its defaults whole; a value that is not a case status is refused at startup.

### Out: changes made here

Every change an operator or a rule makes to a linked case (status, owner, a comment) queues a push
for each linked ticket. Pushes ride a bounded, retrying queue (`max_queue`, `max_retries`, backoff),
repeats for one case fold into one, and a push sends the case's **current** values, so a retry
cannot send a stale one. Comments carry an origin marker (`hackerpot-origin:c_…/…`) and are
remembered once sent. `open_at` opens a ticket by itself for an open case at or above that severity;
`POST /cases/:id/tickets` opens one, or links an existing issue or incident, on demand. Only
comments made after the link travel; the ones already on either side stay where they are.

### In: changes made on the ticket

**Webhooks** reach `POST /cases/sync/jira` and `POST /cases/sync/servicenow` on the management API
(also under `/v1`). They hold no management key, because neither system can send one; instead each
delivery is verified by the system's own scheme with `webhook_secret`, compared in constant time:

| System | Verified by | Its time, for the window | Its nonce, for replays |
| --- | --- | --- | --- |
| Jira system webhook (`webhook_auth = "hmac"`) | `X-Hub-Signature: sha256=<HMAC of the body>` | the body's `timestamp` | `X-Atlassian-Webhook-Identifier`, else the signature |
| Jira Connect app (`"jwt"`) | `Authorization: JWT <token>`, HS256 only, with its `qsh` (query-string hash) checked | the token's `iat` | its `jti`, else the token's hash |
| ServiceNow | `X-Hackerpot-Secret: <secret>`, or `X-Hackerpot-Signature: sha256=<HMAC of "<timestamp>.<body>">` | `X-Hackerpot-Timestamp` (Unix seconds, required) | `X-Hackerpot-Nonce`, else a hash of the timestamp and body |

A delivery outside `webhook_window_seconds` (default 300) of its own time, or one whose nonce was
already taken, is refused (401 and 409). Bodies are read whole up to 1 MB; a bad signature counts
against the sending address like a refused key (20 a minute, then 429). Every refusal is counted in
`hackerpot_case_sync_webhooks_refused_total{system,reason}`.

Without [`[cluster]`](high-availability.md) the nonces are remembered in this process (the newest
10,000, each for twice the window). With `[cluster]` on they are kept in the store's Redis instead,
one key per delivery (`<prefix>case-sync:nonce:<SHA-256>`, set with `SET … NX PX <2 × window>`), so
a delivery is taken once by the whole cluster: a replay sent to a second replica inside the window
is refused there too. If that Redis cannot be reached, or does not answer within 2 s, the delivery
is **refused** with `503` and `Retry-After: 30`, counted as `reason="unavailable"`, rather than
taken without replay protection. Jira and ServiceNow retry a delivery that failed, and the next
poll reads what changed anyway, so a short Redis outage delays a change instead of opening a
window for replays. Why this differs from shared paging groups, which carry on without Redis, is in
[the design decisions](../design/decisions.md#shared-webhook-nonces-fail-closed).

ServiceNow sends nothing by itself: an outbound REST message from a business rule on the incident
table (after update) posts this body, with the headers above:

```json
{
  "sys_id": "0123456789abcdef0123456789abcdef",
  "number": "INC0010042",
  "state": "2",
  "assigned_to": "6816f79cc0a8016401c5a33be04be441",
  "sys_updated_on": "2026-12-01 10:00:00",
  "sys_updated_by": "jdoe",
  "correlation_id": "hackerpot-case-c_0123456789abcdef",
  "comment": { "sys_id": "…", "value": "the newest work note", "sys_created_by": "jdoe" }
}
```

`sys_updated_on` is UTC, as the Table API answers it; `comment` is optional. In Jira, a system
webhook (Settings → System → WebHooks) for "issue updated" and "comment created" on the project,
with the secret set, is all it takes.

**Polling**, for networks where no webhook can reach the management API: every `poll_seconds` (30 to
3600) the cluster leader asks each system about its linked tickets (open cases, and cases closed in
the last day so a reopen is heard; at most 500, most recently active first) — Jira with
`key in (…) AND updated >= "-<n>m"`, ServiceNow with `sys_updated_on>=javascript:gs.minutesAgoStart(n)`
plus the journal table for work notes. Both windows are relative and computed on the far side, so
neither depends on the time zone of the account. A window only moves after a poll that answered, so
an outage is read back once the system is reachable again. `POST /cases/sync/poll` runs one now.
Replicas that do not hold the [cluster](high-availability.md) lease do not poll.

### Echo loops

Cut on both sides. A change read from a ticket is applied through `CaseService.applyRemote`, which
never queues a push, so it is never written back. A comment that came from a ticket is remembered as
already pushed; one sent to a ticket carries the origin marker, and a ticket comment carrying a
marker is never copied in. A status or assignee we pushed comes back by webhook already matching
the case and changes nothing.

### Conflicts: last writer wins

When both sides changed a field, the later change wins, compared by the **ticket's own update time**
against the time of the newest change made here to the same field (its latest timeline line). A
ticket change newer than ours is applied; an older one loses, a `conflict` line is written on the
case's timeline (`status: kept resolved (changed here …, after the jira change at …)`), a
`cases.sync-conflict` operator-log entry records it, `hackerpot_case_sync_conflicts_total` counts
it, and our value is pushed back so both sides end on the winner. A value that differs while the
ticket's update time is not newer than the last one read is one of our own pushes still on its way,
and is neither applied nor a conflict. Comments never conflict.

The rule trusts the ticketing system's clock against this one. A skew of a minute decides a race of
a minute; see [the design note](../design/decisions.md#ticket-sync-resolves-conflicts-by-last-writer-wins).

Every applied change is a timeline line under `jira:<name>` or `servicenow:<user>` and one
`cases.sync` operator-log entry naming the ticket, its update time, the fields applied, the
conflicts and the comment count.

### Sync routes

| Route | Scope | Answers |
| --- | --- | --- |
| `POST /cases/sync/jira`, `POST /cases/sync/servicenow` | none: the webhook secret | `{ case, applied, conflicts, comments }`, or `{ ignored }` for a ticket no case is linked to |
| `GET /cases/sync` | `tickets:sync` | per system: counters, `openAt`, last success, last poll, lag; polling interval and leadership; queued pushes |
| `POST /cases/sync/poll` | `tickets:sync` | `{ polled, changes }`; `polled: false` on a follower |
| `POST /cases/:id/tickets` `{ system, id? }` | `tickets:sync` | without `id`, opens a ticket (201); with it, links an existing issue key or incident number/sys_id (200); 502 when the system refuses |
| `DELETE /cases/:id/tickets/:system` | `tickets:sync` | `{ case }`; the ticket itself is left alone |

`tickets:sync` is its own scope because it reaches outside the process: it creates records in
another system under the sync's account.

### Sync metrics

| Series | Type | Meaning |
| --- | --- | --- |
| `hackerpot_case_sync_operations_total{system,direction,outcome}` | counter | exchanges: `inbound` (webhooks, polls) or `outbound` (pushes, opens), `ok` or `failed` |
| `hackerpot_case_sync_conflicts_total{system}` | counter | ticket changes that lost to a newer change here |
| `hackerpot_case_sync_webhooks_refused_total{system,reason}` | counter | `signature`, `stale`, `replay`, `malformed`, `unavailable` (with `[cluster]`, Redis could not record the nonce) |
| `hackerpot_case_sync_unmapped_total{system,field}` | counter | `status` or `owner` values no table covers |
| `hackerpot_case_sync_lag_seconds{system}` | gauge | how old the last applied ticket change was when it arrived |
| `hackerpot_case_sync_last_success_timestamp_seconds{system}` | gauge | the last exchange that succeeded |
| `hackerpot_case_sync_queued` | gauge | pushes waiting |

Alerts: [`HackerpotCaseSyncFailing`](alerts.md#hackerpotcasesyncfailing) and
[`HackerpotCaseSyncLagging`](alerts.md#hackerpotcasesynclagging).

## Dashboard

With cases on, a **Cases** screen sits beside Incidents. The list shows every case, open and severe
first, with a countdown to its nearer target (amber inside the last hour, red once passed or
breached), owner and group, and member count. Opening a case shows its fields, targets and
breaches, members, related cases, timeline and thread. Viewers with the triage control also get:
editing the fields, splitting ticked members out (into a new case, or just out), merging pasted
incident ids, implicit cases and case ids in, linking, commenting, opening a case, and a bulk bar
for selected cases (acknowledge, resolve, assign, merge into the most urgent). An escalation's link
`#cases?id=c_…` opens the case directly. With `[dashboard] mask_ip`, implicit `ip:` members and
addresses in titles and the timeline are masked.

The countdown is the server's figure at fetch time minus the time since; the server is the clock
that decides a breach.

## Command line

```sh
hackerpot cases list --open --severity critical
hackerpot cases show c_0123456789abcdef --json
```

Read-only, offline: it opens the configured triage store (the file, or Redis) directly. Changes go
through the API or the dashboard, which attribute them to a key or a person.

## Privacy

An [erasure request](privacy.md) reaches cases: the address's `ip:` member is removed, and the
address in a title, a rule's grouping key or a timeline line becomes `[erased]`. The case stays,
because it is the analysts' work and its other members are other people.

## Metrics

| Series | Type | Meaning |
| --- | --- | --- |
| `hackerpot_cases_open{severity}` | gauge | cases still `new` or `acknowledged`, not merged; every severity from the first scrape |
| `hackerpot_case_sla_breaches_total{severity,kind}` | counter | targets this process noticed passing; `kind` is `acknowledge` or `resolve` |
| `hackerpot_case_escalations_total{target,outcome}` | counter | breaches handed to a target; `outcome` is `sent` or `failed` |
| `hackerpot_case_escalations_suppressed_total` | counter | breaches recorded but not escalated, over `max_per_hour` |
| `hackerpot_case_rule_matches_total{rule}` | counter | incidents an assignment rule matched |
| `hackerpot_case_rule_dropped_total` | counter | incidents dropped because the rule queue was full |

Ticket sync adds its own series; see [its metrics](#sync-metrics).

## In code

```ts
import { CaseService, MemoryTriageStore, TriageService, WebhookEscalation, withCaseRules, withSuppressions } from "hackerpot";

const store = new MemoryTriageStore();
const triage = new TriageService({ store, operatorLog });
const cases = new CaseService({
  store,
  operatorLog,
  sla: { critical: { acknowledgeMs: 15 * 60_000, resolveMs: 4 * 3_600_000 } },
  escalation: [new WebhookEscalation({ url: "https://hooks.example/sla", secret })],
  rules: [{ name: "proof", detector: ["honeytoken"], severity: "critical" }],
  isLeader: () => election.isLeader(),   // optional
});
await triage.start();
await cases.start();
const engine = new HoneypotEngine({ store: withCaseRules(withSuppressions(hits, triage), cases) });
// ManagementServer({ ..., triage, cases }), startDashboard(engine, { triage, cases, controls: { triage: true } })
```

A custom `TriageStore` keeps cases by implementing `getCase`, `putCase`, `listCases` and
`removeCases`; `CaseService` refuses a store without them.

## Related

- [Incident triage](triage.md) — records, implicit cases and suppressions
- [Paging and ticketing](paging.md) — the sinks a breach can open an alert on
- [Webhooks](webhooks.md) — the signatures the escalation webhook shares
- [The operator log](operator-log.md) — where every case change is recorded
- [Multi-tenancy](multi-tenancy.md) — why bound readers are refused for now
- [Configuration](../reference/configuration.md#cases) — `[cases]`
