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
`case.sla-breach` from `system`.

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
