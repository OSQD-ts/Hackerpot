# Response playbooks

Ordered steps kept as code, started by the incidents the honeypot records and run off the request
path: look an address up, open a case, ask for an edge block, page, comment, wait, compare, tell
another system.

← [Documentation](../index.md) · [Responses](index.md)

---

Experimental, and off by default.

A response action answers one request. A playbook is what happens *after* the request: the routine
an analyst would otherwise follow by hand each time a kind of incident arrives. Playbooks live in
TOML files next to `hackerpot.toml`, so they are reviewed as diffs and tested in CI like the rest
of the configuration.

Every step calls a part of hackerpot that already exists and already has its own limits and
approval rules. No step runs a command, evaluates an expression or loads code, and no step reaches
out to the attacker. See [the threat model](../concepts/threat-model.md#out-of-scope).

## Turning it on

```toml
[playbooks]
enabled = true
files = ["/etc/hackerpot/playbooks"]   # files, or directories of .toml files
state_path = "/var/lib/hackerpot/playbook-runs.json"
webhook_hosts = ["soar.example.com"]   # the only hosts a webhook step may POST to
escalation_paging = ["pagerduty"]      # where a run goes when a step escalates
```

Every key is in [the configuration reference](../reference/configuration.md#playbooks). At startup
each step is checked against the rest of the configuration. A case step needs `[cases]`, an annotate
step `[triage]`, a block step `[blockpush]`, an enrich step with `reputation` needs
`[reputation]`, a page step an enabled sink, and a webhook step a host in `webhook_hosts`. A step
that cannot run stops the service with the file, the playbook and the step named.

## A playbook file

A file holds one or more `[[playbooks]]`. This one ships as
[examples/playbooks/proof-to-edge.toml](../../examples/playbooks/proof-to-edge.toml):

```toml
[[playbooks]]
name = "proof-to-edge"
description = "Proof from a source: case, edge block after approval, SOAR notified."

[playbooks.trigger]
proof = true
dedup_by = "source"
dedup = "6h"

[[playbooks.steps]]
id = "lookup"
kind = "enrich"
on_failure = "continue"

[[playbooks.steps]]
id = "open"
kind = "case"
title = "Proof from {ip}: {detectors}"
severity = "high"
retries = 2

[[playbooks.steps]]
id = "known-bad"
kind = "condition"
field = "steps.lookup.reputation"
equals = "malicious"
else = "continue"

[[playbooks.steps]]
id = "note"
kind = "case"
action = "comment"
text = "Third parties already list {ip} as malicious."
only_if = "known-bad"

[[playbooks.steps]]
id = "block"
kind = "block"
approval = true

[[playbooks.steps]]
id = "soar"
kind = "webhook"
url = "https://soar.example.com/hooks/hackerpot"
retries = 3
on_failure = "continue"
```

Unknown keys are refused, and so is a key that belongs to another step kind. Set `enabled = false` on
a playbook to keep it loaded and validated without running it.

### The trigger

Every criterion given must hold; lists match any of their entries. A trigger with no criterion is
refused, because it would run the playbook for every incident.

| Key | Matches |
| --- | --- |
| `policy_rule` | the [policy](policy.md) rule that chose the response (`rule` on the incident) |
| `action` | the response action that ran (`respondedWith`) |
| `detector` | any detector that fired |
| `min_score` | the source's running score is at least this |
| `proof` | a detection was proof |
| `honeytoken` | the request used a registered [honeytoken](../detection/honeytoken-registry.md) |
| `tenant`, `site`, `sensor_tag` | the [sensor](../operations/fleet.md)'s stamp |
| `dedup_by` | what runs are deduplicated on: `source` (the default), `actor` (the fingerprint, else the address), `incident`, or `playbook` (one at a time) |
| `dedup` | how long after a run starts another for the same key is skipped; default `"1h"`. `0` skips only while a run is active |

Suppressed incidents start nothing.

### Steps

Each step has an `id` (lower-case letters, digits, `_`, `-`) and a `kind`. These keys apply to every
kind:

| Key | Default | |
| --- | --- | --- |
| `approval` | `false` | wait for `[playbooks] approvers_min` named people before the step runs |
| `timeout` | `30` | seconds the step may take, 1 to 600; past it the attempt fails |
| `retries` | `0` | attempts after the first, at most 10 |
| `retry_delay` | `10` | seconds before the first retry; each later one waits twice as long |
| `on_failure` | `"stop"` | once retries are spent: `continue` with the next step, `stop` the run (`failed`), or `escalate` (stop, and page `escalation_paging`) |
| `only_if` | | run only when this earlier condition step held; otherwise `skipped` |

| Kind | What it does | Its keys |
| --- | --- | --- |
| `enrich` | the address's category, and with `reputation` (default `true`) the [reputation](../operations/reputation.md) verdict, waiting for a lookup up to the timeout. Output: `category`, `global`, `reputation`, `sources` | `reputation` |
| `case` | `action = "open"` opens a [case](../operations/cases.md) holding the incident (once per run); `"comment"` comments on it; `"update"` changes its `severity`, `status`, `owner`, `group` or `tags`. Output: `caseId` | `action`, `title`, `severity`, `owner`, `group`, `tags`, `text`, `status` |
| `block` | nominates the address through [block push](block-push.md#four-eyes-approval). The nominator is `playbook:<name>`, so the address still waits for a person's approval in block push, and the never-block ranges still apply. An address already waiting counts as done. Output: `pending` | `reason` |
| `page` | opens one alert on each named [paging sink](../operations/paging.md), keyed per run and step so a retry finds the same alert | `sinks`, `title` |
| `annotate` | a comment on the incident's [triage](../operations/triage.md) record | `text` |
| `wait` | waits, durably: a restart resumes the wait | `duration`, 1 second to 7 days |
| `condition` | compares a value and records whether it held: `hit.<field>` from the incident, or `steps.<id>.<path>` from an earlier step's output. `equals`, `not_equals`, `matches` (a [rule-pack-safe](../detection/rules-as-code.md) regex), `gte`, `lte`. When it does not hold, `else = "stop"` (the default) ends the run `stopped`; `"continue"` goes on, and steps with `only_if` on it are skipped | `field`, `equals`, `not_equals`, `matches`, `gte`, `lte`, `else` |
| `webhook` | POSTs `{"type":"playbook-step", playbook, run, step, incident, steps, caseId}` to a host in `webhook_hosts`, signed like [webhooks](../operations/webhooks.md) when `secret` is set. Redirects are not followed; any status outside 2xx fails | `url`, `secret` |

Text fields take placeholders from the incident: `{ip}`, `{incident}`, `{playbook}`, `{run}`,
`{detectors}`, `{score}`, `{path}`, `{method}`, `{rule}`, `{action}`, `{tenant}`, `{site}`. An unknown
placeholder is refused. The incident a run keeps never includes the request's headers or body, so
nothing a step sends can carry them. With `[privacy] scope` including `"sinks"`, page and webhook
steps send the address's pseudonym.

### Webhook secrets

A webhook step's `secret` takes a [secret reference](../reference/configuration.md#secret-references),
the same as a secret in the config file, so the playbook file (a reviewed, committed diff) need not
hold the key:

```toml
[[playbooks.steps]]
id = "soar"
kind = "webhook"
url = "https://soar.example.net/hooks/hackerpot"
secret = "vault:secret/hackerpot#playbook_hook"     # or env:…, file:/run/secrets/…, aws-sm:, gcp-sm:, azure-kv:
```

References are read with the config's own [providers](../operations/secrets.md) when the
playbooks load, at startup, where one that cannot be read is a configuration error naming the
playbook and step. They are read again on every SIGHUP and every `[secrets] refresh_seconds`, so a
rotated key is picked up without a restart; a read that fails then keeps the value in use and logs
`secret-refresh-failed` with the step (never the value). A reference that does not parse is refused
when the file is read. Only the reference is kept with the playbook: the resolved value is never in
a view (`GET /playbooks`, `hackerpot playbooks list --json`, which shows the reference), a dry run,
the run state or an operator-log entry, all of which say only that the step is signed.

An inline value still works, and `hackerpot playbooks validate` warns about it (a `WARN` line, or
`warnings` in `--json`) without failing. As in the config file, an inline value that starts with a
scheme such as `env:` is read as a reference; write it as `literal:env:…` to mean the text itself.

## Approval

A step with `approval = true` holds its run in `approval` until enough people approve it through
the management API with keys that hold `blocks:write`. As with [block push](block-push.md#four-eyes-approval)
and [policy changes](policy-changes.md), approvers are told apart by key name. A name several people
may share (no key, a client certificate) cannot approve, and one person cannot approve the same
step twice. A rejection ends the run `rejected`. A step nobody decides within `approval_ttl` ends
its run `expired`.

```bash
curl -s -H "Authorization: Bearer $KEY" https://hp:9500/v1/playbooks/runs?status=approval
curl -s -XPOST -H "Authorization: Bearer $KEY" -d '{"note":"checked the range"}' \
  https://hp:9500/v1/playbooks/runs/pr-0a1b2c3d4e5f/steps/block/approve
```

A block step that is approved here still waits for block push's own approval. Approving a playbook
step only lets the playbook *ask*.

## How runs are bounded

- **Off the request path.** Recording an incident copies a few of its fields into a bounded queue
  (`max_queue`). Runs start and advance on a timer (`tick_ms`), at most `max_concurrent` at once,
  each step under its timeout.
- **Deduplicated.** One run per playbook and dedup key while one is active and for `dedup` after it
  started.
- **Rate-limited.** At most `max_runs_per_minute` runs start across every playbook, and at most
  `max_active` are unfinished. Past either, the incident starts nothing and
  `hackerpot_playbook_triggers_dropped_total` counts why.
- **Durable.** Runs are saved after every change to `state_path` (mode 0600), or, with `[cluster]`,
  to `[store.redis]`. After a restart, queued, waiting and approval-gated runs carry on. A step that
  was *running* when the process stopped may or may not have taken effect, so its run ends
  `interrupted`; set `resume_in_flight = true` to try the step again instead, for playbooks whose
  steps are safe to repeat.
- **One leader.** With [`[cluster]`](../operations/high-availability.md) on, only the lease holder
  starts and advances runs. Every replica's incidents reach it through a queue in Redis. A decision
  taken on another replica is forwarded there and answered `202`; reads on another replica show the
  runs as the leader last saved them.

## Dry runs and CI

```bash
hackerpot playbooks list                     # what [playbooks] files loads
hackerpot playbooks validate                 # parse and check every step against this config; exit 1 if not
                                             # (warns, without failing, about inline webhook secrets)
hackerpot playbooks validate new.toml        # the same for files not yet configured
hackerpot playbooks test new.toml --hit '{"ip":"203.0.113.7","detectors":["aws-credentials"],"proof":true}' \
  --assume lookup.reputation=malicious
```

`test` reads no configuration and has no side effects: nothing is looked up, opened, nominated,
paged or sent, and no state is read or written. It prints whether each playbook in the file would
start, its dedup key, and what each step would do. `--hit` takes a recorded incident as
`/incidents` answers it, or the few fields that matter (`ip`, `detectors`, `proof`, `totalScore`,
`rule`, `action`, `tenant`, `site`), inline or as `@file`. `--assume <step>.<field>=<value>`
stands in for what an earlier step would answer, so a condition can be tried both ways. `--json`
prints the report as JSON.

## Watching runs

Every run and step is in the [operator log](../operations/operator-log.md): `playbook.run` when a run
starts and finishes, `playbook.step` for each step (inputs and outputs redacted: secret-named fields
hidden, URLs without their query, text clipped), and `playbook.approve`, `playbook.reject` and
`playbook.cancel` under the key that decided.

| Route | Scope | |
| --- | --- | --- |
| `GET /playbooks` | `incidents:read` | the loaded playbooks (never a webhook's secret or query), run counts, pending approvals, and whether this replica leads |
| `GET /playbooks/runs?playbook=&status=&limit=` | `incidents:read` | runs, newest first; `status=active` for every unfinished one |
| `GET /playbooks/runs/:id` | `incidents:read` | one run, step by step, with each step's attempts, error and redacted output |
| `POST /playbooks/runs/:id/steps/:step/approve`, `…/reject` | `blocks:write` | decide the step a run is waiting on; body `{ "note": "…" }` |
| `POST /playbooks/runs/:id/cancel` | `blocks:write` | stop an unfinished run; a step in flight finishes and its result is discarded |

The routes apply to the whole process. A tenant-bound key is refused, because a run can act on the
shared edge and page the shared on-call. The typed client has them as `client.playbooks.*` (see
[the client](../integration/client.md)). The dashboard has no playbook screen yet, so use the API or
the client.

Metrics are under `hackerpot_playbook_*` (see [metrics](../operations/metrics.md)), and the
[`HackerpotPlaybookFailing`](../operations/alerts.md#hackerpotplaybookfailing) alert fires when one
playbook's runs fail three or more times in an hour.

## Related

- [Block push](block-push.md) — what a block step nominates through
- [Case management](../operations/cases.md) · [Paging and ticketing](../operations/paging.md)
- [Design decisions](../design/decisions.md#playbooks-are-unsigned-data-with-a-fixed-set-of-steps-run-by-the-leader)
