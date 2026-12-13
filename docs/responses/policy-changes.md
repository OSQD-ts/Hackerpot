# Controlled policy changes

Every policy as a version, four-eyes approval, rollback, and a shadow run before switching.

← [Documentation](../index.md) · [Responses](index.md)

---

Without this, an admin with `edit_policy` applies a rule list from the dashboard and it is live on
the next request, remembered only as a notice. That is the right default for a lab. In front of a
real application somebody eventually asks what the rules were at 3am, who replaced them, whether
anybody looked first, and how to put yesterday's back. This page is the answer to each.

```toml
[policy.change]
require_approval = true      # an apply becomes a proposal another person approves
approvers_min = 1
proposal_ttl = "24h"
shadow = "2h"                # run each proposal beside the live policy first

[policy.history]
store = "redis"              # shared by every replica; "file" or "memory" (the default)
```

## Versions

Every applied policy becomes a **version**, whichever way it arrived:

| Source | Recorded when |
| --- | --- |
| `file` | the service starts, and every SIGHUP that changes `[policy]` |
| `dashboard` | an Apply (or an approved proposal) from the Policy screen |
| `api` | `POST /policy/proposals`, `POST /policy/rollback/:id` on the management API |

A version carries an `id` (a sequence number), the time, the **author** (a dashboard identity, a
management key's name, `startup` or `SIGHUP`), the source, a short **reason**, the rules themselves
and a **hash** of them. Two versions with the same hash decide every request alike. An apply that
would change nothing is not recorded again.

A version is the policy as the configuration file describes it: the two ladder thresholds, an
optional preset and the rule list, with patterns as text. A rule list posted from the dashboard
or the API without thresholds falls through to the shipped ladder (block at 40, tarpit at 15), as
the dashboard's drafts always have; post `blockThreshold`, `tarpitThreshold` or `preset` to say
otherwise. The diff will show it when a runtime version drops a preset the file had.

The history is bounded (`max_versions`, default 200) and kept in one of three places:

| `store` | Survives a restart | Shared by replicas |
| --- | --- | --- |
| `memory` | no | no |
| `file` | yes, JSON lines at `path` (one process per file) | no |
| `redis` | yes, on the `[store.redis]` connection | yes |

With `redis`, every replica and every dashboard reads one history, a proposal approved on one
replica is decided once (the first decision wins, through `HSETNX`), and each replica checks every
15 seconds for a newer version recorded elsewhere and puts it live.

## The file and a runtime change

A policy applied from the dashboard or the API stays live **until the next SIGHUP that changes
`[policy]`** in the configuration file. That reload:

- puts the file's policy live, as it always has;
- is recorded as a version of its own, with source `file` and author `SIGHUP`;
- raises a notice (and a `warning` log line) naming the runtime version it replaced.

A SIGHUP that changes anything else (the allowlist, a detector, logging) leaves a runtime version
alone. Before this, any reload that applied anything put the file's policy back.

At startup, the file's policy runs and is recorded when it differs from the last `file` version in
the history. When the file is unchanged since then and a newer runtime version exists (a
persisted `file` or `redis` history), that runtime version is put back live and the startup
notices say so: a restart, or one replica of several restarting, does not quietly undo a reviewed
change. To make a runtime change permanent, write it into the file: `hackerpot policy show <id>`
prints a version as the `[policy]` section that describes it.

## Diff and rollback

The diff between two versions is rule by rule, matched by id: rules **added**, **removed** and
**changed** (field by field, in the file's key names), the thresholds and preset, and the **order**
of the rules both share, because rules are first-match-wins and moving one changes behaviour.

```
~ block_threshold: 40 -> 30
- rule "old-tarpit": respond_with = "tarpit", detector = ["path-bruteforce"]
+ rule "block-proven": respond_with = "block", certain = true
~ rule "admin-bruteforce":
    respond_with: "tarpit" -> "rate-limit"
~ order: admin-bruteforce, block-proven -> block-proven, admin-bruteforce
```

A **rollback** to a version is a new version with that version's rules and `rollbackOf` naming
it. Nothing in the history is ever rewritten. With approval on, a rollback is a proposal like any
other change, so it cannot be used to skip review.

## Four-eyes approval

With `require_approval = true`, an apply from the dashboard or the API becomes a **proposal**. It
goes live, as a version authored by the proposer and listing who approved it, once
`approvers_min` people other than the proposer approve it. It can be **rejected** by anybody who
may change the policy (the proposer rejecting their own is a withdrawal), and it **expires**
after `proposal_ttl`. At most 20 proposals wait at once.

Approval compares names, so the names have to mean one person each:

| Identity | Can propose and approve |
| --- | --- |
| Dashboard single sign-on (`auth = "oidc"`) or forward auth | yes |
| Dashboard `authorize` hook answering a name | yes |
| A named `[[management.keys]]` entry with `policy:write` | yes, as that key's name |
| Dashboard Basic auth (one username and password) | no: everybody is one name |
| Dashboard token, or no authentication | no |
| Management `client_cert_auth_only` | no: every certificate is `client-certificate` |

The proposer can never approve their own change, whatever the case or spacing of the name, and
the same person cannot approve twice. Names are compared across surfaces: `alice` signed in to
the dashboard and a management key named `alice` are one person. When the deployment cannot
produce two distinct identities that may write the policy, the startup notices say so, by name.

A proposal records the version that was live when it was made (`base`), and its diff is against
that version. Approving a proposal after the live version has moved on is allowed, and recorded
with a notice naming both versions.

## Shadow comparison before switching

With `shadow` set, each proposal runs beside the live policy while it waits, for that long (at
most a week, and never past its expiry). Every recorded hit the live policy decided is decided
again by the proposal, and the proposal's answer is recorded and never served. The report on the
proposal shows:

- hits compared, answered the same and answered differently, by response (`tarpit -> block: 14`);
- up to 20 example incidents the proposal would have answered differently;
- how often it asked to **block a request no detection proved**. In front of an application the
  proof guard would refuse those and serve the fallback; the standalone server would block.

It costs the request path almost nothing: the comparison listens to recorded hits, samples them
(`shadow_sample_rate`), queues at most 1024 and drops (and counts) the rest, and does the work on a
later turn of the event loop. One proposal shadows at a time; the next waiting proposal starts when
it ends. Like the dashboard's preview, a rule reading the live activity window would see an empty
one, but rules written as configuration cannot match on it, so for every policy the file, the
dashboard and the API can express, the comparison is exact. With a shared history the report
belongs to the replica where the proposal shadowed.

## Where to do it

- **Dashboard**: the Policy screen's Apply (with a reason), the History panel (diff with live,
  roll back with a second click), and the Proposals panel (approve, reject, the shadow report).
  See [the dashboard](../operations/dashboard.md#controlled-policy-changes).
- **Management API**: `/policy/versions`, `/policy/diff`, `/policy/proposals`,
  `/policy/rollback/:id`. See [the management API](../operations/management-api.md#policy-changes).
- **Command line**: `hackerpot policy diff a.toml b.toml` for a GitOps review, and
  `hackerpot policy history | show | rollback` against a running service. See
  [the CLI](../testing/cli.md#policy).

Every step is in the [operator log](../operations/operator-log.md): `policy.apply`,
`policy.propose`, `policy.approve` (and refused approvals), `policy.reject`, `policy.expire`,
`policy.rollback`, `policy.reload` and `policy.follow`.

## From code

```ts
import { HoneypotEngine, MemoryPolicyHistory, PolicyChanges, policyFromSpec, startDashboard } from "@osqd/hackerpot";

const engine = new HoneypotEngine();
const changes = new PolicyChanges({
  history: new MemoryPolicyHistory(),
  apply: (policy, by) => engine.reconfigure({ policy }, { by }),
  build: policyFromSpec,
  hits: engine,                // for the shadow comparison
  requireApproval: true,
  shadowMs: 3_600_000,
});
await changes.start({ blockThreshold: 40, tarpitThreshold: 15, rules: [] });
await startDashboard(engine, { auth: { oidc: { /* … */ } }, controls: { editPolicy: true }, policyChanges: changes });
```

## Related

- [Writing a policy](policy.md) — what a version contains
- [Runtime changes](../operations/runtime-changes.md) — SIGHUP and `reconfigure`
- [Shadow mode](../detection/shadow-mode.md) — the same idea for detectors
- [The operator log](../operations/operator-log.md) — the tamper-evident record of each step
- [Configuration reference](../reference/configuration.md#policychange)
