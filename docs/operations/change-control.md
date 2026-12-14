# Change control

A second person approves changes to the risky parts of the configuration; admin access for a while,
approved and attributed; and what a running node would make of the file.

← [Documentation](../index.md) · [Operations](index.md)

---

A reload applies whatever the file says to every part that can take it live, and a restart applies
the rest. That is right for detectors and responses, which change often and harmlessly. It is wrong
for the parts where one person's edit can open the management API to a new key, switch
pseudonymisation off, or point block push at another list: the [operator log](operator-log.md)
records that it happened, not that anybody else agreed. Three experimental features close that gap:

- **`[change_control]`** holds a change to a protected area until a second admin approves it.
- **`[access]`** lets an identity with a narrow scope hold a wider one for a while, approved by
  somebody else, with every use recorded.
- **`hackerpot config diff --live`** compares a running node's effective configuration with the
  file, and says what a reload would apply, what needs a restart and what change control holds.

## Holding a change

```toml
[change_control]
enabled = true
state_path = "/var/lib/hackerpot/change-control.json"
areas = ["auth", "blockpush", "privacy", "rules", "cluster", "stores", "oplog"]
approvers_min = 1
pending_ttl = "7d"
alert_after = "24h"
break_glass = false
```

The first start with it on adopts the file as approved for every listed area (`change.baseline` in
the operator log). From then on, when a `SIGHUP` or a start reads a file that changes a protected
area:

1. The area keeps its **last approved values**. The approved tables are put back where the file
   changed them before the schema reads the file, so nothing in the service can apply a held value
   by accident.
2. The change is **held as a pending change**: its id, the areas, a diff with every credential
   redacted, the SHA-256 of the file, when it was proposed and when it expires.
   `change.propose` is written to the operator log.
3. **The rest of the file applies** exactly as a reload or a start would apply it.

```json
{"ts":"…","kind":"change-held","held":["auth"],"change":"ch_5e0c2a91b7d4","status":"pending","note":"the file changes these protected areas; they keep their approved values until a second person approves"}
```

There is at most one pending change. A file that changes again before it is decided supersedes it
(a new change), and a file put back to the approved values withdraws it. A file whose values were
rejected is still held, but not proposed again: put it back, or make a different change.

### Deciding

```bash
hackerpot changes list
hackerpot changes show ch_5e0c2a91b7d4
hackerpot changes claim ch_5e0c2a91b7d4 --note "reports job needs a stats key"   # the author, optional
hackerpot changes approve ch_5e0c2a91b7d4 --note "checked with the reports team" # somebody else
hackerpot changes reject ch_5e0c2a91b7d4 --note "use a key_sha256"
```

Each command uses a management key of the caller's own (`--api-key` or `MANAGEMENT_API_KEY`), with
`admin`; the same is `POST /changes/:id/claim|approve|reject` on the
[management API](management-api.md#change-control-and-elevation) and `client.changes.*` in the
[typed client](../integration/client.md).

- **The file does not say who edited it.** A change starts with the file's hash only. Its author may
  **claim** it with a note; from then on that name cannot approve it.
- **An unclaimed change needs one approval more** than `approvers_min`, since nobody can show the
  approver is not its author. A claimed one needs `approvers_min` from names other than the
  proposer.
- **The approver must be one person**: a key's name or a bearer token's subject. A client certificate
  admitted on its own is one shared name and cannot approve.
- **Approving needs `admin` held by the key itself**, not through a [grant](#time-limited-access).
- Once approved, the change's values become the approved ones and the service **reads its file
  again**, as a reload by the approver: what a reload can take applies at once (management keys,
  dashboard credentials, rule packs), and the rest is named as needing a restart, as for any reload
  ([what reloads](runtime-changes.md#what-reloads-and-what-does-not)).
- A change not decided within `pending_ttl` **expires** (`change.expire`). The area keeps its approved
  values, and the next reload proposes the file's values again.

### Break-glass

With `break_glass = true`, a proposer may approve their own claimed change with `--break-glass` and
a note. It is recorded as `change.approve` with `breakGlass: true` and a warning in the service log.
Leave it off where there is always a second admin on call.

The other way out needs the host: stop the service, move the state file aside, start it. A start with
no state file adopts the file as approved and writes `change.baseline`. Change control separates the
people who can edit the file and send `SIGHUP` from the people who approve; it does not stand
between root and the host.

## Protected areas

| Area | What it covers |
| --- | --- |
| `auth` | `[management]` `api_keys`, `[[management.keys]]`, `[management.jwt]`, `client_auth`, `client_cert_auth_only`, `tls_ca`; `[dashboard]` `auth`, `username`, `password`, `token`, `role`, `[dashboard.roles]`, `[dashboard.oidc]`, `[dashboard.saml]`, `[dashboard.scim]`, `[dashboard.forward_auth]` |
| `blockpush` | `[blockpush]` and every connector |
| `privacy` | `[privacy]`, `[tenants.<id>]`, every store's `retention`, `[triage] retention` |
| `rules` | `[rules]`: the packs and the keys they are verified with |
| `cluster` | `[cluster]` |
| `stores` | `[store.*]` |
| `oplog` | `[oplog]`, which records every change |
| `change_control` | `[change_control]` and `[access]` themselves: always protected |

Turning change control off is a change to a protected area too. A file that drops `[change_control]`
or sets `enabled = false`, while the state file says it was approved on, starts with it still on and
the switch-off pending. (The state file is found at the file's `state_path`, or at the default,
`data/change-control.json`.)

Environment variables still override protected keys, and a secret behind an unchanged
[reference](secrets.md) rotates without approval: what is approved is the file as written.

## A restart with a change pending

The state file keeps the approved values of every protected area, the pending change and the last
hundred decisions. A restart with an unapproved change **starts with the last approved values** for
that area, and says so in a warning on the first lines of the log, in the startup line and in the
`service.start` entry (`held`):

```json
{"ts":"…","kind":"warning","what":"change_control","held":["auth"],"change":"ch_5e0c2a91b7d4","detail":"STARTED WITH THE LAST APPROVED VALUES for auth, not the file's: change ch_5e0c2a91b7d4 waits for a second person (hackerpot changes approve ch_5e0c2a91b7d4)"}
```

It never applies what nobody approved, and it never refuses to start because a change is pending:
a sensor that a crash, a drain or an upgrade restarts stays up. Why this and not either alternative
is in [the design decisions](../design/decisions.md#a-held-change-keeps-the-approved-values-across-a-restart).
A state file that exists but cannot be read refuses the start, naming the file and the way out.

The state file is written whole and renamed into place, mode 0600. It holds the protected tables as
the config file writes them, credentials included where the file has them in clear: keep it where
the config file is kept, and back it up with it.

## Time-limited access

```toml
[access]
enabled = true
state_path = "/var/lib/hackerpot/access-grants.json"
max_duration = "4h"
request_ttl = "1h"
```

An identity with a narrow scope asks for a wider one, for a stated time and reason; somebody else who
holds `admin` approves; the grant lapses on its own.

```bash
# the on-call analyst, whose key has incidents:read
hackerpot access request --scope admin --for 30m --reason "incident 4711: suppress the scanner"
# an admin
hackerpot access list
hackerpot access approve g_3b1f09c2e7aa --note "ok for 4711"
hackerpot access revoke g_3b1f09c2e7aa      # early, if the work is done
```

- **Grants are by identity name**: a `[[management.keys]]` name, or `jwt:<subject>` for a
  [bearer token](management-api.md#bearer-tokens-from-your-identity-provider). No secret changes
  hands, and a token's subject is elevated like a key.
- **Asking needs only a key** (`POST /access/grants`); a key without `admin` sees only its own
  requests. Approving, rejecting and revoking need `admin`. The requester cannot approve their own,
  and **a request admitted through a grant cannot approve anything**, a grant or a change.
- **A grant is checked only when the identity's own scopes fall short**, and every request it lets
  through is an `access.use` entry in the operator log with the route, the grant's id and who
  approved it.
- **It stops at its instant**: the expiry is checked on every request, and a sweep writes
  `access.expire`. An unanswered request lapses after `request_ttl`.
- **Grants are stored** in `state_path`, so a grant made before a restart is still honoured, still
  revocable and still expires. Each process keeps its own: behind a load balancer, a grant made on
  one replica is not seen by the others.
- A tenant-bound identity cannot ask: every route here is process-wide.

`hackerpot_access_grants_active` and `hackerpot_access_requests_pending` are on
[`/metrics`](metrics.md).

## Live configuration diff

```bash
hackerpot config diff --live                           # this config's own management listener
hackerpot config diff --live --target https://sensor-eu-1:9500 --api-key "$ADMIN_KEY"
hackerpot config diff --live --fleet                   # every [[dashboard.sources]] sensor
```

It reads `GET /config/effective` (admin) from the running node: the configuration as
`hackerpot config` prints it, every credential redacted by the same code. It compares that with the
local file as the next reload reads it (without this shell's environment) and prints one line per
changed value, grouped and marked:

```
applied by the next reload (SIGHUP):
  ~ policy.blockThreshold: 40 -> 30
needs a restart:
  ! server.port: 4004 -> 8080
held by change control until a second person approves:
  # management.keys[2]: + {"name":"reports","scopes":["stats:read"],"key":"«redacted»"} [auth]
```

It exits 0 when the node runs what the file says and 1 when anything differs or a target cannot be
read. `--json` prints every result. `--fleet` uses each source's own key unless `--api-key` is given;
a source key holding only `incidents:read` is refused, so give one with `admin`.

Credentials are redacted on both sides, so a rotated secret behind the same key does not show as a
difference; a changed [secret reference](secrets.md) does. Values the running node takes from its
environment show as differences from the file.

## Monitoring

| Series | |
| --- | --- |
| `hackerpot_change_pending` | changes waiting for approval |
| `hackerpot_change_pending_oldest_seconds` | how long the oldest has waited |
| `hackerpot_change_pending_overdue` | pending changes older than `alert_after`: the [`HackerpotChangePendingTooLong`](alerts.md#hackerpotchangependingtoolong) alert |
| `hackerpot_change_held_areas` | protected areas running their approved values because the file says otherwise |

The operator log records `change.baseline`, `change.propose`, `change.approve`, `change.reject`,
`change.expire`, `access.request`, `access.grant`, `access.reject`, `access.revoke`,
`access.expire` and `access.use`; see [the operator log](operator-log.md#what-is-recorded).

## Related

- [Runtime changes](runtime-changes.md) — what a reload applies, and what needs a restart
- [The management API](management-api.md#change-control-and-elevation) — the routes and their scopes
- [Controlled policy changes](../responses/policy-changes.md) — four-eyes approval for the policy itself
- [Configuration](../reference/configuration.md#change_control) — every key
