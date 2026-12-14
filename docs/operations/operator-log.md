# The operator log

A hash-chained record of who changed what: reloads, policy edits, refused keys, start and stop.

← [Documentation](../index.md) · [Operations](index.md)

---

Everything else in this section is about what attackers did. The operator log records the other
side: what the people and processes running the honeypot did to it. It answers the question asked
after something went wrong — "who changed the policy on Tuesday, and to what?" — so it has to
survive the person who changed it wanting it to say something else.

It is not [the traffic audit](audit.md), which watches the shape of attack traffic.

```toml
[oplog]
path = "/var/lib/hackerpot/oplog.jsonl"   # setting a path turns it on
max_bytes = 16777216                      # rotate at 16 MB; 0 never rotates
keep = 10                                 # rotated files kept; 0 keeps every one
syslog = true                             # also send each entry to [syslog]
```

## What is recorded

| Action | Actor | When |
| --- | --- | --- |
| `service.start` | `system` | the service is listening |
| `service.stop` | `signal` | `SIGTERM` or `SIGINT`; the target is the signal |
| `config.reload` | `signal`, or the approver of a change | every `SIGHUP`, and the re-read after an approved [change](change-control.md) (`detail.change`): `outcome` `ok`, or `failed` for a file that did not validate. `detail` has `applied`, `requiresRestart`, `held` (protected areas kept at their approved values), and what changed: `policy` before and after, `allowlist` entries added and removed, `detectors` enabled and disabled, management `keys` added, removed and `rotated` (a key whose name stayed and whose secret changed; names only) |
| `secrets.rotate` | `secrets-refresh` | `[secrets] refresh_seconds` found rotated secret values: `detail.rotated` names the keys (never the values), with `applied` and `requiresRestart` as for a reload. See [secrets and key rotation](secrets.md#periodic-refresh) |
| `keys.expired` | `system` or `signal` | a management key is past its `expires`, at startup and on a reload that touched keys |
| `policy.apply` | the dashboard viewer or key name; with approval, the last approver | a policy applied with the dashboard's `edit_policy` control or the management API; `detail` has the version, its hash, the reason, who proposed and approved it, and `after` the rules. `outcome` `failed` when an approved proposal could not be applied |
| `policy.rollback` | as `policy.apply` | a rollback, recorded as a new version; `detail.rollbackOf` names the version it went back to |
| `policy.propose`, `policy.approve`, `policy.reject` | the viewer or key name | a [policy change](../responses/policy-changes.md#four-eyes-approval) proposed, approved or rejected (or withdrawn by its proposer). An approval refused (own change, identity that cannot be told apart) is `policy.approve` with `outcome` `refused` and the reason |
| `policy.expire` | `system` | a proposal past `[policy.change] proposal_ttl` with too few approvals |
| `policy.reload` | `signal` | a `SIGHUP` that changed `[policy]`, recorded as a version; `detail.replaced` names a runtime version it overwrote |
| `blockpush.propose`, `blockpush.approve`, `blockpush.reject`, `blockpush.expire` | `system`, or the key's name | a [block push](../responses/block-push.md#four-eyes-approval) candidate queued, decided or expired; a refused approval is `blockpush.approve` with `outcome` `refused` |
| `blockpush.push`, `blockpush.remove`, `blockpush.unblock` | the last approver, `system`, or the key's name | a batch sent to a connector (`target`), with the count, the first addresses, a removal's reason and `dryRun`; `outcome` `failed` with the error. `unblock` is an address taken off by hand |
| `playbook.run` | `system` | a [playbook](../responses/playbooks.md) run started (`detail.phase` `started`, with the incident, address and detectors) or finished (`finished`, with its status, the reason and each step's state); `outcome` `failed` for a run that failed, escalated, expired or was interrupted. `target` is the playbook |
| `playbook.step` | `system` | one step settled, waiting for approval, skipped or failed, with its input and output redacted: secret-named fields `[redacted]`, URLs without their query, text clipped to 200 characters; `outcome` `failed` with the error and attempts |
| `playbook.approve`, `playbook.reject`, `playbook.cancel` | the key's name | a gated step approved or rejected, or a run cancelled; a refused approval (the same person twice, a name several people share, a step not waiting) is `playbook.approve` with `outcome` `refused` |
| `change.baseline` | `system` or `signal` | experimental: [change control](change-control.md) adopted the file's values as approved for `detail.areas`: the first start with it on, an area newly listed, or a missing state file (break-glass) |
| `change.propose` | `signal`, `system`, or the key's name | experimental: a reload or a start found the file changing a [protected area](change-control.md#protected-areas) and held it; `target` is the change id, `detail` has `areas`, `fileHash` and the changed paths (never a value). A claim is a second `change.propose` by the claimer, with `claimed: true` and the note |
| `change.approve` | the approver's key name, or `jwt:<subject>` | experimental: an approval; once enough are in, `detail.approvedBy` lists them, the areas take the change's values and a `config.reload` by the same actor follows. `breakGlass: true` for a proposer approving their own change under `break_glass` |
| `change.reject` | the key's name, or `system` | experimental: a change rejected, or ended by the file (`status` `superseded` when the file changed again, `withdrawn` when it was put back) |
| `change.expire` | `system` | experimental: a change past `[change_control] pending_ttl` without enough approvals; the areas keep their approved values |
| `access.request`, `access.grant`, `access.reject`, `access.revoke`, `access.expire` | the requester, the approver, or `system` | experimental: [time-limited access](change-control.md#time-limited-access): a request for a scope, its approval (with `expiresAt`), a refusal, an early end, and the lapse of a grant or an unanswered request (`detail.stage`) |
| `access.use` | the identity the grant is for | experimental: one request admitted through a grant rather than the identity's own scopes; `target` is the route, `detail` has `grant`, `scope`, `method` and `approvedBy` |
| `kit.install` | the key's name, or `signal` / `system` for a change made with `hackerpot kits` and picked up by a `SIGHUP` or at startup | a [deception kit](../detection/deception-kits.md) version added to the store (`target` is `name@version`); `detail` has the signing key id, or `installedBy` and `via: "store"` for a command-line install. A refused install through code is `outcome` `refused` with the error |
| `kit.activate`, `kit.rollback`, `kit.deactivate` | as `kit.install` | the active version of a kit changed; `detail.from` is the version before it and `detail.active` the `name@version` list now served. A refused change is `outcome` `refused`; one recorded in the store but not served (it failed to load) is `failed` with the error |
| `kit.load` | `system`, `signal` or the key's name | always `outcome` `failed`: a kit in the store's active set was refused on load (verification, validation, or a honeytoken another active kit plants). `detail.kept` names the version still served, when there is one |
| `cases.sync` | `jira:<name>` or `servicenow:<user>`, the person who changed the ticket | experimental: a change read from a linked Jira issue or ServiceNow incident and applied to a case by [ticket sync](cases.md#ticket-sync); `target` is the case, `detail` the ticket, its update time, the fields `applied`, the `conflicts` and the comment count |
| `cases.sync-conflict` | `system` | a ticket change that lost to a newer change made here (last writer wins); `detail.kept` names the fields pushed back |
| `case.ticket-link`, `case.ticket-unlink` | the key's name, or `system` for an issue opened by `open_at` | a ticket opened for a case, linked to it, or unlinked; `detail` has the system and the ticket key |
| `hold.set`, `hold.lift` | the key's name, or the CLI's `--by` | a [legal hold](legal-holds.md) set or lifted: `target` is the hold id, `detail` has the reason and counts of what it names (addresses, incidents, case members; never the addresses), `expiresAt`, and `source: "file"` when the change was read from the holds file another process wrote |
| `retention.sweep` with target `archive` | `system` | the [archive tier](archive.md#expiry) deleted objects past `expire_after`: `detail.removedObjects` and `cutoff` |
| `policy.follow` | `system` | this replica adopted a newer version another replica applied through the shared Redis history |
| `auth.refused` | `anonymous`, or the key's name if it expired | a management call with no key, a wrong key or an expired one, or a [bearer token](management-api.md#bearer-tokens-from-your-identity-provider) that did not verify (`reason` `jwt`, `jwt-expired`, `jwt-unavailable`, with `why`); `detail` has the peer address and the reason. Never the presented secret |
| `auth.forbidden` | the key's name, or `jwt:<subject>` | a valid key or token used outside its scopes; `detail.needs` names the scope. A token mapping to no scope or tenant is `anonymous` with `reason: "jwt"` |
| `auth.throttled` | the key's name, or `jwt:<subject>` | a spent [request budget](management-api.md#request-budgets); `detail` has `limit` (`identity` or `tenant`) and `retryAfter`. Bounded like `auth.refused` |
| `auth.refused-summary` | `anonymous` | the refusals held back in the last minute; see below |
| `dashboard.login`, `dashboard.logout` | the viewer's name | a [single sign-on](single-sign-on.md) or forward-auth sign-in or sign-out; `detail` has the peer, the role and how they got in |
| `dashboard.login-failed`, `dashboard.denied` | `anonymous`, or the viewer | a refused sign-in, or a control the viewer's role does not allow (`target` names it); bounded like `auth.refused` |
| `scim.user.create`, `scim.user.update`, `scim.user.delete`, `scim.group.create`, `scim.group.update`, `scim.group.delete` | `scim` | experimental: a [SCIM provisioning](scim.md) change; `target` is the userName or group name, `detail` the id, `deactivated`/`reactivated`/`renamedFrom` when they apply, and `sessionsEnded` when the change ended any |
| `privacy.export`, `privacy.erase` | the admitted key's name, with `?by=` in brackets | an [access or erasure request](privacy.md#access-and-erasure-requests) through the management API; `target` is the token when pseudonymising, never the address; `outcome` `failed` when a store could not erase. The offline `hackerpot privacy` command does not write here: two processes appending to one chain would break it |
| `compliance.evidence` | the admitted key's name | experimental: an [evidence bundle](compliance.md#the-evidence-bundle) served by `GET /compliance/evidence`; `target` is the framework, `detail` has `from`, `to`, the bundle's `sha256` and the pass and fail counts. The offline `hackerpot report evidence` does not write here |
| `backup.drill` | `system`, or `cli` for `hackerpot backup drill --record` | experimental: a [restore drill](backup.md#automated-restore-drills); `target` is the bundle's file name, `outcome` `ok` or `failed`; `detail` has when the bundle was `created`, `backupAgeSeconds`, `restoreSeconds`, `readySeconds`, `rto` and `rpo` (target and whether met), `records` per part and every `failed` check with its reason |
| `retention.sweep` | `system` | a store's [retention](privacy.md#retention) sweep removed records; `target` is the store, `detail` has `removedHits`, `removedScores` and the `cutoff`. Only sweeps that removed something are recorded. [`hackerpot report compliance`](compliance.md) reads these as retention evidence |

Each line is one JSON object:

```json
{"seq":42,"ts":"2026-12-13T09:14:02.511Z","actor":"signal","action":"config.reload","target":"/etc/hackerpot/hackerpot.toml","detail":{"applied":["management.keys"],"requiresRestart":[],"keys":{"added":["soc-reporting"],"removed":["old-scraper"]}},"outcome":"ok","prev":"5c1e…","hash":"a07d…"}
```

| Field | |
| --- | --- |
| `seq` | position in the chain, from 1, continuing across restarts and rotations |
| `ts` | ISO 8601 |
| `actor` | a management key's name, a dashboard viewer, `signal`, `system`, `anonymous` |
| `action` | dotted verb |
| `target` | what it acted on: a config path, a route, `dashboard` |
| `detail` | a summary, at most 4 KB serialised; past that it becomes `{ truncated, excerpt }` |
| `outcome` | `ok`, `refused` or `failed` |
| `prev` | the `hash` of the entry before; 64 zeros for the first entry ever written |
| `hash` | SHA-256 over every other field of this entry, `prev` included, with keys sorted |

Actor, action and target are capped at 200 characters each: some of them quote a client.

## Tamper evidence

Each entry carries the hash of the one before it, so editing, inserting, deleting or reordering a
line breaks the chain from that point on, even if whoever did it recomputed the edited entry's own
hash: the entry after it still points at the original.

```bash
hackerpot oplog verify /var/lib/hackerpot/oplog.jsonl
# intact: 412 entries in 1 file(s), from the first entry ever written
# head a07d…

hackerpot oplog verify -c hackerpot.toml        # the [oplog] path and its rotated files
hackerpot oplog verify oplog.jsonl.2026* oplog.jsonl --json
```

It exits `0` for an intact chain and `1` for a broken one, naming the file, the line and what is
wrong (`content does not match its hash: the entry was edited`, `does not link to the entry before
it`, `sequence jumps`). Files are read in the order given, oldest first.

What a chain cannot show on its own is that its **newest** entries were cut off: a truncated file
is still a valid chain, only a shorter one. Compare the `head` against a copy kept somewhere else.
That is what `syslog = true` and [`ship`](#shipping-to-a-siem) are for: every entry, hash and link
included, reaches the collector as it is written, and a log whose head is behind the collector's
has lost entries. Nor can a chain show that somebody with write access rewrote it from some point
on, recomputing every hash after: [anchoring](#anchoring-with-a-time-stamping-authority) closes
both gaps with a signature this host cannot make.

## Anchoring with a time-stamping authority

Experimental. Periodically, the chain's head hash is sent to an RFC 3161 time-stamping authority,
which signs "this value existed at this time" with a key the operator of this host does not hold.
The returned TimeStampToken is verified and stored beside the log, in `<path>.anchors` (one JSON
line per anchor: `seq`, `head`, `genTime`, `tsa`, and the token as base64 DER).

```toml
[oplog]
path = "/var/lib/hackerpot/oplog.jsonl"

[oplog.anchor]
tsa_url = "http://timestamp.example.com/tsa"   # your authority; http is fine, the token authenticates itself
ca_file = "/etc/hackerpot/tsa-ca.pem"          # the CA its certificate chains to (required)
interval = "1h"                                # 0: only on demand
```

```bash
hackerpot oplog anchor -c hackerpot.toml       # anchor the current head now
# anchored seq 412 (a07d…) at 2026-12-13T10:00:01.000Z, signed by CN=Example TSA
hackerpot oplog verify -c hackerpot.toml
# intact: 415 entries in 1 file(s), from the first entry ever written
# head 9c41…
# anchors: 37 verified, latest at seq 412 (2026-12-13T10:00:01.000Z)
```

**What it finds.** `verify` checks every anchor's token and then the chain against it:

- **A rewritten chain.** The entry at an anchored `seq` no longer carries the anchored hash:
  `the chain was rewritten`.
- **A cut-off tail.** The chain ends before the newest anchored `seq`: `entries were cut off the end`.
  Entries written after the newest anchor are still only as safe as the chain and the copies
  [shipped](#shipping-to-a-siem) elsewhere; a shorter interval narrows that window.
- **An edited anchors file**: a line that is not an anchor, or a token that does not verify.

Any of these exits `1`. An anchor for an entry in a rotated file no longer given has its token
checked and is reported as such. With named files and no `--tsa-ca` (or `ca_file` in a config), the
anchors are noted as unchecked rather than silently passed. `--anchors <file>` reads another
anchors file.

**What is checked in a token**, with a minimal DER reader and `node:crypto`, refusing anything that
does not parse: the TSTInfo's imprint is SHA-256 over exactly the anchored head; the signed
attributes name TSTInfo as the content and carry its digest; the ESS signing-certificate attribute
names the signer certificate, which carries the time-stamping extended key usage and chains to
`ca_file`, every certificate valid at the token's time; the signature (RSA PKCS #1 v1.5 or ECDSA,
SHA-256/384/512; SHA-1 refused) verifies; and, when this process asked, the nonce is its own.

**What leaves the host:** the 32-byte head hash and a random nonce, nothing the log records. A tick
with nothing new since the last anchor sends nothing. A failure (authority down, refusal, a token
that does not verify) is logged as `oplog-anchor-error`, counted, and retried on the next tick;
nothing waits on the authority but the anchoring itself. `hackerpot oplog anchor` verifies the
chain first and refuses to anchor a broken one, and is safe beside a running service: both only
append whole lines. Tokens are checked against the certificate validity at their own time, so an
anchor stays valid after the authority's certificate expires; keep the CA bundle you anchored with.

| Metric | |
| --- | --- |
| `hackerpot_oplog_anchors_total{outcome="ok"\|"failed"}` | anchors obtained, and attempts that failed |
| `hackerpot_oplog_anchor_last_success_timestamp_seconds` | when the last anchor succeeded |

Each anchor is a few kilobytes (the authority's certificate rides along), so hourly anchors of a
busy log add a few tens of megabytes a year beside it.

## Bounded by design

Refused management calls are chosen by whoever sends them, and an entry per guess would let a
guessing run rotate the real record out of the log. So the first ten refusals in a minute are
written in full and the rest are counted, then written as one `auth.refused-summary` entry with the
count and up to twenty of the source addresses. The per-guess detail goes first, because it is the
least useful part of a guessing run; that a run happened, and how large it was, is always kept.

Writes are synchronous appends. The rest of hackerpot refuses synchronous disk writes on the
request path, because there the write rate is the attack rate; nothing here runs per honeypot
request, and a synchronous append keeps the order on disk the order of the chain.

A failure to write is logged as `oplog-error` and never stops the action being recorded.

## Rotation

When the live file would pass `max_bytes` it is renamed with a UTC timestamp
(`oplog.jsonl.20261213T091402Z`), left uncompressed so `verify` can read across it, and a new file
continues the chain: its first entry links to the last entry of the rotated one. Past `keep`
rotated files, the oldest is deleted; `verify` then reports the chain as anchored to an entry in a
file no longer given, which is expected.

On startup the tail of the live file is read back to continue the chain. If the last line is
damaged (a torn write), the file is rotated aside whole and a new chain starts.

## Forwarding

- **Syslog.** With a `[syslog]` collector and `syslog = true`, each entry is sent in the
  collector's format: a CEF line with `suser`, `act`, `outcome`, the target, the hash (`cs1`) and
  the link (`cs3`, labelled `prev`) for `format = "cef"`, key=value with `hash` and `prev` for
  `text`, the entry as JSON otherwise.
- **Splunk and Kafka**, with [`ship = true`](#shipping-to-a-siem).
- **Webhooks.** A webhook with `oplog = true` receives `{"type":"oplog","entry":{…}}`, or a short
  escaped line for `slack` and `discord`. Off by default: an alert channel is a different audience.

## Shipping to a SIEM

Experimental. With `[oplog] ship = true`, every entry also goes to the `[splunk]`, `[kafka]`,
`[sentinel]` and `[chronicle]` sinks, as its own event kind, whole: `{"kind":"oplog", "seq", "ts", "actor", "action", "target",
"detail", "outcome", "prev", "hash"}`. Splunk receives it as sourcetype `hackerpot:oplog` (a
`{tenant}` index pattern sends it to the token's default index: an operator action belongs to no
tenant); Kafka on the incident topic with the record key `hackerpot-oplog`, so every entry lands on
one partition, in chain order; Sentinel as a `HackerPot_CL` row with `Kind = "oplog"` and the entry
in `Record`; Chronicle as a UDM `GENERIC_EVENT` whose `product_event_type` is the action. Syslog
keeps its own switch, `syslog = true`.

A collector can then check continuity without the file: each entry's `prev` must equal the `hash`
of the entry before it, and `seq` must rise by one. A gap means an entry was lost on the way (the
sinks drop rather than queue without bound, and count it) or never written; a fork means two
writers. To check a `hash` itself, drop `kind` and `hash`, serialise the rest as JSON with every
object's keys sorted and no whitespace, and take SHA-256:

```spl
sourcetype="hackerpot:oplog" | sort 0 seq | streamstats current=f last(hash) as expected
| where isnotnull(expected) AND prev!=expected
```

The entries reach a sink through the same bounded queue incidents do; a sink that is down drops and
counts, and the file stays the record.

## Reading it back

`GET /oplog` on the [management API](management-api.md) returns the most recent entries (the last
thousand are held in memory, and reloaded from the file on startup), newest first, filtered by
`since`, `actor` and `action` (`?action=auth.` for every refusal). It needs the `admin` scope.

## In code

```ts
import { FileOperatorLog, verifyOperatorLog, type OperatorLog } from "@osqd/hackerpot";

const oplog = new FileOperatorLog({ path: "/var/lib/hackerpot/oplog.jsonl", onError: console.error });
oplog.record({ actor: "alice", action: "blocklist.remove", target: "198.51.100.7", detail: { reason: "false positive" } });

verifyOperatorLog(["/var/lib/hackerpot/oplog.jsonl"]); // { ok, entries, head, anchor, problem? }
```

`OperatorLog` is the one-method interface (`record({ actor, action, target, detail, outcome })`,
never throws) that anything acting for an operator records through. Pass one as `operatorLog` to
`ManagementServer` (refusals, `/oplog`) and to the dashboard (`policy.apply`). `createOperatorLog(config)`
builds one from `[oplog]`.

## Related

- [Management API](management-api.md) — scoped keys, and `GET /oplog`
- [Runtime changes](runtime-changes.md) — what a reload applies, and what it records
- [Alert sinks](alert-sinks.md) — the syslog, Splunk and Kafka sinks entries are forwarded to
- [Compliance evidence](compliance.md) — the chain's verification and head hash, with the rest of the evidence
- [Configuration](../reference/configuration.md) — `[oplog]`
