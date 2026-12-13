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
| `config.reload` | `signal` | every `SIGHUP`: `outcome` `ok`, or `failed` for a file that did not validate. `detail` has `applied`, `requiresRestart`, and what changed: `policy` before and after, `allowlist` entries added and removed, `detectors` enabled and disabled, management `keys` added and removed (names only) |
| `secrets.rotate` | `secrets-refresh` | `[secrets] refresh_seconds` found rotated secret values: `detail.rotated` names the keys (never the values), with `applied` and `requiresRestart` as for a reload. See [secrets and key rotation](secrets.md#periodic-refresh) |
| `keys.expired` | `system` or `signal` | a management key is past its `expires`, at startup and on a reload that touched keys |
| `policy.apply` | the dashboard viewer or key name; with approval, the last approver | a policy applied with the dashboard's `edit_policy` control or the management API; `detail` has the version, its hash, the reason, who proposed and approved it, and `after` the rules. `outcome` `failed` when an approved proposal could not be applied |
| `policy.rollback` | as `policy.apply` | a rollback, recorded as a new version; `detail.rollbackOf` names the version it went back to |
| `policy.propose`, `policy.approve`, `policy.reject` | the viewer or key name | a [policy change](../responses/policy-changes.md#four-eyes-approval) proposed, approved or rejected (or withdrawn by its proposer). An approval refused (own change, identity that cannot be told apart) is `policy.approve` with `outcome` `refused` and the reason |
| `policy.expire` | `system` | a proposal past `[policy.change] proposal_ttl` with too few approvals |
| `policy.reload` | `signal` | a `SIGHUP` that changed `[policy]`, recorded as a version; `detail.replaced` names a runtime version it overwrote |
| `policy.follow` | `system` | this replica adopted a newer version another replica applied through the shared Redis history |
| `auth.refused` | `anonymous`, or the key's name if it expired | a management call with no key, a wrong key or an expired one; `detail` has the peer address and the reason. Never the presented secret |
| `auth.forbidden` | the key's name | a valid key used outside its scopes; `detail.needs` names the scope |
| `auth.refused-summary` | `anonymous` | the refusals held back in the last minute; see below |
| `dashboard.login`, `dashboard.logout` | the viewer's name | a [single sign-on](single-sign-on.md) or forward-auth sign-in or sign-out; `detail` has the peer, the role and how they got in |
| `dashboard.login-failed`, `dashboard.denied` | `anonymous`, or the viewer | a refused sign-in, or a control the viewer's role does not allow (`target` names it); bounded like `auth.refused` |
| `privacy.export`, `privacy.erase` | the admitted key's name, with `?by=` in brackets | an [access or erasure request](privacy.md#access-and-erasure-requests) through the management API; `target` is the token when pseudonymising, never the address; `outcome` `failed` when a store could not erase. The offline `hackerpot privacy` command does not write here: two processes appending to one chain would break it |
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
That is what `syslog = true` is for: every entry, hash included, reaches the collector as it is
written, and a log whose head is behind the collector's has lost entries.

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
  collector's format: a CEF line with `suser`, `act`, `outcome`, the target and the hash for
  `format = "cef"`, key=value for `text`, the entry as JSON otherwise.
- **Webhooks.** A webhook with `oplog = true` receives `{"type":"oplog","entry":{…}}`, or a short
  escaped line for `slack` and `discord`. Off by default: an alert channel is a different audience.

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
- [Alert sinks](alert-sinks.md) — the syslog collector entries are forwarded to
- [Compliance evidence](compliance.md) — the chain's verification and head hash, with the rest of the evidence
- [Configuration](../reference/configuration.md) — `[oplog]`
