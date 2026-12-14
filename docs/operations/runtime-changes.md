# Runtime changes

SIGHUP reload, `reconfigure()`, and what needs a restart.

← [Documentation](../index.md) · [Operations](index.md)

---

## SIGHUP

Send the standalone service `SIGHUP` and it re-reads its config file, applies what can be applied
safely, and names everything else.

```bash
kill -HUP "$(pidof node)"
docker kill --signal=HUP hackerpot
```

```json
{"ts":"…","kind":"reload-requires-restart","key":"server","reason":"the HTTP listener is already bound","note":"not applied; restart to change this"}
{"ts":"…","kind":"reload","config":"/app/hackerpot.toml","applied":["detectors","policy"],"requiresRestart":["server"],"detectors":23}
```

Three rules:

1. **A file that fails validation changes nothing.** It is logged as `reload-failed` and the running
   configuration is kept, so a bad edit cannot take the honeypot down.
2. **A setting that cannot be applied is named**, with the reason, before the rest is applied. An
   operator who edited a port, reloaded and saw no error would otherwise believe it took. Silently
   ignoring a changed setting is the failure this is designed around.
3. **A reload with no changes says so** (`note: "no changes"`).

Environment variables are re-read with the file, and still win.

### Certificates

Every SIGHUP also re-reads the TLS certificate files the process started with, before it looks at
the config file, so a rotation takes effect even when an unrelated edit to the file fails validation:
the [management API](management-api.md#tls-and-client-certificates) and the
[metrics listener](metrics.md#over-tls-with-scraper-certificates) swap them in for new handshakes
without re-binding, and [syslog over TLS](alert-sinks.md#over-tls-rfc-5425) uses them on its next
connection.

```json
{"ts":"…","kind":"tls-reload","reloaded":["management","syslog"],"by":"SIGHUP"}
{"ts":"…","kind":"tls-reload-failed","listener":"metrics","error":"[metrics] tls_cert: cannot read …","note":"keeping the certificates already loaded"}
```

It follows the files' contents, which is what a certificate manager rewrites. A changed path, or
a changed `client_auth`, is a `[management]`, `[metrics]` or `[syslog]` change like any other and
needs a restart.

## What reloads, and what does not

| Applied live | |
| --- | --- |
| `[detectors.*]` | the whole detector set is rebuilt, with fetched crawler ranges kept |
| `[engine] shadow_detectors` | promote or demote a shadowed detector |
| `[responses.*]` | the action registry is rebuilt |
| `[policy]` | thresholds, preset and rules; recorded as a policy version. See [below](#the-policy-and-the-file) |
| `[allowlist]` | read live by the protocol listeners and the intel poller too |
| `[service_tokens]` | |
| `[logging]` | format, and `include_headers` / `include_body`, together |
| `[intel]` feeds, schedule, `min_score`, `api_key`, TTL, cap | the poller is replaced |
| `[management] api_keys`, `[[management.keys]]` | swapped in place while the API runs, so a revoked key stops working; expired keys are named again |
| `[splunk] token`, `[otel.headers]` | swapped into the running sink, its queue kept, when nothing else in the section changed |
| top-level `[[webhooks]]` `url`, `secret`, `headers` | swapped into the running dispatcher, when nothing else about the hooks changed |
| `[dashboard]` `token`, `password`, `[dashboard.oidc] client_secret` | swapped into the running dashboard; open streams and signed-in sessions are kept |
| the [deception kit](../detection/deception-kits.md) store's active set | read again on every `SIGHUP`, whatever happens to the file: new routes and honeytokens are live on the next request, banners and shell files on the next connection. See [below](#deception-kits) |

| Needs a restart | Why |
| --- | --- |
| `[server]` | the HTTP listener is already bound |
| `[store.*]` | swapping the store would discard accrued scores |
| `[blocklist]` | swapping the blocklist would drop active blocks |
| `[engine] activity_window_ms` | the sliding windows hold live per-address history |
| `[engine] fingerprint_window_ms` | the actor registry holds live history |
| `[engine] detector_timeout_ms` | the engine reads it once when built |
| `[port-scan]`, `[smtp]`, `[ssh]`, `[ftp]`, `[telnet]` | the listeners are already bound |
| `[syslog]` | the transport is opened at startup |
| `[splunk]`, `[kafka]`, `[otel]` (all but the credentials above) | each sink and its queue are built at startup |
| top-level `[[webhooks]]` (all but their credentials) | the dispatcher and its per-hook state are built at startup |
| `[secrets]` | the providers and the refresh schedule are built at startup |
| `[management]` (all but its keys) | the listener is already bound |
| `[dashboard]` (all but its credentials) | the listener is already bound |
| `[intel] enabled`, `enforce` | they decide how the blocklist is composed |
| `[audit]` | its windows and timer are built at startup |
| `[oplog]` | the operator log is opened at startup, and its chain continues in one file |
| `[policy.change]`, `[policy.history]` | the policy change controller and its history are built at startup |
| `[change_control]`, `[access]` | the change controller, its state file and the grant store are opened at startup |
| `[detectors.crawler-verification] published_ranges`, `ranges_refresh_hours` | the refresher is started at startup |
| `[kits]` | the kit store and its trusted keys are opened at startup (the active set itself reloads, above) |
| a kit's `[ssh] ident` | ssh2 fixes the identification string when the listener is built; a reload logs `reload-requires-restart` with key `kits.ssh.ident` |

The deciding principle: anything that holds **live state an attacker has accrued** (scores, blocks,
windows) or a **bound socket** is not rebuilt, because rebuilding it would hand every attacker a clean
slate or drop live connections.

Every reload, applied, unchanged or failed, is also an entry in the
[operator log](operator-log.md), with what changed: the policy before and after, allowlist
entries added and removed, detectors switched on and off, management key names added and
removed.

### Protected areas: change control

With [`[change_control]`](change-control.md) on, a reload that changes a protected area (management
keys and other authentication settings, block push, privacy and retention, rule packs, cluster,
stores, the operator log) does not apply that area. It is held as a pending change, the rest of the
reload applies as described above, and the area keeps its last approved values:

```json
{"ts":"…","kind":"change-held","held":["auth"],"change":"ch_5e0c2a91b7d4","status":"pending","note":"the file changes these protected areas; they keep their approved values until a second person approves"}
{"ts":"…","kind":"reload","config":"/app/hackerpot.toml","applied":["detectors"],"requiresRestart":[],"held":["auth"],"detectors":23}
```

Once a second admin approves (`hackerpot changes approve <id>`), the service reads the file again,
as a reload by the approver: the parts a reload can take apply at once, and the rest are named as
needing a restart. A restart with a change still pending starts with the approved values and logs a
warning saying so; it never applies what nobody approved. `hackerpot config diff --live` shows what
the next reload would apply, what needs a restart and what change control holds. See
[change control](change-control.md).

### The policy and the file

A policy applied at runtime, from the dashboard or the management API, stays live until the next
SIGHUP that **changes `[policy]`** in the file. That reload puts the file's policy back, records it
as a [policy version](../responses/policy-changes.md#versions) with source `file`, and raises a
notice naming the runtime version it replaced:

```json
{"ts":"…","kind":"warning","detail":"[policy] changed in the file and the reload replaced runtime policy version 7 (dashboard, by alice@example.com) with version 8; to keep a runtime change, write it into the file."}
```

A reload that changes anything else leaves a runtime policy alone; before policy versions, any
reload that applied something put the file's policy back. To keep a runtime change, write it into
the file: `hackerpot policy show <id>` prints a version as `[policy]` TOML. What happens at a
restart is in [the file and a runtime change](../responses/policy-changes.md#the-file-and-a-runtime-change).

Secret references are read again on every `SIGHUP`. One that fails keeps the value in use for that
key and logs `secret-refresh-failed`; `[secrets] refresh_seconds` repeats the same read on a
schedule and applies what rotated through this same table. See
[secrets and key rotation](secrets.md#when-references-are-read).

### Deception kits

Which version of each [deception kit](../detection/deception-kits.md) is active lives in the kit
store (`[kits] dir`), not in the config file, so it changes without an edit:

```bash
hackerpot kits install internal-wiki-1.1.0.tgz
hackerpot kits activate internal-wiki@1.1.0
kill -HUP "$(pidof hackerpot)"              # served from here
hackerpot kits rollback internal-wiki       # and back, with another SIGHUP
```

`POST /kits/activate`, `POST /kits/<name>/rollback` and `POST /kits/<name>/deactivate` on the
management API change the store and apply it at once, without a signal. Either way the detectors are
rebuilt with the new routes and honeytokens, protocol connections opened from then on see the new
banners and files, connections already open keep what they opened with, and the change is written to
the operator log (`kit.install`, `kit.activate`, `kit.rollback`, `kit.deactivate`; for a command-line
change, at the `SIGHUP` that picks it up). A kit that fails verification or validation is refused
whole: the version already running stays, `hackerpot_kit_load_failures_total` counts it, and `kit.load`
records why.

`planReload(running, next)` is the pure function behind this, and it is exported: it returns
`{ applied, requiresRestart, unchanged }` without applying anything.

## In code: `reconfigure()`

```ts
engine.reconfigure({
  detectors: buildDetectors(nextConfig),
  responseActions: buildResponseActions(nextConfig),
  policy: buildPolicy(nextConfig),
  allowlist: ["127.0.0.1", "10.0.0.0/8", "192.0.2.0/24"],
  shadowDetectors: ["target-integrity"],
  serviceTokens: { tokens: { "uptime-monitor": process.env.MONITOR_TOKEN! } },
});
```

Only the fields you pass are replaced, and they take effect on the next request. The engine reads
detectors, actions, policy, allowlist, shadow set and service tokens live on every request, so nothing
has to be rebuilt around it.

`store`, `blocklist` and the activity windows are **not** accepted, for the reasons above. A reload
path of your own should refuse a change to those loudly rather than ignore it; `planReload` does
the diff.

Listeners built around an engine should read the allowlist through the engine
(`engine.isAllowlisted(ip)`) rather than capture an `IpAllowlist`, which would keep exempting
yesterday's set after a reload. The protocol honeypots take an `isAllowlisted` predicate for exactly
this reason.

## Related

- [Secrets and key rotation](secrets.md) — references re-read on SIGHUP, and the refresh schedule

- [Configuration](../reference/configuration.md) — every key
- [Shadow mode](../detection/shadow-mode.md) — the usual reason to reload
- [Stores](stores.md) — why the store is fixed
- [The operator log](operator-log.md) — the record of every reload and runtime change
- [Controlled policy changes](../responses/policy-changes.md) — versions, approval and rollback of the policy
- [Change control](change-control.md) — a second person approves changes to protected areas; `config diff --live`
