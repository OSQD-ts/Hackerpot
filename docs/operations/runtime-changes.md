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
| `[detectors.crawler-verification] published_ranges`, `ranges_refresh_hours` | the refresher is started at startup |

The deciding principle: anything that holds **live state an attacker has accrued** (scores, blocks,
windows) or a **bound socket** is not rebuilt, because rebuilding it would hand every attacker a clean
slate or drop live connections.

Every reload, applied, unchanged or failed, is also an entry in the
[operator log](operator-log.md), with what changed: the policy before and after, allowlist
entries added and removed, detectors switched on and off, management key names added and
removed.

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
