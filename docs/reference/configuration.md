# Configuration reference

Every TOML section and key, with its default and its consequence.

← [Documentation](../index.md)

---

The standalone service is configured by a TOML file, so a deployment changes without touching code or
rebuilding an image. [`hackerpot.toml`](../../hackerpot.toml) at the repository root is the shipped
default: **every value in it is a built-in default**, annotated, so deleting it changes nothing and it
doubles as the living reference. A test asserts that the shipped file resolves to exactly the built-in
defaults, so the file cannot drift from the code.

---

## Loading and precedence

```bash
hackerpot serve --config ./hackerpot.toml
HACKERPOT_CONFIG=./hackerpot.toml hackerpot serve
```

- **Discovery.** With no `--config` or `HACKERPOT_CONFIG`, the first of these that exists is used:
  `./hackerpot.toml`, `./hackerpot.config.toml`, `./config/hackerpot.toml`,
  `/etc/hackerpot/hackerpot.toml`. With none, the built-in defaults apply: the file is optional.
- **Discovery is relative to the working directory.** The `hackerpot.toml` inside the npm package is a
  reference to copy, never loaded from `node_modules`. An installed dependency silently imposing its own
  configuration would be the wrong behaviour.
- **An explicitly named file that is missing is an error**, not a silent fall back to discovery.
- **Precedence: built-in defaults < config file < [environment variables](environment.md).**

## Validation

The config is strict, because a honeypot that silently ignores `[detectors.rate-spke]` is a honeypot with a
detector quietly switched off.

- **Unknown keys are a hard error**, with the key named, exit code 2, printed as
  `hackerpot: <path>: <message>` on stderr (1 is reserved for a runtime failure).
- So are wrong types, unparsable regexes, unmatchable allowlist entries, a port claimed by two listeners, and
  contradictions: `tarpit_threshold` above `block_threshold`, a store enabled with no location, the
  management API enabled with no keys, `max_bytes = 0` with archives, half-configured basic auth, a
  throttle with one of its two keys, a webhook-and-command enforcer, a trap path without a leading `/`, an
  `expected_hosts` entry with a port, an unknown id in `shadow_detectors` or `disabled`, and a dashboard on
  a public address without authentication.
- **Section names accept hyphens or underscores** interchangeably: `[detectors.rate-spike]` is
  `[detectors.rate_spike]`.
- **Regex-valued keys** take a bare pattern, compiled case-insensitively, or a `/pattern/flags` literal.
- `hackerpot config` resolves and validates without binding a port, and prints the result with secrets
  redacted and [secret references](#secret-references) as written. `hackerpot check` also serves every response action once. See [the CLI](../testing/cli.md).

## Sections at a glance

| Section | Controls | Reloads on SIGHUP |
| --- | --- | --- |
| [`[sensor]`](#sensor) | this sensor's id, site, tags and tenant, stamped on every incident | no |
| [`[tenants.<id>]`](#tenants) | per-tenant settings | no |
| [`[server]`](#server) | the attacker-facing HTTP listener | no |
| [`[logging]`](#logging) | log format and detail | yes |
| [`[engine]`](#engine) | windows, detector deadline, shadow detectors | `shadow_detectors` only |
| [`[audit]`](#audit) | the traffic audit | no |
| [`[service_tokens]`](#service_tokens) | secrets that exempt your monitors | yes |
| [`[policy]`](#policy) | the escalation thresholds | yes |
| [`[policy.change]`, `[policy.history]`](#policychange) | approval, shadow runs and the version history | no |
| [`[store.*]`](#stores) | memory, file, Redis, Elasticsearch | no |
| [`[privacy]`](#privacy) | pseudonymised addresses in what is stored and sent | no |
| [`[intel]`](#intel) | peer IOC feeds | feeds and limits; not `enabled`, `enforce` |
| [`[intel.export]`](#intelexport) | publishing STIX, TAXII and MISP | no |
| [`[allowlist]`](#allowlist) | addresses exempt from everything | yes |
| [`[blocklist]`](#blocklist) | where blocks live, and firewall enforcement | no |
| [`[detectors.*]`](#detectors) | one table per detector | yes |
| [`[honeytokens]`](#honeytokens) | the registry of planted tokens | no |
| [`[reputation]`](#reputation) | AbuseIPDB and GreyNoise lookups, off the request path | no |
| [`[responses.*]`](#responses) | one table per response action | yes |
| [`[port-scan]`](#port-scan) | the port-scan sentinel | no |
| [`[smtp]`, `[ssh]`, `[ftp]`, `[telnet]`](#protocol-honeypots) | the protocol honeypots | no |
| [`[syslog]`](#syslog) | forwarding to a SIEM | no |
| [`[splunk]`](#splunk) | Splunk HTTP Event Collector | no |
| [`[kafka]`](#kafka) | a Kafka topic (needs the optional `kafkajs`) | no |
| [`[sentinel]`](#sentinel) | Microsoft Sentinel through the Logs Ingestion API | no |
| [`[chronicle]`](#chronicle) | Google SecOps (Chronicle) ingestion | no |
| [`[otel]`](#otel) | OpenTelemetry logs, metrics and traces over OTLP/HTTP | no |
| [`[pagerduty]`, `[opsgenie]`, `[servicenow]`, `[jira]`](#paging-and-ticketing) | paging and ticketing, one alert per attack | no |
| [`[management]`](#management) | the operator API and webhooks | keys only |
| [`[[webhooks]]`](#webhooks) | alert webhooks, delivered with or without the operator API | no |
| [`[markers]`](#markers) | the signed marker handed to whoever probes (middleware mode) | no |
| [`[dashboard]`](#dashboard) | the operator dashboard | no |
| [`[oplog]`](#oplog) | the operator log | no |
| [`[security]`](#security) | FIPS mode | no |
| [`[triage]`](#triage) | incident status, owner, comments and suppressions | no |
| [`[cases]`](#cases) | explicit cases, response-time targets, escalation and assignment rules | no |
| [`[secrets]`](#secrets) | where secret references are read from | no |
| [`[residency]`](#residency) | the region data must stay in | no |
| [`[playbooks]`](#playbooks) | response playbooks, run off the request path | no |
| [`[kits]`](#kits) | deception kits: where the store is and whose signatures are trusted | no (the store's active set does) |
| [`[backup.drill]`](#backupdrill) | scheduled restore drills against an RTO and RPO | no |

---

## Secret references

Any secret-bearing value may name where the secret lives instead of holding it. See
[secrets and key rotation](../operations/secrets.md) for the providers and a rotation runbook per secret.

| Written as | Read from |
| --- | --- |
| `"file:/run/secrets/name"` | a file, trimmed, at most 64 KB; a warning when other users can read it |
| `"env:NAME"` | an environment variable |
| `"vault:<mount>/<path>#<field>"` | HashiCorp Vault, KV version 2 |
| `"aws-sm:<name or ARN>[#field]"` | AWS Secrets Manager |
| `"gcp-sm:projects/<p>/secrets/<s>[/versions/<v>][#field]"` | Google Secret Manager |
| `"azure-kv:<vault>/<secret>[/<version>]"` | Azure Key Vault |
| `"literal:<value>"` | nothing: the value itself, for a literal that starts like a reference |

- **Where.** In any key whose name ends in `key`, `keys`, `token`, `tokens`, `secret`, `password`,
  `headers`, `url`, `seed` or `key_sha256`, including each element of an array and each value of a
  table under such a key. Never in `[secrets]` itself, whose credentials are literals, `file:` or `env:`.
- **Strict.** A value that starts with one of the schemes and does not parse is a config error naming
  the key. The escape for a literal that starts with one is `literal:`.
- **When.** Read at startup (a failure is a config error naming the key, never the value), on SIGHUP and
  every `[secrets] refresh_seconds`; on those two a failure keeps the value in use. `hackerpot config`
  prints the references; `hackerpot secrets check` reads each once and reports it by key.
- **Checked once read.** A resolved value gets the checks the file's value gets (lengths, key encodings,
  http(s) URLs).

---

## `[sensor]`

Who this process is when several sensors feed one place. The identity is stamped on every incident,
from every listener, and reaches the log, the stores, syslog, webhooks and the dashboard. See
[Running many sensors](../operations/fleet.md). Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `id` | `""` | this sensor's name; empty uses the hostname. Letters, digits and `. _ : -`, starting with a letter or digit, at most 64 characters. Env `SENSOR_ID` |
| `site` | `""` | where it runs; empty means none. Same rules as `id`. Sensors in one site are expected to share a configuration, and the Fleet screen flags those that do not. Env `SENSOR_SITE` |
| `tags` | `[]` | labels grouping sensors across sites; at most 16, each at most 32 characters, no repeats. Sensors sharing a tag are compared like a site. Env `SENSOR_TAGS`, comma-separated |
| `tenant` | `""` | the customer this sensor belongs to; empty means none. Same rules as `id`. Readers bound to tenants see only their tenants' incidents. See [multiple customers on one installation](../operations/multi-tenancy.md). Env `SENSOR_TENANT` |

## `[tenants.<id>]`

Settings for one tenant, read by the sensor whose `[sensor] tenant` is `<id>`, so one file can be
shared by every tenant's sensors. See [per-tenant settings](../operations/multi-tenancy.md#per-tenant-settings).
Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `retention` | `"0"` | replaces every store's `retention` on that sensor; `"0"` keeps the stores' own. An Elasticsearch index shared by several tenants is swept per tenant |

## `[server]`

| Key | Default | |
| --- | --- | --- |
| `host` | `"0.0.0.0"` | |
| `port` | `4004` | |
| `trust_proxy` | `false` | read the client address from the forwarded header. **Only** behind proxies you control; otherwise a client picks its own address, escapes its score, impersonates an allowlisted source and gets victims blocked. See [the client IP](../integration/client-ip.md) |
| `trusted_proxies` | — | addresses and CIDRs of your proxies. The header is read only from these peers, walked from the right past them. Recommended. An empty list or an entry that cannot match is a startup error |
| `proxy_hops` | `1` | without `trusted_proxies`: the Nth address from the right is the client. At least 1 |
| `forwarded_header` | `"x-forwarded-for"` | the header carrying the chain |

Setting `trusted_proxies`, `proxy_hops` or `forwarded_header` with `trust_proxy = false` is a startup error:
the header would never be read.

## `[logging]`

| Key | Default | |
| --- | --- | --- |
| `format` | `"json"` | `"json"`: one object per event. `"text"`: key=value lines, control characters escaped. `"ecs"`: one [Elastic Common Schema](field-mappings.md#the-ecs-log-format) document per event; the `verdict` line changes shape with it |
| `startup` | `true` | the one-line startup summary |
| `include_headers` | `false` | request headers in each `hit` line; attacker-controlled and noisy |
| `include_body` | `false` | the request body in each `hit` line |
| `verdicts` | `true` | a `verdict` line (`kind`, then `ip`, then `reason`) for each hit worth an edge ban: `proof`, `block` or `burst`. See [edge bans](../operations/edge-bans.md) |
| `burst_hits` | `3` | hits from one address within `burst_window_ms` that make a `burst` verdict; at least 2 |
| `burst_window_ms` | `5000` | |
| `refusals` | `true` | a `refused` line, at most once a minute per address, counting requests refused because the address is blocked |

## `[engine]`

| Key | Default | |
| --- | --- | --- |
| `activity_window_ms` | `60000` | the sliding window the stateful detectors read; must be at least their largest window |
| `detector_timeout_ms` | `2000` | an async detector past this is skipped for that request and reported; `0` disables |
| `shadow_detectors` | `[]` | detector ids that run and report but never act; see [shadow mode](../detection/shadow-mode.md) |
| `ignore_paths` | `[]` | paths the honeypot skips entirely: no detection, no block check, no record. An entry ending in `/` is a prefix (`"/assets/"`), any other is the exact path (`"/healthz"`). Matched on the normalised path. Must start with `/` |
| `ignore_path_patterns` | `[]` | regular expressions for paths skipped the same way (`"\\.png$"`) |
| `fingerprint_window_ms` | `3600000` | how long the actor registry remembers a fingerprint's addresses; bounds `repeat-actor` and its memory |

## `[audit]`

See [the traffic audit](../operations/audit.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` | |
| `window_seconds` | `300` | the stretch being judged; at least 1 |
| `baseline_seconds` | `3600` | what it is compared with; at least `window_seconds` |
| `interval_seconds` | `60` | how often; at least 1 |
| `min_samples` | `50` | requests in the window before any check speaks |
| `cooldown_seconds` | `900` | silence per check after it fires |
| `campaign_min_ips` | `10` | addresses newly probing one path to count as a campaign; `0` turns it off |

## `[service_tokens]`

See [service tokens](../integration/service-tokens.md).

| Key | Default | |
| --- | --- | --- |
| `header` | `"x-hackerpot-token"` | letters, digits and hyphens |
| `[service_tokens.tokens]` | none | name = secret; an empty secret is an error; under 16 characters logs a warning |

## `[policy]`

See [scoring](../concepts/scoring.md#the-escalation-ladder).

| Key | Default | |
| --- | --- | --- |
| `block_threshold` | `40` | cumulative score at which an address is blocked (in middleware, with proof) |
| `tarpit_threshold` | `15` | cumulative score past which unrouted detections are tarpitted; must not exceed `block_threshold` |
| `preset` | – | a shipped rule set to start from: `observe`, `protect-app`, `standalone` |

A threshold set here is handed to the preset: `standalone` reads both, `protect-app` only
`tarpit_threshold` (its own default is 25, kept when the file sets none), `observe` neither. One the
preset does not read, or one a catch-all rule leaves unreachable, is named in a `warning` line at
startup. See [presets](../responses/policy.md#presets).

### `[[policy.rules]]`

Rules are consulted in order and the first that matches decides the response. Your rules come first,
then the preset's, then the ladder above — so a short list only overrides what it names, and a rule
sharing an `id` with one of the preset's replaces it. The rule that decided is recorded on the
incident along with its `reason`, and is shown by the dashboard and `hackerpot explain`. See
[writing a policy](../responses/policy.md).

| Key | | |
| --- | --- | --- |
| `id` | `rule-<n>` | names this rule on every incident it decides; must be unique |
| `respond_with` | required | a response action id, or `"@detector"` for whatever the detector asked for |
| `fallback_action` | `not-found` | used when `respond_with = "@detector"` and the detector asked for nothing |
| `reason` | – | one sentence, recorded on the incident and shown to an operator |

Every match key below is optional; those present must all hold, and a rule with none matches
everything (which is how a last-resort rule is written).

| Match key | | |
| --- | --- | --- |
| `detector` | array | any of these detector ids fired |
| `certain` | bool | whether at least one detection is [proof](../concepts/the-guard.md) |
| `detector_responds` | bool | whether the detection named a response of its own (a decoy's bait, a fake shell); how a rule hands those to `"@detector"` without matching everything else |
| `min_score` / `max_score` | number | what this request scored on its own |
| `min_confidence` / `max_confidence` | 0–1 | how *strong* the evidence is, rather than how much of it; see [confidence](../concepts/scoring.md#confidence-how-strong-not-how-much) |
| `min_total_score` / `max_total_score` | number | the address's cumulative score |
| `path_prefix` | array | the path starts with any of these |
| `path_pattern` | array | the path matches any of these regexes (`/pattern/flags` or a bare pattern) |
| `method` | array | the request method, compared case-insensitively |
| `ip` | array | source addresses or CIDR ranges |

An unknown or disabled `respond_with` is a hard error: it would otherwise degrade quietly to a 404.
`respond_with = "block"` is still subject to the [proof guard](../concepts/the-guard.md) in middleware
mode — a rule cannot vote itself past it.

```toml
[policy]
preset = "protect-app"

[[policy.rules]]
id = "admin-bruteforce"
detector = ["credential-bruteforce"]
path_prefix = ["/admin", "/wp-login.php"]
respond_with = "rate-limit"
reason = "Password guessing against the admin login: answered like an ordinary rate limit."
```

## `[policy.change]`

How the policy may change while the process runs. Every applied policy, from the dashboard, the
management API or a SIGHUP that changed `[policy]`, is recorded as a version. See
[controlled policy changes](../responses/policy-changes.md). Restart-only.

| Key | Default | |
| --- | --- | --- |
| `require_approval` | `false` | an apply becomes a proposal somebody other than the proposer approves |
| `approvers_min` | `1` | approvals needed, the proposer never among them; 1–10 |
| `proposal_ttl` | `"24h"` | how long a proposal waits before it expires; a duration, `> 0` |
| `shadow` | `0` | run each proposal beside the live policy for this long first; at most a week; `0` = off |
| `shadow_sample_rate` | `1.0` | fraction of recorded hits the shadow comparison reads; `> 0` and `<= 1` |

Approval needs identities that can be told apart: dashboard `auth = "oidc"`, `"saml"` or `"forward_auth"`,
or named `[[management.keys]]` with `policy:write`. The startup notices name what cannot approve.

### `[policy.history]`

| Key | Default | |
| --- | --- | --- |
| `store` | `"memory"` | `"memory"`, `"file"` (JSON lines at `path`) or `"redis"` (needs `[store.redis]`; shared by replicas) |
| `path` | — | required with `store = "file"`, an error otherwise |
| `max_versions` | `200` | the most recent versions kept; 1–10000 |

## `[markers]`

A signed cookie handed to whoever the honeypot answers, so one client can be correlated across
changing addresses even when its fingerprint shifts. Middleware mode only — it needs a client
that keeps cookies. Read by [`marker-drift`](../detection/detectors.md#marker-drift), and
recorded on each incident as `marker`. See [actors](../concepts/actors.md#markers).

| Key | Default | |
| --- | --- | --- |
| `secret` | `""` | HMAC signing secret; **required**, and setting it turns markers on |
| `enabled` | `true` when `secret` is set | |
| `name` | `"__hp"` | cookie name |
| `max_age_seconds` | `86400` | |
| `secure` | `true` | add `Secure`, so it comes back only over HTTPS |
| `same_site` | `"Lax"` | `"Lax"`, `"Strict"` or `"None"` |

Markers are set only on the honeypot's own responses to probes, never on a response your
application produced, so a visitor who trips nothing is never marked. A marker correlates and
nothing else: it never exempts, and it is never proof — a cookie can be copied.

## `[[actors]]`

Names for sources you already know, shown wherever the address would be. A label **never
exempts**: the actor is detected, scored and answered exactly as it would be otherwise — that
is what [`allowlist`](#allowlist) and [service tokens](../integration/service-tokens.md) are
for. See [actors](../concepts/actors.md#naming-the-ones-you-know).

| Key | | |
| --- | --- | --- |
| `name` | required | what replaces the address wherever this actor appears; unique |
| `ip` | array | addresses or CIDR ranges |
| `asn` | array | autonomous system numbers, when a data-backed enricher supplies them |
| `org` | string | owning organisation, as the enricher reports it |
| `user_agent` | string | the client's User-Agent |
| `hostname` | string | the source's reverse-DNS name; resolved in the background, never on the request path |
| `note` | string | a sentence for whoever reads the incident later |
| `hide_from_feed` | bool | mute this actor in the dashboard's live pane only — still recorded, counted and listed |

Every key you give must match, so a label can be as narrow as one client on one network. A
value written in `/slashes/` is a regular expression; anything else matches as a
case-insensitive substring. The first label that matches wins, and a label with nothing to
match on is an error rather than a label that silently names nobody.

```toml
[[actors]]
name = "Our uptime checker"
ip = ["198.51.100.10"]
user_agent = "UptimeBot"
note = "Every 30s against /healthz"
hide_from_feed = true
```

## Stores

With no durable store enabled, `[store.memory]` is used. Enable several and they are composed. See
[stores](../operations/stores.md).

### `[store.memory]`

| Key | Default | |
| --- | --- | --- |
| `max_hits` | `10000` | retained incidents (a ring buffer); also how far back the API, dashboard and IOC feed see; `> 0` |
| `max_score_entries` | `100000` | per-address scores kept, least recently updated shed first; `> 0` |
| `retention` | `"0"` | also drop incidents, and scores not updated, older than this (`"30d"`, `"12h"`, or seconds); `"0"` is off |

### `[store.file]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `path` is set | |
| `path` | `""` | the JSONL log; setting it enables the store. `{tenant}` is replaced by `[sensor] tenant`, which must then be set |
| `load_on_start` | `true` | replay the file (streamed) so scores survive a restart |
| `max_bytes` | `134217728` (128 MB) | roll into an archive at this size; `0` disables rotation |
| `max_archives` | `10` | archives kept; `0` keeps all. `max_bytes = 0` with `max_archives > 0` is an error |
| `max_archive_age_seconds` | `0` | also prune archives older than this; `0` is off |
| `compress_archives` | `true` | gzip rolled segments |
| `max_score_entries` | `100000` | |
| `redact` | `true` | write credential headers and secret-named form or JSON fields as `[redacted]`, and scrub them from detection summaries. Scanners send credentials, often somebody else's |
| `secret_headers` | `[]` | header names to redact beyond the built-in list |
| `include_headers` | `true` | write request headers at all |
| `include_body` | `true` | write the request body at all |
| `encrypt` | `false` | seal each new line with AES-256-GCM; needs `key` or `key_file` (or `HIT_LOG_KEY`). See [encryption at rest](../operations/privacy.md#encryption-at-rest) |
| `key` | `""` | 32 bytes as 64 hex characters or base64. Without `encrypt`, used only to read lines it sealed |
| `key_file` | `""` | a file holding the key, read at startup; not together with `key` |
| `old_keys` | `[]` | retired keys, used only to read lines they sealed |
| `annotations` | `false` | keep a reputation verdict that arrives after its hit by appending an annotation line (`{"annotates":"<hit id>",…}`, sealed like the rest) that every read merges into the hit. Off by default because shippers tailing the file would see a line that is not an incident. *Experimental.* See [reputation](../operations/reputation.md#the-verdict-on-the-first-incident) |
| `kms` | `""` | experimental. A key service in place of `key`/`key_file`: `"aws-kms:<key arn>"`, `"gcp-kms:projects/…/cryptoKeys/…"`, `"azure-kv-key:<vault>/<key>"` or `"vault-transit:<mount>/<key>"`, logged in to through [`[secrets]`](#secrets). Not together with `key` or `key_file`; `HIT_LOG_KMS` overrides it. See [keys in a key service](../operations/privacy.md#keys-in-a-key-service) |
| `kms_key_file` | `""` | where the wrapped data keys are kept; empty is `<path>.keys.json`. May hold `{tenant}`. Only with `kms` |
| `kms_per_tenant` | `false` | one data key per `[sensor] tenant`, wrapped with the tenant bound as context; needs `[sensor] tenant`. Only with `kms` |

### `[store.redis]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `url` is set | |
| `url` | `""` | setting it enables the store |
| `key_prefix` | `"hackerpot:"` | |
| `tenant_namespacing` | `false` | hit log and scores under `<key_prefix><tenant>:`; needs `[sensor] tenant` |
| `score_ttl_seconds` | `0` | seconds before a quiet address's score expires; `0` never |
| `max_hits` | `10000` | the hit log's length, and so Redis's memory ceiling (`× 64 KB` worst case) |
| `max_retries_per_request` | `3` | reconnect attempts before a command fails; `0` waits forever and hangs requests in an outage |
| `command_timeout_ms` | `5000` | a live but silent server; `0` disables |
| `retention` | `"0"` | sweep hit-log entries older than this, and cap score keys' expiry at it; `"0"` is off |

### `[store.elastic]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `node` is set | |
| `node` | `""` | an http(s) URL; setting it enables the store |
| `index` | `"hackerpot-hits"` | |
| `api_key` | `""` | or both `username` and `password`; one without the other is an error |
| `username`, `password` | `""` | |
| `max_hits` | `1000` | documents a read returns |
| `refresh` | `false` | make each write immediately searchable; slower |
| `timeout_ms` | `10000` | per request; `scoreFor` is on the request path |
| `schema` | `"native"` | `"ecs"` writes Elastic Common Schema documents and installs a matching index template. Reads decode both. See [stores](../operations/stores.md#ecs-documents) |
| `retention` | `"0"` | delete documents older than this; `"0"` is off |
| `ilm` | `false` | install an ILM policy `<index>-retention` instead of sweeping with `_delete_by_query`; needs `retention` and `manage_ilm` |

### `[store.postgres]`

*Experimental.* Needs the optional package `pg` installed beside hackerpot. See
[stores](../operations/stores.md#postgresstore).
### `[store.clickhouse]`

Experimental. See [stores](../operations/stores.md#clickhousestore).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `url` is set | |
| `url` | `""` | `postgres://` or `postgresql://`; setting it enables the store. May be a [secret reference](#secret-references) |
| `password` | `""` | kept out of the URL so it can be a reference of its own |
| `schema` | `"public"` | must exist; lowercase letters, digits and `_`, at most 40 |
| `table` | `"hackerpot_hits"` | the partitioned table; `<table>_migrations` and `<table>_settings` sit beside it. Same rule as `schema` |
| `partition` | `"day"` | or `"month"`; fixed when the table is created, and a later change is reported and ignored |
| `migrate_on_start` | `true` | apply pending migrations at startup under an advisory lock; `false` leaves it to `hackerpot store migrate` |
| `pool_size` | `10` | `≥ 1` |
| `statement_timeout_ms` | `5000` | the server's `statement_timeout`; the client gives up a second later |
| `connect_timeout_ms` | `5000` | |
| `tls` | `false` | TLS to the server; `sslmode` in the URL works too |
| `tls_ca` | `""` | a PEM CA bundle, read at startup. Only with `tls` |
| `tls_verify` | `true` | check the certificate and host name; `false` is for a lab. Only with `tls` |
| `max_hits` | `1000` | rows a read returns, 1 to 10 000 |
| `batch_size` | `100` | rows per `INSERT`, 1 to 1000 |
| `flush_ms` | `1000` | longest a hit waits for its batch |
| `max_queued` | `10000` | hits waiting to be written; past it new ones are dropped and counted. `≥ batch_size` |
| `score_refresh` | `"30s"` | how long a cached per-address score is used before it is read again in the background |
| `max_score_entries` | `100000` | addresses whose score is cached |
| `retention` | `"0"` | drop partitions wholly older than this (so up to one partition longer); with `[sensor] tenant`, delete that tenant's older rows instead. `"0"` is off |
| `url` | `""` | the HTTP interface, http(s); setting it enables the store. May be a secret reference |
| `database` | `"default"` | a plain identifier; created if missing |
| `table` | `"hackerpot_hits"` | a plain identifier; `{tenant}` is replaced by `[sensor] tenant` |
| `username`, `password` | `""` | basic auth; `password` needs `username` and may be a secret reference |
| `timeout_ms` | `10000` | per request, and the server's `max_execution_time` |
| `score_timeout_ms` | `1000` | the score lookup on the request path; at most `timeout_ms` |
| `score_cache_ms` | `5000` | reuse an address's score this long, with later hits added; `0` off |
| `max_hits` | `1000` | rows a read returns, 1–10000 |
| `batch_size` | `1000` | rows per insert |
| `flush_interval_ms` | `1000` | how often the buffer is sent when no batch filled first |
| `max_buffered` | `10000` | rows waiting before hits are dropped; from `batch_size` to 1,000,000 |
| `async_insert` | `false` | the server's own insert buffering |
| `engine` | `"MergeTree"` | or `"ReplicatedMergeTree"` |
| `cluster` | `""` | run the DDL and deletes `ON CLUSTER` this name |
| `retention` | `"0"` | the tables' TTL; `"0"` removes it. A tenant's own retention needs `{tenant}` in `table` |
| `erase_mode` | `"lightweight"` | `DELETE FROM`; `"mutation"` uses `ALTER TABLE … DELETE`. Both asynchronous on disk |

## `[privacy]`

Off by default. See [privacy and data governance](../operations/privacy.md).

| Key | Default | |
| --- | --- | --- |
| `pseudonymize` | `false` | replace source addresses with keyed tokens (`ph:…`) in everything the stores persist |
| `key` | `""` | the HMAC key, at least 16 characters; required with `pseudonymize` (or `PRIVACY_KEY`). Replicas sharing data must share it |
| `scope` | `["stores"]` | add `"sinks"` to send tokens to syslog, webhooks, Splunk, Kafka, OpenTelemetry logs and the paging sinks too; must include `"stores"` |
| `keep_prefix_v4` | `0` | leading IPv4 bits kept in clear before the token (`24` → `ph:203.0.113.0/24~…`); 0–32 |
| `keep_prefix_v6` | `0` | the same for IPv6; 0–128 |
| `previous_keys` | `[]` | keys used before `key`, newest first, at most 4 (or `PRIVACY_PREVIOUS_KEYS`). Lookups by address also try their tokens; nothing is written with them. See [rotating the key](../operations/privacy.md#rotating-the-key) |

## `[intel]`

See [threat intel](../operations/threat-intel.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `feeds` is set | |
| `feeds` | `[]` | peer `/ioc.txt` URLs; https, except a loopback host |
| `refresh_seconds` | `300` | at least 30 |
| `min_score` | `0` | sent as `?min_score=` |
| `api_key` | `""` | bearer token for the peer |
| `ttl_seconds` | `3600` | how long an ingested block lasts; `> 0` |
| `max_entries` | `10000` | per refresh; `> 0` |
| `enforce` | `false` | let ingested entries reach the firewall enforcer. Logs a warning; a feed you enforce is as trusted as root |

## `[intel.export]`

Publishing this sensor's own observations. Independent of `[intel]`: nothing ingested is ever
published. See [intel export](../operations/intel-export.md).

| Key | Default | |
| --- | --- | --- |
| `sensor_name` | `"hackerpot"` | names the sensor and seeds every exported id; 1-128 characters. Renaming it makes every consumer see a new sensor |
| `tlp` | `"amber"` | `clear`, `green`, `amber`, `amber+strict`, `red`: the STIX TLP 2.0 marking, the MISP `tlp:` tag and the MISP distribution |
| `indicator_ttl_seconds` | `2592000` | STIX `valid_until` is last seen plus this (30 days); `> 0`, at most ten years |
| `min_score` | `0` | only addresses at or above this cumulative score |
| `to_ids_score` | `40` | MISP `to_ids` only at or above this score |
| `taxii` | `false` | serve the read-only TAXII 2.1 API under `/taxii2/` on the management listener |

## `[allowlist]`

| Key | Default | |
| --- | --- | --- |
| `ips` | `[]` | addresses and CIDR ranges, IPv4 or IPv6, exempt from everything: never detected, scored, blocked or recorded. Validated at startup, and compared by value. The most effective false-positive control there is |

## `[blocklist]`

| Key | Default | |
| --- | --- | --- |
| `backend` | `"memory"` | `"memory"` per instance, or `"redis"`, sharing `[store.redis]`'s connection (required) |
| `key_prefix` | `"hackerpot:block:"` | for Redis |
| `max_entries` | `100000` | memory only; expired entries swept first, then the soonest-to-expire shed |

### `[blocklist.enforcer]`

See [firewall enforcement](../operations/firewall.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `command` or `webhook` is set | |
| `command` | `""` | a program run through `execFile`, no shell |
| `args` | `[]` | must contain `{ip}`; requires `command` |
| `webhook` | `""` | an http(s) URL; one of `command` or `webhook`, not both |
| `secret` | `""` | signs the webhook body |
| `headers` | `{}` | `[blocklist.enforcer.headers]` |
| `timeout_ms` | `5000` | the block response awaits it |
| `max_per_window` | 50 for a command, 100 for a webhook | past it enforcement is dropped, not queued; `> 0` |
| `window_ms` | `1000` | `> 0` |

## Detectors

Each detector is a `[detectors.<id>]` table taking `enabled`, `score` and `respond_with`, plus its own
options in snake_case. Every option is on [the detectors page](../detection/detectors.md); the list here
is for scanning.

| Section | Default | Own keys |
| --- | --- | --- |
| `[detectors.decoy-path]` | on | `replace_defaults` (false), `disabled` ([]), `seed` (random per start; at least 16 characters), `honeytokens` (true), `[[detectors.decoy-path.decoys]]`; no `score` or `respond_with`. See [seeded secrets](../detection/decoys.md#seeded-secrets) |
| `[detectors.payload-injection]` | on, 10 | `inspect_body` (true), `inspect_headers` |
| `[detectors.ssrf-probe]` | on, 9 | `inspect_body`, `inspect_headers` |
| `[detectors.nosql-injection]` | on, 9 | `inspect_body` |
| `[detectors.prototype-pollution]` | on, 8 | `inspect_body` |
| `[detectors.insecure-deserialization]` | on, 9 | `inspect_body`, `inspect_headers` |
| `[detectors.graphql-abuse]` | on, 7 | `max_depth` (12), `inspect_body` |
| `[detectors.jwt-weakness]` | on, 9 | `inspect_headers` |
| `[detectors.crlf-injection]` | on, 8 | `inspect_headers` |
| `[detectors.web-shell]` | on, 9 | `patterns` (regex list) |
| `[detectors.header-anomaly]` | on, 7 | `flag_missing_host` (true) |
| `[detectors.header-integrity]` | on, 9 | `duplicate_score` (3) |
| `[detectors.target-integrity]` | on, 7 | `weak_score` (3) |
| `[detectors.crawler-verification]` | **off**, 10 | `treat_missing_ptr_as_forgery` (true), `published_ranges` (false), `ranges_refresh_hours` (12, at least 1) |
| `[detectors.trap]` | **off**, 15 | `paths`, `form_fields` ([]), `header_name` |
| `[detectors.host-header-injection]` | on, 6 | `expected_hosts` (hostnames, no port) |
| `[detectors.sensitive-file]` | on, 6 | `patterns` (regex list) |
| `[detectors.open-redirect]` | on, 5 | `params`, `trusted_hosts` |
| `[detectors.suspicious-method]` | on, 6 | `methods` |
| `[detectors.credential-bruteforce]` | on, 9 | `auth_paths` (regex), `window_ms` (60000), `attempt_threshold` (8) |
| `[detectors.path-bruteforce]` | on, 8 | `window_ms` (30000), `unique_path_threshold` (15) |
| `[detectors.path-novelty]` | off, 6 | `window_ms` (60000), `unseen_path_threshold` (5), `walker_threshold` (4), `min_observations` (500), `min_served_paths` (20) |
| `[detectors.scanner-signature]` | on, 6 | `extra_patterns` (regex list), `flag_missing_user_agent` (true) |
| `[detectors.client-anomaly]` | on, 4 | `required_browser_headers` |
| `[detectors.rate-spike]` | on, 4 | `window_ms` (10000), `request_threshold` (60) |
| `[detectors.repeat-actor]` | on, 7 | `distinct_ip_threshold` (3), `window_ms` (600000) |
| `[detectors.ua-rotation]` | **off**, 5 | `window_ms` (10000), `distinct_threshold` (3, 2–16), `max_addresses` (50000) |
| `[detectors.honeytoken]` | on when tokens are listed, 15; the decoys' own secrets are watched regardless (`[detectors.decoy-path] honeytokens`) | `tokens`: strings, or `[[detectors.honeytoken.tokens]]` with `value` and `label` |

**List-valued defaults are documented, not set.** In the shipped file, keys like `inspect_headers`,
`params` and `methods` appear only as commented examples. The library owns the lists; a restated default in
the file would go stale silently the moment the library changed, and the file, which wins, would then run
the old behaviour. **Setting a list replaces it**.

A custom decoy:

```toml
[[detectors.decoy-path.decoys]]
id = "internal-backup"               # required; one sharing a built-in id replaces it
description = "Fake internal backup" # defaults to the id
path = "/internal/backup.sql"        # or pattern = "^/internal/.*\\.sql$"; one, not both
match = "exact"                      # "prefix" or "anywhere" (any depth); path only
score = 9                            # default 5
method = "GET"                       # optional
respond_with = "large-payload"
[detectors.decoy-path.decoys.payload]
status = 200
content_type = "application/sql"
body = "-- nothing here"
# location = "/elsewhere"            # for respond_with = "redirect"
```

See [decoys](../detection/decoys.md).

## `[honeytokens]`

The registry of tokens planted in your own systems. See
[the honeytoken registry](../detection/honeytoken-registry.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | watch the registry's tokens, and serve its routes |
| `backend` | `"file"` | or `"redis"`, sharing `[store.redis]`'s connection between replicas |
| `path` | `"data/honeytokens.jsonl"` | the registry file; written 0600, sealed with the `[store.file]` key when one is set. It holds token material |
| `url_prefix` | `"/t/"` | where URL and document tokens are served; must start and end with `/`. Changing it breaks URL tokens already planted |
| `public_url` | `""` | this honeypot's base URL as a reader of a planted document reaches it; needed for URL and document tokens. Env `HONEYTOKEN_PUBLIC_URL` |
| `dns_zone` | `""` | a DNS zone you own; needed for hostname tokens |
| `database_host` | `""` | the host database tokens name; one of yours |
| `max_tokens` | `10000` | 1–10000 |
| `score` | `15` | points a registered token's use adds; the detection is proof whatever the number |
| `refresh_seconds` | `30` | how often the registry is re-read for tokens `hackerpot tokens` added; 0 never |

## `[reputation]`

Read-only lookups, never on the request path, never proof. See
[reputation lookups](../operations/reputation.md). Enabled with no provider enabled is an error.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `score_bump` | `0` | points a `malicious` verdict adds to an incident something else flagged; 0–5. A block those points alone would cause is refused |
| `cache_size` | `10000` | verdicts held; 1–100000 |
| `ttl_seconds` | `86400` | how long an answer is kept |
| `negative_ttl_seconds` | `21600` | how long "no provider has seen it" is kept |
| `timeout_ms` | `5000` | per lookup; 100–60000 |
| `max_pending` | `200` | lookups waiting for a slot; past it new ones are dropped |

`[reputation.abuseipdb]`:

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `api_key` | `""` | required when enabled; prefer `ABUSEIPDB_API_KEY` |
| `max_age_days` | `90` | 1–365 |
| `malicious_at`, `suspicious_at` | `75`, `25` | confidence of abuse (0–100) for each verdict; `suspicious_at` ≤ `malicious_at` |
| `requests_per_minute` | `30` | at least 1 |
| `daily_quota` | `1000` | per UTC day; 0 leaves only AbuseIPDB's own |

`[reputation.greynoise]`:

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `api_key` | `""` | optional for `community`, required for `enterprise`; prefer `GREYNOISE_API_KEY` |
| `edition` | `"community"` | or `"enterprise"` |
| `requests_per_minute` | `10` | at least 1 |
| `daily_quota` | `50` | per UTC day; 0 leaves only GreyNoise's own |

## Responses

Each response action is a `[responses.<id>]` table with `enabled` (default `true`) plus its options.
**Disabling an action removes it from the registry**; make sure nothing still names it. Every option is on
[the actions page](../responses/actions.md).

| Section | Keys (defaults) |
| --- | --- |
| `[responses.decoy-content]`, `[responses.not-found]`, `[responses.redirect]` | `enabled` only |
| `[responses.block]` | `duration_ms` (900000), `status` (403), `body` ("Forbidden"), `send_retry_after` (true) |
| `[responses.tarpit]` | `delay_ms` ([2000, 8000], a number or a range), `status` (404), `body` ("Not Found"), `escalate` (true), `max_concurrent` (1000) |
| `[responses.drip-feed]` | `chunk_bytes` (1), `interval_ms` (1000), `max_duration_ms` (120000), `status` (200), `max_concurrent` (256) |
| `[responses.large-payload]` | `total_bytes` (52428800), `chunk_bytes` (65536, at least 1), `throttle_ms` (0), `content_type` ("application/octet-stream"), `max_concurrent` (64) |
| `[responses.fake-success]` | `status` (200), `content_type` ("application/json"), `set_session_cookie` (true), `body` |
| `[responses.fake-data]` | `names`, `domain` ("corp.internal"), `rows` (8) |
| `[responses.gzip-bomb]` | `decompressed_bytes` (10485760, at most 256 MB), `content_type` ("text/html; charset=utf-8") |
| `[responses.chaos]` | `statuses` ([500, 502, 503, 504], not empty), `garbage_chance` (0.5, 0–1), `max_garbage_bytes` (4096, at least 64) |
| `[responses.rate-limit]` | `retry_after_seconds` (60), `status` (429), `body` ("Too Many Requests") |

## `[port-scan]`

See [the port-scan sentinel](../protocols/port-scan.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `ports` is set | |
| `ports` | `[]` | listing any enables it |
| `host` | `"0.0.0.0"` | |
| `scan_threshold` | `2` | distinct ports for a sweep |
| `banner` | `"SSH-2.0-OpenSSH_8.4"` | `""` stays silent |
| `max_tracked_ips` | `10000` | `> 0` |
| `retention_ms` | `3600000` | `> 0` |

## Protocol honeypots

All **off by default**. Full descriptions: [SSH](../protocols/ssh.md), [SMTP](../protocols/smtp.md),
[FTP](../protocols/ftp.md), [Telnet](../protocols/telnet.md).

| Key | `[ssh]` | `[smtp]` | `[ftp]` | `[telnet]` |
| --- | --- | --- | --- | --- |
| `enabled` | `false` | `false` | `false` | `false` |
| `port` | `2222` | `2525` | `2121` | `2323` |
| `host` | `"0.0.0.0"` | `"0.0.0.0"` | `"0.0.0.0"` | `"0.0.0.0"` |
| `banner` / `ident` | `ident = "OpenSSH_8.4"` | `"Postfix"` | `"(vsFTPd 3.0.3)"` | `"Ubuntu 22.04.3 LTS"` |
| `hostname` | — | `"mail"` | — | `"srv01"` |
| `max_auth_attempts` | `6` | — | `6` | `3` |
| `drop_above_score` | `0` (never) | `0` | `0` | `0` |
| `max_connections` | `256` | `256` | `256` | `256` |
| `max_session_ms` | `120000` (> 0) | `120000` (> 0) | `120000` (> 0) | `120000` (> 0) |
| `interactive` | `false` | — | `false` | `false` |
| `accept_on_attempt` | `1` (≤ `max_auth_attempts`) | — | `1` | `1` |
| `max_commands` | `100` | — | `100` | `100` |
| `max_command_length` | `4096` | — | `512` | `4096` |
| other | `shell_hostname` ("srv01"), `host_key_files` ([]), `host_keys` ([]) | `local_domains` ([]), `capture_body` (true), `max_body_chars` (2000) | | |

## `[syslog]`

See [alert sinks](../operations/alert-sinks.md#syslog-and-siem).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `host` is set | |
| `host` | `""` | the collector |
| `port` | `514`; `6514` with `protocol = "tls"` | |
| `protocol` | `"udp"` | `"tcp"` (newline-framed) or `"tls"` (RFC 5425, octet-counted); see [over TLS](../operations/alert-sinks.md#over-tls-rfc-5425) |
| `ca` | `""` | tls only: PEM path the collector's certificate is verified against; empty uses Node's roots |
| `cert`, `key` | `""` | tls only: client certificate and key, both or neither |
| `servername` | `""` | tls only: the name the collector's certificate must carry; empty uses `host` |
| `reject_unauthorized` | `true` | tls only: `false` skips verifying the collector, and the startup line says so |
| `format` | `"cef"` | `"cef"`, `"json"`, `"text"`, `"leef"`, `"ecs"` or `"ocsf"`. The two JSON formats need `max_bytes` of at least 2048 |
| `facility` | `13` | 0–23 |
| `severity` | `4` | 0–7 |
| `hostname` | `"hackerpot"` | in the syslog header |
| `redact` | `true` | strip credentials before the incident leaves for the collector |
| `mask_ip` | `false` | send the source address as its network (`/24`, `/48`) rather than in full |
| `min_score` | `0` | |
| `max_bytes` | `1024` | at least 480; at least 2048 with `"ecs"` or `"ocsf"` |
| `include_body` | `false` | |

## SIEM sinks

`[splunk]`, `[kafka]`, `[sentinel]`, `[chronicle]` and `[otel]` share these keys, each with the defaults shown in its own
table where they differ. See [alert sinks](../operations/alert-sinks.md#splunk-http-event-collector).

| Key | Default | |
| --- | --- | --- |
| `format` | `"json"` | what each event holds: `"json"`, `"ecs"` or `"ocsf"` (not `[otel]`, which sends log records) |
| `min_score` | `0` | forward only incidents at or above this total score; proof always passes |
| `redact` | `true` | strip credentials before the incident leaves |
| `mask_ip` | `false` | send the source address as its network |
| `include_body` | `false` | carry the request body (not `[otel]`) |
| `batch_size` | `100` | events per request |
| `flush_ms` | sink-specific | longest an event waits for its batch |
| `max_queued` | `2000` | events waiting at most; past it new events are dropped and counted. At least `batch_size` |
| `timeout_ms` | `10000` | per request; at least 1 |

### `[splunk]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `url` is set | |
| `url` | `""` | the HEC base URL; `/services/collector/event` is appended |
| `token` | `""` | required when enabled; prefer `SPLUNK_HEC_TOKEN` |
| `index` | `""` | empty: the token's default index. `{tenant}` is filled per incident (lowercased, other characters as `_`); an incident with no tenant goes to the default index |
| `source` | `"hackerpot"` | |
| `sourcetype` | `"hackerpot:incident"` | |
| `host` | `""` | empty: left to Splunk |
| `ca` | `""` | PEM CA bundle path; unreadable is a startup error |
| `flush_ms` | `2000` | |

### `[kafka]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `brokers` is set | needs `kafkajs` installed, or the service refuses to start |
| `brokers` | `[]` | `host:port` each |
| `topic` | `"hackerpot-incidents"` | |
| `client_id` | `"hackerpot"` | |
| `acks` | `-1` | `-1` all in-sync replicas, `1` the leader, `0` none |
| `flush_ms` | `1000` | |
| `[kafka.sasl]` `mechanism` | `"none"` | `"plain"`, `"scram-sha-256"` or `"scram-sha-512"`; without TLS the service warns |
| `[kafka.sasl]` `username`, `password` | `""` | both required with a mechanism; prefer `KAFKA_SASL_PASSWORD` |
| `[kafka.ssl]` `enabled` | `false` | |
| `[kafka.ssl]` `ca` | `""` | PEM CA bundle path |
| `[kafka.ssl]` `reject_unauthorized` | `true` | |

### `[sentinel]`

[Microsoft Sentinel](../operations/alert-sinks.md#microsoft-sentinel) through the Azure Monitor
Logs Ingestion API, authenticated with Entra ID client credentials. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `endpoint` is set | |
| `endpoint` | `""` | the data collection endpoint's logs ingestion URL (`https://….ingest.monitor.azure.com`) |
| `dcr_immutable_id` | `""` | the data collection rule's immutable id, `dcr-` and 32 hex digits |
| `stream` | `"Custom-HackerPot_CL"` | the rule's input stream |
| `tenant_id` | `""` | the Entra ID directory (tenant) id |
| `client_id` | `""` | the app registration's client id |
| `client_secret` | `""` | required when enabled; prefer `SENTINEL_CLIENT_SECRET` |
| `authority_url` | `"https://login.microsoftonline.com"` | another cloud's login host (sovereign clouds) |
| `scope` | `"https://monitor.azure.com/.default"` | the token scope |
| `batch_size` | `200` | rows per request; a request is also cut at 1 MB |
| `flush_ms` | `5000` | |

### `[chronicle]`

[Google SecOps (Chronicle)](../operations/alert-sinks.md#google-secops-chronicle) ingestion with a
service account. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `customer_id` is set | |
| `customer_id` | `""` | the Chronicle customer id, a UUID |
| `region` | `"us"` | picks the regional ingestion host: `us`, `europe`, `europe-west2`, `europe-west3`, `europe-west6`, `europe-west9`, `europe-west12`, `asia-southeast1`, `asia-south1`, `asia-northeast1`, `australia-southeast1`, `me-central2`, `me-west1`, `northamerica-northeast2` |
| `endpoint` | `""` | overrides the regional host |
| `credentials_file` | `""` | the service account's JSON key file |
| `client_email`, `private_key` | `""` | the key inline instead of the file; prefer `CHRONICLE_PRIVATE_KEY` |
| `mode` | `"udm"` | `"udm"` sends UDM events; `"unstructured"` sends raw log lines for a parser |
| `log_type` | `""` | required with `"unstructured"`: an upper-case log type such as `"HACKERPOT"` |
| `namespace` | `""` | the asset namespace stamped on each event |
| `batch_size` | `200` | events per request; a request is also cut at 1 MB |
| `flush_ms` | `5000` | |

### `[otel]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `endpoint` is set | |
| `endpoint` | `""` | OTLP/HTTP base URL; `OTEL_EXPORTER_OTLP_ENDPOINT` fills it when empty, without enabling the exporter |
| `headers` | `{}` | `OTEL_EXPORTER_OTLP_HEADERS` fills it when empty |
| `logs` | `true` | incidents as log records |
| `metrics` | `true` | the Prometheus metrics as OTLP metrics |
| `traces` | `false` | spans to `/v1/traces`: request path, protocol sessions, sink deliveries, management requests ([tracing](../operations/alert-sinks.md#traces)) |
| `trace_sample_ratio` | `0.05` | share of ordinary traces kept, 0 to 1; proof incidents and failed deliveries are always kept |
| `trust_traceparent_from` | `[]` | addresses or ranges whose incoming `traceparent` honeypot traffic may continue; everyone else's is only recorded as an attribute |
| `interval_ms` | `60000` | metric push interval; at least 1000 |
| `resource_attributes` | `{}` | added to `service.name = "hackerpot"` and `service.version`; may override them |
| `ca` | `""` | PEM CA bundle path |
| `flush_ms` | `5000` | |

Turning on none of `logs`, `metrics` and `traces` is a startup error.

## Paging and ticketing

`[pagerduty]`, `[opsgenie]`, `[servicenow]` and `[jira]` fold incidents into groups, so a burst opens
one alert or ticket. Each section takes these keys. See [paging and ticketing](../operations/paging.md).
A secret from the environment fills its key but never turns a sink on.

| Key | Default | |
| --- | --- | --- |
| `proof_only` | `true` | only incidents carrying proof open alerts |
| `min_score` | `0` | with `proof_only = false`: the running score an incident needs; proof always passes |
| `high_score` | `40` | running score at which an unproven incident is level `high` rather than `low` |
| `group_by` | `"source_detector"` | one alert per: `"source_detector"`, `"source"`, `"actor"` or `"detector"` |
| `max_per_hour` | `20` | new alerts and follow-ups per hour across every group, then one "N more suppressed" follow-up; `0` no cap |
| `max_updates` | `3` | follow-ups on one open group per `update_window` |
| `update_window` | `"1h"` | a duration; at least 1 second |
| `resolve_after` | `"0"` | resolve a group after this much silence; `"0"` never. At most `group_ttl` |
| `group_ttl` | `"24h"` | forget a group after this much silence; at least 60 seconds |
| `max_groups` | `1000` | groups remembered, least recently seen forgotten first; 1 to 100000 |
| `max_queued` | `100` | requests waiting; past it new ones are dropped and counted. 1 to 10000 |
| `timeout_ms` | `10000` | per request; at least 1 |
| `max_retries` | `3` | attempts per request, with backoff, before it is dropped; 1 to 10 |
| `redact` | `true` | strip credentials from the summaries; bodies and headers are never sent |
| `mask_ip` | `false` | send the source network rather than the address |
| `ca` | `""` | PEM CA bundle path; unreadable is a startup error |

### `[pagerduty]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `routing_key` is set in the file | |
| `routing_key` | `""` | Events API v2 integration key; required when enabled. Prefer `PAGERDUTY_ROUTING_KEY` |
| `url` | `"https://events.pagerduty.com/v2/enqueue"` | `https://events.eu.pagerduty.com/v2/enqueue` for an EU account |
| `severity` | `{ proof = "critical", high = "error", low = "warning" }` | each `"critical"`, `"error"`, `"warning"` or `"info"` |
| `component`, `group` | `""` | payload fields |

### `[opsgenie]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `api_key` is set in the file | |
| `api_key` | `""` | API integration key; required when enabled. Prefer `OPSGENIE_API_KEY` |
| `region` | `"us"` | or `"eu"` |
| `url` | `""` | empty: the region's API |
| `responders` | `[]` | `"team:<name>"`, `"user:<username>"`, `"escalation:<name>"`, `"schedule:<name>"` |
| `tags` | `[]` | at most 20 |
| `priority` | `{ proof = "P1", high = "P2", low = "P3" }` | each `"P1"` to `"P5"` |

### `[servicenow]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `instance` is set | |
| `instance` | `""` | an instance name (`acme`) or a full http(s) URL |
| `username`, `password` | `""` | basic auth; prefer `SERVICENOW_PASSWORD` |
| `client_id`, `client_secret` | `""` | OAuth client credentials, used instead of basic auth; prefer `SERVICENOW_CLIENT_SECRET` |
| `table` | `"incident"` | |
| `assignment_group`, `caller` | `""` | a sys_id or a name each |
| `category` | `"security"` | |
| `urgency` | `{ proof = "1", high = "2", low = "3" }` | each `"1"` to `"3"` |
| `impact` | `{ proof = "2", high = "2", low = "3" }` | each `"1"` to `"3"` |
| `auto_close` | `false` | after `resolve_after`, resolve the incident rather than only add a work note |
| `close_code` | `"Resolved by caller"` | with `auto_close` |

### `[jira]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `base_url` is set | |
| `base_url` | `""` | the site |
| `deployment` | `"cloud"` | `"cloud"` (REST v3, ADF) or `"datacenter"` (REST v2, wiki markup) |
| `email`, `api_token` | `""` | basic auth; prefer `JIRA_API_TOKEN` |
| `pat` | `""` | Data Center personal access token, used instead; prefer `JIRA_PAT` |
| `project` | `""` | a project key such as `"SEC"`; required when enabled |
| `issue_type` | `"Task"` | |
| `labels` | `[]` | no whitespace; `hackerpot` and the group key are always added |
| `priority` | `{}` | priority names per level (`proof`, `high`, `low`); a level left out keeps the project's default |
| `fields` | `{}` | field id = template; see [the page](../operations/paging.md#jira) |
| `auto_close` | `false` | after `resolve_after`, run `close_transition` rather than only comment |
| `close_transition` | `"Done"` | |

## `[[webhooks]]`

Alert webhooks, delivered by the notification hub — which exists whether or not the operator
API does. Same keys as [`[[management.webhooks]]`](#managementwebhooks) below; the difference is
only that these need no REST API standing up over your captured data to reach a chat channel.

```toml
[[webhooks]]
url = "https://hooks.slack.com/services/T000/B000/xxxx"
format = "slack"
min_score = 20
```

Both surfaces work and are delivered together. `[[management.webhooks]]` configured while
`[management]` is disabled delivers nothing, and the service says so at startup. See
[alert sinks](../operations/alert-sinks.md#where-alerts-are-delivered-from).

## `[management]`

See [the management API](../operations/management-api.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `api_keys` or `[[management.keys]]` is set | enabled with no keys (and no `[management.jwt]` or `client_cert_auth_only`) is an error |
| `host` | `"127.0.0.1"` | keep it private |
| `port` | `9500` | |
| `api_keys` | `[]` | full-access keys; `Authorization: Bearer` or `X-API-Key`. Reload on SIGHUP |
| `websocket` | `true` | the `/stream` live feed |
| `webhook_global_max_per_minute` | `0` | cap across all webhooks; `0` unlimited |
| `tls_cert`, `tls_key` | `""` | PEM paths; both set serve HTTPS (and WSS for `/stream`). See [TLS](../operations/management-api.md#tls-and-client-certificates) |
| `tls_ca` | `""` | PEM path client certificates are verified against; required with `client_auth`, refused without it |
| `client_auth` | `"none"` | `"optional"` or `"require"`: ask for, or demand, a client certificate |
| `client_cert_auth_only` | `false` | with `"require"`: a verified certificate replaces the API key, and `api_keys` may be empty |
| `rate_limit` | `0` | experimental: requests per minute per admitted identity without a limit of its own; past it `429` with `Retry-After`. `0` unlimited, at most 1000000. See [request budgets](../operations/management-api.md#request-budgets) |
| `tenant_rate_limit` | `0` | experimental: requests per minute per tenant, shared by every key and token bound to it; `0` unlimited |

Certificate files are read at startup and re-read on SIGHUP without re-binding; changing a path or
`client_auth` needs a restart.

### `[[management.webhooks]]`

See [webhooks](../operations/webhooks.md).

| Key | Default | |
| --- | --- | --- |
| `url` | — | required, http(s) |
| `format` | `"hackerpot"` | `"slack"`, `"discord"` |
| `secret` | — | HMAC-SHA256 signatures |
| `headers` | — | `[management.webhooks.headers]` |
| `min_score` | `0` | |
| `max_retries` | `3` | |
| `timeout_ms` | `10000` | `> 0` |
| `max_in_flight` | `32` | `> 0` |
| `dedupe_window_seconds` | off | |
| `throttle_window_seconds`, `max_per_window` | off | both or neither; each `> 0` |
| `omit_body` | `false`; `true` for slack and discord | |
| `redact` | `true` | |
| `anomalies` | `true` | |
| `oplog` | `false` | also deliver [operator log](../operations/operator-log.md) entries |
| `tenants` | — | deliver only incidents of these tenants; no anomalies or operator log entries then (`anomalies = true` or `oplog = true` with it is an error) |

### `[[management.keys]]`

Named keys that read only what their scopes allow. See
[scoped keys](../operations/management-api.md#scoped-keys). Reload on SIGHUP.

| Key | Default | |
| --- | --- | --- |
| `name` | — | required, unique; 1–64 of letters, digits, `.`, `_`, `-`. What logs record |
| `key` | — | the secret |
| `key_sha256` | — | or its SHA-256 as 64 hex digits; not both. Or neither, with `MANAGEMENT_KEY_<NAME>` set |
| `scopes` | — | required: `incidents:read`, `stats:read`, `ioc:read`, `metrics:read`, `policy:read`, `policy:write`, `admin` |
| `expires` | — | ISO-8601; refused from then on, warned at startup and on reload |
| `tenants` | — | read only these tenants' incidents; routes that cannot be narrowed refuse the key. See [tenants](../operations/management-api.md#tenants) |
| `rate_limit` | `[management] rate_limit` | experimental: this key's requests per minute; `0` unlimited |

### `[management.jwt]`

Experimental. Bearer tokens from the identity provider, accepted beside the keys. See
[bearer tokens](../operations/management-api.md#bearer-tokens-from-your-identity-provider). Changing
it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `issuer` is set | |
| `issuer` | `""` | the `iss` every token must carry, exactly |
| `audience` | `[]` | a string or a list; a token's `aud` must name one. Required |
| `jwks_url` | `""` | the provider's signing keys; `https`, or `http` on loopback. Required |
| `algorithms` | `[]` (`RS256`, `ES256`, `EdDSA`) | any of `RS256`–`RS512`, `PS256`–`PS512`, `ES256`–`ES512`, `EdDSA`; `none` and `HS*` are refused. FIPS mode drops `EdDSA`, and refuses it listed |
| `clock_skew_seconds` | `60` | 0 to 600 |
| `max_lifetime_seconds` | `86400` | tokens living longer (`exp` - `iat`) are refused; 60 to 604800 |
| `subject_claim` | `"sub"` | who the token is for; recorded as `jwt:<subject>` |
| `scope_claims` | `["scope", "scp"]` | claims whose values are looked up in `[management.jwt.scopes]`; dotted paths reach nested claims |
| `tenant_claims` | `[]` | claims whose values are looked up in `[management.jwt.tenants]`; set, a token must map to a tenant |
| `jwks_refresh_seconds` | `3600` | how long the key set is kept; 60 to 86400 |
| `jwks_timeout_ms` | `5000` | deadline on one key-set fetch; 100 to 30000 |
| `rate_limit` | `[management] rate_limit` | requests per minute per subject; `0` unlimited |
| `[management.jwt.scopes]` | — | claim value = list of scopes it grants. At least one entry |
| `[management.jwt.tenants]` | — | claim value = list of tenants it binds to; `"*"` for every tenant |

## `[dashboard]`

The operator dashboard: served by `hackerpot serve` when enabled, reading the engine directly, or by
`hackerpot dashboard` on its own, reading a management API. See [the dashboard](../operations/dashboard.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | serve it from `hackerpot serve` |
| `host` | `"127.0.0.1"` | anything but loopback requires authentication, or `auth = "none"` |
| `port` | `9501` | |
| `base_path` | `"/"` | |
| `title` | `"hackerpot"` | |
| `instance` | `""` | the deployment's name; empty uses the hostname |
| `username`, `password` | `""` | basic auth; both required. Prefer `DASHBOARD_USERNAME` / `DASHBOARD_PASSWORD` |
| `token` | `""` | at least 16 random characters; `Authorization: Bearer` or `?token=`. Prefer `DASHBOARD_TOKEN` |
| `auth` | inferred | `"basic"`, `"token"`, `"oidc"`, `"saml"`, `"forward_auth"` or `"none"`; write `"none"` only when something in front authenticates. `"oidc"`, `"saml"` and `"forward_auth"` need their section below, and each section is refused under another mode |
| `role` | `"admin"` | the username/password or token account's [role](../operations/dashboard.md#roles): `"viewer"`, `"analyst"` or `"admin"`. Refused with any other auth mode |
| `tenants` | — | the tenants that account reads; leave out for every tenant. Basic and token auth only; never empty |
| `refusal` | `"unauthorized"` | `"not-found"` or `"close"` to conceal the page; must be `"unauthorized"` with basic auth |
| `allowed_hosts` | `[]` | extra `Host` names to answer (the DNS-rebinding check); the public name behind a proxy |
| `allowed_clients` | `[]` | addresses or CIDRs allowed at all, checked before authentication |
| `redact_credentials` | `true` | hide `Authorization`, `Cookie`, API-key headers and password fields from the page |
| `mask_ip` | `false` | show addresses as their `/24` or `/48` |
| `hide` | `[]` | sections withheld on the server: `overview`, `incidents`, `statistics`, `sessions`, `actors`, `intel`, `fleet`, `honeytokens` |
| `public_url` | `""` | where operators reach the dashboard; [paging and ticketing](../operations/paging.md) alerts link to the incident here. http(s) |
| `management_url` | `""` | for `hackerpot dashboard`: the management API to read |
| `management_api_key` | `""` | its key; prefer `DASHBOARD_MANAGEMENT_API_KEY` |
| `management_ca` | `""` | PEM path the management API's certificate is verified against; https URLs only |
| `management_cert`, `management_key` | `""` | PEM paths: a client certificate for a management API with `client_auth`; both or neither |
| `source_timeout_ms` | `5000` | with `[[dashboard.sources]]`: longest one sensor may take to answer one read before it is left out of that answer and marked degraded. 1 to 60000 |
| `max_concurrent_sources` | `4` | sensors asked at once. 1 to 32 |

### `[[dashboard.sources]]`

For `hackerpot dashboard`: several sensors' management APIs read as one. When present,
`management_url` is not used; `--source name=url` on the command line replaces the list. At most 32.
See [Running many sensors](../operations/fleet.md#one-dashboard-for-the-fleet).

| Key | Default | |
| --- | --- | --- |
| `name` | required | shown on every row read from it and on the Fleet screen; lowercase letters, digits, `_` and `-`, at most 32 characters, each name once |
| `management_url` | required | `http` or `https` |
| `api_key` | `""` | its key; prefer `DASHBOARD_SOURCE_<NAME>_API_KEY` (the name upper-cased, `-` as `_`). A source left without a key is a startup error naming the variable |
| `tenants` | — | the tenants this source holds; for viewers bound to tenants, see [dashboard sources](../operations/multi-tenancy.md#dashboard-sources) |

### `[dashboard.controls]`

What viewers may do beyond reading. Each is off unless granted. See
[the dashboard](../operations/dashboard.md).

| Key | Default | |
| --- | --- | --- |
| `test_request` | `false` | run a pasted request through the detectors; a dry run, nothing recorded |
| `preview_policy` | `false` | replay the incidents the page holds against a candidate rule set |
| `edit_policy` | `false` | replace the running policy from the page; needs authentication (`auth = "none"` is an error). A SIGHUP that changes `[policy]` puts the file's policy back. With [`[policy.change]`](#policychange) `require_approval`, an apply becomes a proposal |
| `triage` | `false` | change incident status and owner, comment, and acknowledge in bulk (analyst and admin roles); needs `[triage] enabled`. Also every write on the Cases screen when `[cases]` is on |
| `suppress` | `false` | create and remove suppressions (admin role); needs `[triage] enabled` and authentication |
| `retire_honeytokens` | `false` | retire a planted token from the Honeytokens screen; admin role only, and needs authentication |

### `[dashboard.oidc]`

Single sign-on against an OpenID Connect provider, used when `auth = "oidc"`. Validated at load by
the dashboard's own rules. See [single sign-on](../operations/single-sign-on.md).

| Key | Default | |
| --- | --- | --- |
| `provider` | `"generic"` | `"authentik"` pins authentik's scopes and `groups` claim; explicit keys win |
| `issuer` | `""` | required with `auth = "oidc"`; exactly as the provider publishes it (authentik's ends in `/`); `https` except on loopback |
| `client_id` | `""` | required |
| `client_secret` | `""` | prefer `DASHBOARD_OIDC_CLIENT_SECRET`; empty for a public client |
| `redirect_uri` | `""` | required; this dashboard's `<base_path>/auth/callback`. `https` gives a `Secure`, `__Host-` cookie; `http` only on loopback |
| `scopes` | `[]` | empty sends `openid`, `profile`, `email`; `openid` is always sent |
| `token_endpoint_auth` | `""` | empty picks `client_secret_basic` with a secret and `none` without; or `client_secret_post` |
| `role_claim` | `""` | the claim holding groups, as a dotted path; empty means `groups` |
| `default_role` | `"none"` | the role of somebody whose groups match nothing; `"none"` refuses them |
| `allowed_domains` | `[]` | admit only verified email addresses in these domains |
| `required_claims` | `{}` | claims that must hold a value, e.g. `{ email_verified = "true" }` |
| `post_logout_redirect_uri` | `""` | where the provider returns the browser after signing out; empty means the dashboard |
| `session_idle_ms` | `1800000` | a session ends after this long without a request |
| `session_max_ms` | `43200000` | and after this long however busy; also how long a removed group membership keeps working |
| `max_sessions` | `1000` | past it the oldest session ends |
| `clock_skew_ms` | `60000` | tolerance on `exp`, `iat`, `nbf` |
| `discovery_ttl_ms` | `3600000` | how long discovery and the provider's keys are cached |

`[dashboard.oidc.roles]` maps provider groups to roles: `admin`, `analyst`, `viewer`, each a list of
group names, all `[]` by default. The strongest match wins.

`[dashboard.oidc.tenants]` maps tenant ids (or `"*"`, every tenant) to group names. With any entry,
somebody in none of its groups is refused. See [tenants](../operations/single-sign-on.md#tenants).

### `[dashboard.saml]`

Experimental. Single sign-on against a SAML 2.0 identity provider, used when `auth = "saml"`.
Validated at load by the dashboard's own rules; the metadata file and certificate files are read when
the dashboard starts. See [SAML 2.0](../operations/single-sign-on.md#saml-20).

| Key | Default | |
| --- | --- | --- |
| `idp_metadata_url` | `""` | the identity provider's metadata, `https` except on loopback; fetched at the first sign-in and every `metadata_ttl_ms` |
| `idp_metadata_file` | `""` | or the metadata as a file, read at startup; not both |
| `idp_entity_id` | `""` | without metadata, required with the next two; with it, picks the entity and must match |
| `idp_sso_url` | `""` | the HTTP-Redirect single sign-on URL; overrides the metadata's |
| `idp_certificates` | `[]` | signing certificates, PEM text or PEM file paths; given, they replace (pin) the metadata's. RSA of 2048 bits or more, or EC P-256 |
| `sp_entity_id` | `""` | required: this dashboard's entity id, the Audience the assertion must name |
| `acs_url` | `""` | required: this dashboard's `<base_path>/auth/saml/acs`. `https` gives `Secure`, `__Host-` cookies; `http` only on loopback |
| `name_attribute` | `""` | the attribute holding the name people read; empty uses the NameID |
| `email_attribute` | `"email"` | |
| `groups_attribute` | `"groups"` | the attribute the roles and tenants read |
| `name_id_format` | `""` | the NameIDPolicy Format asked for; empty asks for none in particular |
| `default_role` | `"none"` | the role of somebody whose groups match nothing; `"none"` refuses them |
| `want_assertions_signed` | `false` | require the Assertion itself to be signed, not only the Response |
| `session_idle_ms` | `1800000` | |
| `session_max_ms` | `43200000` | also capped by the assertion's `SessionNotOnOrAfter` |
| `max_sessions` | `1000` | |
| `clock_skew_ms` | `60000` | tolerance on the validity windows; at most `300000` |
| `metadata_ttl_ms` | `3600000` | how long fetched metadata is trusted; a failed refresh keeps the copy in use |

`[dashboard.saml.roles]` and `[dashboard.saml.tenants]` take the same tables as
`[dashboard.oidc.roles]` and `[dashboard.oidc.tenants]`, read from `groups_attribute`.

### `[dashboard.scim]`

Experimental. SCIM 2.0 provisioning at the dashboard's `<base_path>/scim/v2`. With it enabled, an
`oidc`, `saml` or `forward_auth` sign-in needs a provisioned, active user, and deactivation ends
sessions at once. Refused with any other `auth`. See [SCIM provisioning](../operations/scim.md).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `token` | `""` | the bearer token, 32 characters or more, or a secret reference; prefer `DASHBOARD_SCIM_TOKEN` |
| `token_sha256` | `""` | or the token's SHA-256 in hex, so the file never holds it; not both |
| `store` | `"memory"` | `"memory"`, `"file"` or `"redis"` (`[store.redis]`, shared between dashboards) |
| `path` | `"data/scim.json"` | the file for `store = "file"`, written with mode 0600 |
| `max_users` | `10000` | at most 100,000 |
| `max_groups` | `1000` | at most 10,000 |
| `max_members` | `10000` | members in one group; at most 100,000 |

### `[dashboard.forward_auth]`

Identity from a reverse proxy that has already signed the person in, used when
`auth = "forward_auth"`. See [forward auth](../operations/single-sign-on.md#forward-auth-behind-a-proxy-that-signs-people-in).

| Key | Default | |
| --- | --- | --- |
| `trusted_proxies` | `[]` | required with `auth = "forward_auth"`: the only peers whose identity headers are believed. Anybody else is refused |
| `user_header` | `"x-authentik-username"` | |
| `email_header` | `"x-authentik-email"` | the name when the user header is empty |
| `groups_header` | `"x-authentik-groups"` | |
| `groups_separator` | `"\|"` | authentik's; `","` for Authelia and oauth2-proxy |
| `default_role` | `"none"` | |

`[dashboard.forward_auth.roles]` takes the same `admin`, `analyst`, `viewer` lists, and
`[dashboard.forward_auth.tenants]` the same table as `[dashboard.oidc.tenants]`.

## `[metrics]`

A listener that serves the Prometheus exposition at one path, plus the `/health` and `/ready`
probes: no captured data, no API key. See [metrics](../operations/metrics.md#a-listener-for-metrics-only)
and [probes without the management API](../operations/metrics.md#probes-without-the-management-api).
Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `host` | `"127.0.0.1"` | |
| `port` | `9502` | |
| `path` | `"/metrics"` | must start with `/`; everything but it, `/health` and `/ready` is a 404. Set to one of those two, the metrics win |
| `allowed_clients` | `[]` | addresses or CIDRs allowed to scrape (and probe); others are disconnected unanswered. Empty allows any peer that reaches the bind |
| `tls_cert`, `tls_key`, `tls_ca`, `client_auth` | `""`, `""`, `""`, `"none"` | as in [`[management]`](#management); see [over TLS](../operations/metrics.md#over-tls-with-scraper-certificates) |

## `[oplog]`

The [operator log](../operations/operator-log.md): reloads, policy edits, refused keys, start and
stop, hash-chained. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `path` is set | enabled with no path is an error |
| `path` | `""` | the live JSONL file |
| `max_bytes` | `16777216` | rotate past this; `0` never rotates, otherwise at least `65536` |
| `keep` | `10` | rotated files kept; `0` keeps every one |
| `syslog` | `true` | also send each entry to the `[syslog]` collector, when one is configured |
| `ship` | `false` | experimental: also send each entry whole, with `seq`, `hash` and `prev`, to the `[splunk]` and `[kafka]` sinks. See [shipping](../operations/operator-log.md#shipping-to-a-siem) |

### `[oplog.anchor]`

Experimental. The chain head time-stamped by an RFC 3161 authority. See
[anchoring](../operations/operator-log.md#anchoring-with-a-time-stamping-authority).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `tsa_url` is set | needs `[oplog] path` |
| `tsa_url` | `""` | the authority's URL, `http` or `https` |
| `ca_file` | `""` | PEM bundle the authority's certificate chains to. Required |
| `interval` | `"1h"` | between anchors; `0` only on demand (`hackerpot oplog anchor`), otherwise at least 60 seconds |
| `policy` | `""` | a policy OID to ask for; empty leaves it to the authority |
| `timeout_ms` | `10000` | deadline on one request; 100 to 60000 |

## `[security]`

Process-wide cryptographic posture. Experimental. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `fips` | `false` | [FIPS mode](../operations/fips.md): refuse to start unless Node's OpenSSL runs a FIPS provider, and use only approved algorithms (TLS 1.2+ with AES-GCM and NIST curves, no EdDSA ID tokens, no MISP feed, HMAC secrets of at least 14 bytes). `HACKERPOT_FIPS=1` turns it on too |

## `[triage]`

[Incident triage](../operations/triage.md): status, owner and comments on incidents and cases, and
expiring suppressions. Off by default. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | turns on the triage routes, the dashboard controls that need it, and suppression matching |
| `store` | `"memory"` | `memory`, `file` or `redis`; `redis` needs `[store.redis]` |
| `path` | `"data/triage.jsonl"` | the append-only file for `store = "file"`; sealed with the `[store.file]` key when `encrypt` is on |
| `max_records` | `10000` | records kept, at most `100000`; closed records are evicted first |
| `max_comments` | `50` | comments per record, at most `200` |
| `max_comment_chars` | `2000` | characters per comment, at most `4000` |
| `max_suppressions` | `200` | live suppressions, at most `1000` |
| `max_suppression_days` | `90` | the longest expiry a suppression may have, at most `365` |
| `retention` | `0` | drop records not updated for this long (`"30d"`); `0` keeps them |
| `refresh_seconds` | `10` | how often suppressions are re-read and expired ones swept, `1` to `3600` |

## `[cluster]`

[Several replicas](../operations/high-availability.md) sharing `[store.redis]`: one replica holds a
lease and runs the once-only jobs, and the paging sinks keep their groups in Redis. Off by default;
`enabled = true` without `[store.redis]` is refused. Experimental. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | coordinate through `[store.redis]`: the leader lease, and shared paging groups |
| `lease_ms` | `15000` | how long the lease lasts without renewal, `1000` to `300000`; a crashed leader is replaced within `lease_ms + renew_ms` |
| `renew_ms` | `5000` | how often the leader renews and the others poll; at least `200` and at most half of `lease_ms` |
| `replica_id` | `""` | this replica's name in the lease and in log lines; empty uses the host name, process id and a random suffix. `HACKERPOT_REPLICA_ID` overrides it |
## `[change_control]`

[Change control](../operations/change-control.md): a reload or a start whose file changes a
protected area keeps that area's approved values until a second admin approves. Off by default.
Experimental. The section is itself always protected, and changing it needs a restart once approved.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | hold changes to the protected areas for approval |
| `state_path` | `"data/change-control.json"` | the approved values, pending changes and recent decisions; written whole, mode 0600. Must not be empty |
| `areas` | every area | `auth`, `blockpush`, `privacy`, `rules`, `cluster`, `stores`, `oplog`; see [protected areas](../operations/change-control.md#protected-areas) |
| `approvers_min` | `1` | approvals from people other than the proposer, `1` to `5`; one more while a change is unclaimed |
| `pending_ttl` | `"7d"` | how long a change waits before it expires; at least a minute |
| `alert_after` | `"24h"` | after this long a pending change counts in `hackerpot_change_pending_overdue` |
| `break_glass` | `false` | let a proposer approve their own change, with a note, recorded as break-glass |

## `[access]`

[Time-limited access](../operations/change-control.md#time-limited-access): elevation of a
management identity's scopes, approved by another admin, expiring on its own. Off by default; needs
`[management]`. Experimental. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | serve `/access/grants` and honour approved grants |
| `state_path` | `"data/access-grants.json"` | requests and grants, mode 0600. Must not be empty |
| `max_duration` | `"4h"` | longest grant a request may ask for, `1m` to `24h` |
| `request_ttl` | `"1h"` | how long a request waits for approval, `1m` to `7d` |
## `[backup.drill]`

[Restore drills](../operations/backup.md#automated-restore-drills): the newest bundle restored into a
scratch directory, an isolated service started on it, checked and timed. Off by default;
`hackerpot backup drill` runs one on demand either way. Experimental. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | drill on `schedule` in the service, on the cluster leader only; needs `dir` |
| `dir` | `""` | where bundles are; the newest `*.jsonl` / `*.jsonl.gz` with a backup header is drilled |
| `schedule` | `"7d"` | between scheduled drills; `0` only on demand (and then `enabled` is refused), otherwise at least `"1h"` |
| `scratch` | `""` | where each scratch restore is made, in a new directory removed afterwards; empty is the system temp directory |
| `rto_seconds` | `0` | recovery time objective: restore plus time-to-ready must stay under it; a duration such as `"15m"`; `0` is not checked |
| `rpo_seconds` | `0` | recovery point objective: the drilled bundle must be younger than it; `0` is not checked |
| `ready_timeout` | `"2m"` | how long the isolated service may take to answer `/ready`; 5 seconds to 1 hour |

## `[cases]`

[Case management](../operations/cases.md): explicit cases kept in the triage store, with
response-time targets per severity, escalation of a breach, and assignment rules. Off by default;
needs `[triage] enabled`. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | turns on the `/cases` routes, the dashboard's Cases screen, target checks and the rules |
| `max_cases` | `5000` | cases the triage store keeps, at most `100000`; closed cases are evicted first |
| `max_incidents` | `500` | incidents one case holds, at most `5000`; past it an add is refused |
| `max_timeline` | `200` | timeline events one case keeps, `10` to `2000`; the oldest rotate out and are counted |
| `check_seconds` | `60` | how often targets are checked, `1` to `3600` (a duration such as `"1m"` works) |
| `max_queue` | `1000` | recorded incidents waiting for the rules, at most `100000`; past it they skip the rules and are counted |

### `[cases.sla.<severity>]`

One table per severity: `low`, `medium`, `high`, `critical`. Counted from when the case was opened.

| Key | Default | |
| --- | --- | --- |
| `acknowledge` | `0` | time for the case to leave `new` (`"15m"`); `0` is no target; at most `"90d"` |
| `resolve` | `0` | time for it to be resolved or closed as a false positive; `0` is no target; never shorter than `acknowledge` |

### `[cases.escalation]`

Who is told about a breach, once per breach.

| Key | Default | |
| --- | --- | --- |
| `webhook_url` | `""` | POSTed `{"type":"case-sla-breach","breach":{…}}`; may be a secret reference |
| `webhook_secret` | `""` | signs it like the incident webhooks (`X-Hackerpot-Signature`, `-V2`); may be a secret reference |
| `timeout_ms` | `10000` | per attempt, `100` to `120000`; three attempts |
| `paging` | `[]` | paging sinks by name: `pagerduty`, `opsgenie`, `servicenow`, `jira`; each must be enabled |
| `max_per_hour` | `30` | escalations per hour across every case, `0` to `10000`; past it a breach is recorded and counted, not sent |

### `[cases.sync]`

[Ticket sync](../operations/cases.md#ticket-sync): keeps a case and a Jira issue or ServiceNow
record in step both ways. Needs `[cases] enabled`. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | at least one of the systems below must be enabled too |
| `poll_seconds` | `0` | poll for changes this often, `30` to `3600`; `0` relies on webhooks alone. Only the cluster leader polls |
| `webhook_window_seconds` | `300` | a webhook whose timestamp is further than this from now is refused, `30` to `3600` |
| `max_queue` | `1000` | pushes waiting at most, `1` to `100000`; past it a push is dropped and counted |
| `max_retries` | `3` | attempts per push, `1` to `10` |

### `[cases.sync.jira]` and `[cases.sync.servicenow]`

Keys both share:

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `open_at` | `"off"` | open a ticket for a case once its severity reaches this (`low` … `critical`); `"off"` links only by hand |
| `comments` | `true` | carry comments both ways |
| `webhook_secret` | `""` | verifies inbound webhooks; at least 16 characters; may be a secret reference. Required when `poll_seconds = 0` |
| `users` | `{}` | case owner → remote user (Jira account id or ServiceNow `sys_id`), one remote user per owner |
| `timeout_ms` | `10000` | per request, `100` to `120000` |
| `ca` | `""` | PEM CA bundle path |
| `inbound` | the stock workflow | remote status → case status |
| `outbound` | the stock workflow | case status → remote status |

`[cases.sync.jira]`:

| Key | Default | |
| --- | --- | --- |
| `base_url` | `""` | required when enabled |
| `deployment` | `"cloud"` | `"cloud"` (REST v3) or `"datacenter"` (REST v2) |
| `email`, `api_token` | `""` | Cloud credentials |
| `pat` | `""` | a Data Center personal access token instead |
| `project` | `""` | the project key new issues go to |
| `issue_type` | `"Task"` | |
| `labels` | `[]` | added to `hackerpot` and `hackerpot-case-<id>` |
| `webhook_auth` | `"hmac"` | `"hmac"` (`X-Hub-Signature`) or `"jwt"` (a Connect app's HS256 token) |

`[cases.sync.servicenow]`:

| Key | Default | |
| --- | --- | --- |
| `instance` | `""` | the instance name or its URL; required when enabled |
| `username`, `password` | `""` | basic auth |
| `client_id`, `client_secret` | `""` | OAuth client credentials instead |
| `table` | `"incident"` | |
| `assignment_group` | `""` | |
| `category` | `"security"` | |
| `comment_field` | `"work_notes"` | `"work_notes"` or `"comments"` |
| `close_code` | `"Resolved by caller"` | sent with a resolved or closed state |

### `[[cases.rules]]`

Assignment rules, first match wins. A rule must give at least one criterion.

| Key | Default | |
| --- | --- | --- |
| `name` | required | unique; letters, digits, `_`, `.`, `-`, at most 64 characters |
| `detector` | `[]` | any of the incident's detectors is one of these |
| `site` | `[]` | the sensor's site is one of these |
| `sensor_tag` | `[]` | any of the sensor's tags is one of these |
| `tenant` | `[]` | the sensor's tenant is one of these |
| `min_score` | `0` | the incident's running score is at least this |
| `severity` | `"medium"` | the case's severity |
| `owner`, `group` | `""` | the case's owner and assignee group |
| `tags` | `[]` | the case's tags, at most 20 |
| `group_by` | `"source"` | `source`, `actor` or `rule`: which matches share one open case |
| `title` | `""` | the case title; empty is `<name>: <what it grouped on>` |

## `[secrets]`

Where [secret references](#secret-references) are read from. Nothing here is used until a value is
written as a reference. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `refresh_seconds` | `0` | re-read every reference this often and apply what changed (management keys, webhook and sink credentials, dashboard credentials in place; the rest reported as needing a restart). 0 is off; otherwise at least 60. A duration such as `"15m"` is accepted |
| `timeout_ms` | `5000` | deadline on each provider call, 100–60000 |

### `[secrets.vault]`

| Key | Default | |
| --- | --- | --- |
| `address` | `""` | `https://vault.internal:8200`; falls back to `VAULT_ADDR` |
| `namespace` | `""` | Vault Enterprise namespace; falls back to `VAULT_NAMESPACE` |
| `ca_file` | `""` | PEM bundle for the Vault's certificate; falls back to `VAULT_CACERT` |
| `auth` | `"token"` | `"token"`, `"approle"` or `"kubernetes"` |
| `token` | `""` | for `token`: a literal, `file:` or `env:`; falls back to `VAULT_TOKEN` |
| `auth_mount` | `""` | where the auth method is mounted; empty is its default path |
| `role_id`, `secret_id` | `""` | for `approle`, both required; `secret_id` may be `file:` or `env:` |
| `role` | `""` | for `kubernetes`, required |
| `jwt_file` | `"/var/run/secrets/kubernetes.io/serviceaccount/token"` | for `kubernetes` |

### `[secrets.aws]`

| Key | Default | |
| --- | --- | --- |
| `region` | `""` | falls back to `AWS_REGION`, then `AWS_DEFAULT_REGION`; an ARN's own region wins |
| `endpoint` | `""` | Secrets Manager endpoint override (a VPC endpoint); empty is the regional default |
| `sts_endpoint` | `""` | STS endpoint override, for web identity |
| `kms_endpoint` | `""` | experimental. KMS endpoint override for `[store.file] kms = "aws-kms:…"`; empty is `https://kms.<key region>.amazonaws.com` |
| `imds_endpoint` | `"http://169.254.169.254"` | the instance metadata service |
| `credentials` | `"auto"` | `"auto"` (environment, then web identity, then IMDSv2), `"env"`, `"web-identity"` or `"imds"` |

### `[secrets.gcp]`

| Key | Default | |
| --- | --- | --- |
| `credentials_file` | `""` | a service-account JSON key; falls back to `GOOGLE_APPLICATION_CREDENTIALS`, then the metadata server |
| `endpoint` | `"https://secretmanager.googleapis.com"` | |
| `metadata_endpoint` | `"http://metadata.google.internal"` | |
| `kms_endpoint` | `"https://cloudkms.googleapis.com"` | experimental. Cloud KMS, for `[store.file] kms = "gcp-kms:…"`; a regional endpoint (`https://cloudkms.<location>.rep.googleapis.com`) keeps calls in the key's location |

### `[secrets.azure]`

| Key | Default | |
| --- | --- | --- |
| `auth` | `"managed-identity"` | `"managed-identity"`, `"client-credentials"` or `"workload-identity"` |
| `tenant_id`, `client_id` | `""` | fall back to `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` |
| `client_secret` | `""` | for `client-credentials`; a literal, `file:` or `env:`; falls back to `AZURE_CLIENT_SECRET` |
| `vault_suffix` | `"vault.azure.net"` | a sovereign cloud's suffix, such as `vault.azure.cn` |
| `endpoint` | `""` | a vault URL template containing `{vault}`, for a private endpoint |
| `authority` | `"https://login.microsoftonline.com"` | |
| `imds_endpoint` | `"http://169.254.169.254"` | |
| `federated_token_file` | `""` | for `workload-identity`; falls back to `AZURE_FEDERATED_TOKEN_FILE` |

## `[residency]`

Experimental. With `region` set, loading refuses a configuration that sends data to an endpoint
not declared in that region; an endpoint written as a secret reference is checked once resolved.
See [data residency](../operations/residency.md).

| Key | Default | |
| --- | --- | --- |
| `region` | `""` | a short lower-case region name: `eu`, `uk`, `ch`, `us`, `ca`, `au`, `jp`… Empty is off |
| `allowed_hosts` | `[]` | hosts, or `.suffix`es, declared to be in `region` |
| `hosts` | `{}` | host or `.suffix` → region, such as `{ "acme.atlassian.net" = "eu" }`; the most specific entry wins, and it wins over what a host name says |
| `exceptions` | `[]` | sections allowed to send outside the region on purpose, warned about instead of refused: `store.redis`, `store.elastic`, `store.clickhouse`, `store.file.kms`, `syslog`, `splunk`, `kafka`, `otel`, `webhooks`, `management.webhooks`, `pagerduty`, `opsgenie`, `servicenow`, `jira`, `reputation.abuseipdb`, `reputation.greynoise`, `blockpush.cloudflare`, `blockpush.aws`, `blockpush.azure`, `secrets.vault`, `secrets.aws`, `secrets.gcp`, `secrets.azure` |
| `exceptions` | `[]` | sections allowed to send outside the region on purpose, warned about instead of refused: `store.redis`, `store.elastic`, `store.file.kms`, `syslog`, `splunk`, `kafka`, `otel`, `webhooks`, `management.webhooks`, `pagerduty`, `opsgenie`, `servicenow`, `jira`, `reputation.abuseipdb`, `reputation.greynoise`, `blockpush.cloudflare`, `blockpush.aws`, `blockpush.azure`, `archive.s3`, `archive.gcs`, `archive.azure`, `secrets.vault`, `secrets.aws`, `secrets.gcp`, `secrets.azure` |
| `tenant_regions` | `{}` | tenant → region, replacing `region` on a sensor whose `[sensor] tenant` is listed |
| `private_is_local` | `true` | loopback, private and link-local addresses count as in the region |

`allowed_hosts` or `exceptions` without a region (or `tenant_regions`) is an error, since nothing
would be checked.
## `[blockpush]`

[Block push](../responses/block-push.md): proven attackers onto your own edge's blocklists, with
expiry, a size ceiling and optional four-eyes approval. Experimental, off by default. Changing it
needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | enabled with no connector enabled is an error, and so is a connector enabled under a disabled `[blockpush]` |
| `dry_run` | `false` | decide and log everything, call no vendor |
| `require_proof` | `true` | push only hits with a proof (`certain`) detection |
| `min_score` | `0` | the address's cumulative score must reach this too |
| `ttl` | `86400` | seconds (or `"24h"`) an entry stays after its latest hit; at least 60 |
| `max_entries` | `5000` | entries per list, at most `100000` and the vendor's own ceiling (Cloudflare list and AWS IP set 10000, Azure rule 600); past it the oldest sighting is removed first |
| `max_calls_per_minute` | `30` | vendor calls per connector, 1–600 |
| `never_block` | `[]` | addresses and CIDRs never pushed, besides the special-use ranges built in and the `[allowlist]` |
| `skip_crawlers` | `true` | never push inside a published crawler range (when the crawler-verification detector loads them) |
| `require_approval` | `false` | hold candidates until `approvers_min` key names other than the proposer approve |
| `approvers_min` | `1` | 1–5 |
| `approval_ttl` | `86400` | a candidate not approved in this long expires; an address rejected or unblocked is held back as long. At least 60 |
| `max_pending` | `1000` | candidates queued, at most `10000`; past it new ones are dropped and counted |
| `batch_size` | `100` | addresses per vendor call, 1–1000 (and the vendor's own batch limit) |
| `flush_interval_ms` | `5000` | 1000–600000 |
| `max_attempts` | `5` | failed calls before a batch is dropped and logged, 1–20 |
| `timeout_ms` | `10000` | per vendor call, 1000–60000 |
| `state_path` | `""` | a 0600 file holding the entries and their expiry, so a restart still removes what it added |

The policy keys (`dry_run`, `require_proof`, `min_score`, `ttl`, `max_entries`,
`max_calls_per_minute`) can be set again in each connector section below, overriding these.

### `[blockpush.cloudflare]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `mode` | `"list"` | `"list"` (items on an account IP list; needs `account_id` and `list_id`) or `"access_rules"` (one IP Access Rule per address; needs `zone_id` or `account_id`) |
| `api_token` | `""` | required when enabled; a secret reference is best; falls back to `CLOUDFLARE_API_TOKEN` |
| `account_id`, `list_id`, `zone_id` | `""` | |
| `endpoint` | `"https://api.cloudflare.com/client/v4"` | |

### `[blockpush.aws]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | credentials from [`[secrets.aws]`](#secretsaws) |
| `region` | `""` | falls back to `[secrets.aws] region`, then `AWS_REGION`; must be `us-east-1` or empty with `CLOUDFRONT` |
| `scope` | `"REGIONAL"` | or `"CLOUDFRONT"` |
| `ip_set_name`, `ip_set_id` | `""` | required when enabled |
| `ip_set_v6_name`, `ip_set_v6_id` | `""` | an IPv6 set, both or neither; without one IPv6 addresses are skipped |
| `endpoint` | `""` | a VPC endpoint or a test server |

### `[blockpush.azure]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | token from [`[secrets.azure]`](#secretsazure), for Resource Manager |
| `kind` | `"front-door"` | or `"application-gateway"` |
| `subscription_id`, `resource_group`, `policy_name` | `""` | required when enabled |
| `rule_name` | `"HackerpotBlock"` | letters and digits, starting with a letter |
| `priority` | `90` | 1–100 for Application Gateway |
| `endpoint` | `"https://management.azure.com"` | a sovereign cloud's Resource Manager |

### `[blockpush.edl]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | serves `GET /blockpush/edl.txt` (scope `edl:read`); needs `[management]` |
| `secret` | `""` | HMAC-SHA256 key for `X-Hackerpot-Signature`; at least 14 bytes in FIPS mode |

## `[holds]`

[Legal holds](../operations/legal-holds.md): named hits kept out of retention, the archive tier's
expiry, erasure and rekey. Experimental, off by default.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | turns on `/holds` (admin only), `hackerpot holds`, and the hold checks in every store |
| `path` | `"data/holds.json"` | the holds, a 0600 JSON file shared by the service and the CLI; re-read every 30 seconds. Required when enabled |

## `[archive]`

The [archive tier](../operations/archive.md): the file store's rolled segments uploaded to object
storage, each with a signed, chained manifest. Experimental, off by default. Needs `[store.file]`
with `max_bytes` above 0. Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | |
| `provider` | `"s3"` | `"s3"` (and S3-compatible), `"gcs"` or `"azure"` |
| `prefix` | `"hackerpot/"` | prepended to every key; letters, digits, `.`, `_`, `-`, `/`, ending in `/` |
| `signing_key` | `""` | PEM private key the manifests are signed with: Ed25519, ECDSA P-256 or P-384 (ECDSA only in FIPS mode). Required when enabled; a secret reference is best |
| `verify_keys` | `[]` | further PEM public keys `archive verify` trusts, at most 16 |
| `state_path` | `""` | the chain head and what was uploaded; empty is `<[store.file] path>.archive.json`. Without it the head is read back from the bucket |
| `max_queue` | `1000` | segments queued for upload, 1–100000; past it a segment waits for the next scan |
| `max_attempts` | `8` | attempts per segment, 1–50 |
| `retry_base_ms` | `2000` | first backoff, doubling to at most 5 minutes; 100–600000 |
| `scan_interval` | `60` | seconds (or `"1m"`) between scans for segments not yet uploaded; 5 seconds to 1 day |
| `max_pending_segments` | `50` | segments kept past `max_archives` while they wait; past it they are pruned and counted lost |
| `delete_local` | `false` | delete a segment once uploaded, unless held |
| `expire_after` | `0` | seconds after upload an object (never a manifest) is deleted, unless held or under write-once retention; 0 keeps them. Not shorter than `[archive.write_once] retain` |
| `object_legal_hold` | `false` | place and release the vendor's legal hold on objects an active hold covers; needs `[holds]` |
| `timeout_ms` | `60000` | per request, 1000–600000 |
| `max_object_bytes` | `1073741824` | the largest object read back, 1 MiB to 4 GiB |
| `ca_file` | `""` | PEM CA bundle for an endpoint behind a private CA |

### `[archive.write_once]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | S3 Object Lock, Cloud Storage object retention or Azure immutability on every object and manifest; the bucket must have it enabled |
| `mode` | `"governance"` | or `"compliance"`: nobody can shorten it, the account's root included |
| `retain` | `0` | seconds (or `"365d"`); at least 1 day when enabled |

### `[archive.s3]`

| Key | Default | |
| --- | --- | --- |
| `bucket` | `""` | required with `provider = "s3"` |
| `region` | `""` | falls back to `[secrets.aws] region`, then `AWS_REGION`, then `us-east-1` with an `endpoint` |
| `endpoint` | `""` | a MinIO or other S3-compatible URL; empty is AWS |
| `path_style` | `false` | `https://endpoint/bucket/key`; MinIO wants it |
| `access_key_id`, `secret_access_key` | `""` | both or neither; neither uses the [`[secrets.aws]`](#secretsaws) credential chain |

### `[archive.gcs]`

| Key | Default | |
| --- | --- | --- |
| `bucket` | `""` | required with `provider = "gcs"`; the token comes from [`[secrets.gcp]`](#secretsgcp) |
| `endpoint` | `"https://storage.googleapis.com"` | |

### `[archive.azure]`

| Key | Default | |
| --- | --- | --- |
| `account`, `container` | `""` | required with `provider = "azure"` |
| `endpoint` | `""` | empty is `https://<account>.blob.core.windows.net` |
| `account_key` | `""` | base64 storage account key, for SharedKey signing |
| `sas_token` | `""` | a SAS token instead of the key; one of the two is required |

## `[rules]`

[Rule packs](../detection/rules-as-code.md): signed, declarative detection rules loaded at startup.
Experimental. Reloads on `SIGHUP`.

| Key | Default | |
| --- | --- | --- |
| `packs` | `[]` | pack directories or `.tar`/`.tgz` files, at most 32 |
| `signers` | `[]` | trusted PEM public keys, as paths or inline PEM: Ed25519, ECDSA P-256 or P-384 (ECDSA only in FIPS mode). Required when `packs` is set, unless `allow_unsigned` |
| `allow_unsigned` | `false` | load packs with no signature; for a lab |

## `[playbooks]`

[Response playbooks](../responses/playbooks.md): ordered steps kept as TOML files, started by
recorded incidents and run off the request path. Experimental. Off by default; changing the section
needs a restart. Every step a playbook names is checked against this configuration at startup (a
case step needs `[cases]`, a page step an enabled sink, a webhook step a host in `webhook_hosts`).

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | enabled with no `files` is an error |
| `files` | `[]` | playbook files, or directories of `.toml` files, at most 64 |
| `state_path` | `""` | where runs are kept between restarts (mode 0600); empty is memory only. With `[cluster]` on, runs live in `[store.redis]` instead |
| `max_runs_per_minute` | `30` | runs started per minute across every playbook, 1 to 6000; the rest are dropped and counted |
| `max_concurrent` | `4` | runs advanced at once, 1 to 64 |
| `max_active` | `1000` | unfinished runs held, 1 to 10000 |
| `max_runs` | `1000` | finished runs kept for the API, 10 to 100000 |
| `max_queue` | `1000` | incidents waiting to be matched, 1 to 100000 |
| `approvers_min` | `1` | approvals from distinct named keys before a gated step runs, 1 to 10 |
| `approval_ttl` | `"24h"` | how long a gated step waits before its run expires, 60 s to 30 days |
| `resume_in_flight` | `false` | retry a step that was running when the process stopped, instead of marking its run `interrupted` |
| `webhook_hosts` | `[]` | hosts (`host` or `host:port`) a webhook step may POST to; empty loads no webhook step |
| `escalation_paging` | `[]` | paging sinks a run is escalated to when a step with `on_failure = "escalate"` fails; each must be enabled |
| `tick_ms` | `1000` | how often runs are started and advanced, 100 to 60000 |
## `[compliance]`

The signed [auditor evidence bundle](../operations/compliance.md#the-evidence-bundle). Experimental.
Changing it needs a restart.

| Key | Default | |
| --- | --- | --- |
| `signing_key_file` | `""` | PEM private key that signs each bundle: Ed25519, or ECDSA P-256/P-384 (ECDSA only in FIPS mode) |
| `hmac_secret` | `""` | HMAC-SHA256 key used when `signing_key_file` is empty; at least 32 characters, or a secret reference. The auditor needs the same key to verify |
| `backup_paths` | `[]` | backup bundle files or directories, read for backup recency; at most 32 |
| `max_backup_age` | `"7d"` | the newest backup older than this fails the backup control; `0` does not check |
| `max_key_age` | `"90d"` | a management key not added or re-keyed for this long fails the key-rotation control; `0` does not check |
| `serve` | `false` | serve `GET /compliance/evidence` (scope `admin`) on the management API; needs `[management] enabled` and a signing key |
## `[kits]`

[Deception kits](../detection/deception-kits.md): signed, versioned decoy content, installed into a
store and activated by version. Experimental. The section itself needs a restart; the store's active
set is read again on every `SIGHUP`.

| Key | Default | |
| --- | --- | --- |
| `enabled` | `false` | serve the store's active kits and answer the `/kits` routes |
| `dir` | `"data/kits"` | the store: one directory per installed version, and `kits.json` with the active set and history |
| `signers` | `[]` | trusted PEM public keys, as paths or inline PEM: Ed25519, ECDSA P-256 or P-384 (ECDSA only in FIPS mode). Required when `enabled`, unless `allow_unsigned` |
| `allow_unsigned` | `false` | install and serve kits with no signature; for a lab |

## Deprecated keys

A key on its way out keeps working until the major release that removes it: it is rewritten to its
replacement as the file is read, and the service logs a `warning` (`what` is `config.deprecated`)
naming the replacement and the removal version; `check` and `config` print it on stderr. Setting a
deprecated key and its replacement together is an error. None are deprecated today. See
[stability](../start/stability.md#deprecation) for the process.

---

## A worked example

```toml
[server]
port = 4004
trust_proxy = true                # only because a proxy we control fronts this listener

[policy]
block_threshold = 30              # a stricter ladder than 40 / 15
tarpit_threshold = 10

[store.file]
path = "/data/hits.jsonl"
max_bytes = 134217728
max_archives = 10

[detectors.path-bruteforce]
unique_path_threshold = 25
window_ms = 20000

[detectors.rate-spike]
enabled = false                   # too noisy behind our CDN

[detectors.honeytoken]
tokens = ["AKIA_HACKERPOT_HONEYTOKEN_DEMO"]

[[detectors.decoy-path.decoys]]
id = "internal-backup"
description = "Fake internal backup endpoint"
path = "/internal/backup.sql"
score = 9
respond_with = "large-payload"

[responses.tarpit]
delay_ms = [3000, 12000]

[port-scan]
ports = [2222, 8022, 9200]

[management]
api_keys = ["a-long-random-string"]

[[management.webhooks]]
url = "https://hooks.slack.com/services/T000/B000/xxxx"
format = "slack"
min_score = 40
dedupe_window_seconds = 300
```

## Sharing a config with a library deployment

The loader is exported, so a middleware deployment can share one file with a standalone one:

```ts
import { HoneypotEngine, buildHoneypotConfig, createMiddleware, loadConfig } from "@osqd/hackerpot";

const config = loadConfig({ path: "./hackerpot.toml" });   // file, then environment overrides
const built = buildHoneypotConfig(config, (hit) => console.warn("[honeypot]", hit.ip), (error, source) => console.error(source, error.message));
const engine = new HoneypotEngine(built.config);

app.use(createMiddleware(engine));
```

| Function | |
| --- | --- |
| `loadConfig({ path?, cwd?, env?, applyEnv? })` | discover, parse, validate, apply the environment |
| `loadConfigFile(path)`, `parseConfigText(text, source)`, `parseConfig(raw, source)` | the steps separately |
| `defaultConfig()` | the built-in defaults, identical to the shipped file |
| `describeConfig(config)` | the redacted JSON `hackerpot config` prints |
| `buildHoneypotConfig(config, onHit?, onError?, shared?)` | a complete `HoneypotConfig`: detectors, responses, policy, store, blocklist, allowlist, windows, shadow set, service tokens, audit. Returns `{ config, store, describe, blocklistDescribe, ingestTarget?, close }` |
| `buildDetectors`, `buildResponseActions`, `buildPolicy`, `buildAudit`, `createStore`, `createBlocklist` | the pieces |
| `policyFromSpec(policy)` | the policy one `[policy]` (or a stored version) describes; `buildPolicy` is this over a whole config |
| `createPolicyChanges(config, deps)`, `policyApprovalNotices(config)` | the policy change controller `[policy.change]` describes, and why approval cannot work in this deployment |
| `createManagementServer`, `createSyslogSink`, `createPortScanSentinel`, `createSmtpHoneypot`, `createSshHoneypot`, `createFtpHoneypot`, `createTelnetHoneypot` | the listeners a config enables, or `undefined` |
| `buildDashboardOptions(config)`, `buildDashboardSource(config, overrides)` | the dashboard |
| `planReload(running, next)` | what a reload would apply and refuse |
| `loadResolvedConfig({ path?, cwd?, env?, onWarning? })` | `loadConfig` and then `resolveConfigSecrets`: the config with every [secret reference](#secret-references) read |
| `resolveConfigSecrets(config, { previous?, resolver?, env? })` | reads the references in a loaded config; returns `{ config, resolved, kept, warnings }`. With `previous`, a failed read keeps that config's value for the key |
| `checkSecretReferences(config)` | what `hackerpot secrets check` prints: each reference by key, read once, never the value |
| `SecretResolver` | the providers for one `[secrets]` section, reused between passes so logins are cached |
| `ConfigError` | what every validation failure throws |

`buildHoneypotConfig` opens connections (Redis, the file store), so call `built.close()` on shutdown.
`loadConfig` returns references as written; a library deployment that uses them calls
`loadResolvedConfig` instead, before building anything.

## Related

- [Environment variables](environment.md) — the overrides
- [The command line](../testing/cli.md) — `config` and `check`
- [Runtime changes](../operations/runtime-changes.md) — what reloads
- [Privacy and data governance](../operations/privacy.md) — `[privacy]`, retention and encryption
- [Secrets and key rotation](../operations/secrets.md) — references, providers and rotation runbooks
