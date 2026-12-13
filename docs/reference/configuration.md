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
  redacted. `hackerpot check` also serves every response action once. See [the CLI](../testing/cli.md).

## Sections at a glance

| Section | Controls | Reloads on SIGHUP |
| --- | --- | --- |
| [`[sensor]`](#sensor) | this sensor's id, site and tags, stamped on every incident | no |
| [`[server]`](#server) | the attacker-facing HTTP listener | no |
| [`[logging]`](#logging) | log format and detail | yes |
| [`[engine]`](#engine) | windows, detector deadline, shadow detectors | `shadow_detectors` only |
| [`[audit]`](#audit) | the traffic audit | no |
| [`[service_tokens]`](#service_tokens) | secrets that exempt your monitors | yes |
| [`[policy]`](#policy) | the escalation thresholds | yes |
| [`[store.*]`](#stores) | memory, file, Redis, Elasticsearch | no |
| [`[privacy]`](#privacy) | pseudonymised addresses in what is stored and sent | no |
| [`[intel]`](#intel) | peer IOC feeds | feeds and limits; not `enabled`, `enforce` |
| [`[intel.export]`](#intelexport) | publishing STIX, TAXII and MISP | no |
| [`[allowlist]`](#allowlist) | addresses exempt from everything | yes |
| [`[blocklist]`](#blocklist) | where blocks live, and firewall enforcement | no |
| [`[detectors.*]`](#detectors) | one table per detector | yes |
| [`[responses.*]`](#responses) | one table per response action | yes |
| [`[port-scan]`](#port-scan) | the port-scan sentinel | no |
| [`[smtp]`, `[ssh]`, `[ftp]`, `[telnet]`](#protocol-honeypots) | the protocol honeypots | no |
| [`[syslog]`](#syslog) | forwarding to a SIEM | no |
| [`[splunk]`](#splunk) | Splunk HTTP Event Collector | no |
| [`[kafka]`](#kafka) | a Kafka topic (needs the optional `kafkajs`) | no |
| [`[otel]`](#otel) | OpenTelemetry logs and metrics over OTLP/HTTP | no |
| [`[management]`](#management) | the operator API and webhooks | keys only |
| [`[[webhooks]]`](#webhooks) | alert webhooks, delivered with or without the operator API | no |
| [`[markers]`](#markers) | the signed marker handed to whoever probes (middleware mode) | no |
| [`[dashboard]`](#dashboard) | the operator dashboard | no |
| [`[oplog]`](#oplog) | the operator log | no |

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
| `path` | `""` | the JSONL log; setting it enables the store |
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

### `[store.redis]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `url` is set | |
| `url` | `""` | setting it enables the store |
| `key_prefix` | `"hackerpot:"` | |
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

## `[privacy]`

Off by default. See [privacy and data governance](../operations/privacy.md).

| Key | Default | |
| --- | --- | --- |
| `pseudonymize` | `false` | replace source addresses with keyed tokens (`ph:…`) in everything the stores persist |
| `key` | `""` | the HMAC key, at least 16 characters; required with `pseudonymize` (or `PRIVACY_KEY`). Replicas sharing data must share it |
| `scope` | `["stores"]` | add `"sinks"` to send tokens to syslog and webhooks too; must include `"stores"` |
| `keep_prefix_v4` | `0` | leading IPv4 bits kept in clear before the token (`24` → `ph:203.0.113.0/24~…`); 0–32 |
| `keep_prefix_v6` | `0` | the same for IPv6; 0–128 |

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

`[splunk]`, `[kafka]` and `[otel]` share these keys, each with the defaults shown in its own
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
| `index` | `""` | empty: the token's default index |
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

### `[otel]`

| Key | Default | |
| --- | --- | --- |
| `enabled` | `true` when `endpoint` is set | |
| `endpoint` | `""` | OTLP/HTTP base URL; `OTEL_EXPORTER_OTLP_ENDPOINT` fills it when empty, without enabling the exporter |
| `headers` | `{}` | `OTEL_EXPORTER_OTLP_HEADERS` fills it when empty |
| `logs` | `true` | incidents as log records |
| `metrics` | `true` | the Prometheus metrics as OTLP metrics |
| `interval_ms` | `60000` | metric push interval; at least 1000 |
| `resource_attributes` | `{}` | added to `service.name = "hackerpot"` and `service.version`; may override them |
| `ca` | `""` | PEM CA bundle path |
| `flush_ms` | `5000` | |

Turning on neither `logs` nor `metrics` is a startup error.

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
| `enabled` | `true` when `api_keys` or `[[management.keys]]` is set | enabled with no keys is an error |
| `host` | `"127.0.0.1"` | keep it private |
| `port` | `9500` | |
| `api_keys` | `[]` | full-access keys; `Authorization: Bearer` or `X-API-Key`. Reload on SIGHUP |
| `websocket` | `true` | the `/stream` live feed |
| `webhook_global_max_per_minute` | `0` | cap across all webhooks; `0` unlimited |
| `tls_cert`, `tls_key` | `""` | PEM paths; both set serve HTTPS (and WSS for `/stream`). See [TLS](../operations/management-api.md#tls-and-client-certificates) |
| `tls_ca` | `""` | PEM path client certificates are verified against; required with `client_auth`, refused without it |
| `client_auth` | `"none"` | `"optional"` or `"require"`: ask for, or demand, a client certificate |
| `client_cert_auth_only` | `false` | with `"require"`: a verified certificate replaces the API key, and `api_keys` may be empty |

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

### `[[management.keys]]`

Named keys that read only what their scopes allow. See
[scoped keys](../operations/management-api.md#scoped-keys). Reload on SIGHUP.

| Key | Default | |
| --- | --- | --- |
| `name` | — | required, unique; 1–64 of letters, digits, `.`, `_`, `-`. What logs record |
| `key` | — | the secret |
| `key_sha256` | — | or its SHA-256 as 64 hex digits; not both. Or neither, with `MANAGEMENT_KEY_<NAME>` set |
| `scopes` | — | required: `incidents:read`, `stats:read`, `ioc:read`, `metrics:read`, `admin` |
| `expires` | — | ISO-8601; refused from then on, warned at startup and on reload |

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
| `auth` | inferred | `"basic"`, `"token"`, `"oidc"`, `"forward_auth"` or `"none"`; write `"none"` only when something in front authenticates. `"oidc"` and `"forward_auth"` need their section below, and each section is refused under another mode |
| `role` | `"admin"` | the username/password or token account's [role](../operations/dashboard.md#roles): `"viewer"`, `"analyst"` or `"admin"`. Refused with any other auth mode |
| `refusal` | `"unauthorized"` | `"not-found"` or `"close"` to conceal the page; must be `"unauthorized"` with basic auth |
| `allowed_hosts` | `[]` | extra `Host` names to answer (the DNS-rebinding check); the public name behind a proxy |
| `allowed_clients` | `[]` | addresses or CIDRs allowed at all, checked before authentication |
| `redact_credentials` | `true` | hide `Authorization`, `Cookie`, API-key headers and password fields from the page |
| `mask_ip` | `false` | show addresses as their `/24` or `/48` |
| `hide` | `[]` | sections withheld on the server: `overview`, `incidents`, `statistics`, `sessions`, `actors`, `intel`, `fleet` |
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

### `[dashboard.controls]`

What viewers may do beyond reading. Each is off unless granted. See
[the dashboard](../operations/dashboard.md).

| Key | Default | |
| --- | --- | --- |
| `test_request` | `false` | run a pasted request through the detectors; a dry run, nothing recorded |
| `preview_policy` | `false` | replay the incidents the page holds against a candidate rule set |
| `edit_policy` | `false` | replace the running policy from the page; needs authentication (`auth = "none"` is an error). A SIGHUP reload puts the file's policy back |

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

`[dashboard.forward_auth.roles]` takes the same `admin`, `analyst`, `viewer` lists.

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
| `createManagementServer`, `createSyslogSink`, `createPortScanSentinel`, `createSmtpHoneypot`, `createSshHoneypot`, `createFtpHoneypot`, `createTelnetHoneypot` | the listeners a config enables, or `undefined` |
| `buildDashboardOptions(config)`, `buildDashboardSource(config, overrides)` | the dashboard |
| `planReload(running, next)` | what a reload would apply and refuse |
| `ConfigError` | what every validation failure throws |

`buildHoneypotConfig` opens connections (Redis, the file store), so call `built.close()` on shutdown.

## Related

- [Environment variables](environment.md) — the overrides
- [The command line](../testing/cli.md) — `config` and `check`
- [Runtime changes](../operations/runtime-changes.md) — what reloads
- [Privacy and data governance](../operations/privacy.md) — `[privacy]`, retention and encryption
