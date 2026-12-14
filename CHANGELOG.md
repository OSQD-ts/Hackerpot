# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Versions are published by
[the release workflow](CONTRIBUTING.md#releasing).


## [Unreleased]

### Added

- **Scoped, named, expiring management API keys.** `[[management.keys]]` takes a `name`, the secret as `key`
  or as `key_sha256` (or from `MANAGEMENT_KEY_<NAME>`), `scopes` (`incidents:read`, `stats:read`,
  `ioc:read`, `metrics:read`, `admin`) and an optional `expires`. A valid key outside its scopes is answered
  `403`, distinct from the `401` for a wrong or expired key, and only the latter counts toward the
  failed-auth backoff. Every key is held as a SHA-256 digest and compared in constant time against all of
  them. Routes map to scopes through `ManagementServer.routes`; a route mapped to none needs `admin`.
  `api_keys` keep working as full-access keys.
- **Management keys reload on SIGHUP.** Revoking a key no longer needs a restart; the rest of `[management]`
  still does. Expired keys are named at startup and on every reload that touches them.
- **`hackerpot_management_refused_total{reason}`** counts refused management calls as `unauthenticated`,
  `expired`, `forbidden` or `throttled`, each present from the first scrape.
- **The operator log.** `[oplog] path` turns on an append-only JSONL record of startup, shutdown, every
  SIGHUP reload with what it changed, policies applied from the dashboard, dashboard sign-ins and sign-outs,
  access and erasure requests (naming the token when pseudonymising), and refused management keys, dashboard
  sign-ins and controls (ten a minute in full, then a summary). Each entry carries the SHA-256 of the one
  before it; `hackerpot oplog verify` finds an edited, inserted, removed or reordered entry. Rotated by size
  (`max_bytes`, `keep`), forwarded to `[syslog]` (`syslog = true`) and to webhooks with `oplog = true`, and
  readable at `GET /oplog` with the `admin` scope. `OperatorLog`, `FileOperatorLog` and `verifyOperatorLog`
  are exported so other features can record through it.
- **The dashboard signs people in through your identity provider.** `auth = "oidc"` (`auth: { oidc }`) runs
  the OpenID Connect authorization code flow with PKCE, state and nonce, using `node:crypto` and `fetch`
  only. It checks the ID token's signature against the provider's JWKS (RSA, RSA-PSS, ECDSA, Ed25519; never
  `none` or an HMAC), along with its issuer, audience, authorized party, lifetime and nonce, and refetches
  rotated keys at most once a minute. Sessions are kept on the server with idle and absolute timeouts and a
  cap, behind an `HttpOnly`, `SameSite=Lax`, `__Host-` cookie, with a CSRF token on every write. Sign-out
  ends the provider's session too when it offers an end-session endpoint. Works with authentik's
  per-application issuer (trailing slash included), Keycloak, Okta and Entra ID; see [single
  sign-on](docs/operations/single-sign-on.md).
- **Forward auth behind authentik's proxy outpost, oauth2-proxy or Authelia.** `auth = "forward_auth"` reads
  the user, email and groups from the headers a signing-in proxy sets (authentik's `X-authentik-*`,
  pipe-separated groups, by default), only from `trusted_proxies`. A request from any other peer is refused
  rather than admitted anonymously, and the headers are size-bounded.
- **Roles: viewer, analyst, admin.** A role narrows `[dashboard.controls]` per person and is enforced on the
  server for every control route. A viewer's `POST` to a control is a `403` naming the role. Roles are
  mapped from the provider's groups (`role_claim`, dotted paths such as `realm_access.roles`; `[roles]`
  tables; `default_role`, refuse by default). They can also be set on the Basic or token account with
  `role`, or returned by an `authorize` hook as `{ name, role }`. The header shows who is signed in, their
  role and a sign-out button.
- **`onAccess`, an audit hook for the dashboard.** It reports sign-ins, sign-outs, refused sign-ins and
  refused controls with the identity. The service logs each as a `dashboard-access` line, and
  `dashboardAccessLine` gives embedders the same line.
- **Syslog over TLS.** `[syslog] protocol = "tls"` ships incidents encrypted, framed by octet counting as
  RFC 5425 requires, on port 6514 unless `port` says otherwise. `ca`, `cert` and `key` name PEM files (read
  at startup, where an unreadable or mismatched one stops the service with the key named, and again on
  SIGHUP), `servername` sets the name the collector's certificate must carry, and the floor is TLS 1.2. A
  handshake that has not finished within 10 seconds is given up and its messages counted as dropped, like a
  collector that is down. `reject_unauthorized = false` is accepted for a first test and marked `CERTIFICATE
  NOT VERIFIED` on the startup line. Plain `tcp` keeps its newline framing.
- **HTTPS and client certificates for the management API and the metrics listener.** `tls_cert` and
  `tls_key` serve HTTPS (and `wss://` for the live feed); `client_auth = "optional" | "require"` asks for a
  client certificate verified against `tls_ca`. A certificate is needed in addition to the API key;
  `client_cert_auth_only = true` lets it replace the key. Certificates are re-read on SIGHUP and swapped in
  without re-binding (`tls-reload`, or `tls-reload-failed` keeping the loaded one). Also
  `MANAGEMENT_TLS_CERT`, `MANAGEMENT_TLS_KEY`, `MANAGEMENT_TLS_CA` and `MANAGEMENT_CLIENT_AUTH`.
- **The dashboard reads an https management API.** `[dashboard] management_ca`, `management_cert` and
  `management_key` (`--management-ca`, `--management-cert`, `--management-cert-key`;
  `DASHBOARD_MANAGEMENT_CA`, `DASHBOARD_MANAGEMENT_CERT`, `DASHBOARD_MANAGEMENT_CERT_KEY`), and
  `managementApiSource({ tls })` in code. `hackerpot dashboard` falls back to `https://` for a local
  `[management]` that serves TLS.
- **ECS, LEEF and OCSF.** `[syslog] format` takes `"leef"` (QRadar LEEF 2.0, `^` declared as the delimiter),
  `"ecs"` (Elastic Common Schema 8.x) and `"ocsf"` (an OCSF 1.x Detection Finding), and `[logging] format`
  takes `"ecs"`. Each escapes for its own format and clips every free-text field, and the two JSON formats
  are clipped until the whole syslog line fits, so what arrives always parses; they need `max_bytes` of at
  least 2048. `ecsDocument`, `ecsFormat`, `leefFormat`, `ocsfEvent` and `ocsfFormat` are exported. The
  fields are mapped side by side, with CEF, in [field mappings](docs/reference/field-mappings.md).
- **`[store.elastic] schema = "ecs"`.** Writes Elastic Common Schema documents and installs a matching index
  template (`ECS_INDEX_MAPPINGS`, `ecsIndexTemplate`), so Kibana's security views read the index without an
  ingest pipeline. Reads decode both layouts, so the dashboard works either way. The default stays
  `"native"`.
- **Splunk HTTP Event Collector, Kafka and OpenTelemetry sinks.** `[splunk]` posts batches to
  `/services/collector/event` (token from `SPLUNK_HEC_TOKEN`); `[kafka]` produces to a topic through
  `kafkajs`, an optional peer dependency the service names at startup if it is missing; `[otel]` exports
  incidents as OTLP log records and the Prometheus metrics as OTLP metrics over HTTP/JSON, with no SDK, and
  reads `OTEL_EXPORTER_OTLP_ENDPOINT`/`_HEADERS` as fallbacks that never switch it on. Each has a bounded
  queue that drops new events past `max_queued`, retries a failing batch three times with backoff and then
  drops it, applies the same redaction and `min_score` as syslog, and reports each outage once. All are off
  by default.
- **`hackerpot_sink_sent_total`, `hackerpot_sink_dropped_total{sink,reason}` and `hackerpot_sink_queued`.**
  Every sink's deliveries and losses, syslog's included, on `/metrics` and in the OTLP push.
- **Threat-intel export: STIX 2.1, TAXII 2.1 and MISP** (`[intel.export]`). This sensor's own observations,
  per source address, as a STIX 2.1 bundle (an `indicator` valid until last seen plus
  `indicator_ttl_seconds`, a `sighting` with first/last seen and count, `indicates` relationships to the
  ATT&CK techniques a detector honestly evidences, TLP 2.0 marking, default TLP:AMBER), a MISP event
  (`ip-src` attributes, `to_ids` only at or above `to_ids_score`, TLP and detector tags) and a static MISP
  feed. Every id is a name-based UUID derived from `sensor_name`, so a re-export updates the same objects
  instead of duplicating them. Only first-hand observations are published: addresses ingested from a feed
  are never recorded as hits, so they never appear in an export. See [intel
  export](docs/operations/intel-export.md).
- **A read-only TAXII 2.1 server on the management API** (`[intel.export] taxii = true`, off by default):
  discovery, one API root, the `hackerpot-indicators` collection, objects and manifest with `added_after`,
  `limit` (at most 1000) and `next` paging, `match[type]`/`match[id]`, the `X-TAXII-Date-Added-*` headers,
  406 on an unsupported `Accept` and 405 on any write. Same listener, keys and failed-auth limit as every
  other route.
- **`GET /misp/event.json`** on the management API: the MISP event, `?min_score=` to filter.
- **`hackerpot export --format stix|misp|misp-feed [--min-score N] [--out <file|dir>]`**: the same documents
  written from the configured store; `misp-feed` writes `manifest.json`, `<uuid>.json` and `hashes.csv` for
  a MISP feed subscription.
- **`collectObservations`, `buildStixBundle`, `buildMispEvent`, `buildMispFeed`, `handleTaxii` and
  `DETECTOR_ATTACK_TECHNIQUES`** in the public API, for publishing from your own store or listener.
- **A readiness probe that tells a load balancer when not to route here.** `GET /ready` on the management
  API, and on the `[metrics]` listener for deployments without one, answers 200 or 503 with a status and,
  per check, a name and pass or fail: config loaded, every enabled listener bound, the store reachable, and
  not shutting down. It is unauthenticated like `/health` and says nothing else: no address, host or error
  text. The store check is the new optional `HitStore.ping()` (Redis `PING`, a `HEAD` on the Elasticsearch
  index; memory and file stores are always ready), cached for five seconds so a probe can never become load
  on the store. On `SIGTERM` the probe turns 503 before any listener closes, so traffic drains first.
  `/health` stays liveness only.
- **`hackerpot healthcheck`, and the image uses it.** The container's `HEALTHCHECK` used to be a TCP
  connect, which could not see a store outage or a shutdown. It now probes `/ready` on whichever of the
  management API and the metrics listener is enabled, falling back to the same TCP connect when neither is,
  with nothing in the image but Node and never a request to the honeypot listener itself. Exit 0 ready, 1
  not.
- **A Helm chart and plain Kubernetes manifests.** `deploy/helm/hackerpot` runs the service non-root on a
  read-only root filesystem with every capability dropped and seccomp `RuntimeDefault`. The honeypot ports
  and the operator ports (metrics, management, dashboard) go on separate Services, and a NetworkPolicy keeps
  the operator ports unreachable from the public side. Liveness probes `/health`, readiness `/ready`. Config
  and Secret checksums roll the pods. The chart refuses to render more than one replica without a shared
  Redis, because each replica would otherwise judge an attacker on its fraction of the traffic and never
  block it. `deploy/kubernetes/hackerpot.yaml` is the chart rendered with its defaults, for clusters without
  Helm.
- **Signed images, SBOMs and verifiable releases.** Every pushed image (release tags and `edge`) carries
  BuildKit's SBOM and full (`mode=max`) provenance, is signed by digest with cosign keyless signing, and has
  a signed CycloneDX SBOM attestation. Each GitHub release gets the npm package's CycloneDX SBOM, and the
  publish workflow now refuses to release over a dependency whose registry signature does not verify. The
  commands to check all of it are under "Verifying a release" in the Docker guide.
- **Pseudonymised addresses at rest.** `[privacy] pseudonymize = true` replaces every source address the
  file, Redis and Elasticsearch stores persist with a keyed token (`ph:` and 16 base32 characters of
  HMAC-SHA256), the same token for the same address on every replica sharing the key. Detection, scoring,
  the blocklist and the firewall keep working on real addresses in memory; score lookups key by the token.
  `scope = ["stores", "sinks"]` sends tokens to syslog and webhooks too, and `keep_prefix_v4` /
  `keep_prefix_v6` keep the network in clear. The IOC feed still lists real addresses for tokens this
  process wrote, because its consumers are firewalls. `hackerpot privacy pseudonym <ip>` prints the token
  for a known address. See [privacy](docs/operations/privacy.md), including what it does not cover.
- **Retention by age in every store.** `retention = "30d"` in `[store.memory]`, `[store.redis]` (an atomic,
  bounded sweep of the hit log; score keys expire within the period) and `[store.elastic]` (a bounded
  `_delete_by_query`, or with `ilm = true` an ILM policy for your template). Sweeps never run on the request
  path and log `kind: "retention"`.
- **Access and erasure requests.** `GET` and `DELETE /privacy/subjects/:ip` on the management API (`admin`
  scope), and `hackerpot privacy export|erase <ip>` offline, find one address in every configured store,
  including rotated and compressed file archives, and either export or remove it with a per-store report.
  Erasure also clears the running process's memory of the address; the blocklist is left alone. Each request
  is logged as `kind: "privacy"` and recorded in the operator log, naming the token rather than the address
  when pseudonymising. Stores of your own take part through the optional `HitStore.exportSubject` /
  `eraseSubject`.
- **Encryption at rest for the file store.** `[store.file] encrypt = true` seals each line with AES-256-GCM
  (`HIT_LOG_KEY`, `key` or `key_file`); plain and encrypted lines can share a file, `old_keys` keeps retired
  keys readable, and every reader decrypts transparently. `hackerpot store rekey` re-seals history under the
  current key (or `--plain` decrypts it) and `hackerpot store decrypt <file>` reads a live file or archive.
  The startup line says `encrypted` or `plain`.
- **Sensor identity.** `[sensor] id`, `site` and `tags` (or `SENSOR_ID`, `SENSOR_SITE`, `SENSOR_TAGS`) are
  stamped on every incident from every listener, and carried into the service log, stores, syslog (CEF
  `dvchost`, `cs2` site, `cs3` tags; ECS `observer.name`, LEEF `devName`, OCSF `device.name`), the Splunk
  and OTLP sinks, webhooks and Slack/Discord alerts. `/incidents` takes `?sensor=` and `?site=`.
- **`GET /sensor`** on the management API (`stats:read`): identity, version, uptime, a secret-free config
  hash, listeners, stores, counters and the last reload. The same summary is on the startup line and printed
  by `hackerpot config` and `hackerpot check`.
- **One dashboard over a fleet.** `[[dashboard.sources]]` or `hackerpot dashboard --source name=url` (keys
  from `DASHBOARD_SOURCE_<NAME>_API_KEY`) read several management APIs as one, with per-source deadlines and
  bounded concurrency. A sensor that is down is named rather than blanking the page. `mergedSource()` does
  the same in code.
- **The dashboard's Fleet screen.** Each sensor's status, version, uptime and config hash, with config drift
  flagged within a site or tag and version skew called out. Incidents name their sensor, and the search box
  takes `sensor:` and `site:`.
- **An integration suite that runs the stores, sinks and sign-in against real servers:** `npm run
  test:integration` drives `RedisStore`, `ElasticStore` (both schemas, under an API key holding only the
  documented privileges), `KafkaSink` with the real `kafkajs`, the OTLP exporter, the Splunk HEC sink, syslog
  over TLS and the dashboard's OpenID Connect sign-in against pinned Redis 7.4, Elasticsearch 8.19, Kafka 3.9
  (KRaft), an OpenTelemetry Collector, syslog-ng and Keycloak 26. `npm run integration:up` starts them in
  Docker. Each suite skips itself, naming its variable, when its backend is not configured.
- **The Helm chart is installed into a kind cluster with Calico in CI (`scripts/helm-it.sh`), so the
  NetworkPolicy is actually enforced and checked; tool versions are pinned and checksum-verified.**
- **`.github/workflows/integration.yml` runs the backends, the chart and (nightly) every browser engine, and on
  demand rehearses the image's SBOM, signing and attestation steps against a registry inside the job.**
- **The Elasticsearch key's privileges are documented in docs/operations/stores.md.**
- **Incident triage.** Incidents and per-address or per-actor cases carry a status (new, acknowledged, false
  positive, resolved), an owner and a capped comment thread, kept in memory, an append-only file (encrypted with
  the hit log's key when `[store.file] encrypt` is on) or Redis. Turn it on with `[triage]`.
- **Suppressions: expiring rules by detector with an optional path glob, address or CIDR, and fingerprint.** A
  covered incident is still recorded, scored and answered, but carries `suppressed` and `alert: false`, so the
  notification hub, webhooks and paging sinks leave it out and the dashboard hides it by default.
- **Management routes `/triage`, `/triage/bulk`, `/incidents/:id/triage`, `/cases/:case/triage`, their
  `/comments`, and `/suppressions`, with a new `triage:write` scope.** Suppression writes need `admin`. Every
  change goes to the operator log.
- **Dashboard `triage` and `suppress` controls (analyst and admin; admin only):** status chips, owner and Assign
  to me, a comment thread, status and owner filters, bulk acknowledge, a Suppressions screen, and a
  noisy-detectors table on Statistics.
- **Metrics `hackerpot_triage_total{detector,status}`, `hackerpot_triage_open`,
  `hackerpot_triage_suppressed_total` and `hackerpot_triage_suppressions`.**
- **Paging and ticketing sinks for PagerDuty (Events API v2), Opsgenie (Alert API), ServiceNow (Table API, basic
  auth or OAuth client credentials) and Jira (Cloud REST v3 with ADF, Data Center REST v2 with wiki markup),
  configured through `[pagerduty]`, `[opsgenie]`, `[servicenow]` and `[jira]`, with secrets from
  `PAGERDUTY_ROUTING_KEY`, `OPSGENIE_API_KEY`, `SERVICENOW_PASSWORD`, `SERVICENOW_CLIENT_SECRET`,
  `JIRA_API_TOKEN` and `JIRA_PAT`.** Off by default; only proof opens an alert unless `proof_only = false`.
- **Paging incidents fold into groups under a stable dedup key (`group_by`; source and detector family by
  default), so a burst opens one alert.** The key is PagerDuty's `dedup_key`, Opsgenie's `alias`, ServiceNow's
  `correlation_id` and a Jira label; ServiceNow and Jira look for an open record before creating one. Follow-ups
  are capped per group (`max_updates` per `update_window`).
- **`max_per_hour` per paging sink, with one "N more suppressed" follow-up when the hour ends, counted in
  `hackerpot_sink_dropped_total{reason="rate_capped"}`.**
- **`resolve_after` resolves a quiet group:** PagerDuty resolves, Opsgenie closes, ServiceNow and Jira get a
  comment and close only with `auto_close = true`.
- **`[dashboard] public_url`; paging and ticketing alerts link to the dashboard.**
- **Attacker text is escaped for each paging destination, and paging alerts never carry bodies or headers.**
- **Policy versions:** every policy applied from the file (startup or SIGHUP), the dashboard or the management
  API is recorded with id, time, author, source, reason and hash, kept in memory, a JSONL file or Redis
  (`[policy.history]`), with a rule-level diff and rollback recorded as a new version.
- **Four-eyes approval for policy changes (`[policy.change] require_approval`, `approvers_min`,
  `proposal_ttl`).** The proposer can never approve their own change; rejection and expiry are recorded in the
  operator log. Approval is refused when identities cannot be told apart, and startup says why.
- **Shadow comparison of a pending proposal against live hits (`[policy.change] shadow`, `shadow_sample_rate`),
  bounded and sampled off the request path, reporting counts by response, sample incidents and unproven
  blocks.**
- **Management API `/policy/versions`, `/policy/versions/:id`, `/policy/diff`, `/policy/proposals` (with
  `approve`/`reject`) and `/policy/rollback/:id`, with the scopes `policy:read` and `policy:write`.**
- **The dashboard's policy page shows history with diffs and rollback, and proposals with approve/reject and the
  shadow report, gated by `edit_policy`.**
- **`hackerpot policy diff <a.toml> <b.toml>` (exits 1 when the policies differ), `hackerpot policy history`,
  `show` and `rollback`.**
- **Secret references:** any secret-bearing key can be `file:`, `env:`, `vault:`, `aws-sm:`, `gcp-sm:` or
  `azure-kv:` (with `literal:` to escape), resolved at startup and on SIGHUP, configured in `[secrets.*]`, with
  no cloud SDKs. A failed lookup at startup names the key, never the value; on reload the old value is kept and
  `secret-refresh-failed` is logged.
- **`[secrets] refresh_seconds` re-reads references on a timer and swaps management keys, dashboard credentials,
  the OIDC client secret, webhook secrets, the Splunk token and OTLP headers without a restart.** Each rotation
  is recorded in the operator log as `secrets.rotate`, with key names only.
- **`hackerpot secrets check [--json]` resolves every reference and reports which failed.**
- **`[privacy] previous_keys`:** lookups, export and erasure find tokens made under older keys; `hackerpot
  privacy rekey` moves them to the current key in the file store, Redis and Elasticsearch (dry run by default,
  bounded, resumable).
- **Helm `secretFiles` mounts existing Secrets as files for `file:` references.**
- **Rotation runbooks in docs/operations/secrets.md.**
- **A monitoring pack ships with the code:** eighteen Prometheus alert rules (`deploy/monitoring/prometheus`),
  each with a `promtool` unit test and a runbook in `docs/operations/alerts.md`, and three Grafana dashboards
  (overview, operations, fleet) that pick their data source from a variable. The Helm chart installs both on
  request (`prometheusRule.enabled`, `grafanaDashboards.enabled`); everything is generated from one script (`npm
  run monitoring`).
- **Every series an alert reads exists from the first scrape:**
  `hackerpot_build_info{version,config_hash,sensor,site}`, `hackerpot_ready`,
  `hackerpot_readiness_check{check}`, `hackerpot_management_key_expiry_seconds{key}`,
  `hackerpot_webhook_dropped_total{source}`, `hackerpot_store_errors_total`,
  `hackerpot_retention_sweep_failures_total` and `hackerpot_oplog_write_errors_total`.
- **OTLP traces without the SDK:** with `[otel] traces = true`, each evaluated request becomes a span tree
  (detectors, policy, proof guard, action), and each protocol session, sink delivery and management request gets
  a span, sent to `/v1/traces` through a bounded queue. Proof incidents and failed deliveries are always kept,
  the rest at `trace_sample_ratio` (default 0.05). An attacker's `traceparent` is never adopted; only
  `trust_traceparent_from` addresses and authenticated management requests continue a trace.
- **`npm run load` and published performance numbers in `docs/operations/performance.md`.**
- **A honeytoken registry:** `hackerpot tokens new aws|database|bearer|url|hostname|document --location …`
  generates bait for your own systems and records where it was planted. A use is proof, names the token by
  fingerprint, marks it triggered with first and last use, and logs "token planted in X was used from Y"; the
  material is replaced by `[honeytoken <fp>]` before anything stores or sends the request. The registry is a
  0600 JSONL file (sealed with the `[store.file]` key) or Redis, and matching costs the same whether it holds
  one token or 10,000. `hackerpot tokens list|retire|report` manage it.
- **`GET /honeytokens` (scope `honeytokens:read`), `POST /honeytokens` and `POST /honeytokens/:id/retire`
  (admin, written to the operator log), and a Honeytokens dashboard screen with an admin-only
  `retire_honeytokens` control.**
- **Optional `[reputation]` lookups against AbuseIPDB and GreyNoise (community or enterprise), never on the
  request path:** cached, rate-limited and quota-aware, sent only for global addresses. The verdict is attached
  to incidents, the dashboard detail, alerts and SIEM records, and is never proof; `score_bump` is capped at 5
  and a block it alone would cause is refused.
- **An optional `HitStore.annotate(id, patch)`, implemented by the memory and composite stores.**
- **Multiple customers on one installation.** `[sensor] tenant` (`SENSOR_TENANT`) stamps each incident with the
  customer its sensor belongs to. Management keys with `tenants = [...]` read only those tenants' incidents, on
  every read route, in every aggregate and on the live feed. `?tenant=` narrows any read, and routes that cannot
  be narrowed refuse a bound key. See docs/operations/multi-tenancy.md.
- **Dashboard viewers bound to tenants:** `tenants` on the basic or token account, `[dashboard.oidc.tenants]`
  and `[dashboard.forward_auth.tenants]` mapping groups to tenants (`"*"` for the provider's own staff), or
  `tenants` from an `authorize` hook. A bound viewer sees only their tenants' incidents, statistics and sensors.
  `[[dashboard.sources]] tenants` says which tenants a sensor holds.
- **Per-tenant settings:** `tenants` on webhooks, `{tenant}` in the Splunk `index` and the file store `path`,
  `[store.redis] tenant_namespacing`, and `[tenants.<id>] retention`.
- **Privacy requests through a key bound to tenants are scoped to those tenants; an erasure that would reach
  another tenant's records is refused with `403` (`SubjectScopeError` in a library).**
- **The tenant is carried in the Elasticsearch mappings, syslog, CEF (`cs4Label=tenant`), the SIEM sinks, the
  service log and `/sensor`.**
- **The public surface is written down, and a change to it fails the build until the record is updated.** `api/`
  holds four generated reports: every TypeScript export with its declaration, every config key with its type and
  default, every command and flag, and every management route with its scope, answer shape and the metric names.
  `npm run api:report` rewrites them; `npm test` and CI fail when they are stale. Experimental exports carry
  `@experimental` and are listed apart.
- **Stability and support are stated in `docs/start/stability.md`:** what semver covers, which surfaces are
  experimental, how deprecation works, and how long each major is supported (twelve months after the next major,
  security fixes only for the last six).
- **Deprecated config keys keep working and say so:** a key listed in `src/config/deprecations.ts` is rewritten
  to its replacement as the file is read, and the service logs a `warning` with `what: "config.deprecated"`;
  `check` and `config` print it on stderr. Setting a deprecated key and its replacement together is refused.
- **Long-term-support releases:** a push to `release/<major>.x` publishes the next patch of that major under the
  npm dist-tag `v<major>-lts` and the image tag of the same name, never `latest`. A breaking change, a minor
  bump or a `Release-As` outside the line stops the release, and a tagged version older than `latest` can no
  longer move `latest` backwards.
- **FIPS mode (experimental):** `[security] fips = true` or `HACKERPOT_FIPS=1` refuses to start unless Node's
  OpenSSL runs a FIPS provider, then narrows TLS to 1.2+ with AES-GCM suites and NIST curves, limits the SSH
  emulator to approved algorithms, refuses EdDSA ID tokens and the MD5-indexed MISP feed, and requires HMAC
  secrets of at least 14 bytes. See `docs/operations/fips.md`.
- **`hackerpot report compliance` (experimental):** a read-only evidence pack for SOC 2 and ISO 27001 auditors
  (Markdown, JSON or HTML) covering retention and sweeps, privacy requests, the operator log's chain
  verification, the key inventory, access and encryption per channel, the config hash, the version and the SBOM,
  with a control mapping. With `--management-url` it checks that the running service matches the file.
- **Retention sweeps are recorded in the operator log (`retention.sweep`).**
- **Running several replicas:** `[cluster]` (`enabled`, `lease_ms`, `renew_ms`, `replica_id`,
  `HACKERPOT_REPLICA_ID`) elects one leader through a lease on the `[store.redis]` connection (`SET NX PX`,
  renewed by a compare-and-extend script, fenced). Only the leader runs the Redis and Elasticsearch retention
  sweeps, the triage expiry sweep and the paging sinks' resolve, forget and hourly-summary sweep. A replica
  that cannot reach Redis gives up its jobs before its lease can expire, and a clean shutdown hands over at
  once. See docs/operations/high-availability.md.
- **Shared paging groups:** with `[cluster]` on, PagerDuty, Opsgenie, ServiceNow and Jira groups live in
  Redis, so an attack opens one alert across every replica, follow-ups and `max_per_hour` are shared, and a
  ServiceNow or Jira record is updated from any replica. Redis errors fall back to the replica's own groups
  and are counted.
- Metrics `hackerpot_cluster_leader`, `hackerpot_cluster_lease_acquired_total`,
  `hackerpot_cluster_lease_lost_total`, `hackerpot_cluster_jobs_skipped_total`,
  `hackerpot_cluster_redis_errors_total` and `hackerpot_paging_shared_fallbacks_total`; leadership never
  affects `/ready`.
- `RedisLeaseCoordinator`, `SingleReplicaCoordinator`, `createClusterCoordinator` and an `exclusive` option on
  `RedisStore`, `ElasticStore` and `TriageService` for gating their sweeps in embedded deployments.
- **The Helm chart passes each pod's name as `HACKERPOT_REPLICA_ID` and documents `[cluster]` for
  `replicaCount` above 1.**
- **Triage records, suppressions and planted honeytokens carry a tenant.** Tenant-bound management keys and
  dashboard viewers now read and work their own tenants' triage records, cases (`case@<tenant>:…`),
  suppressions and tokens instead of being refused, and cannot read or change another tenant's records, nor
  create an unscoped suppression or an untenanted token. A suppression with a `tenant` matches only that
  tenant's incidents. New: `hackerpot tokens new --tenant`, `caseTenant`, `TriageScope`, `honeytokenInScope`,
  `HoneytokenScopeError`.
- **`[store.file] annotations` (off by default):** a reputation verdict arriving after its incident is
  appended as an annotation line, sealed with the file's key, which every read merges into the incident and an
  erasure removes with it.
- **`RedisStore` and `ElasticStore` (native and ECS) write a late reputation verdict into the stored incident
  (`HitStore.annotate`).**
- **File-store encryption can keep its key in a key service:** `[store.file] kms` takes `aws-kms:`,
  `gcp-kms:`, `azure-kv-key:` or `vault-transit:` (or `HIT_LOG_KMS`). A data key is made or wrapped by the
  service on first start, kept wrapped in `kms_key_file`, unwrapped once per process under a deadline and held
  only in memory. It seals the hit log, the triage file and the honeytoken registry. `kms_per_tenant` keeps
  one data key per `[sensor] tenant`, bound as encryption context where the service supports it. New
  `[secrets.aws] kms_endpoint` and `[secrets.gcp] kms_endpoint`. Experimental.
- **`hackerpot backup create` and `hackerpot backup restore`:** a JSONL bundle of the honeytoken registry,
  triage, policy history, operator log and Redis keys (`--hits` adds the hit store), with a manifest of counts
  and SHA-256 per part. It is sealed with its own data key whenever the store has one. Restore verifies every
  record, hash and the operator log chain, is a dry run without `--yes`, and moves replaced files aside. See
  docs/operations/backup.md for the restore drill. Experimental.
- **`[residency]`:** with `region` set, startup refuses a configuration that sends data (stores, sinks,
  webhooks, paging, reputation lookups, the key service, secret providers) to an endpoint not declared in the
  region. `hosts`, `allowed_hosts`, `exceptions` and `tenant_regions` configure it, and `hackerpot residency
  check` prints the table. It checks configuration only (docs/operations/residency.md). Experimental.
- The management API answers every route under `/v1` as well (`/v1/incidents` is `/incidents`), with the same
  handler, scope and tenant filtering, applied in one place. The unprefixed paths stay as the unversioned
  alias. Experimental.
- **`GET /v1/openapi.json`:** an OpenAPI 3.1 document for the management API, built from one TypeScript
  description of every operation, with each scope and tenancy taken from the route table. It is public: it
  describes routes, never data. It is checked in at `openapi/hackerpot.openapi.json` (`npm run openapi`); the
  test suite fails when that copy is stale, and validates every answer of a real server against its schema.
  `buildOpenApiDocument`, `MANAGEMENT_OPERATIONS`, `MANAGEMENT_SCHEMAS`. Experimental.
- **`@osqd/hackerpot/client`:** `createManagementClient()`, a typed client for every management route. API key
  or bearer token, CA and client certificate, a tenant, per-call deadlines and abort signals, retries for
  idempotent reads only, `ManagementApiError` with status and code, `incidents.pages()` paging, and the live
  feed as an async iterator. Experimental.
- **`GET /incidents?until=<ISO 8601>`:** an inclusive upper bound, the cursor for paging backwards.
- **`hackerpot operator`:** a Kubernetes operator for `HoneypotSensor` (a hardened Deployment, Services,
  config and a generated management key, or an external sensor), `HoneypotPolicy` (applied through
  `/v1/policy/proposals`, respecting four-eyes approval, never approving and never re-proposing a rejection)
  and `Honeytoken` (planted through `/v1/honeytokens`, material in a Secret, retired through a finalizer). It
  uses no Kubernetes client library. CRDs, RBAC and the Deployment are in `deploy/operator/`. Experimental.
- **Management API:** JWT bearer tokens from your identity provider (`[management.jwt]`), accepted beside keys
  on REST and the live feed. Verified against the provider's JWKS with `node:crypto`: asymmetric algorithms
  only, never `none` or `HS*`; EdDSA refused in FIPS mode. `iss`, `aud`, `exp`, `nbf` and `iat` are checked,
  and a maximum token lifetime is enforced. Claim values map to scopes and tenants by table; the subject is
  recorded as `jwt:<subject>`. Experimental.
- **Management API:** per-identity and per-tenant request budgets (`[management] rate_limit`,
  `tenant_rate_limit`, and `rate_limit` on keys and `[management.jwt]`). Past a budget the answer is 429 with
  `Retry-After`, counted as `hackerpot_management_refused_total{reason="throttled"}` and recorded as
  `auth.throttled`. Experimental.
- **Operator log anchoring with an RFC 3161 time-stamping authority (`[oplog.anchor]`, `hackerpot oplog
  anchor`).** Tokens are verified and kept in `<path>.anchors`; `hackerpot oplog verify` checks them and
  reports a rewritten chain or a cut-off tail (`--anchors`, `--tsa-ca`). New metrics
  `hackerpot_oplog_anchors_total` and `hackerpot_oplog_anchor_last_success_timestamp_seconds`, and the
  `HackerpotOperatorLogAnchorFailing` alert. Experimental.
- **`[oplog] ship`:** operator log entries also go to the Splunk (sourcetype `hackerpot:oplog`) and Kafka (key
  `hackerpot-oplog`) sinks with `seq`, `hash` and `prev`, so a SIEM can check the chain's continuity.
  Experimental.
- **Case management on top of triage (experimental, off by default).** `[cases]` keeps explicit cases in the
  triage store (memory, file or Redis). Analysts can open a case, merge incidents, implicit cases and other
  cases into it, split members into a new linked case, link related cases, and work it with a severity, owner,
  assignee group, tags, a timeline and a comment thread. A case belongs to one tenant.
- **Response-time targets per severity (`[cases.sla.<severity>] acknowledge`, `resolve`).** Breaches are
  recorded once on the case, counted in `hackerpot_case_sla_breaches_total{severity,kind}`, and escalated once
  to a signed webhook and/or named paging sinks (`[cases.escalation]`), under an hourly cap. Adds
  `hackerpot_cases_open{severity}` and the escalation and rule counters.
- **Assignment rules (`[[cases.rules]]`) match detector, site, sensor tag, tenant and minimum score to open or
  join a case.** They run from a bounded queue after the hit is stored, never on the request path, and skip
  suppressed incidents.
- `/cases` management routes (reads `incidents:read`, writes `triage:write`, refused to tenant-bound keys); a
  dashboard Cases screen with live countdowns, detail and timeline, merge, split and bulk changes; and
  `hackerpot cases list|show`.
- **`CaseService`, `withCaseRules`, `WebhookEscalation`, `pagingEscalation`, `createCaseService` and
  `PagingSink.escalate` for wiring cases in code.** `TriageStore` gains optional `getCase`, `putCase`,
  `listCases` and `removeCases`.
- **SAML 2.0 sign-in for the dashboard (`auth = "saml"`, `[dashboard.saml]`, experimental):** SP-initiated,
  with the response's XML signature verified using `node:crypto` and no new dependency. Only Exclusive C14N
  with RSA-SHA256 or ECDSA-SHA256 is accepted; SHA-1 is refused. Signature-wrapping defences (unique IDs, a
  single Assertion, the reference must name the signed element); Destination, Recipient, Audience and
  InResponseTo checks, with request ids single-use and IdP-initiated sign-in refused; no DTDs or entities;
  encrypted assertions refused. Roles and tenants map from a groups attribute; sessions are capped by
  `SessionNotOnOrAfter`. The dashboard's metadata is served at `/auth/saml/metadata`.
- **SCIM 2.0 provisioning on the dashboard (`[dashboard.scim]`, `<base>/scim/v2`, experimental):** Users and
  Groups (create, get, list with `userName eq`, PATCH, PUT, delete), with a bearer token compared by hash
  (`token`, `token_sha256`, `DASHBOARD_SCIM_TOKEN`). With it on, single sign-on needs a provisioned, active
  user, and deactivating or deleting somebody ends their dashboard sessions at once. The directory can be kept
  in memory, a file or Redis (`MemoryScimStore`, `FileScimStore`, `RedisScimStore`).
- `hackerpot_dashboard_refusals_total{kind,reason}`, for refused SAML sign-ins, SCIM requests and directory
  refusals; operator log entries `scim.user.*` and `scim.group.*`.
- **Block push (experimental):** proven attackers go onto your own edge's blocklists — a Cloudflare IP list or
  IP Access Rules, an AWS WAF v2 IP set, an Azure Front Door or Application Gateway WAF custom rule, or a
  signed plain-text EDL feed at `GET /blockpush/edl.txt` for firewalls that poll. Proof only by default, with
  never-block ranges (special-use, `never_block`, the allowlist, crawler ranges), per-connector TTL with
  automatic removal, max entries with oldest-first eviction, batched and rate-limited calls with retries, dry
  run, optional four-eyes approval through `/blockpush/pending`, a state file, `blockpush.*` operator-log
  entries and `hackerpot_blockpush_*` metrics. Configured in `[blockpush]`, off by default. New scopes
  `blocks:read`, `blocks:write` and `edl:read`. See docs/responses/block-push.md.
- **Rules as code (experimental):** `hackerpot rules export --format sigma` writes the built-in signatures as
  Sigma rules, with JSON and ECS field-mapping pipelines. Signed rule packs hold declarative rules, tests and
  a manifest signed with Ed25519 or ECDSA (ECDSA only in FIPS mode). `hackerpot rules test`, `rules verify`
  and `rules sign` handle them, and `[rules] packs` loads verified packs at startup; an unsigned pack is
  refused unless `allow_unsigned` is set. Pack regexes are limited to a subset that cannot backtrack badly.
  See docs/detection/rules-as-code.md.
- **The block push feed (`/blockpush/edl.txt`) accepts an API key as the password of HTTP Basic auth.**
  Every other management route ignores Basic credentials.
- **`npm run fuzz` and `npm run fuzz:smoke`:** a seeded fuzzer over the request path, the protocol emulators
  and shell, the config reader, the honeytoken matcher, the suppression glob, the dashboard query language,
  the SIEM formats, syslog framing, STIX/MISP export, policy diffs and secret references. It checks for
  throws, hangs, super-linear inputs and output invariants. Failing inputs are minimised into
  `tests/fuzz/corpus/`, which `npm test` replays along with a short smoke. A nightly workflow fuzzes with a
  date seed and uploads failing inputs. See docs/testing/fuzzing.md.
- **The threat model covers the operator surfaces:** a data-flow diagram with trust boundaries, a STRIDE
  table, threats, defences and residual risk per feature, and a review checklist for new features.
- SLSA Build Level 3 provenance for release images from the slsa-github-generator container workflow,
  verifiable with `slsa-verifier verify-image`; docs/operations/supply-chain.md lists every verification
  command.
- **Reproducible builds:** the package and image are built from the commit time (`SOURCE_DATE_EPOCH`,
  `rewrite-timestamp=true`), and `scripts/repro-check.sh` builds each twice and compares digests.
- A seccomp profile, `deploy/security/seccomp-hackerpot.json` (the runtime default narrowed to what Node
  uses), applied in docker-compose and available to the Helm chart as a `Localhost` profile.
- **Local checks:** `scripts/image-it.sh` (the hardened image), `scripts/supply-chain-it.sh` (SBOM, provenance
  and cosign against a local registry), `scripts/fips-it.sh` (FIPS mode on Node 22 with the OpenSSL 3.1.2 FIPS
  provider), `scripts/browsers-it.sh` (all three engines).
- **Contract tests for the PagerDuty, Opsgenie, ServiceNow and Jira sinks against fakes of each vendor's
  documented API.**
- **Alerts for several replicas and cases, with runbooks:** `HackerpotClusterNoLeader`,
  `HackerpotClusterSplitLeadership`, `HackerpotClusterRedisErrors` and `HackerpotCaseEscalationFailing`.
- The OpenAPI document and `@osqd/hackerpot/client` cover the `/cases` and `/blockpush` routes
  (`client.cases`, `client.blockPush`), and the conformance test calls each one on a real server.
- Rule pack regular expressions are timed once when a pack loads, against inputs built from their own literals
  at 64 to 4096 characters, and refused when slow or growing faster than quadratically. At most 2 wide
  quantifiers (unbounded, or bounded above 16) and short repeats, `?` included, whose bounds multiply to at
  most 256. A shape check alone let `.*admin.*\.php` through, which takes over a second on a 4 KB path.
- **Fuzz targets for the SAML XML reader and canonicalizer, RFC 3161 answers, management credentials shaped
  like a JWT, and the rule-pack regex checker.**
- **A Postgres hit store (experimental).** `[store.postgres] url` (a `postgres://` URL, or a secret reference)
  writes incidents to one table range-partitioned by `ts`, a partition per UTC day or month (`partition`,
  fixed when the table is created), with indexes for the dashboard's filters: time, address, tenant, sensor,
  fingerprint, and a GIN index on the detectors. The driver is the optional peer package `pg`, loaded by
  dynamic import; a service configured without it refuses to start and names the package. `PostgresStore` is
  exported, with `PostgresClientMissingError` and a structural `PgPoolLike` for handing in a pool of your own.
  TLS (`tls`, `tls_ca`, `tls_verify`), `pool_size`, `statement_timeout_ms` and `connect_timeout_ms` are
  configurable.
- **Nothing on the request path waits for Postgres.** Hits go through the bounded batch queue the SIEM sinks
  use and are written with one parameterised multi-row `INSERT` per `batch_size` (`flush_ms`, `max_queued`);
  past the ceiling new hits are dropped and counted, a failing batch is retried with backoff and then dropped
  and counted, and a row the database refuses is written around rather than taking its batch with it.
  `scoreFor` answers from an in-process cache of per-address totals refreshed in the background every
  `score_refresh`.
- **Versioned migrations under an advisory lock.** Pending migrations run at startup (`migrate_on_start`) in
  one transaction holding `pg_advisory_xact_lock`, so replicas starting together apply each exactly once.
  `hackerpot store status` lists what is applied and pending and exits 1 while anything is; `hackerpot store
  migrate` applies it beside running replicas.
- **Every dashboard filter becomes parameterised SQL.** `ip`, `fingerprint`, `sensor`, `site`, the tenant list
  (an empty one matches nothing), `detector` and `sinceMs` are pushed down with their values as bind
  parameters, and so is the limit; schema, table and partition names are checked against a strict pattern
  rather than escaped.
- **Retention drops whole Postgres partitions; erasure deletes rows.** `retention` drops each partition once
  its whole range is past the age (so up to one partition longer), or, on a sensor with `[sensor] tenant`,
  deletes that tenant's older rows. Erasure deletes the address's rows, keeps its queued hits from ever being
  written and forgets the cached score; late reputation verdicts, subject export and `hackerpot privacy rekey`
  work as on the other stores.
- **`hackerpot_store_written_total`, `hackerpot_store_dropped_total{reason}` and `hackerpot_store_queued`**,
  by store, and the `HackerpotStoreDropping` alert with its runbook. Readiness runs `SELECT 1` under two
  seconds, residency checks the URL's host (and places an RDS or Aurora endpoint by its region), the
  compliance report lists the store's retention, transport and encryption at rest, and `hackerpot backup
  --hits` records it as skipped: back it up with `pg_dump`. The integration suite has a PostgreSQL 17 backend
  (`HP_IT_POSTGRES_URL`).
- **A ClickHouse hit store (experimental).** `[store.clickhouse] url` turns on `ClickHouseStore`, for hit
  volumes the other stores were not built for. It speaks the HTTP interface over `fetch`, with no new
  dependency. `record()` never waits: hits go into a bounded buffer, sent as one `INSERT … FORMAT JSONEachRow`
  per `batch_size` rows or `flush_interval_ms`. A failed batch is retried under one
  `insert_deduplication_token` and dropped after three attempts. A full buffer drops the hit. Every `HitQuery`
  field is pushed down as a `WHERE` clause, and every value travels as a `{name:Type}` query parameter, never
  in the SQL text. The database, the table and the `ON CLUSTER` name must be plain identifiers. The tables are
  created on the first write through numbered, idempotent migrations recorded in `<table>_migrations`
  (`CLICKHOUSE_MIGRATIONS`). The hit table is a `MergeTree` (or `ReplicatedMergeTree` with `engine` and
  `cluster`) partitioned by month, ordered by `(tenant, timestamp, ip)`, with `LowCardinality` tenant,
  response and detectors. `retention` becomes its TTL, changed at startup only when it differs. Late
  reputation verdicts are rows in an annotations table merged on read. Erasure uses a lightweight `DELETE` or,
  with `erase_mode = "mutation"`, `ALTER TABLE … DELETE`; both are documented as asynchronous on disk. Scores
  are `sum(score)` under their own `score_timeout_ms`, cached for `score_cache_ms`. Readiness runs `SELECT 1`
  with the store's credentials. `password` and `url` take secret references. The host appears in the residency
  report, ClickHouse Cloud regions included. Sizing guidance is in docs/operations/stores.md.
- **`/stats` computed by the store when it can.** `HitStore.summarize()` (experimental, optional) answers the
  `/stats` aggregates from the backend. `ClickHouseStore` implements it with `GROUP BY` queries over the whole
  table, tenant-scoped for tenant-bound readers. `CompositeStore`, `PseudonymizingStore` and `TenantStoreView`
  pass it through, and `computeStats` falls back to `list()` when it is absent or cannot answer.
  `ClickHouseStore.timeline()` and `top()` answer hits per time bucket and the top addresses, paths,
  detectors, fingerprints, responses and sensors the same way.
- **`hackerpot_store_written_total{store}`, `hackerpot_store_dropped_total{store,reason}` and
  `hackerpot_store_queued{store}`** report a buffered store's writes, its drops (`queue_full`, `failed`) and
  its backlog. A new `HackerpotStoreDropping` alert fires on any drop.
- **Archive to object storage.** Experimental, off by default. `[archive]` uploads every segment the file
  store rolls to S3 (or MinIO, Ceph, R2), Google Cloud Storage or Azure Blob Storage, spoken over HTTPS with
  each vendor's own signing (SigV4, a `[secrets.gcp]` bearer token, SharedKey or a SAS token) and no SDK. Each
  object is gzip-compressed and, when `[store.file]` encrypts, sealed with AES-256-GCM under a data key of its
  own, kept like a backup's (wrapped by the key service, or sealed with the store key). Each gets a manifest
  signed with `signing_key` (Ed25519, or ECDSA P-256/P-384) naming the object's SHA-256, its record count and
  time span, a keyed index of its addresses, and the SHA-256 of the manifest before it. Uploads go through a
  bounded queue with retries and backoff; a segment not yet uploaded is kept past `max_archives` up to
  `max_pending_segments`. `expire_after` deletes old objects but never manifests. `[archive.write_once]` turns
  on S3 Object Lock, Cloud Storage object retention or Azure immutability. `hackerpot archive
  list|verify|restore|replay` reads it back, verifying every signature, the chain and each object's hashes.
  New metrics `hackerpot_archive_*`, alerts `HackerpotArchiveLagging` and `HackerpotArchiveLosingSegments`,
  and `archive.s3`, `archive.gcs` and `archive.azure` as residency sections. See [the archive
  tier](docs/operations/archive.md).
- **Legal holds.** Experimental, off by default. `[holds]` keeps named hits (by address, time range, case,
  incident, or fingerprint, detector, sensor, site and tenant) out of every deleting path until the hold is
  lifted or expires: memory, file, Redis and Elasticsearch retention, the archive tier's expiry and
  `delete_local`, and, with `[archive] object_legal_hold`, the vendor's own legal hold, which also stops
  bucket lifecycle rules. An erasure that reaches held records is refused with `409` and the hold ids, and
  `hackerpot privacy rekey` leaves held tokens where they are. Holds carry a reason, who set them, when and an
  optional expiry, live in a 0600 file shared with replicas and the CLI, and are managed with `GET`/`POST
  /holds`, `GET`/`DELETE /holds/:id` (`admin`, refused to tenant-bound keys), the client's `holds`, and
  `hackerpot holds list|set|lift`. Each change is a `hold.set` or `hold.lift` operator-log entry; `/metrics`
  carries `hackerpot_holds{state}`. Stores outside the package read holds through `HoldCheck`. See [legal
  holds](docs/operations/legal-holds.md).
- **A signed evidence bundle for an audit period.** `hackerpot report evidence --framework soc2|iso27001
  --from --to --out bundle.tar.gz` writes a `.tar.gz` with a machine-readable `index.json`, a control mapping
  (`controls.json`: SOC 2 TSC criteria or ISO/IEC 27001:2022 Annex A controls, each pass, fail or
  not-applicable as computed from the config and the records, never asserted), and one file per kind of
  evidence: the management key inventory with ages and its rotation history from the operator log, an access
  review (keys and their scopes and tenants, JWT, OIDC, SAML and forward-auth role mappings, SCIM-provisioned
  users with the role their groups map to), the operator log's extract for the period with the chain's
  verification and the RFC 3161 anchors, retention and privacy settings with the oldest record each store
  still holds against its retention, encryption at rest and in transit, policy versions and config reloads,
  backup recency, and SBOM pointers. Every file is in a SHA-256 manifest signed with Ed25519, ECDSA (FIPS
  mode) or HMAC-SHA256, the same bytes come out for the same inputs, and no secret goes in: keys appear by
  name and fingerprint, and every file is scrubbed of every secret the config holds. `hackerpot report
  evidence verify` checks a bundle the way an auditor does, without a config. Experimental.
- **`[compliance]`.** `signing_key_file` or `hmac_secret` sign bundles, `backup_paths` and `max_backup_age`
  feed the backup control, `max_key_age` the key-rotation control, and `serve = true` answers the bundle on
  `GET /compliance/evidence` (scope `admin`, refused to a tenant-bound key, recorded in the operator log as
  `compliance.evidence`). The typed client has `compliance.evidence()`. Experimental.
- **Evidence from other features.** `registerEvidenceSection` and `registerEvidenceCheck` add a file and a
  control check to every bundle, so a feature brings its own evidence without changing the builder.
  Experimental.
- **Rotated management keys in the operator log.** A reload that keeps a key's name and changes its secret
  records the name under `detail.keys.rotated` of its `config.reload` entry.
- **Response playbooks.** `[playbooks]` (experimental, off by default) loads ordered steps from TOML files and
  runs them off the request path when a recorded incident matches a playbook's trigger (policy rule, response
  action, detector, score, proof, honeytoken, tenant, site, sensor tag). Step kinds are wired to what already
  exists: `enrich` (address category and reputation), `case` (open, comment on or update a case), `block` (a
  nomination through block push, which still needs its own four-eyes approval), `page` (one alert on a paging
  sink), `annotate` (a comment on the incident's triage record), `wait`, `condition` (compare an incident
  field or an earlier step's output; `else = "stop"` or `"continue"` with `only_if`), and `webhook` (signed
  POST to a host in `webhook_hosts`, no redirects). No step runs a command or code. Each step takes
  `approval`, `timeout`, `retries` with doubling `retry_delay`, and `on_failure` (`continue`, `stop`,
  `escalate` to `escalation_paging`). Every step is checked against the rest of the configuration at startup.
  See [response playbooks](docs/responses/playbooks.md) and
  [examples/playbooks/proof-to-edge.toml](examples/playbooks/proof-to-edge.toml).
- **Playbook runs are durable, deduplicated, rate-limited and led by one replica.** Runs are saved after every
  change to `state_path`, or to `[store.redis]` with `[cluster]`, where only the lease holder starts and
  advances them and every replica's incidents and decisions reach it through a shared queue. After a restart,
  waiting and approval-gated runs carry on, and a step cut short ends its run `interrupted` (retried instead
  with `resume_in_flight`). One run per playbook and dedup key (`source`, `actor`, `incident`, `playbook`) for
  `dedup`; at most `max_runs_per_minute` across every playbook.
- **Four-eyes approval for playbook steps.** A step with `approval = true` waits for `approvers_min` named
  keys, as a pending block does; a shared name cannot approve and nobody approves twice. A rejection ends the
  run, and an approval not given within `approval_ttl` expires it. Every run, step, approval, rejection and
  cancellation is in the operator log as `playbook.run`, `playbook.step`, `playbook.approve`,
  `playbook.reject` and `playbook.cancel`, with inputs and outputs redacted.
- **`/playbooks` management routes and `client.playbooks`.** `GET /playbooks`, `/playbooks/runs` and
  `/playbooks/runs/:id` at `incidents:read`; `POST /playbooks/runs/:id/steps/:step/approve|reject` and
  `/playbooks/runs/:id/cancel` at `blocks:write`. Process-wide: a tenant-bound key is refused. In the OpenAPI
  document and the typed client.
- **`hackerpot playbooks list|validate|test`.** `validate` parses the files and checks every step against the
  configuration (exit 1 on a problem, for CI); `test <file> --hit <json>` is a dry run that reads no
  configuration and has no side effects, with `--assume <step>.<field>=<value>` to try a condition both ways.
- **Playbook metrics and an alert.** `hackerpot_playbook_runs_total{playbook,outcome}`,
  `_step_failures_total{playbook,kind}`, `_triggers_dropped_total{reason}`, `_active_runs`,
  `_pending_approvals` and `_leader`, and `HackerpotPlaybookFailing` when one playbook's runs fail, escalate
  or are interrupted three or more times in an hour.
- **Two-way ticket sync for cases.** `[cases.sync]` with `[cases.sync.jira]` (Cloud or Data Center) and
  `[cases.sync.servicenow]` keeps a case and its ticket in step: status through configurable `inbound` and
  `outbound` tables, comments both ways (each carries a `hackerpot-origin:` marker so neither side echoes the
  other back), the assignee through a `users` table, and closure either way. A ticket opens by itself once a
  case reaches `open_at`, or by request at `POST /cases/:id/tickets`, which also links an existing issue key
  or record; the link is stored on the case. Changes made on the ticket arrive by webhook at `POST
  /cases/sync/jira` (an `X-Hub-Signature` HMAC or a Connect app's HS256 JWT with its query hash) and
  `/cases/sync/servicenow` (a shared-secret or HMAC header), each compared in constant time, held to
  `webhook_window_seconds` and refused on replay; or by polling every `poll_seconds` (JQL `updated >=`,
  `sys_updated_on`), on the cluster leader only. A conflict goes to whichever change is later, the ticket's
  updated time against the case's own event; the loser is recorded in the timeline and the operator log
  (`cases.sync-conflict`). Every applied change lands in the case history and the operator log as
  `cases.sync`. Off by default; experimental.
- **The `tickets:sync` scope** for `GET /cases/sync`, `POST /cases/sync/poll` and linking or unlinking a
  ticket. The inbound webhooks take no management key; each system's own secret verifies them.
- **`hackerpot_case_sync_*` metrics** (exchanges by direction and outcome, conflicts, refused webhooks,
  unmapped values, lag, last success, queued pushes) and the `HackerpotCaseSyncFailing` and
  `HackerpotCaseSyncLagging` alerts, with runbooks.
- **A Microsoft Sentinel sink.** `[sentinel]` sends incidents and operator-log entries to a data collection
  rule through the Azure Monitor Logs Ingestion API, signing in with Entra ID client credentials
  (`SENTINEL_CLIENT_SECRET`) and nothing but `fetch`. Batched, bounded and retried like the other SIEM sinks,
  pseudonymised under the `sinks` scope, and listed by `hackerpot residency check`.
- **A Google SecOps (Chronicle) sink.** `[chronicle]` sends UDM events, or unstructured log lines for a
  parser, to the regional ingestion endpoint, signing a service-account JWT for its OAuth token
  (`credentials_file` or `CHRONICLE_PRIVATE_KEY`) with nothing but `fetch`. Same bounds, pseudonymisation and
  residency entries as the other sinks.
- **Detection content for Sentinel and Chronicle.** `integrations/sentinel` holds the custom table and KQL
  analytics rules as ARM templates, `integrations/chronicle` YARA-L 2.0 rules, for proof-guarded hits,
  honeytoken use, protocol credential stuffing and block push events. Starting points to tune, not finished
  detections; see the detection content page.
- **`client.cases.linkTicket`, `.unlinkTicket`, `.sync` and `.pollSync`** in the typed client.
- **Deception kits.** Signed, versioned packs of decoy content you author once and roll out like rule packs:
  decoy HTTP routes (path, match, method, status, an allowlisted content type, headers, a static body), SSH,
  FTP, SMTP and Telnet banners, hostnames and messages of the day, files the fake shell's `cat` and `ls`
  answer for, honeytokens, `robots.txt` entries and detection labels, in a `kit.toml` with text under
  `content/`. A kit is read, hashed, signed and verified by the rule packs' own code and under their size
  limits, with its own `[kits] signers` and `allow_unsigned`. Text takes eight placeholders (`{{hostname}}`,
  `{{sensor}}`, `{{site}}`, `{{kit}}`, `{{version}}`, `{{year}}`, `{{date}}`, `{{token:<id>}}`), filled once
  at activation; nothing in a kit reads the request or runs. Experimental; off until `[kits] enabled = true`.
  See docs/detection/deception-kits.md.
- **Kits are validated whole before they are served.** Path traversal and absolute paths (in kit.toml and in a
  tarball), files outside `content/`, binary content, a body, banner, file or kit over its limit, a content
  type, header or placeholder outside its allowlist, an unknown key, a bad or untrusted signature, and a
  honeytoken that is short, repeated, contained in another or planted by another active kit each refuse the
  kit.
- **A kit store with versions, rollback and a diff.** `[kits] dir` keeps every installed version as signed and
  `kits.json` with the active version, history and installer of each; a version is never rewritten. `hackerpot
  kits init|validate|sign|list|install [--activate]|activate <name>@<version>|rollback|deactivate|diff` manage
  it, and the service reads the active set at startup and on every SIGHUP. Several kits are active at once,
  ordered by `priority` then name: the first wins a shared route, banner field or shell file, and kit routes
  are matched before the file's and the built-in decoys.
- **Kit changes fail safe and are recorded.** A kit that no longer loads is refused and the version of it
  already running stays; `kit-load-failed` is logged, `kit.load` written to the operator log, and
  `hackerpot_kit_load_failures_total` counted, which the new `HackerpotKitLoadFailing` alert watches.
  Installs, activations, rollbacks and deactivations are `kit.install`, `kit.activate`, `kit.rollback` and
  `kit.deactivate` operator-log entries. `hackerpot_kits_active` and `hackerpot_kit_changes_total` are new.
- **`/kits` management routes.** `GET /kits`, `GET /kits/active`, `POST /kits/activate`, `POST
  /kits/<name>/rollback` and `POST /kits/<name>/deactivate` (admin, refused to tenant-bound keys) apply a
  change at once, in the OpenAPI document and as `client.kits` in the typed client.
- **Kit honeytokens are watched everywhere.** With `[honeytokens]` on they are planted in the registry (tagged
  `kit:<name>@<version>`, never retired by a rollback), so an SSH, FTP or Telnet login with one counts;
  without it the honeytoken detector watches them for HTTP.
- **An example kit.** `examples/kits/internal-wiki`, a fake internal wiki whose runbook hands out a jump host
  password and an access key, with the jump host's banners and files, signed with a test key whose public half
  is `examples/kits/test-signer.pub.pem`.
- **Protocol listeners take a live overlay.** `overlay` on the SSH, FTP, SMTP and Telnet honeypots is read
  when a connection opens, so a banner, hostname, message of the day or shell file set later reaches the next
  connection. `fakeShellOutput` takes `files`. `DecoyPath` takes `labels`, `kit` and `payload.headers`, which
  `decoy-content` sets (never the framing headers). `signBundle`, `verifyBundle`, `contentFiles` and
  `PACK_LIMITS` expose the signing rule packs and kits share.
- **Four-eyes approval for risky configuration.** `[change_control]` (experimental, off by default) protects
  areas of the config file: `auth` (management keys, `[management.jwt]`, client certificates, dashboard
  sign-in and roles), `blockpush`, `privacy` (pseudonymisation, tenants, every retention), `rules`, `cluster`,
  `stores` and `oplog`, and always `[change_control]` and `[access]` themselves. A SIGHUP or a start whose
  file changes a protected area keeps that area's last approved values and holds the change as a pending
  change (areas, a diff with credentials redacted, the file's SHA-256, when), while the rest of the file
  applies. A second admin approves with `hackerpot changes approve <id>` or `POST /changes/:id/approve`, and
  the service reads its file again; the author may claim the change with a note and then cannot approve it,
  and an unclaimed change needs one approval more. Rejected, superseded, withdrawn and expired changes are
  recorded. The state survives a restart: a restart with a change pending starts with the approved values and
  logs a warning saying so. `break_glass = true` lets a proposer approve their own change with a reason,
  recorded as such. Operator log: `change.baseline`, `change.propose`, `change.approve`, `change.reject`,
  `change.expire`. See [change control](docs/operations/change-control.md).
- **Time-limited admin access.** `[access]` (experimental, off by default) lets a management key or a bearer
  token's subject ask for a scope for up to `max_duration` (`hackerpot access request --scope admin --for 30m
  --reason …` or `POST /access/grants`); another admin approves, and the grant lapses on its own or is revoked
  early. Grants are kept in `state_path` and survive a restart. Every request a grant lets through is an
  `access.use` operator-log entry naming the grant; `access.request`, `access.grant`, `access.reject`,
  `access.revoke` and `access.expire` record the rest. The requester cannot approve their own request, and a
  request admitted through a grant cannot approve a grant or a change.
- **`hackerpot config diff --live`** compares a running node's effective configuration with the local file and
  marks each difference as applied by the next reload, needing a restart, or held by change control; `--target
  <url>` names the node and `--fleet` runs it against every `[[dashboard.sources]]` sensor. It reads the new
  `GET /config/effective` (admin), which answers the running configuration with every credential redacted the
  way `hackerpot config` redacts it.
- **Routes, client and metrics for the above.** `/changes`, `/changes/:id`,
  `/changes/:id/claim|approve|reject`, `/access/grants`, `/access/grants/:id`,
  `/access/grants/:id/approve|reject|revoke` and `/config/effective` are in the OpenAPI document and the typed
  client (`changes.*`, `access.*`, `effectiveConfig()`), and refused to tenant-bound keys. A route may now be
  open to any authenticated identity (`access: "authenticated"`), used for asking for elevation. New gauges
  `hackerpot_change_pending`, `_pending_oldest_seconds`, `_pending_overdue`, `hackerpot_change_held_areas`,
  `hackerpot_access_grants_active` and `hackerpot_access_requests_pending`, and the
  `HackerpotChangePendingTooLong` alert.
- **Restore drills.** `hackerpot backup drill [<file>] [--target <dir>] [--keep] [--record]` restores the
  newest bundle (or the one named) into a scratch directory, starts `hackerpot serve` on it as an isolated
  child process (loopback listeners on free ports, file store only, no webhooks, sinks, paging, cluster or
  outbound feeds, a one-off management key, shared-system environment variables removed), waits for `/ready`,
  and checks the restore, the operator log chain, the hit count `/stats` reports, the data keys and the config
  hash against the bundle. With `rto_seconds` and `rpo_seconds` it also fails a drill whose restore plus start
  took too long or whose bundle was too old. Prints JSON and one line per check; exits 1 on any failure.
  `[backup.drill]` (experimental, off by default) runs it on a schedule (`schedule`, default 7 days), on the
  cluster leader only, recording each run as `backup.drill` in the operator log and as
  `hackerpot_backup_drill_*` metrics, with four alerts (`HackerpotBackupDrillFailing`, `...Overdue`,
  `...RtoMissed`, `...RpoMissed`) and runbooks. `runBackupDrill` and `BackupDrillScheduler` are exported.
- **Service level objectives.** Seven SLOs (webhook delivery 99.5%, paging delivery 99.9%, alert latency 99%
  within 60 s, ingest latency 99% within 250 ms, management availability 99.9% and latency 99% within 500 ms,
  sensor freshness 99.5%) over a rolling 30 days, with recording rules for six windows and multi-window
  burn-rate alerts: 1 h and 5 min above 14.4 times the budget rate pages, 6 h and 30 min above 6 times opens a
  ticket. The targets are one table in `scripts/monitoring.mjs`, which generates the rules, the Helm
  `PrometheusRule` and a new **HackerPot / Service levels** Grafana dashboard. [Service
  levels](docs/operations/slo.md) has the indicators, the error budget policy and a runbook per SLO.
- **Service-level histograms.** `hackerpot_alert_delivery_seconds{channel}` (incident to accepted webhook or
  opened page), `hackerpot_alert_deliveries_total{channel="webhook",outcome}`,
  `hackerpot_management_request_duration_seconds{code}` and `hackerpot_store_write_duration_seconds`, all
  experimental and present from the first scrape.
- **Upgrade and rollback testing.** `scripts/upgrade-it.sh [<tag>]` unpacks the previous release from git,
  installs its own dependencies and runs it and this tree over one data directory (file store, and Redis with
  `HP_IT_REDIS_URL`): the previous release writes, this one starts under the unchanged config and reads it all
  back, writes more with every section it knows, and the previous release starts on the result again. The
  `upgrade` job in the integration workflow runs it; `tests/upgrade.test.ts` runs the same scenario with this
  build on both sides in `npm test`. [Upgrading](docs/start/upgrading.md) lists the tested paths, what a
  rollback costs and every on-disk format with its version marker.
- **Format markers for the triage and policy history files.** `{"op":"format","format":"hackerpot-triage/1"}`
  and `{"type":"format","format":"hackerpot-policy-history/1"}` are read as no-ops, so a later release can
  start writing them and still be rolled back to this one. Nothing writes them yet.
- **A soak harness.** `npm run soak -- --replicas 3 --hours N --rate R` starts several replicas from source on
  one Redis with `[cluster]` on (from `--redis`, `HP_IT_REDIS_URL`, `REDIS_URL`, or a private `redis-server`
  it starts; skipped, saying so, when there is none) and drives them at a fixed rate with corpus benign and
  hostile requests, decoy-probe canaries, FTP/SMTP/telnet sessions, management API reads and dashboard
  queries. Each interval it prints and saves p50/p95/p99 per kind of traffic, and per replica resident memory,
  heap, event-loop delay, open handles and descriptors (from a probe loaded with `--import`), store errors,
  sink queues and drops, and who leads. Canaries, each from an address used once, are looked up in the Redis
  hit log and at a Splunk HEC endpoint inside the harness, so a lost hit is found rather than inferred.
  `--chaos` kills the leader with SIGKILL mid-run and restarts it, and the report states the handover time.
  Pass or fail is judged against `scripts/soak-limits.json` (memory slope, p99 per kind, error rate,
  unexplained drops, one leader at a time, leaderless time, event-loop delay, fd growth; unknown keys
  refused), and `soak-report.json` and `soak-report.md` are rewritten after every interval. See [soak
  testing](docs/testing/soak.md).
- **A capacity table for several replicas.**
  [Performance](docs/operations/performance.md#several-replicas-sharing-redis) now has short-run numbers for
  three replicas on one Redis at 40, 200 and 400 requests a second, with the machine, the duration and how to
  run the long version.
- **`hackerpot_notify_suppressed_total{reason}`** (experimental) counts the events the notification hub held
  back from every sink, `dedupe` and `ceiling`. The SIEM sinks sit behind the hub's fixed 200-events-a-minute
  ceiling, and those events appeared in no sink's drop counter; `NotificationHub.suppressedCounts()` exposes
  the same numbers.
- **The operator checked further in kind.** `deploy/operator/it.sh` now also checks the sensor's pod is
  running and ready as uid 65532, that the `Ready` condition follows a scale to two replicas with
  `observedGeneration` caught up, and that deleting the `HoneypotSensor` removes everything it owned. The
  Integration workflow runs it as the `operator` job, with the pinned tools from the new `scripts/helm-it.sh
  --tools-only`. See [the operator in kind](docs/testing/kubernetes-operator.md).
- **The arm64 image is run, not only built.** `scripts/arm64-it.sh` builds the linux/arm64 image under QEMU
  and runs every `scripts/image-it.sh` check against it, the healthcheck included (`HP_IT_PLATFORM`,
  `HP_IT_WAIT` are new there); the Integration workflow's `arm64` job runs it nightly and on demand. See [the
  arm64 image](docs/testing/arm64.md).
- **A provenance dry run for forks.** `.github/workflows/provenance-dry-run.yml` (dispatch only, refused in
  the upstream repository) builds a throwaway image into the fork owner's GHCR, signs it keylessly, attests
  its SBOM, generates SLSA Build Level 3 provenance with the generator tag the release pins, and verifies all
  three with `cosign` and `slsa-verifier`. `scripts/provenance-dry-run.sh` dispatches it and `publish.yml`'s
  own dry run on a fork and checks the results. The release workflows are unchanged. See [the provenance dry
  run](docs/testing/provenance-dry-run.md).
- **Opt-in suites against real vendor accounts.** `tests/integration/vendors/` exercises the Cloudflare (list
  and access rules), AWS WAF and Azure WAF block push connectors, the PagerDuty adapter and `[management.jwt]`
  against authentik end to end, cleaning up after themselves, each skipped unless its variables are set and
  untouched by `HP_IT_REQUIRE`. [Vendor test accounts](docs/testing/vendor-suites.md) lists every variable and
  the least privilege to grant each account.
- **Legal holds in the evidence bundle (experimental).** With `[holds]` on, `legal-holds.json` lists every
  hold in force during the period: its state at the period's end, reason, who set it and when, expiry, and who
  lifted it and why. Selectors appear as counts and ranges only, and an address or pseudonym in a reason is
  masked. The file also counts holds set, lifted and expired in the period, says how each enabled store's
  retention treats a hold, and lists the `hold.*` events. The `legal-holds` check maps to SOC 2 C1.1 and P4.2
  and to ISO 27001 A.5.28, A.5.31 and A.5.33. It fails when the holds file cannot be read, or when a store's
  retention cannot keep held records (Elasticsearch with `ilm = true`).
- **Config change control and access grants in the evidence bundle (experimental).** `config-changes.json`
  lists the protected changes proposed, decided or pending in the period, as of its end: areas, proposer and
  approvers by name, the decision, and how many settings each touched, never the values. `access-grants.json`
  lists the grants requested, approved, rejected, revoked or expired, with identity, scope, duration,
  approver, expiry and the requests made through each. The `config-change-approval` check (CC8.1; A.8.32,
  A.8.9) fails on a break-glass approval or one with too few approvers. The `access-grants` check
  (CC6.1–CC6.3; A.8.2, A.5.18) fails on a grant approved by the identity it elevates, or one longer than
  `max_duration`. A feature that is off reads `not-applicable`. `GET /compliance/evidence` takes holds,
  changes and grants from the running service. The CLI reads their state files. Secret-shaped values in a
  pending change's state are scrubbed from the bundle like the config's.
- **Playbook webhook secrets take secret references (experimental).** A webhook step's `secret` may be
  `vault:…`, `env:…`, `file:…`, `aws-sm:…`, `gcp-sm:…` or `azure-kv:…`, read with the config's providers
  when the playbooks load and again on SIGHUP and every `[secrets] refresh_seconds`. One that cannot be read
  at startup is a config error naming the step; on a later pass the value in use is kept and logged. A
  malformed reference is refused when the file is read. Only the reference stays with the playbook, so no
  view, dry run, run state or operator-log entry holds the value. Inline values still work, and
  `hackerpot playbooks validate` warns about them without failing. `PlaybookSecrets`, `inlinePlaybookSecrets`.

### Changed

- **Backups carry the state files they used to miss (experimental).** New bundle parts, each only when its
  feature is on and file-backed: `scores` (the file store's score checkpoint, with `--hits`), `blockpush`,
  `kits` (every file under `[kits] dir`), `playbooks`, `holds`, `change-control`, `access`, `archive`,
  `scim` and `data-keys`. They are copied whole as base64 records, so a restored file is byte-identical, and
  restored where the target config puts them, staged and moved aside like the other parts. The kit store
  goes back as a directory. The wrapped data keys are merged rather than replaced: this installation's keys
  stay current and the bundle's are added as retired, so the original sealed files stay readable. A plain
  bundle holding the change-control state, which includes approved secrets, says so. The restore drill
  points every state path into its scratch directory and checks the restored files read back
  (`state`). `MAX_BACKUP_STATE_BYTES`, `BackupStatePart`.
- **SIEM and log-shipping sinks get every incident.** Syslog, Splunk HEC, Kafka, OTel logs, Sentinel and
  Chronicle are no longer behind the notification hub's 60 s dedupe and 200-a-window ceiling, nor sent its
  suppression summary. Their own bounded queues and `hackerpot_sink_dropped_total` cover them. Paging,
  webhooks and chat keep both bounds, so `hackerpot_notify_suppressed_total` now counts alerting suppression
  only. `NotificationHub.add(sink, { unbounded: true })` registers a sink of your own the same way.
- **Ticket webhook replays are refused cluster-wide.** With `[cluster]` on, inbound Jira and ServiceNow
  delivery nonces go to Redis (`SET NX PX`), so a delivery is taken once by the whole cluster rather than
  once per replica. If Redis cannot be reached or does not answer within 2 s, the delivery is refused with
  `503` and `Retry-After`, counted as `reason="unavailable"`. Without `[cluster]` the per-process cache is
  unchanged. `redisWebhookNonces`, `WebhookNonceStore`.

- **`hackerpot config` redacts `key` and `key_sha256`** wherever they appear, as it already did `api_keys`.
- **Existing dashboard authentication keeps every power it had.** Basic, token, `authorize` and `auth =
  "none"` admit an `admin`, so every control the deployment granted still works with no change to the
  config. Saving a filter now needs the analyst role or higher, which only matters once a viewer role is
  configured.
- **An operator listener bound beyond loopback without TLS now warns at startup.** The management API and
  the metrics listener still start; the warning says the API key and the captured data cross the network in
  the clear. The shipped compose stack, which binds the management API on its private network, prints it;
  see the Docker page for the TLS variables that silence it.
- **Privacy access and erasure requests also cover triage records and address-specific suppressions.**
- **A SIGHUP reloads `[policy]` only when that section changed; when it replaces a policy applied at runtime, it
  warns and records a new version.**
- **`[webhooks]` changes on reload are reported as needing a restart instead of being ignored.**
- **SECURITY.md is a full advisory process:** private reporting through GitHub, response targets by severity,
  CVEs through GitHub Security Advisories, 90-day coordinated disclosure, credit, and how fixes reach every
  supported line. The issue chooser points security reports there.
- **With `[privacy] scope` including `"sinks"`, Splunk, Kafka and OpenTelemetry logs also receive pseudonyms
  instead of addresses, like syslog, webhooks and the paging sinks.**
- **Viewers and keys bound to tenants are refused triage, suppressions, the policy's history and the honeytoken
  registry, which every tenant of a process shares; their dashboard hides those screens and controls.**
- **A dashboard link of the form `#incidents?id=<id>`, as paging and ticketing alerts send, opens that incident
  expanded.**
- **The policy's history stays refused to tenant-bound readers, now as a documented decision:** one policy
  serves every tenant, and its rules can name the operator's own ranges.
- **`hackerpot store rekey` also re-seals the triage file and the honeytoken registry file.** With
  `[store.file] kms` it rotates the data key first and drops the retired one once every line is re-sealed.
- **`hackerpot tokens` reads the resolved configuration when `[store.file] kms` is set, so the registry file
  opens.**
- **The compliance report's at-rest row says when the data key is wrapped by a key service.**
- **Syslog operator log lines carry the previous entry's hash:** `prev=` in text, `cs3Label=prev cs3=` in CEF.
- **`HackerpotManagementKeyBruteForce` also covers spent request budgets; its runbook explains how to tell the
  two apart.**
- **A management API with only `[management.jwt]` configured no longer needs `api_keys`.**
- **Data-subject erasure also removes the address from explicit cases:** the `ip:` member is removed and the
  address in titles and timeline lines becomes `[erased]`.
- **Dashboard sign-ins through SAML count as distinct identities for policy-change approval, like OpenID
  Connect and forward auth.**
- **`[secrets.aws]` and `[secrets.azure]` credentials are reused by the AWS and Azure block push connectors.**
- **The syslog `json` format clips the path, method, body and detector fields so that a record cut to
  `max_bytes` stays valid JSON.** ECS and OCSF fields are clipped down to 4 characters (was 16) to fit.
- **The Telnet and SSH shell prompt shows at most 32 characters of the login name.**
- The image is distroless (`gcr.io/distroless/nodejs22-debian13`, pinned by digest), runs as uid 65532 and has
  no shell; the Helm chart and manifests follow (uid/fsGroup 65532, `preStop` without a shell,
  `NET_BIND_SERVICE` plus the unprivileged-port sysctl only for a port below 1024). Volumes created by an
  older image need re-owning; see docs/start/upgrading.md.
- **`.dockerignore` is an allowlist.**
- **With `[cluster]` on, only the leader checks case response-time targets and escalates breaches.**
- **`hackerpot backup` carries the operator log's time-stamp anchors (`<path>.anchors`), outside the chain
  check.**
- **`[residency]` checks the block push connectors' endpoints (`blockpush.cloudflare`, `blockpush.aws`,
  `blockpush.azure`), which receive attacking addresses.**
- **The Kubernetes operator's Deployment and the sensor pods it renders run as uid 65532, like the image.**

- **A spent request budget is counted as `hackerpot_management_refused_total{reason="rate_limited"}`,**
  no longer under `throttled`, so `HackerpotManagementKeyBruteForce` pages only for failed
  authentications. The operator log action stays `auth.throttled`.
- **The release and CI tarball check allows packages up to 8 MB** (was 4 MB).
- **The file store's pruning asks before deleting a segment.** `RotatingJsonlWriter` takes `retain` and
  `onArchived` hooks; a kept segment does not count toward `max_archives`. `FileStore` takes `holds`,
  `retainArchive` and `onArchived`, and `segmentHeld(segment)` says whether a segment holds a held record.
- **SigV4 signs a binary payload.** `SignableRequest` takes `payloadHash`, for a body that cannot be carried
  as text, and `GcpProvider` exposes `bearerToken()` and `forgetToken()` for other Google APIs.
- **The Postgres store honours legal holds.** With a hold active, retention checks each expired partition for
  a held row before dropping it. A partition holding one is kept, and only its other rows are deleted, 10,000
  a pass. It is dropped once nothing in it is held. Every hold selector becomes a bind-parameter condition on
  the table's own columns. Tenant retention and erasure carry the same condition, and an erasure reports the
  held rows it kept. A hold whose range does not parse stops deletion until it is lifted, and is logged once.
- **The ClickHouse store honours legal holds.** A table TTL cannot skip a held row, so with `[holds]` enabled
  the store removes the TTL from both tables at startup. A sweep then runs every five minutes, gated by
  `[cluster]`. It deletes rows past the retention age that no active hold covers, with their annotations, in
  the configured `erase_mode`, 10,000 a pass. Erasure keeps held rows, stored and buffered, and counts them in
  its report. Holds travel as `{h<i>_<what>:Type}` parameters. A hold whose range does not parse, or holds
  naming more members than one request carries, stop deletion until lifted.

### Fixed

- **An ECS-schema Elasticsearch store now expires, exports and erases.** Retention, subject export and erasure
  named the native layout's `timestamp` and `ip` fields, which an ECS index does not map: retention deleted
  nothing, a subject export failed with a 400, and an erasure answered "0 removed" while every document stayed.
  All three now use the schema's own fields, and the export decodes ECS documents.
- **`hackerpot config` printed the dashboard's management API key unredacted.**
- Several replicas behind a load balancer no longer each page for the same attack, resolve the same alert,
  send the same hourly summary, or race each other's retention sweeps over a shared Redis hit log or
  Elasticsearch index (with `[cluster] enabled = true`).
- **A reputation verdict never reached the first incident from an address when pseudonymisation or triage was
  on:** `PseudonymizingStore` and the suppression wrapper did not forward `annotate`.
- **Unknown keys under `[oplog]` are now refused instead of being silently ignored.**
- Honeytoken scrubbing missed copies past the first 16 KB or beyond 32 copies, URL-token material outside the
  start of the path, detection summaries and metadata, shadow detections, the method and header names.
- **The trace root span's `url.path` carried honeytoken material, and spans carried `client.address` in clear
  with `[privacy] scope` including `"sinks"`.**
- **The dashboard search box no longer throws out of the feed on a query nested deeper than 32 levels.**
- **A rule id containing a newline or a Unicode line separator could forge lines in a policy diff.**
- **A malformed secret reference's error repeated the offending path segment.**
- **STIX export threw for timestamps near the maximum date.**
- **The dashboard no longer requests a policy history it does not have, which logged a 404 in the browser
  console.**
- **Opsgenie `user:` responders are sent as `username`, as the Alert API requires.** Paging sinks no longer
  retry a request the service refused as invalid (4xx other than 401, 408, 409, 425 and 429), and they wait
  out a `Retry-After` (up to 30 s) before retrying.
- **`hackerpot export --format misp-feed` on a Node with a FIPS provider explains the MD5 refusal instead of
  failing with an OpenSSL error.**
- **`scripts/helm-it.sh` no longer loses a probe's answer when the probe pod finishes before kubectl
  attaches.**
- **`hackerpot config` printed service tokens and retired pseudonym keys.** `[service-tokens] tokens` values
  and `[privacy] previous_keys` are now redacted like every other credential.
- **`hackerpot config` no longer prints service tokens.** The values of `[service_tokens.tokens]` were shown
  verbatim by `hackerpot config` (and so would have been by `GET /config/effective`); they are redacted now,
  names kept.
- **The alerts page counted the wrong number of rules.** It said 19 alert rules where 23 shipped, and that
  store latency was not exported; it now lists the rule groups, the SLO rules and the four dashboards.

## [0.4.0] - 2026-11-25

### Changed

- **The `standalone` preset uses `block_threshold` and `tarpit_threshold`.** Its last rule matched every
  request, so the score ladder behind it was never consulted: `tarpit_threshold` had no effect, the
  block line was a hard-coded 40 whatever `block_threshold` said, and the startup line printed both as
  if they were active. Its rules are now `confirmed-block` (the block threshold), `proof-block`,
  `detector-choice` (only when the detector named a response of its own, so bait is still served),
  `repeat-tarpit` (the tarpit threshold) and `first-probe` (a plain 404). **Migration:** a standalone
  deployment now tarpits an address past `tarpit_threshold` (15 by default) on requests that carry no
  bait of their own, where it used to answer 404. To keep the old answers, set `tarpit_threshold` equal
  to `block_threshold`.
- **`protect-app` takes `tarpit_threshold` when the file sets it.** Left out, it keeps its own 25. The
  presets are functions of the thresholds now (`standalone({ blockThreshold, tarpitThreshold })`,
  `protectApp({ tarpitThreshold })`), and `PRESET_THRESHOLDS` says which one reads which.
- **The shipped `hackerpot.toml` leaves `block_threshold` and `tarpit_threshold` commented out.** Set
  there, they were handed to whichever preset was chosen; a copy of the reference file would have moved
  `protect-app`'s tarpit line from 25 to 15.
- **The built-in decoys serve seeded secrets.** The fake `.env`, `.aws/credentials` and `.git/config`
  carried AWS's documentation key `AKIAIOSFODNN7EXAMPLE` and `github.com/example/example.git`, the same
  in every install and the first thing a harvesting tool learns to skip. They are now generated from
  `[detectors.decoy-path] seed` (random per start when unset): realistic, different per install, and
  pointing at nobody else (the git remote is under `.internal`). `decoySecrets(seed)`,
  `decoyPathsFor(seed)` and `DEFAULT_DECOY_SEED` expose them.
- **Dotfile and VCS decoys match at any depth.** `/laravel/.env`, `/backup/.git/config`,
  `/public/.git/HEAD` and `/blog/wp-config.php.bak` get the same bait as the root. A decoy's `match` takes
  `"anywhere"` as well as `"exact"` and `"prefix"`, also from a file (`match = "anywhere"` on a
  `[[detectors.decoy-path.decoys]]` with a `path`). The nginx generator emits depth-agnostic locations
  for them.
- **The file store redacts credentials before writing.** Authorization, Cookie, API-key and secret-named
  headers, and secret-named form or JSON fields, are written as `[redacted]` and scrubbed from detection
  summaries, as the dashboard has always shown them. `[store.file] redact` (default true),
  `secret_headers`, `include_headers` and `include_body`; the startup line says `redacted` or
  `UNREDACTED`. **Migration:** set `redact = false` to keep writing credentials verbatim.
- **An extra detector replaces the default one with the same id** instead of running beside it, as
  extra response actions already did. Two detectors with one id scored one request twice.
- **The default detector set watches the built-in decoys' planted secrets** with a `honeytoken`
  detector (they exist only in what the decoys hand out, so a replay is proof). With a config file the
  same happens through `[detectors.decoy-path] honeytokens` (default true), merged with the file's own
  `[detectors.honeytoken] tokens`. A `honeytokenDetector` of your own in `extraDetectors` replaces it:
  keep `decoyHoneytokens(DEFAULT_DECOY_SEED)` in its list to go on watching them.
- **`trapFormGuard` also checks a parsed body for honeytokens,** nested objects and JSON arrays
  included, so a harvested token sent in the body of an API request that looks ordinary on its
  headers is caught. Exported under that use's name too, as `honeytokenGuard`.

### Added

- **`[policy]` notices at startup.** A threshold the chosen preset does not read, or one shadowed by a
  rule that matches every request, is named in a `warning` line (`policyNotices(config)`), at startup
  and after a reload.
- **`detectorResponds` in a rule's match** (`detector_responds` in `[[policy.rules]]`): whether the
  detection named a response of its own, which is how a rule hands bait to `"@detector"` without
  swallowing every other request.
- **`[metrics]`: a listener that serves only `/metrics`.** No captured data and no API key, so
  Prometheus can scrape it without `[management]`. `host`, `port` (9502), `path`, `allowed_clients`.
  `MetricsListener` in the library.
- **`hackerpot_refused_blocked_total`** and a `refused` log line, at most one a minute per address:
  requests refused because their address was already blocked. They run no detector and record no
  incident, so a block's effect was invisible. `engine.on("refused")`,
  `engine.counters().refusedWhileBlocked`. `[logging] refusals`.
- **`verdict` log lines for edge bans** (`[logging] verdicts`, `burst_hits`, `burst_window_ms`): one
  stable line, `kind` then `ip` then `reason`, for each hit worth acting on at the edge: `proof`,
  `block`, or `burst` (3 hits within 5 s by default, which a person cannot do). Example fail2ban filter
  and jail, with the Docker `prerouting` caveat, in [edge bans](docs/operations/edge-bans.md).
- **`[dashboard.controls]`** (`test_request`, `preview_policy`, `edit_policy`): the dashboard's controls
  from the file, each off unless granted; `edit_policy` with `auth = "none"` is refused.
- **`ua-rotation` detector** (opt-in): one address presenting several User-Agents within seconds.
  Suspicion only, meant for a standalone trap.
- **More scanner signatures.** ReconX and WPScan name exploitation tools (proof); Censys, LeakIX
  (`l9explore`, `l9tcpid`), Expanse, InternetMeasurement and Modat are survey scanners
  (`surveyScannerUserAgentPatterns`, suspicion only); `python-httpx` joins the scripting clients.
- **Every key in the reference `hackerpot.toml`.** It claimed to list every default and lacked
  `trusted_proxies`, `proxy_hops`, `forwarded_header`, `ignore_paths`, `ignore_path_patterns`,
  `[responses.pass]`, `[detectors.path-novelty]`, `[detectors.marker-drift]`,
  `webhook_global_max_per_minute` and the rule keys. A test now reads every key the schema asks for
  and finds it in the file.
- **The changelog is cut at release.** The publish workflow moves `[Unreleased]` into the version it
  publishes (`scripts/cut-changelog.mjs`) and commits it with the release; earlier releases have been
  split out below.

## [0.3.0] - 2026-10-25

### Changed

- **`observe` and `protect-app` now pass weakly flagged requests to your application.** Both presets
  promised that a visitor would notice nothing ("answered as though nothing is here", "answered
  normally"), but in middleware mode every flagged request was answered by the honeypot, so a real
  page with one odd header came back as a 404. Their catch-all rules now respond with the new `pass`
  action: the incident is recorded, scored and alerted on exactly as before, and the request continues
  to your routes. Decoys, proof and exploitation attempts are handled as they were. **Migration:** to
  keep the old 404, use a rule that responds with `not-found` (`{ id: "observe-everything", match: {},
  respondWith: "not-found" }`), or the same in `[[policy.rules]]`. Standalone, `pass` is still a 404.
- **`trustProxy` reads the forwarded chain from the right.** It took the leftmost `X-Forwarded-For`
  entry, which is the one the client writes, and believed the header from any peer. It now takes the
  entry your proxy appended (the `hops`-th from the right, default 1). Set `proxy.trustedProxies`
  (`[server] trusted_proxies`) to have the header read only from your own proxies. Adapted from
  bothandlerjs, so both libraries resolve one request to one address. **Migration:** behind one proxy
  that overwrites the header nothing changes; behind several, list them in `trusted_proxies`.

### Added

- **`pass` response action** (`respondWith: "pass"`, `[responses.pass]`): record, score and alert,
  then let the request continue to the application with `next()`, in every middleware adapter. A passed
  request is never body-read, gets no probe marker, and teaches the site baseline from the
  application's own answer. Standalone it answers a plain 404.
- **`ignorePaths`** (`[engine] ignore_paths`, `ignore_path_patterns`): paths skipped before anything
  else, with no detection, block check or record. A string ending in `/` is a prefix, any other string
  the exact path, a RegExp tested as written, on the normalised path. Counted as a bypass with reason
  `ignored-path`. The corpus and testing docs already pointed WordPress sites at this option; it now
  exists. Adapted from bothandlerjs.
- **`proxy: { trustProxy, trustedProxies, hops, header }`** (`[server] trusted_proxies`, `proxy_hops`,
  `forwarded_header`; `TRUSTED_PROXIES`, `PROXY_HOPS`). An entry that is not an address or CIDR, an
  empty list, a hop count below 1, and proxy settings left behind with `trust_proxy` off are refused at
  startup.

## [0.2.0] - 2026-10-25

### Changed

- **The dashboard is built from the OSQD UI kit (`@osqd/ui`), as bothandlerjs's is.** The kit's
  stylesheet is read at build time (a devDependency, like `@osqd/jql`) and stamped ahead of the
  page's own rules in the same nonced `<style>` and the same adopted sheet, so the CSP, the
  runtime dependencies and the offline page are unchanged. Panels are the kit's cards, counters
  its stat tiles, ranked bars its bar list, badges its chips — detectors wear its hue tags, held to
  4.5:1 in every theme — and tables, buttons, fields, segmented ranges, tabs and toasts its own.
  The categorical series and the sequential and ordinal ramps are the kit's too. The shared
  computed-style contract now pins the kit's look, and bothandlerjs's suite holds its page to the
  same values.
- **Seven themes instead of two.** The theme button is a picker: `auto` (the default, following
  the system's light or dark setting), `light`, `dark`, `graphite`, `midnight`, `contrast`,
  `paper` and `slate`. A choice stored by the old toggle still applies. `<hackerpot-dashboard>`'s
  `scheme` takes the same names. The accessibility pass now runs in four of them.

### Deprecated

- **The dashboard's own colour tokens as an override surface** (`--accent`, `--text`, `--page`,
  `--surface`, `--s1`…`--s8`, `--q0`…`--q12`, `--o1`…`--o5`, …). They still work in this release —
  they are aliases of the kit's `--oq-*` tokens now — but set the kit's tokens instead; see
  [embedding](docs/operations/embedding.md#theming). The old names will be removed in a later
  release.

## [0.1.3] - 2026-10-13

No user-facing changes recorded.

## [0.1.2] - 2026-10-13

No user-facing changes recorded.

## [0.1.1] - 2026-10-13

The first tagged release. Everything recorded before it is listed here.

### Added

- **The dashboard is tested in a real browser.** `npm run test:browser` drives the page with
  Playwright under every engine in CI — the feed opens with a keyboard, filters and groups and
  pages, saves a filter the next page finds, fits a 390px screen without scrolling sideways, and
  has no serious axe violation on any screen. It also pins the shared look as computed styles, so
  a rule that stops applying fails here rather than being noticed in a screenshot months later.
  The DOM half of the client had string matching before this — "the bundle contains the word
  ArrowDown" — which passes just as happily against a handler wired to the wrong element, and
  which let a stylesheet ship truncated with every test green.
- **A detector or an action named anywhere opens its entry.** The Reference screen is now an
  index beside one open entry, the shape bothandlerjs's has, and the names in an opened incident
  are links into it: the card says what that detector saw here, and the entry says what it looks
  at in general.
- **The Policy screen says what has already been changed.** Beside the editor, a Changes panel
  lists what was replaced in this process at runtime and by whom where authentication could say,
  and Export downloads the rules being edited.

- **A Policy screen, and a Reference screen.** The policy endpoints had no page: `previewPolicy`
  and `editPolicy` were served and nothing used them. Now there is an editor for the rules, a
  preview that replays them against the incidents on screen and lists what each would answer
  differently, an Apply that needs `editPolicy` (and so authentication), and a Draft a rule button
  on an opened incident. Reference explains every detector and response action on a screen of its
  own, filterable, with nothing fetched — both screens bothandlerjs has had.
- **The Incidents toolbar is bothandlerjs's, with its saved filters.** Save the search and the
  outcome chip under a name, load it from the list, delete it; the dashboard keeps them for anybody
  who opens it (`savedFilters.file` keeps them across restarts, `GET`/`POST /api/filters`), and the
  browser keeps a copy for a dashboard that comes back empty. Alongside: completion in the search
  box, a From/To window, Order and Group with roll-up and *Only this*, a pager with a page size above
  and below the table, confirmations as toasts, `outcome:` in the query language, and the counter
  strip bothandlerjs keeps above its views.
- **An opened incident ends with what can be done with it,** as a bothandlerjs row does: copy or
  download its replay line (the same JSON line the Incidents export writes, which `hackerpot
  replay` reads), and — where the `testRequest` control is granted — test this request, which
  puts its method, target, headers and body into Test a request. Below that, a quiet footer with
  the time, the rule that chose the response and the incident id.
- **`LegacyDetection`,** the old detection shape, exported as a deprecated type for code that has
  to name it while it moves over.
- **Incidents can be exported, and the dashboard has bothandlerjs's keys.** Export downloads the
  incidents the filter shows as JSON Lines that `hackerpot replay` reads as they are, so a set of
  requests seen on one honeypot can be run through another configuration. `/` searches the
  incidents, 1–6 switch screens, and Escape clears the search.
- **The dashboard can test a request, as bothandlerjs's can.** With the `testRequest` control
  granted, a Test a request panel sits beside the Incidents table: paste a User-Agent, a curl
  command or a request with its headers, press Try it (or Ctrl+Enter), and it shows the detectors
  that fire with their reasons, the score and confidence, and the response the policy would
  choose. The endpoint existed; nothing on the page used it. It is a dry run, and without the
  control the panel is not shown. The demo grants it.
- **Exemptions and evaluation time are measured.** A request let through by the allowlist or a
  service token used to leave no trace in `/metrics`, and an exemption nobody can observe is a
  control nobody can audit. `hackerpot_bypassed_total{reason}` counts them — once, at the front
  end that decided, so the form guard re-checking the same request does not count it again — and
  both reasons are present from the first scrape so an alert has a series to watch.
  `hackerpot_evaluation_duration_ms` is a histogram of time spent in detection, on bothandlerjs's
  own bounds, since a millisecond means the same thing in both. It is measured with a monotonic
  high-resolution timer rather than the injectable clock, whose millisecond resolution would put
  every sub-millisecond evaluation at zero. The dashboard's dry run is neither counted nor timed.
  An in-process dashboard now renders these too, and with them the detector failures it had
  always dropped by reading the store alone.
- **Shadow mode has a metric, and scores have a distribution.** Shadowed detectors exist to
  trial a detector on real traffic, and until now their findings were recorded on each incident
  and counted nowhere, so the one question shadow mode answers had to be reconstructed from the
  store by hand. `hackerpot_shadow_firings_total{detector}` counts them, apart from
  `incidents_by_detector` because a shadowed finding decided nothing. `hackerpot_proven_total`
  says how much of what was caught is proof rather than suspicion, and a `hackerpot_score`
  histogram shows how close traffic runs to a block across the whole run rather than the
  dashboard's last thousand incidents. The buckets share bothandlerjs's name and not its values:
  a cumulative score here is unbounded and decided at 15 and 40, so the bounds sit there.
- **Runtime changes are marked on the traffic charts.** The Notices panel answers "was there
  a change?"; a dashed mark on the incident-volume chart answers "did the traffic change
  because of it", which is the question somebody actually has after tuning a rule. Marks are
  placed from the bucket span rather than by index, so one lands where it happened however
  coarse the buckets are, and a change outside the window is dropped rather than clamped to
  the edge — a clamped mark would claim a change happened inside a range it did not. Both the
  Overview and Statistics volume charts carry them, since both draw the same corpus.
- **The dashboard shows what the honeypot has said about itself.** The engine already kept a
  bounded history of notices — startup warnings, an allowlist entry that matches nothing, a
  service token short enough to guess, and every `reconfigure` with the part it changed and
  who made it — and nothing ever surfaced it, so the only way to learn a rule was swapped at
  14:02 was to have been tailing the log at 14:02. There is now a Notices panel on Overview,
  behind `/api/notices` and the `overview` section, with repeats grouped into one row and a
  count so a recurring setting cannot bury the startup warning under it. It is engine-backed
  only: a dashboard reading another process's management API has no notices to show and is
  told so, rather than shown an empty panel that looks like silence.
- **Alerts can go to a NotifyJS hub.** `notifyJsSink({ url, token })` publishes to the hub's
  HTTP ingest, so honeypot alerts reach the same devices as the rest of your operational
  notifications. Written against `POST /api/notify` as the hub actually implements it, and
  each refusal is reported as itself — a hub with ingest switched off answers 404 by design,
  which must not read as a wrong URL, and 421/401/403/429 are a TLS problem, a revoked token,
  a role that cannot publish and a rate limit respectively. What is sent is thin on purpose:
  who, what and what the honeypot did, with no headers, no captured body and the path clipped,
  because it lands on a lock screen and the store already has the request in full.
- **The notification module has bothandlerjs's shape, and its safety properties.** `notify/` is
  split into `types` (the event contract), `hub` (the fan-out) and `sinks` (the destinations),
  so the two libraries are read the same way. Every sink now receives an **event** — `hit`,
  `downgrade`, `anomaly` or `error` — rather than a bare incident, `consoleNotifier()` ships as
  the sink to start with, and a `filter` (`types`, `minScore`, `certainOnly`) says what reaches
  each hub. The hub also gained the bounds that previously existed only inside the webhook
  dispatcher: repeats of one address and response collapse per window, a global per-window
  ceiling catches distributed traffic where every event differs, and what was suppressed is
  reported when the window rolls. Syslog and any sink you write are now covered by them too.
  Proof passes a `minScore` gate it would not otherwise clear, and failures and anomalies are
  never deduplicated.
- **Tune a policy against the traffic you just watched.** Three endpoints, each off unless the
  deployment grants it: `POST /api/test` runs a pasted curl command, header block or User-Agent
  through the detectors as a dry run (nothing recorded, no score moved, no response served);
  `POST /api/policy/preview` replays recent incidents against a candidate rule set and reports
  what would be answered differently; `POST /api/policy/apply` replaces the running policy,
  attributed to the viewer. Previewing is possible because a policy is pure, and the module says
  plainly what it is faithful about — the decision and the proof guard — and what it cannot be,
  namely what an action would have *done* and anything a rule reads off the live activity window.
- **`controls`: what a dashboard viewer may do, beside `sections` for what they may see.**
  `testRequest`, `previewPolicy` and `editPolicy`, every one off unless turned on — the opposite
  default to sections, because a section reveals what the dashboard already holds while a control
  reaches back into the engine. `editPolicy` refuses to start alongside `auth: false`: deciding
  what the honeypot does to every later request is a larger power than reading the captured data
  that page already shows. There is no role model, deliberately — a role is one listener per
  capability over the same handler.
- **A search box on the Incidents screen.** Fielded terms (`ip:`, `path:`, `detector:`, `action:`,
  `rule:`, `score:>20`, `ua:`, `actor:`), quoted phrases, parentheses and `$and`/`$or`/`$not`,
  with adjacent terms meaning `$and`. The operators carry a `$` because a bare "or" is a word that
  appears in User-Agents and paths, and nothing in the grammar throws — it backs a box somebody is
  still typing into. The vocabulary is a parameter, so a second screen reuses the grammar rather
  than growing a second dialect.
- **Addresses can be sent as networks, and secret headers can be named.** `redactIncident`
  now takes options: `maskIp` replaces the source address with its network (`/24`, `/48`),
  `secretHeaders` names the headers a deployment knows are secret, and `guessSecretHeaders`
  turns off the name-shape guess. Credentials and addresses are independent — a receiver may
  be trusted with one and not the other. Wired as `mask_ip` on `[syslog]` and on each webhook,
  and the masking helper the dashboard already used is now the one everything shares, so
  "masked" cannot come to mean two different things.
- **A corpus run can be compared against an earlier one.** `corpus --json` records one entry
  per case (served or not, which action, which detectors), and `corpus --baseline before.json`
  reports what changed side since — exiting non-zero when traffic that used to be served no
  longer is, or a case stopped meeting its expectations. This is the question a passing corpus
  cannot answer on its own, because cases are deliberately not pinned to exact actions.
- **The state caps are public, and a threshold above one is refused.** `MAX_IPS_PER_FINGERPRINT`,
  `DEFAULT_MAX_EVENTS` and `MAX_PATH_CHARS` are exported, and the config rejects a detector
  threshold the bounded state behind it can never reach — `distinct_ip_threshold` above what
  the registry remembers, `unique_path_threshold` above what an activity window holds. Such a
  setting is not a strict detector, it is a switched-off one that looks configured.
- **Evidence strength, alongside scores.** Every detection now has a tier — weak, moderate,
  strong, certain — derived from its score and `certain` flag unless it sets one, and the
  engine combines them by noisy-OR into a `confidence` in [0, 1] recorded on each incident.
  Each finding is worth less than the last, one root cause still counts once, and suspicion
  alone is capped at 0.95: only proof reaches 1. This closes the gap addition cannot — a pile
  of forgivable findings summing to a number that looks like proof, which once took a real
  visitor past the block threshold in seven page views. Rules can match `min_confidence` /
  `max_confidence`. Scores are unchanged and still drive the ladder and the stored totals.
- **A marker for whoever probes.** In middleware mode the honeypot can hand a signed,
  `HttpOnly` cookie to clients it answers as probes, so one actor stays correlated across
  changing addresses even when their fingerprint shifts — which is where `repeat-actor`
  stops working. The opt-in `marker-drift` detector fires on one marker presented from
  several addresses. It is set only on the honeypot's own responses (a visitor who trips
  nothing is never marked), never exempts anybody, and is never proof, since a cookie can be
  copied. `[markers] secret` is required rather than defaulted: a marker anybody can mint
  invents actors instead of correlating them.
- **One place incidents leave the process, and webhooks without the REST API.** A
  `NotificationHub` owns the fan-out, so the service publishes each incident once and every
  sink — the management feed and its counters, webhooks, syslog — receives it, with a failing
  sink isolated from its neighbours and from the request. Syslog was previously called by
  hand at two hit-path call sites because the broker belonged to the optional management
  server, which also meant **webhook alerting required enabling the management API**. Webhooks
  can now be configured at the top level (`[[webhooks]]`) and are delivered whether or not it
  is; `[[management.webhooks]]` still works, and the service now says so at startup when they
  are configured with the API switched off.
- **Names for sources you already know.** `ActorLabels` (and `[[actors]]`) puts a name on the
  addresses you can already identify — your uptime checker, a partner's integration, a
  vendor's scanner — matching on address ranges, ASN, organisation, User-Agent or reverse-DNS
  name, and recording it on the incident as `actor`. A label **never exempts**: a named actor
  is detected, scored and answered exactly as it would be otherwise; exemption remains the
  allowlist's job. `hideFromFeed` mutes a known constant source in the dashboard's live pane
  only — it is still recorded, counted and listed. Hostname matching resolves out of band and
  is never awaited on the request path, so no response waits on DNS.
- **The honeypot can learn what your site actually serves.** `engine.reportOutcome()` feeds a
  `SiteBaseline` with the status your application answered each request with — the middleware
  reports every request it passes through — and the baseline turns "unusual path" from a
  guess about your site into a measurement against it. The opt-in `path-novelty` detector
  reads it: one address asking for several paths the site has never served, or one such path
  being walked by many addresses at once, which no per-address volume threshold sees. It
  learns only from what the application served (never from what was requested), stays inert
  until warm, and shares the `path-probing` family with `path-bruteforce` so one walk is
  scored once.
- **A policy can be written as data, and every incident says which rule decided it.**
  `rulePolicy([...])` takes first-match-wins rules — matching on detectors, proof, either
  score, path prefixes or patterns, method and address ranges — and each one carries an id
  and a sentence, both recorded on the hit and returned from `evaluate`. `observe()`,
  `protectApp()` and `standalone()` are rule sets to start from and edit. In TOML:
  `[policy] preset` and `[[policy.rules]]`, with your rules consulted before the preset's and
  a `respond_with` naming an unknown or disabled action refused at startup rather than
  degrading to a silent 404. A `block` a rule asks for is still subject to the proof guard,
  and the refusal is now written into the incident's reason instead of being silent.
- **The engine announces what it does.** `engine.on("hit" | "shadow" | "error" | "warning" |
  "change", listener)` returns its own unsubscribe, and a listener that throws or hands back
  a rejected promise can only break itself — the remaining listeners still hear the event and
  the request is unaffected. `reconfigure(patch, { by })` reports what it replaced and by
  whom, `warn()` and `notices()` keep a bounded history for a dashboard opened later, and
  settings that would quietly do nothing (an unmatchable allowlist entry, a guessable service
  token) say so.
- **Time is injectable.** `clock` on the engine, the registries, the blocklists, the DNS
  cache, the audit, the webhooks and the dashboard, with `ManualClock` for tests.
- **The dashboard ships in the library, three ways and from two kinds of source.**
  `startDashboard(engine)` serves it on a listener of its own (loopback by default),
  `createDashboardHandler(engine, { basePath, auth })` mounts it on a server you run, and
  `<hackerpot-dashboard>` from `@osqd/hackerpot/element` embeds it in an admin page of yours.
  It reads either this process (an engine, a management server, a store) or another
  HackerPot's management API (`managementApiSource`). Authentication is required anywhere
  but loopback (basic, token or your own check), with a DNS-rebinding host check, a client
  allowlist, throttled credentials, concealed refusals if you want them, a nonce CSP,
  sections withheld on the server, and credentials redacted from captured requests by
  default. The standalone service serves it from a `[dashboard]` section, and
  **`hackerpot dashboard`** runs it as its own service beside a running stack, holding the
  management API key itself; `docker compose --profile dashboard up` does the same in
  containers. The old development proxy (`scripts/dashboard.ts`) and launcher are gone.
- **A command line.** `hackerpot serve | dashboard | check | config | replay | explain |
  detectors | robots`, published as the package's `bin` and as `@osqd/hackerpot/cli`. The
  flags the service took before (`--check`, `--replay`, `--explain`, `--print-config`) still
  work.
- **The traffic corpus is a package entry**, `@osqd/hackerpot/corpus`, with a runner and a
  scorecard: `npm run corpus`, and `runCorpus` against your own configuration.
- **Package layout** follows bothandlerjs: subpath exports (`/adapters`, `/cli`, `/corpus`,
  `/element`), `bin/hackerpot.mjs`, documentation in `docs/` shipped with the package, and a
  course.
- `HoneypotEngine.subscribe(listener)` and `publish(hit)`, for consumers attached after
  construction.
- **Published as `@osqd/hackerpot`, with a container image.** Every qualifying push to
  `main` publishes a version derived from its commits, a `v*` tag publishes exactly that
  version, and each release pushes `ghcr.io/osqd-ts/hackerpot`. `main` also pushes `edge`.
- **Decoy prefixes.** A decoy can match everything under a path at a `/` or `.` boundary.
  The built-in set uses it, so `/.env.production`, `/.git/index`, `/.aws/config` and
  `/actuator/env/...` are caught, and it gains decoys for heap dumps, Spring Cloud Gateway,
  CouchDB, Solr, Tomcat, Jenkins, Druid, GeoServer, router exploits, Fortinet, Yii and
  package-registry credentials.
- **Hidden traps** (`trapDetector`, opt-in): trap links, form fields and a header that no
  person can reach, treated as proof. `renderTrapLink`, `renderTrapField`, `trapFormGuard`
  for POST forms in middleware mode, and `generateRobotsTxt({ trapPaths })`.
- **Traffic audit** (`[audit]`, on by default): compares recent traffic with the hour before
  and reports spikes in flagged traffic, request rate, blocks, proof-guard refusals and
  detector failures, plus probe campaigns (many addresses suddenly probing a new path).
  Anomalies are logged and sent to webhooks.
- **Published crawler ranges** (`published_ranges`, opt-in): verifies Googlebot, Bingbot,
  GPTBot, OAI-SearchBot, ChatGPT-User and DuckDuckBot against the address lists their
  operators publish.
- **Service tokens** (`[service_tokens]`): a header secret that exempts your own monitors
  from detection, compared in constant time.
- **`hackerpot --explain`**: which detectors fire on one request, from a User-Agent, a curl
  command or raw headers. **`hackerpot --replay`**: what the configured detectors would have
  made of an access log.
- **Metrics**: `hackerpot_downgrades_total` and `hackerpot_detector_failures_total{detector}`.
- **Detectors**: `header-integrity`, `target-integrity`, `crawler-verification` (DNS).
- **Middleware**: proof required to block, fail-open on internal errors, shadow detectors,
  a detector deadline, and adapters for Koa, Fastify and Fetch-style handlers.
- **Webhooks**: timestamped signature (`X-Hackerpot-Signature-V2`), redaction by default, no
  retries on refusals, a global delivery cap and suppression summaries.
- **Tooling**: labelled traffic corpus, public-API pin, package load check, performance
  budgets, coverage thresholds, documentation link check, `SECURITY.md`.

### Changed

- **The Incidents search box speaks `@osqd/jql`'s text syntax.** The page kept a filter language
  of its own, adapted from bothandlerjs's; it is now the shared one, parsed into a JQL query and
  run by that engine, with this dashboard's fields as its vocabulary. What a saved filter says
  mostly means what it did, and a few things mean more:
  - `ip:` matches an address as a whole, so `ip:203.0.113.4` no longer finds `203.0.113.45` and
    excluding one address no longer excludes its neighbours. A prefix that ends on a boundary,
    `ip:203.0.113`, still finds the network; one that ends mid-octet, `ip:203.0.11`, does not.
  - `method:` and `outcome:` match exactly, ignoring case: `outcome:time` no longer finds
    `time cost`, which is written `outcome:"time cost"` (completion quotes it).
  - `score:` and `total:` compare as numbers: a bare `score:10` is equality where it was a
    substring that `score:1` also matched, and ranges (`score:10..20`, `score:40..`) and `=` work.
  - `-term` and `!term` negate, `field:$in(a, b)` and `field:$notin(a, b)` take a set, and
    `has:rule` / `-has:rule` ask whether a field is set. Each used to be searched for as text.
  - A quote after a field name holds the value together — `reason:"bait path"` is one term, where
    it was two — single and typographic quotes included.
  - A value that cannot be read as its field's kind (`score:high`, an empty `$in(`) matches
    nothing, and on a text field `path:>5` looks for the characters `>5`.

  Saved filters are still stored as the text that was typed, and the page still reads the first
  512 characters of it. JQL is bundled into the dashboard's browser script rather than installed
  beside it: `@osqd/jql` is a development dependency, and the package's runtime dependencies are
  unchanged.

- **The two dashboards look alike where they do the same work.** Both feeds put the row's colour
  at its left edge, print the date above the time, and lay their tables out with container queries
  against the panel rather than media queries against the window — which is the difference between
  a feed that survives being embedded in a 320px column and one that amputates its right-hand
  columns on an ordinary desktop. The panel, the note, the emphasised button and the counter strip
  are the same rules in both, and the Incidents screen carries a Reading this legend for the
  colours it uses.

- **Six dashboard modules are now the same file as bothandlerjs's,** byte for byte: the DOM and
  selector helpers, the pager, the saved-filter client and its server-side store, and the feed
  counts. `FeedCounts` takes an options object, and the saved-filter store is told which chips
  this dashboard draws.
- **The dashboard uses bothandlerjs's colours throughout,** its blue accent included; the amber
  accent is gone, and so is the page's narrower width. The Detector and Source IP boxes and Clear
  filter are replaced by the search language (`detector:`, `ip:`) and the chips, as in bothandlerjs;
  *Show only this address* now fills in `ip:` rather than refetching, and Show is called Load.
- **The dashboard shares bothandlerjs's colours and type.** The dark scheme uses the same neutral
  surfaces, lines and status inks (it had a blue cast of its own), tab counts are outlined pills,
  and badges, bar labels and a request's method use the same faces and weights.
- **Sessions, Actors and Threat intel are framed like the Incidents feed:** a titled panel with its
  count at the far end, the description and filters inside it, then the list — the frame
  bothandlerjs puts round its actor registry.
- **More of the dashboard is drawn the way bothandlerjs draws it.** A titled panel has a header
  strip: the title on a ruled line, with its scope and the table-view toggle at the far end. A
  counter tile leads with the number, then what it counts (a screen reader still hears the label
  first). Section headings lose their amber bar, time-window choices are a row of pills, and the
  Incidents screen has one-click outcome chips — All, Decoy, Time cost, Block, Protocol capture,
  Silent 404 — above its filters, with the `/` shortcut shown in the search box it focuses.
- **The internal clock, LRU, emitter, deadline, pattern and DNS helpers are the same files as
  bothandlerjs's,** byte for byte, each merged from the better of the two copies. What that brings
  here: `node:dns` is loaded on first use rather than at import, a deadline no longer assumes the
  runtime's timers have `unref`, and the DNS result type is named `VerificationOutcome`
  (`DnsVerification` still works, deprecated). Address comparison moved from `allowlist.ts` to
  `internal/ip.ts`, and `sameAddress` is still exported from where it was.
- **Breaking: a detection's fields are `detector` and `summary`,** bothandlerjs's names, where they
  were `detectorId` and `reason`. Nothing already written needs migrating: the file, Redis and
  Elasticsearch stores upgrade hits recorded under the old names as they read them, a dashboard
  upgrades what an older management API sends it, and a custom detector still returning the old
  shape is upgraded by the engine. TypeScript naming the old fields no longer type-checks, and
  webhook receivers and readers of the management API now see the new names. See
  [Upgrading](docs/start/upgrading.md#names-shared-with-bothandlerjs).
- **The rest of the shared vocabulary matches bothandlerjs's too,** with the old names kept,
  deprecated, for a release: `Certainty`, `certainty`, `certaintyOf`, `certaintyOfConfidence` and
  `CERTAINTY_WEIGHT` (were `EvidenceTier`, `tier`, `tierOf`, `tierOfConfidence`, `TIER_WEIGHT`);
  `SiteProfile` and its option, property and context field `site` (were `SiteBaseline` and
  `baseline`); and `parseRequest` (was `parseRequestText`). The certainty weights keep this
  library's own values, which the docs explain.
- **The source follows bothandlerjs's module map.** The front ends are in `adapters/` (`node.ts`
  is the middleware, `server.ts` the standalone server), choosing a response is `policy/` and the
  responses themselves `actions/`, alert delivery including syslog is `notify/`, the protocol
  honeypots are under `protocols/`, the site profile is `site/`, and helpers with no public API of
  their own are in `internal/`. Every import path the package publishes is unchanged.
- **Tests are filed by the module they test,** in `<module>.test.ts`, with shared builders in
  `tests/helpers.ts`, instead of by the review round that added them.
- **The npm scripts are fewer, and named the way bothandlerjs names them.** 65 became 29, in the
  same names and order as bothandlerjs's. The per-scenario `simulate:<scenario>` aliases are gone
  (`npm run simulate <scenario>`), as are `simulate:list` and `simulate:corpus:human`; the six
  shortcuts into the command — `serve`, `dashboard`, `replay`, `explain`, `config:check` and
  `config:verify` — are one, `npm run hackerpot -- <command>`; and `docker:build` and `docker:run`
  give way to the docker commands they wrapped. New: `npm run check`, which runs the typecheck,
  lint, tests and docs link check in one go. The upgrading guide maps every old name to its new
  form. None of this touches the published package.
- **The dashboard header is laid out like bothandlerjs's.** Two rows: the name, connection state
  and every control on the first; the tabs on the second, with the instance facts as plain text
  at its far end rather than styled like the buttons beside them. The Refresh button and the
  Live feed switch that took a row of their own under the tabs are now Pause/Resume in the
  header, and Refresh appears only while paused or when there is no live feed to follow, since
  otherwise the page is already current. The whole header sticks, so the tab strip no longer
  needs its own measured offset.
- **The rest of the dashboard follows bothandlerjs's styling too.** Buttons, fields, tiles, panel
  headings and table headers use the same sizes, weights and spacing, and a ranked bar now draws
  its name inside a tinted track rather than in a fixed-width column beside a thin bar, so a long
  detector id or address is no longer cut at a width chosen for the shortest. The palette,
  badges, charts and the other screens' contents are unchanged.
- **The Incidents screen is laid out like bothandlerjs's live feed.** The filters sit inside the
  table's panel, and each row reads as a request: method and path, then the address, actor name
  and User-Agent underneath, where the User-Agent had not been visible without opening the row.
  A coloured left edge says what the honeypot did — decoy, time cost, block or protocol capture,
  in the Overview's colours — so a run of blocks shows before a badge is read. Beside the table,
  Detectors firing and Busiest sources count the rows the filter shows. On a phone the detectors
  column gives way to the request, which is read in full rather than cut to a few characters.
- The payload-injection detector skips values containing none of the characters a payload
  needs, which makes long query strings much cheaper to evaluate.
- Detectors that reason from a missing header skip requests rebuilt from logs
  (`RequestFacts.partialHeaders`).

### Fixed

- **A feed row is no longer a control inside a control.** The `<tr>` carried `aria-expanded`,
  which ARIA allows only inside a treegrid, and held the keys while the actor link inside it held
  its own — two things for a screen reader to announce and no way to say which one Enter belongs
  to. The request is now one button with one name and one job; the row still opens on a click.
  Three more that the new browser suite found: a meter with no accessible name, a table and a
  metrics block that scrolled but no keyboard could reach, and the feed's date line failing the
  contrast floor.
- **Saved filters survive the upgrade that renamed their key.** Sharing the saved-filter module
  between the two dashboards renamed what the browser keeps them under; the old key is read when
  the new one is empty, so nothing anybody saved goes missing.

- **`header-integrity` and `target-integrity` had no explanation on the page.** An incident they
  flagged showed a dash where every other detection says what the attacker was after and how it
  was recognised. A test now fails if a shipped detector has no entry.
- **Redaction erased the payload of every prototype-pollution probe.** A JSON body was parsed and
  rebuilt to redact secret-named fields, and writing a `__proto__` key into a plain object sets
  its prototype rather than a key — so the dashboard, webhooks and the management API showed `{}`
  where the attacker sent `{"__proto__":{…}}`. The key is now kept, and a body with nothing to
  redact is passed on exactly as it arrived rather than re-serialised.
- **The empty Incidents table pointed at `npm run attack:all`**, a script that was renamed to
  `npm run simulate`.
- **The Overview's Notices panel was always blank.** It was drawn with the Threat intel screen
  rather than the Overview that holds it, so it stayed empty until somebody happened to open
  Threat intel first.
- **The Incidents tab no longer reads 0 on a honeypot that has recorded incidents.** Its count
  came from the dashboard's own minute counts, which start when the first viewer opens the page,
  so everything recorded before that was missing. It now takes the larger of those counts and
  the store's total, as the Overview already did.
- **The Incidents count was the number of rows on the page.** It showed `incidents.length` —
  bounded by the page size, by retention and by what the live feed had dropped — so a busy
  honeypot displayed the same number all day while reading as a count of incidents. Counts are
  now kept separately in minute buckets (`/api/counts`), which hold no addresses and no
  headers, so a window far longer than the retained entries can be counted honestly; the
  pill's title says what the table itself is showing. An actor muted with `hideFromFeed` is
  still counted — hiding a known source from the pane must not delete it from the tally.
- **Syslog forwarding stripped no credentials.** The dashboard and webhooks redact the copy
  that leaves the process; the syslog sink did not, so a captured `Authorization` header or a
  submitted password was shipped to the collector verbatim — indexed, retained for as long as
  the retention policy says, and readable by more people than ever touch the honeypot. It now
  applies the same redaction, with `[syslog] redact = false` to opt out.
- A path spelled with encoding, doubled slashes or dot segments no longer bypasses decoys.
- Regex options with the `g` or `y` flag no longer match only every other request.
- A slow live-feed viewer can no longer make the management server buffer without limit.
- Querying `/metrics` no longer reads the whole store, and its counters no longer fall
  when retention trims old hits.
- A client that disconnects before a delaying response starts no longer holds its slot.
