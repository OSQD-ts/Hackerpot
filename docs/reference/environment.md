# Environment variables

Every variable that overrides the config file.

← [Documentation](../index.md)

---

**Precedence: built-in defaults < config file < environment.** A deployment's real configuration lives in
the file; the environment handles the last mile per container, so it wins. Every variable here also keeps
working with no file at all.

Values are trimmed, and an empty value counts as unset. Booleans accept `1`, `true`, `yes`, `on` and `0`,
`false`, `no`, `off`. A value of the wrong type is a startup error naming the variable, with exit code 2,
exactly as a bad key in the file would be.

## The service

| Variable | Overrides | Notes |
| --- | --- | --- |
| `HACKERPOT_CONFIG` | — | path to the TOML file; an explicitly named missing file is an error |
| `PORT` | `[server] port` | 0–65535 |
| `HOST` | `[server] host` | |
| `TRUST_PROXY` | `[server] trust_proxy` | read [the client IP](../integration/client-ip.md) first |
| `TRUSTED_PROXIES` | `[server] trusted_proxies` | comma-separated addresses and CIDRs; requires `TRUST_PROXY=true` |
| `PROXY_HOPS` | `[server] proxy_hops` | at least 1; requires `TRUST_PROXY=true` |
| `LOG_FORMAT` | `[logging] format` | `json`, `text` or `ecs` |
| `NODE_EXTRA_CA_CERTS` | — | Node's own: a PEM bundle every outgoing TLS connection trusts besides the bundled roots. How [webhooks](../operations/webhooks.md#a-receiver-behind-a-private-ca) and the NotifyJS sink reach a receiver behind an internal CA |
| `SENSOR_ID` | `[sensor] id` | this sensor's name; see [running many sensors](../operations/fleet.md) |
| `SENSOR_SITE` | `[sensor] site` | |
| `SENSOR_TAGS` | `[sensor] tags` | comma-separated; **replaces** the list |

## Stores and detection

| Variable | Overrides | Notes |
| --- | --- | --- |
| `HIT_LOG` | `[store.file] path` | enables the file store |
| `REDIS_URL` | `[store.redis] url` | enables the Redis store; with `HIT_LOG`, both are composed |
| `REDIS_SCORE_TTL` | `[store.redis] score_ttl_seconds` | seconds; scores decay |
| `REDIS_MAX_HITS` | `[store.redis] max_hits` | Redis's memory ceiling in practice; see [stores](../operations/stores.md#redisstore) |
| `HONEYTOKENS` | `[detectors.honeytoken] tokens` | comma-separated; **replaces** the list, labelled `env-honeytoken`; enables the detector when non-empty |
| `SCAN_PORTS` | `[port-scan] ports` | comma-separated; enables the sentinel when non-empty |
| `SCAN_BANNER` | `[port-scan] banner` | |

## Privacy and encryption

Keys belong here rather than in a file baked into an image. See
[privacy and data governance](../operations/privacy.md).

| Variable | Overrides | Notes |
| --- | --- | --- |
| `PRIVACY_PSEUDONYMIZE` | `[privacy] pseudonymize` | `true` needs a key |
| `PRIVACY_KEY` | `[privacy] key` | at least 16 characters; the same on every replica sharing data |
| `HIT_LOG_KEY` | `[store.file] key` | 32 bytes, 64 hex characters or base64; replaces `key_file` |
| `HIT_LOG_OLD_KEYS` | `[store.file] old_keys` | comma-separated retired keys, used only to read |

## Management API

| Variable | Overrides | Notes |
| --- | --- | --- |
| `MANAGEMENT_API_KEYS` | `[management] api_keys` | comma-separated; setting any enables the API |
| `MANAGEMENT_KEY_<NAME>` | `key` of the `[[management.keys]]` entry named `<name>` | the name upper-cased, `.` and `-` as `_`; one naming no entry is an error |
| `MANAGEMENT_HOST` | `[management] host` | keep it private |
| `MANAGEMENT_PORT` | `[management] port` | |
| `MANAGEMENT_TLS_CERT` | `[management] tls_cert` | PEM path; with `MANAGEMENT_TLS_KEY`, serve HTTPS |
| `MANAGEMENT_TLS_KEY` | `[management] tls_key` | PEM path |
| `MANAGEMENT_TLS_CA` | `[management] tls_ca` | PEM path client certificates are verified against |
| `MANAGEMENT_CLIENT_AUTH` | `[management] client_auth` | `none`, `optional` or `require`; see [TLS](../operations/management-api.md#tls-and-client-certificates) |

The management API enabled with no keys, from either source, is a startup error, unless
`client_cert_auth_only` lets a certificate replace them. The TLS pairing rules the file gets are
checked again after the environment is applied: a certificate without its key, `client_auth`
without a CA, or a CA with `client_auth = "none"` is a startup error naming the variable.

## SIEM sinks

The tokens and passwords belong here rather than in a file baked into an image.

| Variable | Overrides | Notes |
| --- | --- | --- |
| `SPLUNK_HEC_URL` | `[splunk] url` | enables the Splunk sink |
| `SPLUNK_HEC_TOKEN` | `[splunk] token` | required when the Splunk sink is enabled, from here or the file |
| `KAFKA_BROKERS` | `[kafka] brokers` | comma-separated `host:port`; enables the Kafka sink when non-empty |
| `KAFKA_SASL_PASSWORD` | `[kafka.sasl] password` | required with a SASL mechanism, from here or the file |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `[otel] endpoint` | **fallback**: used only when the file leaves it empty, and never enables the exporter on its own |
| `OTEL_EXPORTER_OTLP_HEADERS` | `[otel] headers` | **fallback**: `key=value,key2=value2`, values percent-decoded; used only when the file sets no headers |

The two `OTEL_EXPORTER_OTLP_*` variables are the ones every OpenTelemetry component reads, so a
container may carry them for some other process. That is why they fill gaps rather than switch
anything on: an upgrade must not start sending data somewhere because a variable meant for a
sidecar happened to be set. `[otel] enabled = true` with no endpoint from either source is a
startup error.

## Dashboard

Dashboard credentials belong in the environment rather than in a file baked into an image, and
`hackerpot dashboard` run as its own container is configured mostly from here.

| Variable | Overrides | Notes |
| --- | --- | --- |
| `DASHBOARD_ENABLED` | `[dashboard] enabled` | serve the dashboard from `hackerpot serve` |
| `DASHBOARD_HOST` | `[dashboard] host` | also `hackerpot dashboard --host` |
| `DASHBOARD_PORT` | `[dashboard] port` | also `--port` |
| `DASHBOARD_TOKEN` | `[dashboard]` auth | at least 16 characters; wins over username and password |
| `DASHBOARD_USERNAME` | `[dashboard] username` | basic auth; needs a password |
| `DASHBOARD_PASSWORD` | `[dashboard] password` | basic auth; the username may come from the file |
| `DASHBOARD_OIDC_CLIENT_SECRET` | `[dashboard.oidc] client_secret` | the single sign-on client secret; required here or in the file when `token_endpoint_auth` names a secret method |
| `DASHBOARD_ALLOWED_HOSTS` | `[dashboard] allowed_hosts` | comma-separated; the public name behind a reverse proxy |
| `DASHBOARD_ALLOWED_CLIENTS` | `[dashboard] allowed_clients` | comma-separated addresses or CIDRs |
| `DASHBOARD_MANAGEMENT_URL` | `[dashboard] management_url` | for `hackerpot dashboard`; also `--management-url` |
| `DASHBOARD_MANAGEMENT_API_KEY` | `[dashboard] management_api_key` | for `hackerpot dashboard`; also `--api-key` |
| `DASHBOARD_MANAGEMENT_CA` | `[dashboard] management_ca` | PEM path, for an https management URL; also `--management-ca` |
| `DASHBOARD_MANAGEMENT_CERT` | `[dashboard] management_cert` | PEM path, client certificate; also `--management-cert` |
| `DASHBOARD_MANAGEMENT_CERT_KEY` | `[dashboard] management_key` | PEM path, its private key; also `--management-cert-key`. Not `_KEY`, which would read as the API key |
| `DASHBOARD_SOURCE_<NAME>_API_KEY` | `[[dashboard.sources]] api_key` | the key of the source called `<name>`, upper-cased with `-` as `_`; also for `--source <name>=<url>` |

## Compose-level variables

[`docker-compose.yml`](../../docker-compose.yml) interpolates two variables of its own into the ones above.
They are read by compose, not by hackerpot:

| Variable | Feeds |
| --- | --- |
| `HACKERPOT_MANAGEMENT_API_KEY` | the honeypot's `MANAGEMENT_API_KEYS` and the dashboard's `DASHBOARD_MANAGEMENT_API_KEY` |
| `DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD` | the dashboard service's credentials (username defaults to `ops`) |

## The demo

`npm run demo` (`demo/server.ts`) is a local convenience, not the service, and reads its own:
`PORT` (4004), `MGMT_PORT` (9500), `GUI_PORT` (9501), `SMTP_PORT` (2525), `SSH_PORT` (2222), `FTP_PORT`
(2121), `TELNET_PORT` (2323), `SCAN_PORTS` (`8022,9200,7001`) and `MGMT_API_KEY` (`dev-key`). See
[try it locally](../testing/try-it.md).

## In code

`applyEnvOverrides(config, env = process.env)` applies exactly this table to a parsed config.
`loadConfig({ path, env, applyEnv })` calls it unless `applyEnv` is false.

## Related

- [Configuration](configuration.md) — the file these override
- [Docker](../integration/docker.md) — the variables the compose file sets
