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
| `HACKERPOT_EVIDENCE_HMAC_SECRET` | — | for `hackerpot report evidence`: the HMAC key that signs a bundle when neither `--key` nor `[compliance]` names one, and that `report evidence verify` checks an HMAC-signed bundle with. See [the evidence bundle](../operations/compliance.md#the-evidence-bundle) |
| `HACKERPOT_FIPS` | `[security] fips` | [FIPS mode](../operations/fips.md); prefixed because it changes which algorithms run at all |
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
| `SENSOR_TENANT` | `[sensor] tenant` | the customer this sensor belongs to |
| `HACKERPOT_REPLICA_ID` | `[cluster] replica_id` | this replica's name in the [cluster lease](../operations/high-availability.md); the Helm chart sets the pod name |

## Stores and detection

| Variable | Overrides | Notes |
| --- | --- | --- |
| `HIT_LOG` | `[store.file] path` | enables the file store |
| `REDIS_URL` | `[store.redis] url` | enables the Redis store; with `HIT_LOG`, both are composed |
| `REDIS_SCORE_TTL` | `[store.redis] score_ttl_seconds` | seconds; scores decay |
| `REDIS_MAX_HITS` | `[store.redis] max_hits` | Redis's memory ceiling in practice; see [stores](../operations/stores.md#redisstore) |
| `HONEYTOKENS` | `[detectors.honeytoken] tokens` | comma-separated; **replaces** the list, labelled `env-honeytoken`; enables the detector when non-empty |
| `HONEYTOKEN_PUBLIC_URL` | `[honeytokens] public_url` | this honeypot's base URL for URL and document tokens; see [the registry](../detection/honeytoken-registry.md) |
| `SCAN_PORTS` | `[port-scan] ports` | comma-separated; enables the sentinel when non-empty |
| `SCAN_BANNER` | `[port-scan] banner` | |

## Privacy and encryption

Keys belong here rather than in a file baked into an image. See
[privacy and data governance](../operations/privacy.md).

| Variable | Overrides | Notes |
| --- | --- | --- |
| `PRIVACY_PSEUDONYMIZE` | `[privacy] pseudonymize` | `true` needs a key |
| `PRIVACY_KEY` | `[privacy] key` | at least 16 characters; the same on every replica sharing data |
| `PRIVACY_PREVIOUS_KEYS` | `[privacy] previous_keys` | comma-separated keys used before `PRIVACY_KEY`, newest first; looked up during a [rotation](../operations/privacy.md#rotating-the-key), never written with |
| `HIT_LOG_KEY` | `[store.file] key` | 32 bytes, 64 hex characters or base64; replaces `key_file` |
| `HIT_LOG_OLD_KEYS` | `[store.file] old_keys` | comma-separated retired keys, used only to read |
| `HIT_LOG_KMS` | `[store.file] kms` | experimental; a key service reference such as `vault-transit:transit/hackerpot`; replaces `key` and `key_file`, and is refused together with `HIT_LOG_KEY` |

## Reputation lookups

See [reputation lookups](../operations/reputation.md).

| Variable | Overrides | Notes |
| --- | --- | --- |
| `ABUSEIPDB_API_KEY` | `[reputation.abuseipdb] api_key` | required when AbuseIPDB is enabled, from either source |
| `GREYNOISE_API_KEY` | `[reputation.greynoise] api_key` | optional for the community edition, required for enterprise |

The checks run after the environment is applied: `[reputation]` enabled with no provider enabled,
AbuseIPDB without a key, or GreyNoise enterprise without one is a startup error naming the variable.

## Block push

See [block push](../responses/block-push.md).

| Variable | Overrides | Notes |
| --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | `[blockpush.cloudflare] api_token` | used only when the file leaves it empty; required when the Cloudflare connector is enabled, from either source |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | `[blockpush.aws] region` | read when both it and `[secrets.aws] region` are empty |

The AWS and Azure connectors log in with the [`[secrets.aws]` and `[secrets.azure]`](#secret-references-and-providers)
credentials and their variables. A Cloudflare connector with no token, or `[blockpush.edl]` with
`[management]` off, is a startup error.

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

`hackerpot policy history|show|rollback` reads two more, which configure nothing in the service:

| Variable | Means | |
| --- | --- | --- |
| `MANAGEMENT_URL` | the management API to ask | also `--management-url`; default: this config's `[management]` listener |
| `MANAGEMENT_API_KEY` | the key to ask with | also `--api-key`; one with `policy:read`, or `policy:write` to roll back. See [the CLI](../testing/cli.md#policy) |

`hackerpot operator` reads its own, which configure nothing in the service:

| Variable | Means | |
| --- | --- | --- |
| `WATCH_NAMESPACE` | the one namespace to watch | also `--namespace`; empty or unset watches every namespace. See [the operator](../integration/operator.md#running-it) |
| `KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT` | the API server, inside a cluster | set by Kubernetes; with them the service-account token and CA are used |
| `KUBECONFIG` | a JSON kubeconfig, outside a cluster | also `--kubeconfig`; the first path of a list |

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
| `SENTINEL_CLIENT_SECRET` | `[sentinel] client_secret` | required when the Sentinel sink is enabled, from here or the file |
| `CHRONICLE_PRIVATE_KEY` | `[chronicle] private_key` | the service account's PEM key; `\n` is read as a newline |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `[otel] endpoint` | **fallback**: used only when the file leaves it empty, and never enables the exporter on its own |
| `OTEL_EXPORTER_OTLP_HEADERS` | `[otel] headers` | **fallback**: `key=value,key2=value2`, values percent-decoded; used only when the file sets no headers |

The two `OTEL_EXPORTER_OTLP_*` variables are the ones every OpenTelemetry component reads, so a
container may carry them for some other process. That is why they fill gaps rather than switch
anything on: an upgrade must not start sending data somewhere because a variable meant for a
sidecar happened to be set. `[otel] enabled = true` with no endpoint from either source is a
startup error.

## Paging and ticketing

Each fills its key and never turns a sink on by itself: a container may carry a token for some other
process, and an upgrade must not start opening tickets because of it. See
[paging and ticketing](../operations/paging.md).

| Variable | Overrides | Notes |
| --- | --- | --- |
| `PAGERDUTY_ROUTING_KEY` | `[pagerduty] routing_key` | required when the PagerDuty sink is enabled, from here or the file |
| `OPSGENIE_API_KEY` | `[opsgenie] api_key` | required when the Opsgenie sink is enabled |
| `SERVICENOW_PASSWORD` | `[servicenow] password` | required for basic auth |
| `SERVICENOW_CLIENT_SECRET` | `[servicenow] client_secret` | required with `client_id` |
| `JIRA_API_TOKEN` | `[jira] api_token` | with `email`, unless `pat` is set |
| `JIRA_PAT` | `[jira] pat` | a Data Center personal access token |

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
| `DASHBOARD_SCIM_TOKEN` | `[dashboard.scim] token` | the SCIM bearer token, at least 32 characters; replaces `token_sha256`. Required here or in the file when `[dashboard.scim]` is enabled |
| `DASHBOARD_ALLOWED_HOSTS` | `[dashboard] allowed_hosts` | comma-separated; the public name behind a reverse proxy |
| `DASHBOARD_ALLOWED_CLIENTS` | `[dashboard] allowed_clients` | comma-separated addresses or CIDRs |
| `DASHBOARD_MANAGEMENT_URL` | `[dashboard] management_url` | for `hackerpot dashboard`; also `--management-url` |
| `DASHBOARD_MANAGEMENT_API_KEY` | `[dashboard] management_api_key` | for `hackerpot dashboard`; also `--api-key` |
| `DASHBOARD_MANAGEMENT_CA` | `[dashboard] management_ca` | PEM path, for an https management URL; also `--management-ca` |
| `DASHBOARD_MANAGEMENT_CERT` | `[dashboard] management_cert` | PEM path, client certificate; also `--management-cert` |
| `DASHBOARD_MANAGEMENT_CERT_KEY` | `[dashboard] management_key` | PEM path, its private key; also `--management-cert-key`. Not `_KEY`, which would read as the API key |
| `DASHBOARD_SOURCE_<NAME>_API_KEY` | `[[dashboard.sources]] api_key` | the key of the source called `<name>`, upper-cased with `-` as `_`; also for `--source <name>=<url>` |

`[triage]` and the `triage` and `suppress` dashboard controls have no variables: they hold no
secrets, and the file store's encryption key is the one `[store.file]` already takes from here. See
[incident triage](../operations/triage.md).

## Secret references and providers

Every secret-bearing variable above (a key, token, secret, password, headers or URL) may hold a
[secret reference](../operations/secrets.md) instead of the value:
`DASHBOARD_PASSWORD=file:/run/secrets/dashboard-password`,
`PRIVACY_KEY=vault:secret/hackerpot#privacy_key`. It is read like the same reference in the file,
and its length or format is checked once it is read.

The providers read their platforms' standard variables:

| Variable | Used by | Notes |
| --- | --- | --- |
| `VAULT_ADDR` | `[secrets.vault] address` | **fallback**: fills an empty value |
| `VAULT_TOKEN` | `[secrets.vault] token` | **fallback**; with `auth = "token"` |
| `VAULT_NAMESPACE` | `[secrets.vault] namespace` | **fallback** |
| `VAULT_CACERT` | `[secrets.vault] ca_file` | **fallback** |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | `[secrets.aws] region` | read when the region is empty and the reference is not an ARN |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | AWS credentials | first with `credentials = "auto"`, only with `"env"` |
| `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN` | AWS credentials | web identity, as EKS sets them for IRSA |
| `GOOGLE_APPLICATION_CREDENTIALS` | `[secrets.gcp] credentials_file` | a service-account JSON key; without either, the metadata server |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | `[secrets.azure]` | fallbacks for `tenant_id`, `client_id`, `client_secret` |
| `AZURE_FEDERATED_TOKEN_FILE` | `[secrets.azure] federated_token_file` | workload identity, as AKS sets it |
| `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` | Azure managed identity | App Service's identity endpoint, used in place of the instance metadata service |

The cloud variables are read each time a provider logs in rather than once at startup, because
some of them change under a running process (a web-identity token file is rewritten hourly).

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
- [Secrets and key rotation](../operations/secrets.md) — references in the environment and the file
