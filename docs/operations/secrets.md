# Secrets and key rotation

Where credentials come from (files, the environment, Vault, AWS, Google, Azure), and how to rotate each one without downtime.

← [Documentation](../index.md) · [Operations](index.md)

---

A config file that holds credentials cannot be committed, reviewed in a pull request or printed in a
support ticket. Environment variables help, but only for the secrets that have one, and a secret
manager is where most teams already keep these values. So any secret-bearing value in
`hackerpot.toml` (and any secret-bearing environment variable) may name **where** the secret lives
instead of holding it:

```toml
[management]
api_keys = ["file:/run/secrets/management-key"]

[dashboard]
auth = "oidc"
[dashboard.oidc]
client_secret = "vault:secret/hackerpot#oidc_client_secret"

[privacy]
pseudonymize = true
key = "aws-sm:prod/hackerpot#privacy_key"

[[webhooks]]
url = "env:SLACK_WEBHOOK_URL"        # a chat webhook's URL is itself the credential
```

The file then says where each credential comes from, which is what a reviewer needs to check, and
the value stays with whatever already guards it.

## The references

| Reference | Reads |
| --- | --- |
| `file:/run/secrets/name` | a file: trimmed, at most 64 KB. A warning when every user on the host can read it, or its group can and this process is not in that group |
| `env:NAME` | an environment variable |
| `vault:<mount>/<path>#<field>` | HashiCorp Vault, KV version 2. `#field` may be left out when the secret holds exactly one field |
| `aws-sm:<name or ARN>[#field]` | AWS Secrets Manager. `#field` picks one field from a JSON secret; an ARN's region wins over `[secrets.aws] region` |
| `gcp-sm:projects/<p>/secrets/<s>[/versions/<v>][#field]` | Google Secret Manager; `versions/latest` unless named |
| `azure-kv:<vault>/<secret>[/<version>]` | Azure Key Vault |
| `literal:<value>` | the value itself, verbatim |

**Which keys.** A reference is recognised in any key whose name ends in `key`, `keys`, `token`,
`tokens`, `secret`, `password`, `headers`, `url`, `seed` or `key_sha256`, in each element of an array
under such a key, and in each value of a table under one (`[otel.headers]`, `[service_tokens.tokens]`).
The rule goes by name, so a credential added to a new section later can be a reference without
anybody registering it. Everything else is left alone: a decoy body that says `file:/etc/passwd` is
content, and is never read from disk. `[secrets]` itself is skipped: a provider's own credential (the
Vault token, an AppRole secret id, an Azure client secret) is a literal, `file:` or `env:`.

**The escape.** The grammar is strict: a value that starts with one of the schemes above and does not
parse is a config error naming the key (`env: needs a variable name…`), not a password nobody can type.
A literal secret that really does start with `file:`, `env:`, `vault:`, `aws-sm:`, `gcp-sm:` or
`azure-kv:` is written with the escape, `literal:` followed by the value: `literal:env:abc` is the
five characters `env:abc`. Only those words followed by a colon collide, so a random secret is
unaffected; one written by hand that happens to match fails loudly at load, which is the point.

**Environment variables.** A secret-bearing variable may hold a reference too:
`DASHBOARD_PASSWORD=file:/run/secrets/dashboard-password` is the Docker and Kubernetes way of passing
a mounted secret without putting its value in the environment.

## When references are read

| Moment | A reference that cannot be read |
| --- | --- |
| startup (`serve`, `check`, `dashboard`, `replay`, `explain`, `privacy`, `store`, `export`, `detectors`, `robots`) | is a config error naming the key, exit code 2 |
| `SIGHUP` | keeps the value already in use for that key and logs `secret-refresh-failed` with the key and the reason; a reference that is new in the file has nothing to keep and fails the reload, which keeps the whole running config |
| every `[secrets] refresh_seconds` | the same as `SIGHUP` |

`hackerpot config` never reads them: it prints the references as written, so validating a file needs
no network and copies no secret. Values are never logged, printed or put in an error; errors carry
the key, the provider, the HTTP status and the provider's own error code. `hackerpot secrets check`
reads every reference once and lists each by key, exiting 1 if any fails: a step for CI or a
pre-deploy hook.

```bash
hackerpot secrets check -c /etc/hackerpot/hackerpot.toml
# ok      management.api_keys[0]               file:/run/secrets/management-key
# FAILED  privacy.key                          aws-sm:prod/hackerpot#privacy_key — AWS Secrets Manager answered 400 (AccessDeniedException)
```

A resolved value goes through the same checks as a value written in the file: a privacy key of at
least 16 characters, a file-store key of 32 bytes, a dashboard token of at least 16 characters, a
webhook URL that is http(s).

## Periodic refresh

`[secrets] refresh_seconds` (off by default; at least 60) re-reads every reference on a schedule and
applies what changed through the same plan a `SIGHUP` makes. Only references move: the file is not
re-read, so an edit in progress is never half applied. A changed value is applied in place where the
running part can take it, and otherwise reported as needing a restart, by key:

| Secret | Applied without a restart |
| --- | --- |
| `[management] api_keys`, `[[management.keys]] key` / `key_sha256` | yes |
| `[service_tokens.tokens]`, `[intel] api_key`, detector secrets | yes (the sections reload) |
| top-level `[[webhooks]]` `url`, `secret`, `headers` | yes, when nothing else about the hooks changed |
| `[splunk] token`, `[otel.headers]` | yes, when nothing else in the section changed |
| `[dashboard]` `token`, `password`, `[dashboard.oidc] client_secret` | yes, for the dashboard `serve` runs; every open stream and signed-in session is kept |
| `[store.*]`, `[privacy] key`, `[kafka.sasl] password`, `[[management.webhooks]]` | restart required |

Listener TLS keys are files already, re-read on every `SIGHUP` (see [runtime changes](runtime-changes.md#certificates)).

Each rotation is recorded in the [operator log](operator-log.md) as `secrets.rotate` with the key
names and what waits for a restart, never the values.

## Providers

Each provider is a few calls to its documented REST API, written on `node:http`/`node:https` and
`node:crypto`: no SDK and no new dependency. Every call has the `[secrets] timeout_ms` deadline (5
seconds by default) and reads at most 1 MiB back. Tokens a provider obtains (a Vault login, an AWS
role session, a Google or Azure access token) are cached in memory until a minute before they expire.

### HashiCorp Vault

```toml
[secrets.vault]
address = "https://vault.internal:8200"   # or VAULT_ADDR
ca_file = "/etc/hackerpot/vault-ca.pem"   # or VAULT_CACERT
namespace = ""                            # or VAULT_NAMESPACE (Vault Enterprise)
auth = "kubernetes"                       # "token", "approle" or "kubernetes"
role = "hackerpot"
```

`vault:secret/hackerpot#api_key` reads `GET /v1/secret/data/hackerpot` (KV version 2) and returns its
`api_key` field. With `auth = "token"` the token comes from `token` (a literal, `file:` or `env:`) or
`VAULT_TOKEN`, and is re-read every few minutes so an agent sidecar's rotated token file is picked
up. `approle` logs in with `role_id` and `secret_id`; `kubernetes` logs in with the pod's
service-account token (`jwt_file`). A login token is renewed by logging in again at 80% of its lease,
and once early if Vault answers 403.

### AWS Secrets Manager

```toml
[secrets.aws]
region = "eu-central-1"    # or AWS_REGION / AWS_DEFAULT_REGION
credentials = "auto"
```

`GetSecretValue` is signed with Signature Version 4. With `credentials = "auto"` the keys come from
`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, else from web identity
(`AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`, which EKS sets for IRSA), else from the instance
metadata service, version 2 only. `endpoint` and `sts_endpoint` take a VPC endpoint. The role needs
`secretsmanager:GetSecretValue` on the secrets named, and `kms:Decrypt` for a customer-managed key.

### Google Secret Manager

`credentials_file` (or `GOOGLE_APPLICATION_CREDENTIALS`) names a service-account JSON key, exchanged
for an access token with a signed JWT; without one the metadata server's default service account is
used (GKE workload identity, Compute Engine). The account needs `roles/secretmanager.secretAccessor`.

### Azure Key Vault

`auth = "managed-identity"` asks the instance metadata service (or App Service's `IDENTITY_ENDPOINT`)
for a token, with `client_id` naming a user-assigned identity. `client-credentials` uses `tenant_id`,
`client_id` and `client_secret`; `workload-identity` presents the federated token AKS mounts
(`AZURE_FEDERATED_TOKEN_FILE`). The identity needs the *Key Vault Secrets User* role, or a `get`
access policy on secrets. `vault_suffix` takes a sovereign cloud's DNS suffix, and `endpoint` a
private-endpoint URL template containing `{vault}`.

## Rotation runbooks

The pattern is the same everywhere: make the new value valid **beside** the old one, switch, then
retire the old one once nothing uses it.

### Management API keys

Keys have an `expires` date, and a key past it is refused, so a rotation is two overlapping entries:

```toml
[[management.keys]]
name = "ci-2026-12"
key = "vault:secret/hackerpot/ci#key-2026-12"
scopes = ["incidents:read", "stats:read"]
expires = "2027-01-15"                      # the old key: retire it after the switch

[[management.keys]]
name = "ci-2027-01"
key = "vault:secret/hackerpot/ci#key-2027-01"
scopes = ["incidents:read", "stats:read"]
expires = "2027-07-15"
```

1. Add the new entry and send `SIGHUP` (or wait for the refresh). Both keys now work; the startup
   and reload lines warn about keys close to their date.
2. Move every client to the new key.
3. Delete the old entry and `SIGHUP`. `GET /oplog?action=auth.refused` shows any client you missed.

With a single `api_keys` value behind a reference, rewriting the secret and letting the refresh pick
it up is an instant switch: the old key stops working on the next refresh. Prefer named keys when
clients cannot all move at once. See [the management API](management-api.md#scoped-keys).

### Dashboard password, token and OIDC client secret

The dashboard's single sign-on sessions are random ids held on the server, signed by nothing, so
there is no signing secret to rotate and nobody is signed out by a credential change. For the OIDC
client secret: create a second secret for the client at the identity provider (Authentik, Entra ID,
Okta and Keycloak all allow two at once), point `client_secret` at it, `SIGHUP` or let the refresh
run, then delete the old secret at the provider. Only the next sign-in's code exchange uses it.
A token or basic-auth password rotates the same way, but the browser holding the old one has to
sign in again; there is no overlap window for a shared credential.

### Webhook secrets

Receivers verifying `X-Hackerpot-Signature-V2` hold the secret too. Teach the receiver to accept
either secret, rotate `secret` here (a `SIGHUP` or the refresh swaps it in place), then drop the old
one at the receiver.

### Splunk, OTLP and Kafka credentials

Create a second HEC token (or vendor API key) with the same index permissions, switch `token` or the
`[otel.headers]` value, confirm `hackerpot_sink_sent_total` keeps rising, then disable the old token. A
Kafka SASL password needs a restart, because the producer authenticates once when it connects; with
two replicas, restart them one at a time.

### File-store encryption key

`[store.file] key` seals new lines; `old_keys` only open old ones. Both may be references.

1. Generate a key: `openssl rand -base64 32`, and store it in the secret manager.
2. Move the current key to `old_keys` and set `key` to the new one; restart (the store is built at startup).
   New lines are sealed with the new key and every line stays readable.
3. Re-seal the history offline: stop the service, `hackerpot store rekey`, start it.
4. Remove the old key from `old_keys` once `store rekey` reports nothing left under it.

See [privacy and data governance](privacy.md#encryption-at-rest).

With `[store.file] kms` (experimental) there is no key in config to rotate: `hackerpot store rekey`,
with the service stopped, makes a new data key with the key service, re-seals everything under it
and drops the retired one. See [keys in a key service](privacy.md#keys-in-a-key-service).

### Pseudonymisation key

A token is an HMAC of an address, so a new key gives every address a new token and, left alone,
splits each address's history in two. The migration window closes that:

1. Set `key` to the new key and list the old one in `previous_keys` (or `PRIVACY_PREVIOUS_KEYS`);
   restart. Scores, exports, erasures and queries by address look under both tokens; writes use only
   the new one.
2. Stop the service and run `hackerpot privacy rekey`, first without `--yes` to see what it can move,
   then with it. It moves the tokens whose address it can name: every token under a kept prefix
   (`keep_prefix_v4 = 24` leaves 256 candidates per network) and every address in `--addresses <file>`.
3. Remove `previous_keys` once the tokens it could not move have aged out of retention, or accept
   that their history is split from then on.

See [privacy and data governance](privacy.md#rotating-the-key).

### Service tokens, marker secret, decoy seed

Service tokens are a table, so add the new token beside the old, roll it out to the monitors, then
remove the old one; `SIGHUP` applies each step. The marker secret is read when the middleware is built,
so it changes with a redeploy, and invalidates every marker already handed out (attackers simply get
new ones); the decoy seed changes every planted
honeytoken value, so rotate it only when the planted values themselves have leaked.

## Related

- [Configuration reference](../reference/configuration.md#secret-references) — `[secrets]` and every key that holds a secret
- [Environment variables](../reference/environment.md) — the provider variables, and references in the environment
- [Runtime changes](runtime-changes.md) — what a reload applies and what it refuses
- [Privacy and data governance](privacy.md) — the pseudonymisation and file-store keys
- [Kubernetes](../integration/kubernetes.md) — mounting secrets as files with the Helm chart
- [The operator log](operator-log.md) — where rotations are recorded
