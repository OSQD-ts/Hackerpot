# Management API

REST and a live WebSocket feed over captured incidents, on a listener of its own.

← [Documentation](../index.md) · [Operations](index.md)

---

The operator API is how programs read what the honeypot recorded. It runs on **its own
listener, separate from the attacker-facing honeypot**, and every endpoint but `/health`
and `/ready` requires an API key.

```toml
[management]
host = "127.0.0.1"                    # keep it private: loopback, or an internal address
port = 9500
api_keys = ["a-long-random-string"]   # setting any key enables the API
websocket = true
```

Or `MANAGEMENT_API_KEYS=key1,key2`, `MANAGEMENT_HOST`, `MANAGEMENT_PORT` in the environment.
Each `api_keys` entry reads everything; for keys that read only part of it, see
[scoped keys](#scoped-keys) below. Enabling it with no keys is a startup error: the API serves captured attacker data, so an
enabled keyless API is a misconfiguration, not a permissive one.

**Bind it to a private network.** Point it at an internal or VPC address so your own services
can reach it, never at a public interface. The attackers the honeypot records must never be
able to read it.

## Authentication

Send a key as `Authorization: Bearer <key>` or `X-API-Key: <key>`. The
[block push feed](../responses/block-push.md#edl-feed) alone also takes it as the password of
`Authorization: Basic` (any username), for firewalls that speak nothing else; every other route
ignores Basic credentials. Every key is held as a
SHA-256 digest and the presented key is compared against all of them, in constant time, so
neither a key's content, its length, nor which entry matched shows in how long a refusal takes.
Repeated failed authentications from one peer are refused with `429` for a while, on both HTTP
and the WebSocket upgrade.

| Status | Means |
| --- | --- |
| `401` | no key, a wrong key, or a key past its `expires` (`{"error":"this key has expired"}`). Counts toward the `429` backoff |
| `403` | the key is valid but lacks the route's scope (`{"error":"this key does not have the stats:read scope"}`). Does not count toward the backoff |
| `429` | too many failed authentications from this peer (`Retry-After: 60`), or a spent [request budget](#request-budgets) (`Retry-After` says when the next request fits) |
| `503` | a [bearer token](#bearer-tokens-from-your-identity-provider) could not be checked because the identity provider's keys could not be fetched; `Retry-After: 10`. Does not count toward the backoff |

A client told `403` knows its key works and needs another scope, rather than rotating a
credential that was never the problem.

## Scoped keys

`api_keys` entries are full-access keys, as they always were. A `[[management.keys]]` entry is
a named key that reads only what its scopes allow, and may expire:

```toml
[[management.keys]]
name = "prometheus"
key_sha256 = "<64 hex digits: printf %s \"$KEY\" | sha256sum>"
scopes = ["metrics:read"]

[[management.keys]]
name = "soc-reporting"
scopes = ["stats:read", "ioc:read"]
expires = "2027-06-30"
# secret from the environment: MANAGEMENT_KEY_SOC_REPORTING=…
```

| Scope | Routes |
| --- | --- |
| `incidents:read` | `/incidents`, `/incidents/:id`, `/sessions`, `/sessions/:ip`, `/actors`, `/actors/:fingerprint`, the `/stream` feed; and reading [playbooks](../responses/playbooks.md): `GET /playbooks`, `/playbooks/runs`, `/playbooks/runs/:id` |
| `stats:read` | `/stats` |
| `ioc:read` | `/ioc`, `/ioc.txt` |
| `metrics:read` | `/metrics` |
| `triage:write` | changing [triage](triage.md): `PATCH /incidents/:id/triage`, `PATCH /cases/:case/triage`, `POST …/comments`, `POST /triage/bulk`; and changing [cases](cases.md): `POST /cases`, `PATCH /cases/:id`, `POST /cases/:id/merge`, `…/split`, `…/links`, `POST /cases/bulk`. Reading either needs `incidents:read` |
| `policy:read` | `GET /policy/versions`, `/policy/versions/:id`, `/policy/diff`, `/policy/proposals`, `/policy/proposals/:id` |
| `policy:write` | `POST /policy/proposals`, `/policy/proposals/:id/approve`, `/policy/proposals/:id/reject`, `/policy/rollback/:id` |
| `honeytokens:read` | `GET /honeytokens`, `GET /honeytokens/:id` |
| `blocks:read` | `GET /blockpush`, `/blockpush/entries`, `/blockpush/pending` |
| `blocks:write` | `POST /blockpush/pending`, `/blockpush/pending/:id/approve`, `/blockpush/pending/:id/reject`, `DELETE /blockpush/entries/:address`; and deciding [playbook](../responses/playbooks.md) runs: `POST /playbooks/runs/:id/steps/:step/approve`, `…/reject`, `POST /playbooks/runs/:id/cancel` |
| `blocks:write` | `POST /blockpush/pending`, `/blockpush/pending/:id/approve`, `/blockpush/pending/:id/reject`, `DELETE /blockpush/entries/:address` |
| `tickets:sync` | [ticket sync](cases.md#ticket-sync): `GET /cases/sync`, `POST /cases/sync/poll`, `POST /cases/:id/tickets`, `DELETE /cases/:id/tickets/:system`. The inbound webhooks `POST /cases/sync/jira` and `/cases/sync/servicenow` take no key; each system's own secret verifies them |
| `edl:read` | `GET /blockpush/edl.txt` and nothing else: the key a firewall holds |
| `admin` | everything above, `/oplog`, `/compliance/evidence`, creating and removing suppressions, planting and retiring honeytokens, [change control](change-control.md) (`/changes/…`), deciding elevation requests, `/config/effective`, and any route not mapped to a scope |
| any key | `GET`/`POST /access/grants`, `GET /access/grants/:id`: asking for [time-limited elevation](change-control.md#time-limited-access) and reading one's own requests, which is for exactly the keys that lack the scope |
| `admin` | everything above, `/oplog`, [legal holds](legal-holds.md#managing-holds) (`/holds`), creating and removing suppressions, planting and retiring honeytokens, and any route not mapped to a scope |
| (none) | `/health` |

- **The secret.** Give it as `key`, or as `key_sha256` (`printf %s "$KEY" | sha256sum`) so the
  file never holds it, or leave both out and set `MANAGEMENT_KEY_<NAME>` (the name upper-cased,
  `.` and `-` as `_`). A variable naming no entry, or an entry left with no secret, is a startup
  error.
- **The name** is what the [operator log](operator-log.md) and the startup line record. Names are
  unique; the secret never reaches a log, and `hackerpot config` redacts both `key` and
  `key_sha256`.
- **`expires`** is an ISO-8601 instant; a bare date is midnight UTC at its start. An expired key
  is refused with `401`, and a warning names it at startup and on every reload. Keys expiring
  within seven days are named too.
- **Reloading.** Keys are swapped on `SIGHUP` while the listener keeps running, so revoking a
  leaked key needs no restart. The rest of `[management]` still needs one. See
  [runtime changes](runtime-changes.md).
- **Unmapped routes need `admin`.** A route added beside the built-in ones (`server.routes.register(…)`
  in code) declares its scope there; one that does not is reachable only by full-access keys,
  never by every key.
- **A key for `hackerpot dashboard`** needs `incidents:read`, `stats:read` and `ioc:read`, or
  `admin`. With no `management_api_key` set it takes the first `api_keys` entry, else the first
  named key with `key` set and `incidents:read` or `admin`.

```bash
curl -i -H "Authorization: Bearer $PROM_KEY" http://127.0.0.1:9500/metrics     # 200
curl -i -H "Authorization: Bearer $PROM_KEY" http://127.0.0.1:9500/incidents   # 403
curl -i -H "Authorization: Bearer wrong"     http://127.0.0.1:9500/metrics     # 401
```

Refusals are counted on `/metrics` as `hackerpot_management_refused_total{reason=…}`, with
`reason` one of `unauthenticated`, `expired`, `forbidden`, `throttled`, `rate_limited`; every reason is present
from the first scrape. With the [operator log](operator-log.md) on, refusals are recorded there
too, the first ten a minute in full and the rest as one summary entry.

## Bearer tokens from your identity provider

Experimental. A key is a long-lived shared secret: rotated by hand, and a leaked copy works until
somebody notices. With `[management.jwt]` the API also accepts JWT access tokens from your
identity provider (authentik, Keycloak, Entra ID, Okta, Auth0, anything that publishes a JWKS):
short-lived, issued to a named person or workload, and gone the moment that identity is disabled.
Keys keep working beside them.

```toml
[management.jwt]
issuer = "https://auth.example.com/application/o/hackerpot/"
audience = "hackerpot-management"
jwks_url = "https://auth.example.com/application/o/hackerpot/jwks/"
scope_claims = ["scope", "groups"]     # where claim values are read from
tenant_claims = ["groups"]             # optional

[management.jwt.scopes]                # claim value = what it grants
"hackerpot:read" = ["incidents:read", "stats:read"]
"hackerpot-admins" = ["admin"]

[management.jwt.tenants]               # claim value = the tenants it binds to
"acme-soc" = ["acme"]
"provider-soc" = ["*"]                 # every tenant
```

```bash
TOKEN=$(get-a-token-from-your-idp)     # e.g. the client-credentials grant for a workload
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9500/incidents
```

A credential shaped like a JWS (three base64url parts whose header names an `alg`) is checked as a
token; anything else as a key. The WebSocket upgrade accepts a token the same way, as
`Authorization: Bearer` or `?api_key=`.

What is checked, and why:

- **The algorithm.** Only asymmetric ones (`RS*`, `PS*`, `ES*`, `EdDSA`), and only those in
  `algorithms` (default `RS256`, `ES256`, `EdDSA`). `alg: none` is an unsigned token and `HS*`
  against a provider's public key makes that key the shared secret, so neither is ever accepted.
  The key's type must fit (an RSA key never checks an EC signature). In [FIPS mode](fips.md)
  `EdDSA` is refused.
- **The key comes from `jwks_url`, never from the token**: `jku`, `x5u`, `jwk` and `x5c` headers
  are ignored and `crit` is refused. The key set is fetched with a deadline and a size cap, kept
  for `jwks_refresh_seconds`, and fetched again early when a token names a `kid` it does not
  hold (a rotation), at most once a minute. A refresh that fails keeps the keys already held.
- **`iss` equals `issuer` exactly, `aud` names one of `audience`, `exp` is required**, `nbf` and
  `iat` are honoured, each within `clock_skew_seconds`. A token living longer than
  `max_lifetime_seconds` (default a day) is refused, so a provider misconfigured to issue
  week-long tokens does not quietly make them as durable as keys.
- **What a token may read comes from mapped claim values only.** Each value of the
  `scope_claims` (a space-separated `scope` string or an array such as `scp`, `groups`, `roles`;
  dotted paths reach nested claims like `realm_access.roles`) is looked up in
  `[management.jwt.scopes]`; values not in the table grant nothing, so a scope the provider adds
  later never widens access here. A token granted nothing is `403`.
- **Tenants.** With `tenant_claims` set, each value is looked up in `[management.jwt.tenants]`,
  and a token must map to at least one tenant (`"*"` meaning every tenant) or it is `403`: a
  person missing from every tenant group is refused rather than reading all of them. A bound
  token then behaves exactly like a [tenant-bound key](#tenants).

The subject (`subject_claim`, default `sub`) is the identity everywhere a key's name would be: the
[operator log](operator-log.md) records it as `jwt:<subject>`, policy [four-eyes
approval](../responses/policy-changes.md) compares it, and its [request budget](#request-budgets)
is its own. The prefix keeps a subject from ever being mistaken for a key of the same name.

| Answer | Means |
| --- | --- |
| `401` | the token does not verify, or has expired (`{"error":"this token has expired"}`); counts toward the failure backoff |
| `403` | the token verifies but maps to no scope or no tenant, or lacks the route's scope |
| `503` | the key set has never been fetched and the provider does not answer; refused without waiting again for 10 seconds |

Refused tokens are recorded in the operator log as `auth.refused` with `reason` `jwt`,
`jwt-expired` or `jwt-unavailable`, and why.

## Request budgets

Experimental. The failure backoff stops somebody guessing keys; a budget stops somebody holding one
from using it without limit: a reporting job in a loop, a dashboard open on forty screens, a
leaked key being drained.

```toml
[management]
rate_limit = 600            # requests per minute per identity; 0 (default) is unlimited
tenant_rate_limit = 1200    # per tenant, across every key and token bound to it

[[management.keys]]
name = "nightly-export"
scopes = ["incidents:read"]
rate_limit = 6000           # its own limit; 0 is unlimited for this key

[management.jwt]
rate_limit = 120            # per token subject
```

Each admitted identity (a key's name, a token's `jwt:<subject>`, the client certificate) has a
token bucket holding one minute's allowance that refills evenly, so a burst up to the limit
passes at once and then requests are spaced. A tenant's bucket is shared by every key and token
bound to it, so one customer's staff cannot between them take the API away from the others;
`?tenant=` narrows what is read, not whose budget pays. Only requests that would otherwise be
answered spend a budget. Past it the answer is `429` with `Retry-After` in seconds and
`{"error":"this identity's request budget is spent"}` (or `this tenant's`), counted as
`hackerpot_management_refused_total{reason="rate_limited"}` (apart from `throttled`, the failure
backoff, so the brute-force alert stays about guessing) and recorded in the operator log as `auth.throttled`, bounded like every refusal.

At most 10,000 buckets are held, least recently used first; a bucket dropped and recreated starts
full. A key's own `rate_limit` reloads on `SIGHUP` with the keys and takes effect at once; the
rest needs a restart.

## TLS and client certificates

```toml
[management]
host = "10.0.0.5"
api_keys = ["a-long-random-string"]
tls_cert = "/etc/hackerpot/tls/management.pem"   # with tls_key: serve HTTPS, and WSS for /stream
tls_key = "/etc/hackerpot/tls/management.key"
tls_ca = "/etc/hackerpot/tls/clients-ca.pem"     # what client certificates are verified against
client_auth = "require"                          # "none" (default) | "optional" | "require"
client_cert_auth_only = false
```

Or `MANAGEMENT_TLS_CERT`, `MANAGEMENT_TLS_KEY`, `MANAGEMENT_TLS_CA` and
`MANAGEMENT_CLIENT_AUTH` in the environment. With a certificate and key the listener serves
HTTPS on the same port, and the live feed rides on it as `wss://…/stream`; the protocol floor is
TLS 1.2. Without them it is plain HTTP, exactly as before.

| `client_auth` | A client without a certificate | A client whose certificate does not verify |
| --- | --- | --- |
| `none` | served on its API key | not asked for one |
| `optional` | served on its API key | refused, `401`, and counted as a failed authentication |
| `require` | refused in the handshake, `/health` included | refused in the handshake |

**A certificate is needed in addition to the API key, not instead of it.** The two fail
differently: a key leaks through a shell history, a pasted config or a log line, a client key
through a stolen machine, and requiring both means either leak alone opens nothing.
`client_cert_auth_only = true` (only with `client_auth = "require"`) lets a verified certificate
authenticate on its own; `api_keys` may then be empty, and you set `enabled = true` yourself.
That suits short-lived certificates issued per client, where there is no shared secret left
worth having. The reasoning is in [design decisions](../design/decisions.md#client-certificates-add-to-the-api-key-by-default).

`optional` is the step between: roll certificates out to clients one at a time, then switch to
`require`. A client presenting a certificate that does not verify is refused rather than treated
as one presenting none, so a forged certificate never falls through to the key check.

**Certificates reload on SIGHUP without dropping the listener.** The files are re-read and
swapped in for new handshakes; connections already open keep theirs. A file that fails to read
or parse is logged as `tls-reload-failed` and the certificate already loaded stays in use, so a
half-written rotation cannot take the API down. Changing a path or `client_auth` is a restart.
An unreadable file, a key that is not the certificate's own, or a file that is not PEM, stops
the service at startup with the key named.

**Bound anywhere but loopback without TLS, the API still starts, and warns.** A private overlay
network or a TLS-terminating sidecar may be doing the encryption; if nothing is, the key and the
captured data cross the network readable by anyone on the path.

With `client_auth = "require"`, a container health check that calls `/health` needs a client
certificate too; the shipped image's check targets the honeypot listener, not this one.

```sh
curl --cacert ca.pem --cert client.pem --key client.key \
     -H "Authorization: Bearer $KEY" https://10.0.0.5:9500/stats
```

## Versions: `/v1`

Every route below answers under `/v1` as well: `GET /v1/incidents` is `GET /incidents`, with the
same handler, the same scope and the same tenant filtering. The prefix comes off in one place
(`unversionedPath`, before the route table is consulted), on the HTTP and the WebSocket path alike,
so a `/v1` path cannot be scoped or filtered differently from its alias. New integrations should
use `/v1`; the [typed client](../integration/client.md) and the [OpenAPI document](#the-openapi-document)
do. The unprefixed paths are the unversioned alias and keep working; whether and when they are
deprecated is a later decision, which would go through the
[deprecation process](../start/stability.md#deprecation) with a release of notice.

Only the first `/v1` comes off: `/v1/v1/incidents` matches no route, so it needs `admin` like any
unmapped path and then answers `404`. The route table (`DEFAULT_ROUTE_SCOPES`, and anything an
application registers in `server.routes`) lists unversioned paths.

## The OpenAPI document

`GET /v1/openapi.json` (and `/openapi.json`) answers an [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0)
document describing every route: parameters, request bodies, the schema of each answer, and, in
`x-hackerpot-scope` and `x-hackerpot-tenancy`, the scope it needs and whether a tenant-bound key is
filtered or refused. It needs no key: it describes routes and never data, and it is the same bytes
for every installation of a release (no version string, no host name, nothing from the config), so
it tells an unauthenticated caller nothing the published package does not. Scope and tenancy are
not written into it by hand; they are looked up in the route table, so the document cannot
disagree with what the server enforces. It describes the built-in routes; a route an application
registers on its own server (`server.routes.register(...)`) is not in it.

The same document is checked in at
[`openapi/hackerpot.openapi.json`](../../openapi/hackerpot.openapi.json) and shipped in the package.
`npm run openapi` rewrites it from `src/management/openapi.ts`, and the test suite fails when the
checked-in copy is stale, and when any answer of a real server holding fixture data does not match
its schema. The schemas name the fields a client may rely on and leave objects open, so a minor
release may add a field without breaking a generated client.

```bash
curl -s http://127.0.0.1:9500/v1/openapi.json | jq '.paths | keys'
npx @openapitools/openapi-generator-cli generate -i openapi/hackerpot.openapi.json -g python -o client-py
```

`servers` is `/v1`, relative, so a generator or a gateway resolves it against wherever it fetched
the document. A TypeScript program does not need a generated client: use
[`@osqd/hackerpot/client`](../integration/client.md).

## REST

| Method and path | Returns |
| --- | --- |
| `GET /health` | `{ "status": "ok" }`; unauthenticated liveness probe |
| `GET /openapi.json` | the [OpenAPI 3.1 document](#the-openapi-document); unauthenticated |
| `GET /ready` | `{ status: "ready" \| "unready", checks: [{ name, ok }] }`, `200` or `503`; unauthenticated readiness probe. See [Readiness](#readiness) |
| `GET /incidents` | `{ incidents: [...] }`, most recent first. Filters: `?ip=`, `?detector=`, `?sensor=`, `?site=`, `?since=<ISO 8601>`, `?until=<ISO 8601>` (inclusive: the cursor for the next, older page), `?limit=` (default 100, max 1000) |
| `GET /incidents/:id` | `{ incident }`, or `404` |
| `GET /stats` | totals, unique IPs, counts by detector and by response, top offenders by score, first and last seen |
| `GET /sensor` | `{ sensor }`: this sensor's id, site and tags, package and Node versions, start time and uptime, [config hash](fleet.md#the-config-hash), listeners and protocols, store kinds, hit, drop and downgrade counters, and the last reload. Nothing captured from attackers. Scope `stats:read` |
| `GET /metrics` | the Prometheus exposition; see [metrics](metrics.md) |
| `GET /ioc` | `{ indicators: [...] }`: every source address with its cumulative score, incident count, detectors and first and last seen, highest score first. `?min_score=` |
| `GET /ioc.txt` | the same addresses, one per line, for an `ipset` or a firewall. `?min_score=` |
| `GET /sessions` | `{ sessions: [...] }`: each address's incidents as an ordered timeline, newest activity first |
| `GET /sessions/:ip` | `{ session }`, or `404` |
| `GET /actors` | `{ actors: [...] }`: incidents grouped by [actor fingerprint](../concepts/actors.md), each with every address one actor used, most addresses first |
| `GET /actors/:fingerprint` | `{ actor }`, or `404` |
| `GET /oplog` | `{ entries: [...] }` from the [operator log](operator-log.md), newest first. Filters: `?since=<ISO 8601>`, `?actor=`, `?action=` (exact, or a prefix ending in `.` such as `auth.`), `?limit=` (default 100, max 1000). `admin` scope; `404` when the log is off |
| `GET /compliance/evidence` | experimental: the signed [auditor evidence bundle](compliance.md#the-evidence-bundle) as `application/gzip`, with its SHA-256 in `X-Hackerpot-Evidence-Sha256`. `?framework=soc2\|iso27001` (required), `?from=`, `?to=` (ISO 8601; default the 90 days to now). `admin` scope, refused to a tenant-bound key; `404` unless `[compliance] serve = true`; `503` with `Retry-After` while another bundle is being built. Each one is recorded in the operator log as `compliance.evidence` |
| `GET /misp/event.json` | `{ Event }`: the [MISP event](intel-export.md#misp) of every source address, `to_ids` above `[intel.export] to_ids_score`. `?min_score=` |
| `GET /taxii2/…` | the read-only [TAXII 2.1 server](intel-export.md#taxii-21), when `[intel.export] taxii = true`; `404` otherwise |
| `GET /privacy/subjects/:ip` | every stored record from one address, per store, for an access request; `400` for a value that is not an address. Admin |
| `DELETE /privacy/subjects/:ip` | erases one address from every store and from memory; `200` with a report, `207` when part of it failed. `?by=` names who asked. Admin |
| `GET /triage`, `GET`/`PATCH /incidents/:id/triage`, `/cases/:case/triage`, `POST …/comments`, `POST /triage/bulk` | [incident triage](triage.md#management-api): status, owner and comments. `404` when `[triage]` is off |
| `GET /suppressions`, `POST /suppressions`, `DELETE /suppressions/:id` | [suppressions](triage.md#suppressions); writes are admin |
| `GET`/`POST /cases`, `GET /cases/breaches`, `GET`/`PATCH /cases/:id`, `POST /cases/:id/comments`, `…/merge`, `…/split`, `…/links`, `POST /cases/bulk` | [case management](cases.md#management-api): explicit cases (`:id` is `c_…`). `404` when `[cases]` is off; refused to tenant-bound keys |
| `GET /policy/versions` | `{ versions, live, backend }`: the [policy's versions](#policy-changes), newest first, without their rules. `?limit=` (default 100, max 500). `policy:read` |
| `GET /policy/versions/:id` | `{ version }` with its rules (`spec`), or `404`. `policy:read` |
| `GET /policy/diff?from=&to=` | `{ diff }`: rule-level, `to` defaulting to the live version. `policy:read` |
| `GET /policy/proposals`, `GET /policy/proposals/:id` | `{ proposals, settings }` newest first, or `{ proposal }`, each with its status, approvals, diff and shadow report. `policy:read` |
| `POST /policy/proposals` | `{ rules, blockThreshold?, tarpitThreshold?, preset?, reason? }`: `200 { version }` when applied, `202 { proposal }` when approval is required. `policy:write` |
| `POST /policy/proposals/:id/approve`, `…/reject` | `{ note? }`: `200 { proposal }`; `403` for the proposer approving their own, `409` when already decided or expired. `policy:write` |
| `POST /policy/rollback/:id` | `{ reason? }`: a new version with that version's rules, or a proposal. `policy:write` |
| `GET /honeytokens` | `{ honeytokens: [...] }`: every [registered token](../detection/honeytoken-registry.md), without material. Scope `honeytokens:read`; `404` when `[honeytokens]` is off |
| `GET /honeytokens/:id` | `{ honeytoken }`, or `404`. Scope `honeytokens:read` |
| `POST /honeytokens` | plant a token: a JSON body `{ kind, location, owner?, system?, tags?, expires?, format?, title?, engine?, database?, prefix? }`; `201` with `{ honeytoken, material, snippet, file? }`, the only time the material is sent. Admin |
| `POST /honeytokens/:id/retire` | stop watching a token; `{ honeytoken }`, or `404`. Admin |
| `GET /changes`, `GET /changes/:id` | `{ changes, pending?, areas, approversMin, breakGlass }` newest first, or `{ change }`: [held configuration changes](change-control.md) with their redacted diff. `404` when `[change_control]` is off. Admin |
| `POST /changes/:id/claim`, `…/approve`, `…/reject` | `{ note?, breakGlass? }`: `200 { change }`; `403` for the proposer approving their own (unless break-glass) or for a request admitted through a grant, `409` when already decided or expired. Admin |
| `GET /access/grants`, `GET /access/grants/:id` | `{ grants, maxDurationSeconds }` or `{ grant }`: elevation requests and grants; a key without `admin` sees only its own. `404` when `[access]` is off. Any key |
| `POST /access/grants` | `{ scope, duration, reason }` (`duration` in seconds or as `"30m"`): `202 { grant }`, waiting for another admin. Any key |
| `POST /access/grants/:id/approve`, `…/reject`, `…/revoke` | `{ note? }`: `200 { grant }`; approving is refused to the requester and to a request admitted through a grant. Admin |
| `GET /config/effective` | `{ config, configHash, source, changeControl }`: the running configuration as `hackerpot config` prints it, every credential redacted, for [`hackerpot config diff --live`](change-control.md#live-configuration-diff). Admin |
| `GET /kits` | `{ kits: [...] }`: every installed [deception kit](../detection/deception-kits.md), its versions, the active one and its history. Admin; `404` when `[kits]` is off |
| `GET /kits/active` | `{ active, counters }`: the kits served now, in precedence order. Admin |
| `POST /kits/activate` | `{ kit, version }`: serve that installed version now; `200 { active }`, `409` when it is not installed, no longer verifies, or plants a honeytoken another active kit plants. Admin |
| `POST /kits/:name/rollback`, `…/deactivate` | go back to the version active before, or stop serving the kit; `200 { active }`, `409` when there is nothing to do. Admin |

```bash
curl -H "Authorization: Bearer $KEY" "http://127.0.0.1:9500/incidents?detector=honeytoken&limit=20"
curl -H "X-API-Key: $KEY"           "http://127.0.0.1:9500/stats"

# Confirmed offenders straight into a firewall set:
curl -s -H "X-API-Key: $KEY" "http://127.0.0.1:9500/ioc.txt?min_score=40" \
  | while read ip; do ipset add hackerpot-block "$ip" 2>/dev/null; done
```

The response shapes are in [data shapes](../reference/data-shapes.md).

### Reads are bounded

`/incidents` is pushed into the store where the backend can do it: Elasticsearch turns `ip` and
`since` into a real query, Redis slices the list for a plain `limit`, and the file store streams
into a bounded window instead of parsing the whole log. On a 72 MB hit log a single
`/incidents?ip=…&limit=100` went from 96 MB retained to 25 MB. The aggregate endpoints
(`/stats`, `/ioc`, `/sessions`, `/actors`) read the store's retained window by design: they
summarise it, so there is nothing to push down. See [stores](stores.md#reading-a-store).

`?until=` is the exception on purpose: no store's native query knows an upper bound, so a request
for an older page reads the filtered set without its limit and applies the bound and the limit
itself. The first page, which is what dashboards and most scripts ask for, never pays that.

### The IOC feed publishes first-hand observations only

`/ioc` and `/ioc.txt` list only addresses this instance saw attack it. An address ingested from
a peer's feed is blocked at the door without a recorded hit, so it is never republished, and a
poisoned feed cannot spread from one honeypot to the next. See [threat intel](threat-intel.md).
The STIX, TAXII and MISP exports are built the same way; see [intel export](intel-export.md).

## Readiness

`/health` says the process is alive. `/ready` says whether a load balancer should route to it,
and answers `503` when any check fails:

| Check | Fails when |
| --- | --- |
| `config` | never, once the process is running: a config that does not load stops the process before any listener binds |
| `listener:http`, `listener:ssh`, `listener:ftp`, `listener:telnet`, `listener:smtp`, `listener:port-scan` | that listener is not bound (one entry per enabled listener) |
| `store` | the store does not answer: Redis `PING`, or `HEAD` on the Elasticsearch index (a `404` still counts as reachable: the index is created on the first write). Memory and file stores are always ready. Cached for 5 seconds, so a probe can never be more than one command per five seconds against the store |
| `shutdown` | shutdown has started. Latched on `SIGTERM` before any listener closes, so traffic drains to the replicas that stay |

```json
{ "status": "unready", "checks": [{ "name": "config", "ok": true }, { "name": "listener:http", "ok": true }, { "name": "store", "ok": false }, { "name": "shutdown", "ok": true }] }
```

It is unauthenticated, like `/health`, because a kubelet or a load balancer holds no key, so it
says only that: names and pass or fail. No address, host, port, error text or credential ever
appears in it. A store that is down is `store: false`, never its connection string and the
refusal; the log has those, under `store-error`.

A deployment without the management API gets the same two probes from the
[metrics listener](metrics.md#probes-without-the-management-api), and the container image probes
whichever is enabled with `hackerpot healthcheck`.

### Privacy routes

`/privacy/subjects/:ip` answers data-subject access and erasure requests; see
[privacy and data governance](privacy.md#access-and-erasure-requests). Both are marked admin:
they are listed in the exported `ADMIN_ROUTES`, and until keys carry scopes every configured key
reaches them, like every other route. Every request is logged as `kind: "privacy"`. Without a
`privacy` handler (a library deployment that did not pass one) they answer `404`.

With `[privacy] pseudonymize` on, the reads return what the store holds, which is tokens, and
`?ip=` and `/sessions/:ip` accept either an address or a token. `/ioc` and `/ioc.txt` translate
tokens back to addresses that this process recorded since it started, because their consumers
are firewalls; see [what pseudonymisation does not cover](privacy.md#what-pseudonymisation-does-not-cover).

## Tenants

A key may be bound to tenants, the customers whose sensors stamp `[sensor] tenant` on their
incidents (see [multiple customers on one installation](multi-tenancy.md)):

```toml
[[management.keys]]
name = "acme-soc"
key_sha256 = "<64 hex digits>"
scopes = ["incidents:read", "stats:read", "ioc:read"]
tenants = ["acme"]
```

- **Bound keys read only their tenants.** Every read, aggregate, indicator feed and the `/stream`
  feed is computed from incidents stamped with one of the key's tenants. Another tenant's incident
  id or address answers `404`; an incident with no tenant is never shown to a bound key.
- **`?tenant=acme,globex`** narrows any read. For an unbound key it is a filter. For a bound key it
  must name only the key's own tenants, or the request is refused with `403`. A malformed list is
  a `400`.
- **The route table decides.** Each entry in `DEFAULT_ROUTE_SCOPES` says `tenants: "filtered"` when
  its handler reads through the tenant filter. Every other route, including `/oplog`, `/policy/…`
  and any route registered without it, refuses a bound key with `403`, and answers `?tenant=` with
  `400`.
- **Triage, suppressions and honeytokens** are served to a bound key for its own tenants only,
  writes included: see [triage](triage.md#tenants) and
  [the honeytoken registry](../detection/honeytoken-registry.md#tokens-per-tenant). The
  check runs in the same place as the scope check, for REST and the WebSocket upgrade alike.
- **`/metrics`** gives a bound key only its tenants' incident counters (with a `tenant` label when
  there are several), none of the process-wide series. **`/sensor`** answers `404` unless the
  sensor's own tenant is one of the key's.
- **Privacy requests** are scoped: an export holds only the key's tenants' records, and an erasure
  is refused with `403` when the address also has records outside them. See
  [privacy](privacy.md#tenants).

Refusals are recorded as `auth.forbidden` in the [operator log](operator-log.md) and counted under
`reason="forbidden"`.

### Policy changes

The `/policy/…` routes are the API half of [controlled policy changes](../responses/policy-changes.md):
every applied policy as a version, rollback, and four-eyes approval. The admitted key's **name** is
who a change is attributed to, and with `[policy.change] require_approval` on it is the identity
the approval rule compares, so each person who proposes or approves needs a key of their own with
`policy:write`. A key admitted by a client certificate alone (`client_cert_auth_only`) is one name
for every holder, and cannot approve. Without a policy history (a library deployment that did not
pass `policyChanges`) the routes answer `404`.

```bash
# Propose (or, without approval, apply) a rule list, with a reason:
curl -s -H "Authorization: Bearer $ALICE_KEY" -H "content-type: application/json" \
  -d '{"rules":[{"id":"block-proven","match":{"certain":true},"respondWith":"block"}],"reason":"proof only"}' \
  http://127.0.0.1:9500/policy/proposals
# Somebody else approves it:
curl -s -X POST -H "Authorization: Bearer $BOB_KEY" http://127.0.0.1:9500/policy/proposals/p-3f9a0c12de/approve
# What changed between two versions:
curl -s -H "Authorization: Bearer $READ_KEY" "http://127.0.0.1:9500/policy/diff?from=4&to=7"
```

A posted rule uses the dashboard editor's keys (`respondWith`, `match.path` or `match.pathPrefix`,
`match.pathPattern`, `minScore`…); an unknown key is refused by name rather than dropped.

### Block push

The `/blockpush/…` routes list, approve and remove what [block push](../responses/block-push.md)
puts on your edge's blocklists. As with policy changes, the admitted key's name is the identity
four-eyes approval compares, so each approver needs their own key with `blocks:write`. The routes
apply to the whole process, and a tenant-bound key is refused. With block push off they answer
`404`.

### Playbooks

The `/playbooks…` routes list the loaded [response playbooks](../responses/playbooks.md) and their
runs (`incidents:read`), and approve, reject or cancel a run's step (`blocks:write`). As with block
push, the admitted key's name is the identity four-eyes approval compares, the routes apply to the
whole process, and a tenant-bound key is refused. On a replica that does not lead a `[cluster]`, a
decision is forwarded to the leader and answered `202`. With playbooks off they answer `404`.
### Change control and elevation

The `/changes/…` routes list and decide what [change control](change-control.md) holds: a reload
or a restart whose file changes a protected area (keys, block push, privacy, stores…) keeps the
approved values until a second admin approves. `/access/grants/…` is time-limited elevation: a key
with a narrow scope asks for more, another admin approves, and every request the grant lets through
is an `access.use` entry in the [operator log](operator-log.md) naming the grant. As with policy
changes, the key's name is the identity compared, so each person needs a key of their own; and
approving (a change or a grant) needs `admin` held by the key itself, never through a grant. Every
one of these routes, and `/config/effective`, is process-wide and refused to a tenant-bound key.
### Legal holds

`GET /holds`, `POST /holds`, `GET /holds/:id` and `DELETE /holds/:id` set, read and lift
[legal holds](legal-holds.md). They need `admin`, apply to every tenant's data, and refuse a
tenant-bound key. With `[holds]` off they answer `404`. An erasure that reaches held records
answers `409` with `{ error, holds }`.

## WebSocket: the live feed

Connect to `GET /stream` for incidents pushed the moment they are recorded. The key goes in the
`Authorization` or `X-API-Key` header, or as `?api_key=` for browser clients that cannot set
headers.

| Frame | When |
| --- | --- |
| `{ "type": "connected", "ts": "…" }` | once, on connect |
| `{ "type": "incident", "incident": { … } }` | every incident |
| `{ "type": "lagged", "dropped": 12 }` | this viewer stopped reading and incidents were skipped |

```js
const ws = new WebSocket("ws://127.0.0.1:9500/stream?api_key=" + KEY);
ws.onmessage = (event) => {
  const message = JSON.parse(event.data);
  if (message.type === "incident") console.log(message.incident.ip, message.incident.detections.map((d) => d.detector));
};
```

A viewer that stops reading cannot make the server buffer without limit: its incidents are
dropped, it is told how many, and `hackerpot_stream_dropped_total` counts them. `websocket =
false` switches the feed off.

## In code

```ts
import { HoneypotEngine, ManagementServer, MemoryStore, createMiddleware } from "@osqd/hackerpot";

const store = new MemoryStore();
let management: ManagementServer;
const engine = new HoneypotEngine({ store, onHit: (hit) => management.publish(hit) });

management = new ManagementServer({
  store,
  host: "127.0.0.1",
  port: 9500,
  apiKeys: [process.env.MANAGEMENT_KEY!],
  webhooks: [{ url: "https://hooks.example.com/hackerpot", secret: process.env.HOOK_SECRET! }],
  metrics: async () => ({ active_blocks: (await engine.blocklist.size?.()) ?? 0 }),
  detectorFailures: () => engine.detectorFailures,
});
await management.listen();

app.use(createMiddleware(engine));
```

| Option | Default | |
| --- | --- | --- |
| `store` | — | required: what the REST endpoints read |
| `host`, `port` | `"127.0.0.1"`, `9500` | |
| `apiKeys` | — | full-access keys; this or `keys` is required |
| `keys` | `[]` | named keys with `scopes` and an optional `expires`; see [scoped keys](#scoped-keys) |
| `operatorLog` | — | where refusals are recorded, and what `/oplog` reads; see [operator log](operator-log.md) |
| `websocket` | `true` | |
| `webhooks` | `[]` | see [webhooks](webhooks.md) |
| `webhookGlobalMaxPerMinute` | unlimited | across all hooks |
| `tls` | plain HTTP | `{ cert, key, ca?, clientAuth?, clientCertAuthOnly? }`, PEM contents; see above |
| `broker` | a new `IncidentBroker` | share one to fan out to other subscribers |
| `metrics` | — | extra gauges, each emitted as `hackerpot_<name>` |
| `detectorFailures` | — | `() => engine.detectorFailures`, for `hackerpot_detector_failures_total` |
| `sensor` | this server's own view | what `GET /sensor` answers; without one, the hostname, version, uptime and this server's counters, with an empty `configHash` |
| `onError` | — | failures the server absorbs |
| `privacy` | — | a `SubjectRequests`, for the `/privacy/subjects/:ip` routes |
| `revealAddress` | — | `(token) => address`, so the IOC feed lists addresses when pseudonymising |
| `outgoing` | — | `(incident) => incident`, applied before `[[management.webhooks]]` delivery |
| `policyChanges` | — | a `PolicyChanges`, for the `/policy/…` routes; or attach one later with `usePolicyChanges(changes)` |
| `evidence` | — | experimental: `(request) => Promise<{ bytes, sha256 }>`, building the bundle `GET /compliance/evidence` answers (usually `buildEvidenceBundle`); or attach one later with `useEvidence(provider)` |

`publish(hit)` sends an incident to the live feed, the webhooks and the metrics counters;
`announce(anomaly)` sends a traffic anomaly to the webhooks; `forwardOperatorEntry(entry)` sends
an operator log entry to webhooks with `oplog = true`. `setKeys(apiKeys, keys)` swaps the
accepted keys in place, `routes` is the route-to-scope table (`RouteScopes`), and `refusals`
the refusal counts. `reloadTls({ cert, key, ca? })` swaps the certificate for new handshakes
without re-binding, and `secure` says whether the listener serves TLS. The server hardens itself with
`hardenHttpServer`. The functions behind each endpoint are exported (`listIncidents`,
`computeStats`, `computeIoc`, `computeSessions`, `computeActors`) for a front end of your own.

## Related

- [The dashboard](dashboard.md) — the same data, drawn; `hackerpot dashboard` reads this API
- [Webhooks](webhooks.md) — push rather than pull
- [The operator log](operator-log.md) — refused keys and every other operator action, hash-chained
- [Intel export](intel-export.md) — the same observations as STIX, TAXII and MISP
- [Data shapes](../reference/data-shapes.md) — every response body
- [Kubernetes](../integration/kubernetes.md) — `/health` and `/ready` as liveness and readiness probes
- [Privacy and data governance](privacy.md) — the subject routes, and pseudonymised reads
- [Multiple customers on one installation](multi-tenancy.md) — keys bound to tenants
- [Incident triage](triage.md) — the triage and suppression routes, and `triage:write`
- [Case management](cases.md) — the case routes
- [Controlled policy changes](../responses/policy-changes.md) — the `/policy/…` routes
