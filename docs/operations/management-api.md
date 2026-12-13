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

Send a key as `Authorization: Bearer <key>` or `X-API-Key: <key>`. Every key is held as a
SHA-256 digest and the presented key is compared against all of them, in constant time, so
neither a key's content, its length, nor which entry matched shows in how long a refusal takes.
Repeated failed authentications from one peer are refused with `429` for a while, on both HTTP
and the WebSocket upgrade.

| Status | Means |
| --- | --- |
| `401` | no key, a wrong key, or a key past its `expires` (`{"error":"this key has expired"}`). Counts toward the `429` backoff |
| `403` | the key is valid but lacks the route's scope (`{"error":"this key does not have the stats:read scope"}`). Does not count toward the backoff |
| `429` | too many failed authentications from this peer; `Retry-After: 60` |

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
| `incidents:read` | `/incidents`, `/incidents/:id`, `/sessions`, `/sessions/:ip`, `/actors`, `/actors/:fingerprint`, the `/stream` feed |
| `stats:read` | `/stats` |
| `ioc:read` | `/ioc`, `/ioc.txt` |
| `metrics:read` | `/metrics` |
| `admin` | everything above, `/oplog`, and any route not mapped to a scope |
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
`reason` one of `unauthenticated`, `expired`, `forbidden`, `throttled`; every reason is present
from the first scrape. With the [operator log](operator-log.md) on, refusals are recorded there
too, the first ten a minute in full and the rest as one summary entry.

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

## REST

| Method and path | Returns |
| --- | --- |
| `GET /health` | `{ "status": "ok" }`; unauthenticated liveness probe |
| `GET /ready` | `{ status: "ready" \| "unready", checks: [{ name, ok }] }`, `200` or `503`; unauthenticated readiness probe. See [Readiness](#readiness) |
| `GET /incidents` | `{ incidents: [...] }`, most recent first. Filters: `?ip=`, `?detector=`, `?sensor=`, `?site=`, `?since=<ISO 8601>`, `?limit=` (default 100, max 1000) |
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
| `GET /misp/event.json` | `{ Event }`: the [MISP event](intel-export.md#misp) of every source address, `to_ids` above `[intel.export] to_ids_score`. `?min_score=` |
| `GET /taxii2/…` | the read-only [TAXII 2.1 server](intel-export.md#taxii-21), when `[intel.export] taxii = true`; `404` otherwise |
| `GET /privacy/subjects/:ip` | every stored record from one address, per store, for an access request; `400` for a value that is not an address. Admin |
| `DELETE /privacy/subjects/:ip` | erases one address from every store and from memory; `200` with a report, `207` when part of it failed. `?by=` names who asked. Admin |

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
