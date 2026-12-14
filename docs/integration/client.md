# The typed client

`@osqd/hackerpot/client`: every management route as a typed method, with paging, retries,
deadlines and the live feed as an async iterator.

← [Documentation](../index.md) · [Integration](index.md)

---

Experimental (see [stability](../start/stability.md#experimental-surfaces)). Node 20 or later, ESM
or CommonJS, no dependency beyond the package's own. It calls the `/v1` routes of the
[management API](../operations/management-api.md) and answers each route's payload unwrapped, in
the shapes the server's own types describe: `incidents.list()` answers `Incident[]`, not
`{ incidents }`. For another language, generate a client from the
[OpenAPI document](../operations/management-api.md#the-openapi-document) instead.

```ts
import { createManagementClient, ManagementApiError } from "@osqd/hackerpot/client";

const sensor = createManagementClient({
  url: "https://sensor.internal:9500",
  apiKey: process.env.HACKERPOT_KEY,          // or token: … (sent as Authorization: Bearer)
  ca: readFileSync("ca.pem"),                 // a private CA
  cert: readFileSync("client.pem"),           // with client_auth on the server
  key: readFileSync("client.key"),
});

const stats = await sensor.stats();
const recent = await sensor.incidents.list({ detector: "honeytoken", limit: 50 });
```

## Options

| Option | Default | |
| --- | --- | --- |
| `url` | required | the management listener; `/v1` is added. `http:` or `https:`, no credentials in it |
| `apiKey` / `token` | none | a [management key](../operations/management-api.md#scoped-keys), sent as `X-API-Key` or `Authorization: Bearer`. One or the other, not both. Without either only `/health`, `/ready` and `/openapi.json` answer |
| `ca`, `cert`, `key` | system CAs, none | PEM text or buffers, for [TLS and client certificates](../operations/management-api.md#tls-and-client-certificates) |
| `tenant` | none | a tenant or a list: sent as `?tenant=` to every route that [filters by tenant](../operations/management-api.md#tenants), and never to one that refuses it |
| `timeoutMs` | `10000` | per attempt, 1 to 300000 |
| `retries` | `2` | further attempts for a GET, 0 to 5 |
| `retryDelayMs` | `250` | the first backoff, doubled per attempt with jitter |
| `maxResponseBytes` | 64 MiB | an answer larger than this is refused, not buffered |
| `userAgent` | `hackerpot-client` | |

An option out of range is refused with a `TypeError` when the client is made, never clamped.

Every method also takes `{ signal, timeoutMs, deadline }`: an `AbortSignal`, this call's per-attempt
timeout, and an instant (epoch ms or a `Date`) after which the call gives up, retries included.

## Methods

| Method | Route |
| --- | --- |
| `health()`, `ready()`, `openapi()` | `/health`, `/ready` (an unready report is an answer, not an error), `/openapi.json` |
| `incidents.list(query)`, `incidents.get(id)` | `/incidents` with `since`, `until`, `ip`, `detector`, `sensor`, `site`, `limit`; `/incidents/:id` |
| `incidents.pages(query)`, `incidents.each(query)` | every matching incident, newest first, a page (or one) at a time; see below |
| `sessions.list()`, `sessions.get(ip)`, `actors.list()`, `actors.get(fingerprint)` | `/sessions`, `/actors` |
| `stats()`, `ioc({ minScore })`, `iocAddresses({ minScore })`, `metrics()` | `/stats`, `/ioc`, `/ioc.txt` as an array of addresses, `/metrics` as text |
| `oplog(query)`, `sensor()`, `misp({ minScore })` | `/oplog`, `/sensor`, `/misp/event.json` |
| `triage.list`, `.get`, `.update`, `.comment`, `.bulk` | [triage](../operations/triage.md#management-api); a target is `{ incident: id }` or `{ case: "ip:…" }` |
| `cases.list`, `.get`, `.create`, `.update`, `.comment`, `.merge`, `.split`, `.link`, `.bulk`, `.breaches` | [explicit cases](../operations/cases.md); each answers the case with `sla`, where its response-time targets stand. Experimental |
| `cases.linkTicket`, `.unlinkTicket`, `.sync`, `.pollSync` | [ticket sync](../operations/cases.md#ticket-sync): open a Jira issue or ServiceNow record for a case (or link an existing one by key), stop syncing it, read each system's counters, poll now. Needs the `tickets:sync` scope. Experimental |
| `suppressions.list`, `.create`, `.remove` | `/suppressions` |
| `blockPush.status`, `.entries`, `.pending`, `.nominate`, `.approve`, `.reject`, `.unblock`, `.feed` | [block push](../responses/block-push.md); `feed()` reads the EDL as lines. Experimental |
| `playbooks.list`, `.runs`, `.run`, `.approve`, `.reject`, `.cancel` | [response playbooks](../responses/playbooks.md); a decision forwarded to the leader by another replica resolves `undefined`. Experimental |
| `kits.list`, `.active`, `.activate`, `.rollback`, `.deactivate` | [deception kits](../detection/deception-kits.md); admin. `activate` and the others answer the `name@version` list now served. Experimental |
| `policy.versions`, `.version`, `.diff`, `.proposals`, `.proposal` | the [policy's history](../responses/policy-changes.md) |
| `policy.propose(draft)`, `policy.rollback(id, reason)` | `{ kind: "applied", version, unchanged }` or `{ kind: "proposed", proposal }` when four-eyes approval is on |
| `policy.approve(id, note)`, `policy.reject(id, note)` | the decision; approving your own proposal is a 403 |
| `changes.list`, `.get`, `.claim(id, note)`, `.approve(id, note, { breakGlass })`, `.reject(id, note)` | [change control](../operations/change-control.md) over protected configuration areas. Experimental |
| `access.list`, `.get`, `.request(scope, duration, reason)`, `.approve`, `.reject`, `.revoke` | [time-limited access](../operations/change-control.md#time-limited-access); `request` needs only a key, deciding needs `admin`. Experimental |
| `effectiveConfig()` | `/config/effective`: the running configuration, credentials redacted. Experimental |
| `honeytokens.list`, `.get`, `.plant(request)`, `.retire(id)` | the [honeytoken registry](../detection/honeytoken-registry.md); `plant` answers the material, once |
| `compliance.evidence({ framework, from, to })` | the signed [evidence bundle](../operations/compliance.md#the-evidence-bundle): `{ bytes, sha256 }`, the `.tar.gz` and its SHA-256; check it with `verifyEvidenceBundle`. Needs `admin`. Experimental |
| `privacy.export(ip, { by })`, `privacy.erase(ip, { by })` | [data-subject requests](../operations/management-api.md#privacy-routes) |
| `holds.list({ state })`, `.get(id)`, `.set(request)`, `.lift(id, reason)` | [legal holds](../operations/legal-holds.md#managing-holds) (`admin`); `set` answers the hold with its id. Experimental |
| `stream()` | the [live feed](../operations/management-api.md#websocket-the-live-feed) |

## Errors

A refusal, a failure or no answer is a `ManagementApiError`:

| Field | |
| --- | --- |
| `status` | the HTTP status, or `0` when there was no answer |
| `code` | `http`, `timeout`, `network`, `aborted`, `too-large`, or `invalid-answer` (a 2xx that was not the JSON it should be) |
| `message` | the method, path, status and the server's own sentence, such as `GET /oplog: 403 this key does not have the admin scope` |
| `method`, `path`, `body` | the request, and the parsed answer when it was JSON |

```ts
try {
  await sensor.oplog();
} catch (error) {
  if (error instanceof ManagementApiError && error.status === 403) console.error("this key needs admin");
  else throw error;
}
```

## Retries

Only GETs are retried, after a network error, a timeout, `429`, `502`, `503` or `504`, at most
`retries` more times: after `Retry-After` when the server sent one (capped at 30 s), otherwise after
an exponential backoff with full jitter. A write is never retried, whatever failed: planting a
honeytoken twice plants two tokens, and proposing a policy twice opens two proposals. A `deadline`
bounds the whole call, retries and waits included.

## Paging

`/incidents` answers at most 1000, newest first. `incidents.pages()` walks backwards with
`?until=` set to the oldest timestamp of the previous page:

```ts
for await (const page of sensor.incidents.pages({ detector: "honeytoken", pageSize: 500 })) {
  for (const incident of page) archive(incident);
}
```

`until` is inclusive, so incidents sharing the boundary millisecond are not skipped; the iterator
drops the ones it already yielded, and asks for a larger page when more than a page share one
millisecond. It stops at a short page, after `maxPages`, or when more than 1000 incidents share one
millisecond (the cursor cannot get past that). A page reads only what the store retains; see
[reads are bounded](../operations/management-api.md#reads-are-bounded).

## The live feed

```ts
const feed = sensor.stream({ signal: AbortSignal.timeout(60_000) });
for await (const message of feed) {
  if (message.type === "incident") handle(message.incident);
  if (message.type === "lagged") console.warn(`missed ${message.dropped}`);
}
```

A WebSocket to `/v1/stream`, with the same key, TLS material and tenant. Messages are `connected`,
`incident` and `lagged`, as the server sends them; when the program does not read for a while the
client holds up to 1000 messages and then drops further ones, reporting them as one `lagged`
message, so a slow consumer cannot make it buffer without limit. `feed.close()` (or `break`) ends it.
A refused upgrade rejects the next `next()` with a `ManagementApiError` carrying the status.

## Related

- [Management API](../operations/management-api.md) — every route, its scope, and the OpenAPI document
- [The Kubernetes operator](operator.md) — built on this client
- [Multi-tenancy](../operations/multi-tenancy.md) — what `tenant` narrows to
