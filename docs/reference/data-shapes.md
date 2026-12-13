# Data shapes

Incidents, API responses, webhook payloads, and live-feed messages.

← [Documentation](../index.md)

---

Every shape here is attacker-influenced somewhere: paths, headers, bodies, reasons that quote them.
Render them as text, never as markup.

## The incident

An **incident** is a `HoneypotHit`. It is exactly what the store holds, `GET /incidents/:id` returns, the
WebSocket and webhooks push, and `onHit` receives.

```jsonc
{
  "id": "86610780-8cbe-449d-aa2d-f2602b5b2f53",   // UUID
  "timestamp": "2026-09-15T09:47:16.859Z",        // ISO 8601
  "ip": "203.0.113.7",                             // the resolved client address
  "method": "GET",                                 // or "SSH", "SMTP", "FTP", "TELNET"
  "path": "/.env",                                 // normalised
  "headers": { "host": "example.com", "user-agent": "curl/8.5.0" },
  "body": "…",                                     // when one was read; capped at 64 KB
  "fingerprint": "a3f9c21e0b7d",                   // the actor fingerprint
  "enrichment": { "category": "documentation", "global": false },
  "detections": [                                  // highest score first
    {
      "detector": "decoy-path",
      "reason": "Exposed .env file probe",
      "score": 10,
      "metadata": { "decoyId": "dotenv", "payload": { "status": 200, "contentType": "text/plain; charset=utf-8" } }
    },
    {
      "detector": "scanner-signature",
      "reason": "User-Agent matches known tooling signature: curl/8.5.0",
      "score": 6,
      "metadata": { "userAgent": "curl/8.5.0", "pattern": "python-requests|go-http-client|libwww-perl|curl\\/|wget\\/" }
    }
  ],
  "score": 16,                                     // points this request added
  "totalScore": 16,                                // the address's cumulative score after it
  "respondedWith": "decoy-content"                 // the response action that ran

  // Present only when they apply:
  //   "rawPath"           the target as sent, when it differs from path ("//.env", "/%2eenv")
  //   "shadowDetections"  findings from shadowed detectors, which added no score
  //   "downgradedFrom"    "block", when the proof guard refused a block
  //   "sensor"            { "id": "web-1", "site": "eu-west", "tags": ["edge"] }: the sensor that
  //                       recorded it, set by the process from [sensor], never from the request.
  //                       The standalone service always stamps it (the id defaults to the
  //                       hostname); the library only when `sensor` is passed. `site` and `tags`
  //                       appear only when configured. See operations/fleet.md
}
```

### A detection

```ts
{
  detector: string;       // which detector fired
  summary: string;        // what it saw, log-safe
  score: number;
  respondWith?: string;
  certain?: boolean;      // proof
  family?: string;        // e.g. "path-traversal"
  certainty?: "weak" | "moderate" | "strong" | "certain";
  metadata?: Record<string, unknown>;
}
```

`detector` and `summary` are the names bothandlerjs gives the same two fields. Until this release
they were `detectorId` and `reason`, and hits recorded under those names still read: the file,
Redis and Elasticsearch stores, a dashboard reading an older management API, and a detector
still returning the old shape are all upgraded as the data arrives. What leaves the process —
webhooks, the management API, the live feed — uses the new names only.

### Protocol incidents

The protocol honeypots map their findings into the same shape. The finding is the `detector`
(`ssh-auth-bruteforce`, `smtp-open-relay`, `ftp-bounce`, `telnet-command`…), `method` names the
protocol, and captures ride in `path`, `body` and `headers`:

| Honeypot | Notable fields |
| --- | --- |
| SSH | `body`: the password or the command; `headers["ssh-client"]`: the client version; `headers["ssh-user"]` |
| SMTP | `headers["smtp-subject"]`, `headers["smtp-message-bytes"]`; `body`: the message when captured |
| FTP, Telnet | `body`: the credential or command |

`onIncident` on each honeypot receives the protocol-native `SshIncident`, `SmtpIncident`, `FtpIncident` or
`TelnetIncident` instead, with session detail.

## Management API responses

### `GET /incidents`, `GET /incidents/:id`

```json
{ "incidents": [ { "id": "…", "…": "…" } ] }
{ "incident": { "id": "…", "…": "…" } }
```

### `GET /stats`

```json
{
  "totalIncidents": 42,
  "uniqueIps": 10,
  "byDetector": { "decoy-path": 5, "rate-spike": 10, "payload-injection": 5 },
  "byResponse": { "not-found": 12, "tarpit": 22, "block": 4, "decoy-content": 4 },
  "topOffenders": [ { "ip": "203.0.113.11", "score": 40, "incidents": 5 } ],
  "firstSeen": "2026-09-15T09:47:16.859Z",
  "lastSeen": "2026-09-15T10:02:21.531Z"
}
```

### `GET /ioc`, `GET /ioc.txt`

```json
{ "indicators": [ { "ip": "203.0.113.11", "score": 40, "incidents": 5, "detectors": ["decoy-path", "scanner-signature"], "firstSeen": "…", "lastSeen": "…" } ] }
```

```
203.0.113.11
198.51.100.23
```

### Intel exports

`GET /misp/event.json` answers `{ "Event": { … } }`: a MISP event whose `Attribute` array holds one
`ip-src` per source address. The TAXII routes answer TAXII 2.1 resources and envelopes
(`{ "more": false, "next": "…", "objects": [ … ] }`) of STIX 2.1 objects. Both are standard formats,
described field by field in [intel export](../operations/intel-export.md). The STIX and MISP text
fields are built from detector ids, counts and timestamps only; no request content is exported.

```json
{ "Event": { "uuid": "…", "info": "HackerPot sensor edge-1: source addresses observed attacking it", "Tag": [ { "name": "tlp:amber" } ],
  "Attribute": [ { "type": "ip-src", "value": "203.0.113.11", "to_ids": true, "comment": "first seen …, last seen …; 5 incidents, score 40, certainty strong", "Tag": [ { "name": "hackerpot:detector=\"decoy-path\"" } ] } ] } }
```

### `GET /sessions`, `GET /sessions/:ip`

```json
{
  "session": {
    "ip": "203.0.113.11",
    "score": 40,
    "incidents": 5,
    "detectors": ["decoy-path", "payload-injection"],
    "responses": ["decoy-content", "tarpit", "block"],
    "firstSeen": "…",
    "lastSeen": "…",
    "timeline": [
      { "timestamp": "…", "method": "GET", "path": "/.env", "detectors": ["decoy-path"], "score": 10, "totalScore": 10, "respondedWith": "decoy-content" }
    ]
  }
}
```

`/sessions` answers `{ "sessions": [...] }`.

### `GET /actors`, `GET /actors/:fingerprint`

```json
{ "actor": { "fingerprint": "a3f9c21e0b7d", "ips": ["203.0.113.11", "198.51.100.23", "192.0.2.9"], "score": 71, "incidents": 12, "detectors": ["…"], "firstSeen": "…", "lastSeen": "…" } }
```

`/actors` answers `{ "actors": [...] }`, most addresses first.

### `GET /oplog`

```json
{ "entries": [ { "seq": 42, "ts": "…", "actor": "signal", "action": "config.reload", "target": "/etc/hackerpot/hackerpot.toml", "detail": { "applied": ["policy"] }, "outcome": "ok", "prev": "…", "hash": "…" } ] }
```

Newest first. Each entry is one line of the [operator log](../operations/operator-log.md), where
every field is described. `actor`, `target` and `detail` can quote a client (a refused call
records the route it asked for).

### `GET /health`, `GET /ready`

```json
{ "status": "ok" }
{ "status": "ready", "checks": [{ "name": "config", "ok": true }, { "name": "listener:http", "ok": true }, { "name": "store", "ok": true }, { "name": "shutdown", "ok": true }] }
```

`/ready` answers `200` when every check passes and `503` otherwise, with the same body. Check names
are the only detail it gives: see [readiness](../operations/management-api.md#readiness). The metrics
listener serves both with the same shapes.

### `GET /privacy/subjects/:ip`, `DELETE /privacy/subjects/:ip`

```json
{ "subject": "ph:K3FQ7ZRN2XWDPA4M", "pseudonymized": true, "exportedAt": "…",
  "stores": [{ "store": "file", "hits": [{ "…": "incidents as above" }], "truncated": false }] }
```

```json
{ "subject": "ph:K3FQ7ZRN2XWDPA4M", "pseudonymized": true, "erasedAt": "…",
  "stores": [{ "store": "file", "removed": 14, "scores": 2, "files": 3 }, { "store": "redis", "removed": 9, "scores": 1 }],
  "memory": { "activity": 1, "fingerprints": 1, "audit": 0, "refusals": 0, "verdicts": 1 },
  "errors": [] }
```

`subject` is the token with pseudonymisation on, otherwise the address. An erasure with a non-empty
`errors` answers `207`. See [privacy](../operations/privacy.md#access-and-erasure-requests).

### `GET /sensor`

```jsonc
{
  "sensor": {
    "id": "web-1",
    "site": "eu-west",                    // absent when not configured
    "tags": ["edge"],
    "version": "0.4.1",                   // the package this sensor runs
    "node": "v22.11.0",
    "startedAt": "2026-09-15T08:00:00.000Z",
    "uptimeSeconds": 7200,
    "configHash": "9f2c…",                // SHA-256, hex; "" from a bare ManagementServer with no config
    "listeners": [{ "name": "server", "address": "0.0.0.0:4004", "protocol": "http" }, { "name": "ssh", "address": "0.0.0.0:2222", "protocol": "ssh" }],
    "protocols": ["http", "ssh"],
    "stores": ["redis"],
    "counters": { "hits": 1284, "downgrades": 3, "drops": 0 },
    "lastReload": { "at": "…", "outcome": "applied", "applied": ["policy"], "requiresRestart": [] }  // absent before the first SIGHUP
  }
}
```

`outcome` is `applied`, `unchanged` or `failed` (with `error`). `drops` counts syslog messages, webhook
deliveries and live-feed frames dropped rather than queued, together.

### Errors

```json
{ "error": "unauthorized" }                    // 401, with WWW-Authenticate: Bearer
{ "error": "this key has expired" }            // 401
{ "error": "this key does not have the stats:read scope" } // 403
{ "error": "too many failed authentications" } // 429
{ "error": "not found" }                       // 404
```

## The WebSocket live feed

`GET /stream` on the management API:

```json
{ "type": "connected", "ts": "2026-09-15T10:00:00.000Z" }
{ "type": "incident", "incident": { "…": "…" } }
{ "type": "lagged", "dropped": 12 }
```

## The dashboard's event stream

The dashboard's own server-sent events at `/api/events` (behind its authentication), which a remote
dashboard source feeds from the WebSocket above:

```
retry: 3000

event: hello
data: {"version":"0.1.0","source":"this process"}

id: 1
event: incident
data: { …incident, redacted as the dashboard is configured… }

event: lagged
data: {"dropped":4}

event: skipped
data: {"skipped":37}
```

`lagged` means this viewer stopped reading; `skipped` means incidents past `maxEventsPerSecond` were
counted and not sent. The dashboard's JSON endpoints (`/api/bootstrap`, `/api/incidents`, `/api/stats`,
`/api/sessions`, `/api/actors`, `/api/ioc`, `/api/metrics`) answer in the management API's shapes, with
redaction and masking applied. See [the dashboard](../operations/dashboard.md).

`/api/bootstrap` also carries `controls`, the controls this viewer's role may use, and, when the
authentication names somebody, `viewer`:

```json
{ "viewer": { "name": "akadmin", "role": "analyst", "signOut": "/auth/logout", "csrf": "…" } }
```

`signOut` and `csrf` are present for a single sign-on session only.

## Dashboard access events

What `onAccess` receives (`DashboardAccessEvent`), and what the service logs as a `dashboard-access`
line with the identity flattened (`identity`, `role`, `via`) and the event's kind as `event`:

```json
{
  "kind": "denied",
  "at": "2026-12-01T12:00:00.000Z",
  "address": "10.0.0.5",
  "identity": { "name": "jo", "role": "viewer", "via": "oidc" },
  "control": "editPolicy",
  "reason": "the viewer role does not include it"
}
```

| Field | |
| --- | --- |
| `kind` | `login` and `logout` (single sign-on sessions), `login-failed` (a refused sign-in: a token that failed a check, groups mapping to no role, a wrong password, identity headers from an untrusted peer), `denied` (a control the role does not include) |
| `address` | the socket peer |
| `identity` | `{ name, role, via }` when the dashboard could tell who; `via` is `none`, `basic`, `token`, `authorize`, `oidc` or `forward-auth` |
| `reason` | for `login-failed` and `denied`, a sentence |
| `control` | for `denied`: `testRequest`, `previewPolicy`, `editPolicy` or `savedFilters` |

## Webhook payloads

With `format = "hackerpot"`:

```json
{ "type": "incident", "incident": { "…": "…" } }
```

```json
{ "type": "anomaly", "anomaly": { "id": "probe-campaign", "severity": "warning", "metric": "distinct sources probing a new path", "value": 14, "baseline": 0, "summary": "14 different addresses started probing \"/api/v2/debug\" in the last 3 minute(s), a path nothing probed before. This is what a newly published exploit looks like.", "timestamp": "…", "details": { "path": "/api/v2/debug" } } }
```

```json
{ "type": "suppressed", "count": 12, "windowSeconds": 60 }
```

```json
{ "type": "oplog", "entry": { "seq": 42, "ts": "…", "actor": "signal", "action": "config.reload", "outcome": "ok", "prev": "…", "hash": "…" } }
```

The last only to webhooks with `oplog = true`; see [the operator log](../operations/operator-log.md).

Headers on every delivery with a `secret`: `X-Hackerpot-Signature`, `X-Hackerpot-Signature-V2`,
`X-Hackerpot-Timestamp`. The incident is redacted unless `redact = false`, and has no `body` with
`omit_body`. See [webhooks](../operations/webhooks.md).

With `format = "slack"`, a Slack incoming-webhook body (`text`, with `unfurl_links` and `unfurl_media`
false). With `format = "discord"`, a Discord body (`content`, `allowed_mentions: { parse: [] }`, the
suppress-embeds flag). See [alert sinks](../operations/alert-sinks.md).

### The firewall enforcer webhook

```json
{ "type": "block", "ip": "203.0.113.7", "blockedUntil": "2026-09-15T10:17:00.000Z" }
```

## A traffic anomaly

```ts
{
  id: string;             // "flagged-share-spike", "traffic-spike", "block-spike", "downgrade-spike", "detector-failures", "probe-campaign"
  severity: "info" | "warning" | "critical";
  summary: string;
  metric: string;
  value: number;
  baseline: number;
  ratio?: number;         // absent when the baseline was zero
  timestamp: string;
  details?: Record<string, unknown>;
}
```

## The service log

One JSON object per line on stdout (with `[logging] format = "json"`). A hit:

```json
{"ts":"2026-09-15T10:00:00.000Z","kind":"hit","id":"…","ip":"203.0.113.7","method":"GET","path":"/.env","score":10,"totalScore":10,"respondedWith":"decoy-content","detectors":["decoy-path"],"reasons":["Exposed .env file probe"],"sensor":"web-1","site":"eu-west"}
```

`sensor` and `site` are added after the request fields when the hit is stamped, which in the
standalone service is always. `headers` and `body` are added with `include_headers` and `include_body`. Every other kind is listed in
[operations](../operations/index.md#the-service-log). With `format = "ecs"` each line is an ECS
document instead; see [field mappings](field-mappings.md#the-ecs-log-format). Two kinds carry data governance:

```json
{"ts":"…","kind":"retention","store":"redis","removedHits":412,"removedScores":0,"cutoff":"2026-11-13T09:00:00.000Z"}
{"ts":"…","kind":"privacy","action":"erase","subject":"ph:K3FQ7ZRN2XWDPA4M","pseudonymized":true,"by":"dpo","records":14,"errors":[]}
```

## SIEM formats

The CEF, LEEF, ECS and OCSF renderings an incident takes on its way to a SIEM are mapped side by side
in [field mappings](field-mappings.md). Every one of them carries attacker-written text, escaped for
its own format and clipped per field.

## `hackerpot explain --json`

```json
{
  "request": { "method": "GET", "path": "/.env", "query": {}, "headers": { "user-agent": "sqlmap/1.7.2#stable" }, "ip": "203.0.113.10" },
  "detections": [ { "detector": "decoy-path", "…": "…" }, { "detector": "scanner-signature", "certain": true, "…": "…" } ],
  "score": 16,
  "totalScore": 16,
  "actionId": "decoy-content",
  "fingerprint": "…",
  "path": "/.env",
  "shadowDetections": []
}
```

`hackerpot replay --json` is on [the replay page](../testing/replay.md#--json).

## Related

- [How it works](../concepts/how-it-works.md#what-a-hit-records) — what each incident field means
- [Field mappings](field-mappings.md) — the same incident as CEF, LEEF, ECS and OCSF
- [Management API](../operations/management-api.md) · [Webhooks](../operations/webhooks.md)
