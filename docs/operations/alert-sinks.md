# Alert sinks

Slack, Discord, syslog, Splunk, Kafka and OpenTelemetry: every field assumed hostile, because every field is.

← [Documentation](../index.md) · [Operations](index.md)

---

An incident feed is only useful if it reaches somebody. Every destination that ships
assumes every field it carries is attacker-written: the request path, the User-Agent, a captured
shell command, and the detector `reason` strings that quote them back.

## Where alerts are delivered from

Every incident leaves through one fan-out — the notification hub — which the service publishes
to once per incident and every sink receives from: the management live feed and its counters,
webhooks, syslog. A sink that fails or hangs is isolated from its neighbours and from the
request that produced the incident.

The hub exists **whether or not `[management]` is enabled**. That matters for webhooks: they
were previously delivered by the management server, so getting an alert into a chat channel
meant standing up a REST API over your captured attacker data. Configure them at the top level
instead:

```toml
[[webhooks]]              # delivered with or without the management API
url = "https://hooks.slack.com/services/T000/B000/xxxx"
```

`[[management.webhooks]]` still works and is delivered by the management server as before. If
you have them configured while `[management]` is disabled, nothing delivers them — the service
says so at startup rather than staying quiet about it.

### What a sink is told

Every sink receives the same shape — an **event** with a type (`hit`, `downgrade`, `anomaly`,
`error`), the incident it is about, and nothing else to learn. It is the shape
[bothandlerjs](https://github.com/osqd-ts/bothandlerjs) uses, so a sink written against one
library is recognisable to somebody who knows the other:

```ts
import { NotificationHub, consoleNotifier } from "@osqd/hackerpot";

const notify = new NotificationHub({ filter: { types: ["downgrade", "anomaly", "error"] } });
notify.add(consoleNotifier());
notify.add({ id: "mine", notify: (event) => void send(event) });
```

`consoleNotifier()` is the sink to start with: one line for what happened, one for why, and no
captured request printed — that is attacker-written text going to a terminal, and the store
already has it. `filter` narrows what arrives: `types`, `minScore` (a cumulative score gate) and
`certainOnly`. Proof always passes a `minScore` gate it would not otherwise clear, because a
replayed honeytoken scores little and settles the question.

### To a NotifyJS hub

`notifyJsSink` publishes to [NotifyJS](https://github.com/osqd-ts/notifyjs)'s HTTP ingest, so
honeypot alerts arrive on the same devices as the rest of your operational notifications:

```ts
import { notifyJsSink } from "@osqd/hackerpot";

notify.add(notifyJsSink({ url: "https://hub.example.com", token: process.env.NOTIFYJS_TOKEN! }));
```

Ingest is off on a hub until you turn it on — `notifyjs serve --ingest`, then
`notifyjs token create --role oncall` for the token. A hub with it switched off answers `404`
rather than confirming the feature exists, and this sink says exactly that instead of reading
like a wrong URL. The other refusals are reported as themselves too: `421` (a bearer token over
plain HTTP from off-box), `401` (unknown or revoked token), `403` (the token's role cannot
`notify.send`), `429` (per-token rate limit).

A hub behind an internal CA is trusted through `NODE_EXTRA_CA_CERTS`, as for
[webhooks](webhooks.md#a-receiver-behind-a-private-ca), or by passing your own `fetch`.

What is sent is deliberately thin — who, what, and what the honeypot did. **No headers and no
captured body**, and the path is clipped: this lands on a lock screen, and the store already
holds the request in full. One alert per address (`dedupeKey`), the audit's own severity for an
anomaly, and `error` for anything carrying proof.

### The bounds that keep alerting from becoming the outage

Attack traffic arrives in volumes ordinary alerting was not built for. The hub therefore
collapses repeats of the same address and response into one event per window (60s by default),
caps deliveries per window across all addresses (200 by default) for distributed traffic where
every event genuinely differs, and reports **what it suppressed** when the window rolls — so a
quiet channel is never mistaken for quiet traffic. Both are counted on `/metrics` as
`hackerpot_notify_suppressed_total{reason="dedupe"|"ceiling"}`: the alerting sinks miss those
events, and no sink's own drop counter sees them. Failures and anomalies are never
deduplicated: two failures with the same shape are two problems, and the audit's own cooldown
already decided an anomaly was worth saying.

These bounds are for **alerting** sinks, the ones a person reads: paging and ticketing
(PagerDuty, Opsgenie, ServiceNow, Jira), webhooks, and chat. The **log-shipping** sinks (syslog,
Splunk HEC, Kafka, OTel logs, Microsoft Sentinel, Google Chronicle) are not behind them: a SIEM is
the record, and a record that kept one event a minute per address would be no record. They get
every incident the hub's filter passes, and the window's suppression summary is not sent to them.
What bounds them is their own queue (`max_queued`), and what it drops is counted per sink in
`hackerpot_sink_dropped_total`. So `hackerpot_notify_suppressed_total` counts alerting suppression
only, and stays at zero on a sensor whose only sinks ship logs. An incident
[triage](triage.md#suppressions) marked `alert: false` is still withheld from every sink, log
shipping included: that is an analyst's decision about the pattern, not a bound.

In code, `hub.add(sink, { unbounded: true })` registers a sink of your own the same way.

These bounds used to live inside the webhook dispatcher alone, which meant syslog and any sink
you wrote had none of them.

## Slack and Discord

Point a [webhook](webhooks.md) at the platform's own incoming-webhook URL and set `format`:

```toml
[[webhooks]]
url = "https://hooks.slack.com/services/T000/B000/xxxx"
format = "slack"          # or "discord"; default "hackerpot" is the native JSON
min_score = 20
dedupe_window_seconds = 300
```

This reuses the whole delivery path (signing, retries, dedupe, throttling, the in-flight cap)
and changes only the body. What the rendering adds is the escaping each platform needs:

| Risk | What the renderer does |
| --- | --- |
| `GET /@everyone` pages your whole Discord server | text is markdown-escaped, **and** the payload carries `allowed_mentions: {parse: []}`, the platform's own guarantee that no mention resolves |
| `<!channel>` in a path pings a Slack channel | Slack builds mentions from angle brackets, so `&`, `<` and `>` are escaped |
| a URL in a captured path is **fetched** by your chat provider, telling the attacker the probe landed | link previews are off on both (`unfurl_links`/`unfurl_media` false; Discord's `SUPPRESS_EMBEDS`) |
| a newline in a captured value forges an extra field in the alert | every value is flattened to one line first |
| a huge capture exceeds the message limit | fields and the whole message are truncated to fit |

`omit_body` **defaults to `true`** for these formats. The request body is raw attacker payload
(a serialized exploit, a malware stager, sometimes somebody else's data) and a chat client
renders it to everyone in the channel. Set `omit_body = false` if you genuinely want it.

Anomalies and suppression summaries are rendered for the platform too.

> Escaping is not a promise that alert text is attacker-*free*. Detector `reason` strings quote
> slices of the request by design. Render alerts as plain text wherever they land.

In code: `renderAlert(format, incident, { omitBody })`, `renderAnomaly(format, anomaly)`,
`escapeSlack(text)`, `escapeDiscord(text)`.

## Syslog and SIEM

```toml
[syslog]
host = "siem.internal"    # setting a host turns it on
port = 514                # default 514, or 6514 with protocol = "tls"
protocol = "udp"          # "tcp": reconnects with backoff, reports what it lost; "tls": tcp, encrypted
format = "cef"            # "cef" | "json" | "text" | "leef" | "ecs" | "ocsf"
facility = 13             # 0–23; 13 is log audit
severity = 4              # 0–7; 4 is warning
hostname = "hackerpot"
min_score = 0
max_bytes = 1024          # at least 480
include_body = false
redact = true             # strip credentials before the incident leaves
mask_ip = false           # send 198.51.100.0/24 instead of the address
```

This is **deliberately independent of `[management]`**: shipping to a SIEM should not also
require exposing a REST API over your captured attacker data. It sits directly on the hit path,
so it forwards HTTP and protocol-honeypot incidents alike.

Credentials are stripped from the copy sent to the collector, the same
[redaction](dashboard.md#redaction) the dashboard and webhooks apply — and for a stronger
reason: a SIEM indexes what it receives, keeps it for as long as a retention policy says, and
shows it to more people than ever touch the honeypot. A captured password sent there once is
there for years. Detection and the store still keep everything; only the copy that leaves the
process is reduced. Set `redact = false` for a collector that is meant to see the raw capture.

| Format | Inside the syslog envelope |
| --- | --- |
| `cef` | ArcSight Common Event Format: what Splunk, QRadar, ArcSight and Elastic parse natively |
| `json` | the same fields the JSON log emits |
| `text` | the key=value line the text log emits |
| `leef` | IBM QRadar LEEF 2.0, with `^` declared as the delimiter, read by QRadar's DSM without a custom parser |
| `ecs` | an Elastic Common Schema 8.x document; needs `max_bytes` of at least 2048 |
| `ocsf` | an OCSF 1.x Detection Finding; needs `max_bytes` of at least 2048 |

Each format's fields, and how each escapes hostile text, are in
[field mappings](../reference/field-mappings.md). The two JSON formats are clipped field by field
until the whole line fits `max_bytes`, because a JSON document cut at the byte ceiling is not valid
JSON; that is also why a ceiling below 2048 is refused for them. Pair them with `protocol = "tcp"`,
whose messages are not limited by a datagram.

### Over TLS (RFC 5425)

```toml
[syslog]
host = "siem.internal"
protocol = "tls"                          # port defaults to 6514
ca = "/etc/hackerpot/tls/siem-ca.pem"     # empty: Node's bundled roots
cert = "/etc/hackerpot/tls/syslog.pem"    # client certificate, if the collector asks for one
key = "/etc/hackerpot/tls/syslog.key"
servername = "siem.internal"              # empty: host
reject_unauthorized = true
```

`tls` is the TCP transport encrypted, with the framing RFC 5425 requires: each message is sent
as `MSG-LEN SP SYSLOG-MSG`, its length in bytes, so point it at a collector's TLS syslog input
(rsyslog `imtcp` with `StreamDriver.Mode="1"`, syslog-ng `network(transport("tls"))`, a
Splunk or Elastic TLS syslog input) rather than a plain TCP one. Plain `tcp` keeps the newline
framing it always used (RFC 6587's non-transparent framing), so collectors already configured
for it are unaffected.

The collector's certificate is verified against `ca`, or Node's bundled roots when `ca` is
empty, and must carry `servername` (by default `host`, when it is a name; an address is checked
against the certificate's IP entries). The protocol floor is TLS 1.2. Files are read at startup,
and an unreadable file, a key that is not the certificate's own or a file that is not PEM stops
the service there with the key named, not at the first handshake. A SIGHUP reads them again;
the open connection keeps the certificate it was made with and the next connection uses the new
one.

`reject_unauthorized = false` turns verification off. The link is then encrypted to whoever
answers, which on a network an attacker shares may be the attacker, so the startup line marks
the syslog entry `CERTIFICATE NOT VERIFIED` and a warning says the same for as long as it is
off. It exists for a first test against a self-signed collector.

`ca`, `cert`, `key`, `servername` and `reject_unauthorized = false` under `udp` or `tcp` are a
startup error: certificates on a plaintext transport would look like encryption and be none.

### Three properties the transport holds

All because it is fed at a rate the attacker chooses:

1. **One message is always one line.** Syslog is line-framed, so a newline inside a captured
   value would end the record and let what follows be read as a separate event, with a source
   address of the attacker's choosing, indistinguishable from a real detection. The formatters
   escape; the transport strips again anyway.
2. **Messages are bounded.** RFC 3164 only obliges a receiver to accept 1024 bytes, and a UDP
   datagram past the path MTU is silently lost, so a long capture is truncated rather than sent
   into a hole. Truncation never splits a UTF-8 character. The body is off by default because it
   is what blows past `max_bytes`.
3. **Drop, never queue.** When a TCP or TLS collector is down, or connected but not reading,
   messages are discarded and the loss is reported **once**, not once per message. A queue in
   front of an unavailable consumer is unbounded memory growth moved somewhere less visible. A
   TLS handshake that has not finished within 10 seconds is given up like a refused connection:
   reported, retried with backoff, and its messages counted as dropped, because a collector that
   accepts the connection and never answers the hello would otherwise hold the sink in
   "connecting" forever.

### In code

```ts
import { SyslogSink } from "@osqd/hackerpot";

const sink = new SyslogSink({ host: "siem.internal", protocol: "tcp", minScore: 20 });
sink.start();                          // open the TCP connection now, not on the first hit
sink.attach(management.broker);        // or call sink.send(hit) from your own onHit
```

| Option | Default |
| --- | --- |
| `host` | required |
| `port` | `514`, or `6514` for `"tls"` |
| `protocol` | `"udp"` (`"tcp"`, `"tls"`) |
| `tls` | `{ ca?, cert?, key?, servername?, rejectUnauthorized?, handshakeTimeoutMs? }`: PEM contents, verification on, 10000 ms |
| `format` | `"cef"` |
| `facility`, `severity` | `13`, `4` |
| `hostname` | `"hackerpot"` |
| `minScore` | `0` |
| `maxBytes` | `1024` |
| `maxQueuedBytes` | `1048576`: TCP bytes allowed unflushed before messages are dropped |
| `includeBody` | `false` |
| `onError` | — |

`sink.setTls(options)` replaces the certificates for the next connection, which is what the
service does on SIGHUP.

**Call `start()` for TCP and TLS.** Without it the connection is opened by the first `send()`, which is
then dropped for want of a ready socket, so the first thing an attacker does becomes the one
event that never reaches the SIEM. The service calls it before any listener binds, which also
surfaces an unreachable collector at startup instead of mid-attack. It is a no-op for UDP.

`send(hit)` never throws and never returns a promise: it sits on the hit path, where a rejection
would be an unhandled rejection an attacker triggers by probing.

### Formatting without the sink

```ts
import { cefFormat, syslogLine } from "@osqd/hackerpot";

new HoneypotServer({
  onHit: (hit) => {
    console.log(cefFormat(hit));
    // CEF:0|hackerpot|hackerpot|0.1.0|nosql-injection|NoSQL operator injection|9|src=203.0.113.7 requestMethod=POST request=/login …
    udpSocket.send(syslogLine(hit, { host: "sensor1" }), 514, "siem.internal");
    // <108>Aug 27 12:34:56 sensor1 hackerpot: CEF:0|hackerpot|…
  },
});
```

`syslogLine(hit, { host?, facility?, severity?, message? })` wraps the CEF line by default; pass
`message` to ship something else. Both escape line structure and control characters in every
field. `formatTextLine(event)` renders the same injection-safe key=value line the service logs.
`leefFormat(hit)`, `ecsFormat(hit)` / `ecsDocument(hit)` and `ocsfFormat(hit)` / `ocsfEvent(hit)` do
the same for the other formats, with `{ includeBody?, maxFieldChars? }`.

## The bounds every SIEM sink holds

Splunk, Kafka, Sentinel, Chronicle and the OpenTelemetry log exporter are cheaper per event in
batches, so each keeps a queue, and a queue in front of a slow consumer is the thing this library
refuses to keep without a ceiling. They share one implementation, and the order of sacrifice is
fixed:

1. **New events are dropped first** once `max_queued` are waiting. What is already queued is older,
   and an incident from the start of an attack says more than its ten-thousandth repeat.
2. **A batch that keeps failing is dropped** after three attempts, with exponential backoff between
   them (1 s, then 2 s), so a collector that is down is not hammered and cannot pin a batch
   in memory forever.

Every request has a deadline (`timeout_ms`, connect to last byte). Every loss is counted in
[`hackerpot_sink_dropped_total{sink, reason}`](metrics.md#what-is-exposed) and reported **once** per
outage under the sink's own log kind (`splunk-error`, `kafka-error`, `sentinel-error`,
`chronicle-error`, `otel-error`), with a second line
when delivery recovers saying how many events were lost. The startup line names each sink, where it
sends and its ceiling, and a clean shutdown sends what is queued once and logs a `sinks` line with
the final counts.

All three ride the notification hub, so they receive HTTP and protocol-honeypot incidents alike and
never touch the request path, but not its dedupe and per-window ceiling: they are
[log-shipping sinks](#the-bounds-that-keep-alerting-from-becoming-the-outage) and get every incident. They apply the same
gate and the same redaction as syslog:

| Key | Default | |
| --- | --- | --- |
| `format` | `"json"` | `"json"` (the JSON log's field set), `"ecs"` or `"ocsf"` |
| `min_score` | `0` | proof passes regardless, as it does the hub's gate |
| `redact` | `true` | strip credentials before the incident leaves |
| `mask_ip` | `false` | send the network rather than the address |
| `include_body` | `false` | |
| `batch_size`, `flush_ms` | `100`, sink-specific | a batch is sent when full or when its oldest event has waited `flush_ms` |
| `max_queued` | `2000` | at least `batch_size` |
| `timeout_ms` | `10000` | |

None of them can be changed by SIGHUP: each holds a queue of undelivered events, and a rebuild would
drop exactly what the bounds exist to account for. A reload names them as needing a restart.

## Splunk HTTP Event Collector

```toml
[splunk]
url = "https://splunk.example.com:8088"   # setting a url turns it on
index = "honeypot"
format = "ecs"
# token from SPLUNK_HEC_TOKEN
```

Batches are posted to `<url>/services/collector/event` as concatenated HEC events, each
`{ time, source, sourcetype, index, host, event }`, with `Authorization: Splunk <token>`. `time` is
the incident's own timestamp, so a delayed batch still lands at the right point on the timeline.
`source` defaults to `hackerpot`, `sourcetype` to `hackerpot:incident`; an empty `index` or `host`
leaves the choice to the token and to Splunk.

The token is required, and belongs in `SPLUNK_HEC_TOKEN` rather than in a file baked into an image;
it never appears in the startup line or `--print-config`. `ca` names a PEM bundle for a collector
behind a private CA, read at startup, so a wrong path is a startup error naming the key rather than
every delivery failing with a TLS error later. Refusals are reported in HEC's own terms: a refused
token, an index the token may not write to, a busy server.

In code: `notify.add(new SplunkHecSink({ url, token, index, format: "ecs" }))`.

## Kafka

```toml
[kafka]
brokers = ["kafka-1:9092", "kafka-2:9092"]   # setting brokers turns it on
topic = "hackerpot-incidents"
format = "ocsf"

[kafka.sasl]
mechanism = "scram-sha-512"
username = "hackerpot"
# password from KAFKA_SASL_PASSWORD

[kafka.ssl]
enabled = true
```

Kafka is not a dependency. Speaking its protocol is a client library's worth of code, and carrying
one would cost every deployment for the few that use Kafka, so **`kafkajs` is an optional peer
dependency**: install it beside hackerpot (`npm install kafkajs`). It is imported only when
`[kafka]` is configured, and if it is missing the service refuses to start with the package named,
rather than failing at the first incident with a module-resolution trace.

Each record's value is the chosen format, its key the source address, so one attacker's incidents
land on one partition in order. `acks` defaults to `-1`, every in-sync replica, so an acknowledged
record is not lost with one broker. The client's own retries are switched off: retrying is the
sink's job, inside its bounded queue, and the client's loop would hold batches outside every ceiling
here. A failed produce reconnects before the next attempt. SASL without `[kafka.ssl]` is allowed,
because a broker on a private network can be a deliberate choice, and warned about at startup;
with `plain`, the password crosses the network in the clear.

In code, `new KafkaSink({ brokers, topic, producer })` takes any object shaped like a kafkajs
producer (`connect`, `send`, `disconnect`), in which case the package is never loaded; `start()`
loads and connects otherwise, and rejects with `KafkaClientMissingError` when it is not installed.

## Microsoft Sentinel

Experimental.

```toml
[sentinel]
endpoint = "https://hp-dce-ab12.westeurope-1.ingest.monitor.azure.com"   # setting it turns it on
dcr_immutable_id = "dcr-00000000000000000000000000000000"
tenant_id = "contoso.onmicrosoft.com"
client_id = "11111111-2222-3333-4444-555555555555"
# client_secret from SENTINEL_CLIENT_SECRET
```

Incidents go to the Azure Monitor **Logs Ingestion API**: each batch is one
`POST <endpoint>/dataCollectionRules/<dcr_immutable_id>/streams/<stream>?api-version=2023-01-01`
carrying a JSON array of rows, with a bearer token from Entra ID's client-credentials grant
(`<authority_url>/<tenant_id>/oauth2/v2.0/token`, scope `https://monitor.azure.com/.default`). The
token is kept until a minute before it expires and asked for again at once after a 401; no Azure SDK
is involved, only the global `fetch`. A batch is also cut at the API's 1 MB limit.

Each row has fixed columns, so the analytics rules query columns rather than JSON: `TimeGenerated`,
`Kind` (`hit`, or `oplog` for an [operator-log entry](operator-log.md#shipping-to-a-siem)),
`IncidentId`, `SrcIp`, `Method`, `Path`, `Protocol`, `Detectors`, `Reasons`, `Score`, `TotalScore`,
`Proof`, `Fingerprint`, `HoneytokenId`, `HoneytokenKind`, `Sensor`, `Site`, `Tenant`, `Action`,
`Actor`, `Target`, and `Record`, the whole record in `format`. The ARM template in
[`integrations/sentinel/dcr-table.json`](../../integrations/sentinel/dcr-table.json) creates the
`HackerPot_CL` table and the rule; the app registration needs the **Monitoring Metrics Publisher**
role on the rule. A sovereign cloud sets `authority_url` and `scope`.

Ready-made analytics rules for the main events ship beside it: see
[detection content](../integration/detection-content.md).

In code: `notify.add(new SentinelSink({ endpoint, dcrImmutableId, tenantId, clientId, clientSecret }))`,
or `tokens` for a token source of your own (a managed identity).

## Google SecOps (Chronicle)

Experimental.

```toml
[chronicle]
customer_id = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"   # setting it turns it on
region = "europe"
credentials_file = "/run/secrets/chronicle-sa.json"
```

Incidents go to the Chronicle **ingestion API** at the region's endpoint
(`https://<region>-malachiteingestion-pa.googleapis.com`, the bare host for `us`), authorised by an
OAuth token the service account gets by signing an RS256 JWT with its own key (RFC 7523, scope
`https://www.googleapis.com/auth/malachite-ingestion`). The key is read from `credentials_file` at
startup, or given inline as `client_email` and `private_key` (`CHRONICLE_PRIVATE_KEY`); it never
leaves the process. Only the global `fetch` is used.

Two shapes, by `mode`:

- `udm` (the default): each incident becomes a UDM event, sent to `/v2/udmevents:batchCreate`. HTTP
  hits are `NETWORK_HTTP`, protocol-honeypot hits `USER_LOGIN` when an `*-auth-bruteforce` detector
  fired and `NETWORK_CONNECTION` otherwise, operator-log entries `GENERIC_EVENT`. The source is
  `principal.ip`, each detector a `security_result` with its summary, the severity (`HIGH` with
  proof, `MEDIUM` from a total score of 40, `LOW` below) and the total score as `risk_score`, and
  `additional` carries `proof`, `total_score`, the honeytoken, fingerprint, tenant and site. The
  [YARA-L rules](../integration/detection-content.md) read these fields.
- `unstructured`: the record in `format` is sent as `log_text` under your `log_type` to
  `/v2/unstructuredlogentries:batchCreate`, for a parser you keep.

`namespace` is sent on every batch when set. `region` decides where the data is stored, and the
[residency check](residency.md) reads it from the endpoint.

## OpenTelemetry

```toml
[otel]
endpoint = "http://otel-collector:4318"   # or OTEL_EXPORTER_OTLP_ENDPOINT, with enabled = true
headers = { "x-api-key" = "…" }
resource_attributes = { "deployment.environment" = "production" }
```

An OTLP/HTTP exporter with the JSON encoding, written against the OTLP mapping with no SDK and no
protobuf runtime. Incidents go to `<endpoint>/v1/logs` as log records (`logs = true`), and the
Prometheus metrics to `<endpoint>/v1/metrics` every `interval_ms` (`metrics = true`, see
[metrics](metrics.md#pushed-over-otlp)). The resource always carries `service.name = "hackerpot"` and
`service.version`, which `resource_attributes` may override, for example to name a sensor.

A log record's severity follows the incident's (ERROR in CEF's top band, WARN in the middle, INFO
below), its body is the first detection's summary, and its attributes follow the semantic
conventions where one exists: `client.address`, `http.request.method`, `url.path`,
`user_agent.original`, `network.protocol.name` for a protocol honeypot, then `hackerpot.id`,
`hackerpot.score`, `hackerpot.total_score`, `hackerpot.responded_with`, `hackerpot.detectors`,
`hackerpot.proof`, `hackerpot.policy_rule` and `hackerpot.reason`. Attribute values are clipped to
2048 characters.

`OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_HEADERS` are honoured as fallbacks: they fill an
empty `endpoint` or `headers`, and never switch the exporter on by themselves, because a container
may carry them for some other process and an upgrade must not start sending data somewhere because
of it.

### Traces

```toml
[otel]
endpoint = "http://otel-collector:4318"
traces = true
trace_sample_ratio = 0.05          # proof incidents and failed deliveries are kept regardless
trust_traceparent_from = []        # e.g. ["10.0.0.0/8"] for a gateway of your own
```

With `traces = true` the exporter also sends spans to `<endpoint>/v1/traces`, still as OTLP/HTTP
JSON written by hand, in a batch queue of its own (the log queue's `batch_size`, `flush_ms` and
`max_queued`), so a burst of spans can never push incidents out. Its counters appear as the
`otel_traces` sink on [`hackerpot_sink_*`](metrics.md#what-is-exposed).

| Span | Kind | When | Attributes |
| --- | --- | --- | --- |
| `hackerpot.request` | server | every evaluated HTTP request; the root of the tree below | `http.request.method`, `url.path`, `client.address`, then `hackerpot.response`, `hackerpot.score`, `hackerpot.total_score`, `hackerpot.proof`, `hackerpot.downgraded`, `hackerpot.detectors`, `hackerpot.incident_id` |
| `hackerpot.detectors` | internal | child: the detector loop | `hackerpot.detectors.run` (how many ran), `.fired`, `.shadow`, `.failed`; an error status when one failed |
| `hackerpot.policy` | internal | child, when something fired | `hackerpot.policy.rule`, `hackerpot.policy.action`, `hackerpot.score`, `hackerpot.total_score`, `hackerpot.confidence` |
| `hackerpot.guard` | internal | child, where the [proof guard](../concepts/the-guard.md) applies (middleware) | `hackerpot.downgraded`, `hackerpot.downgraded_from` |
| `hackerpot.action` | internal | child, for the pass that records the incident | `hackerpot.response`; covers enrichment, the store write and the hand-off to every sink |
| `hackerpot.session` | server | one per SSH, FTP, SMTP or Telnet connection, connect to close | `network.protocol.name`, `client.address`, `network.io.received`, `network.io.sent` |
| `hackerpot.sink.deliver` | client | one per Splunk, Kafka or OTLP-log batch attempt | `hackerpot.sink`, `.batch_size`, `.attempt`, `.outcome` (`sent`, `retry`, `dropped`) |
| `hackerpot.management` | server | one per management API request but `/health` and `/ready` | `http.request.method`, `url.path`, `http.response.status_code`, `hackerpot.management.key` (the key's name) |

The response action itself runs in the front end once evaluation has returned, so its time is not
a span; which action ran is on the root as `hackerpot.response`. A session span never carries a
command, a credential or anything else the peer typed. A planted honeytoken in `url.path` is masked the way
the stored incident masks it, and with [`[privacy] scope`](privacy.md) including `"sinks"`, every
`client.address` is a pseudonym.

**Sampling is decided at the end of a request, not the start.** A recording costs a few clock reads
and a small array; ids are generated and spans serialised only for a trace that is kept. That is
what lets the rule be "every request whose incident rests on proof is kept", since proof is only
known once the detectors have run. Everything else is kept at `trace_sample_ratio`, failed sink
deliveries and management requests answered with a 5xx always. `trace_sample_ratio = 0` keeps only
those.

**An attacker's `traceparent` is never trusted.** Honeypot traffic always starts a new trace. A
well-formed incoming header is recorded on the root as `hackerpot.trace.incoming`, so a request can
still be found by the id a client sent, but it is never adopted as the parent: adopting it would let
anyone graft spans into a trace of their choosing, or pile spans onto one trace id an operator is
reading. A malformed header is ignored outright. Addresses in `trust_traceparent_from`, matched
against the client address the engine resolved (after [`[server] trusted_proxies`](../reference/configuration.md#server)),
continue their trace and honour its sampled flag; use it for a gateway or synthetic monitor of your
own. The management API continues a caller's trace only for a request it has authenticated: a
refused request starts a new one like any stranger's.

In the library, `new Tracer({ exporter: (spans) => exporter.exportSpans(spans), sampleRatio,
trustedSources })` and pass it as `tracer` to `HoneypotEngine` (or `createMiddleware`, which takes the
engine's options), `ManagementServer` and the protocol honeypots. Off, evaluation pays one property
read; on at the default ratio, the [performance guard](performance.md#tracing-cost) still passes.

## Related

- [Webhooks](webhooks.md) — the delivery path Slack and Discord ride on
- [Paging and ticketing](paging.md) — PagerDuty, Opsgenie, ServiceNow and Jira, one alert per attack
- [Field mappings](../reference/field-mappings.md) — CEF, LEEF, ECS and OCSF side by side
- [Metrics](metrics.md#pushed-over-otlp) — the OTLP metric push, and the sink drop counters
- [Alerts](alerts.md) — the rules that watch the sink drop counters, with runbooks
- [Stores](stores.md#ecs-documents) — ECS documents in Elasticsearch
- [Threat model](../concepts/threat-model.md#injection-into-logs-alerts-and-metrics)
- [Integration tests](../testing/integration.md) — Kafka, OTLP, Splunk HEC and syslog over TLS against real receivers
