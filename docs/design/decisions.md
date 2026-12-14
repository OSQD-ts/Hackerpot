# Design decisions

The trade-offs the library makes, and what each one costs.

← [Documentation](../index.md)

---

Everything here is a trade rather than a free win. They are recorded together so that a future change
can weigh what it is undoing.

---

## Detection and response are decoupled

**The decision.** A detector returns a scored finding and never decides what happens. A policy picks one
response action from every finding and the address's cumulative score.

**Why.** A new detector should not have to know about tarpits, and a new retaliation strategy should not
have to know about SQL injection. Decoupling lets both grow independently, and lets one policy route
twenty detectors.

**The cost.** Routing by a single detector goes through `respondWith`, which the default policy reads
from the top detection only, so a low-scoring detector's routing is lost when a higher one co-fires. The
fix is a policy of your own, which is more code than a per-detector setting would be.

See [writing a policy](../responses/policy.md).

## Blocks in middleware need proof

**The decision.** In front of an application, a `block` runs only when a detection is `certain`.
Otherwise it becomes a tarpit, nothing is blocklisted, and the refusal is counted.

**Why.** A block refuses every later request from the address, the application's own pages included,
and scores are sums of guesses. A shared browser fingerprint, one page load of asset paths, a scripting
User-Agent: each reached the default block threshold for real visitors before it was fixed. Points do not
compose into proof. The guard lives in the engine, after the policy, so it cannot be forgotten in a custom
policy or bypassed by one.

**The cost.** A persistent attacker who never trips proof is tarpitted indefinitely rather than blocked,
and costs a held connection each time instead of a cheap 403. That is intended: the cost of a missed
block is some server time, and the cost of a wrong one is a customer.

See [the proof guard](../concepts/the-guard.md).

## Standalone blocks on score

**The decision.** The standalone service does not require proof.

**Why.** Nothing legitimate should reach a honeypot on its own address. There, a sum of probes is a good
enough reason, and a cheap 403 is worth having.

**The cost.** Two behaviours for one policy, and a real person who does reach a standalone honeypot (a
typo'd hostname, a stale DNS record) can be blocked from it. They were never going to be served anything
real there.

## Decoys score; they do not prove

**The decision.** A request for `/.env` is suspicion, not proof.

**Why.** No link leads there, but a URL is text a client typed, and the client might be your own security
engineer, a vulnerability scanner you pay for, or somebody following a link in a bug report. Proof is kept
for things no legitimate client can produce: a planted honeytoken, a hidden trap, a protocol violation, an
attack tool naming itself, a refuted crawler claim.

**The cost.** The most obvious probe cannot on its own block anyone in middleware mode. Planting a
honeytoken in the decoy's payload is the intended upgrade.

## The middleware fails open

**The decision.** An error in the honeypot's own machinery calls `next()` and reports it. Every detector,
store call, enricher, subscriber, webhook and sink is isolated; async detectors run under a deadline.

**Why.** A honeypot that can take its host application down is worse than no honeypot. And an async
middleware that rejects is not caught by Express 4 at all: the request hangs.

**The cost.** During an outage of the honeypot's backends, detection is degraded or absent and requests
pass unexamined. Correct: the honeypot is a detection layer, not a security boundary.

See [adapters](../integration/adapters.md#failing-open).

## A body is read only for a request the honeypot will answer

**The decision.** Middleware evaluates headers first, and reads and re-evaluates the body only if
something fired, committing the hit exactly once.

**Why.** Reading a body consumes the stream the application needs. And committing both passes once
double-counted every probe, so an attacker crossed the block threshold on half the evidence.

**The cost.** A request clean on its headers but hostile in its body reaches the application unexamined.
And a shadowed body detector only sees bodies something else caused to be read.

## Everything keyed by client input is bounded

**The decision.** Every per-address map, registry, cache and log has a ceiling and an eviction rule:
activity windows, fingerprints, blocklist entries, score caches, port-scan state, authentication failures,
webhook dedupe, audit campaign paths, store retention, query parameters, captured commands.

**Why.** A honeypot is fed at a rate the attacker chooses, and an unbounded map keyed by anything a client
controls is a remote out-of-memory.

**The cost.** Evicted state is forgotten: a shed block is re-detected on the next request, a trimmed hit is
gone from the API, a long-quiet address loses its window. Each bound is chosen so that what is shed first
is what matters least (the soonest-expiring block, the least recently updated score).

## Drop, never queue

**The decision.** Webhooks past their caps, syslog to a stalled collector, firewall enforcement past its
rate, and live-feed viewers that stop reading all drop and report, rather than queue.

**Why.** Every one of these is driven by incidents, which an attacker creates at will. A queue in front of
a slow consumer is the same unbounded growth moved somewhere less visible.

**The cost.** Alerts, SIEM events and firewall rules can be lost during a flood. Each loss is counted, and
webhooks send a summary of what they held back, so a quiet channel is never mistaken for quiet traffic.

## No retaliation beyond the connection

**The decision.** Response actions act on the connection the attacker opened: delay it, stream at it, lie
to it, close it. Nothing reaches out to an attacker's infrastructure, and the protocol shells execute
nothing.

**Why.** An address is not an identity, and a scanner's source is often somebody else's compromised
machine. Hacking back is unlawful in most places and wrong about the target often enough to matter.

**The cost.** Retaliation is limited to wasting time and bandwidth, which a well-built scanner shrugs off
with a timeout.

## Retaliation is capped on our side

**The decision.** `tarpit`, `drip-feed` and `large-payload` have concurrency caps and degrade to an
immediate answer; `gzip-bomb` is built once and bounded at 256 MB; the protocol listeners cap connections
and session lifetime; hardening values are fixed.

**Why.** Every held connection holds one of ours too, and a flood would otherwise turn retaliation into a
self-inflicted denial of service.

**The cost.** Under a large enough flood, the showier responses stop working and everyone gets a plain
answer.

## Redaction by default, on the way out

**The decision.** The store keeps everything. Webhooks, the dashboard and `hackerpot config` redact
credentials by default.

**Why.** A captured password is a real person's password as often as it is a guess, and alert channels and
dashboards are screen-shared, screenshotted and forwarded far more than a store is read. Detection needs the
full request; its viewers usually do not.

**The cost.** An investigator who needs to see what was tried has to turn redaction off or read the store.

## Operator surfaces are separate listeners, private by default

**The decision.** The management API and the dashboard never share the attacker-facing port. Both bind
loopback by default. The API needs a key on everything but `/health` and `/ready`; the dashboard refuses to bind beyond
loopback without authentication, and checks `Host` against DNS rebinding.

**Why.** The honeypot's port is the one attackers are invited to, and these surfaces describe them: which
detector fired on what is a map of what to avoid next.

**The cost.** More ports to run, and a dashboard that will not start until somebody says something explicit
about access.

## Roles narrow controls, and come from the identity provider

**What changed.** The dashboard used to have no role model, on purpose: a role was one listener per
capability over the same handler, each with its own `auth`, because a second copy of the user table,
quietly disagreeing with the first, is worse than none. It now has three roles — `viewer`, `analyst`,
`admin` — read from the identity provider's groups through single sign-on (OpenID Connect) or a
forward-auth proxy, from your `authorize` hook, or set on the one Basic or token account.

**The decision.** `controls` stays the deployment's ceiling and a role only narrows it per person. Roles
are never stored here: they are mapped at sign-in from groups the provider already holds, so there is
still no user table to disagree with anything. Every existing mode means what it meant — an `admin`,
with every granted control — unless a role is set. Enforcement is on the server, per control route;
the page hiding a button is a convenience.

**Why.** A team sharing one password cannot say who replaced the policy, and cannot take the power
from one person without taking it from all of them. One listener per capability scales to two kinds
of people at the cost of two ports, two credentials and two places to revoke; an organisation with an
identity provider already has the groups, and asking it is the one copy of the truth.

**The cost.** More code on the most sensitive path: an OpenID Connect relying party, server-side
sessions and a CSRF token, all of which have to be right. A role is read at sign-in, so somebody removed
from the admins' group stays an admin until their session ends — up to `session_max_ms`, twelve hours by
default. A forward-auth deployment trusts whatever the listed proxies say, so the proxy's own
configuration becomes part of the dashboard's security. And the controls model now has two layers to
explain instead of one.

See [single sign-on](../operations/single-sign-on.md) and [roles](../operations/dashboard.md#roles).

## `trust_proxy` is off by default, and reads the leftmost entry

**The decision.** `X-Forwarded-For` is ignored unless enabled, and when enabled the leftmost entry is used,
if it parses as an address.

**Why.** Defaulting on made every directly exposed deployment spoofable. Reading one entry keeps the rule
simple and requires the proxy to overwrite the header.

**The cost.** Behind a proxy that appends, or several proxies, the operator has to configure the edge to
overwrite. Leaving it off behind a proxy silently collapses every client into one score.

See [the client IP](../integration/client-ip.md).

## No IP intelligence, and no crawler ranges, ship with the package

**The decision.** No geo or ASN database; crawler range lists are URLs fetched on a schedule you start.

**Why.** An address mapping baked into a release is stale by the time it is installed, and a stale range
verifies whoever has since been handed the address.

**The cost.** Geo and ASN need an enricher of your own; published-range verification makes outbound
requests.

## Hearsay does not reach the firewall, and is not republished

**The decision.** Ingested feed entries go to a non-enforcing blocklist by default, the allowlist is checked
first with no way to disable it, and an ingested address is never published on this honeypot's own feed.

**Why.** One peer with `trust_proxy` wrongly on can be made to list a victim's address, and without these
rules a whole fleet would firewall it.

**The cost.** A fleet reacts to a shared offender by short-circuiting requests, not by dropping packets,
until the offender attacks each honeypot first-hand.

See [threat intel](../operations/threat-intel.md).

## The fingerprint correlates; it never flags

**The decision.** The fingerprint registry is written only by requests that already scored, and
`repeat-actor` requires the current address to be in it.

**Why.** A fingerprint is shared by every user of one browser build. Without both rules, two attackers were
enough to flag every later visitor with the same browser, each flag writing another address in.

**The cost.** Rotation is detected one request late per address.

## The config is strict, and describes rather than restates

**The decision.** Unknown keys, wrong types and contradictions are startup errors. List-valued defaults are
owned by the library and appear in the shipped file only as comments. A reload refuses, by name, what it
cannot apply.

**Why.** A typo that silently switches a detector off, a restated default that silently goes stale, and a
reload that silently ignores a port change all look like success and are not.

**The cost.** A config written for a newer version fails on an older one, and the shipped file cannot be
edited by uncommenting a default list and expecting it to merge.

## Stores fail soft, with deadlines

**The decision.** A store read that fails degrades to a score of 0, a write that fails is reported, and the
network stores have command timeouts.

**Why.** `scoreFor` is on the request path, and a promise that never settles never reaches the handler that
would have degraded it. A dead logging backend should cost the log, not the service.

**The cost.** During a store outage nothing accumulates and nothing is recorded, and from outside the
honeypot looks healthy; the service logs every `store-error` so it does not stay invisible, and `/ready`
reports `store: false` so a load balancer can route around the replica.

## Syslog is independent of the management API

**The decision.** `[syslog]` forwards from the hit path directly.

**Why.** Shipping to a SIEM should not also require exposing a REST API over captured attacker data.

**The cost.** Two delivery paths to keep consistent.

## The nginx edge is a different trade, and says so

**The decision.** The generated edge config diverts by extension and User-Agent, without knowing whether the
client is legitimate, and the documentation leads with that.

**Why.** At the edge, "a browser would never ask for this" is the only signal available, and it catches a
great deal cheaply.

**The cost.** A site that serves archives, or a public API with `curl` clients, has real traffic diverted
unless it edits the maps.

See [nginx edge capture](../integration/nginx.md).

## Readiness rides on the metrics listener, not a port of its own

**The decision.** `GET /ready` (and `/health`) are served by the management API and by the `[metrics]`
listener. There is no `[server] health_port`.

**Why.** A deployment without the management API still needs a readiness probe, and the metrics listener
is already the operator listener with nothing captured to leak: a probe that returns check names and pass
or fail fits its threat model exactly. Exporters answering their own probes on the metrics port is the
shape operators already expect, and a separate port would be one more listener to bind, firewall and keep
off the public Service for no information the metrics port does not already give away.

**The cost.** Probing without the management API means enabling `[metrics]`, and its `allowed_clients`
applies to the probes too, so a scrape allowlist has to include the prober. A `path` set to `/health` or
`/ready` keeps serving metrics there, so on that one listener the probe moves out of reach.

## Shadowing is exclusion, not a weight of zero

**The decision.** A shadowed detection adds no score, chooses nothing, triggers no body read, records no hit
and counts as no proof.

**Why.** A weight of zero would still let a shadowed `certain` detection make a block stick.

**The cost.** A shadowed detector sees less than it will when live, since nothing it finds causes a body to be
read.

## Client certificates add to the API key by default

**The decision.** With `[management] client_auth = "require"`, a client needs a certificate that verifies
against `tls_ca` **and** an API key. A certificate replaces the key only when `client_cert_auth_only = true`
is written, and that is accepted only together with `require`. Under `optional`, a certificate that is
presented and does not verify is a failed authentication, not an absent certificate.

**Why.** The two credentials leak through different holes: an API key through a shell history, a pasted
config, a CI log or a dashboard's environment; a client key through the machine it lives on. Requiring both
means one leak alone opens nothing, and an existing deployment that turns client certificates on keeps every
check it had. Making the certificate a replacement by default would have quietly turned "add mTLS" into
"stop checking the key" for anybody who upgraded by adding three lines. The explicit switch exists because
per-client, short-lived certificates make a shared key the weaker credential, and some deployments would
rather not hold one at all.

**The cost.** Two credentials to issue and rotate for the default case, and one more setting to explain.
Certificates reload on SIGHUP (`setSecureContext`, new handshakes only), but changing `client_auth` itself
is a restart: the request policy is a property of the listener, not of the certificate.

## Unmapped management routes need `admin`

**The decision.** A management route found in no entry of the route-to-scope table needs the `admin`
scope, and a scoped key reaching it gets `403`.

**Why.** Routes get added; a handler added without its table entry should be reachable by fewer keys,
not by every key. Failing open here would be invisible until a metrics key turned out to read the
operator log.

**The cost.** A scoped key asking for a path that does not exist gets `403` rather than `404`.

## The operator log is a hash chain, not a signed log

**The decision.** Each operator log entry carries the SHA-256 of the one before it. There is no signing
key.

**Why.** Editing, inserting, deleting or reordering an entry is found by anyone holding the file, with
nothing to provision or rotate, and forwarding every entry to syslog puts a copy of the chain head off
the host.

**The cost.** Somebody with write access can rewrite the whole chain from the point they change, and a
cut-off tail is still a valid chain. Only a copy kept elsewhere, such as the syslog collector's, shows
either.

## SIEM sinks without SIEM dependencies

**The decision.** Splunk HEC and OTLP are written by hand over `node:http`, OTLP in its JSON
encoding; Kafka goes through `kafkajs` as an optional peer dependency, loaded only when `[kafka]`
is configured.

**Why.** Every deployment would otherwise carry an OpenTelemetry SDK, a protobuf runtime and a Kafka
client for the few that use one of them. HEC and OTLP/JSON are small enough to write and test
against a local listener; the Kafka protocol is not, so it is the one place a client is borrowed,
and a missing one is a startup error naming the package.

**The cost.** The OTLP exporter covers logs and metrics in JSON only (no traces, no protobuf, no
gRPC), and a Kafka deployment has one more package to install and keep current.

See [alert sinks](../operations/alert-sinks.md#the-bounds-every-siem-sink-holds).

## One dashboard may read a fleet

**The decision.** A dashboard reports one process unless `[[dashboard.sources]]` (or `--source`) names
several management APIs; then it reads them as one, through a merged source that tags every row with
its sensor, sums counts, takes the highest score and lists each sensor on a Fleet screen.

**Why.** An operator running a dozen sensors otherwise keeps a dozen tabs open, and config drift between
them, the most common way one sensor quietly stops catching what the others catch, is invisible from
any single one. Merging stays in the dashboard, which already holds only read keys, rather than adding
a collector service with its own storage.

**The cost.** A merged answer is only as fresh as its slowest source within `source_timeout_ms`, a
sensor that misses the deadline is left out of that answer, and some figures are approximations: the
merged `uniqueIps` counts an address seen by two sensors twice, and the top offenders are merged from
each sensor's own top ten. The indicator list is where addresses are deduplicated.

## Paging sinks keep groups, not a feed

**The decision.** PagerDuty, Opsgenie, ServiceNow and Jira never receive incidents one by one. They
receive groups keyed by a stable hash (source and detector family by default), opened once, updated at
most `max_updates` times per window, capped at `max_per_hour` with one summary after, and resolved
after `resolve_after` of silence. Only proof opens an alert by default.

**Why.** A honeypot's incident rate is an attacker's choice, and an on-call rotation paged at that
rate mutes the integration. The key is stable across restarts so the service on the other side
deduplicates too, and so a restart here adds to an open ticket instead of filing another.

**The cost.** Groups live in memory: a restart forgets which groups were due to resolve, so an alert
open at shutdown is resolved by hand or by its next quiet spell after new incidents. Tickets are never
closed without `auto_close`, so a Jira or ServiceNow queue keeps quiet attacks open until somebody
reads them.

See [paging and ticketing](../operations/paging.md).

## Tenants are stamped by sensors and filtered at one gate

**The decision.** One installation may serve several customers. A *tenant* is the customer a sensor
belongs to: `[sensor] tenant` stamps it on every incident, beside the sensor id, from the process and
never from a request. A tenant's traffic is caught by sensors that are that tenant's (one process per
tenant, or several), and the provider's analysts and each customer's staff read through one shared
management and dashboard layer. A reader is either *unbound* (every tenant, which is what every
existing key, account and session is) or *bound* to a list of tenants: a `[[management.keys]]` entry
with `tenants`, a dashboard account with `tenants`, or a single sign-on or forward-auth person whose
groups map to tenants. A bound reader sees only incidents stamped with one of its tenants.

What is isolated, for a bound reader: incidents, sessions, actors, statistics and top offenders, the
indicator feeds (`/ioc`, `/ioc.txt`, MISP, TAXII), `/metrics` (per-tenant counters only), the live
WebSocket and SSE feeds and the dashboard's counts, the sensor summary and Fleet screen (only its
tenants' sensors), and data-subject exports and erasures. What is shared, and so refused to a bound
reader: the operator log, the engine's own powers on the dashboard (a dry run, a policy change, the
engine's notices), saved filters, and any management route that does not declare it filters by
tenant. What stays shared underneath, and is the operator's to separate: a process's per-address
scores and blocklist when several tenants share one process or one Redis (`tenant_namespacing`
separates the scores and hit log; the blocklist has its own `key_prefix`), and the stores themselves
unless a tenant gets its own file, prefix or index.

Enforcement is in one place on each side. The management API decides a request's tenant scope in
`admit()`, after the key: a route table entry says `tenants: "filtered"` when its handler reads only
through the request's scoped view, and every other route, including any route registered later
without saying so, refuses a bound key with `403`. Handlers read through a read-only tenant view of the
store, so every list and aggregate is computed from that tenant's records alone and nothing has to
remember to filter. The dashboard reads, for a bound viewer, the source's `forTenants()` copy, and
refuses the viewer when the source has none. A remote management API is narrowed with `?tenant=`, and
one that predates tenants (and would ignore it) is detected and refused rather than read.

**Why.** The threat is one customer's staff reading another customer's incidents, addresses, actors,
indicators, metrics, operator log, triage or honeytokens, through any route, any aggregate or the
live feed. Every way that has gone wrong elsewhere is a filter one route forgot, so the filter is not
a per-route duty: it is the store the route is handed, and the route table fails closed. Tenancy rides
on the sensor stamp because that is already the one field an attacker cannot write, and because the
shape it describes (each customer's own sensors, the provider reading all of them) is how a managed
service is actually run; a deployment without tenants has no stamp and behaves exactly as before.

**The cost.** An incident with no tenant is visible to unbound readers only, so a sensor must be given
its tenant before its data is useful to that tenant's staff. A bound reader's `/metrics` holds only
incident counters counted since the process started, none of the process-wide gauges. Several tenants
in one process share per-address scores and blocks (one tenant's attacker is suspicious at the
other's listeners too, which is useful and is also a side channel on response behaviour, never on
data). An erasure by a bound key is refused when the address also has records outside its tenants,
because stores cannot erase one tenant's share; the provider makes that one. Every read by a bound
reader is filtered after the backend answers, which costs a pass over the records it returned.

See [multi-tenancy](../operations/multi-tenancy.md).

## Several replicas: one leader for the once-only jobs

**The decision.** With `[cluster]` on, replicas sharing `[store.redis]` elect a leader with a single
Redis key (`SET NX PX`, renewed by a compare-and-extend script, fenced by an `INCR` counter), and only
the leader runs the shared-store retention sweeps, the triage sweep and the paging sinks' resolve,
forget and summary sweep. Paging groups move into Redis: opened by `SET NX`, counted with `INCR`, the
hourly cap one counter per clock hour. Without `[cluster]` nothing changes.

**Why.** Every replica running every timer turned one attack into N pages, one quiet alert into N
resolves and one retention period into N racing sweeps with N operator-log entries. A lease on the
connection the service already has costs no dependency and no scheduler, and the jobs it gates are
periodic and idempotent, so a lease that is briefly held by nobody only delays them. A replica stops
believing it leads before its key can expire on the server (from when the last renewal was sent,
minus a margin), so two never run the jobs at once short of badly skewed clock rates; the work that
must not repeat (a resolve, the hourly summary) is additionally claimed with `ZREM` or `SET NX`.
Jobs that each process needs for itself (the policy follow, the suppression refresh, secret refresh)
stay on every replica, and policy proposal expiry stays too because `HSETNX` already makes it exact.

**The cost.** It is not Redlock: one Redis is the arbiter, and a Redis failover that loses the key can
let a second replica lead for up to one lease. The jobs tolerate that. Failover after a crash waits up
to `lease_ms + renew_ms`, during which nothing sweeps or resolves. Shared paging groups cost a few Redis
round-trips per incident, use fixed update and hour windows where the in-memory path slides them, and
fall back to per-replica groups on any Redis error, so an outage can page once per replica. Those
steps are single commands rather than one script, so a replica that dies mid-incident can leave a
counter off by one.

See [high availability](../operations/high-availability.md).

## Triage and planted tokens are kept per tenant

**Decision.** Triage records, suppressions and honeytokens carry an optional `tenant`. A record takes
its incident's `sensor.tenant`; a case opened by a reader bound to one tenant is that tenant's and is
keyed `case@<tenant>:…`; a suppression may name a tenant and then matches only incidents stamped with
it; a token may name the tenant it was planted for. Their management routes are `tenants: "filtered"`,
and every `TriageService` method that reads or writes takes the request's scope, checking the subject
(the incident, looked up through the tenant view) and the stored record. Anything without a tenant is
for unbound readers only, and a bound reader can create neither an unscoped suppression nor an
untenanted token.

**Why.** Refusing these routes to bound readers made the shared installation useless for the work a
customer's own analysts do on their incidents. The check lives in the service rather than in each
route, so the management API and the dashboard cannot disagree, and it reads the stored record as
well as the subject, so a record from before tenants (which has none) cannot be claimed. Case keys
carry the tenant behind an `@`, a character no tenant id may hold, so no case id typed by hand reaches
another tenant's thread. An unscoped suppression silences every customer's alerts, which is an
installation-wide decision, so it stays the provider's.

**The cost.** Old records stay invisible to their tenant until an unbound analyst edits one, which
stamps it. Two tenants probed by one scanner keep two case threads, and the provider's own
`case:ip:…` thread is a third. Honeytoken matching is deliberately not scoped (stolen bait is replayed
wherever the attacker likes), so a token planted for one tenant can fire on another tenant's sensor;
that incident is the second tenant's, as its stamp says. The triage counters on `/metrics` stay
process-wide and are not part of a bound key's exposition.

## The policy stays process-wide

**Decision.** The detection-and-response policy, its version history, diffs, proposals and rollback
stay one per process and are refused to tenant-bound keys and viewers, reads included. No
`[tenants.<id>] policy` override, and no read-only version list for bound readers.

**Why.** One policy decides for every request the process answers, whichever tenant's listener it
arrived on, so its history is a record about every tenant at once. Its rules name the operator's own
address ranges, allowlists and thresholds, which is reconnaissance for anybody probing another
customer of the same provider. A per-tenant policy would need a policy engine per tenant behind every
listener and per-tenant proof-guard reasoning; a read-only list would still show rules written for
other tenants. Refusing is the safe and simple choice, and a customer who needs its own policy runs
its own process, which is already the answer for scores and blocks.

**The cost.** A customer's staff cannot see why their incidents were answered the way they were
beyond what each incident carries (`rule`, `reason`); the provider answers that.

## Late annotations reach every store

**Decision.** `HitStore.annotate` (a reputation verdict arriving after its hit) is implemented by
every built-in store and passed through by every wrapper on the recording path (pseudonymisation,
the suppression wrapper, the honeytoken-aware protocol store). Redis swaps the entry by exact value
among the newest 1000, from the tail, in one script. Elasticsearch runs an `_update_by_query` on the
hit id whose script checks the id before writing, refreshes and retries once when the document is not
yet searchable, and stops after the first 401/403. The file store appends an annotation line its
readers merge, and does so only with `[store.file] annotations = true`.

**Why.** The first incident from an address is the one an analyst opens first, and it was the one
missing its verdict in every store but memory. Updating by exact value (Redis) and checking the id in
the script (Elasticsearch) mean a race or a loose match can make an annotation miss, never land on
another incident. The file stays append-only, which its rotation, encryption, erasure and integrity
story all depend on; merging on read keeps that. The annotation line is off by default because the
file is also a feed that shippers tail, and a line that is not an incident would break parsers that
expect one.

**The cost.** Elasticsearch may do two update-by-queries and a refresh per verdict, bounded by the
reputation service's own lookup rate. A Redis hit pushed past the newest 1000 entries before its
verdict arrives, a file annotation whose hit rolled into an archive, and any annotation on a file
store with annotations off keep the incident as first written.

## Data keys are wrapped by a key service, unwrapped once, and backups carry their own

`[store.file] kms` keeps the line format and `RecordCipher` exactly as they were and changes only
where the 32-byte key comes from. The data key is made by (or wrapped by) AWS KMS, Cloud KMS, Key
Vault or Vault Transit, its wrapped form is kept in a small JSON file beside the data, and at
startup `resolveConfigSecrets` unwraps it and puts it where `fileEncryption` reads a static key. So
the hit log, its archives, the triage file and the honeytoken registry needed no change at all, and
a store moves from a static key to a key service with the same `old_keys` and `store rekey` it
already used for rotations.

**Why unwrap once and cache in memory.** A call per record would put a remote service on the
request path, which this codebase refuses; a call per reload would make a key-service outage take
down a SIGHUP. One call per process, under a deadline, failing the start loudly when the current
key cannot be unwrapped, is the same contract secret references already have.

**Why the wrapped key sits in a file and not in each line's header.** A per-line wrapped key would
multiply key-service calls by the record count, or need a cache that is the same thing as the
file. One file, written atomically, created with a hard link so two replicas starting at once
cannot each make a key, is simpler and is backed up with the data.

**Why backups decrypt into a bundle sealed with its own key.** A bundle that kept lines sealed
under the store key would stop opening after the next `store rekey` drops the retired key, which
is exactly when nobody checks old backups. Each bundle gets a fresh data key, wrapped by the key
service (or sealed with the store key when there is none), so it survives rotation and restores
into an installation with a different key. The cost: a backup is only as protected as its own
wrapped key, and a plain bundle (`--plain`) holds the data in clear, which the command says.

**Why restore is a dry run unless told otherwise, and never deletes.** A restore overwrites the
operator log, triage history and registry, and the moment one is run is usually a bad day. So it
verifies everything first (record seals, per-part SHA-256 and counts, the header against the
manifest, the operator log's chain), writes beside each target, and moves the existing file aside
instead of removing it.

## Residency is a configuration check, and says so

`[residency] region` refuses a configuration whose endpoints are not declared in the region, at
load and again once secret references are resolved. A host is placed by an explicit declaration,
then by what its name says (cloud regional endpoints, Opsgenie and PagerDuty EU hosts, the two
US-only reputation services), then as local when it is a private address; everything else is
"undeclared" and refused.

**Why refuse the undeclared.** The alternative, allowing unknown hosts and refusing only known
out-of-region ones, would pass every SaaS whose name says nothing, which is most of them. Refusing
makes someone check and write the declaration, which is the record an auditor asks for.

**Why not resolve DNS or geolocate.** A DNS answer or a geolocated address says where a front door
is today, not where the data is stored, replicated or backed up, and it changes without a config
change. A check that looked authoritative and was not would be worse than an honest one. The docs
say what it cannot prove, and `exceptions` exists so a deliberate out-of-region endpoint is a
visible, reviewed line rather than a disabled check.

## The management API is versioned by a prefix, described from the route table, and public to describe

**The decision.** Every management route also answers under `/v1`; the prefix comes off once, before the
route table, the tenant gate and every handler see the path, so `/v1/x` and `/x` cannot differ in
scope or tenancy. The unprefixed paths stay, as the unversioned alias, with no deprecation yet. The
OpenAPI 3.1 document is built from one TypeScript description of every operation, with each
operation's scope and tenancy looked up in `DEFAULT_ROUTE_SCOPES` rather than written twice; a test
calls every operation on a real server and validates each answer against its schema with a small
validator for the subset the schemas use. The document is served without a key.

**Why.** A version in the path is the one scheme every HTTP client, gateway and generator handles
without configuration, and stripping it at one point is what keeps the tenancy gate's single-gate
property: a second table of `/v1` routes would be a second place to forget a tenant. Hand-written
schemas checked against real answers are cheaper to keep honest than a schema generator (a runtime
dependency, or a build step over types that do not say which fields are optional on the wire), and a
validator for the keywords actually used is a hundred lines with no dependency. The document is the
same bytes for every installation of a release, carries no version string and nothing from the
config, so making it public tells a caller nothing the published package does not, and lets a code
generator or a gateway read it without being handed a key.

**The cost.** The schemas leave objects open, so they catch a missing or mistyped field but not a new
one, and a field the server renames is caught only if a schema names it. The alias doubles the path
space a log or a WAF rule has to recognise. Paging backwards needed `?until=`, which no store's native
query knows, so an older page reads the filtered set without its limit; the first page is unchanged.

## The operator acts through the management API, never around it

**The decision.** `hackerpot operator` reconciles `HoneypotSensor`, `HoneypotPolicy` and `Honeytoken`
resources. It talks to the Kubernetes API with plain HTTPS and its service account (no client
library), and to sensors only through the typed management client: a policy goes in through
`POST /v1/policy/proposals` and a token through `POST /v1/honeytokens`, so four-eyes approval, scopes
and the operator log apply to it as to a person. It never approves a proposal, and does not
re-propose one that people rejected until the resource changes. A token's material is written to a
Secret before the id is recorded, with the id on the Secret, so an interrupted pass adopts rather than
plants twice; deleting the resource retires the token through a finalizer.

**Why.** An operator that wrote the sensor's policy file or registry directly would be a second path
to the same state with none of the controls on the first: no approval, no attribution, no audit
entry. Going through the API costs a network hop per pass and buys every control the API already
has. A Kubernetes client library would be the largest dependency in the package for a handful of
verbs; list, watch, get, create, replace and merge patch over HTTPS are a few hundred lines, and the
fake API server the tests use is smaller still.

**The cost.** One replica only: there is no leader election, and a second operator would plant a
second token. A kubeconfig must be JSON (or `kubectl proxy`), because parsing YAML would be a
dependency for a development convenience. The operator holds an admin key per sensor it manages. A
Terraform provider is out of scope: it would be Go.

## Identity-provider tokens are verified here, by hand, and map to scopes by table

**The decision.** The management API accepts JWT access tokens from the organisation's identity
provider beside its keys, verified with `node:crypto` against the provider's JWKS, with no JOSE
library. Only asymmetric algorithms are accepted; scopes and tenants come from claim values looked
up in a table in the config, and a value not in the table grants nothing. The subject is recorded
as `jwt:<subject>`.

**Why.** A key is a long-lived shared secret; a token is short-lived, names a person, and dies with
the identity. The part of JOSE a resource server needs (one signed token, one key set) is small
enough to read in a sitting, and the dashboard already does it the same way. A mapping table rather
than trusting scope names from the token means a provider adding a scope, or a group renamed to
look like one, cannot widen access here. The `jwt:` prefix keeps a subject from colliding with a
key of the same name in the operator log and in four-eyes approval.

**The cost.** No `HS*` (a provider that only signs with a shared secret cannot be used), no token
introspection or revocation lists: a token stays valid until its `exp`, which is why lifetimes past
`max_lifetime_seconds` are refused. An identity provider that cannot be reached and has never been
reached means tokens are answered `503`; keys still work.

## Request budgets share the `throttled` reason

**The decision.** A spent per-identity or per-tenant request budget answers `429` and is counted as
`hackerpot_management_refused_total{reason="throttled"}`, the reason the failed-authentication
backoff already used, rather than a new reason.

**Why.** Both are "refused for going too fast", both answer `429` with `Retry-After`, and dashboards
and alert rules already read the one reason. A new label value would leave the existing
refusal alerts blind to budgets.

**The cost.** `HackerpotManagementKeyBruteForce` now also fires when a working credential spends its
budget; its runbook says to tell the two apart in the operator log (`auth.refused` with a peer
against `auth.throttled` with an identity).

## The operator log is anchored by an outside time-stamping authority, not signed here

**The decision.** The chain head is periodically time-stamped by an RFC 3161 authority and the token
kept beside the log, rather than the log being signed with a key on this host. Tokens are parsed
with a small DER reader of our own and checked with `node:crypto`.

**Why.** A signing key on the host is held by exactly the person the log has to survive. A
time-stamp is a signature by somebody else, over 32 bytes that reveal nothing, and it turns "the
chain is consistent" into "the chain held this hash at this time", which shows a rewrite and a
cut-off tail. RFC 3161 is what auditors, public authorities and commercial providers already
speak. A general ASN.1 library would be the largest dependency in the project for one structure.

**The cost.** Entries after the newest anchor are protected only by the chain and the copies
shipped elsewhere; a shorter interval narrows the window and costs a request each time. The reader
accepts only the shape of a time-stamp token (one signer, signed attributes, RSA or ECDSA), so an
authority using RSA-PSS or Ed25519 signatures is refused. Tokens are checked against certificate
validity at their own time; checking revocation is left to whoever keeps the CA bundle.

See [anchoring](../operations/operator-log.md#anchoring-with-a-time-stamping-authority).

## Cases live in the triage store, and a breach is written before it is told

**The decision.** Explicit cases are kept by the triage store (four optional methods on
`TriageStore`, one more hash or line type per backend), not by a store of their own. A case is
written whole on every change, like a triage record, and carries a bounded timeline the service
writes. Reads and writes reuse `incidents:read` and `triage:write` rather than adding scopes. A
response-time breach is recorded on the case first and escalated second, once, with an hourly cap
across all cases; assignment rules run from a bounded queue fed after the hit is stored, never on
the request path. Breach detection runs in every process that has cases, with an `isLeader()` hook
for the leader election that will decide which one.

**Why.** A case is the analysts' notes about several incidents, so it belongs beside their notes
about one: same backend, same encryption, same erasure path, same operator-log discipline, and no
second Redis key family to provision. A new scope pair would have made every existing analyst key
unable to file the incidents it may already close. Recording before telling makes escalation
at-most-once across restarts and replicas reading the same store: a page that never went out is
visible on the case and the dashboard, a page sent twice teaches on-call to ignore the integration.

**The cost.** Last write wins on a case, as on a record: two analysts merging into one case in the
same instant can lose one merge (both are in the operator log). Moving an incident between cases
reads every case once, which is fine at the caps (`max_cases`) and would not be at a million.
Without a leader election, two replicas checking in the same instant can both escalate one breach.
A crash between recording and escalating loses that escalation. Cases carry a `tenant` but are not
yet filtered by it, so tenant-bound readers are refused rather than shown their own.

See [case management](../operations/cases.md).

## SAML and SCIM without libraries, on the dashboard

**The decision.** SAML 2.0 sign-in is verified by code in this repository: a strict XML reader with no
DTDs and no entities but XML's five, Exclusive XML Canonicalization, and an enveloped-signature check
that accepts one profile (one Reference to the signed element's `ID`, the enveloped-signature and
Exclusive C14N transforms, a SHA-256 digest, RSA-SHA256 or ECDSA-SHA256) against configured
certificates. The response must hold exactly one Assertion, a direct child of the Response, no two
elements may share an `ID`, and the identity is read from the same parsed element whose signature
verified. Encrypted assertions are refused, AuthnRequests are unsigned, and sign-out is local. SCIM 2.0
provisioning is served by the dashboard, not the management API, with its own bearer token; with it
on, every single sign-on sign-in and every session request consults the directory, and a
deactivation ends the person's sessions at once.

**Why.** SAML's history is a history of signature wrapping and XXE in the libraries that implement it:
the verifier checks one element and the application reads another, or the parser fetches an entity.
Both failure modes come from generality — XPath references, several signatures, DTD support — that a
service provider does not need. A narrow verifier whose only accepted shape is the one identity
providers actually send leaves nothing to switch off, and keeps the runtime dependencies at four, as
for OpenID Connect. SCIM lives on the dashboard because what it governs (sign-in and sessions) lives
there; a separate `hackerpot dashboard` process holds its own sessions, and the management API's keys
govern the engine, not people.

**The cost.** A narrow verifier refuses some valid SAML: SHA-1 (deliberately), inclusive C14N, XPath
transforms, encrypted assertions, signed requests some identity providers require, and Single Logout.
Each refusal names the setting to change at the identity provider. The canonicalizer is this
project's own and is tested against hand-written canonical forms and the shapes authentik, Keycloak,
Entra ID and Okta produce, not against every XML document. Metadata is trusted for arriving over
https, not by its own signature; pin `idp_certificates` where that matters. With SCIM on, a directory
that has not loaded admits nobody, and the in-memory store forgets everybody on restart until the
identity provider pushes again. The Redis store shares changes between dashboards within a second, but
`userName` uniqueness is checked per process, not atomically across them.

See [single sign-on](../operations/single-sign-on.md#saml-20) and [SCIM provisioning](../operations/scim.md).

## Block push wants proof, and a hand nomination wants a second person

**Decision.** [Block push](../responses/block-push.md) sends an address to the edge only when a
detection was proof (`require_proof = true` by default), outside built-in and configured
never-block ranges, with a time to live and a size ceiling on every list. An address nominated by
hand always waits for somebody else's approval, whatever `require_approval` says. Only one process
pushes, and its entries are kept in a state file.

**Why.** A block at the edge refuses the whole site, not one honeypot path, so the cost of a wrong
entry is far higher than for the in-process `block`. Scores add up guesses, and proof is the one
signal no legitimate client produces. A hand nomination skips the proof and score tests because it
is a human judgement, so a second person checks it. A list the honeypot fills has to be one the
honeypot empties: every entry expires, the oldest sighting goes first past the ceiling, and the
state file lets a restart remove what an earlier run added. Coordinating several pushing replicas
would need a shared lock and a shared ledger for a feature that does one small job, so it is one
process.

**The cost.** An attacker who never trips a proof detector is never pushed unless an operator
lowers the bar for one connector. The state is per process. Entries pushed by a process without
`state_path` stay at the vendor after a restart until removed there. Removal is by value, so an
entry the operator added to the same list by hand is removed too when the honeypot expires the
same address.

## Rule packs are declarative, signed, and limited to safe regexes

**Decision.** A rule pack holds data only: conditions on the request's fields and tests. Its
manifest hashes every file, and the signature (Ed25519 or ECDSA, ECDSA only in FIPS mode) covers
the manifest. A pack's regexes are restricted to a subset that cannot backtrack exponentially
(no backreferences, no lookaround, no nested or alternated unbounded quantifiers, at most two
unbounded quantifiers) and read a bounded prefix of each value. Packs load at startup and an
unsigned pack is refused unless `allow_unsigned` is set.

**Why.** A pack may come from a vendor or another team and runs on every request. Data cannot run
code in the process, and a signature is how the operator knows the pack is the one that was
reviewed and tested. The regex limits replace a regex engine with a guaranteed bound (Node has
none built in) with a syntactic check that refuses the shapes that cause catastrophic
backtracking. That covers the patterns the built-in detectors use. FIPS mode accepts only ECDSA
because EdDSA is not an approved signature algorithm in every validated module.

**The cost.** A detector that needs state, decoding or a lookahead is still written in TypeScript.
Some correct regexes are refused and have to be rewritten with bounded repeats. A pack's rules
cannot be shadowed by name. Replacing a pack's contents at the same path needs a restart or a new
path, because a reload rebuilds detectors only when the configuration changed.

## Related

- [The proof guard](../concepts/the-guard.md) · [Threat model](../concepts/threat-model.md)
- [Configuration](../reference/configuration.md) — where these show up as settings
