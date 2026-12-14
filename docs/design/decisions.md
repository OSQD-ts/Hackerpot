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

## Request budgets have their own refusal reason

**The decision.** A spent per-identity or per-tenant request budget answers `429` and is counted as
`hackerpot_management_refused_total{reason="rate_limited"}`, not under `throttled`, the reason the
failed-authentication backoff uses.

**Why.** Both are "refused for going too fast", but they mean different things: `throttled` is a
peer guessing keys, `rate_limited` is a working credential used too fast. Sharing a reason made
`HackerpotManagementKeyBruteForce`, a critical page, fire for a job in a loop.

**The cost.** Dashboards that read `throttled` for budgets need the new value. The operator log
action stays `auth.throttled` for a spent budget, naming the identity rather than a peer.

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

## Ticket sync resolves conflicts by last writer wins

**The decision.** When a case and its Jira issue or ServiceNow incident both changed one field, the
change with the later time wins: the ticket's own update time against the time of the newest change
made here to that field. The loser on the ticket side is recorded as a `conflict` line and an
operator-log entry, and our value is pushed back. Each system has its own `[cases.sync.<system>]`
connection rather than reusing the paging sink's, and the inbound webhooks are public at the
management API's key layer, verified by each system's own shared-secret scheme instead.

**Why.** Neither side can be the master: analysts close tickets in Jira and acknowledge cases on the
dashboard in the same hour, and a rule such as "the ticket always wins" turns a stale webhook into a
reopened case. Last writer wins is the rule both sides' users already expect from either tool alone,
it needs no vector clock or shared state, and every decision it makes is visible on the timeline and
in the log where somebody can undo it. Webhooks cannot carry a management key (Jira's system webhooks
send no custom header), so asking for one would have made polling the only way in; a secret checked
in constant time, a timestamp window and a nonce cache give the same assurance for one route.

**The cost.** The rule trusts two clocks: a ticketing system whose clock runs a minute fast wins
every race shorter than a minute. Only status and assignee are compared; a field changed on both
sides by people who meant different things loses one of them, recorded but not merged. Without
`[cluster]` the nonce cache is per process, so a replay sent to another replica inside the window is
caught only by the window and by being a no-op the second time; with it the nonces are shared (see
[below](#shared-webhook-nonces-fail-closed)). Comments are copied, not reconciled: an edit or deletion
on either side does not follow. The user table is the only way an assignee travels; somebody missing
from it is left alone on both sides.

See [ticket sync](../operations/cases.md#ticket-sync).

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

## A held change keeps the approved values across a restart

**Decision.** With [change control](../operations/change-control.md) on, a reload or a start whose
file changes a protected area runs that area's last approved values, which are kept in a state
file, and holds the file's values as a pending change until a second person approves. A restart
does not apply what nobody approved: it starts with the approved values and logs a warning that
says so. A state file that cannot be read refuses the start; a missing one adopts the file as
approved and records it (`change.baseline`). `[change_control]` itself is always protected, and a
file that switches it off while the state file says it was on is held like any other change.

**Why.** The alternatives were to apply the file at a restart (so any held change applies the
moment somebody restarts the process, and the hold is decoration) or to refuse to start while a
change is pending (so an unrelated crash, a node drain or an upgrade takes the sensor down until a
second person is found). Running the approved values keeps the sensor up and keeps the control
meaningful. The hold works on the parsed TOML before the schema reads it, so no part of the
service needs to know about it, and a restart and a reload take exactly the same path. Proposals
come from a file, which does not say who edited it: an unclaimed change needs one approval more
than `approvers_min`, because nobody can show the approver is not its author; claiming it with a
note puts a name to it, and that name cannot approve.

**The cost.** The node runs something other than its file says, and somebody reading the file is
misled until the change is decided; the warning, `config diff --live`, the startup line and the
`HackerpotChangePendingTooLong` alert exist to say so. The state file holds the protected tables as
the file writes them, credentials included where the file has them in clear, so it is as sensitive
as the config file. Somebody with write access to the host can still move the state file aside and
restart (the break-glass path): change control separates people who can edit the file and send
SIGHUP from people who approve, not root from everybody else, and that path leaves a
`change.baseline` entry in the operator log. Environment variables still override protected keys,
and a secret behind an unchanged reference rotates without approval: what is approved is the file.

## Elevation is a grant by name, and a grant never approves

**Decision.** [Time-limited access](../operations/change-control.md#time-limited-access) grants a
scope to an identity name (a key's name, or `jwt:<subject>`) for at most `max_duration`, approved by
somebody else who holds `admin` through their own key. The admit step checks a grant only after the
identity's own scopes fail, and records every request a grant lets through as `access.use`.
Approving a grant or a change is refused to a request admitted through a grant.

**Why.** Granting by name needs no new credential and works the same for keys and bearer tokens.
Recording each use, rather than only the approval, is what answers "who did this, with what right"
for a given call. Refusing approval through a grant stops elevation chaining: two people with
narrow keys cannot each grant the other admin and then act as the second pair of eyes for each
other's changes.

**The cost.** Grants live in one process's state file: replicas behind a load balancer each need
the grant, or the identity must reach the replica that holds it. A busy elevated client writes one
operator-log entry per request. An identity bound to tenants cannot ask for elevation at all,
because every route here is process-wide.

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

## The Postgres store queues writes, caches scores, and drops partitions

**Decision.** `PostgresStore` never makes a request wait on the database. Writes go through the
bounded batch queue the SIEM sinks use; `scoreFor` answers from an in-process cache of per-address
totals that is refreshed in the background. The table is range-partitioned by day or month, and
retention drops whole partitions rather than deleting rows, except for a tenant sharing the table,
whose old rows are deleted. Migrations are versioned, `IF NOT EXISTS`, and run in one transaction
under an advisory lock. `pg` is an optional peer dependency.

**Why.** Every other remote store awaits its backend in `scoreFor`, with a deadline. A deadline
bounds the damage but still spends it on every flagged request while the database is slow, and a
pool of ten connections behind a scan the attacker paces is easy to exhaust. A cached score that
lags by `score_refresh` is the smaller loss for a store whose job is the long-term record, and
Redis beside it gives exact shared scores to the deployments that need them. Dropping a partition
is instant and leaves nothing for vacuum; deleting a month of rows from a busy table is neither.
The lock and `IF NOT EXISTS` make a rolling deploy of several replicas, or `hackerpot store migrate`
beside them, safe without a migration tool. Bundling `pg` would make every deployment carry a driver
for the few that use it, as with `kafkajs`.

**The cost.** A replica's first request from an address scores without history recorded on another
replica, until the background lookup lands. A hit is readable up to `flush_ms` after it was
recorded, and dropped (counted, alerted) when the queue is full. Retention is granular to one
partition, so a row can outlive `retention` by up to a day or a month. The partition size cannot be
changed once the table exists. Values Postgres cannot store (NUL, unpaired surrogates) are replaced
by U+FFFD, so such a hit is kept but not byte-for-byte.
## The ClickHouse store buffers its writes and aggregates in the server

**Decision.** `ClickHouseStore.record()` appends to a bounded in-process buffer and returns; batches
go out as one `INSERT … FORMAT JSONEachRow` per `batch_size` rows or `flush_interval_ms`, retried
under one deduplication token, and dropped and counted when the buffer is full or every attempt
failed. `/stats` is computed by the server over the whole table through an optional
`HitStore.summarize()`, not over `list()`'s window. Retention is the tables' TTL, and late
reputation verdicts are rows in an annotations table merged on read.

**Why.** At the volumes this store is for, waiting on an insert per hit would put a database round
trip on the request path, and ClickHouse makes a part per insert: thousands of single-row inserts a
second end in "too many parts" refusals. The bounded buffer is the same trade the SIEM sinks make.
A `/stats` over the newest 1,000 rows of a billion-row table describes almost nothing, and the
server answers the real question in milliseconds. A TTL drops whole parts as the engine merges, for
free; a sweep would be a mutation rewriting parts. An update per verdict would be a mutation too;
an append is what the engine is built for.

**The cost.** A crash loses up to `max_buffered` hits, and a full buffer loses new ones (counted,
and alerted on). `/stats` means "everything stored" on this backend and "the retained window" on
the others, and its distinct-address count is approximate past 65,536. A TTL is table-wide, so a
tenant with its own retention needs its own table. Erasure is asynchronous on disk whichever delete
is used, and only the masking of rows is immediate.
## Playbooks are unsigned data with a fixed set of steps, run by the leader

**Decision.** A [response playbook](../responses/playbooks.md) is a TOML file of steps drawn from a
fixed set (enrich, case, block, page, annotate, wait, condition, webhook), each calling a part of the
service that already exists, with its own limits. There is no shell, script or expression step. A
block step *nominates* through block push, so the address still waits for block push's own four-eyes
approval; a page step uses the paging sink's one-off `escalate`. Playbook files are not signed. A
webhook step may only POST to a host in `[playbooks] webhook_hosts`, and never follows a redirect.
Every step a file names is checked against the configuration at startup. Runs are deduplicated
per playbook and key, capped per minute across every playbook, and saved after every change.
With `[cluster]`, runs and a trigger queue live in Redis and only the lease holder starts and
advances them. A step cut short by a restart marks its run `interrupted` unless
`resume_in_flight` is set. The routes are process-wide: reads need `incidents:read`, decisions
`blocks:write`, and a tenant-bound key is refused.

**Why.** A playbook decides what the service does without a person present, so the set of things
it can do is kept to what an operator could already do by hand through the API, under the same
approval rules. Data with no expression language cannot run code in the process. Signing (as rule
packs are) was left out because a playbook runs no code and sits beside `hackerpot.toml`. Someone
who can edit it can also edit the config, and the cross-check at startup refuses a playbook that
asks for something the config does not allow. Retrying a step cut short is unsafe for steps that are
not idempotent (a webhook, a comment), so the default is to say it was interrupted and let a person
look. A shared queue lets an incident seen by any replica, and a decision taken on any replica, reach
the one replica that runs playbooks, without a second lock. Runs mix tenants' incidents and act on
the shared edge and the shared on-call, so filtering them per tenant would hide exactly the
cross-tenant effects an operator needs to see. Deciding a step acts outside the process, so it needs
the scope that already means that.

**The cost.** A playbook cannot compute anything a condition cannot compare, and there is no
loop or branch beyond `only_if` and `else`. Anyone who can write a playbook file can send redacted
incident summaries to an allowed webhook host. When leadership changes hands mid-step, the new
leader marks that step's run `interrupted` (or runs the step again, with `resume_in_flight`), while
the old leader may still finish it. The Redis state is one key rewritten on every change, which suits
hundreds of runs, not millions. A tenant's analysts cannot see or decide the runs their incidents
started without an unbound key.
## The evidence bundle is signed like a rule pack, and statuses are computed, not claimed

**Decision.** `hackerpot report evidence` writes a gzipped tar of JSON files with a `manifest.json`
of SHA-256 hashes and a `manifest.sig` over it, the rule packs' layout and signature format, signed
with an operator key (Ed25519, ECDSA in FIPS mode) or an HMAC key. Every control status is the
result of a check run over the config and the records at build time; a check with nothing to look
at says `not-applicable`. The bundle's own time is the end of the period, so the same inputs give
the same bytes. Secrets are kept out twice: sections list keys by name and a fingerprint of their
digest, and every file is scrubbed of every value the config redaction would hide before it is
hashed.

**Why.** An auditor keeps evidence and has to be able to show later that it was not edited, by
anybody, the operator included; a signature with a key whose public half the auditor holds does
that, and one manifest format means one verifier to trust. A status asserted in code ("encryption:
pass") is a claim an auditor cannot use; a status derived from `[store.file] encrypt` is evidence,
and it changes the day the config does. Determinism lets the operator and the auditor compare two
bundles by hash, and lets an auditor rebuild one from a restored backup. The scrub is a second net
for what the sections should never have contained: an operator-log detail can quote anything.

**The cost.** An HMAC-signed bundle proves nothing to somebody who does not hold the key, and anybody
who does could have made it; the documentation says to prefer a key pair. An ECDSA signature is
randomised, so with ECDSA only `manifest.sig` differs between two runs. Scrubbing by value can
over-redact (a secret that equals an ordinary word is removed wherever the word appears), and a
scrubbed operator-log entry no longer recomputes, which verification reports rather than hides.
The retention proof sees only what can be read from where the bundle is built: the file store
offline, the network stores with `--probe-stores` or from the running service.

See [the evidence bundle](../operations/compliance.md#the-evidence-bundle).
## Deception kits reuse the rule pack format, live in a store, and fail safe per kit

**Decision.** A [deception kit](../detection/deception-kits.md) is read, hashed, signed and verified by
the rule packs' own code and under their size limits; only its contents (`kit.toml` and text under
`content/`) are new. Installed kits are kept by version in a store on disk (`[kits] dir`, with
`kits.json` naming the active version of each), not listed in the config file. A version is never
rewritten. Activation, rollback and deactivation change the store; the service reads it at startup,
on every `SIGHUP` and after an API change. A kit that fails to load is refused whole and the version
of it already running stays. Several kits are active at once, ordered by `priority` then name, and
the first in that order wins wherever two set the same thing; kit routes come before the file's
decoys and kit banners replace the configured ones. Kits have their own `[kits] signers`. Bodies are
static text with eight placeholders filled in once, at activation.

**Why.** Two signing formats would be two things to review and two to get wrong; a kit author who
already signs rule packs signs kits the same way. Keeping the active set out of the config file is
what lets a rollout and a rollback be one command each, with a history to walk back, without editing
and reviewing a file for a version bump, and it is what makes "1.0.0" mean the same bytes on every
sensor. Failing per kit, keeping the running version, follows the rule that a reload never makes the
honeypot worse: a broken kit must not take the working ones, or the built-in decoys, down with it.
Bait is not detection logic, so the people who may sign it can differ from those who sign rules,
hence separate signers. A template language would be code in the request path; a fixed set of
placeholders filled once cannot read the request or run anything.

**The cost.** A kit cannot vary its answer by request: no echoing the path, no per-visitor tokens
(the [honeytoken registry](../detection/honeytoken-registry.md) does those). The store is per host: a fleet
installs and activates on each sensor, and per-tenant or per-sensor assignment is not modelled.
Kit honeytokens planted in the registry are never retired by a rollback, so bait handed out by an
old version stays watched until retired by hand. The SSH identification string a kit sets applies
only from the next start. `hackerpot kits` changes are written to the operator log only when the
service reads them (the command line does not append to a chain the service is writing), so the
entry's actor is `signal`, with the installing user kept in `kits.json`.
## The soak proves "no hit lost" with canaries, and provenance is rehearsed on a fork

**Decision.** `npm run soak` judges lost hits by sending canaries, each a decoy probe from an
address used once, and looking for each by address in the Redis hit log and in what the harness's
own Splunk endpoint received, rather than by comparing counters. Release signing and provenance are
rehearsed by a separate, dispatch-only workflow that pushes a throwaway image to the fork owner's
GHCR, not by a `dry_run` input on `publish.yml`.

**Why.** A count cannot show a loss: the log is trimmed at `max_hits`, a refused request records
nothing by design, and a killed replica forgets its counters. A canary is either there or not, and
the store write is awaited before the response, so an answered canary missing from Redis is a real
loss unless a counted store error explains it. For the release, the jobs that sign push to the real
image and package names, so a dry-run switch inside them is one wrong condition away from a
release; a workflow that can only push elsewhere, and refuses the upstream repository, cannot make
that mistake.

**The cost.** The canary check reads the retained log every interval, which costs Redis a read of up
to `max_hits` entries; a canary older than the retained log is unverifiable, not proven. The sink
check can only bound the loss once the notification hub's per-window ceiling is reached, which at
soak rates is within seconds. The fork rehearsal leaves a throwaway package and public Rekor
entries, and still does not exercise npm's acceptance of a provenance statement, which only a real
publish does.
## The archive tier signs a chain of manifests, and speaks each vendor without an SDK

**Decision.** Each rolled segment of the file store becomes one object (gzip, then AES-256-GCM
under a data key of its own when the store encrypts) and one manifest that names the object's
SHA-256 and the previous manifest's SHA-256, signed with `[archive] signing_key` (Ed25519 or ECDSA).
The key is required: there is no unsigned mode. S3 is spoken with the SigV4 signer the secrets
providers already use, Cloud Storage with a bearer token from the `[secrets.gcp]` provider, and
Azure with SharedKey or a SAS token, all over `node:http(s)` rather than `fetch`. Expiry deletes
objects and never manifests. Write-once retention is the vendor's own (Object Lock, object
retention, immutability policies), off by default.

**Why.** A bucket is written by credentials that also tend to be able to delete and overwrite, so
the bucket's contents alone prove nothing. A chain signed by a key the bucket's credentials do not
hold shows that what `archive verify` reads is what this tier wrote, in order, with nothing taken
out; keeping the manifests after an object expires keeps that proof whole. An SDK per vendor would
add three large dependency trees for five calls each. `node:http(s)` takes a CA bundle directly,
which a self-hosted MinIO behind an internal CA needs, where `fetch` would need undici.

**The cost.** The signing key is one more secret to keep and rotate (retired public halves go in
`verify_keys`). Only the file store is archived. One writer per sensor id: two replicas archiving
the same sensor would fork the chain. The vendor signatures are tested against local fakes written
from the vendors' documentation, not against the services.

## Legal holds are a file, checked in every deleting path, and matched conservatively

**Decision.** Holds live in one JSON file that the service, its replicas and the CLI read and
write atomically; they are never deleted, only lifted. A `HoldCheck` (`isHeld`, `active`,
`holdsNaming`) is handed to each store: memory retention keeps held hits, the file store keeps any
segment holding a held record, Redis moves held expired entries to a separate list inside its sweep
script and releases them later, Elasticsearch adds a `must_not` per hold to its sweep and erasure,
and the archive tier skips any object whose time span and keyed address index may overlap a hold.
An erasure reaching held records is refused (409) before any store is touched.

**Why.** A hold that one path forgets is not a hold, so the check sits in each store's own
deleting code rather than in one caller. A file needs no new backend and survives the same
backups as the rest of the state; a hold changes rarely, so a 30-second re-read is enough. Matching
archived objects by their manifests only, never by downloading them, keeps expiry cheap, and
erring toward "held" is the safe side: keeping an object too long is recoverable, deleting a held
one is not. Refusing the whole erasure instead of erasing the unheld part keeps the answer to the
requester simple and leaves the decision to whoever set the hold.

**The cost.** The memory and Redis stores' count cap (`max_hits`) still trims held hits; holds
govern deletion by age and erasure, not capacity. Elasticsearch ILM deletes whole
indices and cannot honour a hold. A case hold takes the case's members when it is set. Rekey cannot
tell held Redis and Elasticsearch records apart under a time, case or query hold, so it skips those
stores entirely while one is active. A hold set by the CLI reaches the operator log only when the
running service next reads the file.

## Under legal holds, ClickHouse retention is a sweep and Postgres keeps held partitions

**Decision.** With `[holds]` enabled the ClickHouse store removes its table TTL and runs a
retention sweep instead: every five minutes it reads up to 10,000 ids of rows past the age that no
active hold covers, and deletes them and their annotations in the configured `erase_mode`. The
Postgres store still drops an expired partition, unless a row in it is held: then it deletes the
partition's other rows (10,000 a pass) and drops the partition once nothing in it is held. Both
translate every hold selector into a parameterised `NOT (…)` condition on their own columns, and a
hold they cannot translate (a range that does not parse, or for ClickHouse more members than one
request carries) stops deletion until it is lifted.

**Why.** A TTL drops parts as they merge and cannot be told about a hold, and a partition drop
cannot keep one row; the only way to honour a hold there is to delete row by row. Turning the
TTL off as soon as holds are enabled, not when the first hold is set, means a hold never waits for
a startup to take effect. Postgres keeps the cheap drop for every partition with nothing held in
it, so the cost falls only on the partitions a hold touches. A row whose stored timestamp did not
parse counts as inside every hold's range, as `isHeld` treats it.

**The cost.** ClickHouse retention under holds is mutations or lightweight deletes every pass,
heavier than a TTL, and rows outlive the age by up to one interval plus the merge that removes
them. A hold set between the sweep's read of ids and its delete keeps its rows, but their
annotations may already be gone. Postgres retention on a partition with a held row is row
deletion, with the bloat that brings until the partition is dropped.

## A restore drill starts the real service, apart from the real one

**Decision.** `hackerpot backup drill` restores the newest bundle into a scratch directory and
starts `hackerpot serve` on it as a child process, with a configuration derived from the
production file through an allowlist of sections: loopback listeners on free ports, the file
store only, no webhooks, sinks, paging, cluster or outbound feeds, a one-off management key, and
the environment variables that point at shared systems removed. It passes only when the service
answers `/ready` and `/stats` agrees with the bundle, inside the RTO, from a bundle no older than
the RPO. The service schedules it on the leader only; the CLI writes to the operator log only with
`--record`.

**Why.** A restore that verifies hashes proves the bundle is intact, not that the service comes up
on it. Starting the real binary is the only check that covers config drift, a missing key or a
format the current release cannot read. An allowlist rather than a denylist means a section added
later is left out of the drill until someone decides it is safe, instead of reaching a real
receiver from a test restore. The CLI does not write to the operator log by default because a
second writer beside a running service breaks the hash chain.

**The cost.** Redis-backed parts (shared triage, honeytokens, policy history) are not restored
into the drill, so those backends are not proven. The drill runs on the same host as the service
and takes its CPU and disk for the length of a start. A section the allowlist does not know is
silently absent from the drill.

## Service-level targets live in the monitoring generator

**Decision.** The SLOs (objective, window, the SLI as an error ratio) are one table in
`scripts/monitoring.mjs`, which generates the recording rules, the multi-window burn-rate alerts
(1 h and 5 min at 14.4 times the budget rate, 6 h and 30 min at 6 times), the Grafana section and
the Helm copies. [Service levels](../operations/slo.md) documents them and a test keeps the two in
step. Latency SLIs come from closed-label histograms; paging availability is read from the paging
sinks' own counters, and only webhooks get a new deliveries counter.

**Why.** A target is an operator's decision, and the rules, alerts and dashboard must agree on it;
generating all three from one table makes a mismatch impossible rather than reviewed for. Reusing
the paging counters avoids two counts of one event that could disagree. Histograms rather than
summaries because they aggregate across replicas.

**The cost.** Changing a target means editing the generator and regenerating, not a config key;
the targets are not per deployment. The latency SLIs are bucket-bounded: a threshold between two
buckets is read at the next bucket up.

## Upgrades are tested against the previous release's own build

**Decision.** `scripts/upgrade-it.sh` unpacks the newest tag before HEAD from git, installs its
own locked dependencies and runs it and this tree over one data directory: previous writes,
current reads under the unchanged config, current writes with every section, previous reads
again. Sections the previous release refuses are found by asking it (`hackerpot config`), not
listed by hand. The triage and policy history files gained format markers that this release reads
but does not write yet.

**Why.** Every release refuses unknown config keys, so whether a rollback needs a config edit is
a fact about the old binary, and asking it keeps the test right as sections are added. Reading a
marker one release before writing it is what makes the release that writes it roll back cleanly;
writing it now would make 0.4.1-era readers count it as a damaged line.

**The cost.** The CI job downloads the previous release's dependencies on every run. Only one
step back is tested, and only the file store and Redis; Elasticsearch, a KMS and the Redis-backed
triage, honeytoken and policy backends are not in the scenario.

## Shared webhook nonces fail closed

**Decision.** With `[cluster]` on, case ↔ ticket sync records inbound delivery nonces in the
store's Redis with `SET … NX PX <2 × window>`, instead of in each replica's memory. If Redis cannot
be reached (or does not answer within 2 s), the delivery is refused with `503` and `Retry-After`,
counted as `unavailable`; the local cache is not used as a fallback while `[cluster]` is on.
Without `[cluster]` the per-process cache stays as it was.

**Why.** A per-process cache behind N replicas takes a replay once per replica. Shared paging
groups fail open on a Redis outage because there the failure is a second page, and a missing page
is worse; here the failure is a replayed ticket change applied to a case, an integrity problem,
and refusing costs little: both senders retry failed deliveries, and polling reads the change
anyway. Falling back to the local cache would also turn the sender's retry into a false replay on
the replica that saw it first, so a refused delivery records nothing anywhere.

**The cost.** A Redis outage stops inbound webhooks for its length (polling, if configured, keeps
reading changes on the leader). Each delivery costs one Redis round trip.

## Related

- [The proof guard](../concepts/the-guard.md) · [Threat model](../concepts/threat-model.md)
- [Configuration](../reference/configuration.md) — where these show up as settings
