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

## Related

- [The proof guard](../concepts/the-guard.md) · [Threat model](../concepts/threat-model.md)
- [Configuration](../reference/configuration.md) — where these show up as settings
