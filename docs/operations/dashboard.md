# The dashboard

The operator view: what it shows, what it refuses to do, and every option it takes.

← [Documentation](../index.md) · [Operations](index.md)

---

The [management API](management-api.md) answers programs. The dashboard is for a person: every incident
as it lands, why each detector fired, what the honeypot answered, and what one address or one actor did
across its whole visit.

```ts
import { HoneypotServer, startDashboard } from "@osqd/hackerpot";

const server = new HoneypotServer({ /* … */ });
await server.listen(4004);

const dashboard = await startDashboard(server.engine);
console.log(dashboard.url); // http://127.0.0.1:9501/
```

That is the whole integration. It listens on a port of its own, on loopback, reads the engine's store,
subscribes to the engine for new incidents, and returns a handle with `url`, `port`, `host`, `clients`
and `close()`. `startDashboard` accepts an engine, anything with an `engine` property (so a
`HoneypotServer` works as it is), or a [source](#where-it-reads-from).

Everything on the page is text an attacker wrote: paths, User-Agents, request bodies, shell commands
typed into the Telnet honeypot. The page never assembles HTML from data, runs under a nonce CSP with
`default-src 'none'`, and sends no CORS headers. The rest of this page is what that design means in
practice.

---

## What it shows

Eight screens, in a tab strip. A section switched off on the server ([`sections`](#sections-withheld-on-the-server))
has no tab at all, and [Policy](#policy) appears only where a policy control was granted.

### Overview

The incident count and the facts under it: unique addresses, actors, active blocks and tracked
addresses (read from the metrics, so they need the `intel` section), how many detectors fired, and how
long the store has been observing. Then five cards (top offender, last seen, peak rate, median score,
blocked share), the incident volume over the observation window, detections by type, top offenders by
cumulative score, the mix of response actions served, and the five latest incidents.

Every chart has a **table view** beside it, so the numbers are readable without the picture.

### Incidents

The incident feed, laid out like bothandlerjs's live feed. Each row reads as a request — method and
path, then the source address (and actor name, when a label matched) with its User-Agent — beside
its detectors, score and response. The row's left edge is coloured by what the honeypot did about
it, in the same classes and colours as the Overview's response bar: a decoy, a time cost (tarpit,
drip-feed, bomb), a block, or a protocol capture; a plain not-found has no edge. New incidents enter
at the top as they happen when they match the filter.

Above it, a strip of counters — incidents recorded, proven, blocked, time cost, decoyed, silent 404,
sources and actors — the strip bothandlerjs keeps above its views. It sits over Incidents, Sessions,
Actors and Threat intel; the Overview and Statistics open with counters of their own.

The toolbar is bothandlerjs's feed toolbar, control for control:

- **Outcome chips** — All, Decoy, Time cost, Block, Protocol capture, Silent 404 — narrow the table
  to one response class in a click.
- **Search** takes the expression described below, and completes it as you type: field names, then
  the values where the set is known (detectors, actions, methods, outcomes). <kbd>↓</kbd> and
  <kbd>Enter</kbd> pick a completion.
- **Saved filters** keep the search and the chip under a name. Save asks for the name in place;
  pick one from the list to load it, and Delete removes it. The dashboard keeps them, for anybody
  who opens it — see [`savedFilters`](#options) — and this browser keeps a copy it hands back to a
  dashboard that restarted without a file.
- **From** and **To** bound the time window. Leave either empty for an open end.
- **Load** is how many of the most recent incidents to fetch, 50 to 1000. Everything else on the
  toolbar works on what is loaded.
- **Order** — newest, oldest, highest or lowest score — and **Group** — by address, actor,
  detector, outcome or path. A group's heading rolls it up and down, and *Only this* narrows the
  search to it; *Roll up all* folds every group at once.
- **Export**, and a **pager** with a page size, above the table and again below it.

Beside the table, **Detectors firing** and **Busiest sources** count the rows the filter is
showing, so narrowing the table narrows them with it. On a narrow screen they move below the table,
and the detectors column is left to each row's detail.

With the [`testRequest` control](#what-a-viewer-may-do) granted, a **Test a request** panel sits
under them: paste a User-Agent, a curl command or a request with its headers, and it shows which
detectors fire, the score, and the response the policy would choose — without recording anything.

The **search box** takes an expression in the text syntax of
[`@osqd/jql`](https://github.com/OSQD-ts/JQL), the query language bothandlerjs's feed takes too:

| You type | Means |
| --- | --- |
| `curl` or `"GET /api"` | the text appears in the path, address, detectors, response, User-Agent or actor name |
| `path:/wp-` | the field contains it, ignoring case |
| `ip:203.0.113.4` | that address and not `203.0.113.45`: an address matches as a whole. `ip:203.0.113` is the network |
| `method:post`, `outcome:"time cost"` | the field is exactly that, ignoring case |
| `score:>20`, `total:10..40`, `score:15` | a comparison, a range (both ends included), or an exact number |
| `-path:/health` or `!path:/health` | not |
| `detector:$in(sql-injection, web-shell)` | any of these; `$notin(…)` for none of them |
| `has:rule`, `-has:actor` | the field is set, or is not |
| `a b`, `a $and b`, `a $or b`, `$not a`, `( … )` | both, either, not, grouping; `$and` binds tighter than `$or` |

The fields are `ip`, `path`, `method`, `detector`, `summary` (also `reason`), `action`, `outcome`,
`rule`, `score`, `total`, `ua` and `actor`. A name before a colon that is not one of them is
searched for as text, so a URL or an IPv6 address can be typed as it is. A value that cannot be
read as its field's kind — `score:high`, a `$in(` left empty — matches nothing rather than
everything. Completion offers the field names, the detectors, actions and methods on screen, and
the outcome classes.

Three things to know about it. The operators carry a `$` because a bare "or" is a word that appears
in User-Agents and paths, and a language where an ordinary search word silently becomes an
operator is one that lies about what it matched. The page reads the first 512 characters of an
expression; past that the box holds a paste rather than a query. And the expression narrows what
is **shown**, not what is fetched — so it can only search what the server already sent. Raise
`Load` to search further back. `outcome:block` says what the chips say, so a saved query can carry
it too; a saved filter is kept as the text that was typed.

**Export** downloads the incidents the filter is showing, oldest first, as JSON Lines. Each line is
an incident as the page received it — already redacted by the server — and carries the fields
[`hackerpot replay`](../testing/replay.md) reads, so an export replays through a configuration
without converting it.

Keys, the same as bothandlerjs's dashboard: <kbd>/</kbd> searches the incidents, <kbd>1</kbd>–<kbd>6</kbd>
switch screens, and <kbd>Esc</kbd> clears the search or dismisses the stream notice. Embedded, the
dashboard answers them only while focus is inside it.

The count beside the Incidents tab is how many incidents were **recorded**, not how many rows the
table is holding; hover it to see both.

Open a row (click it, or focus it and press Enter) and it explains itself:

- **Why this fired**: one card per detection, with the reason the detector gave, the score it added,
  what the attacker was after and how the detector recognised it. [Shadow
  detectors](../detection/shadow-mode.md) are listed separately, scored at zero.
- **Response**: what the action did and why the policy chose it, and what this address did overall,
  with a button to show only its incidents. An incident that used a
  [registered honeytoken](../detection/honeytoken-registry.md) adds a card naming the token by
  fingerprint, where it was planted and its owner; one with a
  [reputation verdict](reputation.md) adds each provider's reading and the points it added, if any.
- **Decoded payloads**: values from the query, headers, body and detector samples that were hidden
  behind URL, base64 or hex encoding, often layered, peeled back to what they say. The encoding chain
  is shown (`url → base64`), up to twelve values per incident.
- **Request headers**, marked "credentials redacted by the server" when [redaction](#redaction) is on,
  the **request body**, and the **raw incident JSON**.

### Statistics

The analytics, grouped by what they answer. A window selector (all, 5m, 15m, 1h, 6h, 24h) and a
protocol filter narrow every panel at once; a switch shows every chart as a data table.

| Group | Panels |
| --- | --- |
| Volume and tempo | incidents over time with distinct addresses per bucket, cumulative unique addresses and actors, request cadence (gaps between requests from one address), and an activity clock of hour by weekday |
| Detections | detector frequency, score contribution per detector, and a co-occurrence matrix of detectors firing on the same request |
| Severity | per-incident score distribution, score percentiles, response mix, and the escalation funnel by source address |
| Attack surface | most-probed paths, HTTP methods, the split between HTTP and the SSH, SMTP, FTP and Telnet honeypots, User-Agents, and request shape |
| Sources | address class, country and ASN (only with a data-backed enricher), and a sortable per-address breakdown |
| Obfuscation | the encoding layers observed and the share of incidents carrying an encoded payload |

### Sessions

Each source address's incidents in order: the attack as a narrative rather than a list of rows. Open a
session to read its timeline.

### Actors

Incidents grouped by [actor fingerprint](../concepts/actors.md) (header order and User-Agent family)
instead of by address, so one attacker rotating through addresses collapses into one actor. Sorted by
how many addresses each used.

### Threat intel

The [indicator list](management-api.md#rest): every source address with its cumulative score,
incident count and detectors, filtered by a minimum score, with **Copy IP list** and **Copy JSON**.
Under it, the Prometheus exposition the source serves, verbatim, which is the same text a scrape of
[`/metrics`](metrics.md) returns.

### Fleet

Present only when the source can say which sensor is behind it: a management API, or
[several of them](#several-sensors-at-once). One row per sensor: its status (up, degraded or down,
each said in words), when it last answered, its site and tags, version and Node version, uptime,
the first twelve characters of its [config hash](fleet.md#the-config-hash), its incident count and
anything it dropped or downgraded. Above the table, a sentence for each site or tag whose sensors run
different configurations, and one for version skew. The screen reads each sensor's `/sensor` route
and changes nothing. On a fleet dashboard each incident row also names its sensor, the search box
takes `sensor:` and `site:`, and the feed can be grouped by sensor. See [Running many sensors](fleet.md).

With [triage](triage.md) on, each row carries a status chip, the detail view a triage panel
(status, owner, **Assign to me**, comments), and the toolbar a status and owner filter, a
**Show suppressed** toggle (suppressed incidents are hidden by default) and **Acknowledge page**.
Statistics gains a **noisy detectors** table, and admins with the `suppress` control a
**Suppressions** screen. With [case management](cases.md) on, a **Cases** screen lists explicit
cases with a countdown to each response-time target, and opens one with its timeline; the
`triage` control adds create, merge, split, link, comment and bulk changes.

### Honeytokens

Present when the source has a [honeytoken registry](../detection/honeytoken-registry.md): an
engine in this process with `[honeytokens]` on, or a management API whose key has
`honeytokens:read` (the standalone `hackerpot dashboard` asks only when its own configuration turns
`[honeytokens]` on). One row per planted token, used tokens first: its fingerprint and id, kind,
where it was planted with owner, system and tags, its state (watching, used or retired, in words),
how often it was used and when first and last. The count on the tab is how many have been used.
The material is never sent to the page. With the
[`retireHoneytokens` control](#what-a-viewer-may-do) an admin gets a **Retire** button, confirmed
by a second click; retiring through a dashboard that reads another process's management API is
not offered. Planting tokens stays with `hackerpot tokens new` and the management API, because the
material is shown once when a token is made.

### Policy

The policy as data: a list of rules, in the order they are read, where the first whose match fits
decides and anything unmatched falls through to the shipped ladder. Present when the deployment
granted [`previewPolicy` or `editPolicy`](#what-a-viewer-may-do).

**Preview** replays the rules against the incidents this dashboard holds and reports what would
change: each incident's address and path, what it was answered with, what these rules would serve
instead, and which rule decided. It reads — no score moves, nothing is recorded, and the running
policy is untouched. Where the proof guard would refuse a block the evidence does not support, the
row says so, because that is what the engine would do.

**Apply** replaces the running policy, and appears only with `editPolicy`, which requires
authentication. The change is recorded on the Overview's Notices panel with who made it, and on
this screen's own **Changes** panel — what was replaced in this process at runtime, and by whom
where the dashboard's authentication could say. With the [operator log](operator-log.md) on
(`operatorLog` in code), it is also written there as `policy.apply`, with the rules applied.
**Export** downloads the rules being edited.

#### Controlled policy changes

With a policy history (always, inside `hackerpot serve`; `policyChanges` in code), the screen
also shows what ran and what waits. See [controlled policy changes](../responses/policy-changes.md).

- **Apply** takes a reason, recorded with the change, and records a version. With
  `[policy.change] require_approval` on it becomes a **proposal** instead, and the page says
  nothing has changed yet.
- **History**: every version, newest first, with its source, author, reason, rule count and hash,
  the live one marked. **Diff with live** shows the rule-level difference; **Roll back**
  (`editPolicy`) asks for a second click on the same button, then records a new version with that
  version's rules, or a proposal when approval is required.
- **Proposals**: each with its diff against the version it was proposed against, its approvals,
  when it expires and, when it ran in shadow, the report: hits compared, answered differently by
  response, examples, and blocks it asked for without proof. **Approve** and **Reject** need
  `editPolicy` and the `admin` role.

Who approves is the viewer's identity, so approval works only where the dashboard can tell two
people apart: single sign-on, forward auth, or an `authorize` hook answering a name. Behind one
Basic account or one token every viewer is the same name, and the panel says that nobody can
propose or approve from this dashboard. A dashboard reading another process's management API has
no history of its own and answers these routes `404`: an approval through it would be attributed
to the dashboard's key, not to the person. Use that process's management API or
`hackerpot policy` instead.

The **Running now** panel names the live version.

An opened incident has a **Draft a rule** button: it writes a rule matching that incident's
detector and path, answering exactly as it was answered — a rule that changes nothing, as a
starting point that is true rather than an empty box.

What a preview cannot tell you is in [Previewing a policy](#what-a-viewer-may-do): a recorded
incident does not carry the activity window its scores came from, so a rule reading live state
sees an empty one, and nothing here replays what an action would have *done*.

### Reference

What each detector is looking for and how it recognises it, and what each response action serves
and why a policy would choose it — the same text an opened incident shows for the detections on
it, for the ones a rule, a metric or an alert names instead. An index of every name on the left,
one entry open on the right, filterable by name or by wording; the ones this deployment is
actually running are marked. Every detector and response named in an opened incident is a link
here, because the card there says what it saw on *that* request and the question after it is
usually what it looks at in general. It is static: no request, no engine, so it answers on a
dashboard reading another process as well.

### The live feed

The page holds one [server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html)
stream on `/api/events`. The **Live feed** switch in the toolbar turns it off and on, and the status in
the header says `live`, `connecting`, `reconnecting in 4s`, or why it is down.

```text
retry: 3000

event: hello
data: {"version":"0.1.0","source":"this process"}
```

That is the start of a real stream from the demo. Each incident follows as an `incident` event with an
`id`.

The server does not replay missed frames. When a stream is interrupted and comes back, the page reloads
its data as soon as the server says hello again, so it never quietly shows a picture with a hole in it.
A stream the browser cannot reopen by itself (a `401`, a `503` because the dashboard is full, a `404`
because the section is off) is retried with backoff, and the page makes one request to find out why and
says so.

Two notices appear above the screens when the feed was thinned, with **Reload** and **Dismiss** (Escape
dismisses too):

- **"N incidents dropped because this browser fell behind"**: a `lagged` event. The browser stopped
  reading, the server stopped queueing for it, and counted what it did not send.
- **"N skipped by the server's per-viewer rate limit"**: a `skipped` event, during a burst past
  [`maxEventsPerSecond`](#operating-limits).

Neither means the incidents are gone. They are in the store; Reload fetches them.

### What the analytics cover

**The page analyses the most recent 1000 incidents, not the whole store.** It fetches
`/api/incidents?limit=1000` and derives every chart in the browser from that list, so the numbers always
agree with the rows you can click through to. Live incidents are merged into the same list, which stays
capped at 1000.

When the store holds more, the page says so: the Overview's count reads "analytics below cover the most
recent 1,000", and the Statistics scope line ends "the most recent 1,000 loaded". The totals from
`/api/stats` and the metrics are the whole store; the charts are the window.

---

## Three ways to run it

The same page, the same API, the same security checks, behind three front ends.

### On its own listener

```ts
const dashboard = await startDashboard(server.engine, {
  port: 9501,
  auth: { username: "ops", password: process.env.DASHBOARD_PASSWORD! },
});
```

`startDashboard(source, options)` binds `127.0.0.1:9501` by default. `port: 0` binds an ephemeral port;
read it back from `dashboard.port`. A taken port is a `DashboardConfigError` ("the port is in use. Pass
another port, or 0.") rather than a crash later.

A separate listener from the honeypot on purpose. The honeypot's port is the one attackers are invited
to, and the dashboard describes them. `close()` ends every stream, unsubscribes and stops listening, and
is safe to call twice.

### Mounted on a server you already have

```ts
import { createDashboardHandler } from "@osqd/hackerpot";

const dashboard = createDashboardHandler(server.engine, {
  basePath: "/_hackerpot",
  auth: { authorize: (req) => sessionFrom(req)?.role === "admin" },
  allowedClients: ["10.0.0.0/8"],
});

https.createServer(tls, (req, res) => {
  if (req.url === "/_hackerpot" || req.url?.startsWith("/_hackerpot/")) return dashboard(req, res);
  return admin(req, res);
}).listen(443);
```

`createDashboardHandler(source, options)` is the dashboard without the socket: a `(request, response)`
function you mount wherever you already terminate TLS, under one hostname. Two things differ, and both
follow from not owning the socket:

- **`auth` is required**, including the explicit `auth: false`. There is no bind address to inspect, so
  nothing is assumed about who can reach it.
- **`close()` does not close your server.** It ends every event stream and unsubscribes from the
  source. `dashboard.clients` is the number of live viewers.

`basePath` is the path *the browser* uses, because the page builds every API URL from it. Routing
accepts a request with or without the prefix, so it works whether or not your framework strips the
mount point. Mount it outside the honeypot middleware, so reading the dashboard never shows up in it.

### Inside a page of your own

```html
<hackerpot-dashboard src="/_hackerpot"></hackerpot-dashboard>
```

The mounted handler above, rendered by a custom element inside your own admin page, with the screens and
theme you choose. See [Embedding the dashboard](embedding.md).

---

## Where it reads from

A dashboard reads from a **source**: something that can list incidents, compute the statistics,
sessions, actors and indicators, render the metrics, and announce new incidents. Every source answers
in the management API's own shapes, so the page is the same whichever kind is behind it. The header
names the source ("this process", "management API at 10.0.0.5:9500").

### In this process

| Source | Reads | Hears new incidents from | Metrics |
| --- | --- | --- | --- |
| an engine, or `engineSource(engine)` | `engine.store` | the engine: every hit it records, plus anything given to `engine.publish` | the store's counts plus `active_blocks` and `tracked_ips` |
| `managementServerSource(server, store)` | `store` | the management server's broker | the server's own `/metrics` counters, which only rise |
| `brokerSource(broker, store)` | `store` | an `IncidentBroker` | derived from the store |
| `storeSource({ store, subscribe, metrics?, description? })` | `store` | any `subscribe` function | yours, or derived from the store |

Protocol honeypots record into the store themselves. For their hits to reach the live feed too, publish
them on the engine, which is what the standalone service and the demo do:

```ts
const ssh = new SshHoneypot({ port: 2222, store, onHit: (hit) => server.engine.publish(hit) });
```

Metrics "derived from the store" are counted from what the store still retains, so they fall when
retention trims old hits. The management server's own `/metrics` counters do not; see
[Metrics](metrics.md#counted-in-memory-not-read-from-the-store).

### Another HackerPot's management API

```ts
import { managementApiSource, startDashboard } from "@osqd/hackerpot";

const source = managementApiSource({
  url: "http://10.0.0.5:9500",
  apiKey: process.env.HACKERPOT_MANAGEMENT_API_KEY!,
});
await startDashboard(source, { auth: { token: process.env.DASHBOARD_TOKEN! } });
```

A remote source reads a running HackerPot over HTTP: each read is one REST request with the key in
`Authorization`, and the live feed is one WebSocket to `/stream`. The WebSocket opens when the first
viewer subscribes, closes when the last one leaves, and reopens with backoff (up to 30 seconds) when it
drops, so one dashboard holds one connection however many browsers watch it.

| Option | Default | |
| --- | --- | --- |
| `url` | required | `http` or `https`; anything else throws |
| `apiKey` | required | one of the management API's `api_keys`; empty throws unless `tls.cert` is set |
| `timeoutMs` | `10000` | per request, and for the WebSocket handshake |
| `onError` | none | the live connection dropped or a reconnect failed |
| `tls` | none | `{ ca?, cert?, key? }`, PEM contents, for an `https` URL; on an `http` URL it throws |

**Over https.** A management API serving [TLS](management-api.md#tls-and-client-certificates) is read
with an `https://` URL, and the live feed follows it as `wss://`. Its certificate is verified against
Node's bundled roots, or against `tls.ca` for one an internal CA issued; `tls.cert` and `tls.key` are the
client certificate for an API with `client_auth` set. With `tls` set, REST reads go through `node:https`
rather than the global `fetch` (which cannot be handed a CA or a client certificate without a
dependency), each answer capped at 64 MB, with the same per-request deadline. The key is still sent
alongside the certificate, because the API asks for both unless it runs `client_cert_auth_only`; only
then may `apiKey` be empty.

```ts
import { readFileSync } from "node:fs";

const source = managementApiSource({
  url: "https://10.0.0.5:9500",
  apiKey: process.env.HACKERPOT_MANAGEMENT_API_KEY!,
  tls: { ca: readFileSync("ca.pem"), cert: readFileSync("dashboard.pem"), key: readFileSync("dashboard.key") },
});
```

**The key stays on the server.** The browser authenticates to the dashboard with the dashboard's own
credential and never sees the management API key. That buys three things:

- A viewer's credential opens the dashboard's read-only routes and nothing else. Revoking a viewer never
  means rotating the key your other tooling uses.
- The management API need not be reachable from any browser. In the compose stack it is not published
  at all; only the dashboard container reaches it.
- [Redaction](#redaction) and [sections](#sections-withheld-on-the-server) are applied by the dashboard,
  so what the key can read and what a viewer is shown are separate decisions.

When the management API cannot answer, the dashboard's route returns `502` with the reason ("the
dashboard's source could not answer: management API answered 401 for /stats"), and the page shows that
message rather than an empty store.

### Several sensors at once

```ts
import { managementApiSource, mergedSource, startDashboard } from "@osqd/hackerpot";

const source = mergedSource({
  sources: [
    { name: "eu-1", endpoint: "10.0.1.5:9500", source: managementApiSource({ url: "http://10.0.1.5:9500", apiKey: keyEu }) },
    { name: "us-1", endpoint: "10.0.2.5:9500", source: managementApiSource({ url: "http://10.0.2.5:9500", apiKey: keyUs }) },
  ],
  timeoutMs: 5000,
  maxConcurrency: 4,
});
await startDashboard(source, { auth: { token: process.env.DASHBOARD_TOKEN! } });
```

A merged source asks every source the same question, a few at a time and each against a deadline, and
merges the answers into the shapes the page already draws. A source that fails or misses its deadline
is left out of that answer and marked on the [Fleet screen](#fleet), and a notice above every screen
names the sensors whose incidents are missing; a read fails with `502` only when no source answered.
Incidents are re-sorted by time and rows from a sensor too old to stamp itself are given the source's
name. Counts are summed, scores take the highest, addresses are unioned. The exact rules, and the
limits on what a merge returns, are in [Running many sensors](fleet.md#how-the-merge-reads).

| Option | Default | |
| --- | --- | --- |
| `sources` | required | `{ name, source, endpoint? }`, each name once |
| `timeoutMs` | `5000` | per source, per read |
| `maxConcurrency` | `4` | sources asked at once |
| `onError` | none | each source's failure, naming the source |

---

## Running it from the service

### Inside `hackerpot serve`

```toml
[dashboard]
enabled = true
host = "127.0.0.1"
port = 9501
```

The standalone service then serves the dashboard itself, reading its own engine, which also carries the
SSH, SMTP, FTP and Telnet hits. It needs no management API. Bound anywhere but loopback, the config is
refused unless it sets `username` and `password`, a `token`, or `auth = "none"`. Every key is in the
[configuration reference](../reference/configuration.md#dashboard); credentials belong in
`DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD` or `DASHBOARD_TOKEN` (the token wins when both are set).

### As its own service beside the stack

```bash
hackerpot dashboard --management-url http://10.0.0.5:9500 --api-key "$KEY"
```

`hackerpot dashboard` runs only the dashboard, reading a running HackerPot through a
[remote source](#another-hackerpots-management-api). It binds no honeypot port.

| Flag | Environment | Default |
| --- | --- | --- |
| `--management-url <url>` | `DASHBOARD_MANAGEMENT_URL` | `[dashboard] management_url`, else this config's own `[management]` listener (`0.0.0.0` read as `127.0.0.1`) |
| `--api-key <key>` | `DASHBOARD_MANAGEMENT_API_KEY` | `[dashboard] management_api_key`, else this config's first `[management] api_keys` entry |
| `--management-ca <path>` | `DASHBOARD_MANAGEMENT_CA` | `[dashboard] management_ca`, else Node's bundled roots |
| `--management-cert <path>` | `DASHBOARD_MANAGEMENT_CERT` | `[dashboard] management_cert`: a client certificate, for an API with `client_auth` |
| `--management-cert-key <path>` | `DASHBOARD_MANAGEMENT_CERT_KEY` | `[dashboard] management_key`: its private key |
| `--host <address>` | `DASHBOARD_HOST` | `127.0.0.1` |
| `--port <port>` | `DASHBOARD_PORT` | `9501` |
| `--source <name>=<url>` | `DASHBOARD_SOURCE_<NAME>_API_KEY` for its key | `[[dashboard.sources]]`; repeat for each sensor, replacing the file's list. See [Running many sensors](fleet.md) |
| `-c, --config <path>` | `HACKERPOT_CONFIG` | `./hackerpot.toml`, else the defaults |

The fallback to `[management]` means the same `hackerpot.toml` the honeypot runs from is enough for a
dashboard on the same machine; when that listener serves TLS the fallback URL is `https://`, and its CA
still has to be given as `management_ca` unless a public CA issued the certificate. A CA or client
certificate with an `http://` URL is refused at startup, since neither would be used. The flag and
variable for the client key are spelled `cert-key` and `CERT_KEY` because a bare `MANAGEMENT_KEY`
beside `DASHBOARD_MANAGEMENT_API_KEY` would read as the API key. Everything else (authentication, refusal, allowed hosts and clients,
redaction, hidden sections, title) comes from `[dashboard]` and its environment variables;
`[dashboard] enabled` is not read by this command.

It logs JSON lines. Run against the demo's management API on port 9502:

```text
$ hackerpot dashboard --port 9502 --management-url http://127.0.0.1:9500 --api-key dev-key
{"ts":"2026-09-15T17:02:36.493Z","kind":"startup","service":"dashboard","url":"http://127.0.0.1:9502/","source":"management API at 127.0.0.1:9500"}
{"ts":"2026-09-15T17:02:36.856Z","kind":"shutdown","signal":"SIGTERM"}
```

The two refusals, both exit code 2:

```text
$ hackerpot dashboard --host 0.0.0.0 --management-url http://127.0.0.1:9500 --api-key dev-key
hackerpot: The dashboard is set to bind 0.0.0.0, which publishes it beyond this machine, and no `auth` was configured. Configure `auth`, keep the default host "127.0.0.1", or write `auth: false` to state that something in front of it already authenticates.

$ hackerpot dashboard
hackerpot: the dashboard has no management API to read: pass --management-url, set [dashboard] management_url, or enable [management] in this config
```

Source failures after startup are logged as `dashboard-source-error`, viewer socket errors as
`dashboard-error`. See also [the command line](../testing/cli.md#dashboard).

### The compose profile

```bash
HACKERPOT_MANAGEMENT_API_KEY=… DASHBOARD_PASSWORD=… docker compose --profile dashboard up -d
```

The `dashboard` service in `docker-compose.yml` runs `hackerpot dashboard` in its own container:

- It reads `http://honeypot:9500` on the compose network. The honeypot turns its management API on only
  when `HACKERPOT_MANAGEMENT_API_KEY` is set, and does not publish it.
- It binds `0.0.0.0` inside the container and is published on the host's **loopback only**
  (`127.0.0.1:9501`). Reach it through an SSH tunnel or a TLS reverse proxy.
- Basic auth: `DASHBOARD_USERNAME` (default `ops`) and `DASHBOARD_PASSWORD`, which is required. Compose
  refuses to start the service without it or without the management key.
- A profile rather than a default service, so `docker compose up` never starts a page of captured
  attacker data without somebody deciding to.

See [Docker](../integration/docker.md#the-dashboard-profile).

---

## Security

The page lists attacker addresses, captured request bodies, credentials an attacker tried, and which
detector fired on what. For somebody probing your deployment that is a map of what to avoid next. So the
defaults are cautious and the unsafe combinations do not start.

### It refuses to start in an unsafe configuration

| Configuration | Result |
| --- | --- |
| `startDashboard` with no `host` and no `auth` | allowed: loopback, and the operating system is the access control |
| `host` anything but `127.0.0.1`, `::1` or `localhost`, and no `auth` | `DashboardConfigError` |
| `createDashboardHandler` with no `auth` | `DashboardConfigError` |
| basic auth with an empty username or password | `DashboardConfigError` |
| a token shorter than 16 characters | `DashboardConfigError` |
| `refusal: "not-found"` or `"close"` with basic auth | `DashboardConfigError` (nobody could ever be prompted for the password) |
| `allowedClients` with an entry that is not an address or CIDR | `DashboardConfigError` (nothing could reach it) |
| `auth.oidc` with an `http` issuer or redirect URI on anything but loopback, or a redirect URI not ending in `/auth/callback` | `DashboardConfigError` |
| `auth.forwardAuth` with no `trustedProxies`, or one that is not an address or CIDR | `DashboardConfigError` (anybody could send the headers) |
| `auth.saml` with an `http` ACS URL or metadata URL on anything but loopback, an ACS URL not ending in `/auth/saml/acs`, no identity provider metadata or certificates, or a certificate weaker than RSA 2048 / EC P-256 | `DashboardConfigError` |
| `scim` with an auth mode other than `oidc`, `saml` or `forwardAuth`, or a token shorter than 32 characters | `DashboardConfigError` |
| a `role` or `defaultRole` that is not `viewer`, `analyst`, `admin` (or `none` for a default) | `DashboardConfigError` |

### Authentication

| `auth` | Accepts |
| --- | --- |
| `{ username, password, role? }` | HTTP Basic. Both halves are hashed and compared in constant time, so a wrong username is no faster than a wrong password. |
| `{ token, role? }` | `Authorization: Bearer <token>`, or `?token=<token>` so a link can be opened directly. The page carries a `?token=` it was opened with onto its own requests. The query form lands in browser history and proxy logs: fine on a laptop, a poor idea for a shared deployment. |
| `{ authorize(request) }` | Your own check on the raw `IncomingMessage`: a session cookie, a header your gateway sets, an mTLS subject. `true` or a non-empty string admits; `{ name, role }` admits with a [role](#roles); `false`, `""`, an unknown role or a throw refuses. May be async. |
| `{ oidc }` | Single sign-on against an OpenID Connect provider (authentik, Keycloak, Okta, Entra ID), with sessions kept on the server and roles from the provider's groups. See [single sign-on](single-sign-on.md). |
| `{ saml }` | Experimental. Single sign-on against a SAML 2.0 identity provider, the response's XML signature verified here, sessions and roles as for `oidc`. See [SAML 2.0](single-sign-on.md#saml-20). |
| `{ forwardAuth }` | Identity asserted by a reverse proxy that already signed the person in (authentik's proxy outpost, oauth2-proxy, Authelia), believed only from `trustedProxies`. See [forward auth](single-sign-on.md#forward-auth-behind-a-proxy-that-signs-people-in). |
| `false` | Nothing. An explicit, greppable statement that something in front already authenticates. |

Authentication runs **before routing**: an unauthenticated caller gets the same refusal for every path,
so it cannot map the endpoints. The one exception is single sign-on's `/auth/login`, `/auth/callback`
and `/auth/logout`, which exist for somebody who is not signed in yet. A custom `authorize` sends no
`WWW-Authenticate`, so the browser shows no prompt; send people to your own sign-in page. The name an
`authorize` hook returns is what a policy change is attributed to and what `onAccess` reports.

`onAccess(event)` is called with every sign-in, sign-out, refused sign-in and refused control, naming
the person when the mode can — the hook an audit trail is built on. The standalone service logs each as
a `dashboard-access` line. The event's shape is in [data shapes](../reference/data-shapes.md#dashboard-access-events).

### What a viewer may do

[Sections](#sections-withheld-on-the-server) say what a viewer may *see*. `controls` says what they
may *do*, and the two are separate questions: somebody who may read every incident is not
automatically somebody who may change what the honeypot does to the next request.

| Control | Default | What it grants |
| --- | --- | --- |
| `testRequest` | off | run a pasted request through the detectors as a dry run — nothing recorded, no score moved, no response served. The page shows it as **Test a request** beside the Incidents table |
| `previewPolicy` | off | replay the incidents already on screen against a candidate rule set |
| `editPolicy` | off | replace the running policy from the page |
| `triage` | off | change incident status and owner, comment, and acknowledge a page at once. Needs a triage service (`[triage]` on); see [incident triage](triage.md) |
| `suppress` | off | create and remove [suppressions](triage.md#suppressions) on the Suppressions screen. Needs a triage service and authentication |
| `retireHoneytokens` | off | retire a planted token from the Honeytokens screen; needs authentication, like `editPolicy` |

From the standalone service, grant them in the configuration file:

```toml
[dashboard.controls]
test_request = true
preview_policy = true
edit_policy = false      # needs authentication; a SIGHUP that changes [policy] puts the file's policy back
triage = false           # needs [triage] enabled
suppress = false         # needs [triage] enabled and authentication
```

**Every control is off unless you turn it on** — the opposite of sections, which are on unless you
turn them off. A section reveals something the dashboard already holds; a control reaches back into
the engine, so silence has to mean no.

`editPolicy` additionally requires authentication: a dashboard with `auth: false` refuses to start
with it on, loopback or not. Reading captured data behind no authentication is a decision a
deployment can make; deciding what the honeypot does to every later request is a larger power, and
"anything that can open this page" is the wrong set of people to hand it to.

### Roles

`controls` is what the deployment allows at all. A **role** narrows it per person:

| Role | May |
| --- | --- |
| `viewer` | read every section this dashboard shows, and nothing else |
| `analyst` | also `testRequest`, `previewPolicy` and `triage`, and save filters |
| `admin` | also `editPolicy`, `suppress` and `retireHoneytokens` — every control the deployment granted |

A role never widens `controls`: an admin on a dashboard whose `editPolicy` is off still finds the
endpoint absent. The role is enforced on the server for every control route — a viewer's `POST` to
`/api/policy/apply` is a `403` naming the role, reported to `onAccess` as `denied` — and the page
hides what the role does not include, which is a convenience on top, not the check.

Where the role comes from:

- **Single sign-on and forward auth**: the provider's groups, through a `roles` table. The strongest
  matching role wins, and somebody matching none is refused unless `defaultRole` says otherwise. See
  [single sign-on](single-sign-on.md#roles).
- **Basic and token**: `role` on the account (`role = "analyst"` in TOML). Default `admin`, which is
  what these modes always meant, so a deployment that never set a role keeps every power it had.
- **`authorize`**: the `role` your hook returns; a bare `true` or name is an `admin`.

Roles read the identity provider's own groups and keep no user table here; the reasoning, and what
it costs, is in [design decisions](../design/decisions.md#roles-narrow-controls-and-come-from-the-identity-provider).
One listener per capability, each with its own `auth` and `allowedClients`, is still a valid way to
split powers when there is no provider to ask.

### Saying less to a stranger

| `refusal` | What a refused caller gets |
| --- | --- |
| `"unauthorized"` (default) | `401` (with `WWW-Authenticate` for Basic), `421` for a wrong host, `403` for a forbidden client or a cross-site write, `429` while locked out |
| `"not-found"` | `404`, byte-identical to the answer for a path that does not exist |
| `"close"` | nothing: the connection is destroyed |
| `{ redirect, status? }` | `302` (or `303`, `307`, `308`) to your sign-in page |

Anything but the default collapses every pre-routing refusal into one answer, so a probe cannot tell
"wrong host" from "wrong password" from "locked out". Under the default they keep distinct statuses on
purpose: the likelier reader is an operator debugging their own deployment.

This is **concealment, not access control**. It raises the cost of finding the page and does nothing
against somebody holding the credential. The TOML key takes the three string forms; a redirect is
library-only.

### Before credentials are looked at

Four checks run first, in this order, because they ask whether the request was addressed to this server
by something allowed to address it, which a password cannot settle:

1. **`allowedClients`**: addresses or CIDRs allowed to reach the dashboard at all. Everyone else is
   refused.
2. **`authThrottle`**: after 5 failed credentials from one address, further attempts are refused for 1
   second, doubling with each failure up to 5 minutes. A success clears it. At most 10,000 addresses are
   remembered, oldest forgotten first.
3. **`allowedHosts`**: the DNS-rebinding defence. On a loopback bind the `Host` header must be
   `localhost`, `127.0.0.1`, `[::1]`, or a name you added; a site pointing its own name at 127.0.0.1 is
   same-origin with the page but cannot make the browser send a `Host` you did not list. On a public
   bind or mounted, the names you pass are enforced and nothing is checked when you pass none, so a
   dashboard behind a reverse proxy answers only to its public name. `"*"` disables it.
4. **The same-origin check**: a `POST`, `PUT`, `PATCH` or `DELETE` must carry `Sec-Fetch-Site:
   same-origin` or `none`, or, without fetch metadata, an `Origin` naming this host.

From the demo:

```text
$ curl -i -H 'Host: rebind.attacker.example' http://127.0.0.1:9501/api/bootstrap
HTTP/1.1 421 Misdirected Request
This dashboard answers only the host names it was configured for. Add yours with `allowedHosts`.

$ curl -i -X POST -H 'Origin: https://evil.example' http://127.0.0.1:9501/api/stats
HTTP/1.1 403 Forbidden
403 cross-site request

$ curl -i -X POST http://127.0.0.1:9501/api/stats
HTTP/1.1 405 Method Not Allowed
{"error":"the dashboard is read-only"}
```

### Read-only, and hard to misuse from a browser

- **Read-only unless granted.** Only `GET` and `HEAD` are served, plus the `POST`s of
  [controls](#what-a-viewer-may-do) the deployment granted and the role allows; anything else is
  `405`.
- **A CSRF token on single sign-on writes.** A session's page is handed a token in its bootstrap, and
  every unsafe request from that session must carry it in `x-hackerpot-csrf`, on top of the
  same-origin check and the cookie's `SameSite=Lax`.
- **A nonce CSP on the page**, fresh per response:

  ```text
  content-security-policy: default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  ```

- **On every response**: `cache-control: no-store` (a cached dashboard is a cached evidence trail),
  `x-frame-options: DENY`, `x-content-type-options: nosniff`, `referrer-policy: no-referrer` (a token
  can be in the query).
- **No CORS headers.** Another site cannot read the dashboard through a logged-in browser.
- **No HTML from data.** Every attacker-written value reaches the document through `textContent`, and
  the bootstrap is escaped so a title containing `</script>` cannot close its element.

### Redaction

Applied on the server, to every incident before it is sent, including the live feed.

| `redact` | Default | Effect |
| --- | --- | --- |
| `credentials` | `true` | `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token` and any header whose name reads as a secret, token, API key, password or credential become `[redacted]` (the name stays). Secret-named form and JSON body fields likewise. Every removed value is also scrubbed from detection reasons, because detectors quote what they saw. |
| `maskIp` | `false` | Addresses shown as their `/24` (IPv4) or `/48` (IPv6): in incidents, top offenders, sessions, actors and indicators. |

Credential redaction is on by default even for an operator's page: a captured password is a real
person's password as often as it is a guess, and a dashboard is screen-shared and left open far more
often than a log is read. Turn it off when you need to see what an attacker tried. `maskIp` is for a
dashboard shared more widely than your logs.

### Sections withheld on the server

```ts
await startDashboard(server.engine, {
  auth: { token: process.env.DASHBOARD_TOKEN! },
  sections: { intel: false, sessions: false },
});
```

A section switched off is withheld on the server: its tab is removed from the page and its routes
answer `404` ("the intel section is switched off on this dashboard"), so the data never leaves the
process. Hiding a screen in `<hackerpot-dashboard>` is cosmetic by comparison. In TOML,
`hide = ["intel", "sessions"]`.

| Section | Routes it gates |
| --- | --- |
| `overview` | `/api/stats`, `/api/incidents` and `/api/events`, each also served while another section below needs it |
| `incidents` | `/api/incidents/:id`; `/api/incidents` and `/api/events` too, unless `overview` or `statistics` is still on. While those still serve incidents, the captured request stays in the process: no body, and no header but the User-Agent the identity charts need |
| `statistics` | `/api/stats` and `/api/incidents`, unless `overview` is still on |
| `sessions` | `/api/sessions`, `/api/sessions/:ip` |
| `actors` | `/api/actors`, `/api/actors/:fingerprint` |
| `intel` | `/api/ioc`, `/api/metrics` |
| `fleet` | `/api/fleet`. Also off, whatever this says, when the source cannot describe a sensor (an engine in this process) |
| `honeytokens` | `/api/honeytokens`, `POST /api/honeytokens/:id/retire`. Also off when the source has no registry |

**Read the `incidents` row carefully.** The Overview and Statistics screens are computed from the
incident list, so with either of them on, the list and the live feed are still served, and each
incident there carries its headers and body. Switching off `incidents` alone removes the table and the
detail route, not the captured requests. To keep captured requests off the wire, switch off
`overview`, `incidents` and `statistics` together, and keep [redaction](#redaction) on.

---

## Options

For `startDashboard(source, options)` and `createDashboardHandler(source, options)`. The TOML column is
the `[dashboard]` key that sets the same thing.

| Option | Default | TOML | Consequence |
| --- | --- | --- | --- |
| `port` | `9501` | `port` | `0` binds an ephemeral port; read it from `dashboard.port`. Listener only. |
| `host` | `"127.0.0.1"` | `host` | Anything but loopback publishes the page and requires `auth`. Listener only. |
| `auth` | none on loopback | `username`/`password`, `token`, `role`, `auth`, `[dashboard.oidc]`, `[dashboard.saml]`, `[dashboard.forward_auth]` | Required mounted and on a public bind. See [Authentication](#authentication). |
| `refusal` | `"unauthorized"` | `refusal` | What a refused caller is told. See [Saying less to a stranger](#saying-less-to-a-stranger). |
| `basePath` | `"/"` | `base_path` | The path the browser reaches the page under. A listener answers `404` outside it. |
| `title` | `"hackerpot"` | `title` | The header and the tab title. |
| `instance` | the hostname | `instance` | Which deployment this is, in the header. |
| `links` | `[]` | none | `{ label, href }` links in the header: your runbook, your SIEM. |
| `sections` | all on | `hide` | Sections withheld on the server. See [above](#sections-withheld-on-the-server). |
| `savedFilters.file` | in memory | none | Where the Incidents screen's saved filters are kept. Unset, they survive a reload and a change of browser but not a restart; set, they are written there, whole and atomically. |
| `redact.credentials` | `true` | `redact_credentials` | Credentials stripped before an incident is sent. |
| `redact.maskIp` | `false` | `mask_ip` | Addresses shown as `/24` or `/48`. |
| `allowedHosts` | loopback names, on loopback | `allowed_hosts` | Extra `Host` names answered. On a public bind or mounted, enforced when given; `"*"` disables. |
| `allowedClients` | everyone | `allowed_clients` | Addresses or CIDRs allowed at all, checked before auth. An invalid entry refuses to start. |
| `authThrottle` | `{ maxAttempts: 5, lockoutMs: 1000, maxLockoutMs: 300000 }` | none | Backoff per address after failed credentials; `false` switches it off. |
| `maxClients` | `16` | none | Concurrent live-feed viewers; past it the stream answers `503`. |
| `maxEventsPerSecond` | `100` | none | Incidents per second per viewer; the surplus is skipped and counted. `0` removes the cap. |
| `onError` | ignored | logged by the service | Failures the dashboard absorbs: a source that is down, a viewer's socket error. |
| `onAccess` | ignored | logged by the service as `dashboard-access` | Sign-ins, sign-outs, refused sign-ins and refused controls, with who. |
| `scim` | off | `[dashboard.scim]` | Experimental. SCIM 2.0 provisioning at `<base>/scim/v2`; sign-in then needs a provisioned, active user. See [SCIM provisioning](scim.md). |
| `policyChanges` | none | built by the service from `[policy.change]` | The policy's history, rollback and proposals on the Policy screen, and what Apply does. In-process engines only. See [controlled policy changes](#controlled-policy-changes). |

Every option except `port` and `host` applies to `createDashboardHandler`, where `auth` is required.

---

## API routes

All relative to `basePath`, all behind the same checks and authentication as the page, and `GET`
unless the table says otherwise.

| Route | Returns |
| --- | --- |
| `/` | the page |
| `/api/bootstrap` | `{ base, title, instance, version, sections, controls, links, source, redaction, viewer? }`; what the page and the element start from. `controls` is what this viewer's role may use; `viewer` is `{ name, role, signOut?, csrf? }` when the authentication names somebody |
| `/auth/login`, `/auth/callback` | single sign-on only: start a sign-in at the provider, and finish it. Reachable without a session; rate-limited per address |
| `POST /auth/logout` | single sign-on only: ends the session (with the CSRF token) and answers `{ signedOut, redirect }`, the provider's end-session URL when it offers one |
| `/api/events` | the live feed: `text/event-stream` with `hello`, `incident`, `lagged` and `skipped` events |
| `/api/filters` | `{ filters }`, the saved filters, newest first. `POST { name, query, filter }` saves one, replacing any with that name; `POST { action: "delete", name }` removes one; both answer the new list. Goes with the Incidents section |
| `/api/incidents` | `{ incidents }`, redacted. The management API's filters: `ip`, `detector`, `since`, `limit` (default 100; at most 5000 here, and a remote management API caps at 1000) |
| `/api/incidents/:id` | `{ incident }`, or `404` |
| `/api/notices` | `{ notices }` — what the honeypot has said about itself: startup warnings, settings that would quietly do nothing, and every runtime change with the part it replaced and who made it. Engine-backed only; a dashboard reading another process's management API answers `404`, because "no notices" and "no engine to ask" are different facts. Follows the `overview` section |
| `/api/counts` | `{ total, oldest, series }` — how many incidents happened, in minute buckets. Counted apart from the incidents themselves, so a window longer than what the store retained can still be counted, and a muted actor is still tallied. Counting starts when the first viewer opens the page, so the page takes the larger of this and the store's own total No addresses, no headers: a bucket is an integer and a timestamp |
| `POST /api/test` | `{ text }` — a curl command, a request line with headers, a header block or a User-Agent — run through the detectors. Answers the detections, score, confidence and decision. A **dry run**: nothing recorded, no score moved, no response served. Needs the `testRequest` control and an engine in this process |
| `POST /api/policy/preview` | `{ rules }` — replays the last 1000 incidents against a candidate rule set and answers `{ total, changed, unchanged, skipped }`. Reads only. Needs `previewPolicy` |
| `POST /api/policy/apply` | `{ rules, reason? }` — replaces the running policy, attributed to the viewer. Needs `editPolicy`, which needs authentication. With a policy history it answers `{ applied, by, version }`, or `202 { proposal, by }` when approval is required |
| `/api/policy/versions` | `{ versions, live, backend, settings, viewer }` — the policy's versions, newest first, and whether this viewer's identity can approve. Needs `previewPolicy` or `editPolicy`, and a policy history (`404` otherwise) |
| `/api/policy/versions/:id` | `{ version }` with its rules |
| `/api/policy/diff?from=&to=` | `{ diff }` — rule-level, with `text` lines |
| `/api/policy/proposals` | `{ proposals }` — each with status, approvals, diff and shadow report |
| `POST /api/policy/proposals/:id/approve`, `…/reject` | `{ note? }` — answers `{ proposal }`. Needs `editPolicy` |
| `POST /api/policy/rollback/:id` | `{ reason? }` — a new version with that version's rules (`{ version }`), or `202 { proposal }`. Needs `editPolicy` |
| `/api/triage` | `{ records }`, triage summaries; `?status=`. With a triage service only, and goes with the Incidents section |
| `POST /api/triage/bulk` | `{ ids, status?, owner? }`, at most 500 ids. Needs `triage` |
| `/api/incidents/:id/triage` | `{ triage }`; `PATCH { status?, owner? }` needs `triage`. `:id` may be `case:ip:<address>` or `case:actor:<fingerprint>` |
| `POST /api/incidents/:id/comments` | `{ text }`; answers 201 `{ triage }`. Needs `triage` |
| `/api/suppressions` | `{ suppressions }`; `POST` creates one and needs `suppress` |
| `DELETE /api/suppressions/:id` | removes one. Needs `suppress` |
| `/api/cases` | `{ cases }`, case summaries with their target state; `POST` opens one and needs `triage`. With a case service only, and goes with the Incidents section; refused to tenant-bound viewers |
| `/api/cases/breaches` | `{ breaches }`, most recent first |
| `/api/cases/:id` | `{ case }` with timeline and thread; `PATCH` changes fields and needs `triage` |
| `POST /api/cases/:id/comments`, `…/merge`, `…/split`, `…/links`, `POST /api/cases/bulk` | the [case writes](cases.md#management-api), same bodies as the management API. Need `triage` |
| `POST /api/honeytokens/:id/retire` | stops watching one planted token and answers `{ honeytoken }`, written to the operator log as `honeytokens.retire`. Needs `retireHoneytokens`, which needs authentication, and an engine in this process |

The `POST` endpoints require a same-origin request, like every unsafe method here, and each
answers `404` when its [control](#what-a-viewer-may-do) is off — the endpoint does not exist on that
dashboard, and "forbidden" would tell a caller there is something to be let into. A control the
deployment granted but the viewer's [role](#roles) does not include is `403`: the person already
knows the dashboard is there, and needs to know it is their role that stops them. Any other `POST`
is still `405`.

A preview is faithful about **which rule matches, what it decides, and whether the proof guard
would refuse a block it asks for** — that is the decision, and the decision is what is being tuned.
It is not faithful about what the action would *do* (a tarpit's delay, a decoy's bait, a blocklist
entry are not replayed), and a rule that reads the live activity window sees an empty one, because
a recorded incident carries its scores but not the window they came from.
| `/api/stats` | the management API's `/stats` |
| `/api/sessions`, `/api/sessions/:ip` | `{ sessions }`, `{ session }` |
| `/api/actors`, `/api/actors/:fingerprint` | `{ actors }`, `{ actor }` |
| `/api/ioc` | `{ indicators }`; `?min_score=` |
| `/api/metrics` | Prometheus text; through a merged source, every sample labelled `sensor="<name>"` |
| `/api/fleet` | `{ fleet }`: every sensor's status, summary, drift and version skew. `404` with the reason when the source is one process with no sensor to describe |
| `/api/honeytokens` | `{ honeytokens }`: every planted token, without material. `404` with the reason when the source has no registry |

The shapes are the management API's; see [data shapes](../reference/data-shapes.md). A source that fails
answers `502` with the reason.

```text
$ curl -s http://127.0.0.1:9501/api/bootstrap
{"base":"","title":"hackerpot demo","instance":"demo","version":"0.1.0","sections":{"overview":true,"incidents":true,"statistics":true,"sessions":true,"actors":true,"intel":true,"fleet":false},"links":[],"source":"this process","redaction":{"credentials":true,"maskIp":false}}
```

---

## Operating limits

A busy honeypot is a firehose, and every open browser is a consumer of it. Three bounds keep a viewer
from costing the process more than it should:

- **`maxClients`** (16). Past it `/api/events` answers `503` with "this dashboard already has 16 live
  viewers"; the page keeps retrying and says why.
- **`maxEventsPerSecond`** (100, per viewer). Past it incidents are skipped for that viewer and, once the
  second is over and another incident arrives, it gets a `skipped` event with the count.
- **Lag.** When a viewer's socket stops draining, the server stops writing incidents to it and counts
  them; when it drains, the viewer gets a `lagged` event with the count. A viewer still stuck after 20
  seconds, or more than 5000 incidents behind, is disconnected (checked as incidents arrive), and its
  browser reconnects and reloads.

Heartbeat comments keep idle streams open through proxies. The dashboard subscribes to its source only
while somebody watches, so an idle dashboard holds no remote connection.

Behind nginx, the stream sends `X-Accel-Buffering: no`; a proxy that buffers responses some other way
must be told not to, or the feed arrives in lumps.

---

## It reports on what its source reads

A dashboard reads one source. Two honeypots with separate memory stores are two dashboards, each showing
half, unless one dashboard reads both through a [merged source](#several-sensors-at-once). Honeypots
sharing a Redis store show the whole deployment's incidents on either, but the live feed and the
engine-only gauges (`active_blocks`, `tracked_ips`) still come from the one process the dashboard
subscribes to.

The header names the instance (`instance`, defaulting to the hostname) and the source ("3 sources: eu-1,
eu-2, us-1"), and a merged dashboard says above every screen which sensors are not answering, so a
partial picture does not look like a whole one. Long-term aggregation across a fleet is still a job for
Prometheus and your log pipeline; the merged view is for reading what the sensors hold now.

And it shows what the store retains. A memory store holds a bounded number of hits and forgets them on
restart; "what happened last week" needs a [store](stores.md) that keeps last week.

---

## Related

- [Single sign-on](single-sign-on.md): OpenID Connect and forward auth, with roles from your identity provider
- [Embedding the dashboard](embedding.md): the same dashboard inside an admin page you already have
- [Management API](management-api.md): the REST and WebSocket API a remote source reads
- [Running many sensors](fleet.md): sensor identity, `/sensor`, the merged view and drift
- [Metrics](metrics.md): the exposition on the Threat intel screen
- [Incident triage](triage.md): status, owner, comments and suppressions on the Incidents screen
- [Threat model](../concepts/threat-model.md#exposure-of-the-management-api-and-the-dashboard): why the
  operator surfaces are bounded the way they are
- [Try it locally](../testing/try-it.md): the demo, with the dashboard on port 9501
- [The course](../course/index.md): the dashboard in a running example
