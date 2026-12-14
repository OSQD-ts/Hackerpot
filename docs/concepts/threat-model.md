# Threat model

What hackerpot defends against, what it does not, and what it costs to be wrong.

← [Documentation](../index.md)

---

The short form, with the reporting address, is [SECURITY.md](../../SECURITY.md). This page
expands it: each threat, why it matters here, and where the defence lives.

## What hackerpot is, in security terms

A **deception and detection layer**: decoys that attract automated attacks, detectors that
recognise them, and responses that waste the attacker's time. It is **not a security
boundary**. It does not replace authentication, authorisation, input validation, patching
or a WAF, and nothing protected by those should depend on it. An attacker who avoids every
decoy should find nothing behind them that the decoys were protecting.

It is also not a high-interaction honeypot. It emulates responses and scripted shells; it
does not stand up real vulnerable services for an attacker to exploit.

## Two positions, two risks

| Position | What reaches it | The main risk |
| --- | --- | --- |
| **Standalone**, on its own address or ports | only unsolicited traffic | to the honeypot host itself |
| **Middleware**, in front of an application | real users | harming them: blocking a person, slowing a page, taking the app down |

Most of the design follows from taking the second row seriously.

## Where data flows, and where trust changes

Every arrow that crosses a `=====` line crosses a trust boundary. Everything on the left is
written by an attacker; everything on the right is read by an operator, a tool or somebody else's
platform. The threats below are named after the boundary they sit on.

```text
 UNTRUSTED                     |  THE HONEYPOT PROCESS                     |  OPERATORS AND DOWNSTREAM
                               |                                           |
 HTTP clients ---------------->| adapters -> normalise path -> detectors   |
   (path, query, headers,      |              |               (16 KB per   |
    body, traceparent,         |              v                value)      |
    X-Forwarded-For*)          |  honeytoken matcher -> score -> policy    |
                               |              |                -> guard    |
 SSH / FTP / SMTP / Telnet --->| emulators    v                -> action --|--> the attacker (responses)
   peers (bytes, logins,       | (scripted shell, nothing runs)            |
    commands)                  |              |                            |
                               |              v                            |
                               |   incident = scrub honeytokens,           |
                               |              redact, pseudonymise(opt.)   |
                               |              |                            |
=====================================================================================================
                               |              +--> stores (file, Redis, ES)|--> backups
 threat-intel feeds (HTTPS) -->| blocklist    +--> sinks: syslog/CEF/LEEF, |--> SIEM, Splunk, Kafka
 crawler range lists (HTTPS) ->| (never       |    ECS, OCSF, webhooks,    |--> chat, PagerDuty, Opsgenie,
 reputation answers <----------|  republished)|    paging, OTel logs/spans |    ServiceNow, Jira, collector
   (AbuseIPDB, GreyNoise)      |              +--> /ioc, STIX, TAXII, MISP |--> other organisations
 secret providers (Vault,  --->| config + secrets (references resolved)    |
   AWS, GCP, Azure, files)     |              |                            |
=====================================================================================================
                               | management API (keys, scopes, mTLS) <-----|--- operators, scripts, fleet
                               | dashboard (OIDC, forward auth, Basic) <---|--- people, via an IdP or a proxy
                               | operator log (hash chain) --------------->|--> syslog anchor
                               | policy history (four-eyes) <--------------|--- approvers
                               | triage, suppressions <--------------------|--- analysts, admins
```

`*` `X-Forwarded-For` is believed only with `trust_proxy` on. The second boundary is the one most
of the operator features sit on: what the honeypot hands out must be escaped, redacted and bounded
for its reader. The third is the one an attacker who reaches the network inside your perimeter
would try: every operator surface authenticates, scopes and logs.

## Defended against

### Blocking a real visitor on accumulated suspicion

In middleware mode a block needs proof: a replayed honeytoken, a hidden trap, a protocol
violation no client stack emits, a self-declared attack tool, or a refuted crawler claim.
Without it the request is tarpitted and nothing is blocklisted. Refusals are counted
(`hackerpot_downgrades_total`) and a spike is raised by the audit. See
[the proof guard](the-guard.md).

The false-positive suite (`tests/false-positives.test.ts`) runs real browser and API-client
traffic, static assets, OAuth redirects, proxied requests with internal addresses in
`X-Forwarded-For`, and queries that merely resemble payloads (`union station`,
`drop off locations`) through every default detector, over real HTTP, and fails if anything
fires. A detection there is treated as a bug in the detector.

### The honeypot taking the application down

Middleware fails open: an internal error is reported and the request continues to your
routes. Every detector, store call, enricher, webhook, alert sink and subscriber is
failure-isolated. Asynchronous detectors run under a deadline. Stores that sit on the
request path (Redis, Elasticsearch) have command timeouts, because a promise that never
settles never reaches the handler that would have degraded it. See
[adapters](../integration/adapters.md#failing-open).

### Path spelling used to evade decoys

Paths are decoded exactly once, backslashes normalised, duplicate slashes collapsed and dot
segments resolved before any detector matches. The raw spelling is kept for
`target-integrity`, which reports targets spelled to evade. Prefix decoys match only at a
`/` or `.` boundary.

### Allowlist bypass by address spelling

Addresses are compared by value: IPv4-mapped IPv6, compressed and expanded IPv6 and letter
case all match the same entry. An entry that cannot be matched at runtime is a startup error.

### Address spoofing through `X-Forwarded-For`

Ignored unless `trust_proxy` is on, and a forwarded value must parse as an IP address.
Enable it only behind a proxy that overwrites the header. See
[the client IP](../integration/client-ip.md).

### Crawler impersonation

Forward-confirmed reverse DNS and operator-published address ranges. A refuted claim is
proof; a DNS timeout proves nothing. Range lists are fetched over HTTPS, capped in size and
refused whole if they contain a block wider than any crawler owns. See
[verification](../detection/verification.md).

### Memory exhaustion

A honeypot is fed at a rate the attacker chooses, so every structure keyed by client input
has a ceiling: per-address activity, fingerprints, port-scan state, authentication
failures, webhook dedupe, audit campaign paths, blocklist entries, score caches, store
retention. Query parameters past 256 are not inspected, and a request that sends more is
flagged. The file store streams its log rather than loading it, so a log the attacker
inflated cannot stop the process from starting.

### CPU exhaustion through detection

Regex signatures are linear and matched against bounded input (16 KB per value by
convention). Values containing none of the characters a payload needs skip the payload
patterns entirely. `npm run bench:guard` holds the request path to budgets in CI.

### Connection exhaustion

`hardenHttpServer` sets a 20 s headers deadline, a 30 s request deadline, a 5 s keep-alive,
a 60 s socket timeout and a 10,000-connection cap. The protocol listeners cap concurrent
connections and session lifetime. `tarpit`, `drip-feed` and `large-payload` cap concurrency
and degrade to an immediate answer at capacity, so a flood cannot turn retaliation into a
self-inflicted denial of service.

### Alerting used as an amplifier

Webhooks deduplicate per address, throttle per hook, cap deliveries globally and in flight,
and send a summary of what they held back. Audit anomalies have a per-check cooldown. The
syslog sink drops rather than queues. See [webhooks](../operations/webhooks.md).

### Injection into logs, alerts and metrics

Every captured value is escaped for the sink it reaches: text log lines, Slack and Discord
messages (mentions neutered, link previews off), syslog and CEF (one message is always one
line), Prometheus label values. Captured shell commands cannot forge log lines.

### Leaking captured credentials

Webhook payloads and the dashboard redact by default: credential headers, secret-named
headers and body fields, and those values wherever detectors quoted them. `hackerpot config`
redacts secrets from the printed configuration. Service-token secrets are compared in
constant time and never logged.

### The stored data as a liability

What a honeypot keeps is a list of who probed this host, with what and from where, held for
weeks and copied into backups. Off by default and opt-in each: `[privacy] pseudonymize`
replaces addresses with keyed tokens in everything persisted (and, optionally, in syslog and
webhooks); `retention` bounds every store by age as well as count; `[store.file] encrypt`
seals each line of the hit log with AES-256-GCM, so a stolen disk or a backup does not hand the
log over. Access and erasure requests reach every store and the running process's memory. What
these do not cover, the blocklist and the process log among them, is listed in
[privacy and data governance](../operations/privacy.md#what-pseudonymisation-does-not-cover).
None of it protects against an attacker on the running host, who can read the keys the way the
service does.

### Exposure of the management API and the dashboard

The management API binds loopback by default, requires an API key on everything but
`/health`, and rate-limits failed authentication per peer. The dashboard is a separate
listener, refuses to bind beyond loopback without authentication, checks the `Host` header
against DNS rebinding, and runs under a strict CSP. See the
[management API](../operations/management-api.md).

### One customer reading another's incidents

On an installation serving several customers, a reader bound to tenants (a management key with
`tenants`, a dashboard person mapped to tenants) reaches only incidents their tenants' sensors
stamped. The tenant comes from the sensor's configuration, never from a request, so an attacker
cannot file an incident under another customer. The binding is checked once, beside the key's
scope: a route not marked as filtering tenants refuses a bound key, so a handler added later fails
closed instead of answering every tenant. The operator log, the engine's controls and the shared
saved filters are refused to bound readers, and an erasure is refused when it would reach another
tenant's records. Scores and blocks inside one process are shared across its tenants; run a process
per tenant where they must not meet. See
[multiple customers on one installation](../operations/multi-tenancy.md).

### A poisoned threat-intel feed

Feeds must use HTTPS, are size- and entry-capped, never override the allowlist, expire, and
by default cannot reach the firewall enforcer. An address ingested from a feed is never
republished on this honeypot's own `/ioc`, so poison cannot spread from one honeypot to the
next. See [threat intel](../operations/threat-intel.md).

### Command injection through firewall enforcement

The enforcer runs an argv array through `execFile` with no shell, and substitutes only an
address that `net.isIP` validated. Spawn rate is capped. See
[firewall enforcement](../operations/firewall.md).

## The operator surfaces

The features above the request path (keys, sign-on, sinks, exports, fleet, triage, paging, policy
changes, secrets, traces, honeytokens, reputation, tenants) do not decide who gets blocked, but each
one either hands captured attacker text to a reader or lets somebody change what the honeypot does.
Each subsection gives the threat, the defence and the risk that remains.

### At a glance (STRIDE)

| | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
| --- | --- | --- | --- | --- | --- | --- |
| Management API and scoped keys | key theft; mTLS adds a second factor | — | key names in the operator log | `incidents:read` exposes captured data | refusal throttle | unmapped routes need `admin` |
| Dashboard sign-on | forged token, forged proxy headers | — | `onAccess`, operator log | session cookie scope | sign-in caps | role kept until the session ends |
| Operator log | — | hash chain; truncation needs the syslog anchor | the point of it | refusal sources only | guess summaries | — |
| Alert, SIEM and paging sinks | — | log and markup injection | — | credentials, honeytokens, addresses | caps, queues, drop not block | — |
| Intel export | spoofed source via `trust_proxy` | poisoned feeds not republished | — | the sensor's view, to other organisations | caps | — |
| Fleet dashboard | a compromised sensor's rows | — | sensor stamp from config | source keys | per-source deadline | — |
| Triage and suppressions | — | a broad suppression hides alerts | operator log | — | linear matcher, caps | cannot weaken the guard |
| Policy changes | one person, two names | diff line forgery | versions, proposer, approvers | — | 20 proposals | four-eyes |
| Secrets | — | — | `secrets.rotate` entries | values in errors | refresh keeps the old value | — |
| Traces | grafted `traceparent` | — | — | paths, addresses to the collector | own queue | — |
| Honeytokens | — | — | use counts | material in incidents | one walk per value | — |
| Reputation | — | — | — | addresses sent to a third party | off the request path, quotas | never proof |
| Tenants | tenant from a request | — | — | one tenant reading another | shared scores | bound keys fail closed |

### Scoped management keys

**Threat.** A key leaks (shell history, a pasted config, a CI log) and opens everything, or a route
added later is reachable by every key.

**Defence.** Named keys carry scopes and an expiry, may be stored as their SHA-256, are swapped on
`SIGHUP` so revocation needs no restart, and are named (never shown) in the operator log. A route
that declares no scope needs `admin`. Refusals are counted by reason and throttled per peer.

**Residual.** The unnamed `api_keys` entries are full access and indistinguishable in the log; give
people named keys. `incidents:read` reads captured credentials as the dashboard does, so a reporting
key with it is as sensitive as an admin's.

### TLS and client certificates

**Threat.** The key and the captured data cross a network in clear; a forged client certificate
falls through to the key check.

**Defence.** TLS 1.2 floor; a certificate that does not verify is refused, never treated as absent;
by default a certificate is needed in addition to the key. Certificates reload without dropping
the listener, and a half-written rotation keeps the old one.

**Residual.** Bound beyond loopback without TLS the API starts with a warning, not a refusal, for
overlay networks and sidecars. The same applies to `[[dashboard.sources]]` URLs written as `http://`.

### Operator log

**Threat.** Someone with access to the host edits the record of what was changed, or a guessing run
floods it until the real entries rotate out.

**Defence.** A hash chain (`hackerpot oplog verify`) shows an edited, inserted, removed or reordered
entry. Refusals past ten a minute are summarised in one entry. With `syslog = true` every entry and
its hash also reach a collector.

**Residual.** A chain cannot show that its newest entries were cut off; only a copy elsewhere (the
syslog anchor) can. A failed write is logged as `oplog-error` and the action still happens, so a full
disk loses entries rather than stopping administration.

### Dashboard single sign-on and forward auth

**Threat.** A forged or replayed ID token, a token minted for another client, a login CSRF, or a
request that walks around the authenticating proxy with its own identity headers.

**Defence.** Authorization code flow with PKCE, state and nonce; signature against the provider's
JWKS with an algorithm allowlist (no `none`, no HMAC); `iss`, `aud`, `azp`, `exp`, `nbf` checked;
server-side sessions in a `__Host-` cookie with idle and absolute lifetimes; CSRF tokens on writes.
Forward-auth headers are believed only from `trusted_proxies`, and a request from anywhere else is
refused rather than treated as anonymous.

**Residual.** The role is read at sign-in: somebody removed from the admins' group stays one until
`session_max_ms`. Forward auth trusts the proxy completely: anything that can send from its address,
or a proxy that passes a client's identity header through instead of replacing it, is anybody.

### Alert, SIEM and paging sinks

**Threat.** Attacker text forges a log line, a CEF field, a chat mention, a Jira macro or a
ServiceNow markup block; a burst of incidents pages a person three hundred times; a credential or a
planted token reaches a third party.

**Defence.** Every value is escaped for its format (one syslog message is one line, CEF and LEEF
headers and extensions escaped, JSON formats clipped field by field so a record cut to `max_bytes`
stays valid JSON); paging carries no body or headers and strips controls and bidirectional
overrides; credentials are redacted and honeytoken material scrubbed before any sink sees the
incident; every sink has a queue that drops, a deadline, and a cap (`max_per_hour` with one summary
for paging).

**Residual.** An attacker can spend the paging cap for an hour with distinct sources, after which
the summary is the only page. Clipping loses the tail of long paths and bodies in the SIEM copy; the
store keeps the full incident. How a SIEM parses an escaped value is the SIEM's concern.

### Threat-intel export

**Threat.** The sensor's exports carry hearsay (a peer's feed) under this sensor's name, or an
address the attacker chose, to every platform that trusts it.

**Defence.** STIX, TAXII, MISP and `/ioc` are built from recorded hits only; feed-ingested addresses
never produce one. Dates and confidences are bounded so a hostile timestamp cannot break the export.

**Residual.** With `trust_proxy` wrongly on, a forged `X-Forwarded-For` puts a victim's address in
the export. An attacker probing from a shared address (a carrier NAT, a cloud egress) gets that
address listed for everybody behind it; publish with a TLP and an expiry that reflect this.

### Fleet

**Threat.** An incident claims another sensor; one compromised sensor feeds the fleet dashboard
false rows; a source key leaks.

**Defence.** The sensor identity comes from configuration, never a request. Each source has its own
key, read-only use, a deadline and a row cap, and every row says where it came from; scores take the
highest, never the sum.

**Residual.** The fleet dashboard believes what each source answers. A compromised sensor can show
invented incidents, under its own name, and its attacker-written strings are rendered by the
dashboard's escaping like everybody else's. Give each source a key that cannot write.

### Triage and suppressions

**Threat.** A suppression silences alerting for real attacks; a pathological glob slows every hit.

**Defence.** Suppressions are applied after detection, scoring and the policy: a suppressed hit is
still recorded, scored and answered, and it cannot weaken the proof guard or stop a block. A hit is
suppressed only when every detection on it is covered. Creating one needs `admin` (dashboard:
admin, the `suppress` control and authentication on), requires a reason and an expiry of at most
`max_suppression_days`, and is written to the operator log. The path matcher is linear in the path
and refuses paths over 8,192 characters; at most `max_suppressions` are live.

**Residual.** An admin can still hide a detector's alerts on `*` for up to 90 days (365 at most),
and the incidents are only visible with **Show suppressed**. Review the suppression list with the
operator log. Matching cost grows with the number of live suppressions times the path length.

### Controlled policy changes

**Threat.** One person makes a change alone; a proposal's diff shows an approver something other
than what goes live.

**Defence.** Four-eyes approval compares names across surfaces, case- and space-insensitive; shared
identities (Basic auth, tokens, certificate-only keys) cannot approve, and startup says when two
distinct identities do not exist. Every applied policy is a version with its proposer and
approvers, and rollback is one call. Rule ids are printed JSON-escaped in diffs and the order line,
so an id containing a newline or a Unicode line separator cannot forge a diff line.

**Residual.** The rule is "one name, one person": somebody with two names (a named key and a
sign-on account under another name) can approve their own change, and two colluding approvers can
apply anything. The policy file on disk is outside this flow; whoever can edit it and send
`SIGHUP` changes the policy (see [runtime changes](../operations/runtime-changes.md#the-policy-and-the-file)).

### Secrets providers

**Threat.** A secret leaks through an error message, a log line, `hackerpot config`, or a
world-readable file; a failed refresh takes a credential away mid-run.

**Defence.** Values are never logged, printed or put in an error: errors carry the key, the provider,
the HTTP status and the provider's own code, and a malformed reference names the bad path segment by
position, never its text. `hackerpot config` prints references as written. A `file:` reference warns
when other users can read the file. A refresh that fails keeps the value in use. Each rotation is in
the operator log by key name.

**Residual.** Resolved values live in the process's memory for as long as they are used, and a
provider's own credential (a Vault token, an AppRole secret id) is a literal, a file or a variable.
Anybody who can edit the configuration can point a `url` key at `file:` and read that file into the
process; the configuration is trusted.

### Traces

**Threat.** An attacker grafts the honeypot's spans into a trace of their choosing; spans carry a
planted token or a pseudonymised address in clear to the collector.

**Defence.** A `traceparent` is continued only from `trust_traceparent_from` (management: only
after authentication); anyone else's is kept as an attribute when well-formed and ignored otherwise.
The root span's `url.path` is masked for honeytoken material as the stored incident is, and with
`[privacy] scope` including `"sinks"` every `client.address` is a pseudonym. Session spans carry no
command or credential. Spans have their own bounded queue.

**Residual.** `url.path` is otherwise the attacker's path, as written; the collector should be
treated like the SIEM it feeds.

### Honeytokens

**Threat.** The incident that proves a token was used becomes the place the token leaks from (the
store, a SIEM, a page, a span), or a planted token is never noticed.

**Defence.** The registry keeps material only in its own file (mode `0600`, sealed with the
file-store key when one is set); everything else names a token by fingerprint. When a hit matches,
every copy of every live token's material is masked anywhere in the method, path, raw path, body,
header names and values, detection summaries and metadata, shadow detections and the trace root.
Matching does not grow with the number of tokens.

**Residual.** Each value is scanned to its first 16 KiB. A token deeper in a large body is not
detected, and since masking runs when a hit matches, it is not masked either if nothing else on the
request matched. Bearer tokens are found by their shape; a token copied into a different shape is
not.

### Reputation lookups

**Threat.** A third-party lookup slows or decides requests; the lookup leaks more than it should.

**Defence.** Lookups run after an incident is recorded, from a cache with deadlines, quotas and a
bounded queue; a verdict is never proof, its score bump is capped, and a block it alone would cause
is decided again without it. Only the verdict is stored, never the address asked about. Private,
loopback and documentation addresses are never sent.

**Residual.** Every looked-up source address is sent in clear to AbuseIPDB or GreyNoise, with
pseudonymisation on or off: those providers learn which addresses probed you and when. Many distinct
sources spend the daily quota, after which incidents go unannotated until it renews.

### Tenants

See [one customer reading another's incidents](#one-customer-reading-anothers-incidents). The
residual stays: scores, blocks and the activity window are shared inside one process, so an attacker
probing tenant A starts with a score at tenant B.

### FIPS mode and compliance evidence

**Threat.** The setting is read as a certification, or the evidence pack leaks what it describes.

**Defence.** FIPS mode refuses algorithms outside the approved set (EdDSA ID tokens among them) and
checks that the provider is FIPS-capable; [what it does not do](../operations/fips.md#what-it-does-not-do)
is listed. The compliance report names keys by name, encryption keys by key id and URLs by scheme
and host, never a secret or an address, and is read-only and offline by default.
The evidence bundle lists keys by name and a fingerprint of their digest, is scrubbed of every
secret value the config holds before it is hashed, and is signed, so an edit after the fact (by the
operator included) fails `hackerpot report evidence verify` with the auditor's copy of the public key.

**Residual.** FIPS mode does not validate OpenSSL or govern other code in the process. The report
still describes the deployment's layout (hosts, listeners, what is plaintext); treat it as internal. A bundle signed with an HMAC key proves nothing to somebody who does not hold the key.

## How the parsers are tested against hostile input

Every parser and emulator on the first boundary, and every formatter on the second, runs under a
seeded fuzzer: HTTP evaluation and path normalisation, the SSH, FTP, SMTP and Telnet emulators and
the shell, the configuration reader, the honeytoken matcher, the suppression glob, the dashboard
query language, the SIEM formats and syslog framing, the policy diff, secret references, and STIX
and MISP export. Each property is checked on every input: nothing throws past its documented
boundary, nothing hangs, no input is super-linear, and outputs keep their invariants (one line, valid
JSON, no token material, no repeated secret). A short run is part of `npm test`; a longer one runs
nightly. See [fuzzing](../testing/fuzzing.md).

## Out of scope

- **An attacker who avoids the decoys.** Detection is of automated probing and known attack
  shapes. A careful human who requests only real pages and sends no payload is not what
  this finds.
- **Distributed low-and-slow traffic.** One request per address per hour from a large pool
  defeats every per-address signal by construction. The audit's campaign check sees some of
  it in aggregate, and nothing more.
- **Signature accuracy over time.** Scanner User-Agents, exploit paths and crawler ranges
  describe populations that change. Keep the package updated, and trial retuned detectors in
  [shadow mode](../detection/shadow-mode.md).
- **Retaliation.** Response actions waste an attacker's time and resources on connections
  they opened. Nothing here reaches out to an attacker's infrastructure.
- **The host it runs on.** Isolate a standalone honeypot from anything valuable. The
  interactive SSH, FTP and Telnet shells are scripted and execute nothing, but the listeners
  are internet-facing code. The compose file drops every capability, mounts the root
  filesystem read-only and caps memory and processes for that reason.

## What it costs to be wrong

| Mistake | Cost | Mitigation |
| --- | --- | --- |
| a real visitor blocked | lost customer, support ticket, and every later request refused | proof guard; allowlist; `downgrade-spike` |
| a real visitor tarpitted | seconds of latency on one request | thresholds; replay your logs first |
| `trust_proxy` wrongly on | attackers choose their address, impersonate your allowlist, get victims blocked | off by default; enable only behind an overwriting proxy |
| `trust_proxy` wrongly off behind a proxy | every visitor shares the proxy's address and score, and the proxy is eventually blocked | read [the client IP](../integration/client-ip.md) |
| the management API exposed | captured attacker data, including credentials, to anyone | loopback default; keys required |
| the pseudonym key lost or leaked | lost: old tokens can no longer be looked up; leaked: tokens can be checked against guessed addresses | keep it in the environment or a secret mount; rotate by changing it, which starts every address over |
| a feed enforced | someone else decides your firewall rules | `enforce = false` default |
| forward auth reachable around the proxy | anyone who sends the identity headers is whoever they name | `trusted_proxies` required; bind where only the proxy reaches |
| a suppression too broad | a detector's alerts on real attacks go quiet until it expires | admin only, reason and expiry required, operator log |
| reputation lookups on | AbuseIPDB and GreyNoise learn which addresses probed you | off by default; private addresses never sent |
| an attack missed | nothing, beyond what you already had | this is a detection layer; keep your real defences |

## Reviewing a new feature

Answer these in the pull request. A "no" is not a veto, but it belongs under the feature's
residual risk on this page.

**Input from the first boundary**

- [ ] Every value it reads from a request or a peer has a length or count cap, and the cap is
  enforced before any work that grows with the value.
- [ ] Its matching is linear: no backtracking regex on attacker text, no nested loop over two
  attacker-sized inputs. `npm run bench:guard` covers it if it runs on the request path.
- [ ] It cannot throw out of the request path, hang, or wait on the network while a request waits.
- [ ] It has a fuzz target, or extends one, with the properties it promises written as checks.

**Output across the second boundary**

- [ ] Every attacker-written value it emits is escaped for its format (one line per log message,
  valid JSON, no markup the reader renders) and clipped without breaking that format.
- [ ] It goes through the incident after redaction, honeytoken scrubbing and, where `[privacy]`
  says so, pseudonymisation; it does not read the request directly.
- [ ] Anything it sends to a third party is listed here as a disclosure, with what turns it off.
- [ ] It has a queue that drops rather than blocks, a deadline and a cap, and its losses are counted.

**Operator surfaces, the third boundary**

- [ ] A new management route declares its scope; a new dashboard action declares its role and
  control; neither is reachable by a tenant-bound reader unless it filters by tenant.
- [ ] Every change it makes is written to the operator log under the actor's name, without secrets
  or captured text.
- [ ] Secrets it reads take references, never appear in a log, an error or `hackerpot config`, and
  say whether a rotation applies without a restart.
- [ ] It changes nothing about who gets blocked, or it goes through the proof guard.
- [ ] Its defaults are off or safe, and its startup line says how it is bounded.

## Reporting a vulnerability

Email **platosz.michal@gmail.com** with `[hackerpot]` in the subject, and do not open a
public issue for anything exploitable. See [SECURITY.md](../../SECURITY.md).

## Related

- [The proof guard](the-guard.md) · [Design decisions](../design/decisions.md)
- [The client IP](../integration/client-ip.md) — the highest-consequence setting
- [Privacy and data governance](../operations/privacy.md) — what is kept, for how long, and how to remove it
- [Multiple customers on one installation](../operations/multi-tenancy.md) — tenant isolation
- [Fuzzing](../testing/fuzzing.md) — the parsers and emulators under hostile input
