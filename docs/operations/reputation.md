# Reputation lookups

What AbuseIPDB and GreyNoise say about a source, attached to its incidents as context, never as evidence.

← [Documentation](../index.md) · [Operations](index.md)

---

An analyst reading an incident usually wants to know whether the address is a known scanner, a
research crawler or somebody new. `[reputation]` asks AbuseIPDB and GreyNoise, read-only, with
API keys you configure, and attaches the answer to the address's incidents.

It is built around three refusals:

- **Never on the request path.** A lookup is asked for after an incident is recorded and answered
  later. While a request is evaluated only a verdict already in the cache is read. A provider that
  is slow, down or out of quota costs nothing but the annotation.
- **Never proof, never a block.** A verdict is not a detection, so it can never make an incident
  `certain` or get past the [proof guard](../concepts/the-guard.md). Its optional score bump is
  capped, and a block those points alone would cause is decided again without them.
- **Only the verdict is kept.** What is stored is the classification and a few fields of each
  provider's answer, never the address asked about, so a
  [pseudonymised](privacy.md#pseudonymisation) store stays pseudonymised. Private, loopback and
  documentation addresses are never sent.

## Turning it on

```toml
[reputation]
enabled = true
score_bump = 0              # points a "malicious" verdict adds; at most 5

[reputation.abuseipdb]
enabled = true              # key from ABUSEIPDB_API_KEY
daily_quota = 1000          # our own limit, below the plan's

[reputation.greynoise]
enabled = true              # community API; key optional (GREYNOISE_API_KEY)
edition = "community"       # or "enterprise", which needs a key
```

`enabled = true` with no provider enabled, AbuseIPDB without a key, or GreyNoise enterprise
without one is refused at startup. Every key is in
[configuration](../reference/configuration.md#reputation); changing the section needs a restart.
Keys are redacted from `hackerpot config` and the startup line like every other secret.

## What an incident carries

```json
"reputation": {
  "verdict": "malicious",
  "checkedAt": "2026-12-13T10:04:11.000Z",
  "sources": [
    { "provider": "abuseipdb", "verdict": "malicious", "score": 100, "reports": 412, "usage": "Data Center/Web Hosting/Transit", "country": "NL" },
    { "provider": "greynoise", "verdict": "malicious", "classification": "malicious", "noise": true, "riot": false }
  ],
  "scoreBump": 2
}
```

`verdict` is the worst of the providers' readings: `malicious`, `suspicious`, `benign` or
`unknown`. AbuseIPDB reads `malicious` at a confidence of `malicious_at` (75) and `suspicious` at
`suspicious_at` (25). GreyNoise reads `benign` for a known business service (RIOT) or a benign
classification, `malicious` for a malicious one, and `suspicious` for an address seen scanning
the internet. `scoreBump` is present only when the verdict added points.

Where it shows up:

- **The first incident from an address** is recorded before the answer arrives. The verdict is
  written into that stored record afterwards where the store can update one (the memory store, and
  a composite holding one); the file, Redis and Elasticsearch stores keep the record as written.
- **Every later incident** from the address carries the cached verdict from the start.
- The **dashboard**'s incident detail shows each provider's reading, the service log's `hit` line
  a one-phrase summary (`malicious: AbuseIPDB 100% (412 reports)`), chat webhooks a `reputation:`
  line, and the [SIEM formats](../reference/field-mappings.md) `hp.reputation` (ECS) and
  `reputation` (native JSON).

## The score bump

`score_bump` (default 0) is added to an incident's score when the cached verdict is `malicious`,
and only to a request something else already flagged: a verdict alone never makes an incident.
Three bounds hold it:

1. It is at most 5 (`MAX_REPUTATION_SCORE_BUMP`); a larger value is refused.
2. If the policy chooses `block` and would not have chosen it without the bump, the decision
   without the bump is used, with the reason `Reputation points alone may not cause a block.`
3. It is never a detection, so `blockRequiresProof` treats a reputation-backed block like any other
   unproven one.

## Bounds

| | Default | |
| --- | --- | --- |
| `cache_size` | 10000 | verdicts held, least recently used dropped first; at most 100000 |
| `ttl_seconds` | 86400 | how long an answer is kept |
| `negative_ttl_seconds` | 21600 | how long "no provider has seen it" is kept |
| `timeout_ms` | 5000 | per lookup, per provider |
| `max_pending` | 200 | lookups waiting for one of four slots; past it new ones are dropped and counted |
| `requests_per_minute` | 30 / 10 | per provider (AbuseIPDB / GreyNoise) |
| `daily_quota` | 1000 / 50 | per provider, per UTC day; 0 leaves only the provider's own |

An address being looked up is asked about once however many incidents it causes; one whose lookup
failed is not asked again for a minute. When a daily quota is spent, or a provider answers 429 or
reports its remaining quota at zero, that provider is paused until the quota renews, and the
service logs one `warning` when it stops and one when it resumes. A failing provider logs
`reputation-error` with its name and the reason. A privacy erasure forgets the address's cached
verdict.

## In code

```ts
import { HoneypotEngine, ReputationService, abuseIpdbProvider, greyNoiseProvider } from "@osqd/hackerpot";

const reputation = new ReputationService({
  providers: [
    { provider: abuseIpdbProvider({ apiKey: process.env.ABUSEIPDB_API_KEY! }), limits: { dailyQuota: 1000 } },
    { provider: greyNoiseProvider(), limits: { requestsPerMinute: 10, dailyQuota: 50 } },
  ],
  scoreBump: 2,
  onNotice: (message) => console.warn(message),
});

new HoneypotEngine({ reputation });
```

`reputation` takes anything with `peek(ip)`, `scoreBump(verdict)` and `request(ip, onResult)`
(`ReputationLookup`), so a lookup of your own fits the same slot and the same caps.

## Related

- [Threat intel](threat-intel.md) — other honeypots' feeds, which may block; reputation never does
- [The proof guard](../concepts/the-guard.md) — why a third party's opinion is not proof
- [Privacy and data governance](privacy.md) — pseudonymisation and erasure
- [Data shapes](../reference/data-shapes.md#the-incident) — the `reputation` field
