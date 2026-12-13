# Field mappings

One incident as CEF, LEEF, ECS and OCSF, field by field, and what each format does with hostile text.

← [Documentation](../index.md)

---

Every format here renders the same [incident](data-shapes.md#the-incident), and every one carries
attacker-written text: the path, the User-Agent, a captured shell command, and the detector summaries
that quote them back. Each is escaped for its own format and each free-text field is clipped (2048
characters by default, `maxFieldChars` in code), because a sink with a byte ceiling would otherwise
cut the whole record, and a JSON document cut short is not a shorter document but an unparseable one.

Redaction is not the formatter's job: each sink strips credentials on the way out with
`redactIncident` before formatting, so the formatters are pure and the same in every sink.

## Side by side

| Incident field | CEF | LEEF 2.0 | ECS 8.x | OCSF 1.x (Detection Finding) |
| --- | --- | --- | --- | --- |
| `timestamp` | `rt` (epoch ms) | `devTime` (epoch ms) | `@timestamp` | `time`, `finding_info.created_time` (epoch ms) |
| `id` | `externalId` | `externalId` | `event.id`, `hackerpot.id` | `finding_info.uid`, `metadata.uid` |
| `ip` | `src` | `src` | `source.ip`, `source.address` | `evidences[0].src_endpoint.ip`, `observables[0]` |
| `method` | `requestMethod` | `requestMethod` | `http.request.method` (HTTP); `network.protocol` (SSH, FTP, SMTP, Telnet) | `evidences[0].http_request.http_method` |
| `path` | `request` | `url` | `url.path` + `url.query`, `hackerpot.path` | `evidences[0].http_request.url.path` / `query_string` |
| `rawPath` | — | — | `url.original`, `hackerpot.raw_path` | `evidences[0].http_request.url.url_string` |
| `headers["host"]` | — | — | `url.domain` | `evidences[0].http_request.url.hostname` |
| `headers["user-agent"]` | — | `userAgent` | `user_agent.original` | `evidences[0].http_request.user_agent` |
| `headers["referer"]` | — | — | `http.request.referrer` | `evidences[0].http_request.referrer` |
| first detection | header *Signature ID*, header *Name* | header *Event ID*, `cat`, `reason` | `rule.id`, `rule.name`, `rule.description`, `message` | `finding_info.analytic`, `finding_info.title`, `message` |
| every detector | `cs1` (`cs1Label=detectors`) | `detectors` | `hackerpot.detectors`, `hackerpot.detections` | `finding_info.types`, `unmapped.detections` |
| `score` | — | `score` | `hackerpot.score` | `unmapped.score` |
| `totalScore` | `cn1` (`cn1Label=score`), header *Severity* | `totalScore`, `sev` | `event.risk_score`, `event.risk_score_norm`, `event.severity`, `hackerpot.total_score` | `risk_score`, `risk_level_id`, `severity_id`, `unmapped.total_score` |
| proof | — | `proof` | `tags: ["proof"]`, `hackerpot.proof` | `unmapped.proof` |
| `confidence` | — | — | `hackerpot.confidence` | `confidence_id`, `confidence_score` |
| `respondedWith` | `act` | `action` | `event.action`, `hackerpot.responded_with` | `unmapped.responded_with` |
| `rule` (policy) | — | `policyRule` | `hackerpot.policy_rule` | `unmapped.policy_rule` |
| `reason` | — | — | `event.reason`, `hackerpot.reason` | `finding_info.desc` |
| `downgradedFrom` | — | `downgradedFrom` | `hackerpot.downgraded_from` | `unmapped.downgraded_from` |
| `fingerprint` | — | `fingerprint` | `hackerpot.fingerprint` | `unmapped.fingerprint` |
| `enrichment` | — | — | `source.as.number`, `source.as.organization.name`, `source.geo.country_iso_code`, `hackerpot.ip_category` | `src_endpoint.autonomous_system`, `src_endpoint.location.country` |
| `body` (only with `include_body`) | — | `body` | `http.request.body.content` (HTTP), `hackerpot.capture` (protocols) | `evidences[0].data.body` |
| product | `hackerpot\|hackerpot\|<version>` | `OSQD\|HackerPot\|<version>` | `observer.type: honeypot`, `observer.product`, `observer.vendor`, `observer.version` | `metadata.product` |

The source port is not in any of them because an incident does not record one: a honeypot's
answer is about an address, and the port a scanner's kernel picked says nothing about it.

## Severity

All four derive severity from the address's cumulative score on CEF's 1–10 scale
(`round(totalScore / 5)`, clamped), so the formats never disagree about how bad an incident is:

| CEF / LEEF `sev` / ECS `event.severity` | OCSF `severity_id` | OCSF `risk_level_id` |
| --- | --- | --- |
| 1–3 | 2 Low | 1 Low |
| 4–6 | 3 Medium | 2 Medium |
| 7–8 | 4 High | 3 High |
| 9–10 | 5 Critical | 4 Critical |

## ECS

`event.kind` is `alert`: every incident is something a detector fired on. `event.category` is
`["intrusion_detection", "web"]` for HTTP and `["intrusion_detection", "network"]` for the protocol
honeypots; `event.type` is `["info"]`, with `"denied"` added when the response was a block.
`event.dataset` is `hackerpot.incident`, `ecs.version` is `8.11.0` (`ECS_VERSION`).

`threat.*` is filled only where a detector names a MITRE ATT&CK technique without stretching it:

| Detectors | Technique | Tactic |
| --- | --- | --- |
| `payload-injection`, `nosql-injection`, `crlf-injection`, `prototype-pollution`, `insecure-deserialization`, `ssrf-probe`, `web-shell`, `host-header-injection` | T1190 Exploit Public-Facing Application | TA0001 Initial Access |
| `scanner-signature`, `sensitive-file`, `decoy-path`, `ssh-scan`, `ftp-scan`, `telnet-scan` | T1595 Active Scanning | TA0043 Reconnaissance |
| `path-bruteforce` | T1595.003 Wordlist Scanning | TA0043 Reconnaissance |
| `credential-bruteforce`, `*-auth-bruteforce` | T1110 Brute Force | TA0006 Credential Access |

The list is short on purpose. A header anomaly or a replayed marker says something about a client,
not about a technique, and labelling it with the nearest one would put an analyst's pivot on a claim
nothing supports. Any other detector carries no `threat` block.

The `ElasticStore` writes a lossless variant with `schema = "ecs"`; see
[stores](../operations/stores.md#ecs-documents).

### The ECS log format

`[logging] format = "ecs"` renders every service log line as an ECS document, not only hits.
`kind` becomes `event.action`; a `hit` is `event.kind: alert` and every other kind `event`, with
`event.outcome: failure` on the `*-error` kinds; `ip`, `method` and `path` move to `source.ip`,
`http.request.method` and `url.path` (`network.protocol` for a protocol honeypot), and every other
field goes under `hackerpot.*` unchanged. `event.dataset` is `hackerpot.log`.

## LEEF

```
LEEF:2.0|OSQD|HackerPot|0.4.1|sensitive-file|^|devTime=1764583200000^src=203.0.113.7^sev=9^cat=sensitive-file^…
```

The attribute delimiter is declared in the header as `^`, which LEEF 2.0 allows, rather than left at
the tab default, so a tab inside a captured value cannot split an attribute. Escaping:

| Character | In the header | In an attribute value |
| --- | --- | --- |
| backslash | doubled | doubled |
| pipe | backslash-escaped (a bare pipe would close the field and shift every one after it) | kept |
| `^` | kept | `\^` (it would end the attribute and start a forged one) |
| `=` | kept | kept: QRadar splits on the delimiter first, then each attribute on its first `=` |
| CR, LF, tab | `\r`, `\n`, `\t` | `\r`, `\n`, `\t` (a raw newline would end the event and start a forged one) |
| other control characters | removed | removed |

`proto` is `HTTP`, or the protocol name for a protocol honeypot.

## OCSF

Class **Detection Finding** (`class_uid` 2004, category Findings, `activity_id` 1 Create,
`type_uid` 200401), schema version `1.3.0` (`OCSF_VERSION`).

Not HTTP Activity (4002), deliberately. HTTP Activity records traffic whether or not anything is
wrong with it; an incident is a verdict a detector reached about traffic, and only requests that
tripped something become incidents at all. Filing a verdict as activity would drop the analytic,
the severity and the confidence, which are the point. The request travels as the finding's
`evidences[0]` instead: `src_endpoint` and `http_request` for HTTP, `connection_info` for a
protocol honeypot. ATT&CK techniques from the table above appear as `finding_info.attacks`.
Fields OCSF has no attribute for go in `unmapped`, which is where the schema puts them.

## Where each format is available

| Format | syslog `format` | `[splunk]` / `[kafka]` `format` | `[logging] format` | `ElasticStore` | function |
| --- | --- | --- | --- | --- | --- |
| CEF | `cef` (default) | — | — | — | `cefFormat(hit)` |
| LEEF 2.0 | `leef` | — | — | — | `leefFormat(hit, options)` |
| ECS | `ecs` (`max_bytes` ≥ 2048) | `ecs` | `ecs` | `schema = "ecs"` | `ecsDocument(hit, options)`, `ecsFormat(hit, options)` |
| OCSF | `ocsf` (`max_bytes` ≥ 2048) | `ocsf` | — | — | `ocsfEvent(hit, options)`, `ocsfFormat(hit, options)` |
| native JSON | `json` | `json` (default) | `json` (default) | `schema = "native"` (default) | — |

Over syslog, the JSON formats are clipped field by field until the whole line fits `max_bytes`, so
what arrives is always a complete document; a ceiling below 2048 bytes is refused for them because
an ordinary incident's fixed fields alone come close to it.

## Related

- [Alert sinks](../operations/alert-sinks.md) — where each format is sent from
- [Data shapes](data-shapes.md) — the incident these render
- [Stores](../operations/stores.md#ecs-documents) — the ECS store layout
