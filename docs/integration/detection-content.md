# Detection content

Ready-made rules for Microsoft Sentinel and Google Security Operations, over the records the
`[sentinel]` and `[chronicle]` sinks send.

← [Documentation](../index.md) · [Integration](index.md)

---

> **These are starting points, not finished detections.** They are written against the exact
> record shapes the sinks send and they deploy as they are, but every threshold, window and
> severity is a guess about traffic that is not yours. Run each one over a few days of your own
> data (a Sentinel query, a Chronicle retrohunt) and tune it before it pages anybody.

What ships, in [`integrations/`](../../integrations/sentinel/README.md) beside the package:

| | Microsoft Sentinel | Google SecOps (Chronicle) |
| --- | --- | --- |
| Table or schema | [`dcr-table.json`](../../integrations/sentinel/dcr-table.json): the `HackerPot_CL` table and its Data Collection Rule | UDM, no setup |
| Proof-guarded hit | [`proof-guarded-hit.json`](../../integrations/sentinel/rules/proof-guarded-hit.json) | [`hackerpot_proof_guarded_hit.yaral`](../../integrations/chronicle/rules/hackerpot_proof_guarded_hit.yaral) |
| Honeytoken use | [`honeytoken-use.json`](../../integrations/sentinel/rules/honeytoken-use.json) | [`hackerpot_honeytoken_use.yaral`](../../integrations/chronicle/rules/hackerpot_honeytoken_use.yaral) |
| Credential stuffing on the emulators | [`protocol-credential-stuffing.json`](../../integrations/sentinel/rules/protocol-credential-stuffing.json) | [`hackerpot_protocol_credential_stuffing.yaral`](../../integrations/chronicle/rules/hackerpot_protocol_credential_stuffing.yaral) |
| Block push activity | [`blockpush-events.json`](../../integrations/sentinel/rules/blockpush-events.json) | [`hackerpot_blockpush_event.yaral`](../../integrations/chronicle/rules/hackerpot_blockpush_event.yaral) |

The sinks themselves are configured in [Alert sinks](../operations/alert-sinks.md):
[Microsoft Sentinel](../operations/alert-sinks.md#microsoft-sentinel) and
[Google SecOps (Chronicle)](../operations/alert-sinks.md#google-secops-chronicle). The block push
rules need `[oplog] ship = true`, which sends operator-log entries to these sinks beside the
incidents.

Every string field is attacker-written or attacker-influenced, as in every sink: render it as
text in a workbook or a case, never as markup. With `[privacy] scope` including `"sinks"` the
source address is a pseudonym token, and with `mask_ip` it is a network; the rules group on it
either way, and an entity mapping on a token is a token.

## Microsoft Sentinel

### The table

One row per event, in stream `Custom-HackerPot_CL` of the Data Collection Rule, landing in
`HackerPot_CL`:

| Column | Type | Holds |
| --- | --- | --- |
| `TimeGenerated` | datetime | When the incident or the operator-log entry happened |
| `Kind` | string | `hit` for an incident, `oplog` for an operator-log entry |
| `IncidentId` | string | The incident id |
| `SrcIp` | string | The source address, its network (`mask_ip`), or its pseudonym token |
| `Method` | string | The HTTP verb, or `SSH`, `FTP`, `SMTP`, `TELNET` for a protocol honeypot |
| `Path` | string | The request path, or what a protocol honeypot recorded in its place |
| `Protocol` | string | `http`, `ssh`, `ftp`, `smtp` or `telnet` |
| `Detectors` | dynamic | Detector ids that fired |
| `Reasons` | dynamic | Each detection's one-line summary |
| `Score` | int | This request's points |
| `TotalScore` | int | The source's running score after it |
| `Proof` | bool | A detection carried proof: a proof-guarded hit |
| `Fingerprint` | string | The actor fingerprint |
| `HoneytokenId`, `HoneytokenKind` | string | The planted token that was used, when one was |
| `Sensor`, `Site`, `Tenant` | string | The sensor's identity |
| `Action`, `Actor`, `Target` | string | An operator-log entry: `blockpush.push`, who, and the address or network |
| `Record` | dynamic | The whole record in the sink's configured `format` |

### Deploying

1. Deploy [`dcr-table.json`](../../integrations/sentinel/dcr-table.json) into the workspace's
   resource group, with the workspace's resource id and a Data Collection Endpoint's. It creates
   the table and the rule, and outputs the rule's immutable id and the stream name.
2. Give the app registration HackerPot signs in as the **Monitoring Metrics Publisher** role on
   the rule, and put the immutable id, the stream and the endpoint's logs ingestion URL in
   `[sentinel]`.
3. Deploy each analytics rule with `workspace=<name>`. The rule id is derived from the workspace
   and the rule, so deploying again updates the rule rather than adding a second.

The [README](../../integrations/sentinel/README.md) has the `az` commands.

### The rules

| Rule | Fires on | Severity | Runs | Tuning |
| --- | --- | --- | --- | --- |
| Proof-guarded hit | `Kind == "hit"` and `Proof == true`, one alert per source, sensor, site and tenant | High | every 5 min over 10 min | `minTotalScore`, `ignoredDetectors` at the top of the query |
| Honeytoken used | `HoneytokenId` set, or the `honeytoken` detector fired | High | every 5 min over 10 min | none: a token use is always worth a look; group by `HoneytokenId` to see which planting leaked |
| Credential stuffing on the emulators | `*-auth-bruteforce` detectors on `ssh`, `ftp`, `telnet`, `smtp`: `minSources` distinct sources on one protocol and sensor, or one source on `minProtocols` protocols | Medium | every 15 min over 1 h | `minSources` (10), `minProtocols` (2), the query period |
| Block push activity | `Kind == "oplog"` and `Action` starting with `blockpush.` | Low | every 15 min over 15 min | `watchedActions`: keep `blockpush.unblock` and `blockpush.push` for the short version |

Entity mappings: `SrcIp` as an IP everywhere, the sensor as a host on the proof rule, and on the
block push rule `Target` as an IP and `Actor` as an account.

## Google SecOps (Chronicle)

### The UDM mapping

With `format = "udm"` (the default) each incident and operator-log entry is one UDM event:

| UDM field | Holds |
| --- | --- |
| `metadata.event_timestamp` | When it happened |
| `metadata.event_type` | `NETWORK_HTTP` for an HTTP hit; `USER_LOGIN` for a protocol hit where an `*-auth-bruteforce` detector fired; `NETWORK_CONNECTION` for any other protocol hit; `GENERIC_EVENT` for an operator-log entry |
| `metadata.product_name`, `metadata.vendor_name` | `HackerPot`, `OSQD` |
| `metadata.product_event_type` | `hit`, or the operator-log action (`blockpush.push`) |
| `metadata.product_log_id` | The incident id, or the operator-log sequence number |
| `principal.ip` | The source (or its network, or its token) |
| `principal.user.userid` | The operator-log actor |
| `target.hostname` | The sensor |
| `target.ip` | For a block push entry, the blocked address when it is one |
| `target.url` | The request path |
| `network.application_protocol` | `HTTP`, `SSH`, `FTP`, `SMTP`, `TELNET` |
| `network.http.method` | The HTTP verb |
| `security_result[]` | One per detector: `rule_name` the detector id, `summary` its reason, `risk_score` the total score, `severity` `HIGH` with proof, `MEDIUM` from a total score of 40, else `LOW` |
| `additional.fields` | `proof` (`"true"`/`"false"`), `total_score`, `honeytoken_id`, `honeytoken_kind`, `fingerprint`, `tenant`, `site`, `oplog_target` |

With `format = "unstructured"` the record is sent as `log_text` under the configured log type.
The shipped rules match UDM fields, so unstructured mode needs a parser that maps the JSON record
to the fields above before they fire.

### Deploying

Paste each rule into **Detections → Rules editor** (or create it through the Detection Engine
API), run a retrohunt over a few days, and enable live rule and alerting once the results look
right. The [README](../../integrations/chronicle/README.md) lists the files.

### The rules

| Rule | Fires on | Window | Tuning |
| --- | --- | --- | --- |
| `hackerpot_proof_guarded_hit` | `additional.fields["proof"] = "true"` on a `hit`, matched per source and sensor | 10 min | the window; add a `security_result.rule_name` exclusion while tuning |
| `hackerpot_honeytoken_use` | `additional.fields["honeytoken_id"]` set, or the `honeytoken` detector | 10 min | none: outcome lists the tokens and their kinds |
| `hackerpot_protocol_credential_stuffing` | `USER_LOGIN` with an `*-auth-bruteforce` rule name, one source on 2 or more protocols | 1 h | the window and `$protocol_count >= 2`; the file carries a commented distributed variant (`$sources >= 10` per protocol and sensor) to save as a second rule |
| `hackerpot_blockpush_event` | `GENERIC_EVENT` whose `product_event_type` is a `blockpush.` action, per action and actor | 15 min | the action list in the regular expression |

## Related

- [Alert sinks](../operations/alert-sinks.md) — the `[sentinel]` and `[chronicle]` sinks, batching, queues and auth
- [Traps and honeytokens](../detection/traps-and-honeytokens.md) — what a honeytoken use means
- [Block push](../responses/block-push.md) — whose operator-log entries the block push rules read
