# Compliance evidence

An evidence pack for auditors, generated from the config and the files the service writes.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental (see [stability](../start/stability.md#experimental-surfaces)).

> **Not legal advice, and not an assessment.** This report collects configuration and records
> from one hackerpot deployment so they can be handed to an auditor. Whether a control is met is
> for the auditor to judge, across every system in scope; a honeypot is one component of that,
> and the mapping below says where its evidence fits, nothing more.

An audit of a system that runs hackerpot (SOC 2, ISO/IEC 27001, or an internal review) asks the
same questions every time: how long is captured data kept, and is it actually deleted? Who asked
for their data, and what happened? Can the administrative log be trusted? Which keys exist, who
holds them, and when do they expire? Is the traffic encrypted? Is what runs what was approved?
`hackerpot report compliance` answers them from what the deployment already has.

```bash
hackerpot report compliance -c /etc/hackerpot/hackerpot.toml --since 90d > evidence.md
hackerpot report compliance --format html --out evidence.html
hackerpot report compliance --format json --management-url https://sensor-1:9500 --api-key "$KEY"
```

| Flag | Meaning |
| --- | --- |
| `--since <when>` | Only operator-log records at or after this: an ISO-8601 instant, or a duration back from now (`90d`, `12w`). Default: every record. The chain is verified whole either way. |
| `--format json\|md\|html` | Markdown by default; JSON is the same data, for a GRC tool; HTML is one self-contained page with no script and no external resource. |
| `--out <file>` | Write there (atomically) instead of stdout. |
| `--management-url <url>` | Also read a running service's `/ready` and `/sensor`, and compare its config hash with the file's. |
| `--api-key <key>` | A key with `stats:read` for that (`HACKERPOT_MANAGEMENT_API_KEY`). |

It is read-only and offline by default: it opens no store, binds nothing, and sends nothing
unless `--management-url` is given. The report goes to stdout; a one-line tally of controls with
a gap goes to stderr. Exit status is 0 whenever the report was produced, gaps or not: it is
evidence, not a gate. (`hackerpot check` is the gate.)

## What is in it

| Section | Contents | Read from |
| --- | --- | --- |
| Product and config | version, Node version, config path, [config hash](fleet.md#the-config-hash), sensor id and site, FIPS mode | the config |
| Retention | each store's retention setting in words; every retention sweep in the period with what it removed and its cutoff | the config; `retention.sweep` entries in the [operator log](operator-log.md) |
| Privacy | whether addresses are pseudonymised and where, the pseudonym key id; every access and erasure request with who asked, the subject as recorded (the token, never the address, when pseudonymising) and how many records | the config; `privacy.*` entries in the operator log |
| Operator log | whether it is on, its files, the chain verification result, the head hash, the anchor | the operator log, verified as `hackerpot oplog verify` does |
| Keys | every named management key with its scopes, expiry, whether it has expired, and whether the file holds the secret or only its SHA-256; the number of unnamed `api_keys`; service token names; fleet source names | the config |
| Access | how the management API, the dashboard and the metrics listener authenticate, where they bind, how roles are assigned, and where MFA happens (delegated to the identity provider under single sign-on) | the config |
| Encryption | at rest per store (encrypted with key id, pseudonymised, delegated to the backend, or plaintext); in transit per channel (TLS, plaintext, loopback, off) for every listener, sink, webhook, feed and backend | the config |
| Running service | reachable, ready, its version and config hash, and whether that hash matches the file | `--management-url` |
| SBOM | the release's CycloneDX SBOM URL, the signed image, and the `cosign verify-attestation` command | the version |
| Control mapping | the table below, with a status per row computed from the sections above | |

What is never in it: a secret (keys appear by name, encryption keys by key id, URLs by scheme and
host), or an address. A compliance report that leaked what it reports on would be its own
finding, and the test suite checks both.

Retention sweeps are recorded in the operator log by the service from this release on, so a
deployment needs `[oplog]` turned on for the sweep evidence; without it the report says the
evidence is unavailable rather than inventing it. The file store has no sweep: its retention is
rotation and archive pruning, which the report states as policy.

## Control mapping

The rows, the criteria each supports, and what turns a row into a **gap**. Criteria are from the
AICPA Trust Services Criteria (2017, with the 2022 revised points of focus) and ISO/IEC 27001:2022
Annex A. A row marked "evidence" means the section holds what the control asks for from this
component, not that the control is met.

| Control | SOC 2 | ISO 27001:2022 | Evidence | A gap when |
| --- | --- | --- | --- | --- |
| Retention and disposal of captured data | C1.2, P4.2, P4.3 | A.5.33, A.8.10 | retention per store, sweeps | an enabled persistent store keeps records with no age limit |
| Data-subject access and erasure requests | P5.1, P4.3 | A.5.34 | requests from the operator log | never: the list is the evidence, empty or not |
| Integrity of the administrative audit trail | CC7.2, CC4.1 | A.8.15, A.5.28 | chain verification, head hash | the operator log is off, or the chain does not verify |
| Inventory and lifecycle of access keys | CC6.1, CC6.2, CC6.3 | A.5.17, A.5.18 | named keys, scopes, expiry | an expired key is still configured, or unnamed `api_keys` exist (they cannot be attributed in the operator log) |
| Authentication and authorisation of operators | CC6.1, CC6.6 | A.5.15, A.8.2, A.8.5 | access section | the dashboard is enabled with `auth = "none"` (show what authenticates in front of it as separate evidence) |
| Encryption in transit and at rest | CC6.1, CC6.7 | A.8.24 | encryption section, FIPS mode | a channel crosses a network in plaintext, or a store is plaintext on disk |
| Configuration and change management | CC8.1 | A.8.9, A.8.32 | config hash, version, running-service comparison | the running service's config hash differs from the file |
| Software supply chain and vulnerability management | CC7.1, CC9.2 | A.5.21, A.8.8 | SBOM, signed image, provenance | never: the pointers are the evidence |

Keep the head hash from each report. The operator log's chain proves nothing was edited inside
it, but not that its newest entries were not cut off; a head hash recorded somewhere else at the
time (in the audit file, a ticket, the syslog collector the log is forwarded to) closes that gap.

## From code

```ts
import { buildComplianceReport, loadConfig, renderComplianceMarkdown } from "@osqd/hackerpot";

const report = await buildComplianceReport(loadConfig(), { since: "2026-10-01T00:00:00Z" });
process.stdout.write(renderComplianceMarkdown(report));
```

`ComplianceReport` is the JSON shape; `schema` is bumped when a field changes meaning.

## Related

- [The operator log](operator-log.md) — the chain, and the `retention.sweep` and `privacy.*` entries the report reads
- [Privacy and data governance](privacy.md) — retention, pseudonymisation, requests
- [FIPS mode](fips.md) — approved cryptography only
- [Management API](management-api.md) — scoped keys, and `/sensor`
- [Verifying a release](../integration/docker.md#verifying-a-release) — the SBOM and the signatures
- [SECURITY.md](../../SECURITY.md) — supported versions and the advisory process
