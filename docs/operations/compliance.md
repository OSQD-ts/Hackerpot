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

## The evidence bundle

Experimental. The report above is one readable page about what the deployment is set up to do. An
audit also asks for evidence of what it did during the period under review, as files the auditor
can keep, check and cite. `hackerpot report evidence` writes that as one signed bundle.

```bash
hackerpot report evidence -c /etc/hackerpot/hackerpot.toml --framework soc2 \
  --from 2026-07-01T00:00:00Z --to 2026-10-01T00:00:00Z --key /etc/hackerpot/evidence.pem \
  --out hackerpot-evidence-2026q3.tar.gz
hackerpot report evidence --framework iso27001 --from 90d --out bundle.tar.gz   # [compliance] signs
hackerpot report evidence verify bundle.tar.gz --signer evidence.pub.pem        # what the auditor runs
```

| Flag | Meaning |
| --- | --- |
| `--framework soc2\|iso27001` | Which framework `controls.json` is written for: AICPA Trust Services Criteria, or ISO/IEC 27001:2022 Annex A. Required |
| `--from <when>`, `--to <when>` | The period: ISO-8601 instants, or `--from` as a duration back from `--to` (`90d`). Default the 90 days to now. `--to` is also the bundle's own time |
| `--out <file>` | Where the `.tar.gz` goes (mode 0600, written atomically). Required |
| `--key <pem>` | Sign with this private key: Ed25519, or ECDSA P-256/P-384 (ECDSA only in [FIPS mode](fips.md)). Default `[compliance] signing_key_file`, else `hmac_secret`, else `HACKERPOT_EVIDENCE_HMAC_SECRET`. There is no unsigned bundle |
| `--backups <path>` | A backup file or directory to read for backup recency; repeat. Default `[compliance] backup_paths` |
| `--sbom <file>` | An SBOM or provenance file to hash into `supply-chain.json`; repeat |
| `--probe-stores` | Also open Redis and Elasticsearch to read their oldest record. Off by default: the command is otherwise offline |

stdout gets a JSON summary (path, SHA-256, period, control counts, signature); stderr a one-line
tally. Exit status is 0 whenever a bundle was written, failing controls or not: it is evidence, not
a gate. With `[compliance] serve = true` the running service answers the same bundle on
[`GET /compliance/evidence`](management-api.md#rest) (scope `admin`, refused to a
tenant-bound key), from its live policy history and stores, and records each one in the operator log
as `compliance.evidence`.

```toml
[compliance]
signing_key_file = "/etc/hackerpot/evidence.pem"   # openssl genpkey -algorithm ed25519 -out evidence.pem
backup_paths = ["/var/backups/hackerpot"]
max_backup_age = "7d"
max_key_age = "90d"
serve = true
```

### What is in it

Every file is in `manifest.json` with its SHA-256; `manifest.sig` signs the manifest's exact bytes.
Read `index.json` first.

| File | Contents | Read from |
| --- | --- | --- |
| `index.json` | format, framework, period, version, config hash, sensor; each section's file, SHA-256 and size; the control tally; the signature's algorithm and key id | |
| `controls.json` | the [control mapping](#the-control-mapping-in-the-bundle): one row per framework control with its status and the checks behind it, and each check's status, note and evidence files | the sections below |
| `keys.json` | every management key (and unnamed `api_keys` entry) by name and fingerprint: scopes, tenants, whether the file holds the secret or its SHA-256, expiry, when it was added and last re-keyed, its age; keys removed (revoked); the period's key events; service-token and fleet-source names, JWT issuer, secret refreshes | the config; `config.reload` (keys `added`, `removed`, `rotated`), `secrets.rotate`, `keys.expired` in the [operator log](operator-log.md) |
| `access-review.json` | who holds what: each management key's scopes and tenants, client-certificate-only access, JWT claim-to-scope and claim-to-tenant mappings, the dashboard's accounts or SSO role and tenant mappings, every SCIM-provisioned user with their groups and the role and tenants those map to, the tenants configured, sign-ins in the period by identity | the config; the SCIM file directory; `dashboard.login` in the operator log |
| `oplog/verification.json` | the whole chain's verification (entries, head, anchor), the extract's first and last `seq`, its `prev` and `head`, the anchors' verification, the actions in the period | the operator log, verified as `hackerpot oplog verify` does |
| `oplog/extract.jsonl` | every operator-log entry in the period, verbatim, so each hash can be recomputed | the operator log |
| `oplog/anchors.jsonl` | the [RFC 3161 anchors](operator-log.md#anchoring-with-a-time-stamping-authority) made in the period or over the extract's entries, tokens included | `<oplog>.anchors` |
| `retention-privacy.json` | each store's retention, the tenant override, **the oldest record each store still holds against its retention**, the sweeps in the period, pseudonymisation and every access and erasure request | the config; the file store's oldest segment (opened with the store key when sealed); the stores as served (`--probe-stores`, or the running service); the operator log |
| `encryption.json` | at rest per store and in transit per channel (as in the report), the key service, TLS and client-certificate settings, FIPS mode | the config |
| `change-control.json` | the change-control settings, the policy version in force when the period began and every version in it (author, source, reason, hash, proposal, approvers), versions applied without an approval, the period's `policy.*` events and config reloads | the policy history (the file, or the running service's); the operator log |
| `config-changes.json` | with [`[change_control]`](change-control.md) on: its settings; every protected change proposed, decided or pending in the period, as of the period's end (`pending`, `approved`, `rejected`, `expired`, `superseded`, `withdrawn`), with its areas, proposer and approvers by name, decision and the number of settings it touched, never the values; the period's `change.*` events | the change-control state file (or the running service's); the operator log |
| `access-grants.json` | with [`[access]`](change-control.md#time-limited-access) on: every time-limited grant requested, approved, rejected, revoked or expired in the period, as of its end, with the identity, scope, duration, reason, approver, expiry and how many requests were made through it; counts per kind | the access-grant state file (or the running service's); `access.*` in the operator log |
| `legal-holds.json` | with [`[holds]`](legal-holds.md) on: every hold in force at some point in the period, with its state at the end, reason, who set it and when, expiry, and who lifted it and why; the selector as counts and ranges only (never an address: addresses in a reason are masked); counts set, lifted and expired in the period; how each enabled store's retention treats a hold; the period's `hold.*` events | the holds file (or the running service's); the config; the operator log |
| `backups.json` | every backup bundle found at the backup paths and made before the period's end: when, version, whether its config hash matches, encryption mode, size; the newest and its age | each file's header line (see [backup](backup.md)) |
| `supply-chain.json` | the release's SBOM and image pointers and the `cosign` command (as in the report); each `--sbom` file's name and SHA-256 | the version; the files given |
| `signer.pub.pem` | the signing public key, for convenience only: it is not trusted because it is in the bundle | the signing key |

Keys appear by name and by a fingerprint of their stored digest (`fp:` and 16 hex digits), never by
value or digest; SCIM users by user name, never e-mail address. After the sections are written,
every file is scrubbed of every value `hackerpot config` would redact and of every secret-shaped
value in the config (keys, tokens, passwords, credentials in URLs, chat-webhook URLs), and of the
secret-shaped values a pending config change holds in the change-control state, so a secret
quoted in an operator-log detail by mistake stops here too. A scrubbed operator-log entry no longer
recomputes; verification then reports it rather than passing it.

**Deterministic.** The same config, records and period give the same bytes: the bundle's time is
`--to`, files are written in path order with fixed tar metadata, and gzip carries no timestamp. The
chain is verified whole, as of when the bundle is built, so a bundle built again after the log has
grown differs there. An ECDSA signature is randomised, so with an ECDSA key `manifest.sig` alone
differs between runs.

### The control mapping in the bundle

Each check below looks at the config and the records and answers **pass**, **fail** or
**not-applicable** (with a sentence saying why). A framework control's row takes the worst of its
checks: fail if any fails, pass if any passes, otherwise not-applicable. As above, pass means this
component's evidence shows what the control asks of it, not that the control is met.

| Check | SOC 2 | ISO 27001:2022 | Evidence | Fails when | Not applicable when |
| --- | --- | --- | --- | --- | --- |
| `retention` | C1.2, P4.2, P4.3 | A.5.33, A.8.10 | `retention-privacy.json` | an enabled persistent store has no age limit, or a store's oldest record is older than its retention plus a day (sweeps run on an interval) | |
| `privacy-requests` | P5.1, P4.3 | A.5.34 | `retention-privacy.json`, `oplog/extract.jsonl` | the operator log is off, so requests are not recorded | |
| `operator-log` | CC7.2, CC4.1 | A.8.15, A.5.28 | `oplog/verification.json`, `oplog/extract.jsonl` | the log is off, has no file, or its chain does not verify | |
| `oplog-anchoring` | CC7.2 | A.8.15, A.5.28 | `oplog/verification.json`, `oplog/anchors.jsonl` | anchors exist but cannot be checked (no `ca_file`) or do not verify, or the period has entries and no anchor | `[oplog.anchor]` is not configured |
| `key-inventory` | CC6.1, CC6.2 | A.5.16, A.5.17 | `keys.json` | an expired key is still configured, or unnamed `api_keys` exist | the management API is off and holds no keys |
| `key-rotation` | CC6.1 | A.5.17 | `keys.json` | a key was not added or re-keyed within `max_key_age` (a key older than the log counts from the log's first entry, as "at least"), or the operator log is off | no keys, or `max_key_age = 0` |
| `access-review` | CC6.2, CC6.3 | A.5.15, A.5.18, A.8.2 | `access-review.json` | unnamed `api_keys` hold admin, the dashboard runs with `auth = "none"`, or a SCIM directory in Redis could not be read | |
| `authentication` | CC6.1, CC6.6 | A.8.5 | `access-review.json` | as the report's access row: the dashboard relies on something in front to authenticate | |
| `encryption-in-transit` | CC6.7 | A.8.24 | `encryption.json` | an enabled channel crosses a network in plaintext | nothing is enabled |
| `encryption-at-rest` | CC6.1 | A.8.24 | `encryption.json` | an enabled store writes plaintext | no persistent store is enabled |
| `change-control` | CC8.1 | A.8.32, A.8.9 | `change-control.json` | `[policy.change] require_approval` is off, the history is kept in memory, or a version in the period was applied without an approval | |
| `config-change-approval` | CC8.1 | A.8.32, A.8.9 | `config-changes.json` | the state cannot be read, a change in the period was approved under `break_glass`, or with fewer approvals than `approvers_min` (one more for an unclaimed change) | `[change_control]` is off |
| `access-grants` | CC6.1, CC6.2, CC6.3 | A.8.2, A.5.18 | `access-grants.json` | the grants cannot be read, a grant was approved by the identity it elevates, or for longer than `max_duration` | `[access]` or the management API is off |
| `legal-holds` | C1.1, P4.2 | A.5.28, A.5.31, A.5.33 | `legal-holds.json` | the holds file cannot be read, or an enabled store's retention cannot keep held records (Elasticsearch with `ilm = true`) | `[holds]` is off |
| `backups` | A1.2 | A.8.13 | `backups.json` | no backup path is set, no bundle is found, or the newest is older than `max_backup_age` | |
| `supply-chain` | CC7.1 | A.5.21, A.8.8 | `supply-chain.json` | | no `--sbom` file was given (the release's pointers are still in the file) |

### How an auditor verifies a bundle

1. Get the operator's **public** key by a channel other than the bundle (a ticket, a signed e-mail,
   the key ceremony record) and note its key id: the first 16 hex digits of the SHA-256 of its
   SubjectPublicKeyInfo DER. `signer.pub.pem` inside the bundle is there for comparison only.
2. Run `hackerpot report evidence verify bundle.tar.gz --signer evidence.pub.pem` (`--json` for the
   result as data). It needs no config and contacts nothing. For an HMAC-signed bundle, put the
   shared key in `HACKERPOT_EVIDENCE_HMAC_SECRET` instead.
3. It checks, and exits 1 unless all hold: every file in the bundle is in `manifest.json` with a
   matching SHA-256 and nothing else is in it; `manifest.sig` verifies over `manifest.json` with a
   trusted key; and every entry in `oplog/extract.jsonl` hashes to its own `hash` and links to the
   entry before it.
4. Keep the bundle's SHA-256 (printed when it was made, and in `X-Hackerpot-Evidence-Sha256` when it
   was fetched) and `oplog/verification.json`'s `extract.head`. The next period's extract starts
   with an entry whose `prev` is this head (unless the log rotated past it), which shows nothing was
   cut between the two.

Without `hackerpot`, the same checks are a few commands:

```bash
mkdir b && tar -xzf bundle.tar.gz -C b && cd b
jq -r '.files | to_entries[] | "\(.value)  \(.key)"' manifest.json | sha256sum -c -
jq -r .signature manifest.sig | base64 -d > manifest.sig.bin
openssl pkeyutl -verify -pubin -inkey ../evidence.pub.pem -rawin -in manifest.json -sigfile manifest.sig.bin   # Ed25519
# ECDSA (P-384: -sha384): openssl dgst -sha256 -verify ../evidence.pub.pem -signature manifest.sig.bin manifest.json
```

### Adding evidence from another feature

Sections and checks are an open registry, so a feature added later brings its own evidence
without changing this module (legal holds, config change control and access grants are built in
this way):

```ts
import { registerEvidenceCheck, registerEvidenceSection } from "@osqd/hackerpot";

registerEvidenceSection({
  id: "pen-tests",
  title: "Penetration tests during the period",
  file: "pen-tests.json",
  build: (context) => ({ tests: testsBetween(context.fromMs, context.toMs) }),
});
registerEvidenceCheck({
  id: "pen-tests",
  title: "The honeypot was tested from outside",
  references: { soc2: ["CC4.1"], iso27001: ["A.8.8"] },
  evidence: ["pen-tests"],
  evaluate: (context) => (context.section<{ tests: unknown[] }>("pen-tests")!.tests.length === 0 ? { status: "not-applicable", note: "no test in the period" } : { status: "pass", note: "…" }),
});
```

A section's `build` gets the config, the period, the compliance report, the operator log (read and
verified once) and the sections built before it, and must depend on nothing else, or the bundle
stops being deterministic. `buildEvidenceBundle(config, { sections, checks })` adds them for one
bundle only.

## From code

```ts
import { buildComplianceReport, loadConfig, renderComplianceMarkdown } from "@osqd/hackerpot";

const report = await buildComplianceReport(loadConfig(), { since: "2026-10-01T00:00:00Z" });
process.stdout.write(renderComplianceMarkdown(report));
```

`ComplianceReport` is the JSON shape; `schema` is bumped when a field changes meaning.

The bundle, with the signature checked the way an auditor would:

```ts
import { buildEvidenceBundle, loadConfig, verifyEvidenceBundle } from "@osqd/hackerpot";
import { readFileSync, writeFileSync } from "node:fs";

const bundle = await buildEvidenceBundle(loadConfig(), {
  framework: "iso27001",
  from: "2026-07-01T00:00:00Z",
  to: "2026-10-01T00:00:00Z",
  signer: { privateKeyPem: readFileSync("/etc/hackerpot/evidence.pem") },
});
writeFileSync("bundle.tar.gz", bundle.bytes);
verifyEvidenceBundle(bundle.bytes, { signers: [readFileSync("evidence.pub.pem")] }).ok; // true
```

## Related

- [The operator log](operator-log.md) — the chain, and the `retention.sweep` and `privacy.*` entries the report reads
- [Privacy and data governance](privacy.md) — retention, pseudonymisation, requests
- [FIPS mode](fips.md) — approved cryptography only
- [Management API](management-api.md) — scoped keys, and `/sensor`
- [Verifying a release](../integration/docker.md#verifying-a-release) — the SBOM and the signatures
- [SECURITY.md](../../SECURITY.md) — supported versions and the advisory process
