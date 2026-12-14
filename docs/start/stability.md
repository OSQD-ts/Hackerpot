# Stability and support

What a version number promises, how something is retired, and how long a release line is
supported.

← [Documentation](../index.md)

---

hackerpot is used two ways: as a library imported into an application, and as a service run
from a TOML file and driven over a management API. Both kinds of user depend on more than the
TypeScript exports. An operator's config file, a SIEM rule matching a log kind, a Prometheus
alert on a metric name and a script calling `hackerpot oplog verify` all break as surely as a
renamed function. So from 1.0 on, semantic versioning covers every one of those surfaces, and
each is written down in a report in [`api/`](../../api/hackerpot.api.md) that the test suite
compares against the source: a change to any surface is a diff in review, not a discovery in
somebody's upgrade.

While the version is 0.x, a breaking change lands in a minor release, as SemVer allows; the
rules below apply in full from 1.0.0.

## What semver covers

A **major** release is required to remove or change the meaning of anything below. A **minor**
release may add to it. A **patch** release fixes behaviour to match what is documented.

| Surface | What is stable | Report |
| --- | --- | --- |
| TypeScript API | Every export of `@osqd/hackerpot`, `/adapters`, `/corpus`, `/cli`, `/client` and `/element`, with its signature | [`api/hackerpot.api.md`](../../api/hackerpot.api.md) |
| Configuration | Every TOML key, its type and its default; every environment variable | [`api/config.api.md`](../../api/config.api.md) |
| Command line | Every command and flag, the exit codes (0, 1, 2), and which output goes to stdout and which to stderr | [`api/cli.api.md`](../../api/cli.api.md) |
| Management API | Every route, the scope it needs, and the fields of each JSON answer | [`api/management.api.md`](../../api/management.api.md) |
| Metrics | Every metric name and type, and the meaning of its labels | [`api/management.api.md`](../../api/management.api.md#metrics) |
| Data shapes | Incidents, webhook payloads, live-feed messages, operator-log entries, as in [data shapes](../reference/data-shapes.md) | |
| Log kinds | The `kind` of every service log line, as listed in [operations](../operations/index.md#the-service-log), and the operator-log `action` names | |

Adding a field to a JSON answer, a log line or a data shape is a minor change: consumers must
ignore fields they do not know. Adding a detector or a signature is a minor change too. It can
change what a policy does to a request nothing recognised before, but not the
[proof guard's](../concepts/the-guard.md) guarantee. Changing how certainty is assigned, or what
counts as proof, is a major change, because that is the boundary this library exists to hold still.

Not covered: anything under `src/internal/`, names not exported from an entry, the dashboard's
markup and styling, the exact wording of log messages and errors (the `kind` is stable, the
`detail` prose is not), and scores' exact values within a certainty.

## Experimental surfaces

The newest features start experimental: they are documented and supported, but may change in
a minor release while real deployments shape them. Each is marked: an `@experimental` TSDoc tag
on a TypeScript export, or an entry in `src/internal/stability.ts` for config keys, routes and
commands. The reports list experimental surfaces separately, so 1.0 freezes only what is stable.
Promoting a surface is a minor release that removes the mark.

Experimental today:

| Surface | Why it is not frozen yet |
| --- | --- |
| TAXII 2.1 serving (`[intel.export] taxii`, `/taxii2/…`, `handleTaxii`) | The collection layout may change as more clients are tested against it |
| Reading a fleet as one dashboard (`[[dashboard.sources]]`, `[dashboard] source_timeout_ms` and `max_concurrent_sources`, `mergedSource`, `detectDrift`, `merge*`) | The merge rules and drift findings are young |
| OpenTelemetry export (`[otel]`, `OtlpExporter`) | Follows an upstream logs specification that is still moving |
| FIPS mode (`[security]`, `enableFipsMode`, the `FIPS_*` lists) | The approved set follows what validated providers ship; see [FIPS mode](../operations/fips.md) |
| The compliance evidence pack (`hackerpot report compliance`, `buildComplianceReport`) | The report's fields and control mapping will follow auditors' feedback; see [compliance evidence](../operations/compliance.md) |
| The auditor evidence bundle (`[compliance]`, `hackerpot report evidence`, `/compliance/evidence`, `buildEvidenceBundle`, `verifyEvidenceBundle`, `registerEvidenceSection`, `registerEvidenceCheck`, `EvidenceRoute`) | The bundle's files, the control mapping and the extension interface will follow auditors' feedback and the features that add sections; see [the evidence bundle](../operations/compliance.md#the-evidence-bundle) |
| Block push (`[blockpush]`, `/blockpush/…`, `BlockPushService` and the connectors) | The vendors' APIs and the approval flow will be shaped by the first production edges; see [block push](../responses/block-push.md) |
| The Postgres hit store (`[store.postgres]`, `hackerpot store migrate`, `hackerpot store status`, `PostgresStore`, the `hackerpot_store_written_total`, `hackerpot_store_dropped_total` and `hackerpot_store_queued` metrics) | The table's columns and indexes, the partitioning and the score cache may change as deployments report back; migrations carry every change forward; see [stores](../operations/stores.md#postgresstore) |
| The object-storage archive and legal holds (`[archive]`, `[archive.s3]`, `[archive.gcs]`, `[archive.azure]`, `[archive.write_once]`, `[holds]`, `/holds`, `hackerpot archive`, `hackerpot holds`, `ArchiveService`, `HoldService`, `HoldCheck`, the `hackerpot_archive_*` and `hackerpot_holds` metrics) | The manifest format, the vendors' write-once mappings and the hold selectors will follow the first legal reviews and production buckets; see [the archive tier](../operations/archive.md) and [legal holds](../operations/legal-holds.md) |
| Rule packs and the Sigma export (`[rules]`, `hackerpot rules`, `exportSigma`, `loadRulePacks`) | The rule schema, the manifest format and the field mapping may grow as packs are written; see [rules as code](../detection/rules-as-code.md) |
| Response playbooks (`[playbooks]`, `/playbooks`, `/playbooks/runs/…`, `hackerpot playbooks`, `PlaybookService`, the playbook file format) | The step kinds, the file format and the run record will follow the first playbooks written against real incidents; see [response playbooks](../responses/playbooks.md) |
| Deception kits (`[kits]`, `hackerpot kits`, `/kits`, `DeceptionKits`, `loadKit`, `parseKit`, `ProtocolOverlay`) | The kit format, its placeholders and limits, and the precedence rules will follow the kits people write; see [deception kits](../detection/deception-kits.md) |

| Incident triage (`[triage]`, `[dashboard.controls] triage` and `suppress`, `/triage`, `/suppressions`, `/incidents/:id/triage`, `/cases/:case/triage`, `…/comments`, `TriageService`) | The record shape, statuses and suppression matching will follow how analysts use them; see [incident triage](../operations/triage.md) |
| Case management (`[cases]`, `[cases.sla.<severity>]`, `[cases.escalation]`, `[[cases.rules]]`, `/cases`, `/cases/c_…`, `hackerpot cases`, `CaseService`) | The case record, the timeline's event set and how breaches escalate will follow how analysts and on-call use them; see [case management](../operations/cases.md) |
| Ticket sync (`[cases.sync]`, `[cases.sync.jira]`, `[cases.sync.servicenow]`, `/cases/sync`, `/cases/sync/:system`, `/cases/c_…/tickets`, the `tickets:sync` scope, `CaseTicketSync`) | Status mapping, the webhook formats and conflict handling will follow how teams run their ticket workflows; see [ticket sync](../operations/cases.md#ticket-sync) |
| Cloud SIEM sinks (`[sentinel]`, `[chronicle]`, `SentinelSink`, `ChronicleSink`) | The table columns and UDM mapping will follow the detection content built on them; see [alert sinks](../operations/alert-sinks.md#microsoft-sentinel) |
| Multiple customers on one installation (`[sensor] tenant`, `[tenants.<id>]`, `tenant_namespacing`, `tenants` on keys, accounts, webhooks and sources, `[dashboard.oidc.tenants]`, `[dashboard.forward_auth.tenants]`, `tenantView`) | Which surfaces filter and which refuse may widen as managed deployments report back; see [multi-tenancy](../operations/multi-tenancy.md) |
| Controlled policy changes (`[policy.change]`, `[policy.history]`, `/policy/…`, `hackerpot policy`, `PolicyChanges`) | The version record and the approval flow are young; see [policy changes](../responses/policy-changes.md) |
| Secret references and key rotation (`[secrets]`, `[privacy] previous_keys`, `hackerpot secrets check`, `hackerpot privacy rekey`, `SecretResolver`) | Provider coverage and the hot-swap set will grow; see [secrets and key rotation](../operations/secrets.md) |
| The honeytoken registry and reputation lookups (`[honeytokens]`, `retire_honeytokens`, `/honeytokens`, `hackerpot tokens`, `[reputation]`, `HoneytokenRegistry`, `ReputationService`) | Generators, matching and the verdict's shape are young; see [the honeytoken registry](../detection/honeytoken-registry.md) and [reputation](../operations/reputation.md) |
| Late annotations in the file store (`[store.file] annotations`, `FileStoreOptions.annotations`) and the tenant on triage records, suppressions and planted tokens (`caseTenant`, `TriageScope`, `honeytokenInScope`) | The annotation line's shape and which readers merge it, and how a case is keyed per tenant, may change; see [reputation](../operations/reputation.md#the-verdict-on-the-first-incident) and [multi-tenancy](../operations/multi-tenancy.md) |
| Keys in a key service, backups and data residency (`[store.file] kms`, `kms_key_file`, `kms_per_tenant`, `[secrets.aws] kms_endpoint`, `[secrets.gcp] kms_endpoint`, `[residency]`, `hackerpot backup`, `hackerpot residency check`, `KeyService`, `createBackup`, `restoreBackup`, `residencyReport`) | Provider coverage, the bundle's parts and the built-in host rules will follow deployments; see [keys in a key service](../operations/privacy.md#keys-in-a-key-service), [backup and restore](../operations/backup.md) and [data residency](../operations/residency.md) |
| SAML sign-in and SCIM provisioning for the dashboard (`[dashboard.saml]`, `[dashboard.scim]`, `auth = "saml"`, the dashboard's `/auth/saml/…` and `/scim/v2/…` routes, `DashboardSamlOptions`, `DashboardScimOptions`, `FileScimStore`, `MemoryScimStore`, `RedisScimStore`, `hackerpot_dashboard_refusals_total`) | The accepted XML-DSig profile and the SCIM subset will follow what more identity providers send; see [single sign-on](../operations/single-sign-on.md#saml-20) and [SCIM provisioning](../operations/scim.md) |
| The ClickHouse hit store (`[store.clickhouse]`, `ClickHouseStore`, `CLICKHOUSE_MIGRATIONS`, `HitStore.summarize`, `hackerpot_store_written_total`, `hackerpot_store_dropped_total`, `hackerpot_store_queued`) | The table layout grows by numbered migrations, and the aggregates pushed into the server may widen; see [stores](../operations/stores.md#clickhousestore) |
| Paging and ticketing (`[pagerduty]`, `[opsgenie]`, `[servicenow]`, `[jira]`, `[dashboard] public_url`, `PagingSink`) | Grouping and auto-resolve rules will follow on-call feedback; see [paging and ticketing](../operations/paging.md) |
| Several replicas (`[cluster]`, `RedisLeaseCoordinator`, `SingleReplicaCoordinator`, `createClusterCoordinator`, `PagingSharedOptions`, the `hackerpot_cluster_*` metrics) | Which jobs run once and how shared paging groups are keyed may change as larger deployments report back; see [high availability](../operations/high-availability.md) |
| What the notification hub holds back (`hackerpot_notify_suppressed_total`, `NotificationHub.suppressedCounts()`, `OperationalCounters.notifySuppressed`) | The reasons may be split further if the hub's bounds become configurable; see [alert sinks](../operations/alert-sinks.md#the-bounds-that-keep-alerting-from-becoming-the-outage) |
| The versioned management API's description and client (`/openapi.json`, `openapi/hackerpot.openapi.json`, `buildOpenApiDocument`, `MANAGEMENT_OPERATIONS`, `MANAGEMENT_SCHEMAS`, `@osqd/hackerpot/client`, `createManagementClient`) | The schemas will tighten as generated clients are tried against them; see [the OpenAPI document](../operations/management-api.md#the-openapi-document) and [the typed client](../integration/client.md). The `/v1` prefix itself carries each route's own stability: `/v1/incidents` is as stable as `/incidents` |
| The Kubernetes operator (`hackerpot operator`, the `hackerpot.osqd.dev/v1alpha1` resources in deploy/operator/) | The resources are `v1alpha1`: their fields may change before `v1`; see [the Kubernetes operator](../integration/operator.md) |
| Identity-provider tokens and request budgets on the management API (`[management.jwt]`, `[management] rate_limit` and `tenant_rate_limit`, `rate_limit` on `[[management.keys]]`, `ManagementJwtVerifier`, `ManagementRateLimiter`) | Claim mapping and the budget's shape will follow real identity providers; see [the management API](../operations/management-api.md#bearer-tokens-from-your-identity-provider) |
| Change control and time-limited access (`[change_control]`, `[access]`, `/changes/…`, `/access/grants/…`, `/config/effective`, `hackerpot changes`, `hackerpot access`, `hackerpot config diff`, `ChangeControl`, `AccessGrants`, the `hackerpot_change_*` and `hackerpot_access_*` metrics) | The protected areas, the approval rules and the state file's shape are young; see [change control](../operations/change-control.md) |
| Restore drills (`[backup.drill]`, `hackerpot backup drill`, `runBackupDrill`, `BackupDrillScheduler`, the `hackerpot_backup_drill_*` metrics) | What a drill checks, how the isolated service is cut down from the production config and which parts can be started without Redis may change as drills run against more deployments; see [restore drills](../operations/backup.md#automated-restore-drills) |
| Operator log anchoring and shipping (`[oplog.anchor]`, `[oplog] ship`, `hackerpot oplog anchor`, `OperatorLogAnchor`, `verifyTimeStampToken`) | The anchors file and the shipped record may change as SIEM and authority integrations are tested; see [the operator log](../operations/operator-log.md#anchoring-with-a-time-stamping-authority) |

## Deprecation

Nothing stable is removed without warning. The process:

1. **Deprecate in a minor release.** The old name keeps working, and the replacement is
   available beside it. For the TypeScript API the old export carries `@deprecated Renamed
   {@link New}` and is an alias of the new one, never a second implementation. For a config key
   the old key is listed in `src/config/deprecations.ts` with its replacement, the release that
   deprecated it and the release that removes it.
2. **Warn where the user will see it.** A deprecated config key is rewritten to its replacement
   as the file is read, and `hackerpot serve` logs a `warning` line for it at startup:

   ```json
   {"kind":"warning","what":"config.deprecated","key":"store.file.max_size","replacement":"store.file.max_bytes","removal":"2.0.0","detail":"…/hackerpot.toml: [store.file.max_size] is deprecated since 1.3.0 and will be removed in 2.0.0; use store.file.max_bytes instead"}
   ```

   `hackerpot check` and `hackerpot config` print the same message on stderr, so CI that
   validates a config sees it too. Setting both the old key and its replacement is refused,
   because one of them would be silently ignored. TypeScript users see `@deprecated` struck
   through in their editor, and the [`api/` report](../../api/hackerpot.api.md) lists every deprecated
   export.
3. **Overlap for at least one minor release.** A deprecation announced in 1.3 can be removed in
   2.0 at the earliest, and never in the same release that introduced the replacement.
4. **Remove in a major release**, with an entry in [upgrading](upgrading.md) saying what to
   change.

A deprecated management API field is still sent until the major that removes it; a route that
is going away answers as before and is listed in the changelog's Deprecated section.

## Support windows

| Line | Status | Gets |
| --- | --- | --- |
| The newest major, newest minor | **Current** | Everything: features, fixes, security fixes |
| The previous major | **Long-term support** for 12 months after the next major's first release | Bug fixes for 6 months, then security fixes only for the remaining 6 |
| Older | End of life | Nothing; upgrade |

Within the current major, only the newest minor gets fixes: a fix to 1.4 ships as 1.5.x or
1.4.x only if 1.5 is not yet out. The LTS window starts the day the next major is published:
when 2.0.0 ships, 1.x is supported until the same date a year later. The table in
[SECURITY.md](../../SECURITY.md#supported-versions) is the authoritative list of what is
supported today.

### How an LTS line is released

A long-term-support major lives on a maintenance branch, `release/<major>.x`, cut from the last
tag of that major when the next major ships. A push to it publishes through the same
[publish workflow](../../.github/workflows/publish.yml) as `main`, with three differences:

- the version is the next **patch** of the newest `v<major>.*` tag; a breaking change, a minor
  bump or a `Release-As` outside the line stops the release instead of publishing it;
- the package goes to npm under the dist-tag **`v<major>-lts`** (`npm install @osqd/hackerpot@v1-lts`),
  never `latest`, so a backport cannot move what a plain install resolves;
- the image is tagged `<version>`, `<major>.<minor>` and `v<major>-lts`, never `latest`.

A tag pushed for a version older than the current `latest` is published under `v<major>-lts` for
the same reason. `node scripts/next-version.mjs --dist-tag <version> --branch <branch> --latest <current>`
prints the tag a version would get, and [CONTRIBUTING.md](../../CONTRIBUTING.md#long-term-support)
describes backporting.

## Related

- [Upgrading](upgrading.md) — what each release asks of you
- [SECURITY.md](../../SECURITY.md) — supported versions and how vulnerabilities are handled
- [CHANGELOG.md](../../CHANGELOG.md) — every change, including the Deprecated sections
- [API reference](../reference/api.md) — the exports, grouped by purpose
- [Configuration](../reference/configuration.md) — every key, including deprecated ones while they last
