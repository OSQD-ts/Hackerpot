# Integration tests

The stores, sinks, sign-in and Helm chart against the real software they talk to.

← [Documentation](../index.md) · [Testing](index.md)

---

`npm test` checks every store and sink against fakes: an in-process Redis stand-in, a fake
cluster that understands just enough of Elasticsearch's query DSL, a fake OIDC provider. Fakes
are fast and deterministic, and they agree with the code that was written against them, which is
exactly their weakness. The integration suite runs the same components against the real servers,
pinned to exact versions, and it has already paid for itself: it found that an ECS-schema
Elasticsearch store never expired anything, failed every subject export, and answered every
erasure with "0 removed" while the documents stayed, because those three requests named the
native layout's fields. The fake cluster had accepted the field names it was given.

It is kept out of `npm test`, like the browser suite, because it needs Docker and a few gigabytes
of memory, and a default suite that fails on a bare checkout is a suite people learn to skip.

## Running it

```bash
npm run integration:up                          # start the backends, wait for health, print the variables
source .integration/env && npm run test:integration
npm run integration:down                        # stop them and drop their volumes
```

`integration:up` is [`scripts/integration-up.sh`](../../scripts/integration-up.sh) over
[`docker-compose.integration.yml`](../../docker-compose.integration.yml). It takes about 30 seconds
once the images are pulled, uses about 2.3 GB of memory idle (each service is capped; the total
stays under 4.5 GB), and publishes every port on loopback only, on 1xxxx ports that leave the usual
ones free. What the containers write (the collector's output, syslog-ng's log, a throwaway CA and
certificate) goes to `.integration/`, which is gitignored.

Each suite reads its backend from an `HP_IT_*` variable and skips itself when it is unset, with
the variable named in the skipped suite's title. Point one suite at your own server by setting only
its variables. With `HP_IT_REQUIRE=1`, as CI runs it, a missing variable fails the run instead.

| Suite | Backend (pinned image) | Variables |
| --- | --- | --- |
| `redis.test.ts` | Redis 7.4.7 | `HP_IT_REDIS_URL` |
| `elastic.test.ts` | Elasticsearch 8.19.10, security on | `HP_IT_ELASTIC_URL`, `HP_IT_ELASTIC_PASSWORD` |
| `postgres.test.ts` | PostgreSQL 17.7, and `pg` installed beside the checkout (`npm install --no-save pg`) | `HP_IT_POSTGRES_URL` |
| `kafka.test.ts` | Apache Kafka 3.9.2, KRaft | `HP_IT_KAFKA_BROKERS`, `HP_IT_KAFKA_SASL_BROKERS` |
| `collector.test.ts` | OpenTelemetry Collector contrib 0.142.0 | `HP_IT_OTLP_URL`, `HP_IT_OTLP_FILE`, `HP_IT_SPLUNK_URL`, `HP_IT_SPLUNK_FILE` |
| `oidc-keycloak.test.ts` | Keycloak 26.5.0 | `HP_IT_OIDC_ISSUER` |
| `syslog-tls.test.ts` | syslog-ng 4.11.0 | `HP_IT_SYSLOG_TLS`, `HP_IT_SYSLOG_CA`, `HP_IT_SYSLOG_FILE` |
| `clickhouse.test.ts` | any ClickHouse server you point it at; not in the compose stack yet | `HP_IT_CLICKHOUSE_URL`, optionally `HP_IT_CLICKHOUSE_USER`, `HP_IT_CLICKHOUSE_PASSWORD` |

## What each suite proves

**Redis.** Two `RedisStore`s on one prefix share scores and one hit log, as replicas behind a load
balancer do; the score key's expiry is armed in the same transaction as the increment;
`maxHits` trims across writers; the Lua retention script pops old and undecodable entries and works
through a backlog larger than one pass; erasure removes one address's entries by value and its
score key and nothing else; and the readiness ping answers false at once on a connection that is
not up.

**ClickHouse.** Each run works in a database of its own and drops it afterwards. The DDL and both
migrations are accepted, a second store applies nothing again, and the TTL reconcile reads the
server's `engine_full`. Write, read oldest first, every pushed-down filter (an address holding a
quote included), the empty tenant list matching nothing, the score sum, the `/stats` aggregates
whole and per tenant, `timeline()` and `top()`. An annotation is merged on read, an export finds
the subject, and both erase modes remove its rows, which shows the server substitutes parameters
in mutations too. The unit suite (`tests/clickhouse.test.ts`) covers the same surface against a
local fake that records every statement.

**Elasticsearch, both schemas.** The suite signs in as `elastic` only to create API keys and to
read back what the store did. The store runs under a key holding exactly the privileges
[the stores page lists](../operations/stores.md#the-privileges-its-key-needs), so a request that
needs more fails here instead of in a locked-down cluster. Each schema runs write, read oldest
first, the pushed-down filters, the score aggregation, retention by `delete_by_query`, subject
export and erasure, and the readiness probe (missing index, existing index, refused key,
unreachable node). The ECS schema also checks the installed template and mapping, that an IPv6
source is stored as an `ip` and found again, and that a key without `manage_index_templates`
reports the refusal and still records.

**PostgreSQL.** `PostgresStore` loads the real optional `pg` by dynamic import. Two stores migrate
one table at the same moment and the migrations table shows each version once, which is the
advisory lock at work. Then: batched writes read back oldest first, every filter pushed down
(including an address carrying a quote and a `DROP TABLE`, which arrives as a parameter and matches
itself), a hit with NUL bytes and a lone surrogate written rather than failing its batch, the
background score lookup from a second store, a late annotation, export and erasure, retention that
drops a ten-day-old partition and keeps today's, and the readiness probe against a live and an
unreachable server.

**Kafka.** `KafkaSink` is built without a producer, so it loads the real optional `kafkajs` by
dynamic import, the way a deployment does. An ordinary consumer reads back what it produced: one
record per incident, keyed by source address (one attacker, one partition, in order), stamped with
the incident's time, redacted, and in ECS when asked. The broker never creates topics itself, so a
missing topic shows the batch counted as failed with the sink still running. SASL/PLAIN is tested
on a second listener, with a wrong password reported rather than thrown, and brokers that are down
make `start()` resolve and report instead of rejecting.

**OpenTelemetry Collector.** Incidents become OTLP log records the collector decodes with their
attributes, severity and resource intact, and the Prometheus series pushed as OTLP metrics are
accepted and come out as a counter. A collector that is not there is reported and counted.

**Splunk HEC.** The same collector runs the contrib distribution's `splunk_hec` receiver, and the
suite checks that a batch is split into one event per incident with `source`, `sourcetype`,
`index`, `host` and the incident's time preserved. This is a stand-in, chosen on purpose: Splunk's
own image wants several gigabytes of memory and minutes to start, and it has no small official
variant. The receiver implements the HEC event endpoint and its batch format, which is what the
sink can get wrong; it does not check the token, so token refusal stays covered by the unit
suite's fake.

**Keycloak.** The realm in
[`tests/integration/backends/keycloak-realm.json`](../../tests/integration/backends/keycloak-realm.json)
has one confidential client with PKCE required and a group-membership mapper that puts `groups`
in the ID token, and three users: alice in `hp-admins`, bob in `hp-viewers`, carol in no group.
The browser's part is played with `fetch` and a cookie jar: follow the dashboard to Keycloak's
authorization endpoint, post the login form, carry the code back to the callback. Discovery, the
code exchange with PKCE and the client secret, verification of Keycloak's RS256 ID token and the
group-to-role mapping all run as in production. Carol is refused, a code Keycloak never issued is
refused, and sign-out goes through Keycloak's end-session endpoint and back to the registered
post-logout URI.

**syslog over TLS.** `SyslogSink` verifies syslog-ng's certificate against the generated CA and
sends RFC 5425 octet-counted frames; syslog-ng writes each message as it arrived. Multi-byte text
arrives whole (a frame length counted in characters would cut it), a newline in attacker input
does not split a record, operator messages use the same envelope, and without the CA the sink
refuses the collector and drops rather than queues.

## The Helm chart in a cluster

```bash
bash scripts/helm-it.sh                 # create a kind cluster, install, check, delete the cluster
HP_IT_KEEP_CLUSTER=1 bash scripts/helm-it.sh   # leave it running to look around
```

[`scripts/helm-it.sh`](../../scripts/helm-it.sh) creates a kind cluster with Calico instead of kind's
default CNI, builds the image from the checkout and loads it, starts a Redis, and installs the chart
with [`tests/integration/helm/values.yaml`](../../tests/integration/helm/values.yaml): management,
metrics and the shared Redis on, and a NetworkPolicy admitting the operator ports from the
`monitoring` namespace only. Then it checks:

- the release becomes ready, and `/ready` answers through a port-forward with the store check in it;
- the management API answers an authorised request;
- the public Service carries the honeypot port and none of the operator ports, and the internal one
  is a ClusterIP;
- from a pod in another namespace, the honeypot answers and the metrics port does not; from a pod
  in `monitoring`, the metrics port answers.

kind's default CNI, kindnet, does not enforce NetworkPolicy at all, so on it the last check would
pass whatever the policy said. That is why the script installs Calico. `HP_IT_KIND_CNI=kindnet`
runs on kindnet anyway, for a quicker check of everything else, and prints that the policy check
was skipped.

kind, helm and kubectl are used from `PATH` when there; otherwise pinned versions are downloaded
into `.integration/bin` and checked against SHA-256 sums written in the script (Linux amd64; on
other platforms put the three on `PATH`). The Calico manifest is pinned and checked the same way.
Nothing is installed system-wide. A run takes 5 to 10 minutes, most of it the image build and
Calico starting, and the cluster needs about 2 GB of memory.

The [Kubernetes operator](kubernetes-operator.md) has a script of its own,
`deploy/operator/it.sh`, against a separate kind cluster: a HoneypotSensor reconciled to a running
pod as uid 65532, its status following the spec, and everything it owned removed when it is deleted.

## The image, the release steps, FIPS and the browsers

Each a script that needs only Docker, downloads what it needs into `.integration/` (pinned, checked
against published SHA-256 sums or by image digest), and touches nothing outside the checkout:

```bash
bash scripts/image-it.sh          # the image run hardened: listeners, /ready, healthcheck, /data, uid, no shell, seccomp
bash scripts/arm64-it.sh          # the same checks on the linux/arm64 image, under QEMU (docs/testing/arm64.md)
bash scripts/supply-chain-it.sh   # build, SBOM, provenance, syft, cosign sign/attest/verify against a local registry
bash scripts/repro-check.sh       # package and image built twice, byte-for-byte compared
bash scripts/fips-it.sh           # Node 22 with the OpenSSL 3.1.2 FIPS provider: tests/fips.test.ts and tests/integration/fips.test.ts
bash scripts/browsers-it.sh       # the browser suite in chromium, firefox and webkit, in Playwright's own image
```

What they check, and what they found, is in [supply chain](../operations/supply-chain.md),
[Kubernetes](../integration/kubernetes.md#security-context) and [FIPS mode](../operations/fips.md#verified-on).
`tests/integration/fips.test.ts` skips itself unless `HP_IT_FIPS=1`, which only `scripts/fips-it.sh`
sets, so the backends job's `HP_IT_REQUIRE=1` does not demand a FIPS provider.

## Upgrade and rollback

```bash
bash scripts/upgrade-it.sh          # the newest tag before HEAD against this checkout
bash scripts/upgrade-it.sh v0.4.0   # a named release
```

The previous release is unpacked from git into `.integration/upgrade/<tag>`, gets its own
`npm ci` (`HP_IT_UPGRADE_DEPS=link` reuses this checkout's `node_modules` instead, offline), and
`tests/integration/upgrade.test.ts` runs both over one data directory: the previous release
records probes and writes through the API, this checkout starts on the same data under the same
config file and must read all of it, starts again with every section it knows and writes more,
and then the previous release starts on that data again. `HP_IT_REDIS_URL` adds Redis as the hit
store's shared half. The suite skips itself unless `HP_IT_UPGRADE_FROM` is set. What it found
and what a rollback costs is in [upgrading](../start/upgrading.md#tested-upgrade-paths); the fast
variant, this checkout on both sides, runs in `npm test` (`tests/upgrade.test.ts`).

## In CI

[`.github/workflows/integration.yml`](../../.github/workflows/integration.yml) runs on every push to
main, every pull request, nightly, and on demand:

| Job | What it runs |
| --- | --- |
| `backends` | `integration-up.sh`, then `npm run test:integration` with `HP_IT_REQUIRE=1` |
| `helm` | `helm-it.sh` with the pinned tools, ignoring the runner's own |
| `operator` | `deploy/operator/it.sh` in kind, with the same pinned tools ([the operator in kind](kubernetes-operator.md)) |
| `arm64` | nightly and on demand: `arm64-it.sh`, the linux/arm64 image built and checked under QEMU ([arm64](arm64.md)) |
| `browsers` | nightly and on demand: the browser suite in chromium, firefox and webkit (every push already runs it per engine in `ci.yml`) |
| `upgrade` | `upgrade-it.sh` from the newest tag before HEAD, with a Redis service |
| `supply-chain` | on demand only: the steps `docker.yml` runs on a push to main, against a registry inside the job |

The backends come from the compose file rather than GitHub `services:`, because services start
before the checkout and cannot mount the realm, the collector configuration or the certificates.

The `supply-chain` job exists because `docker.yml` signs and attests only on a push to main, so
without it those steps would first run for real on the commit that needs them. It builds both
platforms with BuildKit's SBOM and provenance, pushes to the job's own registry, checks both are
attached, generates the CycloneDX SBOM, signs and attests with a throwaway key, and verifies the
signature and the attestation. With the `keyless` input it also signs through Sigstore with the
workflow's identity, the path `docker.yml` takes, and verifies that identity; that writes the
throwaway digest to the public Rekor log, which is why it is opt-in. The release's SLSA provenance
and npm provenance are exercised on a fork instead: see [the provenance dry run](provenance-dry-run.md).

## Vendor and identity test accounts

`tests/integration/vendors/` runs the block push connectors (Cloudflare, AWS WAF, Azure WAF), the
PagerDuty adapter and `[management.jwt]` against authentik end to end, on test accounts you create.
They need credentials no container can supply, so the `HP_IT_REQUIRE=1` CI job skips them like
everything else unconfigured. [Vendor test accounts](vendor-suites.md) lists every variable and the
least privilege to grant.

## Related

- [Testing](index.md) — the cheaper checks, and the unit suites these complement
- [Stores](../operations/stores.md) — Redis, Elasticsearch and PostgreSQL, and the privileges each needs
- [Soak testing](soak.md) — several replicas on one Redis for hours
- [Stores](../operations/stores.md) — Redis and Elasticsearch, and the privileges a key needs
- [Alert sinks](../operations/alert-sinks.md) — Kafka, Splunk HEC, OpenTelemetry, syslog
- [Single sign-on](../operations/single-sign-on.md) — the dashboard's OpenID Connect
- [Kubernetes](../integration/kubernetes.md) — the Helm chart under test
- [CONTRIBUTING.md](../../CONTRIBUTING.md#integration-tests)
