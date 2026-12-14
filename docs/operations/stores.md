# Stores

Where incidents and scores live: memory, a rotating file, Redis, Elasticsearch, PostgreSQL, and composites.
Where incidents and scores live: memory, a rotating file, Redis, Elasticsearch, ClickHouse, and composites.

← [Documentation](../index.md) · [Operations](index.md)

---

The **store** holds incidents and per-address scores. Every store implements the small
`HitStore` interface, so they are interchangeable: swap persistence without touching detection
or response.

```ts
interface HitStore {
  record(hit: HoneypotHit): void | Promise<void>;
  list(): HoneypotHit[] | Promise<HoneypotHit[]>;       // retained hits, oldest first, bounded
  scoreFor(ip: string): number | Promise<number>;
  query?(query: HitQuery): HoneypotHit[] | Promise<HoneypotHit[]>;
  exportSubject?(ip: string): SubjectExport[] | Promise<SubjectExport[]>;   // access requests
  eraseSubject?(ip: string): SubjectErasure[] | Promise<SubjectErasure[]>;  // erasure requests
}
```

| Store | Use it for |
| --- | --- |
| `MemoryStore` | the default: fast, in-process, lost on restart |
| `FileStore` | a single instance that must survive restarts: an append-only JSONL log with rotation |
| `RedisStore` | several replicas: shared scores and hit log, with optional score decay |
| `ElasticStore` | long-term searchable retention in Elasticsearch or OpenSearch |
| `PostgresStore` | long-term retention in a time-partitioned PostgreSQL table, for teams that already run Postgres (experimental) |
| `ClickHouseStore` | very large hit volumes: billions of rows, aggregates computed by the server (experimental) |
| `CompositeStore` | several at once: a fast primary for scoring plus a durable log |

```ts
import { CompositeStore, ElasticStore, FileStore, MemoryStore, RedisStore } from "@osqd/hackerpot";

new MemoryStore({ maxHits: 10_000 });
new FileStore({ path: "./data/hits.jsonl", loadOnStart: true });
new RedisStore({ redisOptions: { host: "127.0.0.1", port: 6379 }, keyPrefix: "hackerpot:", scoreTtlSeconds: 3600, maxHits: 1500 });
new ElasticStore({ node: "http://localhost:9200", index: "hackerpot-hits", apiKey: "…", onError: console.error });
new CompositeStore(redisStore, fileStore);     // reads from the first, writes to all
```

In the standalone service, a store is enabled by setting its location: `[store.file] path`,
`[store.redis] url`, `[store.elastic] node`, `[store.postgres] url`. With none, `MemoryStore` is used. With several, they
`[store.redis] url`, `[store.elastic] node`, `[store.clickhouse] url`. With none, `MemoryStore` is used. With several, they
are composed.

## A store never takes the honeypot down

`scoreFor` is on the request path: the engine reads an address's score for every flagged request.
The engine wraps it, so a broken store degrades to a score of 0 rather than failing the request, and
wraps `record` so a failed write is reported through `onError` (`kind: "store-error"` in the
service log) rather than raised.

That degradation only works if a failing read actually **fails**. A promise that never settles never
reaches the handler. So the network stores have deadlines: `RedisStore` rejects after
`max_retries_per_request` and `command_timeout_ms`, and `ElasticStore` after `timeout_ms`.
`PostgresStore` goes further and never makes a request wait on the database at all (below).
ioredis's "retry forever" mode would otherwise hang every request, grow its offline queue at the
attacker's rate, and in middleware mode hang the host application too. A dead logging backend should
cost you the log, not the service.

A store that fails silently looks exactly like a healthy one from outside. After changing store
settings, watch the log for `store-error`.

## `MemoryStore`

A bounded ring buffer: only the most recent `maxHits` incidents are kept, so a flood of distinct
requests cannot grow memory without limit. Per-address scores are kept separately and survive the
incidents that produced them, so blocking still works on hits that have aged out.

| Option | TOML `[store.memory]` | Default |
| --- | --- | --- |
| `maxHits` | `max_hits` | `10000` |
| `maxScoreEntries` | `max_score_entries` | `100000`, least recently updated shed first |
| `retentionMs` | `retention` | off (`"0"`); e.g. `"30d"`: hits, and scores not updated, older than this are dropped |

With no durable store, the management API, the dashboard and the IOC feed all read from here, so
`max_hits` is also how far back they can see. The config refuses `0` for either: `max_hits = 0`
looks like a retention setting and is an off switch for every read path.

## `FileStore`

Append-only JSONL, zero dependencies. Scores are rebuilt from the file on startup.

| Option | TOML `[store.file]` | Default |
| --- | --- | --- |
| `path` | `path` | required; setting it enables the store |
| `loadOnStart` | `load_on_start` | `true`: replay the file so scores survive a restart |
| `maxBytes` | `max_bytes` | `134217728` (128 MB): roll point; `0` disables rotation |
| `maxArchives` | `max_archives` | `10`; `0` keeps every archive |
| `maxArchiveAgeMs` | `max_archive_age_seconds` | `0` (off) |
| `compressArchives` | `compress_archives` | `true` |
| `maxScoreEntries` | `max_score_entries` | `100000` |
| `maxReadBytes` | — | `67108864` (64 MB): the most one read pulls from the tail of the file |
| `encryption` | `encrypt`, `key`, `key_file`, `old_keys` | off; AES-256-GCM per line, see [privacy](privacy.md#encryption-at-rest) |
| `onError` | — | |

**Writes are batched and asynchronous**, so the request path never blocks on the disk, and
`record()` resolves only once the line is durable, so read-after-write still holds. A synchronous
append would freeze every in-flight request for each disk write, at a frequency the attacker chose.

**Reads stream.** The file's size is a remote input: one record per malicious request, headers and up
to 64 KB of body included. Loading it whole was a remote out-of-memory on two paths, the management
reads and the startup replay, and the second meant a process that could not start again until
someone truncated the file. Both now stream a chunk at a time. A corrupt line is skipped rather than
turning every endpoint into a permanent 500.

### Rotation and retention

Left unrotated, the attacker decides how fast the file fills the volume, which takes down more than
the honeypot. So the live file rolls into a timestamped, gzipped archive at `max_bytes`, and archives
are pruned by count and age:

```
/data/hits.jsonl                                  # live segment, always < max_bytes
/data/hits-2026-08-29T11-28-22-411Z.jsonl.gz      # archives, newest first
/data/hits-2026-08-29T11-28-22-338Z.jsonl.gz
/data/hits.jsonl.scores.json                      # score checkpoint
```

Reads (`/incidents`, `/stats`, `/ioc`, `/sessions`, `/actors`) come from the live segment, so they
are bounded by `max_bytes`. Archives are for your own pipeline:

```bash
zcat /data/hits-*.jsonl.gz | jq -r 'select(.score >= 10) | .ip' | sort -u
```

**Scores survive rotation.** Rotation empties the live segment and `load_on_start` replays it, so on
its own the first roll would silently reset every attacker's accrued score on the next restart, and
cumulative score is what crosses `block_threshold`. A small checkpoint (`<path>.scores.json`) is
written at each roll, at the one moment the live segment is empty, so checkpoint plus live segment is
the complete history with nothing counted twice. An address's score is kept even after the archives
holding its records are pruned.

Set `max_bytes = 0` only when something else rotates the file (logrotate, a sidecar). The config
refuses `max_bytes = 0` with `max_archives > 0`, since nothing would ever create or prune an archive.

`RotatingJsonlWriter` and `ScoreLedger` are exported, if you want the same guarantees for a log of
your own.

## `RedisStore`

Shares scores and the hit log across every instance pointing at one Redis: essential behind a load
balancer, where an attacker's requests land on different replicas.

| Option | TOML `[store.redis]` | Default |
| --- | --- | --- |
| `client` or `redisOptions` | `url` | required; setting `url` enables it |
| `keyPrefix` | `key_prefix` | `"hackerpot:"` |
| `scoreTtlSeconds` | `score_ttl_seconds` | none (`0` in TOML): scores never expire |
| `maxHits` | `max_hits` | `10000` |
| — | `max_retries_per_request` | `3`; `0` waits forever, and hangs requests during an outage |
| — | `command_timeout_ms` | `5000`; `0` disables |
| `retentionSeconds` | `retention` | off (`"0"`); hit-log entries older than this are swept, score keys expire this long after the last hit |

**Why a score TTL matters.** Without one, an address's suspicion only grows. A TTL on the score key,
refreshed on each hit, lets a quiet address decay, so a shared address that tripped something once
does not stay near the block threshold forever.

**`max_hits` is Redis's memory ceiling.** The hit log is one list holding whole incidents, bodies
included, so its worst case is `max_hits × 64 KB`: 10,000 is roughly 630 MB. Size it against the
memory Redis actually has. A `maxmemory-policy` does not help: the log is a single key, so LRU
eviction discards the small score and block keys (the state blocking depends on) before it touches
the list that is growing. An attacker who fills it gets Redis OOM-killed and restarted empty, which
resets every score and every block. The compose file sets `REDIS_MAX_HITS=1500` to fit its 256 MB
container; raise both together.

A plain `limit` read slices the list server-side; a filtered read fetches and matches locally,
because trimming before filtering would answer from the newest N records rather than the newest N
matches.

## `ElasticStore`

Hits become documents you can dashboard in Kibana or OpenSearch Dashboards and retain far longer
than any other store. Dependency-free: it talks to the REST API over `fetch`.

| Option | TOML `[store.elastic]` | Default |
| --- | --- | --- |
| `node` | `node` | required; http(s); setting it enables the store |
| `index` | `index` | `"hackerpot-hits"` |
| `apiKey` | `api_key` | sent as `ApiKey …` |
| `username`, `password` | `username`, `password` | Basic; both or neither, and setting one is a startup error |
| `maxHits` | `max_hits` | `1000`: documents a read returns |
| `refresh` | `refresh` | `false`; `true` makes each write immediately searchable (slower; for tests) |
| `timeoutMs` | `timeout_ms` | `10000`; `scoreFor` is on the request path |
| `schema` | `schema` | `"native"`; `"ecs"` writes Elastic Common Schema documents (below) |
| `retentionSeconds` | `retention` | off (`"0"`); documents older than this are deleted |
| `retentionMode` | `ilm` | `"delete_by_query"`; `ilm = true` installs an ILM policy instead |
| `onError`, `fetch` | — | |

Scores are a `sum` aggregation over an address's documents, with no decay. **`record()` never
throws**: a cluster that is down cannot take the honeypot offline, and failures go to `onError`.
Pair it in a `CompositeStore` with a `RedisStore` for fast shared scoring *and* searchable retention.

### The privileges its key needs

An API key scoped to the store's index needs these index privileges, and no others:

| Privilege | For |
| --- | --- |
| `create_index` | creating the index, with its mapping, before the first write |
| `create_doc` | writing incidents |
| `read` | reads, filtered queries and score aggregations |
| `delete` | retention by `delete_by_query`, and subject erasure |
| `view_index_metadata` | the readiness probe (`HEAD /<index>`) |
| `maintenance` | the refresh before an erasure, so a write from a moment ago is erased too |

Cluster privileges, only for what uses them: `manage_index_templates` for the ECS template (without
it the store records anyway and reports the refusal), `manage_ilm` for `ilm = true`. No `monitor`:
the readiness probe deliberately avoids `_cluster/health`. The integration suite runs every store
operation under a key holding exactly this list against Elasticsearch 8.19
([integration tests](../testing/integration.md)).

### ECS documents

```toml
[store.elastic]
node = "https://es.internal:9200"
index = "hackerpot-ecs"
schema = "ecs"
```

With `schema = "ecs"` each incident is written as an Elastic Common Schema 8.x document:
`@timestamp`, `event.kind: alert`, `source.ip`, `url.*`, `http.request.method`,
`user_agent.original`, `rule.*`, `observer.type: honeypot`, `threat.*` where a detector names an
ATT&CK technique honestly, and HackerPot's own fields under `hackerpot.*`. Kibana's security
views and ECS detection rules then read the index without an ingest pipeline. The whole mapping is
in [field mappings](../reference/field-mappings.md#ecs).

The store document is the **lossless** variant of the ECS rendering the sinks send: nothing is
clipped, and the headers, the body, the full detections and the enrichment are kept under
`hackerpot.*`, because a store is not a sink and the dashboard must get back exactly what was
recorded. Those open-ended objects are mapped `enabled: false`, stored and not indexed: their keys
are attacker-chosen, and dynamically mapping a thousand distinct header names would exhaust the
index's field limit and start failing writes.

Before the first write the store installs a composable index template named after the index
(`PUT _index_template/<index>`, `ECS_INDEX_MAPPINGS`), then creates the index with the same
mapping. A refused template is reported through `onError` and is not fatal: the key the honeypot
holds is often scoped to its own index, and refusing to record over a missing template would trade
a convenience for the evidence. `ecsIndexTemplate(index)` returns the template for installing it
yourself.

**Reads decode both layouts**, document by document, so the dashboard and every
`queryHits` caller work whichever schema wrote a record. Filters are pushed down on the configured
layout's field names (`source.ip`, `@timestamp`, and in ECS also `hackerpot.detectors` and
`hackerpot.fingerprint`, which the ECS mapping declares as keywords), so switching an existing
index from one layout to the other leaves the older documents out of filtered reads. Point `index`
at a new name when you switch.

## `PostgresStore`

*Experimental.* Hits in one PostgreSQL table, range-partitioned by time, for a team that already
runs, backs up and monitors Postgres and would rather query incidents with SQL than run a search
cluster. The driver is the optional peer package `pg`: install it beside hackerpot
(`npm install pg`). A service configured with `[store.postgres]` and no `pg` refuses to start and
says so; nothing else loads it.

```toml
[store.postgres]
url = "postgres://hackerpot@db.internal:5432/hackerpot"   # or a secret reference
password = "vault:secret/data/hackerpot#pg_password"
partition = "day"
retention = "90d"
tls = true
tls_ca = "/etc/hackerpot/db-ca.pem"
```

| Option | TOML `[store.postgres]` | Default |
| --- | --- | --- |
| `connectionString` or `pool` | `url` | required; `postgres://` or `postgresql://`; setting it enables the store. May be a [secret reference](secrets.md) |
| `password` | `password` | none; kept out of the URL so it can be a reference of its own |
| `schema`, `table` | `schema`, `table` | `"public"`, `"hackerpot_hits"`; lowercase letters, digits and `_`, checked rather than escaped. The schema must exist |
| `partition` | `partition` | `"day"`, or `"month"`; fixed when the table is created |
| `migrateOnStart` | `migrate_on_start` | `true` |
| `poolSize` | `pool_size` | `10` |
| `statementTimeoutMs` | `statement_timeout_ms` | `5000`: the server's `statement_timeout`; the client gives up a second later |
| `connectTimeoutMs` | `connect_timeout_ms` | `5000` |
| `tls` | `tls`, `tls_ca`, `tls_verify` | off; `tls_ca` is a PEM bundle read at startup, `tls_verify = false` is for a lab. `sslmode` in the URL works too |
| `maxHits` | `max_hits` | `1000` (at most 10 000): rows a read returns |
| `batchSize`, `flushMs`, `maxQueued` | `batch_size`, `flush_ms`, `max_queued` | `100`, `1000`, `10000` |
| `scoreRefreshMs` | `score_refresh` | `30s` |
| `maxScoreEntries` | `max_score_entries` | `100000` |
| `retentionSeconds` | `retention` | off (`"0"`) |
| `onError`, `onSweep`, `loadModule` | — | |

### The table

One parent table, `PARTITION BY RANGE (ts)`, with a partition per UTC day (`hackerpot_hits_p20261214`)
or month (`hackerpot_hits_p202612`). Each row has the columns the dashboard and the management API
filter on, and the incident itself as `jsonb`:

| Column | Holds | Index |
| --- | --- | --- |
| `seq` | insertion order, the tie-break between equal times | with `ts` |
| `id`, `ts` | the hit's id and time | unique `(id, ts)`, so a retried batch is not written twice; `(ts DESC, seq DESC)` |
| `ip` | the source address (or its pseudonym, which is why it is `text`, not `inet`) | `(ip, ts DESC)` |
| `tenant`, `sensor`, `site` | the sensor stamp | `(tenant, ts DESC)`, `(sensor, ts DESC)` |
| `fingerprint` | the actor fingerprint | `(fingerprint, ts DESC)` |
| `detectors` | every detector that fired, `text[]` | GIN |
| `score` | the points this hit added | |
| `doc` | the whole incident | |

Partitions are created as hits arrive and a period ahead, under the same advisory lock as the
migrations, so replicas never race to create one. Every string is made storable before it is
written: Postgres refuses a NUL character and an unpaired UTF-16 surrogate, both of which a scanner
can put in a header, so they become U+FFFD rather than failing the batch they rode in. If the
database still refuses a row, the rest of its batch is written without it and the loss is counted
(`reason="rejected"`).

### Migrations

The schema is versioned in `<table>_migrations`; the partition size chosen at creation is kept in
`<table>_settings`. Pending migrations run in one transaction holding
`pg_advisory_xact_lock(hashtext('hackerpot:<schema>.<table>'))`, so several replicas starting
together apply each version exactly once and the others wait and find nothing to do. Every
statement is `IF NOT EXISTS`, so a migration interrupted part-way is finished by running it again.

With `migrate_on_start = true` (the default) the service migrates as it starts. To keep schema
changes in your own release process, set it to `false` and run the commands yourself; until then
the store's writes fail with a `store-error` naming what is pending:

```sh
hackerpot store status    # applied and pending versions, and the partitions; exits 1 while any is pending
hackerpot store migrate   # applies them; safe beside running replicas
```

The role needs `CREATE` on the schema to migrate and create partitions, and `SELECT`, `INSERT`,
`UPDATE` and `DELETE` on the tables, plus ownership of old partitions for retention to drop them.

### Nothing on the request path waits for Postgres

`record()` puts the hit in the same bounded batch queue the SIEM sinks use and returns. Batches of
`batch_size` are written with one parameterised multi-row `INSERT` every `flush_ms` or as soon as
one fills. Past `max_queued` waiting hits, new ones are dropped and counted; a failing batch is
retried with backoff and dropped after its third attempt. Both show on
`hackerpot_store_dropped_total{store="postgres"}` and alert as
[HackerpotStoreDropping](alerts.md#hackerpotstoredropping). On shutdown what is queued is written
once more before the pool closes. A hit is readable once its batch is written, up to `flush_ms`
after it was recorded.

`scoreFor()` answers from an in-process cache of per-address totals. An address the cache does
not hold, or holds for longer than `score_refresh`, is looked up (`sum(score)` on the `ip` index)
in the background, at most 32 at a time, and the next request sees the answer. So a replica's first
request from an address that has history only on another replica scores without that history, and
a score shared across replicas lags by up to `score_refresh`. When replicas must share exact scores
at once, enable `[store.redis]` beside it: Redis is then the composite's primary for scoring, and
Postgres keeps the long-term record.

### Reads

Every `query()` filter is SQL with its value as a bind parameter: `ip`, `fingerprint`, `sensor`,
`site` as equality, the tenant list as `tenant = ANY($n)` (an empty list matches nothing),
`detector` as `detectors @> ARRAY[$n]` on the GIN index, `sinceMs` as `ts >= $n`. Because every
filter is exact on this schema, `limit` is applied in SQL too, newest first, then reversed. No value
from a request or a hit is ever part of a statement's text; the schema, table and partition names
are the only identifiers, and they are checked against a strict pattern rather than escaped.

### Retention, erasure, annotations

Retention **drops whole partitions** whose range ended before the cutoff, which is instant and
leaves no bloat, where deleting rows from a busy table is neither. The cost is granularity: a row
is kept until its whole partition is past the age, so up to a day (or a month) longer than
`retention`. Pick `partition = "day"` when that matters. On a sensor with `[sensor] tenant`, where
one table may hold several tenants with their own retention, the sweep deletes that tenant's old
rows instead, at most 10 000 a pass. Sweeps run on the store's own timer with partition upkeep,
gated by `[cluster]` when it is on, and log `kind: "retention"`.

With [legal holds](legal-holds.md) on and a hold active, an expired partition is first checked for
a held row, under a lock that holds back writes to it (reads go on) until the drop. A partition
with one is not dropped: its other rows are deleted, at most 10 000 a pass, and the partition goes
on a later pass once nothing in it is held. Every hold selector has a column (`ip`, `ts`, `id`,
`fingerprint`, `detectors`, `sensor`, `site`, `tenant`), so the condition is exact and every value
in it a bind parameter. A hold whose range does not parse stops retention, which logs it once.
The tenant sweep and erasure carry the same condition; an erasure's report counts the held rows it
kept.

Erasure deletes rows (`DELETE … WHERE ip = $1`), marks any of the address's hits still queued so
they are never written, waits for a batch being written, and forgets the cached score. A late
reputation verdict changes a queued hit in place, or updates `doc` by id once written.
`hackerpot privacy rekey` moves pseudonyms in the `ip` column and the document's `ip` field.

Readiness is `SELECT 1` under a two-second deadline. Backups are `pg_dump`'s job, not
`hackerpot backup`'s; see [backup](backup.md). [Data residency](residency.md) checks the host in
`url`, and names an RDS or Aurora endpoint's region from its host name.
## `ClickHouseStore`

Experimental. For hit volumes the other stores were not built for: a sensor fleet under constant
scanning writes tens of millions of rows a day, and ClickHouse keeps them compressed and
aggregates over all of them in a fraction of a second. Dependency-free: it talks to the
[HTTP interface](https://clickhouse.com/docs/interfaces/http) over `fetch`.

```toml
[store.clickhouse]
url = "https://ch.internal:8443"
database = "security"
username = "hackerpot"
password = "env:CLICKHOUSE_PASSWORD"
retention = "180d"
```

| Option | TOML `[store.clickhouse]` | Default |
| --- | --- | --- |
| `url` | `url` | required; http(s); setting it enables the store. May be a [secret reference](secrets.md) |
| `database` | `database` | `"default"`; created if missing |
| `table` | `table` | `"hackerpot_hits"`; `{tenant}` in it gives each tenant a table of its own |
| `username`, `password` | `username`, `password` | HTTP basic auth; a password needs a username. `password` may be a secret reference |
| `timeoutMs` | `timeout_ms` | `10000`, per request, also sent as the server's `max_execution_time` |
| `scoreTimeoutMs` | `score_timeout_ms` | `1000`: the score lookup is on the request path |
| `scoreCacheMs` | `score_cache_ms` | `5000`: an address's score is reused this long, with later hits added; `0` asks every time |
| `maxHits` | `max_hits` | `1000`: rows a read returns, at most 10000 |
| `batchSize`, `flushIntervalMs` | `batch_size`, `flush_interval_ms` | `1000` rows, `1000` ms: an insert is sent when either is reached |
| `maxBuffered` | `max_buffered` | `10000` rows waiting; past it a hit is dropped and counted |
| `asyncInsert` | `async_insert` | `false`; `true` asks the server to buffer too (`async_insert=1`, `wait_for_async_insert=1`) |
| `engine` | `engine` | `"MergeTree"`; `"ReplicatedMergeTree"` uses the server's `default_replica_path` and `default_replica_name` |
| `cluster` | `cluster` | `""`; the DDL and deletes run `ON CLUSTER` this name |
| `retentionSeconds` | `retention` | off (`"0"`); the tables' TTL |
| `eraseMode` | `erase_mode` | `"lightweight"` (`DELETE FROM`); `"mutation"` (`ALTER TABLE … DELETE`) |
| `onError`, `fetch` | — | |

### Writes never wait

`record()` appends the row to a buffer and returns: nothing on the request path waits for
ClickHouse. The buffer is sent as one `INSERT … FORMAT JSONEachRow` when `batch_size` rows are
waiting or every `flush_interval_ms`, one batch at a time. ClickHouse wants that shape: every
insert makes a part on disk, and thousands of single-row inserts a second end in "too many parts"
refusals. A batch that fails is retried after a backoff (1 s, doubling, at most 30 s) under the
same `insert_deduplication_token`, so an insert that reached the server and lost its answer is not
written twice; after three attempts it is dropped. A full buffer drops the newest hit. Both drops
are counted, `hackerpot_store_dropped_total{store="clickhouse",reason="queue_full"|"failed"}`,
beside `hackerpot_store_written_total` and `hackerpot_store_queued` ([metrics](metrics.md)), and
the [`HackerpotStoreDropping`](alerts.md#hackerpotstoredropping) alert fires on either. Shutdown
sends what is buffered before the process exits.

Reads include the hits still in the buffer, so the dashboard shows a hit the moment it is
recorded. Scores are `sum(score)` over an address's rows plus what is still buffered, cached for
`score_cache_ms` with every later hit added, so a busy address costs one aggregate query per five
seconds rather than one per request. A lookup that takes longer than `score_timeout_ms` reads as 0,
as every store's failure does.

### The tables

The first write creates the database and three tables, recording each numbered migration in
`<table>_migrations`; every statement is `IF NOT EXISTS`, so replicas starting together all
succeed. `CLICKHOUSE_MIGRATIONS` holds the statements, for creating the tables yourself with a
user that may not run DDL.

| Table | Engine | |
| --- | --- | --- |
| `<table>` | `MergeTree`, `PARTITION BY toYYYYMM(timestamp)`, `ORDER BY (tenant, timestamp, ip)` | one row per hit: the hit as recorded in `doc` (ZSTD), plus the columns reads filter and group on. `tenant`, `method`, `responded_with`, `sensor`, `site` and each detector are `LowCardinality`. Bloom-filter skip indexes on `ip`, `id`, `fingerprint` and `detectors` |
| `<table>_annotations` | `ReplacingMergeTree(at)`, `ORDER BY id` | late reputation verdicts. ClickHouse has no cheap update, so a verdict is a row that reads merge into its hit |
| `<table>_migrations` | `MergeTree` | the applied schema versions |

The sort key is chosen for the dashboard: every list is "the newest N, perhaps for one tenant",
which reads in key order and stops early. Lookups by address, hit id, fingerprint or detector use
the skip indexes. Monthly partitions let the TTL drop whole parts.

The user needs `SELECT`, `INSERT` and `ALTER DELETE` on the three tables, `SELECT` on
`system.tables`, and, unless you create the tables yourself, `CREATE DATABASE`, `CREATE TABLE` and
`ALTER MODIFY TTL`. The readiness probe is `SELECT 1` with these credentials, not `/ping`, which
answers without authenticating.

### Reads and aggregates run in ClickHouse

Every `HitQuery` field becomes a `WHERE` clause: `ip`, `detector` (`has(detectors, …)`),
`fingerprint`, `sinceMs`, `sensor`, `site`, `tenants`, and `limit`. Every value travels as a
[query parameter](https://clickhouse.com/docs/interfaces/cli#cli-queries-with-parameters)
(`{ip:String}` in the statement, `param_ip` on the URL); nothing from a request or a hit is
spliced into SQL. The only names that are come from the configuration (database, table, cluster),
and anything but a plain identifier is refused at startup. The shared filter runs again over the
answer, as for every store that pushes down.

`/stats` is computed by the server over **everything the table holds**, not over the newest
`max_hits` rows as with the other stores: the count, the distinct addresses (`uniq`, exact up to
65,536 and within about 2% past it), first and last seen, hits per detector and per response, and
the ten addresses with the highest summed score. A tenant-bound reader's `/stats` adds a tenant
filter to the same queries. If the server cannot answer, `/stats` falls back to `list()`.
`ClickHouseStore.timeline()` (hits per time bucket) and `top()` (top addresses, paths, detectors,
fingerprints, responses or sensors) answer the same way for code embedding the library. Sessions,
actors and indicators still read `list()`.

### Retention, erasure, tenants

`retention` becomes the tables' TTL (`TTL toDateTime(timestamp) + toIntervalSecond(N)`), set or
removed at startup only when it differs from what the table has, because changing a TTL rewrites
every part. ClickHouse drops expired rows as it merges, so no sweep runs here and rows can outlive
the age by the time until the next merge of their part.

A TTL cannot skip rows under a [legal hold](legal-holds.md), so with `[holds] enabled` the store
removes the TTL from both tables at startup (the startup line says `retention=Ns by sweep (holds)`)
and runs a sweep every five minutes, gated by `[cluster]`: it reads up to 10 000 ids of rows past
the age that no active hold covers, then deletes their annotations and the rows in the configured
`erase_mode`, the age and hold condition repeated in the delete. Holds become `{h<i>_<what>:Type}`
parameters on the store's columns, so nothing from a hold is in the statement text. Holds naming
more members than fit in one request (512 KiB of parameters), or a range that does not parse,
stop the sweep and erasure until lifted, logged once. A TTL covers a whole table, so a tenant
with its own `[tenants.<id>] retention` needs `table = "…_{tenant}"`, and the store refuses to start
otherwise. `{tenant}` is replaced with the tenant id, characters other than letters, digits and
`_` becoming `_` (so `acme-eu` and `acme_eu` would share a table; tenant filters still keep their
rows apart).

An erasure (`DELETE /privacy/subjects/:ip`, `hackerpot privacy erase`) deletes the address's rows
and their annotations and drops its buffered hits, keeping any a legal hold covers (counted in the
report). **Deletion in ClickHouse is asynchronous on
disk.** With `erase_mode = "lightweight"` the rows are masked at once, so no query returns them
afterwards, and are physically removed as their parts merge. With `"mutation"` an `ALTER TABLE …
DELETE` rewrites the affected parts in the background, and the rows stay readable until it
finishes. In both cases the bytes are gone only later. To confirm, watch `system.mutations` for the
table until `is_done = 1`, and `OPTIMIZE TABLE … FINAL` if a deadline requires the bytes gone now.
A batch already on the wire when the erasure ran is named in the report's `errors`; run the
erasure again.

Tenant filtering is exact (`has({tenants:Array(String)}, tenant)`), and an empty list matches
nothing. `hackerpot privacy rekey` does not cover this store yet. The ClickHouse host is listed in
the [residency report](residency.md), ClickHouse Cloud regions included. Backups are ClickHouse's
own `BACKUP TABLE`; `hackerpot backup` notes the store and skips it.

### Sizing

A hit row is about 0.3–1 KB compressed, mostly `doc`; headers and bodies dominate, so a honeypot
capturing bodies sits at the top of that range. Rough guide:

| Hits a day | A month on disk | Server |
| --- | --- | --- |
| up to 1 million | under 30 GB | 2 vCPU, 4 GB RAM; a shared server is fine |
| 10 million | 100–300 GB | 4 vCPU, 16 GB RAM, SSD |
| 100 million | 1–3 TB | 8–16 vCPU, 32–64 GB RAM, several disks or a replicated pair |

On the sensor side the buffer is the memory cost: `max_buffered` rows of up to the hit's size
(tens of MB at the default 10,000). Raise `batch_size` (to 10,000–50,000) before raising the flush
rate: fewer, larger inserts are what the engine wants, and keep it near one insert a second per
sensor. With many small sensors writing one server, `async_insert = true` lets the server coalesce
their batches. For a replicated table, create it with `engine = "ReplicatedMergeTree"` and
`cluster`, and point every sensor at the cluster through a load balancer or a `Distributed` table
you create yourself.

## Retention by age, export and erasure

Every store above can drop records past an age, and every one can export or erase everything it
holds about one address, for data-subject requests. A `CompositeStore` fans both out to every
store and reports per store. Sweeps run on their own timer, never on the request path, and log
`kind: "retention"` when they remove something. See [privacy and data governance](privacy.md)
for the details per backend, for pseudonymised addresses (`PseudonymizingStore`) and for the
file store's encryption.

## `CompositeStore`

`new CompositeStore(primary, ...others)` writes every hit to all of them and reads (`list`,
`scoreFor`, `query`) from the primary. The usual shape is a fast primary for scoring and a durable
audit log beside it. The service composes automatically when more than one store is enabled.

## Reading a store

`list()` returns the retained hits **oldest first**, on every backend, bounded by that backend's
retention. `ElasticStore` queries newest-first (with `size`, that is what selects the newest
documents) and reverses before returning, so a caller never needs to know which store is behind it.

`query(q)` is an optional bounded, filtered read with the same ordering:

```ts
interface HitQuery {
  ip?: string;          // only this source address
  detector?: string;    // only hits where this detector fired
  fingerprint?: string; // only this actor fingerprint
  sinceMs?: number;     // at or after this epoch-ms time
  limit?: number;       // at most this many: the MOST RECENT ones
}
```

Every built-in store implements it, each pushing down what its backend can: Postgres turns every
filter and the limit into parameterised SQL, Elasticsearch turns `ip` and `sinceMs` into a real
query, Redis slices for a plain `limit`, the file store streams into a bounded window, and the
memory store walks back from the newest hit and stops at `limit`.
All six stores implement it, each pushing down what its backend can: ClickHouse turns every field
into a `WHERE` clause, Elasticsearch turns `ip` and `sinceMs` into a real query, Redis slices for a plain `limit`, the file store streams into a bounded
window, and the memory store walks back from the newest hit and stops at `limit`.

**A custom store can omit `query()`.** Callers fall back to `list()` with identical filtering
(`queryHits`, `applyQuery`, `matchesQuery`, `takeLatest` are exported), so it is a performance
interface, never a correctness one. The aggregate endpoints read `list()` by design, except that
`/stats` first asks the optional `summarize()`, which only `ClickHouseStore` implements (and the
composite, pseudonymising and tenant wrappers pass through).

## A store of your own

```ts
import type { HitStore, HoneypotHit } from "@osqd/hackerpot";

class SqlStore implements HitStore {
  async record(hit: HoneypotHit) { await db.query("insert into hits (id, ip, doc, score) values ($1, $2, $3, $4)", [hit.id, hit.ip, hit, hit.score]); }
  async list() { return (await db.query("select doc from (select doc, ts from hits order by ts desc limit 10000) t order by ts")).rows.map((r) => r.doc); }
  async scoreFor(ip: string) { return Number((await db.query("select coalesce(sum(score), 0) as s from hits where ip = $1", [ip])).rows[0].s); }
}
```

Keep `scoreFor` fast and give it a deadline: it runs on every flagged request. Keep `list()`
bounded: the aggregate endpoints read all of it. Implement `exportSubject` and `eraseSubject`
too if the store should take part in [access and erasure requests](privacy.md#access-and-erasure-requests);
each returns one report per backend (`{ store, hits, truncated }` and
`{ store, removed, scores, errors? }`), and receives the address as stored, which is the token
when pseudonymisation is on.

## What a restart needs

Changing any `[store.*]` section needs a restart: swapping the store would discard accrued scores.
The same is true of `[blocklist]`. See [runtime changes](runtime-changes.md).

## Related

- [Management API](management-api.md) — what reads the store
- [Scores and escalation](../concepts/scoring.md) — what `scoreFor` feeds
- [Docker](../integration/docker.md) — the compose stack's Redis and volume
- [Privacy and data governance](privacy.md) — pseudonyms, retention, export, erasure, encryption
- [Integration tests](../testing/integration.md) — the stores against real Redis, Elasticsearch and PostgreSQL
- [Integration tests](../testing/integration.md) — both stores against real Redis and Elasticsearch, and ClickHouse with `HP_IT_CLICKHOUSE_URL`
