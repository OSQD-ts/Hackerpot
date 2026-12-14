# Backup and restore

A verified bundle of what an installation keeps, and the drill that proves it restores.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental. A volume snapshot copies files; it cannot tell you whether every part is there,
whether anything changed since, whether the operator log still verifies, or whether the backup
opens with the keys you have now. `hackerpot backup` answers those:

```bash
hackerpot backup create --out /backups/hp-$(date +%F).jsonl.gz
hackerpot backup restore /backups/hp-2026-12-13.jsonl.gz          # verify and report; writes nothing
hackerpot backup restore /backups/hp-2026-12-13.jsonl.gz --yes    # restore, with the service stopped
hackerpot backup drill                                            # restore the newest into scratch, start it, time it
```

## What is in a bundle

| Part | From | Notes |
| --- | --- | --- |
| `honeytokens` | `[honeytokens] path`, file backend | token material: always worth encrypting |
| `triage` | `[triage] path`, `store = "file"` | records, comments and suppressions |
| `policy-history` | `[policy.history] path`, `store = "file"` | every policy version and proposal |
| `oplog` | `[oplog] path`, every rotated file and the [time-stamp anchors](operator-log.md#anchoring-with-a-time-stamping-authority) (`<path>.anchors`) | its hash chain is checked on the way in and on the way out; the anchors are carried as they are, and `hackerpot oplog verify --anchors <path>.anchors --tsa-ca <bundle>` checks them after a restore |
| `redis` | every key under `[store.redis] key_prefix` | `DUMP` payloads with their TTLs, found with `SCAN`; covers the Redis-backed triage, history, honeytoken registry and blocklist |
| `hits` | `[store.file] path` and its archives, with `--hits` | `--hits` also adds the hit list and score keys in Redis |
| `scores` | `<[store.file] path>.scores.json`, with `--hits` | the score checkpoint; it and the live segment are one history, so it travels with the hits |
| `blockpush` | `[blockpush] state_path` | the pushed entries, pending approvals and removals |
| `kits` | every file under `[kits] dir` | `kits.json` and each installed kit version, exactly as signed; staging directories and `.tmp` files are left out |
| `playbooks` | `[playbooks] state_path` | runs waiting for approval or a wait step (with `[cluster]` and no `state_path` they are in Redis, so in the `redis` part) |
| `holds` | `[holds] path` | the legal holds |
| `change-control` | `[change_control] state_path` | the approved value of every protected area, **secrets included**, and the pending changes |
| `access` | `[access] state_path` | access requests and grants |
| `archive` | `[archive] state_path` (default `<[store.file] path>.archive.json`) | which segments the archive tier has stored |
| `scim` | `[dashboard.scim] path`, `store = "file"` | the provisioned users and groups |
| `data-keys` | `[store.file] kms_key_file` (default `<path>.keys.json`), with `kms` set | the wrapped data keys; merged on restore, see below |

Each state part is there only when its feature is on and keeps its state in a file. A state file
is copied whole, as bytes, not line by line: a restored file is byte-for-byte the one backed up.
None of them is sealed with the store key on disk, so in a plain bundle they are readable as they
are on the host. `change-control` is the one to mind: it holds approved secret values (the file is
mode `0600`). With a store key the bundle is encrypted like every other part; with `--plain` or no
key, `backup create` says so for this part in particular.

Elasticsearch is not in a bundle: back it up with the cluster's
[snapshot API](https://www.elastic.co/guide/en/elasticsearch/reference/current/snapshot-restore.html),
which copies segments consistently and incrementally in a way no client can. The
[Postgres store](stores.md#postgresstore) is not in a bundle either: back its hits table up with
`pg_dump` (for example `pg_dump --table='public.hackerpot_hits*' --format=custom`, which takes the
partitions, the migrations table and the settings table together), or with the database's own
continuous archiving if it has one. With `--hits` the manifest lists both under `skipped`. The Redis part is
which copies segments consistently and incrementally in a way no client can. ClickHouse is not in
a bundle either: back the hit tables up with its own
[`BACKUP TABLE`](https://clickhouse.com/docs/operations/backup), and the bundle's manifest lists
the store as skipped. The Redis part is
bounded (100,000 keys, 256 MiB of payload) and refused past that rather than cut short; a Redis that
large is backed up with its own RDB or AOF persistence. Redis values are copied as stored: a Redis
honeytoken registry's entries stay sealed with the store key inside the bundle, so restoring them
needs that key (keep it in `old_keys`, or keep its retired entry in the key file). `RESTORE` needs a Redis whose RDB version
can read the `DUMP` payloads: the same major version, or newer.

## The format

One JSON Lines file, gzip-compressed when its name ends in `.gz`:

```
{"format":"hackerpot-backup/1","created":"…","version":"…","configHash":"…","sensor":{…},"encryption":{…}}
hpe1:K3FQ7ZRN:…      one record per line: {"p":"triage","f":"","d":"<line>"}, {"p":"holds","d":"<whole file, base64>"},
                     {"p":"kits","n":"internal-wiki/1.0.0/kit.toml","d":"<base64>"}, or {"p":"redis","k":…,"t":…,"d":…}
…
hpe1:K3FQ7ZRN:…      the manifest: per part, the record count and SHA-256; the header's SHA-256; the oplog chain
```

Lines the store sealed are written opened, and the whole bundle is sealed instead with a data key
of its own (AES-256-GCM per record, the `hpe1:` format of the hit log). That key is in the header,
wrapped by the key service when [`[store.file] kms`](privacy.md#keys-in-a-key-service) is set, or
sealed with the store key otherwise. So a bundle keeps opening after `hackerpot store rekey`
rotates the store's key, and restores into an installation whose key is different, as long as it
can still reach the key service (or holds the old static key in `old_keys`).

Encryption is on whenever the store has a key. Without one, or with `--plain`, the bundle is plain
JSON and the command says so: keep it where access is controlled.

## What restore checks

Before anything is written:

- the header is a `hackerpot-backup/1` header, and its SHA-256 matches the manifest's (a swapped
  header is refused);
- every record opens with the bundle's key (an edited or damaged record is refused);
- every part's record count and SHA-256 match the manifest (a removed, added or reordered record is
  refused), and nothing follows the manifest (a bundle cut short has none);
- the operator log's entries hash to what they claim and link into one chain. A chain that did not
  verify when the backup was taken is restored as it was, with a warning, because it is evidence;
  one that verified then and does not now was altered since, and is refused;
- a kit store file's relative path is plain names only (no `..`, no leading `/`, no dot entries),
  and every other state part holds exactly one file;
- the bundle's config hash is compared with this config's; a difference is a note, not a refusal.

In a sealed bundle every record, the manifest included, is authenticated, so these catch an editor.
In a plain bundle the hashes catch damage; someone who recomputes them can change a plain bundle
undetected, except for the operator log, whose chain they cannot recompute without being noticed
by a copy of its head kept elsewhere.

Without `--yes` restore stops there, prints a JSON report on stdout (each part, its target, and
whether that target holds data now) and exits `1`. With `--yes` it writes each part beside its
target (`<file>.restore-<pid>.tmp`), re-sealed with the store key in force now, then moves every
existing file of that part aside as `<file>.pre-restore-<time>` (never deleted), then moves the new
files into place. Redis keys are written with `RESTORE … REPLACE`, keeping their TTLs. Parts this
config does not keep in a file (triage in Redis, say) are skipped and named in the report.

State files go back to where this config puts them, staged and moved the same way. The kit store
is restored as a directory: written into `<dir>.restore-<pid>-<id>.tmp/`, then the existing store
is moved aside whole as `<dir>.pre-restore-<time>` and the staged one renamed into place.

The wrapped data keys are the exception: they are **merged**, not replaced. Restored lines are
re-sealed with the data key this installation has now, so its own key file must survive the
restore. The bundle's entries are added beside its own (one the file already holds is left as it
is), and a bundle entry that was `current` is added as `retired` where this tenant already has a
current key. That is not needed to read the restored data, which the bundle carries opened, but it
keeps the original sealed files readable here: a segment moved aside, a volume snapshot, an archive
object. A retired key the key service cannot unwrap is a warning at startup, not a failure, and the
next completed `hackerpot store rekey` drops retired entries. With no key file at the target the
bundle's is put back as it was. The existing file is moved aside like any other.

Run restore with the service stopped: a live writer would append to a file being replaced.

## Restore drill

Do this on a schedule (quarterly, and after any change to the stores or keys), on a host that is
not production:

1. **Take a backup** on the production host, as the job that runs nightly does:
   `hackerpot backup create --out /backups/drill.jsonl.gz`. Keep the JSON it prints.
2. **Copy the bundle and the config** to a scratch host. Do not copy the data directories. With a
   static key, give the scratch host the key (or a new key with the old one in `old_keys`). With a
   key service, give the scratch host's identity decrypt rights on the key, and nothing else.
3. **Verify:** `hackerpot backup restore drill.jsonl.gz`. It must say `verified`, list every part
   you expect with the record counts from step 1, and exit `1` (dry run). A refusal here is the
   finding of the drill: a key that cannot be reached, a part missing, a bundle altered.
4. **Restore:** `hackerpot backup restore drill.jsonl.gz --yes`.
5. **Check the result:** `hackerpot oplog verify` passes and its head matches what your syslog
   collector holds for that time; `hackerpot tokens list` shows the registry; the dashboard shows the
   triage records and suppressions; `hackerpot policy history` (against the started service in step 6) shows the versions.
6. **Start the service** on the scratch host with listeners on unused ports and check `/ready`.
7. **Record** the date, the bundle's size and record counts, the time steps 3 to 6 took, and
   anything that failed, in the operator log or your runbook system.
8. **Destroy** the scratch host's copy. It held the data in the clear once restored.

What the drill does not cover: Elasticsearch and PostgreSQL (drill their snapshot and `pg_restore` separately), and the key
service itself (a deleted KMS key cannot be restored by anything here; protect it with the key
service's own deletion window and backups).

## Automated restore drills

Experimental. Steps 3 to 7 above, on this host, unattended: `hackerpot backup drill` runs one now,
and `[backup.drill]` runs one on a schedule inside the service.

```toml
[backup.drill]
enabled = true
dir = "/backups"          # where `backup create` writes; the newest bundle is drilled
schedule = "7d"
rto_seconds = "15m"       # restore + time-to-ready must stay under this
rpo_seconds = "1d"        # the drilled bundle must be younger than this
```

A drill:

1. **finds the bundle**: the newest `*.jsonl` or `*.jsonl.gz` in `dir` by the time in its header (or
   the file named on the command line). Its age is the data a restore now would lose: the **RPO**
   check;
2. **restores it** into a new directory under `scratch` (the system temp directory by default),
   each part in a subdirectory of its own, re-sealed with the keys in force now, exactly as
   `restore --yes` does, with every hash, count and the operator log's chain verified first;
3. **checks what was restored**: the operator log's chain verifies and has the entries and head the
   manifest recorded, the hit files hold as many records as the manifest says, and every sealed
   line of the hits, triage and honeytoken parts opens with the configured keys and parses, and every
   state file restored parses as JSON (the kit store holds as many files as were backed up). Every
   state path is pointed into the scratch directory first, so a drill never writes over the
   production state; the production data-key file is copied in before the restore, which merges
   the bundle's keys into it;
4. **starts an isolated service on it**, from the same program and Node flags as the one running
   the drill: the production config cut down to what reads the data (sensor, stores, policy,
   detectors, responses, privacy, secrets, operator log, honeytokens, triage, cases), with the HTTP
   listener and the management API on ephemeral loopback ports, a one-off `stats:read` key, and
   nothing else: no webhooks, syslog, SIEM or paging sinks, block push, reputation, intel feeds,
   metrics listener, dashboard, cluster, Redis or Elasticsearch, and no operator-log anchoring or
   shipping. Environment variables that would override a listener, a path, a store or a sink
   (`PORT`, `HIT_LOG`, `REDIS_URL`, `KAFKA_*`, `SPLUNK_*`, `OTEL_*`, `MANAGEMENT_*`, …) are removed
   from its environment; those that open the data (`HIT_LOG_KEY`, `PRIVACY_KEY`, `VAULT_*`, the
   cloud credentials) are kept. It must answer `/ready` within `ready_timeout` and `/stats` after;
5. **times it**: restore plus time-to-ready is the recovery time, compared with `rto_seconds`;
6. **stops it and removes the scratch directory** (`--keep`, or `--target <dir>`, keeps it).

Every check is in the result, which `hackerpot backup drill` prints as JSON (exit `1` when any
failed) and the service writes to the operator log as [`backup.drill`](operator-log.md#what-is-recorded)
and to `/metrics` as `hackerpot_backup_drill_*` ([metrics](metrics.md#what-is-exposed)). Scheduled
drills run on the [cluster leader](high-availability.md#the-leader-lease) only, one at a time; the
first about a minute after the service starts.

Four alerts watch them: [`HackerpotBackupDrillFailing`](alerts.md#hackerpotbackupdrillfailing),
[`HackerpotBackupDrillOverdue`](alerts.md#hackerpotbackupdrilloverdue),
[`HackerpotBackupDrillRtoMissed`](alerts.md#hackerpotbackupdrillrtomissed) and
[`HackerpotBackupDrillRpoMissed`](alerts.md#hackerpotbackupdrillrpomissed).

What an automated drill does not cover, beyond what the manual one leaves out:

- **Redis-backed parts** are verified inside the bundle (hashes, counts) but not restored or
  started: there is no scratch Redis to put them in, and the production one must not be touched.
  A triage store, honeytoken registry or policy history kept in Redis is switched off in the
  isolated service, and the result says so. Drill those by hand against a scratch Redis.
- **A different host.** The drill proves the bundle restores with the keys *this* host has. The
  manual drill on a scratch host is still the proof that a lost host can be replaced.
- **Load.** A drill restores the whole bundle and starts a second service beside the first; a
  bundle with `--hits` on a busy sensor takes disk and CPU while it runs. Put `scratch` on a volume
  with room for one restored copy.

The scratch directory holds the restored data sealed as the store seals it, and the isolated
service's config file, which holds only a digest of its one-off key. With `rto_seconds` and
`rpo_seconds` unset the drill still runs every other check and reports the timings.

## In a library

`createBackup(config, out, options)` and `restoreBackup(config, file, options)` do the same from
code; pass `redis` for a connection of your own and `keys` for a `KeyService`. See
[the API reference](../reference/api.md).

## Related

- [Privacy and data governance](privacy.md) — encryption at rest, and keys in a key service
- [Stores](stores.md) — what each backend keeps
- [The operator log](operator-log.md) — the hash chain restore verifies
- [Command line](../testing/cli.md#backup) — `hackerpot backup`
- [Data residency](residency.md) — where a backup may be copied is part of the same agreement
