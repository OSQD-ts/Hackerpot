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

Elasticsearch is not in a bundle: back it up with the cluster's
[snapshot API](https://www.elastic.co/guide/en/elasticsearch/reference/current/snapshot-restore.html),
which copies segments consistently and incrementally in a way no client can. The Redis part is
bounded (100,000 keys, 256 MiB of payload) and refused past that rather than cut short; a Redis that
large is backed up with its own RDB or AOF persistence. Redis values are copied as stored: a Redis
honeytoken registry's entries stay sealed with the store key inside the bundle, so restoring them
needs that key (keep it in `old_keys`, or keep its retired entry in the key file). `RESTORE` needs a Redis whose RDB version
can read the `DUMP` payloads: the same major version, or newer.

## The format

One JSON Lines file, gzip-compressed when its name ends in `.gz`:

```
{"format":"hackerpot-backup/1","created":"…","version":"…","configHash":"…","sensor":{…},"encryption":{…}}
hpe1:K3FQ7ZRN:…      one record per line: {"p":"triage","f":"","d":"<line>"}, or {"p":"redis","k":…,"t":…,"d":…}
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

What the drill does not cover: Elasticsearch (drill its snapshot restore separately), and the key
service itself (a deleted KMS key cannot be restored by anything here; protect it with the key
service's own deletion window and backups).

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
