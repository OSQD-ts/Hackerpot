# Archive to object storage

The file store's rolled segments, kept in a bucket with a signed chain of manifests that shows
nothing was removed, changed or reordered.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental, off by default. The [file store](stores.md) rolls its live file into compressed
segments and prunes the oldest past `max_archives`. With `[archive]` on, each segment is uploaded
before it may be pruned: to S3 or anything that speaks it (MinIO, Ceph, Cloudflare R2), to Google
Cloud Storage, or to Azure Blob Storage. No SDK is involved: each vendor is spoken over HTTPS with
its own request signing (SigV4, an OAuth bearer token, SharedKey or a SAS token).

```toml
[store.file]
enabled = true
path = "data/hits.jsonl"
max_bytes = 104857600

[archive]
enabled = true
provider = "s3"
signing_key = "file:/run/secrets/archive-signing.pem"

[archive.s3]
bucket = "hackerpot-archive"
region = "eu-central-1"
```

Every key is in the [configuration reference](../reference/configuration.md#archive).

## What is stored

For each segment, two objects under `<prefix><sensor>/`:

| Key | What |
| --- | --- |
| `objects/<seq>-<segment>.hpa` | the segment's lines, opened if the store sealed them, gzip-compressed, then sealed with AES-256-GCM under a data key of its own (`hpa1:` + nonce + ciphertext + tag, the object's key as additional data) |
| `manifests/<seq>.json` | one signed JSON line: `seq`, `prev` (SHA-256 of the previous manifest's bytes; 64 zeros for the first), the object's key, size, SHA-256 of the stored bytes and of the plain lines, the record count, the first and last timestamp, how the data key is kept, the write-once retention, and a keyed index of the addresses in it |

`<seq>` is twelve digits, so a listing is in chain order. The object is stored before its manifest:
a manifest never names an object that was not written.

**Encryption** follows the store's. When `[store.file]` seals lines (`key`, or a key service with
`kms`), each object gets a fresh 256-bit data key, kept in its manifest the way a
[backup](backup.md#the-format) keeps its own: wrapped by the key service, or sealed with the store
key. So an archive keeps opening after `hackerpot store rekey`, as long as the old key stays in
`old_keys` or the key service still unwraps it. Without a store key objects are compressed but
plain, and the startup log says so.

**The address index** lets a legal hold find the objects that may hold an address without
downloading them. Each entry is an HMAC of the address under a key derived from the object's data
key, cut to 16 hex digits: a reader of the bucket without the key learns how many addresses an
object holds, not which. Past 10,000 addresses an object has no index (`indexTruncated`), and every
hold that names an address treats it as possibly held.

**The signature** is Ed25519 or ECDSA (P-256 or P-384; FIPS mode refuses Ed25519), over the
manifest without its `signature` field. Keep the signing key off the bucket's credentials: whoever
can write to the bucket must not also be able to write a manifest that verifies.

## Write-once retention

Off by default. `[archive.write_once]` asks the store to refuse deleting or overwriting each object
and manifest until `retain` has passed:

| Provider | Mechanism | The bucket needs |
| --- | --- | --- |
| S3 | Object Lock: `x-amz-object-lock-mode` `GOVERNANCE` or `COMPLIANCE`, and a retain-until date | Object Lock enabled at creation (it implies versioning) |
| Cloud Storage | object retention: `retention.mode` `Unlocked` or `Locked`, and `retainUntilTime` | object retention enabled |
| Azure Blob | version-level immutability: `x-ms-immutability-policy-mode` `Unlocked` or `Locked`, and an until date | version-level immutability support on the container or account |

`governance` (S3 `GOVERNANCE`, `Unlocked` elsewhere) can be shortened by a principal with the
right permission; `compliance` cannot be shortened by anyone, the account's root included, and the
bucket cannot be deleted while it runs. Try `governance` first. `expire_after` may not be shorter
than `retain`: the tier never asks to delete an object whose retention still runs.

## The upload queue

A segment is queued when the file store rolls it, and the periodic scan (`scan_interval`) queues
any segment on disk that is not uploaded yet, so nothing depends on the queue surviving a restart.
Segments upload one at a time, oldest first. A failed attempt is retried after `retry_base_ms`,
doubling up to five minutes, with jitter; after `max_attempts` the segment is left on disk for the
next scan.

The file store keeps a segment that is not uploaded yet past its own `max_archives`, up to
`max_pending_segments` of them. Past that the oldest is pruned unuploaded: it is counted in
`hackerpot_archive_lost_total`, logged as an `archive-error`, and fires
[`HackerpotArchiveLosingSegments`](alerts.md#hackerpotarchivelosingsegments). A full queue
(`max_queue`) only delays a segment until the next scan.

What is uploaded and the chain head are kept in `state_path` (by default next to the store's
file). Without it, at startup the head is read back from the bucket's newest manifest, so the
chain continues.

`delete_local = true` removes the local segment once its object and manifest are stored, unless a
[legal hold](legal-holds.md) covers a record in it.

## Expiry

`expire_after` deletes objects that long after upload. It never deletes a manifest (the chain stays
whole, and `archive verify` reports the object as expired rather than missing), an object under
write-once retention, or an object a legal hold may cover. Each pass deletes at most 100 objects and
records a `retention.sweep` entry with target `archive` in the [operator log](operator-log.md).

A bucket lifecycle rule is the alternative, and the simpler one, but it cannot know about holds:
with holds in use, keep `object_legal_hold = true` (the vendor's own legal hold blocks lifecycle
deletion too) or use `expire_after` instead.

## Reading it back

```bash
hackerpot archive list                          # the manifests, with their record counts and time spans
hackerpot archive verify                        # every signature, the chain, and every object's hashes
hackerpot archive verify --manifests-only       # the chain alone, without downloading objects
hackerpot archive restore 12-40 --out old.jsonl # the records of objects 12 to 40, verified, to a new file
hackerpot archive restore all --yes             # into the configured stores
hackerpot archive replay 7                      # through the current detectors and policy, in memory
```

`--sensor <id>` reads another sensor's chain under the same prefix. `verify` exits 1 on any
problem: a manifest that does not verify against `signing_key` or `verify_keys`, a missing seq, a
`prev` that does not match, or an object whose size, hash, key or record count differs from its
manifest. An object `expire_after` was due to delete counts as expired, not missing.

`restore` reads only manifests that verify on their own, checks each object before using it, and
without `--out` or `--yes` reports what it would read. Restored hits add to the addresses' scores
like any recorded hit.

## Metrics and alerts

| Series | Type | |
| --- | --- | --- |
| `hackerpot_archive_uploaded_total` | counter | segments stored |
| `hackerpot_archive_uploaded_bytes_total` | counter | bytes stored, as sealed |
| `hackerpot_archive_failed_total` | counter | failed attempts (each retried) |
| `hackerpot_archive_dropped_total` | counter | segments not queued because the queue was full |
| `hackerpot_archive_lost_total` | counter | segments pruned before upload |
| `hackerpot_archive_expired_total` | counter | objects deleted by `expire_after` |
| `hackerpot_archive_queue` | gauge | segments queued |
| `hackerpot_archive_lag_seconds` | gauge | age of the oldest rolled segment not yet uploaded |
| `hackerpot_archive_last_success_timestamp_seconds` | gauge | the last upload, as a Unix time |

[`HackerpotArchiveLagging`](alerts.md#hackerpotarchivelagging) fires when the lag passes an hour
for 15 minutes.

## Data residency

The bucket's endpoint is checked like every other outbound endpoint: `archive.s3`, `archive.gcs`
and `archive.azure` are [residency](residency.md) sections, so `[residency] region` refuses a
bucket endpoint outside the region. For AWS the default endpoint names the region
(`s3.<region>.amazonaws.com`); for Cloud Storage and Azure the endpoint does not, so declare the
bucket's location in `[residency] hosts`.

## What it does not do

- It archives the file store only. Redis and Elasticsearch have their own persistence and
  snapshots.
- One writer per sensor id: two replicas archiving the same sensor would each extend the chain
  and break it. Give each replica its own `[sensor] id`, or archive from one.
- `verify` proves the bucket matches what the signing key signed. It cannot prove that a segment
  was never written: the chain starts where archiving started.
- Nothing here was tested against the real services; the tests use local fakes that check the
  signatures and headers each vendor documents.

## Related

- [Legal holds](legal-holds.md) — what expiry, erasure and the vendor's legal hold skip
- [Stores](stores.md) — the file store's rolling and `max_archives`
- [Backup and restore](backup.md) — a point-in-time bundle, for a different job
- [Privacy and data governance](privacy.md) — store keys, key services and rekey
- [Command line](../testing/cli.md#archive) — `hackerpot archive`
