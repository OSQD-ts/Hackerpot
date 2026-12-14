# Privacy and data governance

Pseudonymised addresses at rest, retention by age, per-address export and erasure, and an
encrypted hit log.

← [Documentation](../index.md) · [Operations](index.md)

---

A honeypot records the addresses that probe it, and in most of the world an IP address is
personal data. Security logging of that kind is commonly carried on the basis of a legitimate
interest in protecting a system, which is a basis that comes with obligations: keep only what
the purpose needs, keep it no longer than it needs, protect it, and be able to answer a person
who asks what you hold about them or asks you to remove it. This page describes the tooling
hackerpot ships for those obligations. It is tooling, not legal advice: what your retention
period should be, and whether a particular request must be honoured, are questions for whoever
is responsible for data protection where you operate.

Everything here is off by default and changes nothing for an existing configuration.

| Need | Setting or command |
| --- | --- |
| Keep addresses out of what is written down | `[privacy] pseudonymize = true` |
| Keep them out of the SIEM and chat alerts too | `[privacy] scope = ["stores", "sinks"]` |
| Keep records for a fixed time | `retention = "30d"` in `[store.memory]`, `[store.redis]`, `[store.elastic]`, `[store.postgres]`; `max_archive_age_seconds` in `[store.file]` |
| Keep records for a fixed time | `retention = "30d"` in `[store.memory]`, `[store.redis]`, `[store.elastic]`, `[store.clickhouse]`; `max_archive_age_seconds` in `[store.file]` |
| Answer an access request | `GET /privacy/subjects/:ip`, or `hackerpot privacy export <ip>` |
| Answer an erasure request | `DELETE /privacy/subjects/:ip`, or `hackerpot privacy erase <ip> --yes` |
| Protect the hit log on disk and in backups | `[store.file] encrypt = true` |

## Pseudonymisation

```toml
[privacy]
pseudonymize = true
# key = ""            # prefer PRIVACY_KEY in the environment
scope = ["stores"]
keep_prefix_v4 = 0
keep_prefix_v6 = 0
```

Detection, scoring, the blocklist and firewall enforcement keep working on real addresses, in
memory, where they live for minutes. Only what is **persisted** carries a pseudonym: the file
store's lines, the Redis hit log and score keys, the Elasticsearch documents. With `"sinks"` in
`scope`, syslog, webhooks, Splunk, Kafka, OpenTelemetry logs and traces (the spans'
`client.address`) and the paging and ticketing sinks receive the same tokens.

A pseudonym is HMAC-SHA256 of the address under your key, truncated to 80 bits and written in
base32 behind a `ph:` prefix:

```
203.0.113.7  →  ph:K3FQ7ZRN2XWDPA4M
```

The same address always gives the same token under the same key, so an analyst can still follow
one source through every record, count distinct sources, and correlate across replicas. Without
the key the token cannot be reversed. A plain hash would not be enough: the whole IPv4 space can
be hashed in minutes, which turns an unkeyed digest back into the address. The address is
canonicalised first, so `::ffff:203.0.113.7` and `203.0.113.7` give one token, as do the
compressed and expanded spellings of an IPv6 address.

`keep_prefix_v4` and `keep_prefix_v6` keep the leading bits of the network in clear, for
deployments that want to see networks at a glance: with `keep_prefix_v4 = 24` the token reads
`ph:203.0.113.0/24~K3FQ7ZRN2XWDPA4M`. Each kept bit is a bit less pseudonymous.

Besides the `ip` field, a stored record has the addresses replaced in its forwarding headers
(`X-Forwarded-For`, `Forwarded`, `X-Real-IP` and the CDN equivalents) and in detection summaries
and metadata, where `repeat-actor` lists the other addresses an actor used.

### Finding a known address

```bash
hackerpot privacy pseudonym 203.0.113.7
# ph:K3FQ7ZRN2XWDPA4M
```

prints the token the configured key gives an address, so an operator who is asked about a known
address can find it in pseudonymised data. The management API translates too:
`/incidents?ip=203.0.113.7` and `/sessions/203.0.113.7` look the address up by its token.

### Shared Redis, and the key

Score lookups key by the token, so **replicas that share a Redis (or an index, or a file) must
share the key**. With two keys one attacker has two tokens, two score keys, and half its
accrued suspicion on each replica, and nothing fails loudly. The first replica writes its key id
(never the key) to `<key_prefix>privacy:key-id`; any later replica with a different key logs a
`warning` at startup. The key id also appears in the startup line.

Turning pseudonymisation on, or changing the key, starts every address over: existing score keys
and records are under the old spelling, so accrued scores do not carry across. Plan the switch
for a quiet moment, or accept that suspicion is rebuilt from new traffic. A key change can be
bridged, as the next section describes; turning pseudonymisation on cannot.

### Rotating the key

```toml
[privacy]
pseudonymize = true
key = "file:/run/secrets/privacy-key-2027"          # the new key, from a secret reference
previous_keys = ["file:/run/secrets/privacy-key-2026"]
```

With `previous_keys` (or `PRIVACY_PREVIOUS_KEYS`), every lookup by address also tries the tokens
the previous keys gave it, while everything new is written under `key`:

- **scores** take the highest of the address's scores under each token, so an attacker's accrued
  suspicion survives the switch;
- **queries by address** (`/incidents?ip=`, `/sessions/:ip`) merge the records under each token;
- **export and erasure** (`hackerpot privacy export|erase`, `/privacy/subjects/:ip`) reach the
  records and scores under every token, so an erasure request answered during the window is complete;
- `hackerpot privacy pseudonym <ip>` prints the current token on stdout and each previous one on stderr.

Each previous key costs one extra store read per score lookup, so at most four are honoured and the
window is meant to close. Close it by moving stored tokens to the new key:

```bash
hackerpot privacy rekey                                    # dry run: what it can move
hackerpot privacy rekey --yes                              # move it (service stopped for the file store)
hackerpot privacy rekey --addresses known-sources.txt --yes
```

A token is an HMAC, so it cannot be translated without its address. `rekey` collects the tokens
every configured store holds and moves those whose address it can name: every token behind a kept
prefix (with `keep_prefix_v4 = 24` it tries the 256 addresses of each network seen; networks of up
to 65 536 addresses are enumerated), and every address listed in `--addresses <file>` (one per line,
`#` comments allowed: a firewall's block list or an incident's address list). It rewrites the file
store's lines and archives (re-sealing encrypted lines), moves Redis score keys onto the new token
(adding the scores, keeping the longer expiry) and rewrites the hit log entries, and rewrites the
Elasticsearch `ip` field with `_update_by_query`, and the Postgres `ip` column with the document's
`ip` field in one `UPDATE` per 500 tokens. Every step is idempotent, so a run that stops
part-way is finished by running it again. In Elasticsearch only the `ip` field moves: an address
quoted inside a stored detection summary keeps its old token. The ECS schema keeps `source.ip`
typed as an address and holds no tokens to move.

**History is split for what it cannot name.** A token under the old key whose address is in no
kept network and on no list stays as it is. It is still found while its key is in
`previous_keys`; once the key is removed, that history no longer joins the address's new records.
Remove `previous_keys` when those records have aged out of retention, or accept the split. Enumerating
all of IPv4 would name everything and is refused on purpose: it is billions of HMACs, and a tool that
does it routinely is a tool for reversing tokens.

### What pseudonymisation does not cover

Be clear about these before relying on it:

- **The blocklist and the firewall.** They exist to act on real addresses. A Redis blocklist
  (`[blocklist] backend = "redis"`) stores real addresses with their expiry; so do the
  firewall rules an enforcer creates. A block holds an address and a time, nothing else, and
  expires on its own.
- **The IOC feed.** `/ioc` and `/ioc.txt` are meant for firewalls, which need addresses. Behind
  the management API key, they translate each token back to its address when this process wrote
  it since it started (a bounded in-memory map, 100 000 entries). A token the process cannot
  translate, such as another replica's, is listed as a token in `/ioc` and left out of
  `/ioc.txt`, because a firewall cannot use it. To share a feed between replicas, have each one
  serve its own, or use the [edge-ban](edge-bans.md) verdict lines.
- **The process log.** The service log on stdout (`hit`, `verdict`, `refused`, `shadow`,
  `port-scan`) carries real addresses: it is the operator's own log, and fail2ban and edge bans
  read it. Its retention is whatever your log pipeline keeps.
- **The live feed and the dashboard.** The WebSocket feed carries incidents as they happened,
  real address included; the dashboard and REST reads show what the store holds, which is
  tokens. Both are behind authentication. The dashboard's `mask_ip` leaves a token unchanged.
- **Request content.** An address the attacker typed into a path, a body or a user agent is
  their own text and is left alone.
- **In-memory state.** The activity windows, actor registry and scores of a memory store hold
  real addresses for as long as the process keeps them; that is what detection runs on.

## Retention

Count caps (`max_hits`) bound memory; they say nothing about time. A quiet honeypot with a
10 000-record cap keeps a probe from last spring indefinitely. When you have made a promise
about time, set an age:

| Store | Setting | How it is enforced |
| --- | --- | --- |
| `[store.memory]` | `retention = "30d"` | expired hits are never returned and are dropped on a timer, with scores not updated within the period |
| `[store.file]` | `max_archive_age_seconds` | archives older than this are deleted at each roll; see [stores](stores.md#rotation-and-retention) |
| `[store.redis]` | `retention = "30d"` | a bounded Lua sweep pops expired entries off the hit log; score keys expire this long after the address's last hit |
| `[store.elastic]` | `retention = "30d"` | a bounded `_delete_by_query` on `timestamp`; or, with `ilm = true`, an ILM policy for your template to use |
| `[store.postgres]` | `retention = "30d"` | drops each partition once its whole range is past the age, so a row is kept up to one partition (a day, or a month) longer; with `[sensor] tenant`, deletes that tenant's older rows, 10 000 a pass |
| `[store.clickhouse]` | `retention = "30d"` | the tables' TTL; ClickHouse drops expired rows as it merges parts. Erasure is asynchronous on disk: see [stores](stores.md#retention-erasure-tenants) |

Durations take `s`, `m`, `h`, `d` or `w`, or whole seconds; `"0"` is off. Sweeps run every five
minutes on their own unref'd timer, never on the request path and never two at once; a failed
sweep is reported (`store-error`) and retried. Each one that removed something logs a line:

```json
{"kind":"retention","store":"redis","removedHits":412,"removedScores":0,"cutoff":"2026-11-13T09:00:00.000Z"}
```

The Redis sweep runs inside Redis as a script, so it is atomic against other replicas' writes,
and each pass is capped at 500 entries so it never holds Redis for long; a backlog is worked
through over successive passes. The Elasticsearch sweep deletes at most 10 000 documents a pass.

`ilm = true` installs (or updates) a policy named `<index>-retention` whose delete phase is the
retention age. It needs the `manage_ilm` privilege, and it is **not** attached to the index:
ILM deletes whole indices, so on one never-rolled index it would delete every document at once
when the index itself reached the age. Reference it from your index template or data stream.
`delete_by_query` is the default because it needs only write access.

Records under a [legal hold](legal-holds.md) are skipped by every one of these, and by the
[archive tier's](archive.md#expiry) expiry. An erasure that would reach held records is refused
with `409`, and `hackerpot privacy rekey` leaves held tokens where they are.

## Access and erasure requests

```bash
curl -H "Authorization: Bearer $KEY" http://127.0.0.1:9500/privacy/subjects/203.0.113.7
curl -X DELETE -H "Authorization: Bearer $KEY" "http://127.0.0.1:9500/privacy/subjects/203.0.113.7?by=dpo"
```

Both take the real address; with pseudonymisation on, the stores are searched by its token. An
export answers with every record each store holds, one entry per store:

```json
{
  "subject": "ph:K3FQ7ZRN2XWDPA4M",
  "pseudonymized": true,
  "exportedAt": "2026-12-13T10:00:00.000Z",
  "stores": [{ "store": "file", "hits": [ … ], "truncated": false }]
}
```

An erasure removes the address's records and scores from every configured store, and clears it
from the running process's memory: the activity window, the actor registry, the traffic audit's
campaign tracking, the refusal sampler and the verdict tracker. It answers `200` with a report,
or `207` when some part failed, naming which:

```json
{
  "subject": "ph:K3FQ7ZRN2XWDPA4M",
  "pseudonymized": true,
  "erasedAt": "2026-12-13T10:00:00.000Z",
  "stores": [{ "store": "file", "removed": 14, "scores": 2, "files": 3 }],
  "memory": { "activity": 1, "fingerprints": 1, "audit": 0, "refusals": 0, "verdicts": 1 },
  "errors": []
}
```

Per store:

- **Memory**: the matching hits and the score entry.
- **File**: the live segment and every archive, compressed or not, rewritten without the
  address's lines through a temporary file and an atomic rename. The writer is paused for the
  duration, so no append or roll races the rewrite. A rewritten archive keeps its modification
  time, so archive pruning is not postponed by the erasure. The score is removed from memory
  and from the rotation checkpoint. A line encrypted under a key the store does not hold cannot
  be matched; it is kept, and counted in the report's errors.
- **Redis**: the score key, and each matching hit-log entry by exact value.
- **Elasticsearch**: a refresh, then `_delete_by_query` on the address.
- **PostgreSQL**: `DELETE` on the address, after marking its hits still queued so they are never
  written and waiting for a batch being written; the cached score is forgotten.
- **Composite**: every store, each with its own report; one failing does not stop the rest.
- **Triage**, when `[triage]` is on: an entry `{ "store": "triage", "removed": n }` for the
  [triage records](triage.md) about the address (by the address and by its token), its case, and
  suppressions naming exactly that address. A CIDR suppression stays. An export lists the records
  as `triage`. `[triage] retention` ages records out the way the store's retention ages hits.

The **blocklist is left alone**. A block is enforcement against a live attack and expires on its
own; an erasure endpoint that lifted blocks would be a way to get unblocked.

These routes are for administrators. Today every management key reaches them, like every other
route; they are listed in the `ADMIN_ROUTES` export so a key-scope check has one place to apply.

### Tenants

On an installation serving several customers (see
[multiple customers on one installation](multi-tenancy.md)), a request through a key bound to
tenants is scoped to them. An export holds only records stamped with one of the key's tenants. An
erasure first reads what each store holds for the address, and is refused with `403` when any of
it belongs to another tenant, carries no tenant, or could not be read in full: it would otherwise
remove records the key cannot see. An unbound key erases as before. The logged event names the
tenants the request was scoped to:

```json
{"kind":"privacy","action":"export","subject":"203.0.113.7","pseudonymized":false,"by":"acme-soc","tenants":["acme"],"records":3,"errors":[]}
```

In a library, pass `{ by, tenants }` to `SubjectRequests.export` and `erase`; a refused erasure
throws `SubjectScopeError`.

### The record of a request

Every export and erasure is logged as `kind: "privacy"`, and a library deployment gets the same
event through `SubjectRequests`' `onPrivacyAction`:

```json
{"kind":"privacy","action":"erase","subject":"ph:K3FQ7ZRN2XWDPA4M","pseudonymized":true,"by":"dpo","records":14,"errors":[]}
```

With pseudonymisation on, the event names the token and never the address: a log of erasures
that listed each erased address in clear would be the one record the erasure could not reach.
With it off there is no token, so the event carries the address.

### Offline

```bash
hackerpot privacy export 203.0.113.7 > export.json
hackerpot privacy erase 203.0.113.7            # a dry run: says what it would remove
hackerpot privacy erase 203.0.113.7 --yes
```

These work against the configured stores without a running service. Stop the service first when
the file store is configured, since the command cannot pause a writer in another process, or use
the management API instead. The offline erasure cannot reach a running process's memory; the
API's can.

### In a library

```ts
import { SubjectRequests } from "@osqd/hackerpot";

const subjects = new SubjectRequests({
  store,                                   // a PseudonymizingStore when pseudonymising
  pseudonymizer,
  forget: [(ip) => engine.forgetAddress(ip)],
  onPrivacyAction: (event) => auditLog.write(event),
});
await subjects.erase("203.0.113.7", { by: "dpo" });
```

A store of your own takes part by implementing the optional `exportSubject(ip)` and
`eraseSubject(ip)`; see [stores](stores.md#a-store-of-your-own).

## Encryption at rest

```toml
[store.file]
path = "/data/hits.jsonl"
encrypt = true
# key = ""          # HIT_LOG_KEY, or key_file pointing at a secret mount
old_keys = []
```

Each line is sealed on its own with AES-256-GCM under a fresh nonce:

```
hpe1:<key id>:<base64 of nonce | ciphertext | tag>
```

so the file stays append-only, one damaged line costs one record, and plain and encrypted lines
can share a file: turning encryption on needs no migration. The key is 32 bytes, written as 64 hex
characters or base64:

```bash
openssl rand -base64 32
```

Keep it out of the config file: set `HIT_LOG_KEY`, `key_file` to a file on a secret mount, or
`key = "vault:…"` (any [secret reference](secrets.md); `old_keys` entries may be references too).
Every reader of the file store decrypts transparently: the management API, the dashboard,
`load_on_start`, subject export and erasure, and `hackerpot replay` pointed at the hit log. The
startup line says `encrypted` or `plain` for the file store.

**Rotating the key.** Move the current key into `old_keys`, set a new `key`, restart. New lines
are sealed under the new key, and the key id on each old line says which retired key opens it.
Then re-seal history and drop the old key:

```bash
hackerpot store rekey             # every line under the current key, archives included
hackerpot store rekey --plain     # or: decrypt everything, to turn encryption off
hackerpot store decrypt /data/hits-2026-11-01T00-00-00-000Z.jsonl.gz | jq .
```

Run `rekey` with the service stopped: it rewrites segments in place and would race a live
writer. `decrypt` reads a live file or an archive, compressed or not, and writes plain JSON Lines
to stdout; both exit `1` when a line could not be opened.

### Keys in a key service

Experimental. In place of a key in config, a key service can hold the key that protects it:

```toml
[store.file]
path = "/data/hits.jsonl"
encrypt = true
kms = "aws-kms:arn:aws:kms:eu-central-1:111122223333:key/1234abcd-…"
# kms = "gcp-kms:projects/p/locations/europe-west3/keyRings/hp/cryptoKeys/store"
# kms = "azure-kv-key:hp-vault/store-key"
# kms = "vault-transit:transit/hackerpot"
# kms_key_file = ""        # default <path>.keys.json
# kms_per_tenant = false
```

This is envelope encryption. Lines are still sealed with a 32-byte data key exactly as above; the
difference is where that key lives. On first start a data key is made by the key service (AWS KMS
`GenerateDataKey`, Vault Transit `datakey/plaintext`) or drawn locally and wrapped by it (Cloud KMS
`encrypt`, Key Vault `wrapkey` with RSA-OAEP-256), and only the *wrapped* key is written, to
`kms_key_file`:

```json
{ "format": "hackerpot-data-keys/1",
  "keys": [ { "id": "K3FQ7ZRN", "tenant": "", "state": "current", "created": "…",
              "kms": "aws-kms:arn:…", "wrapped": "AQIDAHh…", "context": { "purpose": "hackerpot-store" } } ] }
```

At every start the process asks the key service to unwrap it, once, under a 30-second deadline,
and keeps the plain key in memory only; a SIGHUP or a secrets refresh does not ask again. The
logins are the ones [`[secrets]`](secrets.md) already configures (`[secrets.aws]`, `[secrets.gcp]`,
`[secrets.azure]`, `[secrets.vault]`), with `kms_endpoint` overrides for AWS and Google. The same
key seals the triage file and the honeytoken registry, as the static key does. A current data key
that cannot be unwrapped stops the start with a config error naming the entry: a store that cannot
read or seal its own data must not look healthy.

What it buys over a key in the environment: the key file is useless without the key service, so a
copied volume, backup or key file is not enough; every unwrap is a call the key service
authorises, logs and can refuse, so revoking this host's grant (or disabling the key) locks the
data. What it does not change: the running process holds the plain key, as it must to write.

**Rotation.** `hackerpot store rekey` makes a new data key, marks the old one `retired` in the key
file (still unwrapped, decrypt-only), re-seals the hit log, its archives, the triage file and the
honeytoken registry file, and then drops the retired entry. A rekey that stops part-way leaves both
keys in the file, and running it again finishes. The retired key is kept when some line could not
be opened, or when the honeytoken registry is in Redis (which this command does not rewrite).
Rotating the key service's own key (AWS automatic rotation, a new Key Vault version) needs nothing
here: each wrapped key records what it needs to be unwrapped.

**Migrating from a static key.** Move `key` to `old_keys`, set `kms`, start (a data key is made),
then `hackerpot store rekey`, then drop `old_keys`.

**Tenants.** With `kms_per_tenant = true` and `[sensor] tenant` set, each tenant gets its own data
key in the same file, wrapped with `{ "purpose": "hackerpot-store", "tenant": "<id>" }` as the
encryption context (AWS) or additional authenticated data (Google), so one tenant's wrapped key
does not unwrap under another tenant's entry. Key Vault's RSA wrap and a non-derived Transit key
have no context field; there the separation is the entry's label and the sensor reading only its
own tenant's entries. A key policy or IAM condition on the context
(`kms:EncryptionContext:tenant`) can make the key service enforce it as well.

**Back the key file up with the data.** Without it nothing opens, even with full access to the key
service. [`hackerpot backup create`](backup.md) does not depend on it: a bundle carries its own
wrapped key.

What it protects: the file on a stolen disk, in a backup, or on a volume another tenant can read.
What it does not: an attacker on the running host, who can read the key from the environment or
the key file the same way the service does. The score checkpoint (`<path>.scores.json`) holds
only scores keyed by address (or token); combine with pseudonymisation to keep addresses out of
it.

## Related

- [Stores](stores.md) — every backend and its options
- [Management API](management-api.md) — the privacy routes beside the rest
- [Incident triage](triage.md) — the analyst notes erasure and retention also cover
- [Threat model](../concepts/threat-model.md) — what the stored data is, and who it protects against
- [Command line](../testing/cli.md) — `privacy` and `store` commands
- [Configuration](../reference/configuration.md) — `[privacy]` and the store keys
- [Multiple customers on one installation](multi-tenancy.md) — per-tenant retention and scoped requests
- [Secrets and key rotation](secrets.md) — the keys as secret references, and a runbook per secret
- [Backup and restore](backup.md) — a verified bundle, and the restore drill
- [Data residency](residency.md) — which endpoints data may be sent to
- [Legal holds](legal-holds.md) — records retention and erasure must skip
- [Archive to object storage](archive.md) — the file store's segments kept in a bucket
