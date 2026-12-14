# The command line

Every `hackerpot` command and flag.

← [Documentation](../index.md) · [Testing](index.md)

---

```
hackerpot serve [options]            Run the service every enabled section describes (the default)
hackerpot dashboard [options]        Run only the dashboard, reading a running HackerPot
hackerpot check [options]            Validate the config and serve every response action once
hackerpot config [options]           Print the resolved configuration as JSON
hackerpot replay <log> [--json]      What the configured detectors would make of an access log
hackerpot explain [request] [--json] Which detectors fire on one request, and why
hackerpot detectors [options]        List the detectors the config installs
hackerpot robots [options]           A robots.txt disallowing the decoys and trap paths
hackerpot oplog verify [file…]       Check the operator log's hash chain and anchors (exit 1 if broken)
hackerpot oplog anchor               Time-stamp the chain head with [oplog.anchor] tsa_url now
hackerpot policy <command>           Diff two policy files; list, show or roll back policy versions
hackerpot healthcheck [options]      Probe a running service; exits 0 when it is ready
hackerpot export --format <format>   This sensor's observations as STIX 2.1 or MISP
hackerpot privacy <command> <ip>     Pseudonym lookup, export or erasure of one address
hackerpot store <command>            Decrypt or re-key the file store
hackerpot archive <command>          List, verify, restore or replay the object-storage archive
hackerpot holds <command>            List, set and lift legal holds
hackerpot report compliance [options] An evidence pack for auditors (read-only)
hackerpot report evidence [options]   A signed evidence bundle for an audit period; verify one
hackerpot secrets check [--json]     Read every secret reference once; exit 1 if any fails
hackerpot tokens <command>           Plant, list, retire and report on honeytokens
hackerpot operator [options]         The Kubernetes operator for HoneypotSensor, HoneypotPolicy, Honeytoken
hackerpot cases list|show            Read the case queue and a case's timeline (read-only)
hackerpot rules <command>            Export Sigma rules; test, verify and sign rule packs
hackerpot kits <command>             Deception kits: init, validate, sign, install, activate, roll back
hackerpot --help | --version
```

Installed with the package (`npx hackerpot`), in the container (`node dist/standalone.js <command>`),
and from a clone (`npx tsx src/standalone.ts <command>`, or the `serve`, `dashboard`, `replay`,
`explain`, `config:check` and `config:verify` npm scripts).

**Every command takes `-c, --config <path>`** (or `HACKERPOT_CONFIG`). Without it, the first of
`./hackerpot.toml`, `./hackerpot.config.toml`, `./config/hackerpot.toml` and
`/etc/hackerpot/hackerpot.toml` is used; with none, the built-in defaults. An explicitly named file that
is missing is an error.

## Exit codes

| Code | Means |
| --- | --- |
| `0` | success |
| `1` | `check` found a failing action; `oplog verify` found a broken chain or anchor; `oplog anchor` refused a broken chain; `policy diff` found the policies differ; a `policy` call the management API refused; `healthcheck` found the service not ready or unreachable; an unknown command; a runtime failure |
| `2` | an invalid config or bad arguments, printed as `hackerpot: <path>: <message>` on stderr |

A bad config is an operator mistake, not a crash, so it gets its own code.

---

## `serve`

```bash
hackerpot serve --config /etc/hackerpot/hackerpot.toml
hackerpot                                   # the same: serve is the default
```

Runs every listener the config enables and stays up until `SIGTERM` or `SIGINT`. `SIGHUP` reloads what
can be reloaded and names the rest. See [running it standalone](../start/standalone.md) and
[runtime changes](../operations/runtime-changes.md).

The older flag forms still work, so a container or script written against them keeps running:
`hackerpot --check`, `--print-config`, `--replay <file>`, `--explain [text]`.

## `dashboard`

```bash
hackerpot dashboard --management-url http://10.0.0.5:9500 --api-key "$KEY"
DASHBOARD_PASSWORD=… hackerpot dashboard --config ./hackerpot.toml
```

Runs only [the dashboard](../operations/dashboard.md), as its own service beside a running stack. It
reads the honeypot through its management API and holds the API key server-side, so no browser ever sees
it.

| Flag | Environment | Default |
| --- | --- | --- |
| `--management-url <url>` | `DASHBOARD_MANAGEMENT_URL` | `[dashboard] management_url`, else this config's own `[management]` listener |
| `--api-key <key>` | `DASHBOARD_MANAGEMENT_API_KEY` | `[dashboard] management_api_key`, else this config's first `[management] api_keys` |
| `--management-ca <path>` | `DASHBOARD_MANAGEMENT_CA` | `[dashboard] management_ca`: CA for an https management API |
| `--management-cert <path>` | `DASHBOARD_MANAGEMENT_CERT` | `[dashboard] management_cert`: client certificate |
| `--management-cert-key <path>` | `DASHBOARD_MANAGEMENT_CERT_KEY` | `[dashboard] management_key`: its private key |
| `--host <address>` | `DASHBOARD_HOST` | `127.0.0.1` |
| `--port <port>` | `DASHBOARD_PORT` | `9501` |

Authentication and everything else come from `[dashboard]`: `username` and `password`, or a `token`
(`DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD`, `DASHBOARD_TOKEN`). Bound anywhere but loopback it refuses
to start without authentication, with exit code 2. With no management API to read, or no key for it, it
says so and exits 2.

The compose file's `dashboard` profile runs exactly this. See [Docker](../integration/docker.md#the-dashboard-profile).

## `check`

```bash
hackerpot check --config ./hackerpot.toml
npm run hackerpot -- check --config ./hackerpot.toml
```

Validates the config, then serves every enabled response action once over a loopback socket, with a
throwaway blocklist so nothing is really blocked:

```
ok     decoy-content (200)
ok     not-found (404)
ok     redirect (302)
ok     block (403)
held   tarpit
held   drip-feed (200)
ok     large-payload (200)
ok     fake-success (200)
ok     fake-data (200)
ok     gzip-bomb (200)
ok     chaos (502)
ok     rate-limit (429)

all 12 response actions answered
```

`ok` completed; `held` was still delaying or streaming when the check stopped waiting, which is the job of
`tarpit`, `drip-feed` and `large-payload`; `failed` threw, rejected or reported an error. A deliberate 5xx,
as `chaos` sends, is not a failure. **Exits 1 if any action failed.**

A config can validate and still produce a response that breaks once a request is routed to it. Library
callers: `checkResponseActions(actions)`.

## `config`

```bash
hackerpot config --config ./hackerpot.toml
npm run hackerpot -- config --config ./hackerpot.toml
```

Resolves the file (with environment overrides applied), validates it without binding a port, and prints
the result as JSON, with regex values rendered as `/pattern/flags` literals:

```json
{
  "source": "/srv/hackerpot/hackerpot.toml",
  "server": { "host": "0.0.0.0", "port": 4004, "trustProxy": false },
  "logging": { "format": "json", "startup": true, "includeHeaders": false, "includeBody": false },
  …
}
```

**Every credential is redacted**: management API keys, webhook secrets and headers, the Redis URL's
password, the Elasticsearch password, the peer-feed key, dashboard secrets. Redaction is by key name, so a
credential added to any section later is covered. Empty values are left as they are, so the output still
distinguishes "configured" from "not configured". This is a command people run casually, in CI and over
screen shares; validating a config should never be what copies its secrets somewhere they are kept.

[Secret references](../operations/secrets.md) are printed as written (`"file:/run/secrets/key"`,
`"vault:secret/hackerpot#api_key"`) and never read: `config` needs no network, and a reference says
where a secret lives, which is what a reviewer checks. A `literal:` value is a secret and is redacted.
Every other command that uses a credential reads the references first, and one that cannot be read
is a config error naming the key (exit `2`).

The fastest way to debug a config, and a good CI step.

## `replay`

```bash
hackerpot replay /var/log/nginx/access.log --config ./hackerpot.toml
hackerpot replay access.log --json
```

Runs an access log through the configured detectors, binding nothing and writing to a store of its own.
See [replaying your logs](replay.md).

| Flag | |
| --- | --- |
| `<log>` | combined or common log format, or one JSON object per line |
| `--json` | the summary as JSON |

Pointed at the file store's own hit log, `replay` decrypts encrypted lines with the configured
`[store.file]` keys.

## `explain`

```bash
hackerpot explain "sqlmap/1.7.2#stable" --url /.env
pbpaste | hackerpot explain --json
hackerpot explain --ip 203.0.113.9 --method POST --url /login "Mozilla/5.0 …"
```

The question that arrives by ticket rather than by traffic: *why was this flagged?* It takes a
User-Agent, a `curl` command copied from a browser's developer tools, or a block of raw request headers
(optionally with a request line), as an argument or on stdin. It prints every detector that fires with its
score and reason, which of them are proof, and the response the policy would choose:

```
Request   GET /.env
From      203.0.113.10, User-Agent "sqlmap/1.7.2#stable"

2 detector(s) fired, score 16:
  +10  decoy-path               Exposed .env file probe
  +6   scanner-signature        User-Agent matches known tooling signature: sqlmap/1.7.2#stable  [proof]

Response  decoy-content
```

```
Request   GET /search (1 query parameter(s))
From      203.0.113.10, User-Agent "Mozilla/5.0"

No detector fired. The honeypot would leave this request alone.
```

| Flag | |
| --- | --- |
| `[request]` | the text; omitted, it is read from stdin |
| `--url <path>` | the path and query, when the text does not carry one |
| `--method <verb>` | the method |
| `--ip <address>` | the client address (default `203.0.113.10`) |
| `--json` | the request and the evaluation result as JSON |

It is a dry run on an engine of its own, with a fresh store and no history, so it answers *what would this
look like as a first request*, which is what a ticket is usually asking. The volume detectors therefore
never fire here. It **binds nothing and looks nothing up**: `crawler-verification` gets a resolver that
answers nothing, so a claim reads as unverifiable rather than refuted.

Library callers: `parseRequest(text, { url, method, ip })`, `explainRequest(engine, facts)` and
`formatExplanation(facts, result)`.

## `detectors`

```bash
hackerpot detectors --config ./hackerpot.toml
```

Lists what a configuration actually installs: id, whether it reads the body, whether it is shadowed, and
its description.

```
decoy-path                 headers         Request targeted a decoy path that no legitimate client would know about
payload-injection          body            Request contains a recognizable exploitation payload
…
repeat-actor               headers         One actor fingerprint seen attacking from several distinct IPs (IP rotation)

23 detectors installed from /srv/hackerpot/hackerpot.toml.
```

The reliable answer to "is `trap` on?" for your setup. See [detection](../detection/index.md).

## `robots`

```bash
hackerpot robots --sitemap https://example.com/sitemap.xml > public/robots.txt
```

A `robots.txt` listing the configured decoys (custom ones included, disabled ones left out) and, when
`[detectors.trap]` is enabled, the trap paths, as `Disallow`. A legitimate crawler skips them; anything
that fetches one anyway has identified itself. See [decoys](../detection/decoys.md#robotstxt-as-a-lure).

| Flag | |
| --- | --- |
| `--sitemap <url>` | adds a `Sitemap:` line |

## `oplog verify`

```bash
hackerpot oplog verify /var/lib/hackerpot/oplog.jsonl
hackerpot oplog verify -c hackerpot.toml            # the [oplog] path and its rotated files
hackerpot oplog verify oplog.jsonl.2026* oplog.jsonl --json
```

Checks the [operator log](../operations/operator-log.md)'s hash chain across the files given,
oldest first, and exits `0` if it is intact or `1` if not, naming the file, the line and what is
wrong. With no file it reads the configured `[oplog] path` and its rotated files. When an anchors
file sits beside the live file (`<path>.anchors`), every [time-stamp
anchor](../operations/operator-log.md#anchoring-with-a-time-stamping-authority) in it is checked
too: its token, and the chain against it (a rewritten chain or a cut-off tail exits `1`).

| Flag | |
| --- | --- |
| `--json` | the result as JSON: `ok`, `entries`, `head`, `anchor`, `problem`, and `anchors` when checked |
| `--anchors <file>` | the anchors file to check; default `<live file>.anchors` when present |
| `--tsa-ca <file>` | the PEM bundle the anchors' authority chains to; default `[oplog.anchor] ca_file`. Without one, anchors are noted as unchecked |

## `oplog anchor`

Experimental.

```bash
hackerpot oplog anchor -c hackerpot.toml
# anchored seq 412 (a07d…) at 2026-12-13T10:00:01.000Z, signed by CN=Example TSA
```

Verifies the chain, then sends its head hash to `[oplog.anchor] tsa_url`, checks the token against
`ca_file` and appends it to `<path>.anchors`. A broken chain is refused (exit `1`): an anchor would
have the authority vouch for it. Safe beside a running service. `--json` prints the record.

## `policy`

```bash
hackerpot policy diff hackerpot.toml hackerpot.next.toml      # exit 1 when the policies differ
hackerpot policy diff a.toml b.toml --json
hackerpot policy history --limit 20
hackerpot policy show 7 > policy-v7.toml
hackerpot policy rollback 7 --reason "v8 blocked the uptime checker"
```

`diff` loads the `[policy]` of two config files (no environment variables applied, nothing started)
and prints a rule-level diff on stdout: changed thresholds, rules added, removed or reordered, and
for a changed rule each field before and after. A one-line summary goes to stderr. It exits `0`
when the policies are the same and `1` when they differ, so a CI step can fail on an unreviewed
policy change. `--json` prints the diff as JSON.

`history`, `show` and `rollback` ask a running service through the management API.
`history` lists the [policy versions](../responses/policy-changes.md#versions), newest first.
`show <id>` prints one as `[policy]` TOML, ready to paste into the file. `rollback <id>` applies that
version again as a new version, or files a proposal when `[policy.change] require_approval` is on.
A refusal from the API is printed to stderr and exits `1`.

| Flag | |
| --- | --- |
| `--management-url <url>` | the management API; also `MANAGEMENT_URL`. Default: this config's `[management]` listener |
| `--api-key <key>` | a key with `policy:read`, or `policy:write` for `rollback`; also `MANAGEMENT_API_KEY`. Default: this config's first management key |
| `--limit <n>` | `history`: how many versions |
| `--reason <text>` | `rollback`: recorded on the version and in the operator log |
| `--json` | the answer as JSON |

See [controlled policy changes](../responses/policy-changes.md).

## `healthcheck`

```bash
hackerpot healthcheck                                        # what this config offers
hackerpot healthcheck --url http://10.0.0.5:9502/ready --timeout 2000
```

Probes a running service and exits `0` when it is ready, `1` when it is not or does not answer. The
container image's `HEALTHCHECK`, so a probe needs nothing in the image but Node. Without `--url` it
reads the config (and the environment, as `serve` would) and probes, in order: `/ready` on the
[management API](../operations/management-api.md#readiness) when it is enabled, `/ready` on the
[metrics listener](../operations/metrics.md#probes-without-the-management-api) when it is, else a TCP
connect to the honeypot port, which is liveness only. A wildcard bind (`0.0.0.0`, `::`) is probed over
loopback. It never sends an HTTP request to the honeypot listener: that request would be recorded and
scored like any visitor's.

One line goes to stdout either way, naming what was probed, the status, and the failing check names:

```
not ready: http://127.0.0.1:9500/ready: 503 (failing: store)
```

| Flag | |
| --- | --- |
| `--url <url>` | probe this URL instead; ready means a `2xx`. `http` and `https` (certificate verified). With it, no config is read |
| `--timeout <ms>` | the deadline for the whole exchange, 1 to 600000. Default `3000` |

## `export`

```bash
hackerpot export --format stix > bundle.json
hackerpot export --format misp --min-score 20 --out /srv/intel/event.json
hackerpot export --format misp-feed --out /srv/intel/misp-feed
```

This sensor's observations, read from the configured store, as a STIX 2.1 bundle, a MISP event or
a static MISP feed directory (`manifest.json`, `<uuid>.json`, `hashes.csv`). Only addresses the
sensor saw attack it are exported, never addresses ingested from a feed. Sensor name, TLP and
thresholds come from `[intel.export]`. The store must be one another process can read
(`[store.file]`, `[store.redis]` or `[store.elastic]`); a memory-only store belongs to the running
service, and the command says so on stderr. See [intel export](../operations/intel-export.md).

| Flag | |
| --- | --- |
| `--format stix\|misp\|misp-feed` | required |
| `--min-score <n>` | only addresses at or above this cumulative score; default `[intel.export] min_score` |
| `--out <file\|dir>` | where to write; `stix` and `misp` default to stdout, `misp-feed` requires a directory and creates it |

The document goes to stdout (or the file), the count to stderr. Files are written through a
temporary name and renamed, the feed's manifest last, so a subscriber polling the path never reads
half a file.

## `privacy`

```bash
hackerpot privacy pseudonym 203.0.113.7            # the token [privacy] key gives the address
hackerpot privacy export 203.0.113.7 > export.json # every stored record from it, per store
hackerpot privacy erase 203.0.113.7                # a dry run: what would be removed (exit 1)
hackerpot privacy erase 203.0.113.7 --yes          # remove it from every configured store
```

Data-subject requests against the stores the config describes, without a running service. The
export is JSON on stdout; counts, notes and the `privacy` event go to stderr. Stop the service
before erasing from a file store, or use `DELETE /privacy/subjects/:ip` on the running service,
which also clears its memory. `pseudonym` needs only `[privacy] key` (or `PRIVACY_KEY`), so a
token can be looked up before pseudonymisation is turned on. Anything other than an IP address
exits `2`. See [privacy and data governance](../operations/privacy.md).

```bash
hackerpot privacy rekey                                    # dry run (exit 1): what can be moved
hackerpot privacy rekey --addresses known.txt --yes        # move tokens to the new key
```

`rekey` moves stored pseudonyms from `[privacy] previous_keys` to `key` for the addresses it can
name: those inside a kept network prefix and those listed in `--addresses`. It prints a JSON report
on stdout (tokens found, moved, not moved, and per store what changed) and is safe to run again.
During a rotation `pseudonym` also prints each previous key's token on stderr. See
[rotating the key](../operations/privacy.md#rotating-the-key).

## `store`

```bash
hackerpot store decrypt /data/hits-2026-11-01T00-00-00-000Z.jsonl.gz | jq .
hackerpot store rekey
hackerpot store rekey --plain
hackerpot store status
hackerpot store migrate
```

`decrypt` writes a hit log or archive (plain or gzip-compressed) as plain JSON Lines to stdout,
opening each line with `[store.file] key`, `key_file` or `old_keys` (or `HIT_LOG_KEY`,
`HIT_LOG_OLD_KEYS`). `rekey` rewrites the live file and every archive so each line is sealed under
the current key, or with `--plain` decrypted; run it with the service stopped. Both exit `1` when a
line could not be opened, and say how many. `rekey` also re-seals the triage file and the
honeytoken registry file when they are configured; with `[store.file] kms` it first makes a new
data key and, once every line is re-sealed, drops the retired one (see
[keys in a key service](../operations/privacy.md#keys-in-a-key-service)). See
[encryption at rest](../operations/privacy.md#encryption-at-rest).

`status` and `migrate` are for `[store.postgres]` (experimental) and refuse without it. `status`
prints the applied and pending schema versions, the partition size and the partitions as JSON on
stdout and changes nothing; it exits `1` while a migration is pending. `migrate` applies what is
pending in one transaction under the table's advisory lock, so it is safe beside running replicas,
and prints the same report with `ran` filled in. Both need the optional `pg` package. See
[stores](../operations/stores.md#migrations).

## `backup`

Experimental.

```bash
hackerpot backup create --out /backups/hp-2026-12-13.jsonl.gz [--hits] [--plain]
hackerpot backup restore /backups/hp-2026-12-13.jsonl.gz          # verify, report, write nothing
hackerpot backup restore /backups/hp-2026-12-13.jsonl.gz --yes    # restore
hackerpot backup drill [<file>] [--target <dir>] [--keep] [--record]
```

`create` writes one bundle (gzip when the name ends in `.gz`, never over an existing file): the
honeytoken registry, triage records and suppressions, the policy history, the operator log with
its rotated files, and the Redis keys under `[store.redis] key_prefix`; `--hits` adds the file
store's segments and the hit and score keys. It is sealed with a data key of its own whenever the
store has a key, wrapped by the key service with `kms`; `--plain` writes it unencrypted. stdout is a
JSON summary (parts, records, SHA-256 per part, the operator log's chain).

`restore` verifies every record, hash and count against the manifest and the operator log's chain,
and without `--yes` stops there: it prints what it would restore and which targets hold data now,
and exits `1`. With `--yes` it writes each part, re-sealed under the key in force, and moves what
was there aside as `<file>.pre-restore-<time>`. Run it with the service stopped. See
[backup and restore](../operations/backup.md).

## `archive`

Experimental.

```bash
hackerpot archive list [--sensor <id>] [--json]
hackerpot archive verify [--manifests-only] [--json]   # exit 1 on any problem
hackerpot archive restore <seq|from-to|all> --out restored.jsonl
hackerpot archive restore <seq|from-to|all> --yes      # into the configured stores
hackerpot archive replay <seq|from-to|all> [--json]    # through the current detectors, in memory
```

Reads the [archive](../operations/archive.md) `[archive]` describes. `verify` checks every
manifest's signature against `signing_key` and `verify_keys`, the chain's `seq` and `prev`, and,
unless `--manifests-only`, every object's size, hashes and record count. `restore` reads only
manifests that verify and checks each object first; without `--out` or `--yes` it reports what it
would read and exits `1`. `--out` never overwrites a file. `replay` writes nothing.

## `holds`

Experimental.

```bash
hackerpot holds list [--state active|lifted|expired] [--json]
hackerpot holds set --reason "<matter>" [--ip <addr>]… [--from <time>] [--to <time>] [--case <id>] \
  [--incident <id>]… [--fingerprint|--detector|--sensor|--site|--tenant <value>] [--expires <time>] [--by <name>]
hackerpot holds lift <id> [--reason "<why>"] [--by <name>]
```

Sets and lifts [legal holds](../operations/legal-holds.md) in `[holds] path`. A running service
reads the change within 30 seconds and records it in the operator log; the command prints the
`hold.set` or `hold.lift` entry on stderr. `--case` needs `[cases]` on, and reads the case's
members once.
`drill` restores the newest bundle in `[backup.drill] dir` (or `<file>`) into a fresh scratch
directory (or `--target`, which must be empty and is kept), checks the operator log's chain, the hit
count and the keys, starts an isolated service on it on loopback ports with every sink off, and
times restore and time-to-ready against `rto_seconds` and the bundle's age against `rpo_seconds`.
stdout is the JSON result, stderr one line per check; it exits `1` when any check fails. The scratch
directory is removed afterwards unless `--keep`. `--record` writes `backup.drill` to the operator
log: use it only where the service is not running, since two writers would break the chain. See
[restore drills](../operations/backup.md#automated-restore-drills).

## `residency check`

Experimental.

```bash
hackerpot residency check
hackerpot residency check --json
```

Every endpoint the config sends data to, the region each is in and why (declared, `allowed_hosts`,
the host name, a private address), against `[residency] region`. Exits `1` when one is outside the
region, which is exactly what makes `serve` refuse to start. See
[data residency](../operations/residency.md).

## `report compliance`

```bash
hackerpot report compliance --since 90d > evidence.md
hackerpot report compliance --format html --out evidence.html
hackerpot report compliance --format json --management-url https://sensor-1:9500 --api-key "$KEY"
```

An evidence pack for auditors: retention settings and sweeps, privacy requests, the operator log's
chain and head hash, the key inventory, access and encryption per channel, the config hash and
the SBOM, with a SOC 2 and ISO 27001 control mapping. Read-only. `--format` is `md` (default),
`json` or `html`; `--since` takes an ISO-8601 instant or a duration such as `90d`. The report
goes to stdout (or `--out`), a tally of controls with a gap to stderr, and the exit status is 0
whenever the report was produced. Experimental. See
[compliance evidence](../operations/compliance.md).

## `report evidence`

```bash
hackerpot report evidence --framework soc2 --from 90d --key evidence.pem --out bundle.tar.gz
hackerpot report evidence verify bundle.tar.gz --signer evidence.pub.pem
```

A signed evidence bundle for an audit period: a `.tar.gz` of JSON files (key inventory and rotation
history, access review, the operator log's extract and anchors, retention with the oldest record per
store, encryption, change control, backup recency, supply chain), a control mapping for SOC 2 or ISO
27001 with statuses computed from the config, a SHA-256 manifest and its signature. Offline unless
`--probe-stores`. Exit 0 whenever a bundle was written; `verify` exits 1 unless every file, the
signature and the operator-log extract hold. Experimental. See
[the evidence bundle](../operations/compliance.md#the-evidence-bundle).

## `secrets check`

```bash
hackerpot secrets check -c /etc/hackerpot/hackerpot.toml
hackerpot secrets check --json
```

Reads every [secret reference](../operations/secrets.md) in the config once and lists each by key,
with the reference and whether it could be read (and why not), never the value. Exits `1` when any
fails, so it can gate a deploy; a malformed reference is a config error, exit `2`. Warnings, such as a
secret file other users can read, go to stderr.

## `rules`

```bash
hackerpot rules export --format sigma --out sigma/ [--pack <dir|tar>…] [--packs-only]
hackerpot rules test packs/acme-web [--json] [--strict]
hackerpot rules verify packs/acme-web-1.2.0.tgz [--signer signer.pub.pem…]
hackerpot rules sign packs/acme-web --key signer.pem
```

Experimental. `export` writes the built-in signatures (and each `--pack`'s rules) as Sigma rules with
two field-mapping pipelines. `test` runs a pack's tests and exits `1` when one fails or the pack has
none. With `--strict` it also exits `1` when a rule has no `fire` test. `verify` checks the manifest
and signature against `--signer`, or the config's `[rules] signers` and FIPS mode, and exits `1` on a
refusal. `sign` writes `manifest.json` and `manifest.sig` into a pack directory. See
[rules as code](../detection/rules-as-code.md).

## `kits`

```bash
hackerpot kits init kits/acme-wiki [--name acme-wiki]
hackerpot kits validate kits/acme-wiki [--signer signer.pub.pem…]
hackerpot kits sign kits/acme-wiki --key signer.pem
hackerpot kits install acme-wiki-1.1.0.tgz [--activate]
hackerpot kits activate acme-wiki@1.1.0
hackerpot kits rollback acme-wiki
hackerpot kits deactivate acme-wiki
hackerpot kits list [--json]
hackerpot kits diff acme-wiki@1.0.0 acme-wiki@1.1.0 [--json]
```

Experimental. `init` writes a scaffold into an empty directory. `validate` checks a kit's signature
against `--signer` (or `[kits] signers`, `allow_unsigned` and FIPS mode) and every content rule, and
exits `1` on a refusal. `sign` writes `manifest.json` and `manifest.sig`. `install`, `activate`,
`rollback` and `deactivate` change the store at `[kits] dir`; send the running service `SIGHUP` to
apply them. `diff` compares two kits by route, honeytoken (by id, never the value), shell file,
banner and file; each side is a path or an installed `name@version`. See
[deception kits](../detection/deception-kits.md).

## `tokens`

```bash
hackerpot tokens new aws --location "github.com/acme/billing/.env" --owner platform --tag prod
hackerpot tokens new database --location "wiki/runbooks/db" --host db.example.com --engine mysql
hackerpot tokens new document --location "share/finance" --format docx --title "Salaries 2026" --out salaries.docx
hackerpot tokens list
hackerpot tokens report --json
hackerpot tokens retire ht_q7xj2m4tb5nr
```

Plants, lists and retires [registered honeytokens](../detection/honeytoken-registry.md), opening the
registry `[honeytokens]` describes (the file, or Redis) directly, so no running service or
management key is needed; a running service picks up the change within `refresh_seconds`.

| Command | |
| --- | --- |
| `new <kind> --location <text>` | generate a token of `aws`, `database`, `bearer`, `url`, `hostname` or `document`, register it, and print what to plant on stdout, once |
| `list` | every token: id, kind, state, fingerprint, uses and where it was planted |
| `report` | only the tokens that were used, with first and last use |
| `retire <id>` | stop watching a token; exit `1` for an unknown id |

`new` takes `--owner`, `--system`, `--tag` (repeatable) and `--expires <date>` for every kind;
`--host`, `--engine postgres|mysql` and `--database` for `database`; `--prefix` for `bearer`;
`--public-url` for `url` and `document`; `--zone` for `hostname`; and `--format html|docx`,
`--title` and `--out <file>` (required, written 0600) for `document`. Each falls back to the
matching `[honeytokens]` key. `--json` prints the record, material and snippet (`new`) or the
records (`list`, `report`) as JSON. Material is never printed by `list` or `report`, and nothing
goes to stderr but notes. With `[honeytokens] enabled = false` the command still works and says
that no service is watching yet.

## `operator`

```bash
hackerpot operator                                   # in a cluster, every namespace
hackerpot operator --namespace honeypots --api-server http://127.0.0.1:8001 --once
```

Runs the [Kubernetes operator](../integration/operator.md): watches `HoneypotSensor`,
`HoneypotPolicy` and `Honeytoken` resources and reconciles them through each sensor's management
API until `SIGTERM`, or once with `--once`. It reads no `hackerpot.toml`. Flags: `--namespace`,
`--kubeconfig` (JSON), `--api-server`, `--resync <duration>`, `--sensor-url <name>=<url>`; see
[running it](../integration/operator.md#running-it). Exit `2` for a bad flag or a kubeconfig it cannot
use.
## `cases`

```bash
hackerpot cases list --open --severity critical
hackerpot cases list --owner alice --json
hackerpot cases show c_0123456789abcdef
```

Reads [explicit cases](../operations/cases.md) from the triage store `[triage]` describes (the
file, or Redis) directly, so no running service or management key is needed. Read-only: changes go
through the management API or the dashboard, which attribute them to a key or a person. Needs
`[triage]` and `[cases]` enabled, otherwise exit `2`.

| Command | |
| --- | --- |
| `list` | the queue, open and severe first: id, severity, status, owner or group, time left to the nearer target, member count, title. `--open`, `--severity`, `--status`, `--owner`, `--group`, `--json` |
| `show <id>` | one case: fields, members, targets and breaches, timeline and comments; `--json` for the case with its target state. Exit `1` for an unknown id |

## In code

`@osqd/hackerpot/cli` exports `main(argv)`, which resolves to an exit code, and `readStdin()`.

## Related

- [Replaying your logs](replay.md) · [The corpus](corpus.md)
- [Configuration](../reference/configuration.md) — what `config` prints
- [Intel export](../operations/intel-export.md) — what `export` writes
- [Environment variables](../reference/environment.md)
- [Kubernetes](../integration/kubernetes.md) — the probes `healthcheck` mirrors
- [Privacy and data governance](../operations/privacy.md) — what `privacy` and `store` act on
- [Compliance evidence](../operations/compliance.md) — what `report compliance` collects
- [Controlled policy changes](../responses/policy-changes.md) — what `policy` reads and rolls back
- [Secrets and key rotation](../operations/secrets.md) — what `secrets check` reads
- [The honeytoken registry](../detection/honeytoken-registry.md) — what `tokens` manages
