# Deception kits

Signed, versioned packs of decoy content (pages, protocol banners, fake shell files and honeytokens)
that you author once and roll out, roll back and compare like rule packs.

← [Documentation](../index.md) · [Detection](index.md)

---

Experimental, and off until `[kits] enabled = true`.

The [built-in decoys](decoys.md) are generic on purpose: a `.env`, a phpMyAdmin login, a Jenkins
console. What makes an intruder stay is bait that looks like *your* organisation: the wiki page with
the jump host's password, the bastion whose banner names your naming scheme, the notes file on that
bastion. A **deception kit** bundles that bait, gets reviewed and signed like code, and is activated
by version on each sensor. A bad version is refused before it is served, and a rollback is one command.

## What a kit holds

```
internal-wiki/
  kit.toml          name, version, priority, labels, and everything below
  content/…         the bodies and files kit.toml points at (UTF-8 text only)
  README.md         optional
  manifest.json     every other file's SHA-256, written by `hackerpot kits sign`
  manifest.sig      the signature over manifest.json
```

| Part | What it does | Overrides |
| --- | --- | --- |
| `[[routes]]` | decoy HTTP pages: path, match, method, status, content type, headers, body, score, labels | listed before the config file's decoys and the built-in set, so a kit can answer a path they also claim |
| `[ssh]`, `[ftp]`, `[smtp]`, `[telnet]` | banners, hostnames, the message of the day after a login | the banner and hostname `[ftp]`, `[smtp]`, `[telnet]` and `[ssh] shell_hostname` configure |
| `[shell]` | the fake shell's hostname, and `[[shell.files]]` that `cat` and `ls` answer for | the shell's built-in files (`/etc/passwd`…) for the same path |
| `[[honeytokens]]` | fake credentials and canary values planted in the pages and files | adds to the honeytokens already watched |
| `[robots]` | extra `Disallow` entries, and whether exact routes are advertised | adds to `hackerpot robots` |
| `labels` | carried into the metadata of every detection a kit route raises | |

`examples/kits/internal-wiki` is a complete kit: a fake internal wiki whose runbook hands out a jump
host password and a backup access key, and the jump host's banners, message of the day and files.

## kit.toml

```toml
name = "internal-wiki"            # lower-case letters, digits, dashes
version = "1.0.0"
description = "A fake internal wiki and the jump host it documents"
priority = 100                    # 0 to 1000; higher wins where two active kits overlap
labels = ["deception:internal-wiki"]

[[routes]]
id = "runbook"                    # the decoy id is "internal-wiki.runbook"
path = "/wiki/display/OPS/Jump+Host+Runbook"
match = "exact"                   # exact (default), prefix or anywhere, as for decoys
# method = "GET"                  # only this method; default any
score = 9                         # default 8
status = 200                      # 200 to 599
content_type = "text/html; charset=utf-8"
body_file = "content/wiki/runbook.html"     # or body = "…"
labels = ["wiki", "credentials"]
# respond_with = "decoy-content"  # the default; any response action id
[routes.headers]
X-Confluence-Request-Time = "1702512000000"

[[honeytokens]]
id = "jump-password"
value = "Jmp-7f3c91e0b2d44a58-Ops"   # 12 to 256 characters, no whitespace
kind = "database"                    # aws, database, bearer or hostname
location = "kit internal-wiki: runbook page"

[ssh]
ident = "OpenSSH_8.9p1"          # "SSH-2.0-<ident>"; applied at the next start
hostname = "jump01"
motd_file = "content/fs/motd.txt"   # or motd = "…"

[ftp]
banner = "(vsFTPd 3.0.5)"

[smtp]
banner = "Postfix"
hostname = "mail01"

[telnet]
banner = "Ubuntu 22.04.3 LTS"
hostname = "jump01"
# motd = "…"

[shell]
hostname = "jump01"
[[shell.files]]
path = "/home/ops/notes.txt"
file = "content/fs/notes.txt"    # or content = "…"

[robots]
disallow = ["/wiki/admin"]
advertise_routes = true          # exact routes become Disallow lines too
```

### Placeholders

Text in a kit (bodies, headers, banners, the message of the day, shell files) may use these, and only
these:

| Placeholder | Filled with |
| --- | --- |
| `{{hostname}}` | the kit's `[shell]` hostname, else its `[ssh]` or `[telnet]` hostname, else `[ssh] shell_hostname` |
| `{{sensor}}`, `{{site}}` | `[sensor] id` and `site` |
| `{{kit}}`, `{{version}}` | the kit's name and version |
| `{{year}}`, `{{date}}` | when the kit was activated (`2026`, `2026-12-14`) |
| `{{token:<id>}}` | the value of one of the kit's own honeytokens |

They are filled in once, when the kit is activated. Nothing reads the request and nothing runs: a
kit cannot echo the path back, branch on a header or execute anything on the server. A placeholder
outside the list, or a `{{token:…}}` naming a token the kit does not plant, refuses the kit.

## What is checked

Every check runs on `validate`, `install` and `activate`, and again whenever the service loads a
version. One failure refuses the whole kit.

- **Signature.** The manifest's hashes must match every file, nothing added or removed, signed by a
  key in `[kits] signers` (Ed25519 or ECDSA P-256/P-384; ECDSA only in [FIPS mode](../operations/fips.md)).
  An unsigned kit is refused unless `allow_unsigned` is set.
- **Size.** The rule packs' limits: 1 MiB a file, 8 MiB and 256 files a kit. On top of them: 200
  routes, 200 shell files, 100 honeytokens, 16 headers a route, 256 KiB a body, 64 KiB a shell file,
  4096 characters a message of the day, 200 a banner, 16 labels.
- **Paths.** Files kit.toml names must be relative, under `content/`, with no `..`. A tarball entry
  with an absolute path, a `..` or a link is refused before anything is parsed, and a directory holding
  a symbolic link likewise. Only `kit.toml`, `README.md`, the manifest, its signature and `content/` may
  be in a kit, and `content/` holds UTF-8 text only. Route paths and shell file paths are absolute,
  with no `.` or `..` segments, no whitespace and no control characters.
- **Content types.** `text/html`, `text/plain`, `text/css`, `text/csv`, `text/xml`, `text/markdown`,
  `application/json`, `application/xml`, `application/yaml`, with at most a `charset`. No SVG, no
  JavaScript.
- **Headers.** One line each. `Content-Type` (use `content_type`), `Content-Length`,
  `Transfer-Encoding`, `Connection`, `Host` and the other framing headers are refused.
- **Honeytokens.** Ids unique, values unique, none containing another, none shorter than 12
  characters. Across the active set, no two kits may plant the same value: the activation that would
  is refused.
- **Schema.** An unknown key anywhere in kit.toml is an error naming it, as in the config file.

## Rolling out

```bash
hackerpot kits init kits/acme-wiki            # a scaffold to start from
$EDITOR kits/acme-wiki/kit.toml
hackerpot kits validate kits/acme-wiki --signer keys/kits.pub.pem
hackerpot kits sign kits/acme-wiki --key kits.pem
tar czf acme-wiki-1.0.0.tgz -C kits acme-wiki

# on the sensor
hackerpot kits install acme-wiki-1.0.0.tgz --activate
kill -HUP "$(pidof hackerpot)"
```

```toml
[kits]
enabled = true
dir = "/var/lib/hackerpot/kits"
signers = ["/etc/hackerpot/keys/kits.pub.pem"]
```

The store keeps every installed version:

```
/var/lib/hackerpot/kits/
  kits.json                 active version, history and who installed what
  acme-wiki/1.0.0/…
  acme-wiki/1.1.0/…
```

A version, once installed, is never rewritten: installing `acme-wiki@1.0.0` again with other
contents is refused, so a version means the same bytes on every sensor. Then:

```bash
hackerpot kits list
hackerpot kits diff acme-wiki@1.0.0 kits/acme-wiki          # what a new version changes
hackerpot kits install acme-wiki-1.1.0.tgz
hackerpot kits activate acme-wiki@1.1.0 && kill -HUP "$(pidof hackerpot)"
hackerpot kits rollback acme-wiki && kill -HUP "$(pidof hackerpot)"   # back to 1.0.0
hackerpot kits deactivate acme-wiki                           # off; versions stay installed
```

The management API does the same without a signal (admin scope; `GET /kits`, `GET /kits/active`,
`POST /kits/activate`, `POST /kits/<name>/rollback`, `POST /kits/<name>/deactivate`), and so does the
typed client (`client.kits.activate("acme-wiki", "1.1.0")`). Installing is command-line only: an API
caller must not be able to name a path on the sensor.

### What a change does

- New routes and honeytokens are live on the next request: the detector set is rebuilt.
- Banners, hostnames, the message of the day and shell files reach the next protocol connection.
  Connections already open keep what they opened with.
- The SSH identification string is fixed when the SSH listener is built, so a kit's `[ssh] ident`
  applies from the next start; a hot change logs `reload-requires-restart` with key `kits.ssh.ident`.
- The change goes to the [operator log](../operations/operator-log.md) as `kit.install`,
  `kit.activate`, `kit.rollback` or `kit.deactivate`. Through the API, the actor is the key's name.
  From the command line, the entry is written when the service reads the store (at the `SIGHUP`),
  with actor `signal` and `via: "store"`; `kits.json` keeps the user who installed it.

### When a kit does not load

A kit is refused whole, and nothing else changes. When the store names a version that no longer
loads (changed on disk since installation, signed by a key no longer trusted, plants a value
another active kit plants), the version of that kit already running stays running. A kit that was
not running is not started. The refusal is:

- a `kit-load-failed` log line with the kit and the reason;
- a `kit.load` operator-log entry with `outcome: "failed"` and the version kept;
- `hackerpot_kit_load_failures_total` going up, which the `HackerpotKitLoadFailing`
  [alert](../operations/alerts.md#hackerpotkitloadfailing) watches;
- `GET /kits` showing `running` beside `active` for that kit.

Through the API or the command line, the activation itself is refused (`409`, exit `1`) and the store
is left as it was. A store that cannot be read at all keeps every running kit.

## Several kits at once

Up to 16 kits can be active. They are ordered by `priority`, highest first, then by name, and the
first in that order wins wherever two set the same thing:

- **Routes.** The decoy detector answers with the first decoy that matches, and the active kits'
  routes are listed in precedence order, ahead of `[[detectors.decoy-path.decoys]]` and the
  built-in set. Two kits claiming `/wiki` serve the higher-priority kit's page.
- **Banners and hostnames.** Per field: kit A's `[ftp] banner` and kit B's `[ssh] motd` can both apply.
- **Shell files.** Per path.
- **Honeytokens, robots entries, labels.** These add up. A honeytoken value is planted by one kit only.

A kit route is served even with the built-in decoys switched off (`[detectors.decoy-path] enabled =
false`): `[kits] enabled` is the switch for kits.

## Honeytokens

A kit's honeytokens are proof like any [honeytoken](traps-and-honeytokens.md): no legitimate client
holds a value that exists only in the bait.

- With the [honeytoken registry](honeytoken-registry.md) on, each is planted there when its kit is
  activated, with id `kit-<kit>-<token>-<fingerprint>`, `system: "deception-kit:<kit>"` and a tag
  `kit:<name>@<version>`. That is what lets an SSH, FTP or Telnet login with a kit password count as a
  token use, and it puts them in `hackerpot tokens list` and `GET /honeytokens`. A rollback does not
  retire them: bait already handed out stays bait. Retire them by hand when you mean to.
- Without the registry, the honeytoken detector watches them directly, for HTTP requests.

Never both at once, so one use is one report. `kits diff` and `GET /kits` name tokens by id and
never show a value.

## Detections

A kit route raises a `decoy-path` detection like any decoy. Its metadata carries `decoyId`
(`<kit>.<route>`), `kit` (`name@version`) and `labels` (the kit's and the route's), for
[policy rules](../responses/policy.md), alert routing and search.

## In code

```ts
import { DeceptionKits, FtpHoneypot, buildDetectors } from "@osqd/hackerpot";

const kits = new DeceptionKits({ dir: "/var/lib/hackerpot/kits", verify: { signers }, placeholders: { sensor: "edge-1", site: "" } });
kits.reload();
const detectors = buildDetectors(config, { kits });
kits.attach({ onChange: () => engine.reconfigure({ detectors: buildDetectors(config, { kits }) }) });
const ftp = new FtpHoneypot({ port: 2121, overlay: () => kits.layer().protocols });
```

## Not covered yet

- **Per-tenant or per-sensor assignment.** The store is per host and every active kit is served to
  everyone who reaches that host. A fleet rolls out by running the same commands on each sensor.
  Kits assigned by tenant or sensor tag would need a shared store; that is future work.
- **Request-dependent answers.** A kit is static. Per-visitor tokens come from the
  [honeytoken registry](honeytoken-registry.md); interactive fakes come from the response actions.
- **`robots.txt` on the listener.** Like the built-in decoys, kit entries reach robots.txt through
  `hackerpot robots`; serving it is up to your site.

## Related

- [Decoys](decoys.md): the built-in set kits sit in front of
- [Rules as code](rules-as-code.md): the same signing, for detection rules
- [The honeytoken registry](honeytoken-registry.md)
- [Protocol honeypots](../protocols/index.md)
- [Runtime changes](../operations/runtime-changes.md#deception-kits)
