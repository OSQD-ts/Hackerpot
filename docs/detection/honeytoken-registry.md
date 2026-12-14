# The honeytoken registry

Planting, tracking and retiring honeytokens across your own systems, and knowing which one was used.

← [Documentation](../index.md) · [Detection](index.md)

---

`[detectors.honeytoken] tokens` suits a handful of values you planted by hand in decoys this
honeypot serves. Once tokens go into every repository, wiki page, CI secret store and file share
you run, you need an inventory: what was planted where, by whom, whether it has been used, and a
way to stop watching one. That is the registry.

Every token is bait **you plant in your own systems**. A token is never a real credential and
points at nothing but this honeypot: an AWS key id that belongs to no account, a database
password for a host you name, a URL on this honeypot, a hostname in a DNS zone you own. Using
one is proof, and the incident says which token it was and where it had been planted.

## Turning it on

```toml
[honeytokens]
enabled = true
path = "data/honeytokens.jsonl"          # or backend = "redis", with [store.redis]
public_url = "https://files.example.com" # how a reader of a planted document reaches this honeypot
dns_zone = "canary.example.com"          # a zone you own, for hostname tokens
database_host = "db.example.com"         # a host of yours, for database tokens
```

Every key is in [configuration](../reference/configuration.md#honeytokens). Changing the section
needs a restart.

## Planting a token

```bash
hackerpot tokens new aws --location "github.com/acme/billing/.env" --owner platform --tag prod
```

```
[default]
aws_access_key_id = AKIAQ7XJ2M4TB5NR3KWE
aws_secret_access_key = 3cV…
region = us-east-1
```

stdout is what to plant, **shown once**; nothing prints it again. `--json` gives the record, the
material and the snippet as one object. The kinds:

| Kind | What you plant | What is watched | Needs |
| --- | --- | --- | --- |
| `aws` | an `~/.aws/credentials` block: `AKIA…` key id and a secret, account `000000000000` | the key id, anywhere in a request | — |
| `database` | a `postgres://` or `mysql://` URL with a random user and password | the password, anywhere in a request (Basic credentials decoded) | `database_host` or `--host` |
| `bearer` | `Authorization: Bearer api_…` | the token, by its SHA-256 only: it is never stored in clear | — |
| `url` | `https://<public_url>/t/<secret>` | a request for that path | `public_url` |
| `hostname` | `<random>.<dns_zone>` | the name, in any header or body | `dns_zone` |
| `document` | an HTML page or a Word `.docx` that loads a URL token when opened | the URL token | `public_url`, `--out` |

The AWS secret is printed for realism and then forgotten: it is the key id an attacker sends with
every signed request, so it is the key id that is watched. A hostname token fires when the name
reaches this honeypot, in a `Host` header or pasted into a request; HackerPot runs no DNS server,
so point a wildcard record for the zone at the honeypot if you want lookups to arrive. A document
token contains no macro and no script: the HTML page carries a 1×1 image, the `.docx` an external
image relationship, and the honeypot answers the URL with a 1×1 SVG (`decoy-content`).

`tokens new` writes straight to the registry, so it works without a running service; the service
re-reads the registry every `refresh_seconds` (default 30) and starts watching then. The
management API's `POST /honeytokens` takes effect at once.

## When a token is used

The detection is `certain`, so the [proof guard](../concepts/the-guard.md) lets the policy block
on it, and the incident carries the token by fingerprint:

```json
{
  "detections": [{ "detector": "honeytoken", "summary": "Honeytoken 3f9a0c1d22b4 (aws) planted in \"github.com/acme/billing/.env\" (owner platform) was used, in header.authorization", "score": 15, "certain": true }],
  "honeytoken": { "id": "ht_q7xj2m4tb5nr", "kind": "aws", "location": "github.com/acme/billing/.env", "owner": "platform", "fingerprint": "3f9a0c1d22b4" },
  "confidence": 1
}
```

- The registry marks the token `triggered`, with `firstUsedAt`, `lastUsedAt` and `uses`.
- The service logs a `honeytoken` line, `token planted in github.com/acme/billing/.env was used
  from 203.0.113.9`, and chat [webhooks](../operations/webhooks.md) lead with the same sentence.
- The token's material is replaced by `[honeytoken <fingerprint>]` in the stored path, headers,
  body and summaries before the incident reaches the store, a log line, a sink or the dashboard. A
  token replayed as a Basic password leaves `Basic [honeytoken]`.
- Tokens typed into the [SSH, Telnet, FTP or SMTP honeypots](../protocols/index.md) are found the
  same way, in the recorded credentials and commands.

## Seeing and retiring them

```bash
hackerpot tokens list            # every token: id, kind, state, fingerprint, uses, location
hackerpot tokens report          # only those that were used
hackerpot tokens retire ht_q7xj2m4tb5nr
```

A retired token is never matched again, and retiring is final. An expired token (`--expires`)
stops being watched at its expiry. The dashboard's **Honeytokens** screen lists the same records,
used tokens first; an admin can retire a token there when the deployment grants
`[dashboard.controls] retire_honeytokens` (it needs authentication). Planting from the dashboard
is left out on purpose: the material is shown once when a token is made, and a page left open on
a shared screen is not the place to show it.

| Route | Scope | |
| --- | --- | --- |
| `GET /honeytokens` | `honeytokens:read` | every token, without material |
| `GET /honeytokens/:id` | `honeytokens:read` | one |
| `POST /honeytokens` | `admin` | plant one: `{ "kind", "location", "owner"?, "system"?, "tenant"?, "tags"?, "expires"?, "format"?, "title"?, "engine"?, "database"?, "prefix"? }`; answers 201 with the material, once |
| `POST /honeytokens/:id/retire` | `admin` | retire one |

A request cannot say where a token points: the public URL, zone and database host come from the
configuration. Creating and retiring are written to the [operator log](../operations/operator-log.md)
with the fingerprint, never the material.

### Tokens per tenant

On an installation serving [several customers](../operations/multi-tenancy.md), a token may name
the tenant it was planted for: `tenant` in `POST /honeytokens`, or
`hackerpot tokens new aws --location … --tenant acme`. A key or dashboard viewer bound to tenants
then lists, reads and retires only its tenants' tokens (another tenant's, or one planted without a
tenant, is a `404`), and a token it plants is planted for its tenant: a key bound to several names
one, and one outside its tenants is a `403`. Unbound readers see every token. *Experimental.*

Matching is not scoped by tenant. A token is watched on every sensor reading the registry, because
whoever stole it decides where to replay it; the incident is stamped with the tenant of the sensor
that saw the replay, as every incident is.

## Keeping the registry safe

The registry holds the material, so it is a secret in its own right.

- The file is written **mode 0600** through a temporary file and a rename, and re-applied on every
  write. Keep it out of backups you would not trust with a password.
- With a [`[store.file]` key](../operations/privacy.md#encryption-at-rest) configured, every line is
  sealed with it (AES-256-GCM, `hpe1:`), like the hit log.
- With `backend = "redis"`, records live in the hash `<prefix>honeytokens` (sealed the same way)
  and uses are counted with `HINCRBY`, so replicas sharing it count every use once.
- Nothing else carries material: list views, incidents, logs, alerts, SIEM records and the
  dashboard all name a token by a 12-character fingerprint, a hash that cannot be turned back
  into the token.

## What it costs a request

Matching does not grow with the number of tokens. URL and document tokens are one map lookup.
Substring tokens go through a multi-pattern rolling hash: one walk of each header and the body,
whatever the registry holds. Bearer tokens are found by their shape and looked up by hash. Each
value is scanned up to its first 16 KiB, so a token buried deeper in a very large body is not
seen. `npm run bench:guard` measures a clean request and a 64 KB body against a full registry of
10,000 tokens.

## In code

```ts
import { FileHoneytokenRegistry, HoneypotEngine, generateHoneytoken, honeytokenDetector } from "@osqd/hackerpot";

const registry = new FileHoneytokenRegistry({ path: "data/honeytokens.jsonl" });
const made = generateHoneytoken({ kind: "url", location: "wiki/onboarding", publicUrl: "https://files.example.com" });
await registry.add(made.record);
console.log(made.material.url); // plant this

new HoneypotEngine({ honeytokens: registry, extraDetectors: [honeytokenDetector({ tokens: [], registry })] });
```

`MemoryHoneytokenRegistry`, `FileHoneytokenRegistry` and `RedisHoneytokenRegistry` share one
interface (`list`, `get`, `add`, `retire`, `recordUse`, `flush`, `refresh`, `close`). Pass the same
registry as `honeytokens`, which counts uses and scrubs incidents, and to the detector, which finds
them. `honeytokenAwareStore(store, registry)` does the protocol honeypots' part.

## Related

- [Traps and honeytokens](traps-and-honeytokens.md) — tokens listed in the configuration, and traps
- [The proof guard](../concepts/the-guard.md) — what a certain detection makes possible
- [Decoys](decoys.md) — the honeypot's own planted secrets
- [Management API](../operations/management-api.md) — keys and scopes
- [The dashboard](../operations/dashboard.md) — the Honeytokens screen
- [Data shapes](../reference/data-shapes.md#honeytokens) — the record and the incident field
