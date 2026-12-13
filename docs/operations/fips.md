# FIPS mode

Running with FIPS 140-3 approved cryptography only, and refusing to start without it.

← [Documentation](../index.md) · [Operations](index.md)

---

Experimental (see [stability](../start/stability.md#experimental-surfaces)).

hackerpot implements no cryptography of its own. Every hash, MAC, cipher, signature and TLS
connection goes through Node's `node:crypto` and `node:tls`, which are OpenSSL. What makes the
cryptography FIPS-validated is therefore the OpenSSL underneath Node, running a validated FIPS
provider; Node reports that through `crypto.getFips()`. FIPS mode in hackerpot does two things
on top of that:

1. **It refuses to start without the provider.** A config that says `fips = true` on a Node whose
   OpenSSL is not in FIPS mode is worse than no setting at all: the file tells an auditor one
   thing while the process does another. So the service exits with status 2 and says why.
2. **It stops hackerpot asking for anything outside the approved set**, at each place that picks
   an algorithm: TLS versions, cipher suites and curves, the SSH emulator's negotiation list, the
   ID-token algorithms the dashboard accepts, the MISP feed's MD5 index, and HMAC key lengths.

## Turning it on

```toml
[security]
fips = true
```

or `HACKERPOT_FIPS=1` in the environment. Changing it needs a restart. Then run Node with a FIPS
provider, for example:

```bash
# A Node whose OpenSSL can load the FIPS provider, with it activated:
node --enable-fips node_modules/.bin/hackerpot serve
# or through an OpenSSL configuration that activates it:
OPENSSL_CONF=/etc/ssl/openssl-fips.cnf hackerpot serve
```

The official Node binaries are not built with a validated FIPS module; a FIPS deployment uses a
Node from a distribution or vendor that links against a validated OpenSSL 3 FIPS provider, and
that provider's certificate is the evidence an auditor asks for. Without it:

```
hackerpot: FIPS mode is on ([security] fips or HACKERPOT_FIPS), but Node's OpenSSL is not running a FIPS provider (crypto.getFips() is 0). …
```

`serve`, `dashboard`, `export`, `privacy` and `store` all check it; `config`, `explain` and
`report compliance` read only, and `hackerpot report compliance` shows whether FIPS mode is
configured.

## Every use of cryptography, and its status

| Where | What | Algorithm | In FIPS mode |
| --- | --- | --- | --- |
| Management keys (`src/management/keys.ts`), service tokens, dashboard token and basic auth | constant-time comparison of a presented secret | SHA-256 digests compared with `timingSafeEqual` | Approved, unchanged |
| Marker cookie (`src/marker.ts`) | signature on the correlation cookie | HMAC-SHA-256; key at least 16 characters | Approved, unchanged |
| Webhook signatures (`X-Hackerpot-Signature`, `-V2`), the webhook enforcer | proving a delivery came from this sensor | HMAC-SHA-256 | Approved; FIPS mode refuses a secret shorter than 14 bytes (112 bits, SP 800-131A) |
| Pseudonyms (`src/privacy/pseudonym.ts`) | keyed tokens in place of addresses, and their key id | HMAC-SHA-256 | Approved, unchanged |
| File store encryption (`src/stores/cipher.ts`) | sealing each line of the hit log | AES-256-GCM, random 96-bit nonce, key id by HMAC-SHA-256 | Approved, unchanged. One key seals well under the 2^32 random-nonce limit of SP 800-38D at any realistic hit rate; rotate with `old_keys` regardless |
| Operator log (`src/oplog.ts`) | hash chain | SHA-256 | Approved, unchanged |
| Config hash (`src/sensor.ts`), actor fingerprint (`src/fingerprint.ts`), decoy path derivation, STIX/MISP ids | identifiers, not security | SHA-256 | Approved, unchanged |
| STIX and MISP object ids (`src/internal/uuid.ts`) | UUIDv5, as both formats require | SHA-1, as an identifier | Allowed: SHA-1 remains approved for non-signature uses (SP 800-131A Rev. 2), and the OpenSSL FIPS provider performs it |
| MISP feed `hashes.csv` (`src/intel/misp.ts`) | the feed's attribute index | MD5, which the MISP feed format fixes | **Refused**: `hackerpot export --format misp-feed` fails with a message. A single MISP event (`--format misp`), STIX and TAXII need no MD5 and still work |
| Dashboard sessions (`src/dashboard/sessions.ts`), OIDC state, nonce and PKCE (`src/dashboard/oidc.ts`) | random identifiers, the PKCE challenge | `randomBytes` (the provider's DRBG), SHA-256 | Approved, unchanged |
| OIDC ID-token signatures (`src/dashboard/oidc.ts`) | verifying the identity provider's token | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA | **EdDSA refused**; the rest accepted. EdDSA is approved by FIPS 186-5, but the OpenSSL FIPS providers with a validation certificate today do not include it, and the mode may only use what the module performs inside its boundary. Configure the provider to sign with RS256, PS256 or ES256 |
| Incident ids, fake data, chaos responses, the CSP nonce | random values | `randomUUID`, `randomBytes`, `randomInt` (the provider's DRBG) | Approved, unchanged |
| TLS: management API, metrics listener (`src/internal/tls.ts`), syslog over TLS, the dashboard's management client, and every outbound `fetch` (webhooks, feeds, the identity provider, Splunk, OTLP) | transport | Node's defaults: TLS 1.2+, including ChaCha20-Poly1305 and X25519 | **Narrowed**: TLS 1.2 minimum; TLS 1.3 AES-GCM suites; TLS 1.2 ECDHE with AES-GCM (SP 800-52 Rev. 2); curves P-256, P-384, P-521. Set on Node's process-wide TLS defaults, so outbound connections inherit it, and explicitly on every context hackerpot builds |
| SSH emulator (`src/protocols/ssh/honeypot.ts`, through `ssh2`) | the handshake attackers connect to | `ssh2`'s defaults, including Curve25519, ChaCha20-Poly1305 and Ed25519 | **Narrowed** to ECDH over NIST curves and DH groups 14/16/18 with SHA-2; AES-GCM and AES-CTR; RSA (SHA-2) and ECDSA host keys; HMAC-SHA-2. A scanner that offers only Curve25519 fails to connect, which is recorded like any failed handshake |
| Kafka (`kafkajs`, optional) | its own TLS and SCRAM | Node's TLS, with the narrowed defaults | Inherits the TLS defaults. SCRAM-SHA-256/512 are PBKDF2 with HMAC-SHA-2, approved |

The lists are exported as `FIPS_TLS_CIPHERS`, `FIPS_TLS13_CIPHERSUITES`, `FIPS_ECDH_CURVES`,
`FIPS_SSH_ALGORITHMS` and `FIPS_ID_TOKEN_ALGORITHMS`, so a deployment's own evidence can quote
them rather than this page.

## In a library

An application embedding hackerpot as middleware runs its own process and its own TLS. To get
the same refusal and the same narrowing there:

```ts
import { enableFipsMode } from "@osqd/hackerpot";

enableFipsMode(); // throws FipsUnavailableError when crypto.getFips() is 0
```

`enableFipsMode({ tlsDefaults: false })` leaves Node's process-wide TLS defaults alone and only
switches hackerpot's own choices, for an application that sets its own.

## What it does not do

- It does not make an unvalidated OpenSSL validated. The provider does that; hackerpot checks
  for it.
- It does not reach into other code in the same process. An application's own use of
  `node:crypto` is governed by the provider, not by this setting.
- The redis, elastic and kafka clients are third-party packages; they use Node's TLS and so
  inherit the narrowed defaults, but their own non-TLS hashing (none, in the versions shipped
  with this release) is outside this table.

## Related

- [Compliance evidence](compliance.md) — reports whether FIPS mode is on, beside the rest of the evidence
- [Single sign-on](single-sign-on.md) — the ID-token algorithms
- [Intel export](intel-export.md) — the MISP feed refused in FIPS mode
- [Configuration](../reference/configuration.md#security) — `[security]`
- [Stability](../start/stability.md) — why this starts experimental
