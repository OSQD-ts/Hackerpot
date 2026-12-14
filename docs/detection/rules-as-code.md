# Detection rules as code

The detectors' signatures as Sigma rules for your SIEM, and your own detection rules as signed,
tested packs that hackerpot loads at startup.

← [Documentation](../index.md) · [Detection](index.md)

---

Experimental. Both halves are off until you use them.

- **Exporting to Sigma.** `hackerpot rules export` writes the built-in signatures as
  [Sigma](https://sigmahq.io/) rules, plus a field mapping for hackerpot's JSON and ECS logs, so a
  SIEM can match the same probes on your web servers' own logs.
- **Rule packs.** A rule pack is a directory or tarball of declarative rules, the tests that prove
  them, and a signed manifest. `hackerpot rules test` runs the tests in CI, `hackerpot rules verify`
  checks the signature, and `[rules] packs` loads verified packs as detectors.

## Sigma export

```bash
npx hackerpot rules export --format sigma --out sigma/
npx hackerpot rules export --format sigma --out sigma/ --pack packs/acme-web   # with a pack's rules
npx hackerpot rules export --format sigma --out sigma/ --pack packs/acme-web --packs-only
```

What it writes:

| File | Rule |
| --- | --- |
| `hackerpot_attack_tool_user_agent.yml` | a User-Agent that names an attack tool (`sqlmap`, `nikto`, `nuclei`…), the patterns of `scanner-signature` |
| `hackerpot_injection_<kind>.yml` | one per injection signature of `payload-injection`: SQL, command, template, path traversal… |
| `hackerpot_decoy_paths.yml` | a request for one of the [built-in decoys](decoys.md) |
| `hackerpot_sensitive_file.yml` | a request for a backup, dump or key file |
| `hackerpot_web_shell.yml` | a probe for a known web shell |
| `hackerpot_proof_verdict.yml` | hackerpot's own `verdict` line with `reason: proof` (logsource `product: hackerpot, service: verdict`) |
| `packs/<pack>/<rule>.yml` | each rule of each `--pack` |
| `pipelines/hackerpot-json.yml`, `pipelines/hackerpot-ecs.yml` | the field mappings below, as pySigma processing pipelines |

Every rule uses the Sigma `webserver` log source (except the verdict rule) and has an id derived
from its name, so re-exporting gives the same id and your SIEM updates the rule instead of adding a
copy. A pack rule that reads the request body is skipped with a note, because web server logs do
not carry bodies. Regexes are written as hackerpot runs them. They use only the
[restricted subset](#what-a-regex-may-be), which every common backend accepts.

### Field mapping

The rules use Sigma's web server field names. For a server's access log, the backend's usual
`webserver` mapping applies. For hackerpot's own logs, use one of the two pipelines:

| Sigma field | hackerpot JSON line (`[logging] format = "json"`, `[syslog] format = "json"`) | ECS (`format = "ecs"`, the Elastic store) |
| --- | --- | --- |
| `cs-uri-stem` | `path` | `url.path` |
| `c-uri` | `path` | `url.original` |
| `cs-uri-query` | `path` (the query follows `?` in it) | `url.query` |
| `c-useragent` | `headers.user-agent` | `user_agent.original` |
| `cs-referer` | `headers.referer` | `http.request.referrer` |
| `cs-method` | `method` | `http.request.method` |
| `c-ip` | `ip` | `source.ip` |

The JSON line includes `headers` only with `[logging] include_headers = true`. The JSON line has no
query field of its own, so `cs-uri-query` and `cs-uri-stem` both read `path`. A `|contains` or
`|re` match works there, but a `|endswith` on the path does not match when a query was sent.
The same table is available in code as `SIGMA_FIELD_MAPPING`. Each format's own field names are in
[field mappings](../reference/field-mappings.md).

```bash
sigma convert -t lucene -p sigma/pipelines/hackerpot-ecs.yml sigma/*.yml   # with pySigma and its Elasticsearch backend
```

## Rule packs

### Layout

```
acme-web/
  pack.toml          name, version, description
  rules.toml         or rules/*.toml
  tests.toml         or tests/*.toml
  manifest.json      written by `rules sign`
  manifest.sig       written by `rules sign`
```

```toml
# pack.toml
name = "acme-web"          # lower-case letters, digits, dashes; the detector id prefix
version = "1.2.0"
description = "Probes aimed at the ACME stack"
```

### Rules

```toml
[[rules]]
id = "acme-admin-probe"            # the detector is "acme-web.acme-admin-probe"
description = "ACME admin console probe from a scripting client"
score = 7                          # 0 to 100; default 5
certain = false                    # proof? Only for what no legitimate client can send
methods = ["GET", "POST"]          # optional
match = "all"                      # "all" (default) or "any" of the conditions
attack = ["T1190"]                 # ATT&CK technique ids, carried into the Sigma tags
# family = "probe"                 # optional, as on a built-in detection
# respond_with = "tarpit"          # optional: the action this detection suggests

[[rules.when]]
field = "path"                     # path, method, query, query:<name>, body, header:<name>
op = "prefix"                      # equals, prefix, suffix, contains (default), regex
value = "/acme-admin/"

[[rules.when]]
field = "header:user-agent"
op = "contains"
value = "python-requests"
# case_sensitive = false           # the default; a regex then gets the "i" flag
```

The fields read the same normalised request the built-in detectors read. `path` has `.` and `..`
resolved and its trailing slash dropped, so a request for `/acme-admin/` arrives as `/acme-admin`
and `prefix = "/acme-admin/"` does not match it. `query` is every query value and `query:<name>`
is one. `header:<name>` matches any value of a repeated header. A rule that reads `body` runs in
the body phase (`needsBody`). A pack is data: no rule runs as JavaScript, so a pack from a vendor
cannot run code in your process.

#### What a regex may be

A pack's regex runs on every request, so a pattern that backtracks badly could slow the whole
honeypot. Patterns that can backtrack exponentially are refused when the pack loads:

- no backreferences (`\1`, `\k<name>`) and no lookahead or lookbehind;
- no quantifier on a group that contains a quantifier (`(a+)+`, `(\w+\s?)*`);
- no unbounded quantifier on a group with an alternation (`(a|ab)*`; write `(a|ab){0,20}`);
- at most 2 wide quantifiers per pattern: unbounded (`*`, `+`, `{n,}`) or bounded above 16. No
  bound above 1000, short repeats (`?`, `{2,16}`) whose bounds plus one multiply to at most 256 (so at most 8 optional atoms), and at most 512
  characters;
- only the `i`, `m` and `s` flags.

Shape is not enough on its own: a pattern that cannot backtrack exponentially can still be
polynomial, and at 4096 characters polynomial is slow. `.*admin.*\.php` takes over a second on a
path of `admin` repeated 800 times. So every pattern that passes the checks above is also timed
once when the pack loads, against inputs built from its own literals and classes at 64 up to 4096
characters. It is refused if one of them takes longer than 25 ms at full length, or if quadrupling
the input makes it more than 40 times slower. Anchor repeats with literals (`admin[^/]{0,400}\.php`,
`^/.*\.php$`) rather than chaining them (`.*admin.*\.php`).

A regex reads at most the first 4096 characters of a value, and a literal comparison reads at most
16384. Prefer bounded classes such as `[^}]{0,200}` to `.*`. Other limits: 500 rules and 2000 tests
per pack, 16 conditions per rule, 32 packs.

### Tests

```toml
[[tests]]
name = "admin probe fires"
expect = "fire"                    # or "pass"
rule = "acme-admin-probe"          # the rule that must (or must not) fire; leave out with "pass"
[tests.request]                    # to mean "no rule in the pack fires"
method = "GET"
path = "/acme-admin/login?next=/"
headers = { "User-Agent" = "python-requests/2.31" }
# body = "…"                       # up to 64 KB
# ip = "198.51.100.23"
```

```bash
npx hackerpot rules test packs/acme-web            # exit 1 if a test fails or the pack has none
npx hackerpot rules test packs/acme-web --strict   # also fail on a rule no "fire" test covers
npx hackerpot rules test packs/acme-web --json
```

Each test runs on a new engine that holds only the pack's rules, so no score or rate window carries
over from one test to the next. The same function is available in code as `runPackTests(pack)`.

### Signing

A manifest lists every file in the pack with its SHA-256. The signature covers the manifest. Ed25519
and ECDSA on P-256 or P-384 are accepted.

```bash
openssl genpkey -algorithm ed25519 -out signer.pem                 # or, FIPS-ready:
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.pem
openssl pkey -in signer.pem -pubout -out signer.pub.pem

npx hackerpot rules sign packs/acme-web --key signer.pem           # writes manifest.json, manifest.sig
npx hackerpot rules verify packs/acme-web --signer signer.pub.pem
tar czf acme-web-1.2.0.tgz -C packs acme-web                       # ship as a directory or a tarball
```

`verify` refuses a pack in any of these cases:

- a file changed, added or removed after signing;
- the manifest names another pack or version than `pack.toml`;
- the key is not one you trust;
- an Ed25519 signature in [FIPS mode](../operations/fips.md), which accepts only ECDSA.

Without `--signer`, it uses the config's `[rules] signers`. Keep the private key out of the
repository: sign in the release job, or on a machine you control.

### Continuous integration

```yaml
# .github/workflows/rules.yml
name: rules
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - run: npx hackerpot rules test packs/acme-web --strict
      - run: npx hackerpot rules verify packs/acme-web --signer keys/signer.pub.pem
```

## Loading packs

```toml
[rules]
packs = ["/etc/hackerpot/packs/acme-web-1.2.0.tgz"]
signers = ["/etc/hackerpot/keys/signer.pub.pem"]   # PEM files, or inline PEM
# allow_unsigned = false                           # true only for a lab
```

At startup each pack is read, verified against `signers` and parsed. Its rules are added after the
built-in detectors. Any of these stops the service from starting:

- a pack that fails verification;
- an unsigned pack, unless `allow_unsigned` is set;
- a rule that does not parse;
- `packs` with no `signers`, unless `allow_unsigned` is set.

Detections from a pack look like any other. The detector id is `<pack>.<rule>` and the metadata has
`pack`, `rule` and the matched fields. They score, trip the policy and appear in alerts in the same
way.

`[rules]` reloads on `SIGHUP`. The packs are verified again first, and a pack that no longer
verifies makes the reload fail. The old detectors keep running in that case. A reload rebuilds the
detectors, and so reads the packs again, only when something reloadable in the file changed. A
`SIGHUP` after replacing a pack's contents at the same path, with the file untouched, changes
nothing. Change the path instead (a versioned file name, as above), or restart.

## In code

```ts
import { loadRulePacks, packDetectors, exportSigma, runPackTests } from "@osqd/hackerpot";

const packs = loadRulePacks({ packs: ["./packs/acme-web"], signers: [publicKeyPem], allowUnsigned: false });
const engine = new HoneypotEngine({ detectors: [...defaultDetectors(), ...packDetectors(packs)] });
```

## Related

- [The detectors](detectors.md): what the built-in signatures cover
- [Writing a detector](writing-a-detector.md): when a declarative rule is not enough
- [Shadow mode](shadow-mode.md): trial a detector before it counts
- [FIPS mode](../operations/fips.md)
