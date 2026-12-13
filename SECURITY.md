# Security

How to report a vulnerability in hackerpot, what happens after you do, and which versions get
fixes. The second half of this file is the threat model: what hackerpot defends against and
what it does not.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for anything exploitable.** Report it
privately, by either of:

1. **GitHub private vulnerability reporting** (preferred): the repository's
   [Security tab → Report a vulnerability](https://github.com/OSQD-ts/Hackerpot/security/advisories/new).
   The report, the discussion and the fix are kept in a private advisory until disclosure.
2. **Email** to **platosz.michal@gmail.com** with `[hackerpot security]` in the subject, if you
   cannot use GitHub. Ask for a key in the first message if you want to encrypt the details.

Please include what you can of: the affected version (`hackerpot --version`) and how it runs
(middleware, standalone, container), the configuration that matters (with secrets removed), a
reproduction, and what an attacker gains. A report without a reproduction is still welcome.

In scope: the published package `@osqd/hackerpot`, the `ghcr.io/osqd-ts/hackerpot` image, the
Helm chart and manifests in `deploy/`, and the release pipeline. Out of scope: the threat model's
[out-of-scope list](#out-of-scope), the local demo and `simulate` scripts, and findings that need
an attacker who already controls the host, the config file or a management key with `admin`.

## Supported versions

| Version | Supported | Gets |
| --- | --- | --- |
| 0.4.x (latest release) | Yes | All fixes |
| Older 0.x | No | Upgrade to the latest release |

From 1.0 on, the newest minor of the current major gets every fix, and the previous major is
supported for twelve months after the next major ships: bug and security fixes for six months,
security fixes only for the remaining six. The full policy, and how a long-term-support line is
released under the npm dist-tag `v<major>-lts`, is in
[stability and support](docs/start/stability.md#support-windows). This table is updated with
every major release.

## What happens after you report

| Step | Target |
| --- | --- |
| Acknowledgement that the report arrived and is being read | 3 working days |
| Triage: reproduced or not, severity assigned (CVSS v4.0), affected versions named, and told to you | 7 days |
| Fix released, by severity | **Critical** 7 days · **High** 30 days · **Medium** 90 days · **Low** next scheduled release |

These are targets for a project maintained by one person, not a contract; you will be told if one
is going to be missed, and why. Severity accounts for how hackerpot is deployed: a flaw that lets
an attacker block a real visitor in middleware mode, read captured data, or reach the management
API is rated as the harm it does to the protected application, not as a bug in a honeypot.

You will be kept informed at each step, and asked to check the fix if you are willing.

## Advisories, CVEs and disclosure

- **A GitHub Security Advisory is opened for every confirmed vulnerability**, in draft, with you
  invited as a collaborator. The fix is developed in the advisory's private fork, so nothing
  public shows it before the release.
- **A CVE is requested through GitHub**, which is a CVE Numbering Authority, for every
  vulnerability of low severity or above in a released version.
- **Coordinated disclosure.** The advisory is published, and the details made public, when the
  fixed release is out, or 90 days after the report, whichever comes first. The date can move by
  agreement: earlier if the issue is already public or exploited, later if a fix needs more time
  and you agree. If it is being exploited in the wild, the fix and the advisory go out as soon as
  the fix exists.
- **Embargo.** Until publication, please keep the details to yourself and the advisory. Downstream
  users with a large deployment may be told in advance under the same embargo, only with your
  agreement.
- **Credit.** You are credited by name or handle in the advisory and the changelog, unless you ask
  not to be. There is no bug bounty.

## How fixes are released and announced

A security fix is released like any other fix, through the automated
[publish workflow](.github/workflows/publish.yml), as a patch release of every supported line:
on `main`, and on each `release/<major>.x` maintenance branch still in its support window. Then:

- the GitHub Security Advisory is published with the CVE, the affected and fixed versions, the
  severity, workarounds if any, and credit; GitHub sends it to everyone watching the repository
  and Dependabot raises it in dependent projects;
- `npm audit` reports it for every affected version once the advisory is in the GitHub Advisory
  Database;
- the changelog entry for the fixed version names the advisory under **Security**;
- the release notes link the advisory.

Every release is verifiable: the npm package carries npm provenance (`npm audit signatures`),
each image is signed by digest with cosign keyless signing and carries a signed CycloneDX SBOM
attestation, and the GitHub release has the package's SBOM attached. The commands are in
[verifying a release](docs/integration/docker.md#verifying-a-release).

---

## What hackerpot is, in security terms

A **deception and detection layer**: decoys that attract automated attacks, detectors that
recognise them, and responses that waste the attacker's time. It is not a security
boundary. It does not replace authentication, authorisation, input validation, patching or
a WAF, and nothing protected by those should depend on it. An attacker who avoids every
decoy should find nothing behind them that the decoys were protecting.

It runs in two positions, and they carry different risks:

- **Standalone**, on its own address or ports, where everything that reaches it is
  unsolicited. The main risk is to the honeypot host itself.
- **Middleware**, in front of a real application, where it sees real users. The main risk
  is harming them: blocking a person, slowing a page, or taking the application down.

---

## Threat model

### Defended against

| Threat | How |
| ------ | --- |
| **Blocking a real visitor on accumulated suspicion** | In middleware mode a block needs proof (`blockRequiresProof`): a replayed honeytoken, a hidden trap, a protocol violation no client stack emits, a self-declared attack tool, or a refuted crawler claim. Without proof the request is tarpitted and nothing is blocklisted. Refusals are counted (`hackerpot_downgrades_total`) and a spike in them is reported by the audit. |
| **The honeypot taking the host application down** | Middleware fails open: an error inside the honeypot is reported and the request continues to your routes. Every detector, store call, enricher, webhook and alert sink is failure-isolated; asynchronous detectors run under a deadline. |
| **Path spelling used to evade decoys and rules** | Paths are decoded exactly once, backslashes normalised, duplicate slashes collapsed and dot segments resolved before any detector matches; the raw form is kept for detectors that care how a target was written. Prefix decoys match only at a `/` or `.` boundary. |
| **Allowlist bypass by address spelling** | Addresses are compared by value, so IPv4-mapped IPv6, compressed and expanded IPv6 and letter case all match the same entry. |
| **Address spoofing through `X-Forwarded-For`** | Ignored unless `trust_proxy` is on, and a forwarded value must parse as an IP address. Enable it only behind a proxy that overwrites the header. |
| **Crawler impersonation** | Forward-confirmed reverse DNS and operator-published address ranges. A refuted claim is proof; a DNS timeout proves nothing. Published range lists are fetched over HTTPS only, capped in size, and refused whole if they contain a block wider than any crawler owns. |
| **Memory exhaustion** | Every structure keyed by client input (per-IP activity, fingerprints, port-scan state, auth failures, webhook dedupe, audit campaign paths) has a hard ceiling. Query parameters past 256 are not inspected, and a request that sends more is flagged. |
| **CPU exhaustion through detection** | Regex signatures are linear and matched against bounded input; values with none of the characters a payload needs skip the payload patterns entirely. `npm run bench:guard` holds the request path to budgets in CI. |
| **Alerting used as an amplifier** | Webhooks deduplicate per IP, throttle per hook, cap deliveries globally and in flight, and send a summary of what they held back. Audit anomalies have a per-check cooldown. |
| **Injection into logs, alerts and metrics** | Captured values are escaped for each sink: text log lines, Slack and Discord messages (mentions neutered, link previews off), syslog and CEF, Prometheus label values. |
| **Leaking captured credentials** | Webhook payloads are redacted by default: credential headers, secret-named headers and body fields, and those values wherever detectors quoted them. Service-token secrets are compared in constant time and never logged. |
| **Management API exposure** | Bound to loopback by default, every endpoint except `/health` and `/ready` needs an API key (those two return only a status and check names, never an address, host or error text), failed authentication is rate-limited per peer, and the dashboard refuses to bind beyond loopback without authentication, checks the `Host` header against DNS rebinding, throttles wrong credentials, and never sends the management key to a browser. |
| **A poisoned threat-intel feed** | Feeds must use HTTPS, are size- and entry-capped, never override the allowlist, expire, and by default cannot reach the firewall enforcer. |
| **Command injection through firewall enforcement** | The enforcer runs an argv array without a shell, and substitutes only a validated IP address. |

### Out of scope

- **An attacker who avoids the decoys.** Detection is of automated probing and known attack
  shapes. A careful human who requests only real pages and sends no payload is not what
  this finds.
- **Distributed low-and-slow traffic.** One request per address per hour from a large pool
  defeats every per-address signal by construction; the audit's campaign check sees some of
  it in aggregate, and nothing more.
- **Signature accuracy over time.** Scanner User-Agents, exploit paths and crawler ranges
  describe populations that change. Keep the package updated, and trial retuned detectors
  in shadow mode before they act.
- **Retaliation.** Response actions waste an attacker's time and resources on connections
  they opened; nothing here reaches out to an attacker's infrastructure.
- **The host it runs on.** Isolate a standalone honeypot from anything valuable; the
  interactive SSH, FTP and Telnet shells are scripted and execute nothing, but the listeners
  are internet-facing code.
