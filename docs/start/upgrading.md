# Upgrading

What changed recently, and what you have to do about it.

← [Documentation](../index.md)

---

The authoritative list is [CHANGELOG.md](../../CHANGELOG.md). This page is the part of it
that asks something of you.

## The package name and the image

The library is published as **`@osqd/hackerpot`**, and each release pushes
`ghcr.io/osqd-ts/hackerpot` tagged `<version>`, `<major>.<minor>` and `latest`, with
`edge` following `main`. Update imports from any local path or earlier name to
`@osqd/hackerpot`.

## The command line has commands

The service used to be driven by flags on `dist/standalone.js`. It is now the `hackerpot`
command with subcommands:

| Before | Now |
| --- | --- |
| `node dist/standalone.js` | `hackerpot serve` (still the default with no command) |
| `node dist/standalone.js --print-config` | `hackerpot config` |
| `node dist/standalone.js --check` | `hackerpot check` |
| `node dist/standalone.js --replay access.log` | `hackerpot replay access.log` |
| `node dist/standalone.js --explain "…"` | `hackerpot explain "…"` |
| — | `hackerpot dashboard`, `hackerpot detectors`, `hackerpot robots` |

**The old flags still work.** `hackerpot --check`, `--replay`, `--explain` and
`--print-config` are accepted exactly as before, so a container or script written against
them keeps running. The image's `CMD` is `node dist/standalone.js`, which is `serve`.

## npm scripts were renamed

If you run hackerpot from a clone, the development scripts changed:

| Removed | Use instead |
| --- | --- |
| `npm run dev` | `npm run demo` (every listener, the dashboard, a management key of `dev-key`) or `npm run hackerpot serve` (the real service from source) |
| `npm run dev:gui`, `npm run start:gui`, `npm run build:gui` | `npm run demo`: the dashboard is part of it |
| `npm run dashboard` (the old proxy on :8080, `MGMT_URL`, `DASHBOARD_PORT`) | `npm run hackerpot dashboard`, which is `hackerpot dashboard` on :9501 reading a management API |
| `npm run attack:all` | `npm run simulate` |
| `npm run attack -- <scenario>`, `npm run attack:<scenario>` | `npm run simulate <scenario>` (`npm run simulate -- --list` lists them) |
| `npm run attack:corpus` | `npm run simulate:corpus` |
| `npm run docs:links` | `npm run docs:check` |
| `npm run build:start` | `npm run build && npm start` |
| `npm run serve`, `dashboard`, `replay`, `explain`, `config:check`, `config:verify` | `npm run hackerpot -- <command>`: `serve`, `dashboard`, `replay`, `explain`, `config`, `check` |
| `npm run simulate:<scenario>`, `simulate:list`, `simulate:corpus:human` | `npm run simulate <scenario>`, `npm run simulate -- --list`, `npm run simulate:corpus -- --audience human` |
| `npm run docker:build`, `docker:run` | `docker build -t hackerpot .`, `docker run --rm -p 4004:4004 hackerpot` |

New ones: `npm run demo:embedded` (the dashboard as an element inside a page),
`npm run corpus` (the labelled corpus against a configuration), `npm run check` (typecheck, lint,
tests and the docs link check), `npm run lint` (Biome), `npm run format`. The full list is in
[CONTRIBUTING.md](../../CONTRIBUTING.md#development).

## Names shared with bothandlerjs

Where hackerpot and bothandlerjs mean the same thing, they now use the same word. Every old name
below still works for a release and is marked deprecated, except where the table says otherwise.

| Was | Now | Notes |
| --- | --- | --- |
| `Detection.detectorId` | `Detection.detector` | See below: the one change that can break a build |
| `Detection.reason` | `Detection.summary` | Same |
| `Detection.tier`, `EvidenceTier` | `Detection.certainty`, `Certainty` | `tier` is still read when `certainty` is absent |
| `tierOf`, `tierOfConfidence`, `TIER_WEIGHT` | `certaintyOf`, `certaintyOfConfidence`, `CERTAINTY_WEIGHT` | Same values; bothandlerjs's weights differ on purpose |
| `SiteBaseline`, `SiteBaselineOptions`, `BaselineSnapshot` | `SiteProfile`, `SiteProfileOptions`, `SiteProfileSnapshot` | |
| `HoneypotEngine({ baseline })`, `engine.baseline`, `ctx.baseline` | `site` in all three | The engine still sets `ctx.baseline` too |
| `parseRequestText` | `parseRequest` | |

**The detection fields.** A detection is `{ detector, summary, score, … }` where it was
`{ detectorId, reason, score, … }`. Data written under the old names keeps working without a
migration: the file, Redis and Elasticsearch stores upgrade old hits as they read them, a
dashboard upgrades what an older management API sends it, and the engine upgrades a detection a
custom detector returns in the old shape. Two things do need a change:

- **TypeScript that names the old fields** — a custom detector declared to return `Detection`
  with `detectorId`, or code reading `d.detectorId` — no longer type-checks. Rename the fields;
  it still runs unchanged in the meantime.
- **Anything consuming what the honeypot sends** — a webhook receiver, a script reading the
  management API or its live feed — sees `detector` and `summary`. Read both names during the
  switch-over if a receiver serves honeypots on either side of it.

## The dashboard is part of the library

The styled test console that used to be a separate dev proxy (`scripts/dashboard.ts`) is
now a shipped, authenticated dashboard:

- inside the service: `[dashboard] enabled = true`, reading the engine directly;
- beside a running stack: `hackerpot dashboard`, reading a management API and holding its
  key server-side;
- in your own server: `startDashboard(engine)` or `createDashboardHandler(engine, { auth })`;
- in your own page: `<hackerpot-dashboard>` from `@osqd/hackerpot/element`.

A dashboard bound anywhere but loopback refuses to start without authentication. See
[the dashboard](../operations/dashboard.md).

## On the way to 1.0

What 1.0 will freeze is now written down. [Stability and support](stability.md) says what semver
covers (the TypeScript API, every config key, the CLI, the management API, metric names, data
shapes and log kinds), which surfaces are experimental and may still change in a minor release
(TAXII serving, the fleet dashboard, OpenTelemetry export, FIPS mode, the compliance report), how
deprecation works, and how long each major is supported. A deprecated config key keeps working
and makes the service log a `warning` with `what: "config.deprecated"`, naming the replacement and
the release that removes it; watch for that kind in your log pipeline. No key is deprecated yet.

## Behaviour changes that can surprise you

**Middleware blocks need proof.** `createMiddleware` now refuses a policy's `block` unless a
detection is `certain`, and serves `tarpit` instead. If you relied on score-based blocking
in middleware, pass `{ blockRequiresProof: false }`, and read
[the proof guard](../concepts/the-guard.md) first. Standalone is unchanged.

**Middleware fails open.** An internal error now calls `next()` instead of `next(err)`. Pass
`{ failOpen: false }` to get the old behaviour.

**`path-bruteforce` in middleware counts only 404s.** A path your app serves no longer
counts. An app that answers unknown paths with 200 needs `{ countOnlyMissedPaths: false }`
and a higher threshold. See [adapters](../integration/adapters.md#path-bruteforce-in-front-of-real-users).

**Webhooks are redacted by default.** Credential headers and secret-named fields become
`[redacted]` in the delivered copy. Set `redact = false` on a webhook whose receiver needs
the captured credentials.

**The image is distroless and runs as uid 65532.** It has no shell, so a `command:` or
`docker exec` that started with `sh -c` no longer runs; give the whole command line
(`node dist/standalone.js <command>`, as before). The user moved from uid 1000 to 65532: a fresh
named volume is seeded with the right owner, but one created by an older image keeps uid 1000's
files and the hit log can no longer be written. Fix it once, then upgrade:
`docker run --rm --user 0 -v <volume>:/data --entrypoint /nodejs/bin/node ghcr.io/osqd-ts/hackerpot -e 'const fs=require("fs"),p=require("path");(function own(d){fs.chownSync(d,65532,65532);for(const e of fs.readdirSync(d,{withFileTypes:true})){const f=p.join(d,e.name);e.isDirectory()?own(f):fs.chownSync(f,65532,65532)}})("/data")'`.
In Kubernetes the chart's `fsGroup` (now 65532) takes care of a PVC. A `preStop` hook that ran
`sleep` is replaced by the kubelet's sleep action (Kubernetes 1.30+) or a Node one-liner.

**Webhooks do not retry refusals.** A 4xx other than 408, 425 or 429 is reported at once.

**Detectors that reason from absence skip replayed requests.** Facts rebuilt from a log are
marked `partialHeaders`.

**The traffic audit is on by default.** It logs anomalies and delivers them to webhooks.
`[audit] enabled = false` or `anomalies = false` per webhook.

## New things worth turning on

- [Hidden traps](../detection/traps-and-honeytokens.md#hidden-traps) — proof you plant in
  your markup.
- [Published crawler ranges](../detection/verification.md) — `published_ranges = true`.
- [Service tokens](../integration/service-tokens.md) — your monitors, without an allowlist.
- [Shadow mode](../detection/shadow-mode.md) — trial a detector before it acts.
- `X-Hackerpot-Signature-V2` on [webhooks](../operations/webhooks.md#verifying-a-delivery),
  which a captured delivery cannot be replayed against.

## Tested upgrade paths

[`scripts/upgrade-it.sh`](../../scripts/upgrade-it.sh) runs the previous release and this one
over one data directory, through the real `hackerpot serve` (the `upgrade` job in
[integration.yml](../../.github/workflows/integration.yml), and on a laptop; see
[integration tests](../testing/integration.md#upgrade-and-rollback)):

1. the previous release records probes in the file store (and Redis, when one is given) and
   writes through the API whatever it has: cases, honeytokens, policy versions
2. this release starts on that data **under the same config file, unchanged**, and must count
   every hit and read back every write
3. this release starts again with every section it knows (operator log, triage and cases,
   honeytokens, a kept policy history, named keys, block push state) and writes more
4. the previous release starts on that data again: the rollback

| From | To | Result |
| --- | --- | --- |
| 0.4.1 | unreleased (this tree) | the 0.4.1 config is accepted unchanged; hits, scores and `/stats` carry over both ways, including hits this release wrote with fields 0.4.1 does not know |

The same scenario with this release on both sides runs in `npm test`
(`tests/upgrade.test.ts`), so every format this release writes is read back by itself after a
restart, the operator log's chain included. Data keys under a KMS and the Redis-backed triage,
honeytoken and policy backends are not part of the scenario.

## Rolling back

A rollback is the previous release's package or image on the same data. What it costs:

- **Config sections the previous release does not know have to come out first.** Every release
  refuses unknown keys, so a file that uses a newer section stops the older one at startup with
  `[<root>] has unknown key: …`. Going back to 0.4.1 means removing `[oplog]`, `[triage]`,
  `[cases]`, `[honeytokens]`, `[policy.history]`, `[[management.keys]]`, `[blockpush]` and
  `[backup.drill]`, among the sections added since. Keep the edited copy beside the real one,
  so the way back is a file swap.
- **What those sections wrote stays on disk, unread.** The operator log, the triage file, the
  honeytoken registry, the policy history and the block push state are left alone by the older
  release and are read again after the next upgrade. Nothing written in between by the older
  release lands in them: an operator action taken during the rollback is not in the operator
  log, and a case closed then is not closed.
- **Hits survive both ways.** The hit log is JSON Lines that every release reads leniently; a
  field it does not know is carried, not refused. A hit log sealed with `encrypt` (`hpe1:`
  lines) can only go back to a release that has encryption.
- **A backup made by this release is not restorable by an older one.** `hackerpot backup`
  arrived after 0.4.1; restore with the release that made the bundle, then roll back.

## On-disk formats

What HackerPot keeps on disk, and how a reader knows which format it is reading.

| File | Format | Marker |
| --- | --- | --- |
| Backup bundle | JSON Lines, header first | `"format": "hackerpot-backup/1"` in the header; a restore refuses any other |
| Wrapped data keys (`<hit log>.keys.json`) | JSON document | `"format": "hackerpot-data-keys/1"` |
| Sealed line (hit log, triage, honeytokens) | one line | the `hpe1:` prefix; a key id inside names the key |
| Block push state (`state_path`) | JSON document | `"version": 1` |
| SCIM directory | JSON document | `"version": 1` |
| Rule pack | `manifest.json` + `manifest.sig` | `"format": 1` in the manifest |
| Triage and cases file | JSON Lines of `{ "op": … }` | none written; `{"op":"format","format":"hackerpot-triage/1"}` is read as a no-op |
| Policy history file | JSON Lines of `{ "type": … }` | none written; `{"type":"format","format":"hackerpot-policy-history/1"}` is skipped |
| Hit log and its archives | JSON Lines, one hit per line | none: readers take what they know and keep the rest |
| Score checkpoint (`<hit log>.scores.json`) | JSON object, address to score | none: a marker key would read as an address to an older release |
| Operator log | JSON Lines, hash-chained | none: each entry's hash covers all of its fields, so the chain itself pins the format |
| Honeytoken registry | JSON Lines, one token per line | none |
| Saved dashboard filters | JSON array | none |

The triage and policy history markers are read but not yet written: a release that starts
writing them can still be rolled back to this one. A later version of either (`/2`) is not
understood here; a triage file counts the line as damaged and keeps the rest, which is what an
older reader without the marker does with any line it cannot parse.

## Related

- [CHANGELOG.md](../../CHANGELOG.md) — everything, including fixes
- [Stability and support](stability.md) — what each kind of release may change
- [The command line](../testing/cli.md) — the commands in full
- [Backups](../operations/backup.md) — bundles, restores and restore drills
