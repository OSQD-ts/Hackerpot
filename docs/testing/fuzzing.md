# Fuzzing

Hostile input against the honeypot's own parsers, emulators and formatters, seeded so every
finding can be replayed.

← [Documentation](../index.md) · [Testing](index.md)

---

A honeypot's input is written by people trying to break things, and most of its output is read by
other programs: a SIEM, a pager, a trace collector. The fuzzer feeds each parser malformed,
oversized and adversarial input and checks what the [threat model](../concepts/threat-model.md)
promises about it. It is for contributors; it ships with the repository, not the package.

**Local only.** Every target calls the honeypot's code inside the fuzzing process. The protocol
emulators get in-memory sockets, and the syslog sink's network send is replaced by a function that
keeps the datagram. Nothing listens on a port and nothing is sent anywhere.

## Running it

```bash
npm run fuzz                                        # every target, 60 s each, seed 1
npm run fuzz -- http smtp --seconds 300             # some targets, longer
npm run fuzz -- --seed 20261213 --jobs 2            # another seed, two targets at a time
npm run fuzz -- http --seed 7 --iteration 81233     # replay one input: print it and check it
npm run fuzz -- --list                              # the targets
npm run fuzz:smoke                                  # every target for 3 s, saving nothing
```

| Flag | Default | |
| --- | --- | --- |
| `--seconds <n>` | 60 (3 with `--smoke`) | time per target |
| `--iterations <n>` | | a fixed number of inputs per target instead of a time |
| `--seed <n>` | 1 | the run's seed |
| `--iteration <n>` | | replay that one input of each named target (with `--seed`) |
| `--jobs <n>` | 1 | targets run at once, each in its own worker thread |
| `--memory <mb>` | 1024 | heap cap per worker |
| `--stall <s>` | 30 | a worker that makes no progress for this long is stopped and reported as a hang |
| `--report <file>` | | a JSON summary: inputs, time and failures per target, without the inputs |
| `--corpus <dir>` | `tests/fuzz/corpus/` | where failing inputs are saved |
| `--no-save` | | report failures without saving them |

The exit status is 0 when nothing failed, 1 when something did, and 2 for a usage error.

## The targets

| Target | What it exercises |
| --- | --- |
| `http` | `HoneypotEngine.evaluate()` with every default detector and a honeytoken registry: paths, queries, headers, bodies and encodings |
| `path-normalize` | path normalisation: one decode, slashes collapsed, dot segments resolved |
| `ftp`, `smtp`, `telnet` | each emulator's control channel over an in-memory socket, in interactive mode: commands, line lengths, `PORT`/`EPRT`, `AUTH LOGIN`/`PLAIN`, `DATA`, IAC negotiation, login and the fake shell |
| `ssh` | the SSH emulator through a real `ssh2` server on an in-memory socket pair: identification strings, banner lines, malformed packets |
| `shell` | the scripted shell shared by SSH, Telnet and FTP |
| `config` | the TOML reader and schema, seeded with every section of `hackerpot.toml` |
| `honeytokens` | the matcher's `scan()`, `scrub()` and `scrubPath()` |
| `triage-glob` | the suppression path glob |
| `dashboard-query` | the dashboard search box: parser, matcher and completion |
| `siem` | CEF, LEEF, ECS, OCSF and the native records |
| `syslog` | the syslog sink's framing for every format at 480, 2048 and 8192 bytes |
| `intel` | STIX 2.1 and MISP export from damaged hit records |
| `policy-spec` | policy drafts, hashes, read-back and diffs |
| `secret-refs` | secret reference parsing |

## What is checked

Every input is checked for four kinds of failure:

| Kind | Meaning |
| --- | --- |
| `throw` | an exception escaped past the target's documented boundary. The config reader may throw `ConfigError` and a secret reference `SecretReferenceError`; the request path, the emulators and the formatters may not throw at all |
| `hang` | one input took longer than the target's budget (from a quarter of a second to two seconds, by target), or a worker stopped advancing |
| `superlinear` | an input grown about four times by repeating a slice took far more than four times as long. Checked every 64th input |
| `invariant` | the output broke a property the target promises |

The invariants are the point. Among them:

- **HTTP.** Scores are finite, an action is chosen, the recorded path is the normalised path, and an
  incident with a honeytoken carries none of its material anywhere.
- **Emulators.** Output stays proportional to input (no echo amplification), Telnet replies are
  well-formed IAC sequences, the shell's output is bounded.
- **Honeytokens.** Every token inside the scan window is found, against a brute-force reference,
  and `scrub()` leaves no material, wherever it is and however many copies there are.
- **Suppression glob.** Agrees with a reference matcher on every pattern and path.
- **SIEM and syslog.** One message per line, no raw control characters, CEF and LEEF header fields
  intact, every JSON format parses, and a JSON syslog record that is cut to `max_bytes` is still
  JSON.
- **Intel.** Valid JSON, STIX patterns well-formed, dates and confidences in range.
- **Policy.** A version read back posts again unchanged, its hash is stable, and a diff is one line
  per change, whatever the rule ids contain.
- **Secret references.** An error never repeats the value.

## Reproducing and keeping a finding

An input is a pure function of the target, the seed and the iteration number, so a finding is
three values. A failure is printed with them:

```text
< http: 4337 inputs in 15.0 s (289/s), slowest 41 ms, 1 failure(s)
  invariant at iteration 4336: …
  saved tests/fuzz/corpus/http/invariant-3a9f01c2.json
```

`npm run fuzz -- http --seed 1 --iteration 4336` prints that input and runs it again. The saved file
holds the input, shrunk by deleting chunks while it still fails the same way, with the target, kind,
message, seed and iteration. It is JSON so lone surrogates and raw bytes survive.

`npm test` replays every file under `tests/fuzz/corpus/` (`tests/fuzz/fuzz.test.ts`), and a
directory naming no target fails the suite. To keep a finding:

1. Fix the bug, with a regression test beside the code's other tests.
2. Edit the saved file's `message` to say what was wrong and what fixed it, and commit it.

The test suite also runs a short smoke over every target with a fixed seed, a few hundred inputs
each, in a few seconds.

## In CI

`.github/workflows/fuzz.yml` runs nightly and on demand. Each run uses the date as its seed, so
every night explores new inputs and any night can be repeated; it gives each target 180 seconds, two
at a time, with a 1.5 GB heap per worker, and stops after 75 minutes. A run that finds something
fails and uploads the saved inputs and the JSON report as an artifact; replay one locally with the
seed and iteration from the report. A manual run takes the seconds, the seed and the targets as
inputs.

## Adding a target

A target lives in `tests/fuzz/targets/` and is listed in `tests/fuzz/targets/index.ts`. It is an
object with a `name`, a `description`, `generate(rand)`, which builds an input from seeds and a
dictionary through `mutate()` in `tests/fuzz/harness.ts`, and `run(input, context)`, which calls the
code and throws an `InvariantError` (`check(condition, message)`) when a property breaks. Optional
`setup` and `teardown` build what every input shares, `budgetMs` sets the hang budget, and
`scaling: false` skips the growth check for targets that wait on timers. Use only the seeded `rand`
it is given, never `Math.random()`, or the input cannot be replayed.

## Related

- [Threat model](../concepts/threat-model.md) — what the properties defend
- [Performance](../operations/performance.md) — `npm run bench:guard`, the request path's budgets
