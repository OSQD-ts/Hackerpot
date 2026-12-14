# The provenance dry run

The release's signing and provenance steps, run on a fork without releasing anything.

← [Documentation](../index.md) · [Testing](index.md)

---

`publish.yml` signs the image keylessly with cosign, attests its CycloneDX SBOM, generates SLSA
Build Level 3 provenance and publishes to npm with `--provenance`, but only after a version has
reached npm. So those steps first run for real on the release that depends on them. The
`supply-chain` job in the Integration workflow covers the build, the SBOM and cosign with a throwaway
key; what it cannot cover is the keyless identity a user verifies, the SLSA generator, and
`slsa-verifier`. A fork can.

## What changes, and what does not

Nothing in `publish.yml` or `docker.yml` changes. They already have the dry run they can safely
have: `publish.yml`'s `dry-run` input (on by default for a manual run) runs the full verification,
works out the version, packs and checks the tarball, and runs `npm publish --provenance --dry-run`,
and publishes nothing. A `dry_run` input that skipped only the pushes inside the release jobs was
considered and not added: those jobs push to the real GHCR package and npm name, so a mistake in the
condition would publish. A separate workflow that can only push somewhere else is safer.

[`.github/workflows/provenance-dry-run.yml`](../../.github/workflows/provenance-dry-run.yml) is that
workflow. It runs only on `workflow_dispatch`, and refuses to run in the upstream repository. It:

1. builds the image as `publish.yml` does (SBOM, `provenance: mode=max`, the commit time) and pushes it
   to the fork owner's own `ghcr.io/<owner>/hackerpot-dry-run:dry-run-<run id>`;
2. signs it keylessly and attests the CycloneDX SBOM, the same two `cosign` commands `publish.yml`
   runs;
3. calls `slsa-framework/slsa-github-generator`'s container workflow at the same tag `publish.yml`
   pins, for that digest;
4. verifies all of it as a user would: `cosign verify` and `cosign verify-attestation --type cyclonedx`
   against the workflow's own identity, and `slsa-verifier verify-image --source-uri
   github.com/<fork>`, writing each result to the run's summary.

What it leaves behind: the throwaway image and its signatures in the fork's GHCR (delete the package
when done), and entries in the public Rekor transparency log naming the fork's workflow.

## Running it

On the fork: enable Actions, and under Settings → Actions → General give `GITHUB_TOKEN` read and
write permissions, so the job can push to the fork's GHCR. Then, from a checkout with `gh` signed in:

```bash
scripts/provenance-dry-run.sh <you>/<fork>            # the fork's default branch
scripts/provenance-dry-run.sh <you>/<fork> my-branch  # another branch
```

[`scripts/provenance-dry-run.sh`](../../scripts/provenance-dry-run.sh) refuses the upstream
repository, dispatches `provenance-dry-run.yml` (amd64 only, for speed) and `publish.yml` with
`dry-run=true` on the fork, waits for both, and checks that the publish run reached its npm dry run
and did not take the real publish step. With `cosign` and `slsa-verifier` on `PATH` it then verifies
the pushed image again from outside GitHub. Or dispatch them from the Actions tab yourself: both
take their inputs there (`platforms` for the dry run, `dry-run` for publish).

## What to check in the output

| Where | Look for | If it is not there |
| --- | --- | --- |
| `image` job, *Build and push* | a digest in the step's outputs | the fork's `GITHUB_TOKEN` cannot write packages |
| `image` job, *Sign the image and attest its SBOM* | `tlog entry created with index:` twice | the job has no `id-token: write`, or Sigstore is down |
| `provenance` job | the generator's `final` job green, and an `.att` tag beside the image in GHCR | the generator refuses a ref that is not a branch or tag of this repository |
| `verify` job summary | `cosign verify: 1 signature(s)`, `verify-attestation ... ok`, `builder https://github.com/slsa-framework/slsa-github-generator/...`, `slsa-verifier verify-image: ok` | the identity regexp or the source URI does not match the fork; compare with the certificate in the `cosign verify` output |
| `publish` run, *Publish (dry run)* | `npm notice` lines listing the tarball and `+ @osqd/hackerpot@<version>` | no release-worthy commits since the last tag, so `release` is `no` and the step is skipped (expected on a quiet branch) |

npm's `--dry-run` does not contact the registry, so it shows that the flags and the tarball are right,
not that npm accepts the provenance statement. The only way to exercise that end to end is to publish:
on a fork, change `name` in `package.json` to a scope you own, add an `NPM_TOKEN` secret for it, and
run `publish.yml` with `dry-run` off. That is a real publish of a test package, so it is left to you.

## Related

- [Supply chain](../operations/supply-chain.md) — what a release carries, and how to verify it
- [Integration tests](integration.md#in-ci) — the `supply-chain` job against a registry inside the job
