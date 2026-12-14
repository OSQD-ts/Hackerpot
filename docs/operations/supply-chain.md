# Supply chain

What each release is built from, what is attached to it, and the commands that check it before you run it.

← [Documentation](../index.md) · [Operations](index.md)

---

## What a release carries

| Artifact | Built by | Carries |
| --- | --- | --- |
| `@osqd/hackerpot` on npm | `publish.yml`, from the release commit | npm provenance (`npm publish --provenance`): a Sigstore-signed statement naming the workflow, the repository and the commit; registry signatures |
| `hackerpot-<version>.cdx.json` on the GitHub release | `publish.yml` | CycloneDX SBOM of the package's production dependencies, from the lockfile |
| `ghcr.io/osqd-ts/hackerpot:<version>` (linux/amd64, linux/arm64) | `publish.yml`, from the release tag | a cosign signature (keyless, by the workflow's identity); a CycloneDX SBOM attestation; BuildKit's SPDX SBOM and SLSA provenance (`mode=max`) on the image index; **SLSA Build Level 3 provenance** from the slsa-github-generator |
| `ghcr.io/osqd-ts/hackerpot:edge` | `docker.yml`, from `main` | the same, without the generator's provenance |

Every signature and attestation is made by digest, never by tag, and recorded in the public Rekor
transparency log.

## SLSA provenance: which one, and why

There are two provenance documents on a release image, and they answer different questions.

- **BuildKit's** (`provenance: mode=max`), attached to the image index. It records every build step,
  the base images by digest, the build arguments (including `SOURCE_DATE_EPOCH`) and the source. It is
  written by the job that ran the build, so it is SLSA Build Level 2: a compromised build step could
  have written it.
- **The slsa-github-generator's** (`generator_container_slsa3.yml`), pushed beside the image as a
  cosign attestation. It is generated and signed in jobs of a reusable workflow that the build job
  cannot influence, from facts GitHub asserts (the workflow, the commit, the trigger), and names the
  image digest. That separation is what makes it Build Level 3, and it is the one to verify.

The generator is referenced as `@v2.1.0` (commit `f7dd8c54c2067bafc12ca7a55595d5ee9b75204a`), by tag
and not by commit hash: the generator refuses to run from any other ref, and `slsa-verifier` decides
whether it trusts the builder by that tag. Everything else in the image build is pinned by digest.

## Verifying an image

Resolve the tag to a digest once, verify that digest, and deploy that digest
(`image.digest` in the [Helm chart](../integration/kubernetes.md)):

```bash
IMAGE=ghcr.io/osqd-ts/hackerpot
VERSION=0.4.1
DIGEST=$(docker buildx imagetools inspect "$IMAGE:$VERSION" --format '{{json .Manifest}}' | jq -r .digest)
REF="$IMAGE@$DIGEST"
```

**SLSA Level 3 provenance**, with [slsa-verifier](https://github.com/slsa-framework/slsa-verifier)
(v2.7 or later):

```bash
slsa-verifier verify-image "$REF" \
  --source-uri github.com/OSQD-ts/Hackerpot \
  --source-tag "v$VERSION"
```

It checks the provenance's signature against the generator's identity in Fulcio and Rekor, that it
names this digest, and that it was built from this repository at this tag. `--print-provenance`
prints the statement.

The same statement with cosign alone:

```bash
cosign verify-attestation "$REF" --type slsaprovenance \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/slsa-framework/slsa-github-generator/\.github/workflows/generator_container_slsa3\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  | jq -r '.payload | @base64d | fromjson | .predicate.invocation.configSource | "\(.uri) \(.digest.sha1) \(.entryPoint)"'
# git+https://github.com/OSQD-ts/Hackerpot@refs/tags/v0.4.1 <commit> .github/workflows/publish.yml
```

**The signature and the SBOM attestation**, made by the release workflow itself:

```bash
cosign verify "$REF" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/OSQD-ts/Hackerpot/\.github/workflows/publish\.yml@refs/'

cosign verify-attestation "$REF" --type cyclonedx \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/OSQD-ts/Hackerpot/\.github/workflows/publish\.yml@refs/' \
  | jq -r '.payload | @base64d | fromjson | .predicate.components | length'
```

For `edge`, the identity is `docker.yml` instead of `publish.yml`, and there is no generator provenance.

**BuildKit's SBOM and provenance**, unsigned by themselves but covered by the index digest you
verified above:

```bash
docker buildx imagetools inspect "$REF" --format '{{ json .Provenance }}' | jq '.[].SLSA.buildDefinition.externalParameters.request.args'
docker buildx imagetools inspect "$REF" --format '{{ json .SBOM }}' | jq '.[].SPDX.packages | length'
```

## Verifying the npm package

```bash
npm install @osqd/hackerpot
npm audit signatures   # registry signatures, and the provenance attestation for @osqd/hackerpot
```

The provenance names `publish.yml` in `OSQD-ts/Hackerpot` and the commit; the package page on
npmjs.com links to that workflow run. To compare the tarball with the source, see the next section.

## Reproducible builds

The same commit builds the same bytes, wherever it is built.

- **The time.** `SOURCE_DATE_EPOCH` is the commit time (`git log -1 --format=%ct`), set for `npm run
  build` and passed to the image build as a build argument. Nothing in the build reads the clock
  otherwise: tsup and esbuild write no timestamps, and `npm pack` sets every file's time to a fixed
  date and sorts the entries.
- **The image.** BuildKit clamps the image config's timestamps to `SOURCE_DATE_EPOCH`, and the
  exporter's `rewrite-timestamp=true` clamps the time of every file in every layer, so a rebuild gives
  the same per-platform manifest digest. Base images are pinned by digest, the build context is an
  allowlist (`.dockerignore`), and `npm ci` installs exactly the lockfile.
- **What does not repeat.** The image index digest differs between builds, because the index also
  lists the attestation manifests, and BuildKit's provenance records the build's own start time and
  invocation id by design. Compare per-platform manifest digests, which `scripts/repro-check.sh` does.

Check it yourself from a checkout of the release tag:

```bash
scripts/repro-check.sh            # package and image, each built twice from scratch, compared
scripts/repro-check.sh package    # the npm tarball only
scripts/repro-check.sh image      # the image only (HP_REPRO_PLATFORMS=linux/amd64,linux/arm64 for both)
```

The package is built in two copies of the tree at different paths, so an absolute path leaking into
the output fails the check. To compare with what is on npm, build the release tag with its commit time
and compare `npm pack`'s SHA-256 with the registry's `dist.shasum`/`dist.integrity` for that version.
The first run of the check found exactly such a leak, from a symlinked `node_modules` resolving into
the browser bundle's module ids; it is why the script hard-links `node_modules` instead.

## Base images

| Stage | Image | Why this one |
| --- | --- | --- |
| build, production dependencies | `public.ecr.aws/docker/library/node:22-trixie-slim` | The official Node image, from ECR Public's mirror (no Docker Hub pull limit); Debian 13, the release the runtime is built from |
| runtime | `gcr.io/distroless/nodejs22-debian13:nonroot` | Node 22, glibc, CA certificates and tzdata; no shell, no package manager; uid 65532 |

Both are `ARG`s at the top of the `Dockerfile`, as `tag@sha256:digest`. To move one, read the new
index digest and review what changed before committing it:

```bash
docker buildx imagetools inspect gcr.io/distroless/nodejs22-debian13:nonroot --format '{{json .Manifest}}' | jq -r .digest
```

`scripts/image-it.sh` refuses a Dockerfile whose base image is not pinned by digest.

## Rehearsing the release steps locally

| Script | What it runs |
| --- | --- |
| `scripts/image-it.sh` | Builds the image and runs it hardened (read-only root, no capabilities, `no-new-privileges`, the shipped seccomp profile): the honeypot answers, `/ready`, the management API, `hackerpot healthcheck` and Docker's health status, the hit log on `/data`; uid 65532, no shell, no setuid files, writes refused outside `/data` and `/tmp`. Also a step of `docker.yml` |
| `scripts/supply-chain-it.sh` | The `supply-chain` job of `integration.yml` against a registry on `127.0.0.1`: build and push with BuildKit's SBOM and `mode=max` provenance, read both back, a CycloneDX SBOM with syft, cosign sign and attest with a throwaway key and no transparency log, verify both, and two checks that must fail (another key, an attestation type never attached). Works with cosign 2 and 3 |
| `scripts/repro-check.sh` | The reproducibility check above |

cosign 3 changed how signing without a transparency log is asked for: `--tlog-upload=false` alone is
refused, and needs `--use-signing-config=false` beside it. `integration.yml` installs cosign through
`sigstore/cosign-installer@v3`, which still defaults to cosign 2; moving to `@v4` (cosign 3) needs that
flag added to the job's `sign` and `attest` lines. `scripts/supply-chain-it.sh` handles both.

## What has not been exercised outside GitHub

These need the real GitHub OIDC identity, so no local run can reach them; they run for the first time
on a release:

- the slsa-github-generator job, and `slsa-verifier verify-image` against its output;
- keyless `cosign sign` and `cosign verify --certificate-identity…` (the dispatch-only `keyless`
  input of `integration.yml` exercises this against a throwaway registry);
- `npm publish --provenance` (the workflow's dry run packs it without publishing);
- the linux/arm64 half of the image, which needs QEMU (or an arm64 runner) to build.

## Related

- [Docker](../integration/docker.md) — the image, its health check, and the compose file's containment
- [Kubernetes](../integration/kubernetes.md#security-context) — the security context and the seccomp profile
- [Security policy](../../SECURITY.md) — reporting a vulnerability
- [Compliance evidence](compliance.md) — the evidence pack for auditors
