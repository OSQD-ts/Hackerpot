#!/usr/bin/env bash
# Runs the release's signing and provenance steps on a fork, without releasing anything, and
# checks what they produced. docs/testing/provenance-dry-run.md explains each step and what to
# look for when one fails.
#
#   scripts/provenance-dry-run.sh owner/fork          dispatch both workflows on the fork's default branch
#   scripts/provenance-dry-run.sh owner/fork branch   ... on another branch of the fork
#
# 1. Provenance dry run (.github/workflows/provenance-dry-run.yml): builds and pushes a throwaway
#    image to ghcr.io/<owner>/hackerpot-dry-run, signs it keylessly with cosign, attests its
#    CycloneDX SBOM, generates SLSA Build Level 3 provenance with the same slsa-github-generator
#    tag publish.yml uses, and verifies all three inside the run.
# 2. Publish, dry run (publish.yml with dry-run=true, its default): the full verify job, the version
#    worked out from the commits, the tarball packed and checked, and `npm publish --provenance
#    --dry-run`. Nothing reaches npm, nothing is tagged or committed back.
# 3. Here, when cosign and slsa-verifier are on PATH: the same verification against the pushed
#    image, from outside GitHub, the way a user checks a release.
#
# Refuses to run against the upstream repository: the dry-run image belongs in a fork's GHCR.
# Needs gh (authenticated, with workflow scope on the fork). The fork must have Actions enabled and
# "Read and write permissions" for GITHUB_TOKEN (Settings > Actions > General), so the job can push
# to the fork's GHCR. Keyless signing records the throwaway digest and the fork's workflow identity
# in the public Rekor transparency log.
set -euo pipefail

UPSTREAM=OSQD-ts/Hackerpot
repo="${1:-}"
ref="${2:-}"
[ -n "$repo" ] || { echo "usage: scripts/provenance-dry-run.sh owner/fork [branch]" >&2; exit 2; }
if [ "$(tr '[:upper:]' '[:lower:]' <<<"$repo")" = "$(tr '[:upper:]' '[:lower:]' <<<"$UPSTREAM")" ]; then
  echo "refusing: $repo is the upstream repository; run this against a fork" >&2
  exit 2
fi
command -v gh >/dev/null || { echo "gh is not on PATH (https://cli.github.com)" >&2; exit 2; }
gh auth status >/dev/null 2>&1 || { echo "gh is not signed in (gh auth login)" >&2; exit 2; }
[ -n "$ref" ] || ref="$(gh repo view "$repo" --json defaultBranchRef -q .defaultBranchRef.name)"

say() { printf '\n== %s\n' "$*"; }

# Dispatches a workflow and prints the id of the run it started.
dispatch() { # workflow [-f input=value ...]
  local workflow="$1"
  shift
  local before
  before="$(gh run list -R "$repo" --workflow "$workflow" --limit 1 --json databaseId -q '.[0].databaseId // 0')"
  gh workflow run "$workflow" -R "$repo" --ref "$ref" "$@" >/dev/null
  for _ in $(seq 1 30); do
    local id
    id="$(gh run list -R "$repo" --workflow "$workflow" --limit 1 --json databaseId -q '.[0].databaseId // 0')"
    if [ "$id" != "$before" ] && [ "$id" != 0 ]; then echo "$id"; return; fi
    sleep 2
  done
  echo "no run of $workflow appeared on $repo" >&2
  exit 1
}

say "dispatch provenance-dry-run.yml and publish.yml (dry-run) on $repo@$ref"
provenance_run="$(dispatch provenance-dry-run.yml -f platforms=linux/amd64)"
publish_run="$(dispatch publish.yml -f dry-run=true)"
echo "   provenance dry run: https://github.com/$repo/actions/runs/$provenance_run"
echo "   publish dry run:    https://github.com/$repo/actions/runs/$publish_run"

status=0
say "wait for the provenance dry run"
gh run watch "$provenance_run" -R "$repo" --exit-status >/dev/null || { echo "FAIL: the provenance dry run failed: gh run view $provenance_run -R $repo --log-failed" >&2; status=1; }
say "wait for the publish dry run"
gh run watch "$publish_run" -R "$repo" --exit-status >/dev/null || { echo "FAIL: the publish dry run failed: gh run view $publish_run -R $repo --log-failed" >&2; status=1; }

if gh run view "$publish_run" -R "$repo" --log 2>/dev/null | grep -q 'npm publish --provenance --access public --dry-run'; then
  echo "   ok  publish.yml reached its npm dry run"
  # A dry run that published would be the one thing this must never do.
  if gh run view "$publish_run" -R "$repo" --log 2>/dev/null | grep -Eq 'Publishing [0-9].* under the dist-tag'; then echo "FAIL: the publish run took the real publish step" >&2; status=1; fi
else
  echo "   note: publish.yml did not reach the npm step (no release-worthy commits since the last tag, or an earlier step failed)"
fi

owner="$(cut -d/ -f1 <<<"$repo" | tr '[:upper:]' '[:lower:]')"
image="ghcr.io/$owner/hackerpot-dry-run"
tag="dry-run-$provenance_run"
if [ "$status" = 0 ] && command -v cosign >/dev/null && command -v slsa-verifier >/dev/null; then
  say "verify $image:$tag from here"
  digest="$(docker buildx imagetools inspect "$image:$tag" --format '{{json .Manifest}}' 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).digest))')" || digest=""
  if [ -z "$digest" ]; then
    echo "   note: could not read the digest of $image:$tag (a private package needs docker login ghcr.io)"
  else
    ref_image="$image@$digest"
    identity="https://github.com/$repo/.github/workflows/provenance-dry-run.yml@refs/heads/$ref"
    cosign verify "$ref_image" --certificate-identity "$identity" --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && echo "   ok  cosign verify ($identity)" || status=1
    cosign verify-attestation "$ref_image" --type cyclonedx --certificate-identity "$identity" --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && echo "   ok  cosign verify-attestation --type cyclonedx" || status=1
    slsa-verifier verify-image "$ref_image" --source-uri "github.com/$repo" >/dev/null && echo "   ok  slsa-verifier verify-image --source-uri github.com/$repo" || status=1
  fi
else
  echo "   (cosign and slsa-verifier not both on PATH: the run's own verify job is the check)"
fi

say "$([ "$status" = 0 ] && echo "dry run passed" || echo "dry run FAILED")"
echo "   the throwaway image stays in https://github.com/$owner?tab=packages until you delete it"
exit "$status"
