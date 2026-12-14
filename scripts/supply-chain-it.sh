#!/usr/bin/env bash
# The supply-chain steps of the release workflows, run on a laptop against a throwaway registry:
# the same sequence as the `supply-chain` job in .github/workflows/integration.yml, so a broken
# step shows up here before a release depends on it.
#
#   scripts/supply-chain-it.sh
#
# 1. a registry container on 127.0.0.1 (nothing leaves the machine)
# 2. `docker buildx build --push` with BuildKit's SBOM and mode=max provenance, from the commit
#    time with rewrite-timestamp=true (as publish.yml builds the release image)
# 3. the pushed index carries the SPDX SBOM and the SLSA provenance, read back with imagetools
# 4. a CycloneDX SBOM of the pushed image with syft (what anchore/sbom-action runs)
# 5. cosign sign and attest with a throwaway key and no transparency log, then cosign verify and
#    verify-attestation, and a tampered predicate type that must NOT verify
#
# Environment:
#   HP_IT_PLATFORMS=linux/amd64,linux/arm64   build these (default: this machine's; a second
#                                             architecture needs QEMU binfmt registered)
#   HP_IT_KEEP=1                              leave the registry running and keep the work dir
#
# cosign and syft are taken from PATH when there; otherwise the pinned versions below are
# downloaded into .integration/bin and checked against the SHA-256 sums published with each
# release (Linux amd64 only; elsewhere, put both on PATH). The registry image comes from ECR
# Public's mirror of the official image, pinned by digest, to stay clear of Docker Hub's
# anonymous pull limit.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
bin="$root/.integration/bin"
mkdir -p "$bin"
export PATH="$bin:$PATH"

COSIGN_VERSION=v3.1.6
COSIGN_SHA256=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
SYFT_VERSION=1.57.2
SYFT_SHA256=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
REGISTRY_IMAGE=public.ecr.aws/docker/library/registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373

registry_name=hackerpot-supply-chain-registry
port=15000
image="localhost:$port/hackerpot"
work="$(mktemp -d "$root/.integration/supply-chain.XXXXXX")"
platforms="${HP_IT_PLATFORMS:-linux/$(docker version -f '{{.Server.Arch}}')}"
export SYFT_REGISTRY_INSECURE_USE_HTTP=true
export COSIGN_PASSWORD=""
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

say() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok  %s\n' "$*"; }
fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  exit 1
}
cleanup() {
  if [ "${HP_IT_KEEP:-}" = 1 ]; then
    echo "kept $work and the registry container $registry_name"
  else
    docker rm -f "$registry_name" >/dev/null 2>&1 || true
    rm -rf "$work"
  fi
}
trap cleanup EXIT

verify() { # file sha256
  echo "$2  $1" | sha256sum -c --quiet - || fail "checksum mismatch for $1"
}

fetch_tools() {
  if ! command -v cosign >/dev/null; then
    [ "$(uname -sm)" = "Linux x86_64" ] || fail "put cosign on PATH (pinned downloads are Linux amd64 only)"
    curl -fsSL -o "$work/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-amd64"
    verify "$work/cosign" "$COSIGN_SHA256"
    install -m 0755 "$work/cosign" "$bin/cosign"
  fi
  if ! command -v syft >/dev/null; then
    [ "$(uname -sm)" = "Linux x86_64" ] || fail "put syft on PATH (pinned downloads are Linux amd64 only)"
    curl -fsSL -o "$work/syft.tar.gz" "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz"
    verify "$work/syft.tar.gz" "$SYFT_SHA256"
    tar -xzf "$work/syft.tar.gz" -C "$work" syft
    install -m 0755 "$work/syft" "$bin/syft"
  fi
  pass "cosign $(cosign version 2>/dev/null | awk '/GitVersion/ {print $2}'), syft $(syft version 2>/dev/null | awk '/^Version/ {print $2}')"
}

say "tools"
fetch_tools

say "a throwaway registry on 127.0.0.1:$port"
docker rm -f "$registry_name" >/dev/null 2>&1 || true
docker run -d --name "$registry_name" --memory 256m -p "127.0.0.1:$port:5000" "$REGISTRY_IMAGE" >/dev/null
for _ in $(seq 1 30); do curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null || fail "the registry never answered"
pass "registry up"

say "build and push ($platforms) with SBOM and provenance"
tag="$image:rehearsal-$SOURCE_DATE_EPOCH"
docker buildx build --platform "$platforms" \
  --sbom=true --provenance=mode=max \
  --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
  --output "type=image,name=$tag,push=true,unpack=false,rewrite-timestamp=true" \
  --metadata-file "$work/metadata.json" \
  . >"$work/build.log" 2>&1 || {
  tail -30 "$work/build.log" >&2
  fail "build and push failed"
}
digest="$(node -p 'require(process.argv[1])["containerimage.digest"]' "$work/metadata.json")"
ref="$image@$digest"
pass "pushed $ref"

say "the index carries BuildKit's SBOM and provenance"
docker buildx imagetools inspect "$ref" --format '{{ json .SBOM }}' >"$work/buildkit-sbom.json"
docker buildx imagetools inspect "$ref" --format '{{ json .Provenance }}' >"$work/provenance.json"
grep -q SPDX "$work/buildkit-sbom.json" || fail "no SPDX SBOM on the index"
pass "SPDX SBOM: $(node -e 'const s=JSON.parse(require("fs").readFileSync(process.argv[1]));const o=s.SPDX??Object.values(s)[0]?.SPDX;console.log((o?.packages?.length??"?")+" packages")' "$work/buildkit-sbom.json")"
node -e '
  const p = JSON.parse(require("fs").readFileSync(process.argv[1]));
  const s = p.SLSA ?? Object.values(p)[0]?.SLSA;
  if (!s) { console.error("no SLSA provenance"); process.exit(1); }
  const v1 = s.buildDefinition !== undefined;
  const type = v1 ? s.buildDefinition.buildType : s.buildType;
  const args = v1 ? s.buildDefinition.externalParameters?.request?.args : s.invocation?.parameters?.args;
  // mode=max records every step and its layers (buildkit_metadata.layers in v1, the
  // mobyproject.org metadata key in v0.2); mode=min leaves them out.
  const mode = v1 ? s.runDetails?.metadata?.buildkit_metadata : s.metadata?.["https://mobyproject.org/buildkit@v1#metadata"];
  const steps = v1 ? s.buildDefinition.internalParameters?.buildConfig?.llbDefinition?.length : undefined;
  console.log(`   ok  SLSA provenance ${v1 ? "v1" : "v0.2"}: buildType ${type}`);
  console.log(`   ok  build args recorded: ${Object.keys(args ?? {}).filter((k) => k.startsWith("build-arg:")).join(", ") || "none"}`);
  if (!mode || !mode.layers) { console.error("provenance is not mode=max (no per-step layers)"); process.exit(1); }
  console.log(`   ok  mode=max: ${Object.keys(mode.layers).length} step layer records${steps ? `, ${steps} build steps` : ""}`);
' "$work/provenance.json"

say "CycloneDX SBOM of the pushed image (syft)"
syft scan "registry:$ref" -o "cyclonedx-json=$work/image.cdx.json" -q
node -e '
  const s = require(process.argv[1]);
  if (s.bomFormat !== "CycloneDX" || !Array.isArray(s.components) || s.components.length === 0) process.exit(1);
  const names = new Set(s.components.map((c) => c.name));
  for (const n of ["ioredis", "ws", "ssh2", "smol-toml"]) if (!names.has(n)) { console.error("SBOM misses " + n); process.exit(1); }
  console.log(`   ok  ${s.components.length} components, the four runtime dependencies among them`);
' "$work/image.cdx.json"

say "cosign: sign and attest with a throwaway key, no transparency log"
(cd "$work" && cosign generate-key-pair >/dev/null 2>&1) || fail "cosign generate-key-pair failed"
cosign_flags=(--allow-insecure-registry --allow-http-registry)
# cosign 3 reads where to sign and log from a signing config (Sigstore's public one by default);
# --use-signing-config=false is what makes --tlog-upload=false mean "no Rekor" again. cosign 2,
# which integration.yml's cosign-installer@v3 still installs, has neither change.
sign_flags=(--tlog-upload=false)
case "$(cosign version 2>/dev/null | awk '/GitVersion/ {print $2}')" in v2.*) ;; *) sign_flags=(--use-signing-config=false --tlog-upload=false) ;; esac
cosign sign --yes --key "$work/cosign.key" "${sign_flags[@]}" "${cosign_flags[@]}" "$ref" >"$work/sign.log" 2>&1 || {
  cat "$work/sign.log" >&2
  fail "cosign sign failed"
}
pass "signed"
cosign attest --yes --key "$work/cosign.key" "${sign_flags[@]}" "${cosign_flags[@]}" \
  --type cyclonedx --predicate "$work/image.cdx.json" "$ref" >"$work/attest.log" 2>&1 || {
  cat "$work/attest.log" >&2
  fail "cosign attest failed"
}
pass "CycloneDX attestation attached"
cosign verify --key "$work/cosign.pub" --insecure-ignore-tlog=true "${cosign_flags[@]}" "$ref" >"$work/verify.json" 2>"$work/verify.log" || {
  cat "$work/verify.log" >&2
  fail "cosign verify failed"
}
pass "cosign verify: $(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8").split("\n").find((l) => l.startsWith("[")))[0].critical.image["docker-manifest-digest"]' "$work/verify.json")"
cosign verify-attestation --key "$work/cosign.pub" --insecure-ignore-tlog=true "${cosign_flags[@]}" \
  --type cyclonedx "$ref" >"$work/verify-att.json" 2>"$work/verify-att.log" || {
  cat "$work/verify-att.log" >&2
  fail "cosign verify-attestation failed"
}
pass "cosign verify-attestation: $(node -e '
  const line = require("fs").readFileSync(process.argv[1], "utf8").split("\n").find(Boolean);
  const env = JSON.parse(line);
  const stmt = JSON.parse(Buffer.from(env.payload ?? env.dsseEnvelope?.payload, "base64").toString());
  const comps = stmt.predicate?.components ?? stmt.predicate?.Data?.components ?? [];
  console.log(stmt.predicateType + ", " + comps.length + " components, subject " + stmt.subject[0].digest.sha256.slice(0, 12));
' "$work/verify-att.json")"

say "negative checks"
(cd "$work" && mkdir other && cd other && cosign generate-key-pair >/dev/null 2>&1)
if cosign verify --key "$work/other/cosign.pub" --insecure-ignore-tlog=true "${cosign_flags[@]}" "$ref" >/dev/null 2>&1; then
  fail "the signature verified against a different key"
fi
pass "a different key does not verify"
if cosign verify-attestation --key "$work/cosign.pub" --insecure-ignore-tlog=true "${cosign_flags[@]}" --type spdxjson "$ref" >/dev/null 2>&1; then
  fail "an attestation type that was never attached verified"
fi
pass "an attestation type that was never attached does not verify"

say "supply-chain rehearsal passed for $ref"
