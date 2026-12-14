#!/usr/bin/env bash
# Builds the npm package and the container image twice each, from scratch, and fails unless both
# builds give the same bytes: the check behind "reproducible" in docs/operations/supply-chain.md.
#
#   scripts/repro-check.sh              package and image
#   scripts/repro-check.sh package      the npm tarball only
#   scripts/repro-check.sh image        the image only
#
# The package: the working tree (tracked and untracked files, minus what .gitignore drops) is
# copied into two separate directories under different paths, built with `npm run build` and
# packed with `npm pack`, and the two tarballs' SHA-256 compared. Different paths on purpose, so
# an absolute path leaking into the output fails the check. node_modules is hard-linked into each
# copy rather than reinstalled (what is checked is the build; the lockfile pins the installed
# tree), and never symlinked: the bundler resolves a symlink to its real path, which would put the
# original checkout's location into the browser bundle's module ids.
#
# The image: `docker buildx build --no-cache` twice, exported as OCI layouts with
# rewrite-timestamp=true, and the platform manifest digests compared. BuildKit's provenance and
# SBOM attestations are left out of both builds: provenance records the build's own start time
# and invocation id, so it differs by design and is not part of the image.
#
# SOURCE_DATE_EPOCH is the HEAD commit time unless set. HP_REPRO_PLATFORMS picks the image
# platforms (default: this machine's); linux/amd64,linux/arm64 needs QEMU binfmt for the other.
# HP_REPRO_KEEP=1 keeps the work directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
what="${1:-all}"
# Under .integration/ (gitignored), on the same filesystem as node_modules, so it can be hard-linked.
mkdir -p "$root/.integration"
work="$(mktemp -d "$root/.integration/repro.XXXXXX")"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
status=0

say() { printf '\n== %s\n' "$*"; }
cleanup() { if [ "${HP_REPRO_KEEP:-}" = 1 ]; then echo "kept $work"; else rm -rf "$work"; fi; }
trap cleanup EXIT

echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH ($(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ))"

package_build() { # dir
  local dir="$1"
  mkdir -p "$dir"
  git ls-files -z --cached --others --exclude-standard | grep -zv '^node_modules$' | while IFS= read -r -d '' f; do
    [ -e "$f" ] || continue
    mkdir -p "$dir/$(dirname "$f")"
    cp -p "$f" "$dir/$f"
  done
  cp -al "$(realpath "$root/node_modules")" "$dir/node_modules" 2>/dev/null || cp -a "$(realpath "$root/node_modules")" "$dir/node_modules"
  (cd "$dir" && npm run build >build.log 2>&1 && npm pack --silent --ignore-scripts >pack.log 2>&1) || {
    tail -30 "$dir/build.log" "$dir/pack.log" >&2
    return 1
  }
  ls "$dir"/osqd-hackerpot-*.tgz
}

check_package() {
  say "npm package: two builds in two directories"
  local a b sa sb
  a="$(package_build "$work/package-a/src-tree")"
  b="$(package_build "$work/package-b/another/src-tree")"
  sa="$(sha256sum "$a" | cut -d' ' -f1)"
  sb="$(sha256sum "$b" | cut -d' ' -f1)"
  echo "   build 1: $sa  $(basename "$a")"
  echo "   build 2: $sb  $(basename "$b")"
  if [ "$sa" = "$sb" ]; then
    echo "   reproducible: the tarballs are identical ($(stat -c%s "$a") bytes)"
  else
    echo "   NOT reproducible; files that differ:" >&2
    mkdir -p "$work/xa" "$work/xb"
    tar -xzf "$a" -C "$work/xa"
    tar -xzf "$b" -C "$work/xb"
    diff -rq "$work/xa" "$work/xb" >&2 || true
    status=1
  fi
}

image_build() { # n
  local out="$work/image-$1"
  mkdir -p "$out"
  docker buildx build --no-cache --pull=false \
    --platform "$platforms" \
    --provenance=false --sbom=false \
    --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    --output "type=oci,dest=$out/image.tar,rewrite-timestamp=true" \
    . >"$out/build.log" 2>&1 || {
    tail -30 "$out/build.log" >&2
    return 1
  }
  mkdir -p "$out/layout"
  tar -xf "$out/image.tar" -C "$out/layout"
  # index.json → (index →) one manifest per platform: "<os>/<arch> <digest>"
  node -e '
    const fs = require("fs"), path = require("path");
    const dir = process.argv[1];
    const blob = (d) => JSON.parse(fs.readFileSync(path.join(dir, "blobs", ...d.split(":"))));
    const out = [];
    const walk = (desc) => {
      const m = blob(desc.digest);
      if (m.manifests) for (const d of m.manifests) walk(d);
      else out.push(`${desc.platform ? desc.platform.os + "/" + desc.platform.architecture : "image"} ${desc.digest}`);
    };
    for (const d of JSON.parse(fs.readFileSync(path.join(dir, "index.json"))).manifests) walk(d);
    console.log(out.sort().join("\n"));
  ' "$out/layout"
}

check_image() {
  platforms="${HP_REPRO_PLATFORMS:-linux/$(docker version -f '{{.Server.Arch}}')}"
  say "container image: two --no-cache builds ($platforms, rewrite-timestamp=true)"
  local a b
  a="$(image_build 1)"
  b="$(image_build 2)"
  echo "   build 1:"; printf '     %s\n' "${a//$'\n'/$'\n'     }"
  echo "   build 2:"; printf '     %s\n' "${b//$'\n'/$'\n'     }"
  if [ "$a" = "$b" ]; then
    echo "   reproducible: identical manifest digests"
  else
    echo "   NOT reproducible" >&2
    status=1
  fi
}

case "$what" in
  all) check_package; check_image ;;
  package) check_package ;;
  image) check_image ;;
  *) echo "usage: scripts/repro-check.sh [package|image]" >&2; exit 2 ;;
esac

exit "$status"
