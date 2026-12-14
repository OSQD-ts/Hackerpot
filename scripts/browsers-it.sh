#!/usr/bin/env bash
# The browser suite (tests/browser) in all three engines, inside Microsoft's Playwright image for
# the Playwright version in package-lock.json, so the browsers are exactly the revisions that
# Playwright release was built against and nothing is installed on the host.
#
#   scripts/browsers-it.sh                   chromium, firefox and webkit
#   scripts/browsers-it.sh webkit            one engine
#
# The image is pinned by digest (MCR, not Docker Hub). Change PLAYWRIGHT_IMAGE together with the
# playwright devDependency. The checkout is copied into .integration/browsers-tree (node_modules
# hard-linked) and mounted there; the container writes nothing into the working tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
PLAYWRIGHT_IMAGE=mcr.microsoft.com/playwright:v1.63.0-noble@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27
tree="$root/.integration/browsers-tree"
if [ $# -gt 0 ]; then engines=("$@"); else engines=(chromium firefox webkit); fi

installed="$(node -p 'require("./node_modules/playwright/package.json").version')"
case "$PLAYWRIGHT_IMAGE" in *":v$installed-"*) ;; *)
  echo "node_modules has playwright $installed but PLAYWRIGHT_IMAGE is for another version" >&2
  exit 1
  ;;
esac

rm -rf "$tree"
mkdir -p "$tree"
git ls-files -z --cached --others --exclude-standard | grep -zv '^node_modules$' | while IFS= read -r -d '' f; do
  [ -e "$f" ] || continue
  mkdir -p "$tree/$(dirname "$f")"
  cp -p "$f" "$tree/$f"
done
cp -al "$(realpath node_modules)" "$tree/node_modules" 2>/dev/null || cp -a "$(realpath node_modules)" "$tree/node_modules"

status=0
for engine in "${engines[@]}"; do
  printf '\n== %s\n' "$engine"
  docker run --rm --memory 3g --shm-size 1g --pids-limit 2048 --init \
    --user "$(id -u):$(id -g)" -e HOME=/tmp -e BROWSER_ENGINE="$engine" \
    -v "$tree:/work" -w /work "$PLAYWRIGHT_IMAGE" \
    sh -c 'node scripts/build-client.mjs >/dev/null && node node_modules/vitest/vitest.mjs run --config vitest.browser.config.ts' || status=1
done
rm -rf "$tree"
exit "$status"
