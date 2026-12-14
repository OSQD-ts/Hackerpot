#!/usr/bin/env bash
# Upgrade from the previous release to this checkout, and roll back, over one data directory:
# the same steps as the `upgrade` job in .github/workflows/integration.yml.
#
#   scripts/upgrade-it.sh             the newest tag that is an ancestor of HEAD
#   scripts/upgrade-it.sh v0.4.0      a named tag (or any commit)
#
# 1. the previous release, unpacked from git (git archive, no network) into
#    .integration/upgrade/<tag>
# 2. its own dependencies, `npm ci` from its own lockfile, so it runs what it shipped with
#    (HP_IT_UPGRADE_DEPS=link reuses this checkout's node_modules instead: offline, but the
#    previous release then runs on this checkout's dependency versions)
# 3. its dashboard bundle generated (scripts/build-client.mjs), so it runs from source with tsx
# 4. tests/integration/upgrade.test.ts with HP_IT_UPGRADE_FROM pointing at it: the previous
#    release writes, this checkout starts on the same data under the same config, writes more,
#    and the previous release starts on it again
#
# Environment:
#   HP_IT_REDIS_URL=redis://127.0.0.1:6379   also put the hit store's shared half in this Redis
#                                            (scripts/integration-up.sh starts one)
#   HP_IT_UPGRADE_DEPS=link                  see step 2
#   HP_IT_KEEP=1                             keep the unpacked tree for the next run
#
# The fast variant, this checkout on both sides, runs in `npm test` (tests/upgrade.test.ts).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

say() { printf '\n== %s\n' "$*"; }
fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  exit 1
}

previous="${1:-$(git describe --tags --abbrev=0 HEAD 2>/dev/null || true)}"
[ -n "$previous" ] || fail "no tag before HEAD; name the previous release: scripts/upgrade-it.sh <tag>"
git rev-parse --verify --quiet "$previous^{commit}" >/dev/null || fail "$previous is not a tag or commit here (git fetch --tags?)"
tree="$root/.integration/upgrade/$previous"

cleanup() {
  if [ "${HP_IT_KEEP:-}" != 1 ]; then rm -rf "$tree"; fi
}
trap cleanup EXIT

say "unpack $previous ($(git rev-parse --short "$previous^{commit}")) into $tree"
rm -rf "$tree"
mkdir -p "$tree"
git archive "$previous" | tar -x -C "$tree"

say "dependencies"
if [ "${HP_IT_UPGRADE_DEPS:-}" = link ]; then
  ln -s "$root/node_modules" "$tree/node_modules"
  echo "linked this checkout's node_modules"
else
  (cd "$tree" && npm ci --ignore-scripts --no-audit --no-fund)
fi

say "the previous release's dashboard bundle"
(cd "$tree" && node scripts/build-client.mjs)

say "upgrade from $previous to $(git describe --tags --always --dirty), and roll back"
HP_IT_UPGRADE_FROM="$tree" npx vitest run --config vitest.integration.config.ts tests/integration/upgrade.test.ts
