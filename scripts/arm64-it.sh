#!/usr/bin/env bash
# The container image for linux/arm64, built and run on an amd64 machine under QEMU, with every
# check scripts/image-it.sh makes: the decoy answers and reaches /data, the SSH banner, /ready,
# the management API, `hackerpot healthcheck` and Docker's own health status, uid 65532, the
# read-only root, no shell, no setuid files, the capability and seccomp state.
#
#   scripts/arm64-it.sh
#
# Optional, and not part of npm test. Needs docker with buildx, and QEMU registered with binfmt_misc
# for aarch64 (`docker run --privileged --rm tonistiigi/binfmt --install arm64` registers it until
# the next reboot; on Debian or Ubuntu the qemu-user-static package does it for good). Without them
# it says what is missing and exits 0, like the other opt-in scripts. On an arm64 machine it runs
# natively. The Integration workflow's `arm64` job runs it.
#
# Environment (passed on to scripts/image-it.sh):
#   HP_IT_IMAGE=name:tag          check an arm64 image already built instead of building one
#   HP_IT_WAIT=180                seconds to wait for the service and the healthcheck (emulation is slow)
#   HP_IT_SECCOMP=path            seccomp profile; "unconfined" if the shipped profile refuses a
#                                 syscall QEMU itself makes (the profile is written for the service,
#                                 not for an emulator translating it)
#   HP_IT_KEEP=1                  leave the container running afterwards
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

command -v docker >/dev/null || { echo "skipped: docker is not on PATH"; exit 0; }
docker buildx version >/dev/null 2>&1 || { echo "skipped: docker buildx is not available"; exit 0; }
if [ "$(uname -m)" != aarch64 ] && [ "$(uname -m)" != arm64 ]; then
  # binfmt_misc registers the interpreter under a name of its own choosing; any aarch64 entry will do.
  if ! grep -lqs 'magic 7f454c460201010000000000000000000200b700' /proc/sys/fs/binfmt_misc/* 2>/dev/null; then
    echo "skipped: no QEMU aarch64 interpreter is registered with binfmt_misc"
    echo "         (docker run --privileged --rm tonistiigi/binfmt --install arm64, or install qemu-user-static)"
    exit 0
  fi
fi

image="${HP_IT_IMAGE:-hackerpot:arm64-it}"
if [ -z "${HP_IT_IMAGE:-}" ]; then
  printf '\n== build %s for linux/arm64\n' "$image"
  epoch="$(git log -1 --format=%ct 2>/dev/null || date +%s)"
  docker buildx build --platform linux/arm64 --load --build-arg SOURCE_DATE_EPOCH="$epoch" -t "$image" .
fi

arch="$(docker image inspect -f '{{.Architecture}}' "$image")"
[ "$arch" = arm64 ] || { echo "FAIL: $image is $arch, not arm64" >&2; exit 1; }
machine="$(docker run --rm --platform linux/arm64 "$image" node -e 'console.log(process.arch)')"
[ "$machine" = arm64 ] || { echo "FAIL: node inside $image reports $machine, not arm64" >&2; exit 1; }
printf '   ok  image architecture %s, node reports process.arch %s\n' "$arch" "$machine"

HP_IT_IMAGE="$image" HP_IT_PLATFORM=linux/arm64 HP_IT_WAIT="${HP_IT_WAIT:-180}" exec bash scripts/image-it.sh
