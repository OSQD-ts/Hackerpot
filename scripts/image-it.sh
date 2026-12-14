#!/usr/bin/env bash
# Builds the container image and checks the promises the Dockerfile and the deployment docs make
# about it, by running it the way a hardened deployment does: read-only root filesystem, every
# capability dropped, no-new-privileges, the shipped seccomp profile, a memory and pid cap.
#
#   scripts/image-it.sh                 build hackerpot:image-it, run every check, remove the container
#
# Checks: the honeypot answers a decoy and records it in the hit log on the /data volume; the SSH
# honeypot greets; the metrics listener's /ready says ready and the management API answers with
# a key; `hackerpot healthcheck` (exec form, as the HEALTHCHECK runs it) passes and Docker marks
# the container healthy; it runs as uid/gid 65532; the root filesystem refuses writes; there is
# no shell, no package manager and no setuid binary in the image; the base images in the
# Dockerfile are pinned by digest.
#
# Environment:
#   HP_IT_IMAGE=name:tag          check an image already built instead of building one
#   HP_IT_KEEP=1                  leave the container running afterwards
#   HP_IT_SECCOMP=path            seccomp profile (default deploy/security/seccomp-hackerpot.json; "unconfined" to compare)
#   HP_IT_PLATFORM=linux/arm64    build and run for another platform (needs buildx and QEMU binfmt; scripts/arm64-it.sh sets it)
#   HP_IT_WAIT=30                 seconds to wait for the service and the healthcheck (raise it under emulation)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

image="${HP_IT_IMAGE:-hackerpot:image-it}"
name=hackerpot-image-it
seccomp="${HP_IT_SECCOMP:-$root/deploy/security/seccomp-hackerpot.json}"
work="$(mktemp -d)"
http_port=14004
ssh_port=14022
metrics_port=14502
mgmt_port=14500
key="image-it-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
platform="${HP_IT_PLATFORM:-}"
wait_s="${HP_IT_WAIT:-30}"
platform_flag=()
if [ -n "$platform" ]; then platform_flag=(--platform "$platform"); fi

say() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok  %s\n' "$*"; }
fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  docker logs --tail 40 "$name" >&2 || true
  exit 1
}
cleanup() {
  if [ "${HP_IT_KEEP:-}" != 1 ]; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$name-data" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

say "base images are pinned by digest"
bases="$(grep -E '^ARG (BUILDER|RUNTIME)_IMAGE=' Dockerfile)"
[ "$(wc -l <<<"$bases")" -eq 2 ] || fail "expected BUILDER_IMAGE and RUNTIME_IMAGE in the Dockerfile"
if grep -vq '@sha256:[0-9a-f]\{64\}$' <<<"$bases"; then fail "a base image in the Dockerfile is not pinned by digest"; fi
pass "BUILDER_IMAGE and RUNTIME_IMAGE carry @sha256 digests"

if [ -z "${HP_IT_IMAGE:-}" ]; then
  say "build $image"
  epoch="$(git log -1 --format=%ct 2>/dev/null || date +%s)"
  docker buildx build --load ${platform_flag[@]+"${platform_flag[@]}"} --build-arg SOURCE_DATE_EPOCH="$epoch" -t "$image" . >"$work/build.log" 2>&1 || {
    tail -40 "$work/build.log" >&2
    fail "docker build failed"
  }
  pass "built"
fi

say "image metadata"
user="$(docker image inspect -f '{{.Config.User}}' "$image")"
[ "$user" = "65532:65532" ] || fail "image user is '$user', expected 65532:65532"
pass "USER $user (numeric, non-root)"
health="$(docker image inspect -f '{{json .Config.Healthcheck.Test}}' "$image")"
case "$health" in '["CMD","node","dist/standalone.js","healthcheck"'*) pass "HEALTHCHECK exec form: $health" ;; *) fail "unexpected HEALTHCHECK $health" ;; esac

# A config with the operator listeners and one protocol honeypot on, beside the file store on
# /data, so every write path the service has is exercised under the read-only root.
cat >"$work/hackerpot.toml" <<'TOML'
[store.file]
enabled = true
path = "/data/hits.jsonl"

[metrics]
enabled = true
host = "0.0.0.0"
port = 9502

[ssh]
enabled = true
host = "0.0.0.0"
port = 2222
TOML
chmod 0644 "$work/hackerpot.toml"
chmod 0755 "$work"

say "run with a read-only root, no capabilities, no-new-privileges and seccomp ($(basename "$seccomp"))"
docker rm -f "$name" >/dev/null 2>&1 || true
docker volume create "$name-data" >/dev/null
docker run -d --name "$name" ${platform_flag[@]+"${platform_flag[@]}"} \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges:true --security-opt "seccomp=$seccomp" \
  --memory 512m --pids-limit 256 \
  --health-interval 2s --health-start-period 2s \
  -v "$name-data:/data" -v "$work/hackerpot.toml:/etc/hackerpot/hackerpot.toml:ro" \
  -e HACKERPOT_CONFIG=/etc/hackerpot/hackerpot.toml \
  -e MANAGEMENT_API_KEYS="$key" -e MANAGEMENT_HOST=0.0.0.0 -e MANAGEMENT_PORT=9500 \
  -p "127.0.0.1:$http_port:4004" -p "127.0.0.1:$ssh_port:2222" \
  -p "127.0.0.1:$metrics_port:9502" -p "127.0.0.1:$mgmt_port:9500" \
  "$image" >/dev/null

say "the service answers"
served=no
for _ in $(seq 1 "$wait_s"); do
  body="$(curl -fsS "http://127.0.0.1:$http_port/.env" 2>/dev/null || true)"
  if grep -q APP_ENV <<<"$body"; then served=yes; break; fi
  sleep 1
done
[ "$served" = yes ] || fail "the .env decoy was never served"
pass "HTTP honeypot served the .env decoy"

banner="$( (exec 3<>"/dev/tcp/127.0.0.1/$ssh_port" && timeout 5 head -c 64 <&3) 2>/dev/null || true)"
case "$banner" in SSH-2.0-*) pass "SSH honeypot greets: $(printf '%s' "$banner" | tr -d '\r\n')" ;; *) fail "no SSH banner (got '$banner')" ;; esac

ready="$(curl -fsS "http://127.0.0.1:$metrics_port/ready" || true)"
[ -n "$ready" ] || fail "/ready on the metrics listener did not answer 200"
pass "/ready: $ready"
curl -fsS -o /dev/null -H "Authorization: Bearer $key" "http://127.0.0.1:$mgmt_port/incidents?limit=1" || fail "the management API refused its own key"
pass "management API answers with its key"

say "healthcheck"
docker exec "$name" node dist/standalone.js healthcheck --timeout 3000 >"$work/hc" 2>&1 || { cat "$work/hc" >&2; fail "hackerpot healthcheck failed"; }
pass "$(cat "$work/hc")"
status=starting
for _ in $(seq 1 "$wait_s"); do
  status="$(docker inspect -f '{{.State.Health.Status}}' "$name")"
  [ "$status" = healthy ] && break
  sleep 1
done
[ "$status" = healthy ] || fail "Docker reports the container $status"
pass "Docker: healthy"

say "the hit log reached the /data volume"
found=no
for _ in $(seq 1 15); do
  if docker exec "$name" node -e 'const t=require("fs").readFileSync("/data/hits.jsonl","utf8");process.exit(t.includes("/.env")?0:1)' 2>/dev/null; then found=yes; break; fi
  sleep 1
done
[ "$found" = yes ] || fail "/data/hits.jsonl never recorded the decoy hit"
pass "/data/hits.jsonl holds the hit"

say "containment"
ids="$(docker exec "$name" node -e 'console.log(process.getuid()+":"+process.getgid())')"
[ "$ids" = "65532:65532" ] || fail "process runs as $ids"
pass "process uid:gid $ids"
for path in /app/dist/x /app/x /etc/x /x; do
  if docker exec "$name" node -e "require('fs').writeFileSync('$path','x')" 2>/dev/null; then fail "wrote $path on the root filesystem"; fi
done
pass "root filesystem refuses writes (/app, /app/dist, /etc, /)"
docker exec "$name" node -e "require('fs').writeFileSync('/tmp/x','x')" || fail "/tmp is not writable"
pass "/tmp (tmpfs) is writable"
for sh in /bin/sh /bin/bash /bin/busybox /usr/bin/apt /usr/bin/npm /usr/local/bin/npm; do
  if docker exec "$name" node -e "process.exit(require('fs').existsSync('$sh')?0:1)"; then fail "$sh exists in the image"; fi
done
if docker exec "$name" sh -c true >/dev/null 2>&1; then fail "a shell ran in the container"; fi
pass "no shell, no busybox, no apt, no npm"
suid="$(docker exec "$name" node -e '
const fs=require("fs"),p=require("path");let n=[];
const walk=(d)=>{let e;try{e=fs.readdirSync(d,{withFileTypes:true})}catch{return}
for(const x of e){const f=p.join(d,x.name);if(x.isSymbolicLink())continue;
if(x.isDirectory()){if(!["/proc","/sys","/dev"].includes(f))walk(f)}else{try{if(fs.statSync(f).mode&0o6000)n.push(f)}catch{}}}};
walk("/");console.log(n.join(" "))')"
[ -z "$suid" ] || fail "setuid/setgid files in the image: $suid"
pass "no setuid or setgid files"
caps="$(docker exec "$name" node -e 'const s=require("fs").readFileSync("/proc/self/status","utf8");console.log(/CapEff:\s*(\w+)/.exec(s)[1]+" "+/Seccomp:\s*(\d)/.exec(s)[1]+" "+/NoNewPrivs:\s*(\d)/.exec(s)[1])')"
read -r capeff seccomp_mode nnp <<<"$caps"
[ "$capeff" = 0000000000000000 ] || fail "effective capabilities $capeff"
[ "$nnp" = 1 ] || fail "no_new_privs is not set"
if [ "$seccomp" != unconfined ]; then [ "$seccomp_mode" = 2 ] || fail "seccomp filter not active (mode $seccomp_mode)"; fi
pass "CapEff=$capeff Seccomp=$seccomp_mode NoNewPrivs=$nnp"
if [ "$seccomp" != unconfined ]; then
  # The profile narrows socket(2) to four families; the ones the service uses must still open.
  docker exec "$name" node -e 'require("dgram").createSocket("udp4").bind(0,function(){this.close()})' || fail "an AF_INET socket was refused under the profile"
  pass "AF_INET sockets work under the profile"
fi

say "all image checks passed for $image"
