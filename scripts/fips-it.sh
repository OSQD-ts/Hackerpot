#!/usr/bin/env bash
# FIPS mode on a real FIPS provider. Builds Node 22 with the OpenSSL 3.1.2 FIPS provider
# (tests/integration/fips/Dockerfile), then runs in it, against this checkout:
#
#   1. crypto.getFips(), with the provider activated by OPENSSL_CONF and with --enable-fips
#   2. tests/fips.test.ts, the unit suite that otherwise simulates the provider
#   3. tests/integration/fips.test.ts: every algorithm the code uses, a TLS listener's
#      negotiation, and `hackerpot serve` with [security] fips = true (management API over TLS,
#      SSH honeypot), printed as evidence
#
#   scripts/fips-it.sh            the three steps above
#   HP_IT_FIPS_FULL=1 scripts/fips-it.sh
#                                 also the whole unit suite under the provider (with FIPS mode off
#                                 in the config), which shows any code path that reaches for an
#                                 algorithm the provider does not perform
#
# Nothing is installed on the host. The checkout is copied into .integration/fips-tree (node_modules
# hard-linked) and mounted there, so the container writes nothing into the working tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
image=hackerpot-fips-node:it
tree="$root/.integration/fips-tree"

say() { printf '\n== %s\n' "$*"; }

say "build $image (Node 22 + OpenSSL 3.1.2 FIPS provider)"
docker buildx build --load -t "$image" tests/integration/fips >"$root/.integration/fips-build.log" 2>&1 || {
  tail -30 "$root/.integration/fips-build.log" >&2
  exit 1
}
echo "built"

say "copy the checkout"
rm -rf "$tree"
mkdir -p "$tree"
git ls-files -z --cached --others --exclude-standard | grep -zv '^node_modules$' | while IFS= read -r -d '' f; do
  [ -e "$f" ] || continue
  mkdir -p "$tree/$(dirname "$f")"
  cp -p "$f" "$tree/$f"
done
cp -al "$(realpath node_modules)" "$tree/node_modules" 2>/dev/null || cp -a "$(realpath node_modules)" "$tree/node_modules"
echo "$tree"

run() { # command…
  docker run --rm --memory 3g --pids-limit 1024 --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$tree:/work" -w /work "$@"
}

say "a P-256 certificate for the TLS checks"
run --entrypoint /bin/sh "$image" -c '
  export LD_LIBRARY_PATH=/opt/openssl-fips/lib
  /opt/openssl-fips/bin-openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 2 -nodes \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -keyout /work/.fips-key.pem -out /work/.fips-cert.pem 2>/dev/null
  echo "certificate made under the FIPS provider: $(/opt/openssl-fips/bin-openssl x509 -in /work/.fips-cert.pem -noout -subject)"'

say "crypto.getFips()"
run "$image" node -p '`OPENSSL_CONF: Node ${process.version}, OpenSSL ${process.versions.openssl}, getFips() = ${require("crypto").getFips()}`'
run "$image" node --enable-fips -p '`--enable-fips: getFips() = ${require("crypto").getFips()}`'
run -e OPENSSL_CONF= "$image" node -p '`no OPENSSL_CONF: getFips() = ${require("crypto").getFips()}`'

say "the dashboard client bundle (generated, needed by the suites)"
run "$image" node scripts/build-client.mjs

say "tests/fips.test.ts on the real provider"
run "$image" node node_modules/vitest/vitest.mjs run tests/fips.test.ts

say "tests/integration/fips.test.ts"
run -e HP_IT_FIPS=1 -e HP_IT_FIPS_CERT=/work/.fips-cert.pem -e HP_IT_FIPS_KEY=/work/.fips-key.pem "$image" \
  node node_modules/vitest/vitest.mjs run --config vitest.integration.config.ts tests/integration/fips.test.ts --silent=false

if [ "${HP_IT_FIPS_FULL:-}" = 1 ]; then
  say "the whole unit suite under the FIPS provider (FIPS mode off in the config)"
  run "$image" node node_modules/vitest/vitest.mjs run --reporter=dot || echo "(failures above: see which algorithm each one asked for)"
fi

say "FIPS checks passed"
