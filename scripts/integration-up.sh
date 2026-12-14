#!/usr/bin/env bash
# Starts the backends the integration suite runs against and prints the variables that point it
# at them.
#
#   scripts/integration-up.sh            start (or restart) the stack and wait until every service answers
#   scripts/integration-up.sh env        print the variables again without touching the stack
#   scripts/integration-up.sh down       stop the stack and drop its volumes
#
# Then: `source .integration/env && npm run test:integration`.
#
# The stack is docker-compose.integration.yml. This script adds what compose cannot do itself:
# a throwaway CA and server certificate for the syslog TLS collector, output directories the
# containers (which run under their own uids) can write to, and a readiness wait for the one
# image that has no shell to run a healthcheck with.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
state="$root/.integration"
compose=(docker compose -f "$root/docker-compose.integration.yml")
elastic_password="${HP_IT_ELASTIC_PASSWORD:-hackerpot-it}"

write_env() {
  cat >"$state/env" <<EOF
export HP_IT_REDIS_URL=redis://127.0.0.1:16379
export HP_IT_ELASTIC_URL=http://127.0.0.1:19200
export HP_IT_POSTGRES_URL=postgres://hackerpot@127.0.0.1:15432/hackerpot
export HP_IT_ELASTIC_PASSWORD=$elastic_password
export HP_IT_KAFKA_BROKERS=127.0.0.1:19092
export HP_IT_KAFKA_SASL_BROKERS=127.0.0.1:19093
export HP_IT_OTLP_URL=http://127.0.0.1:14318
export HP_IT_OTLP_FILE=$state/otel/otlp.jsonl
export HP_IT_SPLUNK_URL=http://127.0.0.1:18088
export HP_IT_SPLUNK_FILE=$state/otel/splunk.jsonl
export HP_IT_OIDC_ISSUER=http://127.0.0.1:18080/realms/hackerpot
export HP_IT_SYSLOG_TLS=127.0.0.1:16514
export HP_IT_SYSLOG_CA=$state/certs/ca.pem
export HP_IT_SYSLOG_FILE=$state/syslog/messages.log
EOF
  echo "# The integration backends are up. Point the suite at them with:"
  echo "#   source .integration/env && npm run test:integration"
  cat "$state/env"
}

case "${1:-up}" in
  down)
    "${compose[@]}" down -v --remove-orphans
    exit 0
    ;;
  env)
    write_env
    exit 0
    ;;
  up) ;;
  *)
    echo "usage: $0 [up|env|down]" >&2
    exit 2
    ;;
esac

mkdir -p "$state/certs" "$state/otel" "$state/syslog"
# The collector runs as uid 10001 and syslog-ng as root inside its container; neither is this
# user, and both must be able to write here. The directory holds nothing but test output.
chmod 0777 "$state/otel" "$state/syslog"

# A CA and a server certificate for 127.0.0.1 and localhost, made once and reused. The suite
# trusts ca.pem, so the sink verifies the collector exactly as it would in production.
if [ ! -f "$state/certs/server.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=HackerPot integration CA" \
    -keyout "$state/certs/ca.key" -out "$state/certs/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
    -keyout "$state/certs/server.key" -out "$state/certs/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$state/certs/server.ext"
  openssl x509 -req -in "$state/certs/server.csr" -CA "$state/certs/ca.pem" -CAkey "$state/certs/ca.key" \
    -CAcreateserial -days 30 -extfile "$state/certs/server.ext" -out "$state/certs/server.pem" 2>/dev/null
  chmod 0644 "$state/certs/server.key"
fi

# A previous run's output would satisfy the suite's reads with stale records.
: >"$state/otel/otlp.jsonl"
: >"$state/otel/splunk.jsonl"
: >"$state/syslog/messages.log"
chmod 0666 "$state/otel/otlp.jsonl" "$state/otel/splunk.jsonl" "$state/syslog/messages.log"

HP_IT_ELASTIC_PASSWORD="$elastic_password" "${compose[@]}" up -d --wait --wait-timeout 300

# The collector's image is distroless: no shell for a healthcheck, so ask its health_check
# extension from here.
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:13133/ >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:13133/ >/dev/null || {
  "${compose[@]}" logs otel-collector | tail -40
  echo "the OpenTelemetry collector never became healthy" >&2
  exit 1
}

write_env
