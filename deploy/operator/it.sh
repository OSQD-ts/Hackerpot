#!/usr/bin/env bash
# The operator in a throwaway kind cluster: CRDs, RBAC and the operator Deployment applied, a
# HoneypotSensor created, its Deployment rolled out and Ready reported, a Honeytoken planted and
# its material Secret written, then the Honeytoken deleted and its finalizer released.
#
#   deploy/operator/it.sh
#
# Optional, and not part of npm test. Needs docker, and kind and kubectl on PATH or in
# .integration/bin (scripts/helm-it.sh downloads pinned, checksummed copies there). Environment:
#   HP_IT_IMAGE=name:tag      use an image already built instead of `docker build`
#   HP_IT_KEEP_CLUSTER=1      leave the cluster running (kind delete cluster --name hackerpot-operator-it)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
export PATH="$root/.integration/bin:$PATH"
cluster=hackerpot-operator-it
ns=honeypots
image="${HP_IT_IMAGE:-hackerpot:operator-it}"

for tool in docker kind kubectl; do
  command -v "$tool" >/dev/null || { echo "skipped: $tool is not on PATH (run scripts/helm-it.sh once to fetch kind and kubectl)"; exit 0; }
done

say() { printf '\n== %s\n' "$*"; }
fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  kubectl -n hackerpot-system logs deploy/hackerpot-operator --tail=80 >&2 || true
  kubectl -n "$ns" get honeypotsensors,honeytokens,deploy,svc,secrets -o wide >&2 || true
  exit 1
}
cleanup() { [[ "${HP_IT_KEEP_CLUSTER:-}" == 1 ]] || kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; }
trap cleanup EXIT

say "cluster"
kind create cluster --name "$cluster" --wait 120s
if [[ -z "${HP_IT_IMAGE:-}" ]]; then docker build -t "$image" .; fi
kind load docker-image "$image" --name "$cluster"

say "operator"
kubectl apply -f deploy/operator/crds/ -f deploy/operator/rbac.yaml
sed -e "s#ghcr.io/osqd-ts/hackerpot:[^ ]*#$image#" -e "s#imagePullPolicy: .*##" deploy/operator/deployment.yaml | kubectl apply -f -
kubectl -n hackerpot-system set env deploy/hackerpot-operator WATCH_NAMESPACE="$ns"
kubectl -n hackerpot-system rollout status deploy/hackerpot-operator --timeout=120s || fail "the operator did not start"

say "sensor"
kubectl create namespace "$ns"
kubectl -n "$ns" apply -f - <<YAML
apiVersion: hackerpot.osqd.dev/v1alpha1
kind: HoneypotSensor
metadata: { name: edge }
spec:
  image: $image
  config: |
    [logging]
    format = "json"
    [honeytokens]
    enabled = true
    public_url = "https://files.example.com"
    path = "/data/honeytokens.jsonl"
YAML
kubectl -n "$ns" wait --for=condition=Ready honeypotsensor/edge --timeout=180s || fail "the sensor never became Ready"

say "honeytoken"
kubectl -n "$ns" apply -f - <<YAML
apiVersion: hackerpot.osqd.dev/v1alpha1
kind: Honeytoken
metadata: { name: deploy-key }
spec: { sensor: edge, kind: aws, location: "repo infra/.env" }
YAML
kubectl -n "$ns" wait --for=condition=Planted honeytoken/deploy-key --timeout=120s || fail "the token was not planted"
kubectl -n "$ns" get secret deploy-key-material -o jsonpath='{.data.aws_access_key_id}' | base64 -d | grep -q '^AKIA' || fail "the material Secret has no key id"

say "retire on delete"
kubectl -n "$ns" delete honeytoken deploy-key --timeout=60s || fail "the finalizer was not released"
kubectl -n "$ns" get secret deploy-key-material >/dev/null 2>&1 && fail "the material Secret outlived its Honeytoken"

say "ok"
