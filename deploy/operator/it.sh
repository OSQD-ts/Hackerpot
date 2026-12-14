#!/usr/bin/env bash
# The operator in a throwaway kind cluster: CRDs, RBAC and the operator Deployment applied, a
# HoneypotSensor created, its Deployment rolled out and Ready reported, its pod running and ready
# as uid 65532, the status conditions following a scale to two replicas (observedGeneration
# included), a Honeytoken planted and its material Secret written, then the Honeytoken deleted and
# its finalizer released, and finally the HoneypotSensor deleted and everything it owned
# (Deployment, Services, ConfigMap, generated key Secret) garbage-collected with it.
#
#   deploy/operator/it.sh
#
# Optional, and not part of npm test. Needs docker, and kind and kubectl on PATH or in
# .integration/bin (`scripts/helm-it.sh --tools-only` downloads pinned, checksummed copies
# there). The Integration workflow's `operator` job runs it. Environment:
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

say "the sensor's pod"
pods=(-n "$ns" get pods -l app.kubernetes.io/instance=edge,app.kubernetes.io/managed-by=hackerpot-operator)
[ "$(kubectl "${pods[@]}" -o jsonpath='{.items[0].status.phase}')" = Running ] || fail "the sensor's pod is not Running"
[ "$(kubectl "${pods[@]}" -o jsonpath='{.items[0].status.containerStatuses[0].ready}')" = true ] || fail "the sensor's container is not ready"
[ "$(kubectl "${pods[@]}" -o jsonpath='{.items[0].spec.securityContext.runAsUser}')" = 65532 ] || fail "the pod spec does not run as uid 65532"
ids="$(kubectl -n "$ns" exec deploy/edge -- node -e 'console.log(process.getuid()+":"+process.getgid())')" || fail "could not exec into the sensor"
[ "$ids" = "65532:65532" ] || fail "the sensor runs as $ids, not 65532:65532"
echo "   ok  Running, ready, uid:gid $ids"

say "status follows the spec"
generation="$(kubectl -n "$ns" get honeypotsensor edge -o jsonpath='{.metadata.generation}')"
kubectl -n "$ns" patch honeypotsensor edge --type merge -p '{"spec":{"replicas":2}}' >/dev/null
next=$((generation + 1))
kubectl -n "$ns" wait --for=jsonpath='{.status.readyReplicas}'=2 honeypotsensor/edge --timeout=180s || fail "status.readyReplicas never reached 2"
kubectl -n "$ns" wait --for=jsonpath='{.status.conditions[?(@.type=="Ready")].observedGeneration}'="$next" honeypotsensor/edge --timeout=60s || fail "the Ready condition never caught up with generation $next"
message="$(kubectl -n "$ns" get honeypotsensor edge -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')"
[ "$message" = "2 of 2 replicas ready" ] || fail "the Ready condition says '$message'"
echo "   ok  generation $next: $message"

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

say "delete the sensor"
kubectl -n "$ns" delete honeypotsensor edge --timeout=60s || fail "the HoneypotSensor was not deleted"
for object in deploy/edge svc/edge svc/edge-management secret/edge-management; do
  kubectl -n "$ns" wait --for=delete "$object" --timeout=120s >/dev/null 2>&1 || true
  kubectl -n "$ns" get "$object" >/dev/null 2>&1 && fail "$object outlived its HoneypotSensor"
done
left="$(kubectl -n "$ns" get deploy,svc,configmap,secret -l app.kubernetes.io/instance=edge -o name)"
[ -z "$left" ] || fail "left behind after deleting the sensor: $left"
kubectl -n "$ns" wait --for=delete pod -l app.kubernetes.io/instance=edge --timeout=120s >/dev/null 2>&1 || fail "the sensor's pods were not removed"
echo "   ok  every owned object is gone"

say "ok"
