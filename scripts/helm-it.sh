#!/usr/bin/env bash
# Installs the Helm chart into a throwaway kind cluster and checks it the way an operator would:
# the pod becomes ready, /ready answers through a port-forward, the public Service carries the
# honeypot port and nothing else, and the NetworkPolicy admits the operator ports from the
# monitoring namespace and nowhere else.
#
#   scripts/helm-it.sh            create the cluster, build and load the image, install, check, delete the cluster
#   scripts/helm-it.sh --tools-only   only fetch the pinned kind, helm and kubectl into .integration/bin (deploy/operator/it.sh uses them)
#
# Environment:
#   HP_IT_KEEP_CLUSTER=1          leave the cluster running afterwards (delete it with `kind delete cluster --name hackerpot-it`)
#   HP_IT_IMAGE=name:tag          use an image already built instead of `docker build`
#   HP_IT_KIND_CNI=kindnet        kind's default CNI, which does not enforce NetworkPolicy: the policy checks are skipped and say so
#   HP_IT_PINNED_TOOLS=1          download the pinned kind, helm and kubectl even when others are on PATH (CI sets this)
#
# kind, helm and kubectl are taken from PATH when there; otherwise the pinned versions below are
# downloaded into .integration/bin and checked against the SHA-256 sums written here (Linux
# amd64 only; elsewhere, put the three on PATH). Nothing is installed system-wide.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
bin="$root/.integration/bin"
mkdir -p "$bin"
export PATH="$bin:$PATH"

cluster=hackerpot-it
namespace=hackerpot-it
release=hackerpot
image="${HP_IT_IMAGE:-hackerpot:it}"
cni="${HP_IT_KIND_CNI:-calico}"

KIND_VERSION=v0.33.0
KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KIND_NODE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
HELM_VERSION=v4.3.3
HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
KUBECTL_VERSION=v1.37.0
KUBECTL_SHA256=6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f
CALICO_VERSION=v3.33.1
CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
CURL_IMAGE=quay.io/curl/curl:8.17.0
REDIS_IMAGE=redis:7.4.7-alpine

say() { printf '\n== %s\n' "$*"; }
fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  kubectl -n "$namespace" get pods,svc,networkpolicy -o wide >&2 || true
  kubectl -n "$namespace" logs -l app.kubernetes.io/instance="$release" --tail=50 >&2 || true
  exit 1
}

verify() { # file sha256
  echo "$2  $1" | sha256sum -c --quiet - || {
    echo "checksum mismatch for $1" >&2
    exit 1
  }
}

fetch_tools() {
  local arch
  arch="$(uname -s)-$(uname -m)"
  if [ "${HP_IT_PINNED_TOOLS:-}" = 1 ] || ! command -v kind >/dev/null; then
    [ "$arch" = Linux-x86_64 ] || { echo "kind is not on PATH and only linux-amd64 is downloaded here" >&2; exit 1; }
    curl -fsSL -o "$bin/kind.download" "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64"
    verify "$bin/kind.download" "$KIND_SHA256"
    mv "$bin/kind.download" "$bin/kind" && chmod +x "$bin/kind"
  fi
  if [ "${HP_IT_PINNED_TOOLS:-}" = 1 ] || ! command -v helm >/dev/null; then
    [ "$arch" = Linux-x86_64 ] || { echo "helm is not on PATH and only linux-amd64 is downloaded here" >&2; exit 1; }
    curl -fsSL -o "$bin/helm.tar.gz" "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz"
    verify "$bin/helm.tar.gz" "$HELM_SHA256"
    tar -xzf "$bin/helm.tar.gz" -C "$bin" --strip-components=1 linux-amd64/helm
  fi
  if [ "${HP_IT_PINNED_TOOLS:-}" = 1 ] || ! command -v kubectl >/dev/null; then
    [ "$arch" = Linux-x86_64 ] || { echo "kubectl is not on PATH and only linux-amd64 is downloaded here" >&2; exit 1; }
    curl -fsSL -o "$bin/kubectl.download" "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl"
    verify "$bin/kubectl.download" "$KUBECTL_SHA256"
    mv "$bin/kubectl.download" "$bin/kubectl" && chmod +x "$bin/kubectl"
  fi
}

cleanup() {
  if [ -n "${forward_pid:-}" ]; then kill "$forward_pid" 2>/dev/null || true; fi
  if [ "${HP_IT_KEEP_CLUSTER:-}" != 1 ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
}

# From inside the cluster: prints the HTTP status `url` answers with (000 for none within five
# seconds). The pod runs to completion and its log is read afterwards: `kubectl run -i --rm`
# attaches after the container starts, and a curl that finishes first can lose its output
# entirely, which read as "the port did not answer" on a fast cluster.
probe_from() { # namespace name url
  local phase=""
  kubectl -n "$1" delete pod "$2" --ignore-not-found --wait=true >/dev/null 2>&1 || true
  kubectl -n "$1" run "$2" --image="$CURL_IMAGE" --image-pull-policy=Never --restart=Never --command -- \
    curl -sS -o /dev/null -m 5 -w '%{http_code}\n' "$3" >/dev/null
  for _ in $(seq 1 180); do
    phase="$(kubectl -n "$1" get pod "$2" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 1
  done
  kubectl -n "$1" logs "$2" 2>/dev/null | grep -Eo '^[0-9]{3}$' | tail -1
  kubectl -n "$1" delete pod "$2" --wait=false >/dev/null 2>&1 || true
  [ "$phase" = Succeeded ]
}

fetch_tools
if [ "${1:-}" = --tools-only ]; then exit 0; fi
trap cleanup EXIT

say "cluster ($cni)"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
if [ "$cni" = kindnet ]; then
  kind create cluster --name "$cluster" --image "$KIND_NODE" --wait 120s
else
  kind create cluster --name "$cluster" --image "$KIND_NODE" --config tests/integration/helm/kind.yaml
  curl -fsSL -o "$bin/calico-$CALICO_VERSION.yaml" "https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests/calico.yaml"
  verify "$bin/calico-$CALICO_VERSION.yaml" "$CALICO_SHA256"
  kubectl apply -f "$bin/calico-$CALICO_VERSION.yaml" >/dev/null
  kubectl -n kube-system rollout status daemonset/calico-node --timeout=300s
  kubectl -n kube-system rollout status deployment/calico-kube-controllers --timeout=300s
  kubectl wait --for=condition=Ready nodes --all --timeout=180s
fi

say "image $image"
if [ -z "${HP_IT_IMAGE:-}" ]; then docker build -q -t "$image" . >/dev/null; fi
kind load docker-image "$image" --name "$cluster"
# Loaded rather than pulled by the node, so a probe pod starts in seconds and a slow or
# rate-limited registry cannot turn into a NetworkPolicy failure. Pulled only when missing.
# Through a single-platform archive: with Docker's containerd image store a pulled image is a
# multi-platform index whose other platforms' layers are not on disk, and `kind load
# docker-image` fails importing them ("content digest ... not found").
platform="linux/$(docker version -f '{{.Server.Arch}}')"
for extra in "$CURL_IMAGE" "$REDIS_IMAGE"; do
  docker image inspect "$extra" >/dev/null 2>&1 || docker pull -q --platform "$platform" "$extra" >/dev/null
  docker save --platform "$platform" -o "$root/.integration/image.tar" "$extra"
  kind load image-archive "$root/.integration/image.tar" --name "$cluster"
done

say "redis"
kubectl create namespace "$namespace"
kubectl create namespace monitoring
kubectl create namespace outsider
# A pod cannot be created in a namespace until its `default` service account exists, which the
# controller manager adds a moment after the namespace: a probe run before that fails with no
# output, and reads as a NetworkPolicy verdict.
for ns in monitoring outsider; do
  for _ in $(seq 1 60); do kubectl -n "$ns" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
done
kubectl -n "$namespace" create deployment redis --image="$REDIS_IMAGE" --port=6379 >/dev/null
kubectl -n "$namespace" expose deployment redis --port=6379 >/dev/null
kubectl -n "$namespace" rollout status deployment/redis --timeout=180s

say "helm install"
helm install "$release" deploy/helm/hackerpot --namespace "$namespace" \
  -f tests/integration/helm/values.yaml \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --wait --timeout 5m
kubectl -n "$namespace" rollout status deployment/"$release" --timeout=120s

say "/ready through a port-forward"
kubectl -n "$namespace" port-forward svc/"$release"-internal 19502:9502 19500:9500 >/dev/null 2>&1 &
forward_pid=$!
ready=""
for _ in $(seq 1 30); do
  if ready="$(curl -fsS -m 3 http://127.0.0.1:19502/ready 2>/dev/null)"; then break; fi
  sleep 1
done
[ -n "$ready" ] || fail "/ready never answered through the port-forward"
echo "$ready"
grep -q '"store"' <<<"$ready" || fail "/ready does not report the shared store's check: $ready"
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 3 -H 'authorization: Bearer helm-it-management-key-0123456789' http://127.0.0.1:19500/stats)"
[ "$code" = 200 ] || fail "the management API answered $code to an authorised /stats"

say "public Service carries the honeypot and nothing else"
ports="$(kubectl -n "$namespace" get svc "$release" -o jsonpath='{range .spec.ports[*]}{.name}={.targetPort} {end}')"
echo "$ports"
for operator in metrics management dashboard; do
  case " $ports" in *" $operator="*) fail "the public Service exposes $operator" ;; esac
done
internal="$(kubectl -n "$namespace" get svc "$release"-internal -o jsonpath='{.spec.type}')"
[ "$internal" = ClusterIP ] || fail "the internal Service is $internal, not ClusterIP"

public_url="http://$release.$namespace.svc.cluster.local/.env"
metrics_url="http://$release-internal.$namespace.svc.cluster.local:9502/metrics"

say "NetworkPolicy"
code="$(probe_from outsider probe-public "$public_url" || true)"
[ "$code" = 200 ] || fail "the honeypot port answered $code from another namespace; it must be open to anyone"
if [ "$cni" = kindnet ]; then
  echo "SKIPPED: kindnet does not enforce NetworkPolicy, so whether the operator ports are closed to other namespaces is not checked. Run with the default (Calico) for that."
else
  code="$(probe_from outsider probe-operator "$metrics_url" || true)"
  case "$code" in
    200 | 401 | 403 | 404) fail "the metrics port answered $code from the outsider namespace; the NetworkPolicy must drop it" ;;
  esac
  echo "outsider -> metrics: dropped (${code:-no answer})"
  code="$(probe_from monitoring probe-monitoring "$metrics_url" || true)"
  [ "$code" = 200 ] || fail "the metrics port answered ${code:-nothing} from the monitoring namespace, which internalFrom admits"
  echo "monitoring -> metrics: 200"
fi

say "every check passed"
helm -n "$namespace" status "$release" | head -8
