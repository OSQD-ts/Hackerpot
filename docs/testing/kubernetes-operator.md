# The operator in kind

The Kubernetes operator installed into a throwaway cluster and checked the way a cluster admin would.

← [Documentation](../index.md) · [Testing](index.md)

---

`tests/operator.test.ts` checks the reconcilers against a fake API server: what they render, which
conditions they set, how a finalizer is released. It cannot tell whether a real API server accepts
the CRDs, whether the RBAC grants enough, whether the pod actually starts as the user the spec asks
for, or whether garbage collection follows the owner references. This does.

## Running it

```bash
bash scripts/helm-it.sh --tools-only       # once: pinned, checksummed kind and kubectl into .integration/bin
bash deploy/operator/it.sh                 # create the cluster, build and load the image, check, delete the cluster
HP_IT_KEEP_CLUSTER=1 bash deploy/operator/it.sh   # leave it running (kind delete cluster --name hackerpot-operator-it)
HP_IT_IMAGE=hackerpot:mine bash deploy/operator/it.sh   # an image already built
```

It needs Docker, kind and kubectl (from `PATH`, or `.integration/bin`). Without them it prints
`skipped:` and which tool is missing, and exits 0. A run takes 5 to 10 minutes, most of it the image
build, and the cluster needs about 2 GB of memory. Only kind is supported; on k3d, apply the same
manifests by hand and run the checks below.

## What it checks

[`deploy/operator/it.sh`](../../deploy/operator/it.sh), in order:

1. **Install.** The CRDs from `deploy/operator/crds/`, `rbac.yaml`, and the operator Deployment with
   the image swapped for the one just built, watching the `honeypots` namespace; the rollout must
   finish.
2. **Reconcile.** A `HoneypotSensor` named `edge` with a small config must reach the `Ready`
   condition.
3. **The pod.** The sensor's pod (selected by `app.kubernetes.io/instance=edge` and
   `app.kubernetes.io/managed-by=hackerpot-operator`) is `Running` and its container ready; the pod
   spec says `runAsUser: 65532`; and the process inside, asked through `kubectl exec`, really runs as
   `65532:65532`.
4. **Status follows the spec.** `spec.replicas` is patched to 2; `status.readyReplicas` must reach 2,
   the `Ready` condition's `observedGeneration` must catch up with the new `metadata.generation`, and
   its message must read `2 of 2 replicas ready`.
5. **Honeytokens.** A `Honeytoken` is planted (`Planted` condition), its material Secret carries an
   AWS-shaped key id, and deleting it releases the finalizer and removes the Secret.
6. **Clean-up.** Deleting the `HoneypotSensor` must remove the Deployment, both Services, the
   ConfigMap and the generated management-key Secret (all carry an owner reference to it), and the
   pods.

On a failure it prints the operator's last 80 log lines and the state of every resource it made.

## In CI

The Integration workflow's `operator` job runs it on every push to main, every pull request,
nightly and on demand, with the same pinned kind and kubectl the `helm` job uses
(`scripts/helm-it.sh --tools-only`), ignoring the runner's own.

## Related

- [The Kubernetes operator](../integration/operator.md) — the resources and what they render
- [Integration tests](integration.md#the-helm-chart-in-a-cluster) — the Helm chart in kind
