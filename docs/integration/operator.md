# The Kubernetes operator

Sensors, response policies and honeytokens as custom resources, reconciled through the
management API.

← [Documentation](../index.md) · [Integration](index.md)

---

Experimental (see [stability](../start/stability.md#experimental-surfaces)): the resources are
`hackerpot.osqd.dev/v1alpha1`, and their fields may change before `v1`. For a sensor alone, without
policies or tokens as resources, [the Helm chart](kubernetes.md) is the simpler choice.

`hackerpot operator` is the same image and the same command line as the sensor. It talks to the
Kubernetes API over HTTPS with `fetch`-style calls and its service account, with no client
library, and to each sensor through the [typed client](client.md), so everything it does to a
sensor is a management API call, scoped, attributed to its key and recorded in the
[operator log](../operations/operator-log.md) like anybody else's.

## Install

```bash
kubectl apply -f deploy/operator/crds/
kubectl apply -f deploy/operator/rbac.yaml
kubectl apply -f deploy/operator/deployment.yaml
```

| File | |
| --- | --- |
| [`crds/`](../../deploy/operator/crds/honeypotsensors.yaml) | `HoneypotSensor` (`hps`), `HoneypotPolicy` (`hpp`), `Honeytoken` (`ht`) |
| [`rbac.yaml`](../../deploy/operator/rbac.yaml) | the `hackerpot-system` namespace, a service account, and a ClusterRole: its resources and their status, Deployments, Services and ConfigMaps it renders, and Secrets it creates or is pointed at (`get` and `create` only: it never lists Secrets) |
| [`deployment.yaml`](../../deploy/operator/deployment.yaml) | one replica, `Recreate`. `WATCH_NAMESPACE` confines it to one namespace (then use a Role there) |

Run exactly one. There is no leader election, and two operators would each plant a token for the
same `Honeytoken`.

## HoneypotSensor

```yaml
apiVersion: hackerpot.osqd.dev/v1alpha1
kind: HoneypotSensor
metadata: { name: edge, namespace: honeypots }
spec:
  replicas: 1
  serviceType: LoadBalancer        # default ClusterIP: exposing a honeypot is a decision to write down
  config: |
    [logging]
    format = "json"
    [honeytokens]
    enabled = true
    public_url = "https://files.example.com"
    path = "/data/honeytokens.jsonl"
```

The operator renders, owned by the resource so deleting it deletes them:

| Object | |
| --- | --- |
| ConfigMap `edge` | `spec.config` as `hackerpot.toml`. A change rolls the pods (a checksum annotation) |
| Secret `edge-management` | a generated management key, created once and never regenerated, unless `spec.managementKeySecret` names one |
| Deployment `edge` | the chart's hardening: non-root, read-only root file system, all capabilities dropped, no service-account token in the attacked pod. Liveness on `/health` and readiness on `/ready` of the management port. An `emptyDir` at `/data`: put file paths from the config (the hit log, a file registry) there, and use Redis or Elasticsearch for anything that must outlive the pod |
| Service `edge` | the honeypot port only (`servicePort`, default 80) |
| Service `edge-management` | `ClusterIP`, the management port only (`managementPort`, default 9500). Admit the operator to it in any NetworkPolicy |

`status.conditions[Ready]` is true when every replica is ready; `status.managementUrl` is where the
operator reaches it. An invalid spec (a port out of range, more than 100 replicas) is reported as
`Ready=False, reason InvalidSpec` and renders nothing, rather than being clamped.

A sensor the operator does not run, on another cluster or a VM:

```yaml
spec:
  external:
    url: https://sensor.example.net:9500
    apiKeySecret: { name: sensor-key, key: key }   # a key with policy:write and admin (for tokens)
    caSecret: { name: sensor-ca, key: ca.pem }      # optional
```

## HoneypotPolicy

```yaml
apiVersion: hackerpot.osqd.dev/v1alpha1
kind: HoneypotPolicy
metadata: { name: strict, namespace: honeypots }
spec:
  sensors: [edge]
  reason: "block on proof, from git"
  policy:
    blockThreshold: 60
    rules:
      - { id: block-proven, match: { certain: true }, respondWith: block }
```

`spec.policy` is the draft `POST /v1/policy/proposals` takes (see
[policy changes](../responses/policy-changes.md)); the sensor validates it. For each sensor, a pass:

1. reads the live version, and does nothing when its hash is the hash of `spec.policy`;
2. reads the proposals, and waits when one with that hash is pending;
3. otherwise submits it. Without approval it is live at once (`applied`); with
   `[policy.change] require_approval` it becomes a proposal (`pending`) that a person approves on
   the dashboard, with `hackerpot policy`, or through the API. The operator never approves
   anything: its key is one identity, and four-eyes approval needs another.

A proposal people reject (or let expire) stays rejected for that generation of the resource:
proposing it again on every pass would be the operator overruling the reviewers by persistence.
Editing the resource is a new generation and a new proposal. A policy changed on the sensor by
other means is put back on the next resync (every 5 minutes by default), and a sensor whose history
is in memory gets it back after a restart: the resource is the desired state.

`status.sensors` has one entry per sensor (`applied`, `pending`, `rejected`, `expired` or `error`,
with the version or proposal id); `Applied` and `PendingApproval` are the conditions. Pending
proposals are polled every 30 seconds.

## Honeytoken

```yaml
apiVersion: hackerpot.osqd.dev/v1alpha1
kind: Honeytoken
metadata: { name: deploy-key, namespace: honeypots }
spec:
  sensor: edge
  kind: aws
  location: "repo infra/.env"
  owner: platform
```

The fields are those of `POST /v1/honeytokens` (see
[the honeytoken registry](../detection/honeytoken-registry.md)). The operator adds a finalizer,
plants the token, and writes its material, the snippet and any generated document to the Secret
`deploy-key-material` (`spec.secretName` to choose), owned by the resource. `status` carries the
token id, its fingerprint, `tokenStatus` and `uses`. A planted token never changes: a spec edited
afterwards is reported in the `Planted` condition and not applied; delete and recreate the resource
to plant a new one.

`kubectl delete honeytoken deploy-key` retires the token on the sensor (`POST /v1/honeytokens/:id/retire`)
before the finalizer is released, so a token is never left watched but forgotten, or forgotten but
still in the wild unwatched. If the sensor is unreachable the deletion waits and retries.

The material exists only in the plant answer, so it is written to the Secret before anything else;
the Secret carries the token id in an annotation, and a pass interrupted between planting and
recording the id adopts it from there instead of planting a second token.

## Running it

| Flag | Environment | |
| --- | --- | --- |
| `--namespace <ns>` | `WATCH_NAMESPACE` | one namespace; default every namespace |
| `--kubeconfig <file>` | `KUBECONFIG` | outside a cluster: a kubeconfig written as JSON (`kubectl config view --raw --minify -o json`). YAML, `exec` and `auth-provider` credentials and `insecure-skip-tls-verify` are refused with that advice |
| `--api-server <url>` | | talk to `kubectl proxy` with no credentials, for development |
| `--resync <duration>` | | list everything again this often, 10s to 24h; default `5m` |
| `--sensor-url <name>=<url>` | | reach a managed sensor's API here (an operator outside the cluster, with a port-forward) |
| `--once` | | reconcile every resource once and exit |

In a cluster it reads its service-account token before every request, so a rotated projected token
is picked up, and verifies the API server against the mounted CA. Each controller watches its
resources and resyncs on the interval; a status-only change never triggers a pass, so its own
status writes do not loop. A failed pass sets `Reconciled=False` with the reason and is retried
after a backoff that doubles from 1 second to 5 minutes. It logs JSON lines (`operator-start`,
`operator-reconcile-failed`, `operator-policy-submitted`, `operator-honeytoken-planted`,
`operator-honeytoken-retired`, `operator-watch-failed`).

## Testing

The unit tests run the reconcilers and the watch loop against an in-memory API server
(`tests/fake-kube.ts`) and real management servers. [`deploy/operator/it.sh`](../../deploy/operator/it.sh)
runs the whole path in a throwaway kind cluster: the operator deployed, a sensor rolled out and
Ready, a token planted and its Secret written, then deleted and retired. It needs docker, kind and
kubectl (scripts/helm-it.sh fetches pinned kind and kubectl into `.integration/bin`).

## Not here

A Terraform provider is out of scope: providers are written in Go against the plugin SDK, and this
package is TypeScript. Terraform can drive the same resources through its Kubernetes provider
(`kubernetes_manifest`), or the management API directly from the
[OpenAPI document](../operations/management-api.md#the-openapi-document).

## Related

- [Kubernetes](kubernetes.md) — the Helm chart, for a sensor without the operator
- [The typed client](client.md) — what the operator uses to talk to sensors
- [Policy changes](../responses/policy-changes.md) — versions, proposals and four-eyes approval
- [The honeytoken registry](../detection/honeytoken-registry.md) — kinds, matching and retirement
