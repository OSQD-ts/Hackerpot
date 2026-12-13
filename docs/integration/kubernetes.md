# Kubernetes

The Helm chart and the plain manifests: probes, separated Services, and a NetworkPolicy.

← [Documentation](../index.md) · [Integration](index.md)

---

## Install

```bash
helm install hackerpot deploy/helm/hackerpot -n hackerpot --create-namespace
```

Without Helm, the chart rendered once with its defaults is
[`deploy/kubernetes/hackerpot.yaml`](../../deploy/kubernetes/hackerpot.yaml):

```bash
kubectl create namespace hackerpot
kubectl apply -n hackerpot -f deploy/kubernetes/hackerpot.yaml
```

The defaults are one replica, the HTTP honeypot on a `LoadBalancer`, the metrics listener on an
internal ClusterIP, the hit log on an emptyDir, and a NetworkPolicy. Every value is in the
[chart README](../../deploy/helm/hackerpot/README.md).

## Two sides, two Services

A honeypot is the one workload whose job is to be reached by anybody. Its operator surfaces show
captured requests, credentials an attacker tried, and how detection behaves, which is a map of what
to avoid for somebody probing it. So the chart never puts the two on one Service:

| Service | Ports | Type |
| --- | --- | --- |
| `<release>-hackerpot` | HTTP honeypot, and SSH, FTP, Telnet, SMTP when enabled | `LoadBalancer` by default, `externalTrafficPolicy: Local` |
| `<release>-hackerpot-internal` | metrics and probes, management API, dashboard | `ClusterIP`, always |

`externalTrafficPolicy: Local` is what keeps the client address: with `Cluster`, kube-proxy
source-NATs the connection and every hit is recorded from a node address, so every attacker has
the same score. If an ingress controller or a proxy terminates traffic instead, read
[the client IP](client-ip.md) and set `TRUST_PROXY` and `TRUSTED_PROXIES` through `env`.

The NetworkPolicy is the second wall. It has two ingress rules that are never merged: the
honeypot ports are open to `networkPolicy.publicFrom` (anyone, by default) and the operator ports
to `networkPolicy.internalFrom` only. With `internalFrom` empty there is no rule for the operator
ports at all, so nothing in the cluster reaches them. A rule listing ports without a `from` would
admit every source, which is exactly what this policy exists to prevent. The kubelet's probes are
not subject to NetworkPolicy on common CNIs, so the probes keep working either way. To let a
Prometheus scrape:

```yaml
networkPolicy:
  internalFrom:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: monitoring } }
serviceMonitor:
  enabled: true
```

With the Prometheus Operator, `prometheusRule.enabled=true` adds the shipped
[alert rules](../operations/alerts.md) as a `PrometheusRule` (its `labels` are what your
Prometheus's `ruleSelector` matches), and `grafanaDashboards.enabled=true` the overview, operations
and fleet dashboards as a ConfigMap labelled `grafana_dashboard: "1"` for the Grafana sidecar.

`networkPolicy.egress` confines what a compromised pod can reach. Empty leaves egress open; once
you set rules, include DNS (UDP and TCP 53 to `kube-system`) and the store.

## Probes

| Probe | Path | Asks | On failure |
| --- | --- | --- | --- |
| liveness | `GET /health` | is the process wedged? | the pod is restarted |
| readiness | `GET /ready` | should traffic go here? | the pod leaves the Service until it passes |

Both run on the metrics listener by default, because it needs no key, or on the management API
with `probes.target=management`. `/ready` fails while a listener is unbound, while the store does
not answer, and from the moment shutdown starts. A Redis outage fails readiness, never liveness, so
it drains traffic rather than restarting every replica at once; restarting would not bring Redis
back. The report is coarse on purpose, check names and pass or fail, because the probe is
unauthenticated. See [readiness](../operations/management-api.md#readiness).

With neither listener enabled both probes are TCP checks on the HTTP port, which cannot see a store
outage. Never point an HTTP probe at the honeypot port itself: the probe would be recorded and
scored like any other visitor, every few seconds, forever.

**Shutting down.** Kubernetes removes a terminating pod from the Service and sends `SIGTERM` at the
same time, and load balancers learn about the removal a moment later. The chart's `preStop` sleep
(`preStopSleepSeconds`, 5 by default) keeps the pod serving through that moment; then the process
latches `/ready` to `503`, closes its listeners and exits.

## The container

The pod runs as uid 1000 with a read-only root filesystem, every capability dropped, no privilege
escalation, the `RuntimeDefault` seccomp profile, and no service-account token (the honeypot never
calls the Kubernetes API, and a token in the one pod meant to be attacked is a credential handed to
whoever gets a shell in it). `/data` is an emptyDir, or a PVC with `persistence.type=pvc`, and `/tmp`
a small in-memory emptyDir. Every listener binds above 1024; the public Service maps 22, 21, 23 and
25 onto them, so no capability is needed for the classic ports.

Pin the image by digest with `image.digest`, after checking its signature
([verifying a release](docker.md#verifying-a-release)).

## Configuration

`config` is the rest of `hackerpot.toml`, rendered into a ConfigMap whose checksum is a pod
annotation, so changing it rolls the pods. The listener tables (`[metrics]`, `[ssh]`, `[ftp]`,
`[telnet]`, `[smtp]`) are written by the chart from the same values as the container ports, the
Services and the NetworkPolicy, so a port cannot be changed in one place and not the others; the
chart refuses to render a `config` that writes one of them itself. The HTTP listener, the
management API and the dashboard are configured through the environment, which overrides the file.

Credentials (management keys, the dashboard password, the Redis URL) go into a Secret the chart
creates from `secrets.*`, or into your own named by `secrets.existingSecret`, holding the keys
`management-api-keys`, `dashboard-username`, `dashboard-password` and `redis-url` for whichever
features are on. Anything else the config reads from the environment (`HONEYTOKENS`, a syslog
destination) goes through `env` or `envFrom`.

Secrets can also be mounted as files and named from `config` with `file:` references, which
keeps them out of the environment and lets them rotate without a restart. `secretFiles` mounts
existing Secrets read-only at `/run/secrets/<name>`, mode 0440 and group-owned by the pod's
`fsGroup`:

```yaml
secretFiles:
  - name: hackerpot-keys
    secretName: hackerpot-keys
config: |
  [privacy]
  key = "file:/run/secrets/hackerpot-keys/privacy"
  [splunk]
  token = "file:/run/secrets/hackerpot-keys/splunk"
  [secrets]
  refresh_seconds = "5m"
```

The variables the chart sets from its own Secret (`MANAGEMENT_API_KEYS` and the rest) override
the file; their Secret values may themselves be references, such as
`file:/run/secrets/hackerpot-keys/management`.

The kubelet updates a mounted file within its sync period after the Secret changes, and
`[secrets] refresh_seconds` re-reads it: management keys, dashboard credentials, webhook
secrets and sink tokens are swapped live, anything else is logged as needing a restart. The
overlapping-key rotation runbook is in [secrets](../operations/secrets.md#management-api-keys).

## More than one replica

Scores and blocks live in the process unless a shared store holds them. Two replicas without one
each judge an attacker on half the traffic, and an attacker spread across them is never blocked. So
the chart refuses to render `replicaCount` above 1 unless `redis.enabled` is set (with a Redis URL
in the Secret) or `config` enables `[store.redis]`. The chart does not install Redis. Bound
`redis.maxHits` to what that Redis can hold; see [stores](../operations/stores.md#redisstore). With
several replicas, a `podDisruptionBudget` keeps one serving through a node drain.

## Related

- [Docker](docker.md) — the image, its health check, and verifying a release
- [Secrets](../operations/secrets.md) — `file:` and vault references, refresh, and rotation runbooks
- [Management API](../operations/management-api.md) — `/health`, `/ready` and the rest of the API
- [Metrics](../operations/metrics.md) — the listener the probes run on by default
- [The client IP](client-ip.md) — before putting a proxy in front
- [Integration tests](../testing/integration.md) — the chart installed in a kind cluster with Calico, readiness and the NetworkPolicy checked
