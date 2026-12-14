# HackerPot Helm chart

The standalone honeypot on Kubernetes, with the attacker-facing listeners and the operator
listeners on separate Services and a NetworkPolicy between them.

```bash
helm install hackerpot deploy/helm/hackerpot -n hackerpot --create-namespace
```

The full guide, including why each default is what it is, is
[docs/integration/kubernetes.md](../../../docs/integration/kubernetes.md).

## What it deploys

| Object | What it is for |
| --- | --- |
| Deployment | uid 65532, non-root, read-only root filesystem, every capability dropped, seccomp `RuntimeDefault` (or the shipped `Localhost` profile), no service-account token, `preStop` without a shell; `/data` on an emptyDir or a PVC, `/tmp` on a small memory emptyDir |
| ConfigMap | `hackerpot.toml`: your `config`, plus the `[metrics]`, `[ssh]`, `[ftp]`, `[telnet]` and `[smtp]` tables the chart writes from the values. Its checksum is a pod annotation, so a change rolls the pods |
| Secret | management API keys, dashboard credentials, Redis URL, each only when its feature is on. Skipped when `secrets.existingSecret` names your own |
| Service (public) | the HTTP honeypot and any enabled protocol honeypot. `LoadBalancer` with `externalTrafficPolicy: Local` by default, so hits carry the real client address |
| Service `-internal` | ClusterIP only: metrics and probes, management API, dashboard |
| NetworkPolicy | honeypot ports open to `publicFrom` (anyone by default); operator ports open to `internalFrom` only, and to nothing when it is empty |
| ServiceMonitor | optional, for the Prometheus Operator, against the internal Service |
| PrometheusRule | optional: the alert rules from `deploy/monitoring/prometheus`, each with a runbook link |
| ConfigMap `-dashboards` | optional: the overview, operations and fleet Grafana dashboards, labelled for the Grafana sidecar |
| PodDisruptionBudget | optional |

Probes: liveness `GET /health`, readiness `GET /ready`, on the metrics listener by default
(it needs no key) or the management API. A store outage fails readiness, never liveness, so a
Redis blip drains traffic rather than restarting every replica. With neither listener enabled
both probes fall back to a TCP check on the HTTP port.

## Refusals

The chart fails to render, with the reason, rather than deploy something that would not
work:

- `replicaCount` above 1 without `redis.enabled` or `[store.redis] enabled = true` in
  `config`: every replica would keep its own scores and blocks, and an attacker spread
  across them would never be blocked;
- `management.enabled`, `dashboard.enabled` or `redis.enabled` with no credential for it
  and no `existingSecret`;
- a `[metrics]`, `[ssh]`, `[ftp]`, `[telnet]` or `[smtp]` table in `config` (the chart writes
  those; a table written twice will not parse);
- `probes.target=management` without the management API, `serviceMonitor.enabled` without
  metrics.

## More than one replica

Redis makes scores and blocks shared; it does not stop every replica from running the same
timers. Add `[cluster] enabled = true` to `config` as well: one pod then holds a lease and runs
the retention, triage and paging sweeps, and the paging sinks keep their groups in Redis so an
attack opens one alert, not one per pod. The chart sets `HACKERPOT_REPLICA_ID` to the pod's name,
so the lease and its log lines name the pod. Leadership never affects readiness. See
[high availability](../../../docs/operations/high-availability.md).

## Values

| Key | Default | What it does |
| --- | --- | --- |
| `replicaCount` | `1` | Pods. Above 1 needs Redis (see Refusals), and wants `[cluster] enabled = true` in `config` (see [More than one replica](#more-than-one-replica)) |
| `image.repository` | `ghcr.io/osqd-ts/hackerpot` | Image |
| `image.tag` | chart `appVersion` | Tag, when no digest is set |
| `image.digest` | `""` | `sha256:…`; wins over the tag. Verify it with `cosign verify` first |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `serviceAccount.create` | `true` | A dedicated account, with token automount off |
| `serviceAccount.name` | `""` | Name; defaults to the release's full name |
| `serviceAccount.annotations` | `{}` | |
| `config` | `[logging] format = "json"` | The rest of `hackerpot.toml`. Leave out the tables the chart writes and the HTTP/management/dashboard host and port |
| `honeypot.http.port` | `4004` | Container port of the HTTP honeypot (`PORT`) |
| `honeypot.http.servicePort` | `80` | Its port on the public Service |
| `honeypot.<ssh\|ftp\|telnet\|smtp>.enabled` | `false` | Turn the protocol honeypot on |
| `honeypot.<proto>.port` | `2222` / `2121` / `2323` / `2525` | Container port |
| `honeypot.<proto>.servicePort` | `22` / `21` / `23` / `25` | Public Service port |
| `honeypot.<proto>.extraConfig` | `""` | Extra TOML lines inside the generated table |
| `metrics.enabled` | `true` | The metrics listener, which also answers `/health` and `/ready` |
| `metrics.port` | `9502` | |
| `metrics.extraConfig` | `""` | Extra lines in `[metrics]`, e.g. `allowed_clients` |
| `management.enabled` | `false` | The management API; needs `management-api-keys` |
| `management.port` | `9500` | |
| `dashboard.enabled` | `false` | The in-process dashboard; needs `dashboard-username` and `dashboard-password` |
| `dashboard.port` | `9501` | |
| `dashboard.allowedHosts` | `""` | `DASHBOARD_ALLOWED_HOSTS`, comma-separated |
| `secrets.existingSecret` | `""` | Use this Secret instead of creating one |
| `secrets.managementApiKeys` | `""` | Comma-separated; at least 32 random characters each |
| `secrets.dashboardUsername` | `ops` | |
| `secrets.dashboardPassword` | `""` | |
| `secrets.redisUrl` | `""` | `redis://:password@host:6379` |
| `secretFiles` | `[]` | Existing Secrets mounted read-only at `/run/secrets/<name>` (mode 0440) for `file:` references in `config` |
| `redis.enabled` | `false` | Shared scores and blocks through `REDIS_URL` |
| `redis.scoreTtlSeconds` | `""` | `REDIS_SCORE_TTL` |
| `redis.maxHits` | `""` | `REDIS_MAX_HITS`: a memory bound for the Redis hit log |
| `env` | `[]` | Extra container environment (`HONEYTOKENS`, `TRUST_PROXY`, …) |
| `envFrom` | `[]` | Whole Secrets or ConfigMaps as environment |
| `persistence.hitLog` | `/data/hits.jsonl` | `HIT_LOG`; `""` turns the file store off |
| `persistence.type` | `emptyDir` | `emptyDir` or `pvc` |
| `persistence.sizeLimit` | `1Gi` | emptyDir limit |
| `persistence.existingClaim` | `""` | Use this PVC |
| `persistence.storageClassName` | `""` | |
| `persistence.size` | `1Gi` | |
| `persistence.accessModes` | `[ReadWriteOnce]` | |
| `probes.target` | `metrics` | `metrics` or `management` |
| `probes.liveness` | 5 s delay, every 10 s | Any probe timing fields |
| `probes.readiness` | 3 s delay, every 5 s | Any probe timing fields |
| `preStopSleepSeconds` | `5` | Keep serving this long after termination starts, so endpoint removal propagates first |
| `terminationGracePeriodSeconds` | `30` | |
| `service.public.type` | `LoadBalancer` | |
| `service.public.annotations` | `{}` | |
| `service.public.externalTrafficPolicy` | `Local` | Keep the client address |
| `service.public.loadBalancerSourceRanges` | `[]` | |
| `service.internal.annotations` | `{}` | |
| `networkPolicy.enabled` | `true` | |
| `networkPolicy.publicFrom` | `[]` | Peers allowed to the honeypot ports; empty is anyone |
| `networkPolicy.internalFrom` | `[]` | Peers allowed to the operator ports; empty is nobody |
| `networkPolicy.egress` | `[]` | Egress rules; empty leaves egress open. Remember DNS |
| `serviceMonitor.enabled` | `false` | |
| `serviceMonitor.interval` | `30s` | |
| `serviceMonitor.scrapeTimeout` | `10s` | |
| `serviceMonitor.labels` | `{}` | Labels your Prometheus selects on |
| `prometheusRule.enabled` | `false` | The shipped alert rules as a `PrometheusRule` ([alerts](../../../docs/operations/alerts.md)) |
| `prometheusRule.jobSelector` | `""` | Regex for the scrape job the availability and fleet rules watch; empty is the internal Service's name, the job the ServiceMonitor produces |
| `prometheusRule.labels` | `{}` | Labels your Prometheus's `ruleSelector` matches |
| `grafanaDashboards.enabled` | `false` | The Grafana dashboards as a ConfigMap; each picks its data source from a variable, so no UID needs editing |
| `grafanaDashboards.labels` | `grafana_dashboard: "1"` | What the Grafana sidecar watches for |
| `grafanaDashboards.annotations` | `{}` | For example a folder annotation your sidecar reads |
| `grafanaDashboards.namespace` | `""` | Where the ConfigMap goes, when the sidecar watches only its own namespace; empty is the release's |
| `podDisruptionBudget.enabled` | `false` | |
| `podDisruptionBudget.minAvailable` | `""` | Wins over `maxUnavailable` when set |
| `podDisruptionBudget.maxUnavailable` | `1` | |
| `resources` | 100m / 128Mi requested, 512Mi limit | |
| `podAnnotations`, `podLabels` | `{}` | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | empty | Scheduling |
| `priorityClassName` | `""` | |
| `podSecurityContext` | uid/gid/fsGroup 65532, non-root, seccomp `RuntimeDefault` | `seccompProfile: {type: Localhost, localhostProfile: hackerpot/seccomp-hackerpot.json}` for the narrower profile in `deploy/security/`, once it is on every node ([kubernetes.md](../../../docs/integration/kubernetes.md#the-seccomp-profile)); a listener port below 1024 adds the `net.ipv4.ip_unprivileged_port_start` sysctl |
| `securityContext` | non-root, not privileged, no privilege escalation, read-only root, drop `ALL` | A listener port below 1024 adds `NET_BIND_SERVICE` |

## Secrets as files

Any secret-bearing key in `config` can name a file instead of holding the value
(`file:/path`, see [secrets](../../../docs/operations/secrets.md)). `secretFiles` mounts
existing Secrets for that:

```yaml
secretFiles:
  - name: hackerpot-privacy          # mounted at /run/secrets/hackerpot-privacy
    secretName: hackerpot-privacy
config: |
  [privacy]
  key = "file:/run/secrets/hackerpot-privacy/key"
  [secrets]
  refresh_seconds = "5m"
```

Files are mode 0440 and owned by the pod's `fsGroup`, so the service (uid/gid 65532) reads
them and nothing else in the pod does. When the Secret changes, the kubelet updates the
mounted file within its sync period; with `[secrets] refresh_seconds` set, the keys that can
be swapped live (management keys, dashboard credentials, webhook secrets, sink tokens) take
the new value without a restart, and the rest are logged as needing one. A changed Secret
does not roll the pods: the checksum annotation only covers the Secret the chart creates.

## Redis

One replica keeps scores and blocks in memory. More than one must share them, or each
replica judges an attacker on the fraction of the traffic it happened to receive. Point
`secrets.redisUrl` (or `redis-url` in your Secret) at a Redis the pods can reach and set
`redis.enabled=true`; the chart does not install Redis. Bound `redis.maxHits` to what that
Redis's memory can hold: the hit log is one list holding whole incidents, request bodies
included.

## Monitoring pack

The rules template (`templates/prometheusrule.yaml`) and the dashboards (`dashboards/*.json`) are
generated by `scripts/monitoring.mjs` from the same source as `deploy/monitoring/`; edit there and
run `npm run monitoring`. Prometheus's own `{{ $labels.x }}` templating is written so Helm prints it
rather than evaluating it.
