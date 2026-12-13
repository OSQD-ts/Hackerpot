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
| Deployment | uid 1000, non-root, read-only root filesystem, every capability dropped, seccomp `RuntimeDefault`, no service-account token; `/data` on an emptyDir or a PVC, `/tmp` on a small memory emptyDir |
| ConfigMap | `hackerpot.toml`: your `config`, plus the `[metrics]`, `[ssh]`, `[ftp]`, `[telnet]` and `[smtp]` tables the chart writes from the values. Its checksum is a pod annotation, so a change rolls the pods |
| Secret | management API keys, dashboard credentials, Redis URL, each only when its feature is on. Skipped when `secrets.existingSecret` names your own |
| Service (public) | the HTTP honeypot and any enabled protocol honeypot. `LoadBalancer` with `externalTrafficPolicy: Local` by default, so hits carry the real client address |
| Service `-internal` | ClusterIP only: metrics and probes, management API, dashboard |
| NetworkPolicy | honeypot ports open to `publicFrom` (anyone by default); operator ports open to `internalFrom` only, and to nothing when it is empty |
| ServiceMonitor | optional, for the Prometheus Operator, against the internal Service |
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

## Values

| Key | Default | What it does |
| --- | --- | --- |
| `replicaCount` | `1` | Pods. Above 1 needs Redis (see Refusals) |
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
| `podDisruptionBudget.enabled` | `false` | |
| `podDisruptionBudget.minAvailable` | `""` | Wins over `maxUnavailable` when set |
| `podDisruptionBudget.maxUnavailable` | `1` | |
| `resources` | 100m / 128Mi requested, 512Mi limit | |
| `podAnnotations`, `podLabels` | `{}` | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | empty | Scheduling |
| `priorityClassName` | `""` | |
| `podSecurityContext` | uid/gid 1000, non-root, seccomp `RuntimeDefault` | |
| `securityContext` | no privilege escalation, read-only root, drop `ALL` | |

## Redis

One replica keeps scores and blocks in memory. More than one must share them, or each
replica judges an attacker on the fraction of the traffic it happened to receive. Point
`secrets.redisUrl` (or `redis-url` in your Secret) at a Redis the pods can reach and set
`redis.enabled=true`; the chart does not install Redis. Bound `redis.maxHits` to what that
Redis's memory can hold: the hit log is one list holding whole incidents, request bodies
included.
