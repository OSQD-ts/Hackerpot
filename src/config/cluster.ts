import type { Section } from "./reader.js";
import {
  leaseTimingProblem,
  RedisLeaseCoordinator,
  replicaIdProblem,
  SingleReplicaCoordinator,
  type ClusterCoordinator,
  type LeaseRedisClient,
  type RedisLeaseCoordinatorOptions,
} from "../cluster/coordinator.js";

/**
 * `[cluster]`: several replicas of the service behind one load balancer, sharing `[store.redis]`.
 *
 * Kept beside the schema, like the paging sections, so the schema module only calls it. Off by
 * default: a single replica needs none of it, and turning it on without Redis is refused, because
 * a lease that nobody else can see coordinates nothing.
 */

/**
 * @experimental
 */
export interface ClusterConfig {
  /** Coordinate with the other replicas through `[store.redis]`: one leader runs the once-only jobs, paging groups are shared. */
  enabled: boolean;
  /** How long the leader's lease lasts without renewal, ms. Failover after a crash takes at most `leaseMs + renewMs`. */
  leaseMs: number;
  /** How often the leader renews and a follower polls, ms. At most half of `leaseMs`. */
  renewMs: number;
  /** This replica's name in the lease and the log. Empty: host name, process id and a random suffix. `HACKERPOT_REPLICA_ID` overrides it. */
  replicaId: string;
}

/**
 * The defaults: off, a 15 s lease renewed every 5 s.
 * @experimental
 */
export function defaultClusterConfig(): ClusterConfig {
  return { enabled: false, leaseMs: 15_000, renewMs: 5000, replicaId: "" };
}

/** `[cluster]`. Every bound refused rather than clamped. */
export function parseCluster(section: Section, redisConfigured: boolean): ClusterConfig {
  const d = defaultClusterConfig();
  const config: ClusterConfig = {
    enabled: section.boolean("enabled", d.enabled) ?? d.enabled,
    leaseMs: section.integer("lease_ms", d.leaseMs) ?? d.leaseMs,
    renewMs: section.integer("renew_ms", d.renewMs) ?? d.renewMs,
    replicaId: section.string("replica_id", d.replicaId) ?? d.replicaId,
  };
  const timing = leaseTimingProblem(config.leaseMs, config.renewMs);
  if (timing !== undefined) section.fail(timing.startsWith("renew_ms") ? "renew_ms" : "lease_ms", timing.replace(/^(lease_ms|renew_ms) /, ""));
  if (config.replicaId !== "") {
    const problem = replicaIdProblem(config.replicaId);
    if (problem !== undefined) section.fail("replica_id", problem);
  }
  if (config.enabled && !redisConfigured) section.fail("enabled", "needs [store.redis]: the lease and the shared paging groups live there, and replicas without a shared Redis have nothing to coordinate through");
  section.done();
  return config;
}

/**
 * The coordinator `[cluster]` describes: a Redis lease when it is on and a connection is given,
 * otherwise the single-replica no-op, which leads always. Not started: the service calls
 * `start()` once its jobs exist.
 * @experimental
 */
export function createClusterCoordinator(
  config: { cluster: ClusterConfig },
  redis: LeaseRedisClient | undefined,
  options: Pick<RedisLeaseCoordinatorOptions, "keyPrefix" | "onChange" | "onError"> = {},
): ClusterCoordinator {
  const c = config.cluster;
  if (!c.enabled || redis === undefined) return new SingleReplicaCoordinator(c.replicaId || undefined);
  return new RedisLeaseCoordinator({ client: redis, leaseMs: c.leaseMs, renewMs: c.renewMs, ...(c.replicaId !== "" ? { replicaId: c.replicaId } : {}), ...options });
}
