/**
 * One reconcile pass per kind: read what is, compare with what the resource asks for, make one
 * step towards it, and write down in `status` what happened. Each pass is safe to repeat and
 * safe to interrupt anywhere: what it creates is found again on the next pass (by name, by the
 * live policy's hash, by the id annotation on a token's Secret) rather than created twice.
 */
import { randomBytes } from "node:crypto";
import { createManagementClient, ManagementApiError, type ManagementClient } from "../client/index.js";
import { draftSpec, policyHash } from "../policy/spec.js";
import { CORE, KubeError, type KubeClient, type KubeObject } from "./kube.js";
import {
  API_VERSION,
  CRDS,
  FINALIZER,
  managementSecretName,
  managementServiceName,
  renderSensor,
  sensorSpecProblem,
  setCondition,
  SPEC_HASH_ANNOTATION,
  TOKEN_ID_ANNOTATION,
  type Condition,
  type HoneypotSensorSpec,
  type Resource,
  type SecretKeyRef,
} from "./resources.js";

export interface OperatorContext {
  kube: KubeClient;
  log: (event: Record<string, unknown>) => void;
  /**
   * The management URL of a managed sensor, in place of its in-cluster Service address: for an
   * operator run outside the cluster during development (`--sensor-url name=url`).
   */
  sensorUrl?: (namespace: string, name: string) => string | undefined;
  /** Per-call timeout for the management API. Default 10 s. */
  managementTimeoutMs?: number;
  now?: () => Date;
}

/** What the controller does next with a resource. */
export interface ReconcileResult {
  /** Look again after this long even if nothing changes (a rollout, a pending approval). */
  requeueAfterMs?: number;
}

/** Waiting on something outside the operator: polled at this interval. */
const POLL_MS = 30_000;
/** Sensors one HoneypotPolicy may name. */
const MAX_POLICY_SENSORS = 64;

/** A missing or unusable dependency: reported in status, retried with backoff, never thrown past the controller as a crash. */
export class DependencyError extends Error {
  constructor(
    message: string,
    readonly reason: string,
  ) {
    super(message);
    this.name = "DependencyError";
  }
}

async function readSecretKey(ctx: OperatorContext, namespace: string, ref: SecretKeyRef): Promise<string> {
  const secret = await ctx.kube.get(CORE.secrets, namespace, ref.name);
  const value = secret?.data?.[ref.key];
  if (value === undefined) throw new DependencyError(`Secret ${namespace}/${ref.name} has no key "${ref.key}"`, "SecretMissing");
  return Buffer.from(value, "base64").toString("utf8").trim();
}

async function patchStatus(ctx: OperatorContext, resource: typeof CRDS[keyof typeof CRDS], object: KubeObject, status: Record<string, unknown>): Promise<void> {
  await ctx.kube.patch(resource, object.metadata.namespace!, object.metadata.name, { status: { ...status, observedGeneration: object.metadata.generation ?? 0 } }, "status");
}

function condition(object: KubeObject, type: string, ok: boolean, reason: string, message: string, now: Date): Condition[] {
  const status = (object.status ?? {}) as { conditions?: Condition[] };
  return setCondition(status.conditions, { type, status: ok ? "True" : "False", reason, message, observedGeneration: object.metadata.generation ?? 0 }, now);
}

// ---- HoneypotSensor ------------------------------------------------------------------

/** The key a managed sensor's API is reached with: the named Secret, or the generated one (created here once). */
async function ensureManagementKey(ctx: OperatorContext, sensor: Resource<HoneypotSensorSpec>): Promise<SecretKeyRef> {
  if (sensor.spec.managementKeySecret !== undefined) return sensor.spec.managementKeySecret;
  const ref = { name: managementSecretName(sensor.metadata.name), key: "api-key" };
  const namespace = sensor.metadata.namespace!;
  if ((await ctx.kube.get(CORE.secrets, namespace, ref.name)) !== undefined) return ref;
  try {
    await ctx.kube.create(CORE.secrets, namespace, {
      apiVersion: "v1",
      kind: "Secret",
      metadata: {
        name: ref.name,
        namespace,
        labels: { "app.kubernetes.io/instance": sensor.metadata.name, "app.kubernetes.io/managed-by": "hackerpot-operator" },
        ownerReferences: [{ apiVersion: API_VERSION, kind: "HoneypotSensor", name: sensor.metadata.name, uid: sensor.metadata.uid ?? "", controller: true, blockOwnerDeletion: true }],
      },
      type: "Opaque",
      data: { [ref.key]: Buffer.from(randomBytes(32).toString("base64url")).toString("base64") },
    });
  } catch (error) {
    // Created by an earlier pass that did not finish: that one is the key.
    if (!(error instanceof KubeError && error.status === 409)) throw error;
  }
  return ref;
}

/** Creates what is missing and rewrites what changed (by the spec-hash annotation). */
async function apply(ctx: OperatorContext, desired: KubeObject): Promise<KubeObject> {
  const resource = desired.kind === "Deployment" ? CORE.deployments : desired.kind === "Service" ? CORE.services : CORE.configMaps;
  const namespace = desired.metadata.namespace!;
  const current = await ctx.kube.get(resource, namespace, desired.metadata.name);
  if (current === undefined) return ctx.kube.create(resource, namespace, desired);
  if (current.metadata.annotations?.[SPEC_HASH_ANNOTATION] === desired.metadata.annotations?.[SPEC_HASH_ANNOTATION]) return current;
  const next: KubeObject = { ...desired, metadata: { ...desired.metadata, resourceVersion: current.metadata.resourceVersion! } };
  // A Service's clusterIP is assigned by the API server and cannot be changed by a replace.
  if (desired.kind === "Service") {
    const assigned = (current.spec as { clusterIP?: string } | undefined)?.clusterIP;
    if (assigned !== undefined) next.spec = { ...(desired.spec as object), clusterIP: assigned };
  }
  return ctx.kube.replace(resource, namespace, next);
}

export async function reconcileSensor(ctx: OperatorContext, sensor: Resource<HoneypotSensorSpec>): Promise<ReconcileResult> {
  const now = ctx.now?.() ?? new Date();
  const problem = sensorSpecProblem(sensor.spec ?? {});
  if (problem !== undefined) {
    await patchStatus(ctx, CRDS.sensors, sensor, { conditions: condition(sensor, "Ready", false, "InvalidSpec", problem, now) });
    return {};
  }
  if (sensor.spec.external !== undefined) {
    // Not run here: ready when its API answers /ready.
    const client = await sensorClient(ctx, sensor.metadata.namespace!, sensor.metadata.name);
    const ready = await client.ready().catch((error: Error) => ({ status: "unready" as const, checks: [], error: error.message }));
    const ok = ready.status === "ready";
    await patchStatus(ctx, CRDS.sensors, sensor, {
      managementUrl: sensor.spec.external.url,
      conditions: condition(sensor, "Ready", ok, ok ? "Ready" : "Unready", ok ? "the management API reports ready" : `the management API is not ready${"error" in ready ? `: ${ready.error}` : ""}`, now),
    });
    return ok ? {} : { requeueAfterMs: POLL_MS };
  }
  const keyRef = await ensureManagementKey(ctx, sensor);
  let deployment: KubeObject | undefined;
  for (const object of renderSensor(sensor, keyRef)) {
    const applied = await apply(ctx, object);
    if (object.kind === "Deployment") deployment = applied;
  }
  const wanted = sensor.spec.replicas ?? 1;
  const readyReplicas = ((deployment?.status ?? {}) as { readyReplicas?: number }).readyReplicas ?? 0;
  const ok = readyReplicas >= wanted;
  const port = sensor.spec.managementPort ?? 9500;
  await patchStatus(ctx, CRDS.sensors, sensor, {
    managementUrl: `http://${managementServiceName(sensor.metadata.name)}.${sensor.metadata.namespace}.svc:${port}`,
    readyReplicas,
    conditions: condition(sensor, "Ready", ok, ok ? "Ready" : "RollingOut", `${readyReplicas} of ${wanted} replicas ready`, now),
  });
  // A rollout is watched by polling the Deployment rather than watching it: one fewer watch,
  // and a sensor is not rolled out often.
  return ok ? {} : { requeueAfterMs: 10_000 };
}

/** A management client for a sensor named in the same namespace. */
export async function sensorClient(ctx: OperatorContext, namespace: string, name: string): Promise<ManagementClient> {
  const sensor = (await ctx.kube.get(CRDS.sensors, namespace, name)) as Resource<HoneypotSensorSpec> | undefined;
  if (sensor === undefined) throw new DependencyError(`no HoneypotSensor ${namespace}/${name}`, "SensorNotFound");
  const external = sensor.spec?.external;
  const timeoutMs = ctx.managementTimeoutMs ?? 10_000;
  if (external !== undefined) {
    const apiKey = await readSecretKey(ctx, namespace, external.apiKeySecret);
    const ca = external.caSecret !== undefined ? await readSecretKey(ctx, namespace, external.caSecret) : undefined;
    return createManagementClient({ url: external.url, apiKey, ca, timeoutMs, userAgent: "hackerpot-operator" });
  }
  const keyRef = sensor.spec?.managementKeySecret ?? { name: managementSecretName(name), key: "api-key" };
  const url = ctx.sensorUrl?.(namespace, name) ?? `http://${managementServiceName(name)}.${namespace}.svc:${sensor.spec?.managementPort ?? 9500}`;
  // The generated key is a flat api_keys entry, so the first one in a comma-separated value is used.
  const apiKey = (await readSecretKey(ctx, namespace, keyRef)).split(",")[0]!.trim();
  return createManagementClient({ url, apiKey, timeoutMs, userAgent: "hackerpot-operator" });
}

// ---- HoneypotPolicy ------------------------------------------------------------------

export interface HoneypotPolicySpec {
  /** HoneypotSensors in this namespace to apply the policy to. */
  sensors: string[];
  /** The policy, as the API's draft: `rules`, `blockThreshold`, `tarpitThreshold`, `preset`. */
  policy: Record<string, unknown>;
  /** Why, recorded on the version or the proposal. Default names this resource. */
  reason?: string;
}

/** Where one sensor stands with this policy. */
export interface PolicySensorStatus {
  name: string;
  state: "applied" | "pending" | "rejected" | "expired" | "error";
  /** The resource generation this entry is about. */
  generation: number;
  version?: string;
  proposal?: string;
  message?: string;
}

async function policyOnSensor(ctx: OperatorContext, policy: Resource<HoneypotPolicySpec>, name: string, hash: string, previous: PolicySensorStatus | undefined): Promise<PolicySensorStatus> {
  const generation = policy.metadata.generation ?? 0;
  const base = { name, generation };
  let client: ManagementClient;
  try {
    client = await sensorClient(ctx, policy.metadata.namespace!, name);
  } catch (error) {
    return { ...base, state: "error", message: (error as Error).message };
  }
  try {
    // Already live, whoever put it there: nothing to do.
    const { live } = await client.policy.versions({ limit: 1 });
    if (live !== null) {
      const version = await client.policy.version(live);
      if (version.hash === hash) return { ...base, state: "applied", version: version.id };
    }
    const { proposals } = await client.policy.proposals();
    const pending = proposals.find((proposal) => proposal.hash === hash && proposal.status === "pending");
    if (pending !== undefined) return { ...base, state: "pending", proposal: pending.id, message: `waiting for ${pending.approversMin - pending.approvals.length} more approval(s)` };
    // A proposal for this generation that people turned down stays turned down: proposing it
    // again on every pass would be the operator overruling four-eyes by persistence. A new
    // generation of the resource (an edited policy) is a new proposal.
    if (previous?.generation === generation && previous.proposal !== undefined) {
      const decided = proposals.find((proposal) => proposal.id === previous.proposal);
      if (decided !== undefined && (decided.status === "rejected" || decided.status === "expired")) {
        return { ...base, state: decided.status, proposal: decided.id, message: decided.decision?.note ?? `the proposal was ${decided.status}; edit the resource to propose again` };
      }
    }
    const reason = (policy.spec.reason ?? `HoneypotPolicy ${policy.metadata.namespace}/${policy.metadata.name} generation ${generation}`).slice(0, 500);
    const outcome = await client.policy.propose({ ...policy.spec.policy, reason });
    ctx.log({ kind: "operator-policy-submitted", policy: `${policy.metadata.namespace}/${policy.metadata.name}`, sensor: name, outcome: outcome.kind });
    return outcome.kind === "applied" ? { ...base, state: "applied", version: outcome.version.id } : { ...base, state: "pending", proposal: outcome.proposal.id, message: "waiting for approval" };
  } catch (error) {
    const message = error instanceof ManagementApiError && error.status === 404 ? "the sensor answered 404 on its policy routes: it is older than controlled policy changes" : (error as Error).message;
    return { ...base, state: "error", message, ...(previous?.proposal !== undefined ? { proposal: previous.proposal } : {}) };
  }
}

export async function reconcilePolicy(ctx: OperatorContext, policy: Resource<HoneypotPolicySpec>): Promise<ReconcileResult> {
  const now = ctx.now?.() ?? new Date();
  const sensors = policy.spec?.sensors ?? [];
  let hash: string;
  try {
    if (!Array.isArray(sensors) || sensors.length === 0 || sensors.length > MAX_POLICY_SENSORS) throw new Error(`sensors must name 1 to ${MAX_POLICY_SENSORS} HoneypotSensors`);
    hash = policyHash(draftSpec(policy.spec.policy ?? {}));
  } catch (error) {
    await patchStatus(ctx, CRDS.policies, policy, { conditions: condition(policy, "Applied", false, "InvalidSpec", (error as Error).message, now) });
    return {};
  }
  const previous = ((policy.status?.["sensors"] ?? []) as PolicySensorStatus[]).filter((entry) => typeof entry?.name === "string");
  const results: PolicySensorStatus[] = [];
  for (const name of [...new Set(sensors)]) results.push(await policyOnSensor(ctx, policy, name, hash, previous.find((entry) => entry.name === name)));
  const applied = results.every((entry) => entry.state === "applied");
  const pending = results.some((entry) => entry.state === "pending");
  const failed = results.filter((entry) => entry.state === "error" || entry.state === "rejected" || entry.state === "expired");
  let conditions = condition(policy, "Applied", applied, applied ? "Applied" : pending ? "PendingApproval" : "NotApplied", applied ? `live on ${results.length} sensor(s)` : results.map((entry) => `${entry.name}: ${entry.state}`).join(", "), now);
  conditions = setCondition(conditions, { type: "PendingApproval", status: pending ? "True" : "False", reason: pending ? "PendingApproval" : "NoneOpen", message: pending ? "a proposal is waiting for approval" : "", observedGeneration: policy.metadata.generation ?? 0 }, now);
  await patchStatus(ctx, CRDS.policies, policy, { hash, sensors: results, conditions });
  if (failed.some((entry) => entry.state === "error")) throw new DependencyError(failed.map((entry) => `${entry.name}: ${entry.message ?? entry.state}`).join("; "), "SensorError");
  return pending ? { requeueAfterMs: POLL_MS } : {};
}

// ---- Honeytoken ----------------------------------------------------------------------

export interface HoneytokenSpec {
  /** The HoneypotSensor whose registry watches the token. */
  sensor: string;
  kind: "aws" | "database" | "bearer" | "url" | "hostname" | "document";
  location?: string;
  owner?: string;
  system?: string;
  tags?: string[];
  expires?: string;
  format?: "html" | "docx";
  title?: string;
  engine?: "postgres" | "mysql";
  database?: string;
  prefix?: string;
  /** The Secret the material is written to. Default `<name>-material`. */
  secretName?: string;
}

const secretKey = (name: string): string => name.replace(/[^-._a-zA-Z0-9]/g, "_").slice(0, 253) || "value";

async function removeFinalizer(ctx: OperatorContext, token: Resource<HoneytokenSpec>): Promise<void> {
  const finalizers = (token.metadata.finalizers ?? []).filter((entry) => entry !== FINALIZER);
  // With the resourceVersion, so a concurrent change is a 409 and a retry rather than lost.
  await ctx.kube.patch(CRDS.honeytokens, token.metadata.namespace!, token.metadata.name, { metadata: { finalizers, resourceVersion: token.metadata.resourceVersion } });
}

export async function reconcileHoneytoken(ctx: OperatorContext, token: Resource<HoneytokenSpec>): Promise<ReconcileResult> {
  const now = ctx.now?.() ?? new Date();
  const namespace = token.metadata.namespace!;
  const id = typeof token.status?.["id"] === "string" ? (token.status["id"] as string) : undefined;
  if (token.metadata.deletionTimestamp !== undefined) {
    if (!(token.metadata.finalizers ?? []).includes(FINALIZER)) return {};
    if (id !== undefined) {
      try {
        const client = await sensorClient(ctx, namespace, token.spec.sensor);
        await client.honeytokens.retire(id);
        ctx.log({ kind: "operator-honeytoken-retired", honeytoken: `${namespace}/${token.metadata.name}`, id });
      } catch (error) {
        // Already gone from the registry: nothing left to retire. Anything else is retried, so a
        // token is never left watched-but-forgotten because the sensor was briefly down.
        if (!(error instanceof ManagementApiError && error.status === 404)) throw error;
      }
    }
    await removeFinalizer(ctx, token);
    return {};
  }
  if (!(token.metadata.finalizers ?? []).includes(FINALIZER)) {
    await ctx.kube.patch(CRDS.honeytokens, namespace, token.metadata.name, { metadata: { finalizers: [...(token.metadata.finalizers ?? []), FINALIZER], resourceVersion: token.metadata.resourceVersion } });
    // The patch is a change the watch delivers; the next pass plants.
    return {};
  }
  const secretName = token.spec.secretName ?? `${token.metadata.name}-material`;
  const client = await sensorClient(ctx, namespace, token.spec.sensor);
  if (id !== undefined) {
    const view = await client.honeytokens.get(id).catch((error: unknown) => {
      if (error instanceof ManagementApiError && error.status === 404) return undefined;
      throw error;
    });
    const planted = token.status?.["plantedGeneration"];
    const drifted = planted !== undefined && planted !== token.metadata.generation;
    const conditions = condition(
      token,
      "Planted",
      view !== undefined && view.status !== "retired",
      view === undefined ? "Missing" : view.status === "retired" ? "Retired" : "Planted",
      view === undefined
        ? "the sensor's registry no longer has this token; delete and recreate the resource to plant a new one"
        : drifted
          ? "planted; a token cannot change once planted, so spec changes since are not applied (delete and recreate to plant a new one)"
          : `${view.status}, ${view.uses} use(s)`,
      now,
    );
    await patchStatus(ctx, CRDS.honeytokens, token, { ...(token.status ?? {}), id, conditions, ...(view !== undefined ? { tokenStatus: view.status, uses: view.uses } : {}) });
    return {};
  }
  // A pass that planted and wrote the Secret but died before recording the id: adopt it.
  const existing = await ctx.kube.get(CORE.secrets, namespace, secretName);
  const adopted = existing?.metadata.annotations?.[TOKEN_ID_ANNOTATION];
  if (adopted !== undefined) {
    await patchStatus(ctx, CRDS.honeytokens, token, { id: adopted, secretName, plantedGeneration: token.metadata.generation ?? 0, conditions: condition(token, "Planted", true, "Planted", "recovered from the material Secret", now) });
    return {};
  }
  if (existing !== undefined) throw new DependencyError(`Secret ${namespace}/${secretName} exists and was not written by this operator; name another in spec.secretName`, "SecretConflict");
  const { sensor: _sensor, secretName: _secretName, ...request } = token.spec;
  const created = await client.honeytokens.plant(request);
  const data: Record<string, string> = {};
  for (const [name, value] of Object.entries(created.material)) data[secretKey(name)] = Buffer.from(value).toString("base64");
  data["snippet"] = Buffer.from(created.snippet).toString("base64");
  if (created.file !== undefined) data[secretKey(created.file.name)] = created.file.base64;
  // The material exists only in this answer: write it down before anything else can fail.
  await ctx.kube.create(CORE.secrets, namespace, {
    apiVersion: "v1",
    kind: "Secret",
    metadata: {
      name: secretName,
      namespace,
      annotations: { [TOKEN_ID_ANNOTATION]: created.honeytoken.id },
      labels: { "app.kubernetes.io/managed-by": "hackerpot-operator" },
      ownerReferences: [{ apiVersion: API_VERSION, kind: "Honeytoken", name: token.metadata.name, uid: token.metadata.uid ?? "", controller: true, blockOwnerDeletion: true }],
    },
    type: "Opaque",
    data,
  });
  ctx.log({ kind: "operator-honeytoken-planted", honeytoken: `${namespace}/${token.metadata.name}`, id: created.honeytoken.id, fingerprint: created.honeytoken.fingerprint });
  await patchStatus(ctx, CRDS.honeytokens, token, {
    id: created.honeytoken.id,
    fingerprint: created.honeytoken.fingerprint,
    secretName,
    plantedGeneration: token.metadata.generation ?? 0,
    tokenStatus: created.honeytoken.status,
    uses: created.honeytoken.uses,
    conditions: condition(token, "Planted", true, "Planted", `material in Secret ${secretName}`, now),
  });
  return {};
}
