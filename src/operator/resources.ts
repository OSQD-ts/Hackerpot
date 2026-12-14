/**
 * The operator's custom resources and what a `HoneypotSensor` renders to.
 *
 * Three kinds in the group `hackerpot.osqd.dev`, version `v1alpha1` (the CRDs are in
 * deploy/operator/crds/):
 *
 * - `HoneypotSensor` — a sensor: a Deployment, the attacker-facing Service, an internal
 *   management Service, the config in a ConfigMap and, unless one is named, a generated
 *   management key in a Secret, all owned by the resource so deleting it deletes them. Or,
 *   with `spec.external`, a sensor running elsewhere that the operator only talks to.
 * - `HoneypotPolicy` — a response policy for some sensors, applied through
 *   `POST /v1/policy/proposals`, so four-eyes approval applies to it as to anybody else.
 * - `Honeytoken` — a token planted through `POST /v1/honeytokens`, its material kept in a
 *   Secret, retired through a finalizer when the resource is deleted.
 *
 * The rendered Deployment follows the Helm chart's choices (non-root, read-only root file
 * system, no service-account token in the attacked pod, probes on `/health` and `/ready`), and
 * keeps the management port off the attacker-facing Service.
 */
import { createHash } from "node:crypto";
import { VERSION } from "../version.js";
import type { KubeObject, KubeResource } from "./kube.js";

export const GROUP = "hackerpot.osqd.dev";
export const API_VERSION = `${GROUP}/v1alpha1`;
/** Retires a planted token before its resource goes. */
export const FINALIZER = `${GROUP}/retire`;
/** On every rendered object: the hash of what it was rendered from, so an unchanged one is not rewritten. */
export const SPEC_HASH_ANNOTATION = `${GROUP}/spec-hash`;
/** On a honeytoken's Secret: the token id, so a crash between planting and recording it is recovered. */
export const TOKEN_ID_ANNOTATION = `${GROUP}/token-id`;

export const CRDS = {
  sensors: { group: GROUP, version: "v1alpha1", plural: "honeypotsensors", kind: "HoneypotSensor" },
  policies: { group: GROUP, version: "v1alpha1", plural: "honeypotpolicies", kind: "HoneypotPolicy" },
  honeytokens: { group: GROUP, version: "v1alpha1", plural: "honeytokens", kind: "Honeytoken" },
} as const satisfies Record<string, KubeResource>;

/** A reference to one key of a Secret in the resource's namespace. */
export interface SecretKeyRef {
  name: string;
  key: string;
}

export interface HoneypotSensorSpec {
  /** Default: this operator's own version of the published image. */
  image?: string;
  replicas?: number;
  /** The sensor's hackerpot.toml. The operator sets the listeners through the environment. */
  config?: string;
  /** The HTTP honeypot's container port. Default 4004. */
  honeypotPort?: number;
  /** The attacker-facing Service's port. Default 80. */
  servicePort?: number;
  /** Default ClusterIP: exposing a honeypot to the internet is a decision to write down. */
  serviceType?: "ClusterIP" | "NodePort" | "LoadBalancer";
  /** The management listener's port. Default 9500. Only on the internal Service. */
  managementPort?: number;
  /** The management key. Unset: the operator generates one in `<name>-management`. */
  managementKeySecret?: SecretKeyRef;
  resources?: Record<string, unknown>;
  /** A sensor the operator does not run: only its management API is used. */
  external?: { url: string; apiKeySecret: SecretKeyRef; caSecret?: SecretKeyRef };
}

export interface Condition {
  type: string;
  status: "True" | "False" | "Unknown";
  reason: string;
  message: string;
  lastTransitionTime: string;
  observedGeneration?: number;
}

export type Resource<Spec> = KubeObject & { spec: Spec; status?: Record<string, unknown> & { conditions?: Condition[] } };

/** `conditions` with one condition set, its transition time kept when its status did not change. */
export function setCondition(conditions: readonly Condition[] | undefined, next: Omit<Condition, "lastTransitionTime">, now = new Date()): Condition[] {
  const previous = conditions?.find((condition) => condition.type === next.type);
  const lastTransitionTime = previous !== undefined && previous.status === next.status ? previous.lastTransitionTime : now.toISOString();
  return [...(conditions ?? []).filter((condition) => condition.type !== next.type), { ...next, lastTransitionTime }];
}

/** A short stable hash of anything JSON. */
export function hashOf(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 16);
}

/** Refuses a spec the rendered objects would not honour, rather than clamping it. */
export function sensorSpecProblem(spec: HoneypotSensorSpec): string | undefined {
  const port = (name: string, value: number | undefined): string | undefined =>
    value === undefined || (Number.isInteger(value) && value >= 1 && value <= 65535) ? undefined : `${name} must be a port from 1 to 65535, got ${value}`;
  if (spec.replicas !== undefined && (!Number.isInteger(spec.replicas) || spec.replicas < 0 || spec.replicas > 100)) return `replicas must be a whole number from 0 to 100, got ${spec.replicas}`;
  if (spec.config !== undefined && Buffer.byteLength(spec.config) > 512 * 1024) return "config is larger than 512 KiB";
  if (spec.external !== undefined && !/^https?:\/\//.test(spec.external.url)) return "external.url must be an http:// or https:// URL";
  return port("honeypotPort", spec.honeypotPort) ?? port("servicePort", spec.servicePort) ?? port("managementPort", spec.managementPort);
}

const labelsFor = (name: string): Record<string, string> => ({ "app.kubernetes.io/name": "hackerpot", "app.kubernetes.io/instance": name, "app.kubernetes.io/managed-by": "hackerpot-operator" });

function owned(sensor: Resource<HoneypotSensorSpec>, apiVersion: string, kind: string, name: string, body: Record<string, unknown>): KubeObject {
  const object: KubeObject = {
    apiVersion,
    kind,
    metadata: {
      name,
      namespace: sensor.metadata.namespace!,
      labels: labelsFor(sensor.metadata.name),
      ownerReferences: [{ apiVersion: API_VERSION, kind: "HoneypotSensor", name: sensor.metadata.name, uid: sensor.metadata.uid ?? "", controller: true, blockOwnerDeletion: true }],
    },
    ...body,
  };
  object.metadata.annotations = { [SPEC_HASH_ANNOTATION]: hashOf(body) };
  return object;
}

/** The generated key's Secret name. */
export const managementSecretName = (sensor: string): string => `${sensor}-management`;
/** The internal Service carrying only the management port. */
export const managementServiceName = (sensor: string): string => `${sensor}-management`;

/**
 * What a managed sensor renders to: ConfigMap, Deployment, the honeypot Service and the
 * management Service. The generated key's Secret is created separately, once, because its
 * content is random and must not be re-rendered on every pass.
 */
export function renderSensor(sensor: Resource<HoneypotSensorSpec>, keyRef: SecretKeyRef): KubeObject[] {
  const name = sensor.metadata.name;
  const spec = sensor.spec;
  const honeypotPort = spec.honeypotPort ?? 4004;
  const managementPort = spec.managementPort ?? 9500;
  const config = spec.config ?? "[logging]\nformat = \"json\"\n";
  const labels = labelsFor(name);
  const configMap = owned(sensor, "v1", "ConfigMap", name, { data: { "hackerpot.toml": config } });
  const deployment = owned(sensor, "apps/v1", "Deployment", name, {
    spec: {
      replicas: spec.replicas ?? 1,
      selector: { matchLabels: { "app.kubernetes.io/name": "hackerpot", "app.kubernetes.io/instance": name } },
      template: {
        metadata: { labels, annotations: { "checksum/config": hashOf(config) } },
        spec: {
          // The attacked pod never talks to the Kubernetes API: no token for a shell to find.
          automountServiceAccountToken: false,
          // uid 65532 is the distroless image's `nonroot` user, the owner of its /data (see Dockerfile).
          securityContext: { runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, fsGroupChangePolicy: "OnRootMismatch", seccompProfile: { type: "RuntimeDefault" } },
          containers: [
            {
              name: "hackerpot",
              image: spec.image ?? `ghcr.io/osqd-ts/hackerpot:${VERSION}`,
              securityContext: { allowPrivilegeEscalation: false, privileged: false, runAsNonRoot: true, readOnlyRootFilesystem: true, capabilities: { drop: ["ALL"] } },
              env: [
                { name: "HACKERPOT_CONFIG", value: "/etc/hackerpot/hackerpot.toml" },
                { name: "HOST", value: "0.0.0.0" },
                { name: "PORT", value: String(honeypotPort) },
                { name: "HIT_LOG", value: "/data/hits.jsonl" },
                { name: "MANAGEMENT_HOST", value: "0.0.0.0" },
                { name: "MANAGEMENT_PORT", value: String(managementPort) },
                { name: "MANAGEMENT_API_KEYS", valueFrom: { secretKeyRef: { name: keyRef.name, key: keyRef.key } } },
              ],
              ports: [
                { name: "http", containerPort: honeypotPort, protocol: "TCP" },
                { name: "management", containerPort: managementPort, protocol: "TCP" },
              ],
              livenessProbe: { httpGet: { path: "/health", port: "management" }, periodSeconds: 10, timeoutSeconds: 3, failureThreshold: 3 },
              readinessProbe: { httpGet: { path: "/ready", port: "management" }, periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 2 },
              resources: spec.resources ?? { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "512Mi" } },
              volumeMounts: [
                { name: "config", mountPath: "/etc/hackerpot", readOnly: true },
                // The one writable place: file paths in the config (the hit log, a file
                // registry or history) belong under /data. An emptyDir, so they last as long as
                // the pod; a store that must outlive it is Redis or Elasticsearch.
                { name: "data", mountPath: "/data" },
                { name: "tmp", mountPath: "/tmp" },
              ],
            },
          ],
          volumes: [
            { name: "config", configMap: { name } },
            { name: "data", emptyDir: { sizeLimit: "1Gi" } },
            { name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "16Mi" } },
          ],
        },
      },
    },
  });
  const service = owned(sensor, "v1", "Service", name, {
    spec: { type: spec.serviceType ?? "ClusterIP", selector: deploymentSelector(name), ports: [{ name: "http", port: spec.servicePort ?? 80, targetPort: "http", protocol: "TCP" }] },
  });
  const management = owned(sensor, "v1", "Service", managementServiceName(name), {
    spec: { type: "ClusterIP", selector: deploymentSelector(name), ports: [{ name: "management", port: managementPort, targetPort: "management", protocol: "TCP" }] },
  });
  return [configMap, deployment, service, management];
}

const deploymentSelector = (name: string): Record<string, string> => ({ "app.kubernetes.io/name": "hackerpot", "app.kubernetes.io/instance": name });
