import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createManagementClient } from "../src/client/index.js";
import { Controller } from "../src/operator/controller.js";
import { KubeClient, parseJsonKubeconfig, resourcePath, type KubeObject } from "../src/operator/kube.js";
import { buildControllers, operatorCommand } from "../src/operator/index.js";
import { reconcileHoneytoken, reconcilePolicy, reconcileSensor, type OperatorContext } from "../src/operator/reconcilers.js";
import { CRDS, FINALIZER, TOKEN_ID_ANNOTATION } from "../src/operator/resources.js";
import { FakeKube } from "./fake-kube.js";
import { ADMIN_KEY, SECOND_ADMIN_KEY, startFixture, type ManagementFixture } from "./management-fixture.js";

/**
 * The operator against a fake API server (tests/fake-kube.ts) and real management servers.
 */

const CR = "apis/hackerpot.osqd.dev/v1alpha1";
const NS = "honeypots";
const b64 = (text: string): string => Buffer.from(text).toString("base64");

let kube: FakeKube;
let ctx: OperatorContext;
let fixtures: ManagementFixture[] = [];
const logs: Array<Record<string, unknown>> = [];

beforeEach(async () => {
  kube = new FakeKube();
  await kube.start();
  ctx = { kube: new KubeClient({ server: kube.url }), log: (event) => void logs.push(event) };
});
afterEach(async () => {
  await kube.stop();
  for (const fixture of fixtures) await fixture.close();
  fixtures = [];
});

function cr(plural: string, name: string, spec: unknown): KubeObject {
  return kube.put(CR, plural, { apiVersion: "hackerpot.osqd.dev/v1alpha1", kind: "x", metadata: { name, namespace: NS }, spec });
}
const fresh = (plural: string, name: string): KubeObject => kube.get(CR, NS, plural, name)!;

/** An external HoneypotSensor pointing at a real management server, with its key in a Secret. */
async function externalSensor(name: string, requireApproval: boolean): Promise<ManagementFixture> {
  const fixture = await startFixture({ requireApproval });
  fixtures.push(fixture);
  kube.put("api/v1", "secrets", { apiVersion: "v1", kind: "Secret", metadata: { name: `${name}-key`, namespace: NS }, data: { key: b64(ADMIN_KEY) } });
  cr("honeypotsensors", name, { external: { url: fixture.base, apiKeySecret: { name: `${name}-key`, key: "key" } } });
  return fixture;
}

describe("HoneypotSensor", () => {
  it("renders a Deployment, two Services, a ConfigMap and a generated key, owned by the sensor, and reports readiness", async () => {
    cr("honeypotsensors", "edge", { replicas: 2, config: '[logging]\nformat = "text"\n', serviceType: "LoadBalancer" });
    await reconcileSensor(ctx, fresh("honeypotsensors", "edge") as never);
    const deployment = kube.get("apis/apps/v1", NS, "deployments", "edge")!;
    const secret = kube.get("api/v1", NS, "secrets", "edge-management")!;
    const sensor = fresh("honeypotsensors", "edge");
    expect(deployment.metadata.ownerReferences?.[0]).toMatchObject({ kind: "HoneypotSensor", name: "edge", uid: sensor.metadata.uid, controller: true });
    const container = (deployment.spec as { template: { spec: { automountServiceAccountToken: boolean; containers: Array<{ env: Array<{ name: string; valueFrom?: unknown }> }> } } }).template.spec;
    expect(container.automountServiceAccountToken).toBe(false);
    expect(container.containers[0]!.env.find((entry) => entry.name === "MANAGEMENT_API_KEYS")?.valueFrom).toEqual({ secretKeyRef: { name: "edge-management", key: "api-key" } });
    expect(Buffer.from(secret.data!["api-key"]!, "base64").toString().length).toBeGreaterThanOrEqual(40);
    expect(kube.get("api/v1", NS, "configmaps", "edge")!.data!["hackerpot.toml"]).toContain('format = "text"');
    // The management port is on the internal Service only.
    const publicPorts = (kube.get("api/v1", NS, "services", "edge")!.spec as { type: string; ports: Array<{ name: string }> });
    expect(publicPorts.type).toBe("LoadBalancer");
    expect(publicPorts.ports.map((port) => port.name)).toEqual(["http"]);
    expect((kube.get("api/v1", NS, "services", "edge-management")!.spec as { type: string }).type).toBe("ClusterIP");
    const status = sensor.status as { conditions: Array<{ type: string; status: string; reason: string }>; managementUrl: string };
    expect(status.conditions.find((condition) => condition.type === "Ready")).toMatchObject({ status: "False", reason: "RollingOut" });
    expect(status.managementUrl).toBe("http://edge-management.honeypots.svc:9500");

    // The kubelet reports the pods ready; the next pass says so, and rewrites nothing.
    kube.put("apis/apps/v1", "deployments", { ...deployment, status: { readyReplicas: 2 } });
    const writes = kube.writes.length;
    await reconcileSensor(ctx, fresh("honeypotsensors", "edge") as never);
    expect((fresh("honeypotsensors", "edge").status as { conditions: Array<{ type: string; status: string }> }).conditions.find((c) => c.type === "Ready")?.status).toBe("True");
    expect(kube.writes.slice(writes).filter((write) => !write.endsWith("/status"))).toEqual([]);
    // The generated key is created once and never regenerated.
    expect(kube.get("api/v1", NS, "secrets", "edge-management")!.data).toEqual(secret.data);

    // A changed config rolls the pods through the checksum annotation.
    const before = (deployment.spec as { template: { metadata: { annotations: Record<string, string> } } }).template.metadata.annotations["checksum/config"];
    kube.put(CR, "honeypotsensors", { ...fresh("honeypotsensors", "edge"), spec: { replicas: 2, config: "[logging]\nformat = \"json\"\n" } });
    await reconcileSensor(ctx, fresh("honeypotsensors", "edge") as never);
    const after = (kube.get("apis/apps/v1", NS, "deployments", "edge")!.spec as { template: { metadata: { annotations: Record<string, string> } } }).template.metadata.annotations["checksum/config"];
    expect(after).not.toBe(before);
  });

  it("refuses an invalid spec in status rather than clamping it", async () => {
    cr("honeypotsensors", "bad", { replicas: -1 });
    await reconcileSensor(ctx, fresh("honeypotsensors", "bad") as never);
    expect((fresh("honeypotsensors", "bad").status as { conditions: Array<{ reason: string; message: string }> }).conditions[0]).toMatchObject({ reason: "InvalidSpec" });
    expect(kube.get("apis/apps/v1", NS, "deployments", "bad")).toBeUndefined();
  });

  it("reports an external sensor ready from its management API", async () => {
    await externalSensor("outside", false);
    await reconcileSensor(ctx, fresh("honeypotsensors", "outside") as never);
    expect((fresh("honeypotsensors", "outside").status as { conditions: Array<{ type: string; status: string }> }).conditions[0]).toMatchObject({ type: "Ready", status: "True" });
  });
});

describe("HoneypotPolicy", () => {
  const POLICY = { rules: [{ id: "block-proven", match: { certain: true }, respondWith: "block" }] };

  it("puts the policy live through /v1/policy/proposals, and does nothing more once it is live", async () => {
    const fixture = await externalSensor("s1", false);
    cr("honeypotpolicies", "strict", { sensors: ["s1"], policy: POLICY, reason: "from git" });
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    const status = fresh("honeypotpolicies", "strict").status as { sensors: Array<{ state: string; version: string }>; conditions: Array<{ type: string; status: string }> };
    expect(status.sensors[0]).toMatchObject({ name: "s1", state: "applied" });
    expect(status.conditions.find((condition) => condition.type === "Applied")?.status).toBe("True");
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    const versions = (await client.policy.versions()).versions.length;
    expect((await client.policy.version((await client.policy.versions()).live!)).reason).toBe("from git");
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    expect((await client.policy.versions()).versions.length).toBe(versions);
  });

  it("respects four-eyes: proposes, waits for a person to approve, never approves itself, and does not re-propose a rejection", async () => {
    const fixture = await externalSensor("s2", true);
    const second = createManagementClient({ url: fixture.base, apiKey: SECOND_ADMIN_KEY });
    cr("honeypotpolicies", "strict", { sensors: ["s2"], policy: POLICY });
    const result = await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    expect(result.requeueAfterMs).toBeGreaterThan(0);
    let status = fresh("honeypotpolicies", "strict").status as { sensors: Array<{ state: string; proposal: string }>; conditions: Array<{ type: string; status: string }> };
    expect(status.sensors[0]?.state).toBe("pending");
    expect(status.conditions.find((condition) => condition.type === "PendingApproval")?.status).toBe("True");
    // A second pass while it waits opens no second proposal.
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    expect((await second.policy.proposals()).proposals.filter((proposal) => proposal.status === "pending")).toHaveLength(1);
    await second.policy.approve(status.sensors[0]!.proposal);
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    status = fresh("honeypotpolicies", "strict").status as typeof status;
    expect(status.sensors[0]?.state).toBe("applied");

    // An edited policy is a new proposal; rejected, it stays rejected for that generation.
    kube.put(CR, "honeypotpolicies", { ...fresh("honeypotpolicies", "strict"), spec: { sensors: ["s2"], policy: { rules: [] } } });
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    const proposal = (fresh("honeypotpolicies", "strict").status as typeof status).sensors[0]!.proposal;
    await second.policy.reject(proposal, "not today");
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "strict") as never);
    expect((fresh("honeypotpolicies", "strict").status as { sensors: Array<{ state: string; message: string }> }).sensors[0]).toMatchObject({ state: "rejected", message: "not today" });
    expect((await second.policy.proposals()).proposals.filter((entry) => entry.status === "pending")).toHaveLength(0);
  });

  it("reports an invalid policy and a missing sensor in status", async () => {
    cr("honeypotpolicies", "invalid", { sensors: ["s1"], policy: { tarpitThreshold: 90, blockThreshold: 10 } });
    await reconcilePolicy(ctx, fresh("honeypotpolicies", "invalid") as never);
    expect((fresh("honeypotpolicies", "invalid").status as { conditions: Array<{ reason: string }> }).conditions[0]?.reason).toBe("InvalidSpec");
    cr("honeypotpolicies", "orphan", { sensors: ["nope"], policy: POLICY });
    const controller = new Controller({ kube: ctx.kube, resource: CRDS.policies, namespace: NS, reconcile: (object) => reconcilePolicy(ctx, object as never), log: ctx.log });
    await controller.process(`${NS}/orphan`);
    const conditions = (fresh("honeypotpolicies", "orphan").status as { conditions: Array<{ type: string; status: string; reason: string }> }).conditions;
    expect(conditions.find((condition) => condition.type === "Reconciled")).toMatchObject({ status: "False", reason: "SensorError" });
    expect((fresh("honeypotpolicies", "orphan").status as { sensors: Array<{ message: string }> }).sensors[0]?.message).toContain("no HoneypotSensor");
  });
});

describe("Honeytoken", () => {
  it("plants through /v1/honeytokens, keeps the material in a Secret, and retires the token through its finalizer", async () => {
    const fixture = await externalSensor("s3", false);
    cr("honeytokens", "deploy-key", { sensor: "s3", kind: "aws", location: "repo infra/.env", owner: "platform" });
    await reconcileHoneytoken(ctx, fresh("honeytokens", "deploy-key") as never);
    expect(fresh("honeytokens", "deploy-key").metadata.finalizers).toEqual([FINALIZER]);
    await reconcileHoneytoken(ctx, fresh("honeytokens", "deploy-key") as never);
    const status = fresh("honeytokens", "deploy-key").status as { id: string; secretName: string; fingerprint: string };
    expect(status.id).toMatch(/^ht_/);
    const secret = kube.get("api/v1", NS, "secrets", "deploy-key-material")!;
    expect(secret.metadata.annotations?.[TOKEN_ID_ANNOTATION]).toBe(status.id);
    expect(Buffer.from(secret.data!["aws_access_key_id"]!, "base64").toString()).toMatch(/^AKIA/);
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    expect((await client.honeytokens.get(status.id)).location).toBe("repo infra/.env");
    // A further pass plants nothing new.
    await reconcileHoneytoken(ctx, fresh("honeytokens", "deploy-key") as never);
    expect(await client.honeytokens.list()).toHaveLength(1);

    // kubectl delete: the finalizer holds the resource until the token is retired.
    await ctx.kube.request("DELETE", resourcePath(CRDS.honeytokens, NS, "deploy-key"));
    expect(fresh("honeytokens", "deploy-key").metadata.deletionTimestamp).toBeDefined();
    await reconcileHoneytoken(ctx, fresh("honeytokens", "deploy-key") as never);
    expect((await client.honeytokens.get(status.id)).status).toBe("retired");
    expect(kube.get(CR, NS, "honeytokens", "deploy-key")).toBeUndefined();
    expect(kube.get("api/v1", NS, "secrets", "deploy-key-material")).toBeUndefined();
  });

  it("adopts a token whose Secret was written before a crash, instead of planting a second", async () => {
    const fixture = await externalSensor("s4", false);
    const client = createManagementClient({ url: fixture.base, apiKey: ADMIN_KEY });
    const planted = await client.honeytokens.plant({ kind: "bearer", location: "ci" });
    cr("honeytokens", "ci", { sensor: "s4", kind: "bearer", location: "ci" });
    kube.put(CR, "honeytokens", { ...fresh("honeytokens", "ci"), metadata: { ...fresh("honeytokens", "ci").metadata, finalizers: [FINALIZER] } });
    kube.put("api/v1", "secrets", { apiVersion: "v1", kind: "Secret", metadata: { name: "ci-material", namespace: NS, annotations: { [TOKEN_ID_ANNOTATION]: planted.honeytoken.id } }, data: {} });
    await reconcileHoneytoken(ctx, fresh("honeytokens", "ci") as never);
    expect((fresh("honeytokens", "ci").status as { id: string }).id).toBe(planted.honeytoken.id);
    expect(await client.honeytokens.list()).toHaveLength(1);
  });
});

describe("the controller loop", () => {
  it("watches, plants on a new resource, and stops on abort", async () => {
    await externalSensor("s5", false);
    const controllers = buildControllers({ kube: { server: kube.url }, namespace: NS, log: (event) => void logs.push(event) });
    const abort = new AbortController();
    const running = Promise.all(controllers.map((controller) => controller.run(abort.signal)));
    await new Promise((resolve) => setTimeout(resolve, 100));
    cr("honeytokens", "watched", { sensor: "s5", kind: "url", location: "wiki" });
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && (fresh("honeytokens", "watched").status as { id?: string } | undefined)?.id === undefined) await new Promise((resolve) => setTimeout(resolve, 25));
    expect((fresh("honeytokens", "watched").status as { id?: string }).id).toMatch(/^ht_/);
    // Its own status writes do not make it loop.
    const passes = controllers.map((controller) => controller.passes);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(controllers.map((controller) => controller.passes)).toEqual(passes);
    abort.abort();
    await running;
  });

  it("runs once over everything with --once", async () => {
    cr("honeypotsensors", "once", {});
    expect(await operatorCommand(["--api-server", kube.url, "--namespace", NS, "--once"], {})).toBe(0);
    expect(kube.get("apis/apps/v1", NS, "deployments", "once")).toBeDefined();
    expect(await operatorCommand(["--api-server", kube.url, "--resync", "1s", "--once"], {})).toBe(2);
  });
});

describe("the API-server client", () => {
  it("reads a JSON kubeconfig and refuses what it cannot honour", () => {
    const config = parseJsonKubeconfig(
      JSON.stringify({
        "current-context": "dev",
        contexts: [{ name: "dev", context: { cluster: "c", user: "u", namespace: "hp" } }],
        clusters: [{ name: "c", cluster: { server: "https://k8s.example:6443/", "certificate-authority-data": b64("CA") } }],
        users: [{ name: "u", user: { token: "t0k" } }],
      }),
    );
    expect(config).toMatchObject({ server: "https://k8s.example:6443", token: "t0k", namespace: "hp" });
    expect(String(config.ca)).toBe("CA");
    expect(() => parseJsonKubeconfig("apiVersion: v1\nkind: Config\n")).toThrow(/not JSON/);
    expect(() =>
      parseJsonKubeconfig(JSON.stringify({ contexts: [{ name: "x", context: { cluster: "c", user: "u" } }], clusters: [{ name: "c", cluster: { server: "https://x", "insecure-skip-tls-verify": true } }], users: [] })),
    ).toThrow(/insecure/);
  });

  it("builds API paths for core, grouped and namespaced resources", () => {
    expect(resourcePath(CRDS.honeytokens, "ns", "t", "status")).toBe("/apis/hackerpot.osqd.dev/v1alpha1/namespaces/ns/honeytokens/t/status");
    expect(resourcePath({ group: "", version: "v1", plural: "secrets", kind: "Secret" }, undefined)).toBe("/api/v1/secrets");
  });
});
