/**
 * `hackerpot operator`: the Kubernetes operator for `HoneypotSensor`, `HoneypotPolicy` and
 * `Honeytoken` resources. See docs/integration/operator.md; the CRDs, RBAC and Deployment are in
 * deploy/operator/.
 *
 * One process, three controllers, sharing one API-server client. Run one replica: there is no
 * leader election, and two operators would each plant a token for the same resource. The
 * Deployment in deploy/operator/ uses the `Recreate` strategy for that reason.
 */
import { parseDuration } from "../config/reader.js";
import { Controller, CONTROLLED } from "./controller.js";
import { KubeClient, loadKubeConfig, type KubeConfig, type KubeObject } from "./kube.js";
import { reconcileHoneytoken, reconcilePolicy, reconcileSensor, type HoneypotPolicySpec, type HoneytokenSpec, type OperatorContext } from "./reconcilers.js";
import { CRDS, type HoneypotSensorSpec, type Resource } from "./resources.js";

export { Controller } from "./controller.js";
export { KubeClient, KubeError, loadKubeConfig, parseJsonKubeconfig } from "./kube.js";
export { reconcileHoneytoken, reconcilePolicy, reconcileSensor } from "./reconcilers.js";
export { API_VERSION, CRDS, FINALIZER, GROUP, renderSensor } from "./resources.js";

export interface OperatorOptions {
  kube: KubeConfig;
  /** One namespace, or every namespace when unset. */
  namespace?: string | undefined;
  resyncMs?: number;
  /** Reconcile everything once and return, instead of watching. */
  once?: boolean;
  sensorUrls?: Record<string, string>;
  log?: (event: Record<string, unknown>) => void;
  signal?: AbortSignal;
}

const defaultLog = (event: Record<string, unknown>): void => {
  process.stdout.write(`${JSON.stringify({ ts: new Date().toISOString(), ...event })}\n`);
};

/** Builds the three controllers over one client. */
export function buildControllers(options: OperatorOptions): Controller[] {
  const kube = new KubeClient(options.kube);
  const log = options.log ?? defaultLog;
  const urls = options.sensorUrls ?? {};
  const ctx: OperatorContext = { kube, log, sensorUrl: (namespace, name) => urls[`${namespace}/${name}`] ?? urls[name] };
  const reconcilers: Record<string, (object: KubeObject) => Promise<{ requeueAfterMs?: number }>> = {
    [CRDS.sensors.kind]: (object) => reconcileSensor(ctx, object as Resource<HoneypotSensorSpec>),
    [CRDS.policies.kind]: (object) => reconcilePolicy(ctx, object as Resource<HoneypotPolicySpec>),
    [CRDS.honeytokens.kind]: (object) => reconcileHoneytoken(ctx, object as Resource<HoneytokenSpec>),
  };
  return CONTROLLED.map((resource) => new Controller({ kube, resource, namespace: options.namespace, reconcile: reconcilers[resource.kind]!, ...(options.resyncMs !== undefined ? { resyncMs: options.resyncMs } : {}), log }));
}

/** Runs the operator until `signal` aborts (or once, with `once`). */
export async function runOperator(options: OperatorOptions): Promise<void> {
  const controllers = buildControllers(options);
  const log = options.log ?? defaultLog;
  log({ kind: "operator-start", namespace: options.namespace ?? "(all)", server: options.kube.server, once: options.once === true });
  if (options.once) {
    // Sensors first: a policy or a token names a sensor, which should exist by then.
    for (const controller of controllers) await controller.runOnce();
    return;
  }
  const signal = options.signal ?? new AbortController().signal;
  await Promise.all(controllers.map((controller) => controller.run(signal)));
}

export const OPERATOR_USAGE = `operator options (hackerpot operator)
  --namespace <ns>        Watch one namespace (env: WATCH_NAMESPACE). Default: every namespace.
  --kubeconfig <file>     A kubeconfig written as JSON (kubectl config view --raw --minify -o json).
                          Default: the cluster the operator runs in, else KUBECONFIG.
  --api-server <url>      Talk to this API server with no credentials (kubectl proxy).
  --resync <duration>     List everything again this often. Default 5m.
  --sensor-url <name>=<url>
                          Reach a managed sensor's API here instead of its Service address
                          (an operator run outside the cluster). Repeat for each.
  --once                  Reconcile every resource once and exit.`;

function take(argv: string[], name: string): string | undefined {
  const index = argv.findIndex((arg) => arg === `--${name}` || arg.startsWith(`--${name}=`));
  if (index === -1) return undefined;
  const arg = argv[index]!;
  if (arg.includes("=")) {
    argv.splice(index, 1);
    return arg.slice(arg.indexOf("=") + 1);
  }
  const value = argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name}: expects a value`);
  argv.splice(index, 2);
  return value;
}

/** `hackerpot operator [options]`. Resolves to the exit code; runs until SIGTERM otherwise. */
export async function operatorCommand(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const args = [...argv];
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${OPERATOR_USAGE}\n`);
    return 0;
  }
  try {
    const namespace = take(args, "namespace") ?? (env["WATCH_NAMESPACE"] || undefined);
    const kubeconfig = take(args, "kubeconfig");
    const apiServer = take(args, "api-server");
    const resync = take(args, "resync");
    const sensorUrls: Record<string, string> = {};
    for (let value = take(args, "sensor-url"); value !== undefined; value = take(args, "sensor-url")) {
      const eq = value.indexOf("=");
      if (eq <= 0) throw new Error(`--sensor-url expects <name>=<url>, got "${value}"`);
      sensorUrls[value.slice(0, eq)] = value.slice(eq + 1);
    }
    const once = args.includes("--once");
    const rest = args.filter((arg) => arg !== "--once");
    if (rest.length > 0) throw new Error(`unknown argument "${rest[0]}"`);
    let resyncMs: number | undefined;
    if (resync !== undefined) {
      const seconds = parseDuration(resync);
      if (seconds === undefined || seconds < 10 || seconds > 86_400) throw new Error(`--resync must be from 10s to 24h, got "${resync}"`);
      resyncMs = seconds * 1000;
    }
    const kube = loadKubeConfig({ kubeconfig, apiServer, env });
    const controller = new AbortController();
    const stop = (): void => controller.abort();
    process.once("SIGTERM", stop);
    process.once("SIGINT", stop);
    try {
      await runOperator({ kube, namespace, once, sensorUrls, signal: controller.signal, ...(resyncMs !== undefined ? { resyncMs } : {}) });
    } finally {
      process.off("SIGTERM", stop);
      process.off("SIGINT", stop);
    }
    return 0;
  } catch (error) {
    process.stderr.write(`hackerpot operator: ${(error as Error).message}\n`);
    return 2;
  }
}
