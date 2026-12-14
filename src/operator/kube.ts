/**
 * The few Kubernetes API calls the operator makes, over HTTPS with no client library.
 *
 * In a cluster it authenticates as its service account: the token and CA mounted under
 * `/var/run/secrets/kubernetes.io/serviceaccount`, the API server from
 * `KUBERNETES_SERVICE_HOST`/`_PORT`. The token is re-read before each request, because the
 * kubelet rotates projected tokens in place and a token read once at start expires within the
 * hour. Outside a cluster, for development, it reads a kubeconfig written as JSON
 * (`kubectl config view --raw --minify -o json`) or talks to `kubectl proxy` with no
 * credentials (`--api-server http://127.0.0.1:8001`). A YAML kubeconfig is refused with that
 * advice rather than parsed: YAML would be a dependency, for a development convenience.
 *
 * Bounded: every call has a timeout and an answer ceiling; a watch stream's events are split
 * on newlines with a per-event ceiling, so a server sending one endless line cannot grow the
 * buffer without limit.
 */
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { homedir } from "node:os";
import { join } from "node:path";
import { send, type TlsMaterial } from "../client/transport.js";

const SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount";
/** Per-call timeout. */
const CALL_TIMEOUT_MS = 30_000;
/** Largest answer a call reads: a list of a few thousand custom resources fits well inside. */
const MAX_ANSWER_BYTES = 32 * 1024 * 1024;
/** Largest single watch event. An object is limited to 1.5 MiB by etcd; this leaves room. */
const MAX_EVENT_BYTES = 4 * 1024 * 1024;
/** How long the API server holds one watch open before the operator re-watches. */
const WATCH_TIMEOUT_SECONDS = 300;

/** Where and how to reach the API server. */
export interface KubeConfig extends TlsMaterial {
  server: string;
  /** A bearer token, or a function re-reading one (a rotated service-account token). */
  token?: string | (() => string) | undefined;
  /** The namespace the credentials belong to, when known. */
  namespace?: string | undefined;
}

/** A resource type: where its objects live in the API. */
export interface KubeResource {
  group: string;
  version: string;
  plural: string;
  kind: string;
}

export const CORE = {
  configMaps: { group: "", version: "v1", plural: "configmaps", kind: "ConfigMap" },
  secrets: { group: "", version: "v1", plural: "secrets", kind: "Secret" },
  services: { group: "", version: "v1", plural: "services", kind: "Service" },
  deployments: { group: "apps", version: "v1", plural: "deployments", kind: "Deployment" },
} as const satisfies Record<string, KubeResource>;

/** The metadata the operator reads and writes. */
export interface ObjectMeta {
  name: string;
  namespace?: string;
  uid?: string;
  resourceVersion?: string;
  generation?: number;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
  finalizers?: string[];
  deletionTimestamp?: string;
  ownerReferences?: Array<{ apiVersion: string; kind: string; name: string; uid: string; controller?: boolean; blockOwnerDeletion?: boolean }>;
}

export interface KubeObject {
  apiVersion?: string;
  kind?: string;
  metadata: ObjectMeta;
  spec?: unknown;
  status?: unknown;
  data?: Record<string, string>;
  [key: string]: unknown;
}

export interface WatchEvent {
  type: "ADDED" | "MODIFIED" | "DELETED" | "BOOKMARK" | "ERROR";
  object: KubeObject & { code?: number };
}

/** A refusal from the API server. `status` is its HTTP status (409 conflict, 410 gone…). */
export class KubeError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "KubeError";
  }
}

/**
 * The API server the operator talks to: `apiServer` (kubectl proxy) if given, else the cluster
 * it runs in, else a JSON kubeconfig from `kubeconfig`, `KUBECONFIG` or `~/.kube/config`.
 */
export function loadKubeConfig(options: { kubeconfig?: string | undefined; apiServer?: string | undefined; env?: NodeJS.ProcessEnv } = {}): KubeConfig {
  const env = options.env ?? process.env;
  if (options.apiServer !== undefined) return { server: options.apiServer.replace(/\/+$/, "") };
  if (options.kubeconfig === undefined && env["KUBERNETES_SERVICE_HOST"] !== undefined) {
    const host = env["KUBERNETES_SERVICE_HOST"]!;
    const port = env["KUBERNETES_SERVICE_PORT"] ?? "443";
    let namespace: string | undefined;
    try {
      namespace = readFileSync(join(SERVICE_ACCOUNT, "namespace"), "utf8").trim();
    } catch {
      namespace = undefined;
    }
    return {
      server: `https://${host.includes(":") ? `[${host}]` : host}:${port}`,
      ca: readFileSync(join(SERVICE_ACCOUNT, "ca.crt")),
      token: () => readFileSync(join(SERVICE_ACCOUNT, "token"), "utf8").trim(),
      namespace,
    };
  }
  const path = options.kubeconfig ?? env["KUBECONFIG"]?.split(":")[0] ?? join(homedir(), ".kube", "config");
  return parseJsonKubeconfig(readFileSync(path, "utf8"), path);
}

/** Reads the current context of a kubeconfig written as JSON. */
export function parseJsonKubeconfig(text: string, path = "kubeconfig"): KubeConfig {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error(`${path} is not JSON. Write one with \`kubectl config view --raw --minify -o json > kubeconfig.json\`, or run \`kubectl proxy\` and pass --api-server http://127.0.0.1:8001`);
  }
  type Named<T> = Array<{ name: string } & T>;
  const contexts = (doc["contexts"] ?? []) as Named<{ context: { cluster: string; user: string; namespace?: string } }>;
  const current = contexts.find((entry) => entry.name === doc["current-context"]) ?? contexts[0];
  if (current === undefined) throw new Error(`${path} has no context`);
  const cluster = ((doc["clusters"] ?? []) as Named<{ cluster: Record<string, string> }>).find((entry) => entry.name === current.context.cluster)?.cluster;
  const user = ((doc["users"] ?? []) as Named<{ user: Record<string, string> }>).find((entry) => entry.name === current.context.user)?.user ?? {};
  if (cluster?.["server"] === undefined) throw new Error(`${path}: the context's cluster has no server`);
  if (cluster["insecure-skip-tls-verify"] !== undefined) throw new Error(`${path}: insecure-skip-tls-verify is not supported; give the cluster's certificate-authority-data`);
  const b64 = (value: string | undefined): Buffer | undefined => (value === undefined ? undefined : Buffer.from(value, "base64"));
  const file = (value: string | undefined): Buffer | undefined => (value === undefined ? undefined : readFileSync(value));
  if (user["exec"] !== undefined || user["auth-provider"] !== undefined) throw new Error(`${path}: exec and auth-provider credentials are not supported; use a token, a client certificate, or kubectl proxy`);
  return {
    server: cluster["server"].replace(/\/+$/, ""),
    ca: b64(cluster["certificate-authority-data"]) ?? file(cluster["certificate-authority"]),
    cert: b64(user["client-certificate-data"]) ?? file(user["client-certificate"]),
    key: b64(user["client-key-data"]) ?? file(user["client-key"]),
    token: user["token"],
    namespace: current.context.namespace,
  };
}

/** The API path of a resource type, a namespace (or all) and optionally one object. */
export function resourcePath(resource: KubeResource, namespace: string | undefined, name?: string, subresource?: string): string {
  const root = resource.group === "" ? `/api/${resource.version}` : `/apis/${resource.group}/${resource.version}`;
  const ns = namespace === undefined ? "" : `/namespaces/${encodeURIComponent(namespace)}`;
  return `${root}${ns}/${resource.plural}${name === undefined ? "" : `/${encodeURIComponent(name)}`}${subresource === undefined ? "" : `/${subresource}`}`;
}

/** A thin client: one method per verb the operator uses. */
export class KubeClient {
  constructor(readonly config: KubeConfig) {}

  private headers(contentType?: string): Record<string, string> {
    const headers: Record<string, string> = { accept: "application/json", "user-agent": "hackerpot-operator" };
    const token = typeof this.config.token === "function" ? this.config.token() : this.config.token;
    if (token !== undefined && token !== "") headers["authorization"] = `Bearer ${token}`;
    if (contentType !== undefined) headers["content-type"] = contentType;
    return headers;
  }

  async request<T>(method: string, path: string, body?: unknown, contentType = "application/json"): Promise<T> {
    const answer = await send({
      method,
      url: new URL(`${this.config.server}${path}`),
      headers: this.headers(body === undefined ? undefined : contentType),
      body: body === undefined ? undefined : JSON.stringify(body),
      timeoutMs: CALL_TIMEOUT_MS,
      maxBytes: MAX_ANSWER_BYTES,
      ca: this.config.ca,
      cert: this.config.cert,
      key: this.config.key,
    });
    let parsed: unknown;
    try {
      parsed = answer.body === "" ? undefined : JSON.parse(answer.body);
    } catch {
      parsed = undefined;
    }
    if (answer.status < 200 || answer.status >= 300) {
      const message = parsed !== null && typeof parsed === "object" && typeof (parsed as { message?: unknown }).message === "string" ? (parsed as { message: string }).message : `HTTP ${answer.status}`;
      throw new KubeError(`${method} ${path}: ${message}`, answer.status);
    }
    return parsed as T;
  }

  /** The object, or undefined when it does not exist. */
  async get(resource: KubeResource, namespace: string, name: string): Promise<KubeObject | undefined> {
    try {
      return await this.request<KubeObject>("GET", resourcePath(resource, namespace, name));
    } catch (error) {
      if (error instanceof KubeError && error.status === 404) return undefined;
      throw error;
    }
  }

  list(resource: KubeResource, namespace?: string): Promise<{ items: KubeObject[]; metadata: { resourceVersion?: string } }> {
    return this.request("GET", resourcePath(resource, namespace));
  }

  create(resource: KubeResource, namespace: string, object: KubeObject): Promise<KubeObject> {
    return this.request("POST", resourcePath(resource, namespace), object);
  }

  replace(resource: KubeResource, namespace: string, object: KubeObject): Promise<KubeObject> {
    return this.request("PUT", resourcePath(resource, namespace, object.metadata.name), object);
  }

  /** A JSON merge patch (RFC 7386), on the object or its `status` subresource. */
  patch(resource: KubeResource, namespace: string, name: string, patch: unknown, subresource?: "status"): Promise<KubeObject> {
    return this.request("PATCH", resourcePath(resource, namespace, name, subresource), patch, "application/merge-patch+json");
  }

  /**
   * Streams changes from `resourceVersion` until the server ends the watch (its timeout), the
   * signal aborts, or the stream fails. Resolves with the last resource version seen; rejects
   * with a 410 `KubeError` when the version is too old and the caller must list again.
   */
  watch(resource: KubeResource, namespace: string | undefined, resourceVersion: string | undefined, onEvent: (event: WatchEvent) => void, signal?: AbortSignal): Promise<string | undefined> {
    const url = new URL(`${this.config.server}${resourcePath(resource, namespace)}`);
    url.searchParams.set("watch", "1");
    url.searchParams.set("allowWatchBookmarks", "true");
    url.searchParams.set("timeoutSeconds", String(WATCH_TIMEOUT_SECONDS));
    if (resourceVersion !== undefined) url.searchParams.set("resourceVersion", resourceVersion);
    return new Promise((resolve, reject) => {
      let last = resourceVersion;
      let settled = false;
      const finish = (error?: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        req.destroy();
        if (error !== undefined) reject(error);
        else resolve(last);
      };
      const secure = url.protocol === "https:";
      const req = (secure ? https : http).request(url, { method: "GET", headers: this.headers(), ...(secure ? { ca: this.config.ca, cert: this.config.cert, key: this.config.key } : {}) }, (res) => {
        if ((res.statusCode ?? 0) !== 200) {
          res.resume();
          finish(new KubeError(`watch ${url.pathname}: HTTP ${res.statusCode}`, res.statusCode ?? 0));
          return;
        }
        let buffer = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buffer += chunk;
          if (buffer.length > MAX_EVENT_BYTES && !buffer.includes("\n")) {
            finish(new KubeError(`watch ${url.pathname}: an event is larger than ${MAX_EVENT_BYTES} bytes`, 0));
            return;
          }
          let newline = buffer.indexOf("\n");
          while (newline !== -1) {
            const line = buffer.slice(0, newline).trim();
            buffer = buffer.slice(newline + 1);
            newline = buffer.indexOf("\n");
            if (line === "") continue;
            let event: WatchEvent;
            try {
              event = JSON.parse(line) as WatchEvent;
            } catch {
              continue;
            }
            if (event.type === "ERROR") {
              finish(new KubeError(`watch ${url.pathname}: ${String((event.object as { message?: unknown }).message ?? "error")}`, event.object.code ?? 500));
              return;
            }
            if (event.object?.metadata?.resourceVersion !== undefined) last = event.object.metadata.resourceVersion;
            if (event.type !== "BOOKMARK") onEvent(event);
          }
        });
        res.on("end", () => finish());
        res.on("error", (error) => finish(error));
      });
      // The server ends the watch at timeoutSeconds; this is the backstop for one that does not.
      const timer = setTimeout(() => finish(), (WATCH_TIMEOUT_SECONDS + 30) * 1000);
      timer.unref?.();
      const onAbort = (): void => finish();
      signal?.addEventListener("abort", onAbort, { once: true });
      req.on("error", (error) => finish(error));
      req.end();
    });
  }
}
