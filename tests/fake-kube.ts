import http from "node:http";
import { randomUUID } from "node:crypto";
import type { KubeObject } from "../src/operator/kube.js";

/**
 * A Kubernetes API server small enough to read: the verbs and semantics the operator relies on,
 * in memory. Create, get, list, replace with optimistic concurrency, JSON merge patch on the
 * object and on `/status`, delete with finalizers and owner-reference garbage collection, and
 * watch streams. Generation moves only when `spec` changes and a no-op write moves nothing, as on
 * a real server, so a controller that would loop on its own status writes loops here too.
 */

interface Watcher {
  prefix: string;
  namespace: string | undefined;
  res: http.ServerResponse;
}

const PATH = /^\/(api\/v1|apis\/[^/]+\/[^/]+)(?:\/namespaces\/([^/]+))?\/([^/]+)(?:\/([^/]+))?(?:\/(status))?$/;

function mergePatch(target: unknown, patch: unknown): unknown {
  if (patch === null || typeof patch !== "object" || Array.isArray(patch)) return patch;
  const out: Record<string, unknown> = target !== null && typeof target === "object" && !Array.isArray(target) ? { ...(target as Record<string, unknown>) } : {};
  for (const [key, value] of Object.entries(patch as Record<string, unknown>)) {
    if (value === null) delete out[key];
    else out[key] = mergePatch(out[key], value);
  }
  return out;
}

export class FakeKube {
  readonly objects = new Map<string, KubeObject>();
  private readonly watchers = new Set<Watcher>();
  private version = 100;
  private server: http.Server | undefined;
  /** Every write, as `<METHOD> <path>`, for assertions. */
  readonly writes: string[] = [];
  url = "";

  async start(): Promise<string> {
    this.server = http.createServer((req, res) => void this.handle(req, res));
    await new Promise<void>((resolve) => this.server!.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.server.address() as { port: number }).port}`;
    return this.url;
  }

  async stop(): Promise<void> {
    for (const watcher of this.watchers) watcher.res.end();
    this.server?.closeAllConnections();
    await new Promise((resolve) => this.server?.close(resolve));
  }

  private key(prefix: string, namespace: string, plural: string, name: string): string {
    return `${prefix}|${namespace}|${plural}|${name}`;
  }

  /** Reads an object directly. */
  get(prefix: string, namespace: string, plural: string, name: string): KubeObject | undefined {
    return this.objects.get(this.key(prefix, namespace, plural, name));
  }

  /** Writes an object directly, as another actor (a kubelet, a user) would. */
  put(prefix: string, plural: string, object: KubeObject): KubeObject {
    const ns = object.metadata.namespace!;
    const key = this.key(prefix, ns, plural, object.metadata.name);
    const existing = this.objects.get(key);
    const next: KubeObject = structuredClone(object);
    next.metadata.uid = existing?.metadata.uid ?? object.metadata.uid ?? randomUUID();
    const specChanged = existing === undefined || JSON.stringify(existing.spec) !== JSON.stringify(next.spec);
    next.metadata.generation = existing === undefined ? 1 : (existing.metadata.generation ?? 1) + (specChanged ? 1 : 0);
    if (existing !== undefined && JSON.stringify({ ...existing, metadata: { ...existing.metadata, resourceVersion: "" } }) === JSON.stringify({ ...next, metadata: { ...next.metadata, resourceVersion: "" } })) return existing;
    next.metadata.resourceVersion = String(++this.version);
    this.objects.set(key, next);
    this.emit(prefix, plural, existing === undefined ? "ADDED" : "MODIFIED", next);
    return next;
  }

  private remove(prefix: string, plural: string, object: KubeObject): void {
    this.objects.delete(this.key(prefix, object.metadata.namespace!, plural, object.metadata.name));
    this.emit(prefix, plural, "DELETED", { ...object, metadata: { ...object.metadata, resourceVersion: String(++this.version) } });
    // Owner-reference garbage collection, foreground-free: dependents go at once.
    for (const [key, dependent] of this.objects) {
      if (dependent.metadata.ownerReferences?.some((owner) => owner.uid === object.metadata.uid)) {
        const [depPrefix, , depPlural] = key.split("|");
        this.remove(depPrefix!, depPlural!, dependent);
      }
    }
  }

  private emit(prefix: string, plural: string, type: string, object: KubeObject): void {
    for (const watcher of this.watchers) {
      if (watcher.prefix !== `${prefix}|${plural}`) continue;
      if (watcher.namespace !== undefined && watcher.namespace !== object.metadata.namespace) continue;
      watcher.res.write(`${JSON.stringify({ type, object })}\n`);
    }
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://fake");
    const match = PATH.exec(url.pathname);
    const send = (status: number, body: unknown): void => {
      res.statusCode = status;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(body));
    };
    if (!match) return send(404, { message: "no such path" });
    const [, prefix, namespace, plural, name, sub] = match as unknown as [string, string, string | undefined, string, string | undefined, string | undefined];
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = chunks.length > 0 ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as KubeObject) : undefined;
    const method = req.method ?? "GET";
    if (method !== "GET") this.writes.push(`${method} ${url.pathname}`);

    if (name === undefined) {
      if (method === "GET" && url.searchParams.get("watch") === "1") {
        res.statusCode = 200;
        res.setHeader("content-type", "application/json");
        res.flushHeaders();
        const watcher: Watcher = { prefix: `${prefix}|${plural}`, namespace, res };
        this.watchers.add(watcher);
        req.on("close", () => this.watchers.delete(watcher));
        return;
      }
      if (method === "GET") {
        const items = [...this.objects.entries()].filter(([key]) => {
          const [p, ns, pl] = key.split("|");
          return p === prefix && pl === plural && (namespace === undefined || ns === namespace);
        });
        return send(200, { items: items.map(([, object]) => object), metadata: { resourceVersion: String(this.version) } });
      }
      if (method === "POST" && body !== undefined && namespace !== undefined) {
        if (this.get(prefix, namespace, plural, body.metadata.name) !== undefined) return send(409, { message: "already exists" });
        return send(201, this.put(prefix, plural, { ...body, metadata: { ...body.metadata, namespace } }));
      }
      return send(405, { message: "method" });
    }
    const current = namespace === undefined ? undefined : this.get(prefix, namespace, plural, name);
    if (method === "GET") return current === undefined ? send(404, { message: "not found" }) : send(200, current);
    if (current === undefined) return send(404, { message: "not found" });
    if (method === "PUT" && body !== undefined) {
      if (body.metadata.resourceVersion !== current.metadata.resourceVersion) return send(409, { message: "conflict" });
      return send(200, this.put(prefix, plural, { ...body, status: current.status, metadata: { ...body.metadata, uid: current.metadata.uid!, finalizers: body.metadata.finalizers ?? current.metadata.finalizers ?? [] } }));
    }
    if (method === "PATCH" && body !== undefined) {
      const patch = body as { metadata?: { resourceVersion?: string }; status?: unknown };
      if (patch.metadata?.resourceVersion !== undefined && patch.metadata.resourceVersion !== current.metadata.resourceVersion) return send(409, { message: "conflict" });
      let next: KubeObject;
      if (sub === "status") next = { ...current, status: mergePatch(current.status, patch.status) as Record<string, unknown> };
      else {
        const { status: _ignored, ...rest } = patch as Record<string, unknown>;
        next = mergePatch(current, rest) as KubeObject;
        next.metadata.resourceVersion = current.metadata.resourceVersion!;
      }
      const written = this.put(prefix, plural, next);
      if (written.metadata.deletionTimestamp !== undefined && (written.metadata.finalizers ?? []).length === 0) this.remove(prefix, plural, written);
      return send(200, written);
    }
    if (method === "DELETE") {
      if ((current.metadata.finalizers ?? []).length > 0) {
        if (current.metadata.deletionTimestamp === undefined) this.put(prefix, plural, { ...current, metadata: { ...current.metadata, deletionTimestamp: new Date().toISOString() } });
        return send(200, current);
      }
      this.remove(prefix, plural, current);
      return send(200, current);
    }
    return send(405, { message: "method" });
  }
}
