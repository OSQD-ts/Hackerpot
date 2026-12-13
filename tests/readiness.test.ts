import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseConfigText } from "../src/config/index.js";
import { defaultProbeTarget, probe } from "../src/healthcheck.js";
import { main } from "../src/cli.js";
import { IncidentBroker, ManagementServer, MetricsListener, Readiness, storeReadinessCheck } from "../src/management/index.js";
import { CompositeStore, ElasticStore, MemoryStore, RedisStore } from "../src/stores/index.js";
import type { HitStore } from "../src/types.js";
import { portOf } from "./helpers.js";

async function get(port: number, path: string): Promise<{ status: number; body: any; cache: string | null }> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`);
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : undefined, cache: res.headers.get("cache-control") };
}

/** A store whose reachability the test switches, counting how often it is asked. */
function switchableStore(): HitStore & { up: boolean; pings: number } {
  const inner = new MemoryStore();
  const store = {
    up: true,
    pings: 0,
    record: (hit: Parameters<HitStore["record"]>[0]) => inner.record(hit),
    list: () => inner.list(),
    scoreFor: (ip: string) => inner.scoreFor(ip),
    ping: async () => {
      store.pings += 1;
      return store.up;
    },
  };
  return store;
}

describe("readiness checks", () => {
  it("is ready when every check passes, and names the failing one when not", async () => {
    let bound = true;
    const readiness = new Readiness().add({ name: "listener:http", check: () => bound });
    expect(await readiness.report()).toEqual({ status: "ready", checks: [{ name: "listener:http", ok: true }, { name: "shutdown", ok: true }] });
    bound = false;
    expect(await readiness.report()).toEqual({ status: "unready", checks: [{ name: "listener:http", ok: false }, { name: "shutdown", ok: true }] });
  });

  it("latches unready once shutdown starts", async () => {
    const readiness = new Readiness().add({ name: "config", check: () => true });
    readiness.shutdown();
    const report = await readiness.report();
    expect(report.status).toBe("unready");
    expect(report.checks).toContainEqual({ name: "shutdown", ok: false });
    expect(readiness.shuttingDown).toBe(true);
  });

  it("treats a throw, a rejection and a check past its deadline as failing, never as an error", async () => {
    const readiness = new Readiness({ timeoutMs: 20 })
      .add({ name: "throws", check: () => { throw new Error("boom"); } })
      .add({ name: "rejects", check: () => Promise.reject(new Error("down")) })
      .add({ name: "hangs", check: () => new Promise<boolean>(() => {}) })
      .add({ name: "truthy-but-not-true", check: () => "yes" as unknown as boolean });
    const report = await readiness.report();
    expect(report.status).toBe("unready");
    expect(report.checks.filter((check) => !check.ok).map((check) => check.name)).toEqual(["throws", "rejects", "hangs", "truthy-but-not-true"]);
  });

  it("reuses a cached store answer, so a probe cannot hammer the store", async () => {
    let now = 1_000;
    const store = switchableStore();
    const readiness = new Readiness({ now: () => now }).add(storeReadinessCheck(store, 5_000));
    await readiness.report();
    await readiness.report();
    await Promise.all([readiness.report(), readiness.report(), readiness.report()]);
    expect(store.pings).toBe(1);
    store.up = false;
    expect((await readiness.report()).status, "still inside the cache window").toBe("ready");
    now += 5_000;
    expect((await readiness.report()).status).toBe("unready");
    expect(store.pings).toBe(2);
  });

  it("shares one evaluation between concurrent probes", async () => {
    let calls = 0;
    let release!: (ok: boolean) => void;
    const readiness = new Readiness().add({ name: "slow", check: () => { calls += 1; return new Promise<boolean>((resolve) => { release = resolve; }); } });
    const probes = Promise.all([readiness.report(), readiness.report()]);
    release(true);
    await probes;
    expect(calls).toBe(1);
  });

  it("replaces a check registered twice under one name", async () => {
    const readiness = new Readiness().add({ name: "store", check: () => false }).add({ name: "store", check: () => true });
    expect((await readiness.report()).checks).toEqual([{ name: "store", ok: true }, { name: "shutdown", ok: true }]);
  });

  it("counts a store without ping() as always ready", async () => {
    expect(await storeReadinessCheck(new MemoryStore()).check()).toBe(true);
  });
});

describe("store ping", () => {
  it("Redis answers PING only on a connection that is up", async () => {
    const ping = vi.fn(async () => "PONG");
    const client = { status: "ready", ping };
    const store = new RedisStore({ client: client as never });
    expect(await store.ping()).toBe(true);
    client.status = "reconnecting";
    expect(await store.ping(), "a down connection answers at once instead of queueing the command").toBe(false);
    expect(ping).toHaveBeenCalledTimes(1);
  });

  it("Redis fails a rejected PING", async () => {
    const store = new RedisStore({ client: { status: "ready", ping: async () => { throw new Error("timeout"); } } as never });
    await expect(store.ping()).rejects.toThrow("timeout");
    // The readiness wrapper turns that rejection into a failing check.
    expect((await new Readiness().add(storeReadinessCheck(store)).report()).status).toBe("unready");
  });

  it("Elastic counts 200 and 404 as reachable, and a refusal or an outage as not", async () => {
    const calls: { url: string; method: string | undefined }[] = [];
    let answer: number | Error = 200;
    const fakeFetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method });
      if (answer instanceof Error) throw answer;
      return new Response(null, { status: answer });
    }) as unknown as typeof fetch;
    const errors: Error[] = [];
    const store = new ElasticStore({ node: "http://es:9200/", index: "hits", fetch: fakeFetch, onError: (error) => errors.push(error) });
    expect(await store.ping()).toBe(true);
    answer = 404;
    expect(await store.ping(), "index not created yet: the cluster still answered").toBe(true);
    answer = 403;
    expect(await store.ping()).toBe(false);
    answer = 503;
    expect(await store.ping()).toBe(false);
    answer = new Error("ECONNREFUSED");
    expect(await store.ping()).toBe(false);
    expect(calls[0]).toEqual({ url: "http://es:9200/hits", method: "HEAD" });
    expect(errors, "a probe is not an error worth a log line").toEqual([]);
  });

  it("a composite store is ready only when every member that can be pinged is", async () => {
    const a = switchableStore();
    const b = switchableStore();
    const store = new CompositeStore(a, new MemoryStore(), b);
    expect(await store.ping()).toBe(true);
    b.up = false;
    expect(await store.ping()).toBe(false);
  });
});

describe("GET /ready on the management API", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it("is unauthenticated, uncached and coarse, and turns 503 when the store goes down", async () => {
    const store = switchableStore();
    const readiness = new Readiness().add(storeReadinessCheck(store, 0));
    server = new ManagementServer({ store, port: 0, apiKeys: ["k".repeat(32)], readiness });
    await server.listen();
    const port = portOf(server);

    const ready = await get(port, "/ready");
    expect(ready.status).toBe(200);
    expect(ready.body).toEqual({ status: "ready", checks: [{ name: "store", ok: true }, { name: "shutdown", ok: true }] });
    expect(ready.cache).toBe("no-store");

    store.up = false;
    const down = await get(port, "/ready");
    expect(down.status).toBe(503);
    expect(down.body.checks).toContainEqual({ name: "store", ok: false });
    // Liveness is a different question and stays green.
    expect((await get(port, "/health")).status).toBe(200);
  });

  it("answers 503 once shutdown starts, while the listener is still up", async () => {
    server = new ManagementServer({ store: new MemoryStore(), port: 0, apiKeys: ["k".repeat(32)] });
    await server.listen();
    expect((await get(portOf(server), "/ready")).status).toBe(200);
    server.readiness.shutdown();
    const draining = await get(portOf(server), "/ready");
    expect(draining.status).toBe(503);
    expect(draining.body.checks).toContainEqual({ name: "shutdown", ok: false });
  });

  it("checks its own store by default", async () => {
    const store = switchableStore();
    store.up = false;
    server = new ManagementServer({ store, port: 0, apiKeys: ["k".repeat(32)] });
    await server.listen();
    expect((await get(portOf(server), "/ready")).body.checks).toContainEqual({ name: "store", ok: false });
  });
});

describe("probes on the metrics listener", () => {
  let listener: MetricsListener | undefined;
  afterEach(async () => {
    await listener?.close();
    listener = undefined;
  });

  it("serves /health and /ready beside /metrics, from the shared readiness", async () => {
    let bound = true;
    const readiness = new Readiness().add({ name: "listener:http", check: () => bound });
    listener = new MetricsListener({ port: 0, broker: new IncidentBroker(), readiness });
    await listener.listen();
    const port = portOf(listener);
    expect(await get(port, "/health")).toMatchObject({ status: 200, body: { status: "ok" } });
    expect((await get(port, "/ready")).status).toBe(200);
    bound = false;
    expect((await get(port, "/ready")).status).toBe(503);
    expect((await fetch(`http://127.0.0.1:${port}/metrics`)).status).toBe(200);
    expect((await fetch(`http://127.0.0.1:${port}/other`)).status).toBe(404);
  });

  it("lets a metrics path set to /ready keep serving metrics", async () => {
    listener = new MetricsListener({ port: 0, path: "/ready", broker: new IncidentBroker() });
    await listener.listen();
    const res = await fetch(`http://127.0.0.1:${portOf(listener)}/ready`);
    expect(res.headers.get("content-type")).toContain("text/plain");
    expect(await res.text()).toContain("# TYPE");
  });

  it("refuses a peer outside allowed_clients on the probes too", async () => {
    listener = new MetricsListener({ port: 0, broker: new IncidentBroker(), allowedClients: ["192.0.2.0/24"] });
    await listener.listen();
    await expect(fetch(`http://127.0.0.1:${portOf(listener)}/ready`)).rejects.toThrow();
  });
});

describe("hackerpot healthcheck", () => {
  const servers: (http.Server | net.Server)[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
    vi.restoreAllMocks();
  });

  const answering = async (status: number, body: unknown): Promise<number> => {
    const server = http.createServer((_req, res) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    return portOf(server);
  };

  it("picks the management API, then the metrics listener, then a TCP connect", () => {
    const config = (text: string) => parseConfigText(text, "test.toml");
    expect(defaultProbeTarget(config(`[management]\nenabled = true\nhost = "0.0.0.0"\nport = 9600\napi_keys = ["${"k".repeat(32)}"]\n[metrics]\nenabled = true\n`))).toEqual({
      kind: "http",
      url: "http://127.0.0.1:9600/ready",
      self: true,
    });
    expect(defaultProbeTarget(config(`[metrics]\nenabled = true\nhost = "::"\nport = 9702\n`))).toEqual({ kind: "http", url: "http://[::1]:9702/ready", self: true });
    expect(defaultProbeTarget(config(`[server]\nport = 4100\n`))).toEqual({ kind: "tcp", host: "127.0.0.1", port: 4100 });
  });

  it("probes a TLS listener over https, and skips one that demands a client certificate", () => {
    const config = (text: string) => parseConfigText(text, "test.toml");
    const key = `api_keys = ["${"k".repeat(32)}"]`;
    expect(defaultProbeTarget(config(`[management]\nenabled = true\nport = 9600\n${key}\ntls_cert = "/tls/c.pem"\ntls_key = "/tls/k.pem"\n`))).toEqual({
      kind: "http",
      url: "https://127.0.0.1:9600/ready",
      self: true,
    });
    expect(
      defaultProbeTarget(
        config(`[management]\nenabled = true\nport = 9600\n${key}\ntls_cert = "/tls/c.pem"\ntls_key = "/tls/k.pem"\ntls_ca = "/tls/ca.pem"\nclient_auth = "require"\n[metrics]\nenabled = true\nport = 9702\n`),
      ),
    ).toEqual({ kind: "http", url: "http://127.0.0.1:9702/ready", self: true });
  });

  it("reports ready on a 2xx and names the failing checks otherwise", async () => {
    const ok = await answering(200, { status: "ready", checks: [] });
    expect(await probe({ kind: "http", url: `http://127.0.0.1:${ok}/ready` }, 1_000)).toEqual({ ok: true, detail: `http://127.0.0.1:${ok}/ready: 200` });
    const down = await answering(503, { status: "unready", checks: [{ name: "store", ok: false }, { name: "shutdown", ok: true }] });
    expect(await probe({ kind: "http", url: `http://127.0.0.1:${down}/ready` }, 1_000)).toEqual({ ok: false, detail: `http://127.0.0.1:${down}/ready: 503 (failing: store)` });
  });

  it("fails rather than hangs on a server that never answers", async () => {
    // Holds every connection open without a byte; destroyed at the end so the server can close.
    const held: net.Socket[] = [];
    const silent = net.createServer((socket) => held.push(socket));
    servers.push(silent);
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", () => resolve()));
    const result = await probe({ kind: "http", url: `http://127.0.0.1:${portOf(silent)}/ready` }, 100);
    expect(result.ok).toBe(false);
    expect(result.detail).toContain("no answer within 100 ms");
    for (const socket of held) socket.destroy();
  });

  it("falls back to a TCP connect, which is liveness only", async () => {
    const tcp = net.createServer((socket) => socket.end());
    servers.push(tcp);
    await new Promise<void>((resolve) => tcp.listen(0, "127.0.0.1", () => resolve()));
    expect((await probe({ kind: "tcp", host: "127.0.0.1", port: portOf(tcp) }, 1_000)).ok).toBe(true);
    const closed = portOf(tcp);
    await new Promise<void>((resolve) => tcp.close(() => resolve()));
    servers.length = 0;
    expect((await probe({ kind: "tcp", host: "127.0.0.1", port: closed }, 1_000)).ok).toBe(false);
  });

  it("exits 0 when ready, 1 when not, 2 on a bad flag, with the verdict on stdout", async () => {
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => (out.push(String(chunk)), true));
    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => (err.push(String(chunk)), true));
    const ok = await answering(200, { status: "ready", checks: [] });
    const down = await answering(503, { status: "unready", checks: [{ name: "store", ok: false }] });
    expect(await main(["healthcheck", "--url", `http://127.0.0.1:${ok}/ready`])).toBe(0);
    expect(await main(["healthcheck", `--url=http://127.0.0.1:${down}/ready`, "--timeout", "1000"])).toBe(1);
    expect(await main(["healthcheck", "--timeout", "soon"])).toBe(2);
    expect(await main(["healthcheck", "extra"])).toBe(2);
    expect(out).toEqual([`ready: http://127.0.0.1:${ok}/ready: 200\n`, `not ready: http://127.0.0.1:${down}/ready: 503 (failing: store)\n`]);
    expect(err.join("")).toContain("--timeout");
  });
});

describe("the standalone service's readiness", () => {
  it("reports its listeners, store and config on the metrics listener, and the healthcheck command finds it", async () => {
    const free = (): Promise<number> =>
      new Promise((resolve) => {
        const probeServer = net.createServer();
        probeServer.listen(0, "127.0.0.1", () => {
          const port = portOf(probeServer);
          probeServer.close(() => resolve(port));
        });
      });
    const [httpPort, metricsPort, telnetPort] = [await free(), await free(), await free()];
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-ready-"));
    const configPath = join(dir, "hackerpot.toml");
    writeFileSync(
      configPath,
      `[server]\nhost = "127.0.0.1"\nport = ${httpPort}\n\n[logging]\nstartup = false\n\n[metrics]\nenabled = true\nport = ${metricsPort}\n\n[telnet]\nenabled = true\nhost = "127.0.0.1"\nport = ${telnetPort}\n`,
    );
    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (chunk) => (stderr += chunk));
    try {
      let report: { status: number; body: any } | undefined;
      for (let attempt = 0; attempt < 200; attempt += 1) {
        try {
          report = await get(metricsPort, "/ready");
          if (report.status === 200) break;
        } catch {
          // Not listening yet: tsx compiles on first run.
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      expect(report?.status, `the service never became ready:\n${stderr}`).toBe(200);
      expect(report!.body.checks.map((check: { name: string }) => check.name)).toEqual(["config", "listener:http", "store", "listener:telnet", "shutdown"]);
      const out = execFileSync(process.execPath, ["--import", "tsx", "src/standalone.ts", "healthcheck", "-c", configPath], { encoding: "utf8", timeout: 60_000 });
      expect(out).toBe(`ready: http://127.0.0.1:${metricsPort}/ready: 200\n`);
    } finally {
      child.kill("SIGTERM");
    }
  }, 90_000);
});
