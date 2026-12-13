import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";
import net from "node:net";
import tls from "node:tls";
import { X509Certificate } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { ManagementServer, MemoryStore, MetricsListener, IncidentBroker } from "../src/index.js";
import { SyslogSink } from "../src/notify/syslog.js";
import { managementApiSource } from "../src/dashboard/source.js";
import { parseConfig as parseConfigFrom } from "../src/config/schema.js";
import { buildDashboardSource, managementTlsOptions, syslogTlsOptions } from "../src/config/build.js";
import { applyEnvOverrides } from "../src/config/env.js";
import { hit, portOf } from "./helpers.js";
import { hasOpenssl, makeTlsFixtures, SKIP_REASON, type TlsFixtures } from "./tls-fixtures.js";

/**
 * Encrypted transport: syslog over TLS (RFC 5425), the management API and metrics listener
 * over HTTPS with optional client certificates, and the dashboard's remote source reading an
 * https management API. Certificates are generated per run by `tls-fixtures.ts`.
 */

if (!hasOpenssl) console.warn(SKIP_REASON);

const parseConfig = (raw: Record<string, unknown>) => parseConfigFrom(raw, "<test>");

async function waitFor(condition: () => boolean, timeoutMs = 3000): Promise<void> {
  const start = Date.now();
  while (!condition()) {
    if (Date.now() - start > timeoutMs) throw new Error("condition not reached in time");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

interface Answer {
  status: number;
  body: string;
}

/** One HTTPS GET with a fresh connection, so each call makes its own handshake. */
function get(port: number, path: string, options: { ca?: Buffer; cert?: Buffer; key?: Buffer; apiKey?: string } = {}): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const request = https.get(
      {
        host: "127.0.0.1",
        port,
        path,
        agent: false,
        ...(options.ca ? { ca: options.ca } : {}),
        ...(options.cert ? { cert: options.cert } : {}),
        ...(options.key ? { key: options.key } : {}),
        headers: options.apiKey ? { authorization: `Bearer ${options.apiKey}` } : {},
      },
      (response) => {
        let body = "";
        response.on("data", (chunk) => (body += chunk));
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
      },
    );
    request.on("error", reject);
  });
}

/** The fingerprint of the certificate a listener presents to a new connection. */
function presentedFingerprint(port: number, ca: Buffer, cert?: Buffer, key?: Buffer): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: "127.0.0.1", port, ca, ...(cert ? { cert } : {}), ...(key ? { key } : {}) }, () => {
      const fingerprint = socket.getPeerCertificate().fingerprint256;
      socket.destroy();
      resolve(fingerprint);
    });
    socket.on("error", reject);
  });
}

describe.skipIf(!hasOpenssl)("encrypted transport", () => {
  let pki: TlsFixtures;
  beforeAll(() => {
    pki = makeTlsFixtures();
  });
  afterAll(() => pki?.cleanup());

  const closers: Array<() => Promise<unknown> | unknown> = [];
  afterEach(async () => {
    for (const close of closers.splice(0).reverse()) await close();
  });

  /** A TLS syslog collector that records every byte it receives. */
  async function collector(): Promise<{ port: number; received: () => string }> {
    let data = "";
    const sockets: tls.TLSSocket[] = [];
    const server = tls.createServer({ cert: pki.server.cert, key: pki.server.key }, (socket) => {
      sockets.push(socket);
      socket.on("data", (chunk) => (data += chunk.toString("utf8")));
      socket.on("error", () => {});
    });
    server.on("tlsClientError", () => {});
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          for (const socket of sockets) socket.destroy();
          server.close(() => resolve());
        }),
    );
    return { port: portOf(server), received: () => data };
  }

  describe("syslog over TLS", () => {
    it("frames each message by octet count, as RFC 5425 requires", async () => {
      const { port, received } = await collector();
      const sink = new SyslogSink({ host: "127.0.0.1", port, protocol: "tls", format: "json", tls: { ca: pki.ca.cert } });
      closers.push(() => sink.close());
      sink.start();
      await waitFor(() => (sink as unknown as { tcpReady: boolean }).tcpReady);
      // A multi-byte path proves the count is bytes, not characters.
      sink.send(hit({ id: "a", path: "/zażółć" }));
      sink.send(hit({ id: "b", path: "/.env" }));
      await waitFor(() => received().includes('"id":"b"'));

      const buffer = Buffer.from(received(), "utf8");
      const frames: string[] = [];
      let offset = 0;
      while (offset < buffer.length) {
        const space = buffer.indexOf(0x20, offset);
        const length = Number(buffer.subarray(offset, space).toString("ascii"));
        expect(Number.isInteger(length) && length > 0).toBe(true);
        frames.push(buffer.subarray(space + 1, space + 1 + length).toString("utf8"));
        offset = space + 1 + length;
      }
      expect(frames).toHaveLength(2);
      expect(frames[0]).toMatch(/^<\d+>.*"id":"a".*zażółć/);
      expect(frames[1]).toMatch(/^<\d+>.*"id":"b"/);
      expect(sink.droppedCount).toBe(0);
    });

    it("refuses a collector its CA did not sign, and counts what it could not send", async () => {
      const { port, received } = await collector();
      const errors: string[] = [];
      const sink = new SyslogSink({ host: "127.0.0.1", port, protocol: "tls", tls: { ca: pki.otherCa.cert }, onError: (error) => errors.push(error.message) });
      closers.push(() => sink.close());
      sink.start();
      await waitFor(() => errors.length > 0);
      expect(errors[0]).toMatch(/certificate/i);
      sink.send(hit());
      sink.send(hit());
      expect(sink.droppedCount).toBe(2);
      expect(received()).toBe("");
    });

    it("gives up on a handshake that never finishes, and counts the messages as dropped", async () => {
      // Accepts the TCP connection and never says a word: the TLS hello goes unanswered.
      const sockets: net.Socket[] = [];
      const server = net.createServer((socket) => sockets.push(socket));
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      closers.push(
        () =>
          new Promise<void>((resolve) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => resolve());
          }),
      );
      const errors: string[] = [];
      const sink = new SyslogSink({ host: "127.0.0.1", port: portOf(server), protocol: "tls", tls: { ca: pki.ca.cert, handshakeTimeoutMs: 100 }, onError: (error) => errors.push(error.message) });
      closers.push(() => sink.close());
      sink.start();
      sink.send(hit());
      await waitFor(() => errors.some((message) => message.includes("handshake did not finish")));
      expect(sink.droppedCount).toBeGreaterThanOrEqual(1);
    });

    it("presents a client certificate to a collector that requires one", async () => {
      let peerName = "";
      const server = tls.createServer({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, requestCert: true, rejectUnauthorized: true }, (socket) => {
        peerName = String(socket.getPeerCertificate().subject.CN ?? "");
        socket.on("error", () => {});
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      closers.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
      const sink = new SyslogSink({ host: "127.0.0.1", port: portOf(server), protocol: "tls", tls: { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key } });
      closers.push(() => sink.close());
      sink.start();
      await waitFor(() => peerName !== "");
      expect(peerName).toBe("client");
    });

    it("defaults to port 6514 for tls and keeps 514 for udp and tcp", () => {
      expect((new SyslogSink({ host: "h", protocol: "tls" }) as unknown as { port: number }).port).toBe(6514);
      expect((new SyslogSink({ host: "h", protocol: "tcp" }) as unknown as { port: number }).port).toBe(514);
      expect(parseConfig({ syslog: { host: "h", protocol: "tls" } }).syslog.port).toBe(6514);
      expect(parseConfig({ syslog: { host: "h", protocol: "tcp" } }).syslog.port).toBe(514);
      expect(parseConfig({ syslog: { host: "h", protocol: "tls", port: 7000 } }).syslog.port).toBe(7000);
    });

    it("reads the configured files, and names the key when one cannot be read", () => {
      const config = parseConfig({ syslog: { host: "h", protocol: "tls", ca: pki.ca.certPath } });
      expect(String(syslogTlsOptions(config)?.ca)).toBe(pki.ca.cert.toString());
      const missing = parseConfig({ syslog: { host: "h", protocol: "tls", ca: `${pki.dir}/absent.pem` } });
      expect(() => syslogTlsOptions(missing)).toThrow(/\[syslog\] ca: cannot read/);
    });
  });

  describe("the management API over TLS", () => {
    async function management(tlsOptions: ConstructorParameters<typeof ManagementServer>[0]["tls"], apiKeys = ["k".repeat(24)]): Promise<ManagementServer> {
      const server = new ManagementServer({ store: new MemoryStore(), port: 0, apiKeys, ...(tlsOptions ? { tls: tlsOptions } : {}) });
      await server.listen();
      closers.push(() => server.close());
      return server;
    }
    const key = "k".repeat(24);

    it("serves HTTPS with only an API key when no client certificate is asked for", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key });
      expect((await get(portOf(server), "/stats", { ca: pki.ca.cert, apiKey: key })).status).toBe(200);
      expect((await get(portOf(server), "/stats", { ca: pki.ca.cert })).status).toBe(401);
    });

    it("with client_auth require, refuses the handshake without a certificate", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require" });
      await expect(get(portOf(server), "/stats", { ca: pki.ca.cert, apiKey: key })).rejects.toThrow();
      await expect(get(portOf(server), "/stats", { ca: pki.ca.cert, cert: pki.strangerClient.cert, key: pki.strangerClient.key, apiKey: key })).rejects.toThrow();
    });

    it("with client_auth require, needs the API key as well as the certificate", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require" });
      const port = portOf(server);
      expect((await get(port, "/stats", { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key })).status).toBe(401);
      expect((await get(port, "/stats", { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key, apiKey: key })).status).toBe(200);
    });

    it("lets a verified certificate stand in for the key only when client_cert_auth_only says so", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require", clientCertAuthOnly: true }, []);
      expect((await get(portOf(server), "/stats", { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key })).status).toBe(200);
    });

    it("with client_auth optional, serves a client without a certificate and refuses one whose certificate does not verify", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "optional" });
      const port = portOf(server);
      expect((await get(port, "/stats", { ca: pki.ca.cert, apiKey: key })).status).toBe(200);
      expect((await get(port, "/stats", { ca: pki.ca.cert, cert: pki.strangerClient.cert, key: pki.strangerClient.key, apiKey: key })).status).toBe(401);
      expect((await get(port, "/stats", { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key, apiKey: key })).status).toBe(200);
    });

    it("refuses at construction a policy that could verify nobody", () => {
      expect(() => new ManagementServer({ store: new MemoryStore(), apiKeys: [key], tls: { cert: pki.server.cert, key: pki.server.key, clientAuth: "require" } })).toThrow(/needs a CA/);
      expect(() => new ManagementServer({ store: new MemoryStore(), apiKeys: [key], tls: { cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "optional", clientCertAuthOnly: true } })).toThrow(/clientCertAuthOnly/);
    });

    it("carries the live feed over WSS with the same client certificate", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require" });
      const ws = new WebSocket(`wss://127.0.0.1:${portOf(server)}/stream`, { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key, headers: { authorization: `Bearer ${key}` } });
      closers.push(() => ws.terminate());
      const first = await new Promise<string>((resolve, reject) => {
        ws.once("message", (data) => resolve(String(data)));
        ws.once("error", reject);
      });
      expect(JSON.parse(first).type).toBe("connected");
    });

    it("swaps its certificate on reload without re-binding", async () => {
      const server = await management({ cert: pki.server.cert, key: pki.server.key });
      const port = portOf(server);
      const before = await presentedFingerprint(port, pki.ca.cert);
      expect(before).toBe(new X509Certificate(pki.server.cert).fingerprint256);
      server.reloadTls({ cert: pki.server2.cert, key: pki.server2.key });
      expect(portOf(server)).toBe(port);
      expect(await presentedFingerprint(port, pki.ca.cert)).toBe(new X509Certificate(pki.server2.cert).fingerprint256);
      expect((await get(port, "/stats", { ca: pki.ca.cert, apiKey: key })).status).toBe(200);
    });

    it("reads [management] files at startup and names the key that cannot be read", () => {
      const config = parseConfig({ management: { api_keys: [key], tls_cert: pki.server.certPath, tls_key: pki.server.keyPath } });
      expect(managementTlsOptions(config)?.cert.toString()).toBe(pki.server.cert.toString());
      const missing = parseConfig({ management: { api_keys: [key], tls_cert: `${pki.dir}/absent.pem`, tls_key: pki.server.keyPath } });
      expect(() => managementTlsOptions(missing)).toThrow(/\[management\] tls_cert: cannot read/);
      // A key that is not the certificate's own fails here, not at the first handshake.
      const mismatched = parseConfig({ management: { api_keys: [key], tls_cert: pki.server.certPath, tls_key: pki.client.keyPath } });
      expect(() => managementTlsOptions(mismatched)).toThrow(/\[management\] tls_cert \/ tls_key: not a usable/);
    });
  });

  describe("the service on SIGHUP", () => {
    it("re-reads the management certificate and serves the new one on the same listener", async () => {
      // Run from source as a single node process, as tests/service.test.ts explains: a launcher
      // in between would not forward the SIGHUP under test.
      const certPath = join(pki.dir, "rotating.pem");
      const keyPath = join(pki.dir, "rotating.key");
      writeFileSync(certPath, pki.server.cert);
      writeFileSync(keyPath, pki.server.key);
      const configPath = join(pki.dir, "service.toml");
      const managementPort = 4673;
      writeFileSync(
        configPath,
        `[server]\nhost = "127.0.0.1"\nport = 4672\n\n[management]\nhost = "127.0.0.1"\nport = ${managementPort}\napi_keys = ["${"k".repeat(24)}"]\ntls_cert = "${certPath}"\ntls_key = "${keyPath}"\n`,
      );
      const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
      closers.push(() => child.kill());
      let out = "";
      child.stdout.on("data", (chunk) => (out += chunk));
      child.stderr.on("data", (chunk) => (out += chunk));
      await waitFor(() => out.includes('"kind":"startup"'), 30_000);
      expect(out).toContain(`"management":"https://127.0.0.1:${managementPort}"`);
      expect(await presentedFingerprint(managementPort, pki.ca.cert)).toBe(new X509Certificate(pki.server.cert).fingerprint256);

      writeFileSync(certPath, pki.server2.cert);
      writeFileSync(keyPath, pki.server2.key);
      child.kill("SIGHUP");
      await waitFor(() => out.includes('"kind":"tls-reload"'), 10_000);
      expect(out).toMatch(/"reloaded":\["management"\]/);
      expect(await presentedFingerprint(managementPort, pki.ca.cert)).toBe(new X509Certificate(pki.server2.cert).fingerprint256);

      // A half-written rotation keeps the certificate already loaded.
      writeFileSync(keyPath, "not a key");
      child.kill("SIGHUP");
      await waitFor(() => out.includes('"kind":"tls-reload-failed"'), 10_000);
      expect(await presentedFingerprint(managementPort, pki.ca.cert)).toBe(new X509Certificate(pki.server2.cert).fingerprint256);
    }, 60_000);
  });

  describe("the metrics listener over TLS", () => {
    it("with client_auth require, answers only a scraper with a verified certificate", async () => {
      const listener = new MetricsListener({ port: 0, broker: new IncidentBroker(), tls: { cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require" } });
      await listener.listen();
      closers.push(() => listener.close());
      const port = portOf(listener);
      await expect(get(port, "/metrics", { ca: pki.ca.cert })).rejects.toThrow();
      const answer = await get(port, "/metrics", { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key });
      expect(answer.status).toBe(200);
      expect(answer.body).toContain("# TYPE");
    });
  });

  describe("the dashboard's remote source over https", () => {
    const key = "k".repeat(24);

    it("reads and follows a management API that requires a client certificate", async () => {
      const store = new MemoryStore();
      const server = new ManagementServer({ store, port: 0, apiKeys: [key], tls: { cert: pki.server.cert, key: pki.server.key, ca: pki.ca.cert, clientAuth: "require" } });
      await server.listen();
      closers.push(() => server.close());
      const incident = hit({ id: "over-tls" });
      await store.record(incident);

      const source = managementApiSource({ url: `https://127.0.0.1:${portOf(server)}`, apiKey: key, tls: { ca: pki.ca.cert, cert: pki.client.cert, key: pki.client.key } });
      closers.push(() => source.close?.());
      expect((await source.listIncidents!(new URLSearchParams())).map((i) => i.id)).toContain("over-tls");
      expect(await source.metrics()).toContain("# TYPE");

      const seen: string[] = [];
      source.subscribe((live) => seen.push(live.id));
      // The feed opens asynchronously; publish until the first incident arrives.
      await waitFor(() => {
        server.publish(hit({ id: "live" }));
        return seen.includes("live");
      });
    });

    it("fails rather than reading a management API whose certificate its CA did not sign", async () => {
      const server = new ManagementServer({ store: new MemoryStore(), port: 0, apiKeys: [key], tls: { cert: pki.server.cert, key: pki.server.key } });
      await server.listen();
      closers.push(() => server.close());
      const source = managementApiSource({ url: `https://127.0.0.1:${portOf(server)}`, apiKey: key, tls: { ca: pki.otherCa.cert } });
      closers.push(() => source.close?.());
      await expect(source.stats!()).rejects.toThrow();
    });

    it("builds the source from [dashboard] paths, and refuses certificates for an http URL", async () => {
      const config = parseConfig({
        dashboard: { management_url: "https://127.0.0.1:1", management_api_key: key, management_ca: pki.ca.certPath, management_cert: pki.client.certPath, management_key: pki.client.keyPath },
      });
      const source = buildDashboardSource(config);
      await source.close?.();
      const plain = parseConfig({ dashboard: { management_url: "http://127.0.0.1:1", management_api_key: key, management_ca: pki.ca.certPath } });
      expect(() => buildDashboardSource(plain)).toThrow(/not https/);
    });
  });
});

describe("TLS settings that would quietly do nothing are refused", () => {
  it("refuses certificates under a plaintext syslog transport", () => {
    expect(() => parseConfig({ syslog: { host: "h", protocol: "tcp", ca: "/x.pem" } })).toThrow(/only applies to protocol = "tls"/);
    expect(() => parseConfig({ syslog: { host: "h", protocol: "udp", reject_unauthorized: false } })).toThrow(/reject_unauthorized/);
    expect(() => parseConfig({ syslog: { host: "h", protocol: "tls", cert: "/c.pem" } })).toThrow(/needs its pair/);
  });

  it("refuses a listener CA nothing asks for, and client_auth with nothing to verify against", () => {
    expect(() => parseConfig({ management: { api_keys: ["k"], tls_cert: "/c", tls_key: "/k", tls_ca: "/ca" } })).toThrow(/tls_ca/);
    expect(() => parseConfig({ management: { api_keys: ["k"], tls_cert: "/c", tls_key: "/k", client_auth: "require" } })).toThrow(/tls_ca/);
    expect(() => parseConfig({ metrics: { client_auth: "optional" } })).toThrow(/client_auth/);
    expect(() => parseConfig({ management: { api_keys: ["k"], tls_cert: "/c" } })).toThrow(/needs its pair/);
    expect(() => parseConfig({ management: { api_keys: ["k"], client_cert_auth_only: true } })).toThrow(/client_cert_auth_only/);
  });

  it("allows an API without keys only when a certificate replaces them", () => {
    const config = parseConfig({ management: { enabled: true, tls_cert: "/c", tls_key: "/k", tls_ca: "/ca", client_auth: "require", client_cert_auth_only: true } });
    expect(config.management.apiKeys).toEqual([]);
    expect(() => parseConfig({ management: { enabled: true, tls_cert: "/c", tls_key: "/k", tls_ca: "/ca", client_auth: "require" } })).toThrow(/api_keys/);
  });

  it("applies the same rules to the environment", () => {
    const base = parseConfig({ management: { api_keys: ["k"] } });
    expect(() => applyEnvOverrides(base, { MANAGEMENT_TLS_CERT: "/c" })).toThrow(/MANAGEMENT_TLS_KEY/);
    expect(() => applyEnvOverrides(parseConfig({ management: { api_keys: ["k"] } }), { MANAGEMENT_TLS_CERT: "/c", MANAGEMENT_TLS_KEY: "/k", MANAGEMENT_CLIENT_AUTH: "require" })).toThrow(/tls_ca/);
    const applied = applyEnvOverrides(parseConfig({ management: { api_keys: ["k"] } }), { MANAGEMENT_TLS_CERT: "/c", MANAGEMENT_TLS_KEY: "/k", MANAGEMENT_TLS_CA: "/ca", MANAGEMENT_CLIENT_AUTH: "optional" });
    expect(applied.management).toMatchObject({ tlsCert: "/c", tlsKey: "/k", tlsCa: "/ca", clientAuth: "optional" });
    expect(() => applyEnvOverrides(parseConfig({}), { DASHBOARD_MANAGEMENT_CERT: "/c" })).toThrow(/DASHBOARD_MANAGEMENT_CERT_KEY/);
  });
});
