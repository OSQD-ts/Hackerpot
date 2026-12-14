import { createVerify, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { applyEnvOverrides, createChronicleSink, createSentinelSink, parseConfigText as parseToml } from "../src/config/index.js";
import { ChronicleSink, chronicleEndpoint, chronicleUdmEvent } from "../src/notify/chronicle.js";
import { GoogleServiceAccountTokenSource } from "../src/notify/cloud-auth.js";
import { SentinelSink, sentinelRow } from "../src/notify/sentinel.js";
import type { OperatorLogEntry } from "../src/oplog.js";
import { classifyHost, defaultResidencyConfig, residencyReport } from "../src/residency.js";
import { hit } from "./helpers.js";

const parseConfigText = (text: string) => parseToml(text, "t.toml");

/**
 * The Microsoft Sentinel and Google SecOps (Chronicle) sinks against local stand-ins: each token
 * flow (Entra ID client credentials, a service account's signed JWT), the payload each API
 * expects, a refused token being asked for again, and the config and residency entries.
 */

interface Received {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

async function service(answer: (req: Received) => { status?: number; body?: unknown }): Promise<{ url: string; received: Received[] }> {
  const received: Received[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const entry = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      received.push(entry);
      const reply = answer(entry);
      res.writeHead(reply.status ?? 200, { "content-type": "application/json" });
      res.end(reply.body === undefined ? "" : JSON.stringify(reply.body));
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, received };
}

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const DCR = `dcr-${"a".repeat(32)}`;
const CUSTOMER = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const proven = () =>
  hit({
    ip: "203.0.113.9",
    method: "SSH",
    path: "login root",
    detections: [{ detector: "ssh-auth-bruteforce", score: 60, certain: true, summary: "12 passwords in 30 s" }],
    totalScore: 90,
    sensor: { id: "edge-1", site: "fra", tenant: "acme" },
    honeytoken: { id: "ht-1", kind: "password", location: "/etc/app.env", fingerprint: "fp" },
  } as never);

const entry: OperatorLogEntry = { seq: 7, ts: "2026-12-01T10:00:00.000Z", actor: "alice", action: "blockpush.push", target: "203.0.113.9", outcome: "ok", prev: "0".repeat(64), hash: "f".repeat(64) } as OperatorLogEntry;

describe("Microsoft Sentinel", () => {
  it("gets an Entra ID token and posts rows to the DCR stream", async () => {
    let tokens = 0;
    let refuseNext = false;
    const azure = await service((req) => {
      if (req.url.endsWith("/oauth2/v2.0/token")) {
        tokens += 1;
        return { body: { access_token: `token-${tokens}`, expires_in: 3600 } };
      }
      if (refuseNext) {
        refuseNext = false;
        return { status: 401, body: { error: "expired" } };
      }
      return { status: 204 };
    });
    const sink = new SentinelSink({ endpoint: azure.url, dcrImmutableId: DCR, tenantId: "contoso.onmicrosoft.com", clientId: "app", clientSecret: "s3cret", authorityUrl: azure.url, flushMs: 5 });
    sink.send(proven());
    sink.sendOperatorEntry(entry);
    await until(() => sink.stats().sent === 2);
    const token = azure.received.find((r) => r.url.endsWith("/token"))!;
    expect(token.url).toBe("/contoso.onmicrosoft.com/oauth2/v2.0/token");
    expect(Object.fromEntries(new URLSearchParams(token.body))).toEqual({ grant_type: "client_credentials", client_id: "app", client_secret: "s3cret", scope: "https://monitor.azure.com/.default" });
    const post = azure.received.find((r) => r.url.includes("/dataCollectionRules/"))!;
    expect(post.url).toBe(`/dataCollectionRules/${DCR}/streams/Custom-HackerPot_CL?api-version=2023-01-01`);
    expect(post.headers.authorization).toBe("Bearer token-1");
    const rows = JSON.parse(post.body) as Array<Record<string, unknown>>;
    expect(rows[0]).toMatchObject({ Kind: "hit", Protocol: "ssh", Proof: true, Detectors: ["ssh-auth-bruteforce"], HoneytokenId: "ht-1", Tenant: "acme", Site: "fra", Sensor: "edge-1" });
    expect(rows[1]).toMatchObject({ Kind: "oplog", Action: "blockpush.push", Target: "203.0.113.9", Actor: "alice" });
    // A 401 drops the token; the retry asks for a new one.
    refuseNext = true;
    sink.send(proven());
    await until(() => sink.stats().sent === 3);
    expect(tokens).toBe(2);
    await sink.close();
  });

  it("writes every column, empty when it does not apply", () => {
    const row = sentinelRow(hit({ method: "GET", path: "/wp-login.php" }), "json", false);
    expect(Object.keys(row)).toHaveLength(22);
    expect(row).toMatchObject({ Protocol: "http", HoneytokenId: "", Action: "" });
  });

  it("reads [sentinel], takes the secret from the environment, and refuses a bad rule id", () => {
    const config = parseConfigText(`[sentinel]\nendpoint = "https://hp-x.westeurope-1.ingest.monitor.azure.com"\ndcr_immutable_id = "${DCR}"\ntenant_id = "t"\nclient_id = "c"\n`);
    expect(() => applyEnvOverrides(structuredClone(config), {})).toThrow(/client_secret/);
    const withSecret = applyEnvOverrides(config, { SENTINEL_CLIENT_SECRET: "from-env" });
    expect(withSecret.sentinel).toMatchObject({ enabled: true, clientSecret: "from-env", stream: "Custom-HackerPot_CL" });
    expect(createSentinelSink(withSecret)).toBeInstanceOf(SentinelSink);
    expect(() => parseConfigText(`[sentinel]\nendpoint = "https://x"\ndcr_immutable_id = "dcr-1"\ntenant_id = "t"\nclient_id = "c"\n`)).toThrow(/immutable id/);
    expect(classifyHost("hp-x.westeurope-1.ingest.monitor.azure.com", defaultResidencyConfig(), "eu")).toMatchObject({ region: "eu", basis: "host name" });
    const report = residencyReport({ ...withSecret, residency: { ...defaultResidencyConfig(), region: "eu" } });
    expect(report.endpoints.find((e) => e.section === "sentinel")).toMatchObject({ ok: true, key: "sentinel.endpoint" });
  });
});

describe("Google SecOps (Chronicle)", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  it("signs a service-account JWT, exchanges it, and posts UDM events", async () => {
    const google = await service((req) => {
      if (req.url === "/token") return { body: { access_token: "ya29.test", expires_in: 3600 } };
      return { body: {} };
    });
    const account = { client_email: "hp@proj.iam.gserviceaccount.com", private_key: pem, token_uri: `${google.url}/token` };
    const sink = new ChronicleSink({ customerId: CUSTOMER, endpoint: google.url, account, flushMs: 5, namespace: "prod" });
    sink.send(proven());
    sink.sendOperatorEntry(entry);
    await until(() => sink.stats().sent === 2);
    const exchange = new URLSearchParams(google.received.find((r) => r.url === "/token")!.body);
    expect(exchange.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const [head, claims, signature] = (exchange.get("assertion") ?? "").split(".") as [string, string, string];
    expect(createVerify("RSA-SHA256").update(`${head}.${claims}`).verify(publicKey, Buffer.from(signature, "base64url"))).toBe(true);
    expect(JSON.parse(Buffer.from(claims, "base64url").toString())).toMatchObject({ iss: account.client_email, scope: "https://www.googleapis.com/auth/malachite-ingestion", aud: account.token_uri });
    const post = google.received.find((r) => r.url === "/v2/udmevents:batchCreate")!;
    expect(post.headers.authorization).toBe("Bearer ya29.test");
    const body = JSON.parse(post.body);
    expect(body).toMatchObject({ customer_id: CUSTOMER, namespace: "prod" });
    expect(body.events[0]).toMatchObject({
      metadata: { event_type: "USER_LOGIN", product_name: "HackerPot", vendor_name: "OSQD", product_event_type: "hit" },
      principal: { ip: ["203.0.113.9"] },
      network: { application_protocol: "SSH" },
      security_result: [{ rule_name: "ssh-auth-bruteforce", severity: "HIGH", risk_score: 90 }],
      additional: { proof: "true", honeytoken_id: "ht-1", tenant: "acme" },
    });
    expect(body.events[1]).toMatchObject({ metadata: { event_type: "GENERIC_EVENT", product_event_type: "blockpush.push" }, target: { ip: ["203.0.113.9"] } });
    await sink.close();
  });

  it("sends unstructured entries under a log type", async () => {
    const google = await service((req) => (req.url === "/token" ? { body: { access_token: "t", expires_in: 3600 } } : { body: {} }));
    const sink = new ChronicleSink({ customerId: CUSTOMER, endpoint: google.url, account: { client_email: "a@b", private_key: pem, token_uri: `${google.url}/token` }, mode: "unstructured", logType: "HACKERPOT", flushMs: 5 });
    sink.send(proven());
    await until(() => sink.stats().sent === 1);
    const body = JSON.parse(google.received.find((r) => r.url === "/v2/unstructuredlogentries:batchCreate")!.body);
    expect(body.log_type).toBe("HACKERPOT");
    expect(JSON.parse(body.entries[0].log_text)).toMatchObject({ kind: "hit", ip: "203.0.113.9" });
    expect(body.entries[0].ts_epoch_microseconds).toMatch(/^\d+$/);
    await sink.close();
  });

  it("maps HTTP hits and names regional endpoints", () => {
    expect(chronicleUdmEvent(hit({ method: "GET", path: "/.env" })).metadata).toMatchObject({ event_type: "NETWORK_HTTP" });
    expect(chronicleEndpoint("us")).toBe("https://malachiteingestion-pa.googleapis.com");
    expect(chronicleEndpoint("europe-west2")).toBe("https://europe-west2-malachiteingestion-pa.googleapis.com");
    expect(classifyHost("europe-malachiteingestion-pa.googleapis.com", defaultResidencyConfig(), "eu")).toMatchObject({ region: "eu" });
    expect(classifyHost("europe-west2-malachiteingestion-pa.googleapis.com", defaultResidencyConfig(), "eu")).toMatchObject({ region: "uk" });
    expect(classifyHost("malachiteingestion-pa.googleapis.com", defaultResidencyConfig(), "eu")).toMatchObject({ region: "us" });
  });

  it("reads [chronicle] from a key file and refuses what would not work", () => {
    const dir = mkdtempSync(join(tmpdir(), "hp-chronicle-"));
    const file = join(dir, "sa.json");
    writeFileSync(file, JSON.stringify({ client_email: "hp@proj.iam.gserviceaccount.com", private_key: pem }));
    const config = applyEnvOverrides(parseConfigText(`[chronicle]\ncustomer_id = "${CUSTOMER}"\nregion = "europe"\ncredentials_file = "${file}"\n`), {});
    expect(createChronicleSink(config)).toBeInstanceOf(ChronicleSink);
    expect(() => applyEnvOverrides(parseConfigText(`[chronicle]\ncustomer_id = "${CUSTOMER}"\n`), {})).toThrow(/credentials_file/);
    expect(() => parseConfigText(`[chronicle]\ncustomer_id = "${CUSTOMER}"\nregion = "mars"\n`)).toThrow(/region/);
    expect(() => parseConfigText(`[chronicle]\ncustomer_id = "${CUSTOMER}"\nmode = "unstructured"\n`)).toThrow(/log_type/);
    writeFileSync(file, "{}");
    expect(() => createChronicleSink(config)).toThrow(/client_email/);
    expect(new GoogleServiceAccountTokenSource({ account: { client_email: "a@b", private_key: pem } }).assertion(0).split(".")).toHaveLength(3);
  });
});
