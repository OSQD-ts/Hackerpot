import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createHash, createHmac, generateKeyPairSync, verify } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { ConfigError, describeConfig, loadConfig, parseConfig, parseConfigText, planReload } from "../src/config/index.js";
import { changedSecretKeys, checkSecretReferences, resolveConfigSecrets, SecretResolver } from "../src/config/secrets.js";
import { findSecretSites } from "../src/config/secret-sites.js";
import { parseSecretReference, SecretReferenceError } from "../src/secrets/refs.js";
import { canonicalRequest, signRequest } from "../src/secrets/sigv4.js";
import { defaultSecretsConfig, type SecretsConfig } from "../src/secrets/types.js";
import { SecretProviders } from "../src/secrets/providers.js";
import { HoneypotEngine, MemoryStore, SplunkHecSink, WebhookDispatcher, startDashboard } from "../src/index.js";
import { hit } from "./helpers.js";

/**
 * Secret references: the grammar and its escape, each provider against a local fake of its
 * HTTP API, redaction in `hackerpot config`, and what a reload keeps when a provider fails.
 */

const dir = mkdtempSync(join(tmpdir(), "hackerpot-secrets-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function secretFile(name: string, content: string, mode = 0o600): string {
  const path = join(dir, name);
  writeFileSync(path, content);
  chmodSync(path, mode);
  return path;
}

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void;

/** A local HTTP server answering with `handler`; resolves to its base URL. */
async function fake(handler: Handler): Promise<{ url: string; server: Server }> {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk: Buffer) => (body += chunk.toString("utf8")));
    req.on("end", () => handler(req, body, res));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server };
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const servers: Server[] = [];
afterEach(() => {
  for (const server of servers.splice(0)) server.close();
});

function providers(patch: (c: SecretsConfig) => void = () => undefined, env: NodeJS.ProcessEnv = {}, warnings: string[] = []): SecretProviders {
  const config = defaultSecretsConfig();
  patch(config);
  return new SecretProviders(config, { timeoutMs: 2000, env, now: Date.now, warn: (m) => warnings.push(m) });
}

describe("the reference grammar", () => {
  it("parses every scheme", () => {
    expect(parseSecretReference("file:/run/secrets/x")).toEqual({ scheme: "file", path: "/run/secrets/x" });
    expect(parseSecretReference("env:DASHBOARD_PASSWORD")).toEqual({ scheme: "env", name: "DASHBOARD_PASSWORD" });
    expect(parseSecretReference("vault:secret/team/hackerpot#api_key")).toEqual({ scheme: "vault", mount: "secret", path: "team/hackerpot", field: "api_key" });
    expect(parseSecretReference("aws-sm:arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/x-AbCdEf#token")).toMatchObject({ scheme: "aws-sm", field: "token" });
    expect(parseSecretReference("gcp-sm:projects/p/secrets/s")).toEqual({ scheme: "gcp-sm", name: "projects/p/secrets/s/versions/latest", field: undefined });
    expect(parseSecretReference("azure-kv:my-vault/api-key/abc123")).toEqual({ scheme: "azure-kv", vault: "my-vault", secret: "api-key", version: "abc123" });
  });

  it("treats anything without a known scheme as a literal", () => {
    expect(parseSecretReference("s3cr3t-value-0123456789")).toBeUndefined();
    expect(parseSecretReference("https://hooks.example.com/x")).toBeUndefined();
    expect(parseSecretReference("literal:file:/not/a/path")).toBeUndefined();
  });

  it("refuses a malformed reference rather than reading it as a password, and points at the escape", () => {
    expect(() => parseSecretReference("file:relative/path")).toThrow(SecretReferenceError);
    expect(() => parseSecretReference("env:has space")).toThrow(/literal:env:/);
    expect(() => parseSecretReference("vault:onlymount")).toThrow(SecretReferenceError);
    expect(() => parseSecretReference("vault:secret/../x")).toThrow(SecretReferenceError);
    expect(() => parseSecretReference("gcp-sm:secrets/s")).toThrow(SecretReferenceError);
  });

  // Found by the fuzzer (tests/fuzz/corpus/secret-refs): the segment check quoted the segment, so
  // a secret pasted after `vault:` reached the log in the message meant to keep it out.
  it("never repeats the value in a refusal, whichever check refuses it", () => {
    for (const value of ["vault:hunter2 is my password/x", "gcp-sm:projects/p/secrets/s3cr3t value!", "vault:secret/../../sys"]) {
      let message = "";
      try {
        parseSecretReference(value);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message, value).not.toBe("");
      for (const part of value.slice(value.indexOf(":") + 1).split("/")) if (part.length > 3) expect(message, value).not.toContain(part);
    }
  });
});

describe("finding references in a config", () => {
  it("looks only in secret-bearing keys, so content that looks like a reference is left alone", () => {
    const config = parseConfig(
      {
        management: { api_keys: ["env:MGMT_KEY", "plain-key-0123456789"] },
        privacy: { key: "file:/run/secrets/privacy" },
        responses: { "fake-success": { body: "file:/etc/passwd" } },
        webhooks: [{ url: "env:SLACK_URL", secret: "literal:env:not-a-reference" }],
      },
      "<test>",
    );
    const keys = findSecretSites(config).map((site) => site.key);
    expect(keys).toEqual(expect.arrayContaining(["management.api_keys[0]", "privacy.key", "webhooks[0].url", "webhooks[0].secret"]));
    expect(keys.some((key) => key.startsWith("responses"))).toBe(false);
  });

  it("fails loading a config with a malformed reference, naming the key", () => {
    const path = join(dir, "bad.toml");
    writeFileSync(path, '[management]\napi_keys = ["env:not valid"]\n');
    expect(() => loadConfig({ path, env: {} })).toThrow(/\[management\.api_keys\[0\]\] env:/);
  });

  it("accepts references where the file's own checks would refuse the reference string", () => {
    expect(() => parseConfigText('[privacy]\nkey = "env:K"\n[dashboard]\ntoken = "env:T"\n[store.file]\nkey = "env:F"\n', "<test>")).not.toThrow();
  });
});

describe("file and env references", () => {
  it("reads a file trimmed, and an environment variable", async () => {
    const path = secretFile("api-key", "  file-key-0123456789\n");
    const config = parseConfig({ management: { api_keys: [`file:${path}`, "env:SECOND_KEY"] } }, "<test>");
    const resolved = await resolveConfigSecrets(config, { env: { SECOND_KEY: "env-key-0123456789" } });
    expect(resolved.config.management.apiKeys).toEqual(["file-key-0123456789", "env-key-0123456789"]);
    expect(config.management.apiKeys[0]).toBe(`file:${path}`);
    expect(resolved.resolved).toEqual(["management.api_keys[0]", "management.api_keys[1]"]);
  });

  it("warns when other users can read a secret file, and not when only the owner can", async () => {
    const open = secretFile("world-readable", "value-0123456789", 0o644);
    const closed = secretFile("owner-only", "value-0123456789", 0o600);
    const warnings: string[] = [];
    await providers(undefined, {}, warnings).read({ scheme: "file", path: closed });
    expect(warnings).toEqual([]);
    await providers(undefined, {}, warnings).read({ scheme: "file", path: open });
    expect(warnings).toEqual([expect.stringMatching(/readable by every user.*chmod 600/)]);
  });

  it("refuses an oversized or empty file", async () => {
    await expect(providers().read({ scheme: "file", path: secretFile("big", "x".repeat(70 * 1024)) })).rejects.toThrow(/larger than/);
    await expect(providers().read({ scheme: "file", path: secretFile("empty", "\n") })).rejects.toThrow(/empty/);
  });

  it("unescapes literal: values and never reads them", async () => {
    const config = parseConfig({ dashboard: { token: "literal:env:this-is-the-real-token" } }, "<test>");
    const resolved = await resolveConfigSecrets(config, { env: {} });
    expect(resolved.config.dashboard.auth).toEqual({ kind: "token", token: "env:this-is-the-real-token" });
  });

  it("fails at startup naming the key and never the value", async () => {
    const config = parseConfig({ dashboard: { token: "env:MISSING_TOKEN" }, privacy: { key: `file:${join(dir, "nope")}` } }, "<test>");
    const error = await resolveConfigSecrets(config, { env: {} }).then(() => new Error("resolved"), (err: unknown) => err as Error);
    expect(error).toBeInstanceOf(ConfigError);
    expect(error.message).toMatch(/\[dashboard\.auth\.token\] environment variable MISSING_TOKEN is not set/);
    expect(error.message).toMatch(/\[privacy\.key\] file .* cannot be read/);
  });

  it("checks a resolved value the way the file's own value is checked", async () => {
    const config = parseConfig({ privacy: { key: "env:SHORT" } }, "<test>");
    await expect(resolveConfigSecrets(config, { env: { SHORT: "short" } })).rejects.toThrow(/\[privacy\.key\] must be at least 16 characters.*reference/);
    const fileKey = parseConfig({ store: { file: { key: "env:FILE_KEY" } } }, "<test>");
    await expect(resolveConfigSecrets(fileKey, { env: { FILE_KEY: "not-a-key" } })).rejects.toThrow(/\[store\.file\.key\]/);
  });

  it("resolves a reference given through an environment override", async () => {
    const path = secretFile("dash-password", "a-password-from-a-file");
    const toml = join(dir, "env-override.toml");
    writeFileSync(toml, '[dashboard]\nusername = "ops"\npassword = "placeholder"\n');
    const config = loadConfig({ path: toml, env: { DASHBOARD_PASSWORD: `file:${path}`, DASHBOARD_TOKEN: undefined } });
    expect(config.dashboard.auth).toEqual({ kind: "basic", username: "ops", password: `file:${path}` });
    const { config: resolved } = await resolveConfigSecrets(config, { env: {} });
    expect(resolved.dashboard.auth).toEqual({ kind: "basic", username: "ops", password: "a-password-from-a-file" });
  });
});

describe("hackerpot config", () => {
  it("prints references as written and still redacts literal secrets", () => {
    const config = parseConfig({ management: { api_keys: ["vault:secret/hp#key", "literal-key-0123456789"] }, store: { redis: { url: "env:REDIS_URL" } } }, "<test>");
    const printed = JSON.parse(describeConfig(config)) as { management: { apiKeys: string[] }; store: { redis: { url: string } } };
    expect(printed.management.apiKeys).toEqual(["vault:secret/hp#key", "«redacted»"]);
    expect(printed.store.redis.url).toBe("env:REDIS_URL");
  });

  it("shows a resolved config's references in place of its values", async () => {
    const path = secretFile("printed", "printed-secret-0123456789");
    const config = parseConfig({ management: { api_keys: [`file:${path}`] } }, "<test>");
    const { config: resolved } = await resolveConfigSecrets(config, { env: {} });
    const printed = describeConfig(resolved);
    expect(printed).toContain(`file:${path}`);
    expect(printed).not.toContain("printed-secret-0123456789");
  });

  it("redacts a compound credential name such as management_api_key", () => {
    const config = parseConfig({ dashboard: { management_api_key: "dashboard-reads-with-this" } }, "<test>");
    expect(describeConfig(config)).not.toContain("dashboard-reads-with-this");
  });
});

describe("a reload or refresh", () => {
  it("keeps the running value of a reference that fails, and says so", async () => {
    const path = secretFile("rotating", "first-key-0123456789");
    const written = parseConfig({ management: { api_keys: [`file:${path}`] } }, "<test>");
    const running = (await resolveConfigSecrets(written, { env: {} })).config;
    rmSync(path);
    const again = await resolveConfigSecrets(written, { env: {}, previous: running });
    expect(again.config.management.apiKeys).toEqual(["first-key-0123456789"]);
    expect(again.kept).toEqual([{ key: "management.api_keys[0]", error: expect.stringMatching(/cannot be read/) }]);
  });

  it("fails on a reference that is new and cannot be read, since there is nothing to keep", async () => {
    const running = (await resolveConfigSecrets(parseConfig({ management: { api_keys: ["k-0123456789abcdef"] } }, "<test>"), { env: {} })).config;
    const next = parseConfig({ management: { api_keys: ["env:NEW_KEY"] } }, "<test>");
    await expect(resolveConfigSecrets(next, { env: {}, previous: running })).rejects.toThrow(ConfigError);
  });

  it("reports a rotated management key by name and plans it as applied without a restart", async () => {
    const path = secretFile("mgmt", "old-key-0123456789");
    const written = parseConfig({ management: { enabled: true, api_keys: [`file:${path}`] } }, "<test>");
    const running = (await resolveConfigSecrets(written, { env: {} })).config;
    writeFileSync(path, "new-key-0123456789");
    const next = (await resolveConfigSecrets(written, { env: {}, previous: running })).config;
    expect(changedSecretKeys(written, running, next)).toEqual(["management.api_keys[0]"]);
    const plan = planReload(running, next);
    expect(plan.applied).toEqual(["management.keys"]);
    expect(plan.requiresRestart).toEqual([]);
  });

  it("plans sink and dashboard credentials as swappable, and anything else beside them as a restart", () => {
    const base = parseConfig({ splunk: { url: "https://splunk.example:8088", token: "t1" }, webhooks: [{ url: "https://a.example/h", secret: "s1" }], dashboard: { enabled: true, token: "dashboard-token-000001" } }, "<test>");
    const rotated = parseConfig({ splunk: { url: "https://splunk.example:8088", token: "t2" }, webhooks: [{ url: "https://a.example/h", secret: "s2" }], dashboard: { enabled: true, token: "dashboard-token-000002" } }, "<test>");
    expect(planReload(base, rotated)).toEqual({ applied: ["splunk.token", "webhooks.credentials", "dashboard.credentials"], requiresRestart: [], unchanged: false });
    const alsoMoved = parseConfig({ splunk: { url: "https://other.example:8088", token: "t2" }, webhooks: [{ url: "https://a.example/h", secret: "s2" }], dashboard: { enabled: true, token: "dashboard-token-000002" } }, "<test>");
    const plan = planReload(base, alsoMoved);
    expect(plan.applied).not.toContain("splunk.token");
    expect(plan.requiresRestart.map((r) => r.key)).toContain("splunk");
  });
});

describe("HashiCorp Vault", () => {
  it("reads a KV v2 field with a token, sending the namespace", async () => {
    const seen: Array<Record<string, string | string[] | undefined>> = [];
    const { url, server } = await fake((req, _body, res) => {
      seen.push(req.headers);
      if (req.url === "/v1/secret/data/hackerpot" && req.headers["x-vault-token"] === "root-token") return json(res, 200, { data: { data: { api_key: "from-vault-0123456789", other: "x" } } });
      json(res, 403, { errors: ["permission denied"] });
    });
    servers.push(server);
    const p = providers((c) => Object.assign(c.vault, { address: url, namespace: "team-a", token: "env:VT" }), { VT: "root-token" });
    expect(await p.read(parseSecretReference("vault:secret/hackerpot#api_key")!)).toBe("from-vault-0123456789");
    expect(seen[0]!["x-vault-namespace"]).toBe("team-a");
    await expect(p.read(parseSecretReference("vault:secret/hackerpot")!)).rejects.toThrow(/holds 2 fields/);
  });

  it("logs in with AppRole and with Kubernetes auth, caching the client token", async () => {
    const logins: string[] = [];
    const { url, server } = await fake((req, body, res) => {
      if (req.method === "POST" && req.url === "/v1/auth/approle/login") {
        logins.push(body);
        return json(res, 200, { auth: { client_token: "approle-token", lease_duration: 3600 } });
      }
      if (req.method === "POST" && req.url === "/v1/auth/k8s-custom/login") {
        logins.push(body);
        return json(res, 200, { auth: { client_token: "k8s-token", lease_duration: 600 } });
      }
      const token = req.headers["x-vault-token"];
      if (req.url === "/v1/kv/data/app" && (token === "approle-token" || token === "k8s-token")) return json(res, 200, { data: { data: { only: `via-${token}` } } });
      json(res, 403, { errors: ["permission denied"] });
    });
    servers.push(server);
    const approle = providers((c) => Object.assign(c.vault, { address: url, auth: "approle", roleId: "role-1", secretId: "literal:sid" }));
    expect(await approle.read(parseSecretReference("vault:kv/app")!)).toBe("via-approle-token");
    await approle.read(parseSecretReference("vault:kv/app")!);
    expect(logins).toEqual([JSON.stringify({ role_id: "role-1", secret_id: "sid" })]);

    const jwt = secretFile("sa-token", "eyJ.service.account");
    const k8s = providers((c) => Object.assign(c.vault, { address: url, auth: "kubernetes", authMount: "k8s-custom", role: "hackerpot", jwtFile: jwt }));
    expect(await k8s.read(parseSecretReference("vault:kv/app")!)).toBe("via-k8s-token");
    expect(JSON.parse(logins[1]!)).toEqual({ role: "hackerpot", jwt: "eyJ.service.account" });
  });

  it("names the refusal without echoing the body", async () => {
    const { url, server } = await fake((_req, _body, res) => json(res, 403, { errors: ["permission denied"], echo: "do-not-print" }));
    servers.push(server);
    const p = providers((c) => Object.assign(c.vault, { address: url, token: "t" }));
    const error = await p.read(parseSecretReference("vault:secret/x#y")!).then(() => new Error("resolved"), (err: unknown) => err as Error);
    expect(error.message).toBe("Vault (secret/x) answered 403 (permission denied)");
  });
});

describe("AWS Signature Version 4", () => {
  it("matches the published get-vanilla test vector", () => {
    const headers = signRequest(
      { method: "GET", url: "https://example.amazonaws.com/", headers: {}, body: "" },
      { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" },
      "us-east-1",
      "service",
      new Date("2015-08-30T12:36:00Z"),
    );
    expect(headers["authorization"]).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    );
  });

  it("sorts and encodes the query string the way the vectors do", () => {
    const { text } = canonicalRequest({ method: "GET", url: "https://example.amazonaws.com/?Param2=value2&Param1=value1", headers: { "x-amz-date": "20150830T123600Z" }, body: "" });
    expect(text.split("\n")[2]).toBe("Param1=value1&Param2=value2");
  });
});

/** Verifies a SigV4 request independently of the signer, as the service would. */
function verifySigV4(req: IncomingMessage, body: string, secret: string): boolean {
  const auth = String(req.headers.authorization ?? "");
  const match = /Credential=[^/]+\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})/.exec(auth);
  if (!match) return false;
  const [, day, region, service, signed, signature] = match as unknown as [string, string, string, string, string, string];
  const names = signed.split(";");
  const canonical = ["POST", "/", "", names.map((n) => `${n}:${String(req.headers[n]).trim()}\n`).join(""), signed, createHash("sha256").update(body).digest("hex")].join("\n");
  const toSign = ["AWS4-HMAC-SHA256", String(req.headers["x-amz-date"]), `${day}/${region}/${service}/aws4_request`, createHash("sha256").update(canonical).digest("hex")].join("\n");
  let key: Buffer = createHmac("sha256", `AWS4${secret}`).update(day).digest();
  for (const part of [region, service, "aws4_request"]) key = createHmac("sha256", key).update(part).digest();
  return createHmac("sha256", key).update(toSign).digest("hex") === signature;
}

describe("AWS Secrets Manager", () => {
  it("signs GetSecretValue with credentials from the environment and picks a JSON field", async () => {
    let verified = false;
    const { url, server } = await fake((req, body, res) => {
      verified = verifySigV4(req, body, "secret-access-key") && req.headers["x-amz-target"] === "secretsmanager.GetSecretValue" && req.headers["x-amz-security-token"] === "session";
      if (!verified) return json(res, 400, { __type: "com.amazonaws#InvalidSignatureException" });
      expect(JSON.parse(body)).toEqual({ SecretId: "prod/hackerpot" });
      json(res, 200, { SecretString: JSON.stringify({ token: "from-aws-0123456789" }) });
    });
    servers.push(server);
    const p = providers((c) => Object.assign(c.aws, { region: "eu-central-1", endpoint: url }), { AWS_ACCESS_KEY_ID: "AKID", AWS_SECRET_ACCESS_KEY: "secret-access-key", AWS_SESSION_TOKEN: "session" });
    expect(await p.read(parseSecretReference("aws-sm:prod/hackerpot#token")!)).toBe("from-aws-0123456789");
    expect(verified).toBe(true);
  });

  it("gets credentials through web identity (IRSA), then through IMDSv2", async () => {
    const tokenFile = secretFile("web-identity", "oidc-jwt");
    const sm = await fake((req, body, res) => (verifySigV4(req, body, "assumed-secret") || verifySigV4(req, body, "imds-secret") ? json(res, 200, { SecretString: "plain-value" }) : json(res, 400, {})));
    const sts = await fake((_req, body, res) => {
      const form = new URLSearchParams(body);
      expect(form.get("Action")).toBe("AssumeRoleWithWebIdentity");
      expect(form.get("WebIdentityToken")).toBe("oidc-jwt");
      res.writeHead(200, { "content-type": "text/xml" });
      res.end(`<AssumeRoleWithWebIdentityResponse><Credentials><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>assumed-secret</SecretAccessKey><SessionToken>st</SessionToken><Expiration>2999-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResponse>`);
    });
    const imds = await fake((req, _body, res) => {
      if (req.method === "PUT" && req.url === "/latest/api/token") return void res.end("imds-session");
      if (req.headers["x-aws-ec2-metadata-token"] !== "imds-session") return void res.writeHead(401).end();
      if (req.url === "/latest/meta-data/iam/security-credentials/") return void res.end("hackerpot-role\n");
      if (req.url === "/latest/meta-data/iam/security-credentials/hackerpot-role") return json(res, 200, { AccessKeyId: "ASIA2", SecretAccessKey: "imds-secret", Token: "t", Expiration: "2999-01-01T00:00:00Z" });
      res.writeHead(404).end();
    });
    servers.push(sm.server, sts.server, imds.server);
    const web = providers((c) => Object.assign(c.aws, { region: "eu-central-1", endpoint: sm.url, stsEndpoint: sts.url }), { AWS_WEB_IDENTITY_TOKEN_FILE: tokenFile, AWS_ROLE_ARN: "arn:aws:iam::1:role/x" });
    expect(await web.read(parseSecretReference("aws-sm:x")!)).toBe("plain-value");
    const instance = providers((c) => Object.assign(c.aws, { region: "eu-central-1", endpoint: sm.url, imdsEndpoint: imds.url }));
    expect(await instance.read(parseSecretReference("aws-sm:x")!)).toBe("plain-value");
  });
});

describe("Google Secret Manager", () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });

  it("exchanges a service-account JWT for a token and reads the payload", async () => {
    let assertionOk = false;
    const auth = await fake((_req, body, res) => {
      const assertion = new URLSearchParams(body).get("assertion") ?? "";
      const [header, claims, signature] = assertion.split(".");
      assertionOk = verify("RSA-SHA256", Buffer.from(`${header}.${claims}`), publicKey, Buffer.from(signature!, "base64url"));
      const parsed = JSON.parse(Buffer.from(claims!, "base64url").toString()) as { iss: string; scope: string };
      expect(parsed.iss).toBe("hp@project.iam.gserviceaccount.com");
      json(res, 200, { access_token: "gcp-token", expires_in: 3600 });
    });
    const api = await fake((req, _body, res) => {
      if (req.url === "/v1/projects/p/secrets/s/versions/latest:access" && req.headers.authorization === "Bearer gcp-token") return json(res, 200, { payload: { data: Buffer.from("from-gcp-0123456789").toString("base64") } });
      json(res, 403, { error: { status: "PERMISSION_DENIED" } });
    });
    servers.push(auth.server, api.server);
    const keyFile = secretFile("sa.json", JSON.stringify({ type: "service_account", client_email: "hp@project.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }), token_uri: `${auth.url}/token` }));
    const p = providers((c) => Object.assign(c.gcp, { credentialsFile: keyFile, endpoint: api.url }));
    expect(await p.read(parseSecretReference("gcp-sm:projects/p/secrets/s")!)).toBe("from-gcp-0123456789");
    expect(assertionOk).toBe(true);
  });

  it("uses the metadata server when there is no key file", async () => {
    const metadata = await fake((req, _body, res) => (req.headers["metadata-flavor"] === "Google" ? json(res, 200, { access_token: "md-token", expires_in: 300 }) : json(res, 403, {})));
    const api = await fake((req, _body, res) => json(res, req.headers.authorization === "Bearer md-token" ? 200 : 401, { payload: { data: Buffer.from('{"a":"b"}').toString("base64") } }));
    servers.push(metadata.server, api.server);
    const p = providers((c) => Object.assign(c.gcp, { metadataEndpoint: metadata.url, endpoint: api.url }));
    expect(await p.read(parseSecretReference("gcp-sm:projects/p/secrets/s/versions/3#a")!)).toBe("b");
  });
});

describe("Azure Key Vault", () => {
  it("reads with client credentials", async () => {
    const login = await fake((req, body, res) => {
      const form = new URLSearchParams(body);
      expect(req.url).toBe("/tenant-1/oauth2/v2.0/token");
      expect(form.get("scope")).toBe("https://vault.azure.net/.default");
      json(res, form.get("client_secret") === "cs" ? 200 : 401, { access_token: "az-token", expires_in: 3600 });
    });
    const vault = await fake((req, _body, res) => {
      if (req.url === "/secrets/api-key?api-version=7.4" && req.headers.authorization === "Bearer az-token") return json(res, 200, { value: "from-azure-0123456789" });
      json(res, 403, { error: { code: "Forbidden" } });
    });
    servers.push(login.server, vault.server);
    const port = new URL(vault.url).port;
    const p = providers((c) => Object.assign(c.azure, { auth: "client-credentials", tenantId: "tenant-1", clientId: "app", clientSecret: "env:AZ", authority: login.url, endpoint: `http://{vault}:${port}` }), { AZ: "cs" });
    expect(await p.read(parseSecretReference("azure-kv:localhost/api-key")!)).toBe("from-azure-0123456789");
    await expect(p.read(parseSecretReference("azure-kv:localhost/other")!)).rejects.toThrow("Azure Key Vault (localhost) answered 403 (Forbidden)");
  });

  it("reads with a managed identity from IMDS", async () => {
    const imds = await fake((req, _body, res) => {
      const url = new URL(req.url!, "http://x");
      if (url.pathname === "/metadata/identity/oauth2/token" && req.headers.metadata === "true" && url.searchParams.get("resource") === "https://vault.azure.net") return json(res, 200, { access_token: "mi-token", expires_in: "3600" });
      json(res, 400, { error: "invalid_request" });
    });
    const vault = await fake((req, _body, res) => json(res, req.headers.authorization === "Bearer mi-token" ? 200 : 401, { value: `vault=${req.headers.host}` }));
    servers.push(imds.server, vault.server);
    const port = new URL(vault.url).port;
    const p = providers((c) => Object.assign(c.azure, { imdsEndpoint: imds.url, endpoint: `http://{vault}:${port}` }));
    // {vault} is substituted into the host: a name that resolves locally stands in for a real vault.
    expect(await p.read(parseSecretReference("azure-kv:localhost/api-key")!)).toBe(`vault=localhost:${port}`);
  });
});

describe("hackerpot secrets check", () => {
  it("lists every reference by key with whether it resolved, never the value", async () => {
    const path = secretFile("checked", "checked-value-0123456789");
    const config = parseConfig({ management: { api_keys: [`file:${path}`, "env:ABSENT"] } }, "<test>");
    const { checks } = await checkSecretReferences(config, { env: {} });
    expect(checks).toEqual([
      { key: "management.api_keys[0]", scheme: "file", reference: `file:${path}`, ok: true },
      { key: "management.api_keys[1]", scheme: "env", reference: "env:ABSENT", ok: false, error: "environment variable ABSENT is not set" },
    ]);
    expect(JSON.stringify(checks)).not.toContain("checked-value");
  });

  it("reuses one resolver's providers across passes", () => {
    expect(new SecretResolver(defaultSecretsConfig()).providers).toBeInstanceOf(SecretProviders);
  });
});


describe("swapping credentials in place", () => {
  it("sends the new Splunk token on the next batch", async () => {
    const tokens: string[] = [];
    const hec = await fake((req, _body, res) => {
      tokens.push(String(req.headers.authorization));
      json(res, 200, { text: "Success", code: 0 });
    });
    servers.push(hec.server);
    const sink = new SplunkHecSink({ url: hec.url, token: "old-token", batchSize: 1, flushMs: 5 });
    sink.send(hit({ ip: "198.51.100.1" }));
    for (let i = 0; i < 50 && tokens.length < 1; i += 1) await new Promise((r) => setTimeout(r, 20));
    sink.setToken("new-token");
    sink.send(hit({ ip: "198.51.100.2" }));
    for (let i = 0; i < 50 && tokens.length < 2; i += 1) await new Promise((r) => setTimeout(r, 20));
    await sink.close();
    expect(tokens).toEqual(["Splunk old-token", "Splunk new-token"]);
  });

  it("rotates webhook credentials only when nothing else about the hooks changed", () => {
    const dispatcher = new WebhookDispatcher({ webhooks: [{ url: "https://a.example/h", secret: "s1" }] });
    expect(dispatcher.rotateCredentials([{ url: "https://a.example/h", secret: "s2" }])).toBe(true);
    expect(dispatcher.rotateCredentials([{ url: "https://a.example/h", secret: "s3", maxRetries: 9 }])).toBe(false);
    expect(dispatcher.rotateCredentials([])).toBe(false);
  });

  it("swaps a dashboard token without a restart, and refuses a credential the mode does not use", async () => {
    const engine = new HoneypotEngine({ store: new MemoryStore(), enricher: null });
    const server = await startDashboard(engine, { port: 0, auth: { token: "first-dashboard-token" } });
    try {
      const status = async (token: string): Promise<number> => (await fetch(`${server.url}api/stats`, { headers: { authorization: `Bearer ${token}` } })).status;
      expect(await status("first-dashboard-token")).toBe(200);
      expect(server.rotateCredentials({ password: "not-for-a-token-dashboard" })).toBe(false);
      expect(server.rotateCredentials({ token: "second-dashboard-token" })).toBe(true);
      expect(await status("second-dashboard-token")).toBe(200);
      expect(await status("first-dashboard-token")).toBe(401);
    } finally {
      await server.close();
    }
  });
});
