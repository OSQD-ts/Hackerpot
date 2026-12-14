import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { applyEnvOverrides, ConfigError, parseConfig } from "../src/config/index.js";
import { fileEncryption } from "../src/config/build.js";
import { resolveConfigSecrets } from "../src/config/secrets.js";
import type { HackerpotConfig } from "../src/config/schema.js";
import { storeCommand } from "../src/data-cli.js";
import { KeyService, parseKmsReference } from "../src/secrets/kms.js";
import { SecretProviders } from "../src/secrets/providers.js";
import { signRequest } from "../src/secrets/sigv4.js";
import { defaultSecretsConfig, type SecretsConfig } from "../src/secrets/types.js";
import { RecordCipher } from "../src/stores/cipher.js";
import { clearDataKeyCache, readDataKeyFile } from "../src/stores/data-keys.js";

/**
 * Envelope encryption with a key service: each provider against a local fake that implements
 * the documented request and response shapes (AWS KMS JSON 1.1 with SigV4, Cloud KMS
 * encrypt/decrypt, Key Vault wrapkey/unwrapkey, Vault Transit datakey/decrypt), then the data
 * key file, the startup unwrap and its cache, per-tenant keys, and rotation by store rekey.
 */

const dir = mkdtempSync(join(tmpdir(), "hackerpot-kms-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void;
const servers: Server[] = [];
afterEach(() => {
  for (const server of servers.splice(0)) server.close();
});
beforeEach(() => clearDataKeyCache());

async function fake(handler: Handler): Promise<string> {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk: Buffer) => (body += chunk.toString("utf8")));
    req.on("end", () => handler(req, body, res));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/** A fake key service's "encryption": an opaque handle, remembered with the context it was bound to. */
class Vaulted {
  private readonly store = new Map<string, { key: Buffer; context: string }>();
  calls = 0;
  wrap(key: Buffer, context: string): string {
    const handle = randomBytes(24).toString("base64");
    this.store.set(handle, { key, context });
    return handle;
  }
  unwrap(handle: string, context: string): Buffer | undefined {
    const found = this.store.get(handle);
    return found && found.context === context ? found.key : undefined;
  }
}

function providers(patch: (c: SecretsConfig) => void, env: NodeJS.ProcessEnv = {}): SecretProviders {
  const config = defaultSecretsConfig();
  patch(config);
  return new SecretProviders(config, { timeoutMs: 2000, env, now: Date.now, warn: () => undefined });
}

const AWS_ENV = { AWS_ACCESS_KEY_ID: "AKIDEXAMPLE", AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const AWS_KEY = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

/** AWS KMS: GenerateDataKey and Decrypt, JSON 1.1, with the SigV4 signature checked by recomputing it. */
async function fakeAwsKms(vault: Vaulted): Promise<string> {
  let base = "";
  base = await fake((req, body, res) => {
    vault.calls += 1;
    const headers = req.headers as Record<string, string>;
    const stamp = headers["x-amz-date"]!;
    const at = new Date(`${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`);
    const expected = signRequest({ method: "POST", url: `${base}/`, headers: { "content-type": headers["content-type"]!, "x-amz-target": headers["x-amz-target"]! }, body }, { accessKeyId: AWS_ENV.AWS_ACCESS_KEY_ID, secretAccessKey: AWS_ENV.AWS_SECRET_ACCESS_KEY }, "eu-central-1", "kms", at);
    if (headers["authorization"] !== expected["authorization"] || headers["content-type"] !== "application/x-amz-json-1.1") return json(res, 403, { __type: "InvalidSignatureException" });
    const request = JSON.parse(body) as { KeyId: string; KeySpec?: string; CiphertextBlob?: string; EncryptionContext?: Record<string, string> };
    if (request.KeyId !== AWS_KEY) return json(res, 400, { __type: "NotFoundException" });
    const context = JSON.stringify(request.EncryptionContext ?? {});
    if (headers["x-amz-target"] === "TrentService.GenerateDataKey") {
      if (request.KeySpec !== "AES_256") return json(res, 400, { __type: "ValidationException" });
      const key = randomBytes(32);
      return json(res, 200, { KeyId: AWS_KEY, Plaintext: key.toString("base64"), CiphertextBlob: vault.wrap(key, context) });
    }
    if (headers["x-amz-target"] === "TrentService.Decrypt") {
      const key = vault.unwrap(request.CiphertextBlob ?? "", context);
      return key ? json(res, 200, { KeyId: AWS_KEY, Plaintext: key.toString("base64") }) : json(res, 400, { __type: "InvalidCiphertextException" });
    }
    json(res, 400, { __type: "UnknownOperationException" });
  });
  return base;
}

/** Cloud KMS encrypt/decrypt behind a metadata-server token, with the AAD checked. */
async function fakeGcpKms(vault: Vaulted): Promise<string> {
  return fake((req, body, res) => {
    if (req.url?.startsWith("/computeMetadata/")) {
      if (req.headers["metadata-flavor"] !== "Google") return json(res, 403, {});
      return json(res, 200, { access_token: "gcp-token", expires_in: 3600 });
    }
    vault.calls += 1;
    if (req.headers.authorization !== "Bearer gcp-token") return json(res, 401, { error: { status: "UNAUTHENTICATED" } });
    const name = "projects/p/locations/europe-west3/keyRings/r/cryptoKeys/k";
    const request = JSON.parse(body) as { plaintext?: string; ciphertext?: string; additionalAuthenticatedData?: string };
    if (req.url === `/v1/${name}:encrypt`) return json(res, 200, { name: `${name}/cryptoKeyVersions/1`, ciphertext: vault.wrap(Buffer.from(request.plaintext!, "base64"), request.additionalAuthenticatedData ?? "") });
    if (req.url === `/v1/${name}:decrypt`) {
      const key = vault.unwrap(request.ciphertext ?? "", request.additionalAuthenticatedData ?? "");
      return key ? json(res, 200, { plaintext: key.toString("base64") }) : json(res, 400, { error: { status: "INVALID_ARGUMENT" } });
    }
    json(res, 404, { error: { status: "NOT_FOUND" } });
  });
}

/** Key Vault wrapkey/unwrapkey behind an IMDS token; unwrap must name the version the kid gave. */
async function fakeAzureKv(vault: Vaulted): Promise<string> {
  return fake((req, body, res) => {
    if (req.url?.startsWith("/metadata/identity/")) return json(res, 200, { access_token: "az-token", expires_in: "3600" });
    vault.calls += 1;
    if (req.headers.authorization !== "Bearer az-token") return json(res, 401, { error: { code: "Unauthorized" } });
    const request = JSON.parse(body) as { alg: string; value: string };
    if (request.alg !== "RSA-OAEP-256") return json(res, 400, { error: { code: "BadParameter" } });
    if (req.url === "/vaults/hpvault/keys/hpkey/wrapkey?api-version=7.4") {
      return json(res, 200, { kid: "https://hpvault.vault.azure.net/keys/hpkey/v7abc", value: Buffer.from(vault.wrap(Buffer.from(request.value, "base64url"), "")).toString("base64url") });
    }
    if (req.url === "/vaults/hpvault/keys/hpkey/v7abc/unwrapkey?api-version=7.4") {
      const key = vault.unwrap(Buffer.from(request.value, "base64url").toString(), "");
      return key ? json(res, 200, { kid: "https://hpvault.vault.azure.net/keys/hpkey/v7abc", value: key.toString("base64url") }) : json(res, 400, { error: { code: "BadParameter" } });
    }
    json(res, 404, { error: { code: "KeyNotFound" } });
  });
}

/** Vault Transit datakey/plaintext and decrypt, token auth. */
async function fakeTransit(vault: Vaulted, options: { refuseDecrypt?: boolean } = {}): Promise<string> {
  return fake((req, body, res) => {
    vault.calls += 1;
    if (req.headers["x-vault-token"] !== "s.transit-token") return json(res, 403, { errors: ["permission denied"] });
    if (req.method === "POST" && req.url === "/v1/transit/datakey/plaintext/hackerpot") {
      const key = randomBytes(32);
      return json(res, 200, { data: { plaintext: key.toString("base64"), ciphertext: `vault:v1:${vault.wrap(key, "")}` } });
    }
    if (req.method === "POST" && req.url === "/v1/transit/decrypt/hackerpot") {
      if (options.refuseDecrypt) return json(res, 403, { errors: ["permission denied"] });
      const ciphertext = (JSON.parse(body) as { ciphertext: string }).ciphertext;
      const key = vault.unwrap(ciphertext.replace(/^vault:v1:/, ""), "");
      return key ? json(res, 200, { data: { plaintext: key.toString("base64") } }) : json(res, 400, { errors: ["invalid ciphertext"] });
    }
    json(res, 404, { errors: [] });
  });
}

describe("kms references", () => {
  it("parses each provider's form", () => {
    expect(parseKmsReference(`aws-kms:${AWS_KEY}`)).toEqual({ scheme: "aws-kms", keyId: AWS_KEY, region: "eu-central-1" });
    expect(parseKmsReference("aws-kms:alias/hackerpot")).toEqual({ scheme: "aws-kms", keyId: "alias/hackerpot", region: "" });
    expect(parseKmsReference("gcp-kms:projects/p/locations/europe-west3/keyRings/r/cryptoKeys/k")).toMatchObject({ scheme: "gcp-kms", location: "europe-west3" });
    expect(parseKmsReference("azure-kv-key:hpvault/hpkey/abc123")).toEqual({ scheme: "azure-kv-key", vault: "hpvault", key: "hpkey", version: "abc123" });
    expect(parseKmsReference("vault-transit:transit/hackerpot")).toEqual({ scheme: "vault-transit", mount: "transit", key: "hackerpot" });
  });

  it("refuses what does not parse", () => {
    for (const bad of ["aws-kms:arn:aws:kms:nowhere:1:key/x", "gcp-kms:projects/p/keyRings/r", "azure-kv-key:v", "vault-transit:hackerpot", "vault-transit:../x", "kms:x"]) {
      expect(() => parseKmsReference(bad), bad).toThrow();
    }
  });
});

describe("each key service", () => {
  it("AWS KMS: GenerateDataKey, then Decrypt with the same encryption context", async () => {
    const vault = new Vaulted();
    const url = await fakeAwsKms(vault);
    const service = new KeyService(providers((c) => Object.assign(c.aws, { kmsEndpoint: url }), AWS_ENV));
    const { key, wrapped } = await service.generate(`aws-kms:${AWS_KEY}`, { purpose: "hackerpot-store", tenant: "acme" });
    expect(key).toHaveLength(32);
    expect((await service.unwrap(wrapped)).equals(key)).toBe(true);
    // The context is bound: the same blob under another tenant does not open.
    await expect(service.unwrap({ ...wrapped, context: { purpose: "hackerpot-store", tenant: "other" } })).rejects.toThrow("AWS KMS Decrypt answered 400 (InvalidCiphertextException)");
  });

  it("Cloud KMS: a key drawn locally, wrapped with encrypt, opened with decrypt and the same AAD", async () => {
    const vault = new Vaulted();
    const url = await fakeGcpKms(vault);
    const service = new KeyService(providers((c) => Object.assign(c.gcp, { kmsEndpoint: url, metadataEndpoint: url })));
    const ref = "gcp-kms:projects/p/locations/europe-west3/keyRings/r/cryptoKeys/k";
    const { key, wrapped } = await service.generate(ref, { purpose: "hackerpot-store" });
    expect((await service.unwrap(wrapped)).equals(key)).toBe(true);
    await expect(service.unwrap({ ...wrapped, context: { purpose: "other" } })).rejects.toThrow("Google Cloud KMS decrypt answered 400 (INVALID_ARGUMENT)");
  });

  it("Azure Key Vault: wrapkey, and unwrapkey at the version the kid names", async () => {
    const vault = new Vaulted();
    const url = await fakeAzureKv(vault);
    const service = new KeyService(providers((c) => Object.assign(c.azure, { imdsEndpoint: url, endpoint: `${url}/vaults/{vault}` })));
    const { key, wrapped } = await service.generate("azure-kv-key:hpvault/hpkey", {});
    expect(wrapped.kmsKey).toBe("https://hpvault.vault.azure.net/keys/hpkey/v7abc");
    expect((await service.unwrap(wrapped)).equals(key)).toBe(true);
  });

  it("Vault Transit: datakey/plaintext, then decrypt", async () => {
    const vault = new Vaulted();
    const url = await fakeTransit(vault);
    const service = new KeyService(providers((c) => Object.assign(c.vault, { address: url, token: "s.transit-token" })));
    const { key, wrapped } = await service.generate("vault-transit:transit/hackerpot", {});
    expect(wrapped.wrapped).toMatch(/^vault:v1:/);
    expect((await service.unwrap(wrapped)).equals(key)).toBe(true);
  });
});

function transitConfig(url: string, extra: Record<string, unknown> = {}, sensor: Record<string, unknown> = {}): HackerpotConfig {
  return parseConfig(
    {
      sensor,
      store: { file: { path: join(dir, `hits-${Math.random().toString(36).slice(2)}.jsonl`), encrypt: true, kms: "vault-transit:transit/hackerpot", ...extra } },
      secrets: { vault: { address: url, token: "s.transit-token" } },
    },
    "<test>",
  );
}

describe("data keys for the file store", () => {
  it("makes a data key on first start, keeps it wrapped beside the data, and seals with it", async () => {
    const vault = new Vaulted();
    const url = await fakeTransit(vault);
    const config = transitConfig(url);
    const { config: resolved } = await resolveConfigSecrets(config, { env: {} });
    const keyFile = `${config.store.file.path}.keys.json`;
    const file = readDataKeyFile(keyFile)!;
    expect(file.keys).toHaveLength(1);
    expect(file.keys[0]).toMatchObject({ state: "current", tenant: "", kms: "vault-transit:transit/hackerpot" });
    // The plain key is never on disk.
    expect(readFileSync(keyFile, "utf8")).not.toContain(resolved.store.file.key);
    const cipher = new RecordCipher(fileEncryption(resolved)!);
    expect(cipher.keyId).toBe(file.keys[0]!.id);

    // Unwrapped once per process: a reload does not call the key service again.
    const calls = vault.calls;
    const again = await resolveConfigSecrets(config, { env: {} });
    expect(vault.calls).toBe(calls);
    expect(again.config.store.file.key).toBe(resolved.store.file.key);

    // A fresh process unwraps the same key from the file.
    clearDataKeyCache();
    const restarted = await resolveConfigSecrets(config, { env: {} });
    expect(vault.calls).toBe(calls + 1);
    expect(new RecordCipher(fileEncryption(restarted.config)!).open(cipher.seal("hello"))).toBe("hello");
  });

  it("refuses to start when the current data key cannot be unwrapped", async () => {
    const vault = new Vaulted();
    const config = transitConfig(await fakeTransit(vault, { refuseDecrypt: true }));
    await resolveConfigSecrets(config, { env: {} });
    clearDataKeyCache();
    await expect(resolveConfigSecrets(config, { env: {} })).rejects.toThrow(/current data key \w+ .* could not be unwrapped .*answered 403 \(permission denied\)/);
  });

  it("refuses a config that skipped resolution rather than writing plain", () => {
    expect(() => fileEncryption(transitConfig("http://127.0.0.1:1"))).toThrow("the data key has not been unwrapped");
  });

  it("keeps one data key per tenant with kms_per_tenant, each bound to its tenant", async () => {
    const vault = new Vaulted();
    const url = await fakeAwsKms(vault);
    const keyFile = join(dir, "tenants.keys.json");
    const base = { path: join(dir, "t-{tenant}.jsonl"), kms: `aws-kms:${AWS_KEY}`, kms_key_file: keyFile, kms_per_tenant: true };
    const configFor = (tenant: string): HackerpotConfig =>
      parseConfig({ sensor: { tenant }, store: { file: { ...base, encrypt: true } }, secrets: { aws: { kms_endpoint: url } } }, "<test>");
    const acme = await resolveConfigSecrets(configFor("acme"), { env: AWS_ENV });
    const globex = await resolveConfigSecrets(configFor("globex"), { env: AWS_ENV });
    const file = readDataKeyFile(keyFile)!;
    expect(file.keys.map((entry) => [entry.tenant, entry.state, entry.context])).toEqual([
      ["acme", "current", { purpose: "hackerpot-store", tenant: "acme" }],
      ["globex", "current", { purpose: "hackerpot-store", tenant: "globex" }],
    ]);
    expect(acme.config.store.file.key).not.toBe(globex.config.store.file.key);
    // An acme sensor holds only acme's key.
    expect(acme.config.store.file.oldKeys).toEqual([]);
  });

  it("validates the keys in the file and the environment", () => {
    const fail = (file: Record<string, unknown>, sensor: Record<string, unknown> = {}): string => {
      try {
        applyEnvOverrides(parseConfig({ sensor, store: { file: { path: join(dir, "x.jsonl"), ...file } } }, "<t>"), {});
        return "";
      } catch (err) {
        return (err as Error).message;
      }
    };
    expect(fail({ kms: "vault-transit:transit/k", key: "a".repeat(64) })).toContain("is set together with key");
    expect(fail({ kms: "nope:x" })).toContain("must start with one of");
    expect(fail({ kms_per_tenant: true })).toContain("kms is not set");
    expect(fail({ kms: "vault-transit:transit/k", kms_per_tenant: true })).toContain("needs [sensor] tenant");
    expect(fail({ kms: "vault-transit:transit/k", encrypt: true })).toBe("");
    const fromEnv = applyEnvOverrides(parseConfig({ store: { file: { path: join(dir, "y.jsonl"), encrypt: true } } }, "<t>"), { HIT_LOG_KMS: "vault-transit:transit/k" });
    expect(fromEnv.store.file.kms).toBe("vault-transit:transit/k");
    expect(() => applyEnvOverrides(parseConfig({}, "<t>"), { HIT_LOG_KMS: "vault-transit:transit/k", HIT_LOG_KEY: "a".repeat(64) })).toThrow(ConfigError);
  });
});

describe("store rekey with a key service", () => {
  it("rotates the data key, re-seals the hit log and the triage file, and drops the retired key", async () => {
    const vault = new Vaulted();
    const url = await fakeTransit(vault);
    const triagePath = join(dir, `triage-${Math.random().toString(36).slice(2)}.jsonl`);
    const config = parseConfig(
      {
        store: { file: { path: join(dir, `rekey-${Math.random().toString(36).slice(2)}.jsonl`), encrypt: true, kms: "vault-transit:transit/hackerpot" } },
        triage: { enabled: true, store: "file", path: triagePath },
        secrets: { vault: { address: url, token: "s.transit-token" } },
      },
      "<test>",
    );
    const first = (await resolveConfigSecrets(config, { env: {} })).config;
    const oldCipher = new RecordCipher(fileEncryption(first)!);
    writeFileSync(first.store.file.path, `${oldCipher.seal('{"a":1}')}\n${oldCipher.seal('{"a":2}')}\n`);
    writeFileSync(triagePath, `${oldCipher.seal('{"op":"unsuppress","id":"x"}')}\n`);
    const err: string[] = [];
    expect(await storeCommand(first, ["rekey"], { out: () => undefined, err: (text) => void err.push(text) })).toBe(0);
    const keyFile = readDataKeyFile(`${config.store.file.path}.keys.json`)!;
    expect(keyFile.keys).toHaveLength(1);
    expect(keyFile.keys[0]!.id).not.toBe(oldCipher.keyId);
    expect(err.join("")).toContain("dropped 1 retired data key(s)");
    const lines = readFileSync(first.store.file.path, "utf8").trim().split("\n");
    expect(lines.every((line) => RecordCipher.keyIdOf(line) === keyFile.keys[0]!.id)).toBe(true);
    expect(RecordCipher.keyIdOf(readFileSync(triagePath, "utf8").trim())).toBe(keyFile.keys[0]!.id);
    clearDataKeyCache();
    const next = new RecordCipher(fileEncryption((await resolveConfigSecrets(config, { env: {} })).config)!);
    expect(lines.map((line) => next.open(line))).toEqual(['{"a":1}', '{"a":2}']);
    expect(existsSync(`${config.store.file.path}.keys.json`)).toBe(true);
  });
});
