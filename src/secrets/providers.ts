/**
 * Where a secret reference is read from: a file, the environment, Vault, AWS Secrets Manager,
 * Google Secret Manager and Azure Key Vault.
 *
 * Every provider is a few HTTP calls written against the provider's documented REST API, with
 * no SDK: the cloud SDKs are each larger than this whole package, and a honeypot is the last
 * thing that should grow a hundred transitive dependencies to read a password. Each call has
 * the deadline `[secrets] timeout_ms` gives and reads at most 1 MiB back (see `http.ts`).
 *
 * What a provider must never do is put a value where it can be read later. Errors name the
 * provider, the status and the provider's own error code, never a body or a value; tokens it
 * obtains are cached in memory until shortly before they expire and nowhere else.
 */
import { sign } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { parseJson, providerRequest, refusal, stringAt, type ProviderResponse } from "./http.js";
import { parseSecretReference, type SecretReference } from "./refs.js";
import { signRequest, type AwsCredentials } from "./sigv4.js";
import type { AwsSecretsConfig, AzureSecretsConfig, GcpSecretsConfig, SecretsConfig, VaultSecretsConfig } from "./types.js";

/**
 * Largest secret accepted, from a file or a provider. A credential is bytes to a few KB; a PEM chain fits.
 * @experimental
 */
export const MAX_SECRET_BYTES = 64 * 1024;

/** A token is used until this long before it expires, so a call never races its expiry. */
const EXPIRY_MARGIN_MS = 60_000;

/** @experimental */
export interface ProviderContext {
  timeoutMs: number;
  env: NodeJS.ProcessEnv;
  now: () => number;
  /** Told about a working but risky setup, such as a secret file other users can read. */
  warn: (message: string) => void;
}

function checkSize(value: string, what: string): string {
  if (Buffer.byteLength(value, "utf8") > MAX_SECRET_BYTES) throw new Error(`${what} is larger than ${MAX_SECRET_BYTES} bytes`);
  return value;
}

/**
 * Reads a secret file: size-capped, trimmed, and checked for who else can read it.
 *
 * A world-readable secret file is reported always. A group-readable one is reported unless the
 * group is one this process belongs to, which is how Kubernetes mounts a secret for a non-root
 * container (`fsGroup` with `defaultMode: 0440`): the group there is the pod, not other users.
 * @experimental
 */
export async function readSecretFile(path: string, ctx: Pick<ProviderContext, "warn">): Promise<string> {
  let info: Awaited<ReturnType<typeof stat>>;
  try {
    info = await stat(path);
  } catch (err) {
    throw new Error(`file ${path} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  if (!info.isFile()) throw new Error(`file ${path} is not a regular file`);
  if (info.size > MAX_SECRET_BYTES) throw new Error(`file ${path} is larger than ${MAX_SECRET_BYTES} bytes`);
  if (process.platform !== "win32") {
    const groups = typeof process.getgroups === "function" ? process.getgroups() : [];
    const ownGroup = groups.includes(info.gid) || (typeof process.getgid === "function" && process.getgid() === info.gid);
    if ((info.mode & 0o004) !== 0) ctx.warn(`file ${path} is readable by every user on the host (mode ${(info.mode & 0o777).toString(8)}); chmod 600 it`);
    else if ((info.mode & 0o040) !== 0 && !ownGroup) ctx.warn(`file ${path} is readable by its group (mode ${(info.mode & 0o777).toString(8)}), which this process is not in; chmod 600 it`);
  }
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    throw new Error(`file ${path} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  const value = checkSize(text, `file ${path}`).trim();
  if (value === "") throw new Error(`file ${path} is empty`);
  return value;
}

/**
 * A provider's own credential (a Vault token, an AppRole secret id, an Azure client secret):
 * a literal, or a `file:`/`env:` reference. Never another provider's reference, which would
 * make one provider's login depend on another's.
 * @experimental
 */
export async function localSecret(value: string, what: string, ctx: ProviderContext): Promise<string> {
  const ref = parseSecretReference(value);
  if (ref === undefined) return value.startsWith("literal:") ? value.slice("literal:".length) : value;
  if (ref.scheme === "file") return readSecretFile(ref.path, ctx);
  if (ref.scheme === "env") {
    const found = ctx.env[ref.name]?.trim();
    if (!found) throw new Error(`${what}: environment variable ${ref.name} is not set`);
    return found;
  }
  throw new Error(`${what} may be a literal, a file: or an env: reference, not ${ref.scheme}:`);
}

/** One field of a JSON document holding several secrets, or the document itself without a field. */
function pickField(text: string, field: string | undefined, what: string): string {
  if (field === undefined) return text;
  let doc: unknown;
  try {
    doc = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${what} is not JSON, so it has no field "${field}"`);
  }
  const value = doc !== null && typeof doc === "object" && !Array.isArray(doc) ? (doc as Record<string, unknown>)[field] : undefined;
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  throw new Error(`${what} has no string field "${field}"`);
}

interface CachedToken {
  value: string;
  expiresAt: number;
}

function stillGood(token: CachedToken | undefined, now: number): token is CachedToken {
  return token !== undefined && token.expiresAt - EXPIRY_MARGIN_MS > now;
}

async function caOf(path: string): Promise<Buffer | undefined> {
  if (path === "") return undefined;
  try {
    return await readFile(path);
  } catch (err) {
    throw new Error(`ca_file ${path} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
}

function trimSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

// --- HashiCorp Vault -----------------------------------------------------------------------

/**
 * KV version 2 over Vault's HTTP API, with token, AppRole or Kubernetes auth.
 * @experimental
 */
export class VaultProvider {
  private token: CachedToken | undefined;

  constructor(
    private readonly config: VaultSecretsConfig,
    private readonly ctx: ProviderContext,
  ) {}

  private headers(token?: string): Record<string, string> {
    const headers: Record<string, string> = { accept: "application/json", "x-vault-request": "true" };
    if (token !== undefined) headers["x-vault-token"] = token;
    if (this.config.namespace !== "") headers["x-vault-namespace"] = this.config.namespace;
    return headers;
  }

  private async call(path: string, options: { method?: string; token?: string; body?: unknown }): Promise<ProviderResponse> {
    if (this.config.address === "") throw new Error("no [secrets.vault] address (or VAULT_ADDR) is configured");
    return providerRequest(`${trimSlash(this.config.address)}${path}`, {
      method: options.method ?? "GET",
      headers: { ...this.headers(options.token), ...(options.body !== undefined ? { "content-type": "application/json" } : {}) },
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
      timeoutMs: this.ctx.timeoutMs,
      ca: await caOf(this.config.caFile),
    });
  }

  /** A client token: the configured one, or one from logging in, cached for most of its lease. */
  private async login(): Promise<string> {
    const now = this.ctx.now();
    if (stillGood(this.token, now)) return this.token.value;
    if (this.config.auth === "token") {
      if (this.config.token === "") throw new Error("[secrets.vault] auth is \"token\" but no token (or VAULT_TOKEN) is configured");
      const value = await localSecret(this.config.token, "[secrets.vault] token", this.ctx);
      // Re-read every few minutes, so a token file rotated by an agent sidecar is picked up.
      this.token = { value, expiresAt: now + 5 * 60_000 + EXPIRY_MARGIN_MS };
      return value;
    }
    const mount = this.config.authMount !== "" ? this.config.authMount : this.config.auth;
    const body =
      this.config.auth === "approle"
        ? { role_id: this.config.roleId, secret_id: await localSecret(this.config.secretId, "[secrets.vault] secret_id", this.ctx) }
        : { role: this.config.role, jwt: await readSecretFile(this.config.jwtFile, this.ctx) };
    const response = await this.call(`/v1/auth/${mount}/login`, { method: "POST", body });
    if (response.status !== 200) throw refusal(`Vault ${this.config.auth} login`, response);
    const json = parseJson(response.text, `Vault ${this.config.auth} login`);
    const value = stringAt(json, "auth", "client_token");
    if (value === undefined) throw new Error(`Vault ${this.config.auth} login returned no client token`);
    const lease = Number((json as { auth?: { lease_duration?: unknown } }).auth?.lease_duration) || 0;
    // A zero lease is a token that does not expire; it is still renewed by logging in hourly.
    this.token = { value, expiresAt: now + (lease > 0 ? lease * 1000 * 0.8 + EXPIRY_MARGIN_MS : 3_600_000) };
    return value;
  }

  async read(ref: Extract<SecretReference, { scheme: "vault" }>): Promise<string> {
    const path = `/v1/${ref.mount}/data/${ref.path}`;
    let response = await this.call(path, { token: await this.login() });
    // A cached login token revoked early: log in once more before giving up.
    if (response.status === 403 && this.config.auth !== "token") {
      this.token = undefined;
      response = await this.call(path, { token: await this.login() });
    }
    if (response.status !== 200) throw refusal(`Vault (${ref.mount}/${ref.path})`, response);
    const data = (parseJson(response.text, "Vault") as { data?: { data?: unknown } }).data?.data;
    if (data === null || typeof data !== "object") throw new Error(`Vault (${ref.mount}/${ref.path}) returned no KV v2 data; is ${ref.mount} a KV version 2 mount?`);
    const entries = data as Record<string, unknown>;
    const keys = Object.keys(entries);
    const field = ref.field ?? (keys.length === 1 ? keys[0] : undefined);
    if (field === undefined) throw new Error(`Vault (${ref.mount}/${ref.path}) holds ${keys.length} fields; name one with #field`);
    const value = entries[field];
    if (typeof value !== "string") throw new Error(`Vault (${ref.mount}/${ref.path}) has no string field "${field}"`);
    return checkSize(value, "the Vault secret");
  }

  /**
   * One authenticated POST to any Vault path, with the same login, namespace, CA and one retry
   * on a revoked login token that `read` uses. The key-service code (`kms.ts`) calls Transit
   * through this rather than logging in a second way.
   * @experimental
   */
  async post(path: string, body: unknown): Promise<ProviderResponse> {
    let response = await this.call(path, { method: "POST", token: await this.login(), body });
    if (response.status === 403 && this.config.auth !== "token") {
      this.token = undefined;
      response = await this.call(path, { method: "POST", token: await this.login(), body });
    }
    return response;
  }
}

// --- AWS Secrets Manager -------------------------------------------------------------------

function xmlField(xml: string, name: string): string | undefined {
  return new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml)?.[1];
}

/**
 * Secrets Manager's `GetSecretValue`, SigV4-signed, with credentials from the environment, web identity or IMDSv2.
 * @experimental
 */
export class AwsProvider {
  private credentials: AwsCredentials | undefined;

  constructor(
    private readonly config: AwsSecretsConfig,
    private readonly ctx: ProviderContext,
  ) {}

  private region(secretId: string): string {
    // An ARN names its own region, and a secret in another region is read from there.
    const fromArn = /^arn:[^:]+:secretsmanager:([a-z0-9-]+):/.exec(secretId)?.[1];
    const region = fromArn ?? (this.config.region || this.ctx.env["AWS_REGION"]?.trim() || this.ctx.env["AWS_DEFAULT_REGION"]?.trim() || "");
    if (region === "") throw new Error("no [secrets.aws] region (or AWS_REGION) is configured");
    return region;
  }

  /**
   * The credentials this provider would sign with, from the same chain `read` uses. For a caller
   * other than Secrets Manager (the WAF block connector) that signs requests of its own.
   * @experimental
   */
  credentialsFor(region: string): Promise<AwsCredentials> {
    return this.resolveCredentials(region);
  }

  /**
   * Drops cached temporary credentials, so the next call fetches them again: after a 400 or 403
   * that may mean they expired early or were revoked.
   * @experimental
   */
  forgetCredentials(): void {
    this.credentials = undefined;
  }

  private async resolveCredentials(region: string): Promise<AwsCredentials> {
    const now = this.ctx.now();
    if (this.credentials && (this.credentials.expiresAt === undefined || this.credentials.expiresAt - EXPIRY_MARGIN_MS > now)) return this.credentials;
    const mode = this.config.credentials;
    const env = this.ctx.env;
    const id = env["AWS_ACCESS_KEY_ID"]?.trim();
    const secret = env["AWS_SECRET_ACCESS_KEY"]?.trim();
    if ((mode === "auto" || mode === "env") && id && secret) {
      // Not cached: the environment is already in memory, and a process manager may change it.
      return { accessKeyId: id, secretAccessKey: secret, sessionToken: env["AWS_SESSION_TOKEN"]?.trim() || undefined };
    }
    if (mode === "env") throw new Error("[secrets.aws] credentials is \"env\" but AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not both set");
    const tokenFile = env["AWS_WEB_IDENTITY_TOKEN_FILE"]?.trim();
    const roleArn = env["AWS_ROLE_ARN"]?.trim();
    if ((mode === "auto" || mode === "web-identity") && tokenFile && roleArn) {
      this.credentials = await this.webIdentity(tokenFile, roleArn, region);
      return this.credentials;
    }
    if (mode === "web-identity") throw new Error("[secrets.aws] credentials is \"web-identity\" but AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN are not both set");
    this.credentials = await this.imds();
    return this.credentials;
  }

  /** `AssumeRoleWithWebIdentity`: the EKS service-account (IRSA) path. Unsigned by design. */
  private async webIdentity(tokenFile: string, roleArn: string, region: string): Promise<AwsCredentials> {
    const token = await readSecretFile(tokenFile, this.ctx);
    const endpoint = this.config.stsEndpoint || `https://sts.${region}.amazonaws.com`;
    const query = new URLSearchParams({
      Action: "AssumeRoleWithWebIdentity",
      Version: "2011-06-15",
      RoleArn: roleArn,
      RoleSessionName: `hackerpot-${this.ctx.now()}`,
      WebIdentityToken: token,
    });
    const response = await providerRequest(`${trimSlash(endpoint)}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/xml" },
      body: query.toString(),
      timeoutMs: this.ctx.timeoutMs,
    });
    if (response.status !== 200) throw new Error(`AWS STS AssumeRoleWithWebIdentity answered ${response.status}${xmlField(response.text, "Code") ? ` (${xmlField(response.text, "Code")})` : ""}`);
    const accessKeyId = xmlField(response.text, "AccessKeyId");
    const secretAccessKey = xmlField(response.text, "SecretAccessKey");
    const sessionToken = xmlField(response.text, "SessionToken");
    const expiration = xmlField(response.text, "Expiration");
    if (!accessKeyId || !secretAccessKey || !sessionToken) throw new Error("AWS STS AssumeRoleWithWebIdentity returned no credentials");
    return { accessKeyId, secretAccessKey, sessionToken, expiresAt: expiration ? Date.parse(expiration) : this.ctx.now() + 3_600_000 };
  }

  /** The instance role, through IMDSv2 (a session token first, so a forwarded GET cannot read it). */
  private async imds(): Promise<AwsCredentials> {
    const base = trimSlash(this.config.imdsEndpoint);
    const timeoutMs = Math.min(this.ctx.timeoutMs, 2_000);
    const session = await providerRequest(`${base}/latest/api/token`, { method: "PUT", headers: { "x-aws-ec2-metadata-token-ttl-seconds": "300" }, timeoutMs }).catch((err: Error) => {
      throw new Error(`no AWS credentials: none in the environment, no web identity, and the instance metadata service is unreachable (${err.message})`);
    });
    if (session.status !== 200) throw new Error(`the AWS instance metadata service refused a session token (${session.status})`);
    const headers = { "x-aws-ec2-metadata-token": session.text.trim() };
    const roles = await providerRequest(`${base}/latest/meta-data/iam/security-credentials/`, { headers, timeoutMs });
    const role = roles.status === 200 ? roles.text.split("\n")[0]?.trim() : undefined;
    if (!role) throw new Error(`the AWS instance has no IAM role attached (${roles.status})`);
    const answer = await providerRequest(`${base}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers, timeoutMs });
    if (answer.status !== 200) throw new Error(`the AWS instance metadata service refused the role's credentials (${answer.status})`);
    const json = parseJson(answer.text, "the AWS instance metadata service");
    const accessKeyId = stringAt(json, "AccessKeyId");
    const secretAccessKey = stringAt(json, "SecretAccessKey");
    if (!accessKeyId || !secretAccessKey) throw new Error("the AWS instance metadata service returned no credentials");
    const expiration = stringAt(json, "Expiration");
    return { accessKeyId, secretAccessKey, sessionToken: stringAt(json, "Token"), expiresAt: expiration ? Date.parse(expiration) : this.ctx.now() + 3_600_000 };
  }

  /**
   * One SigV4-signed JSON 1.1 POST to an AWS service (KMS for the key service), on the same
   * credential chain `read` uses. A 400/403 drops cached temporary credentials, as `read` does.
   * @experimental
   */
  async signedJson(options: { service: string; target: string; region: string; endpoint: string; body: string }): Promise<ProviderResponse> {
    const credentials = await this.resolveCredentials(options.region);
    const url = `${trimSlash(options.endpoint)}/`;
    const headers = signRequest(
      { method: "POST", url, headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": options.target }, body: options.body },
      credentials,
      options.region,
      options.service,
      new Date(this.ctx.now()),
    );
    const response = await providerRequest(url, { method: "POST", headers, body: options.body, timeoutMs: this.ctx.timeoutMs });
    if (response.status === 400 || response.status === 403) this.credentials = undefined;
    return response;
  }

  async read(ref: Extract<SecretReference, { scheme: "aws-sm" }>): Promise<string> {
    const region = this.region(ref.secretId);
    const credentials = await this.resolveCredentials(region);
    const url = `${trimSlash(this.config.endpoint || `https://secretsmanager.${region}.amazonaws.com`)}/`;
    const body = JSON.stringify({ SecretId: ref.secretId });
    const headers = signRequest(
      { method: "POST", url, headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.GetSecretValue" }, body },
      credentials,
      region,
      "secretsmanager",
      new Date(this.ctx.now()),
    );
    const response = await providerRequest(url, { method: "POST", headers, body, timeoutMs: this.ctx.timeoutMs });
    if (response.status !== 200) {
      // Expired or revoked temporary credentials: fetch them again next time.
      if (response.status === 400 || response.status === 403) this.credentials = undefined;
      throw refusal("AWS Secrets Manager", response);
    }
    const json = parseJson(response.text, "AWS Secrets Manager");
    const text = stringAt(json, "SecretString") ?? (stringAt(json, "SecretBinary") !== undefined ? Buffer.from(stringAt(json, "SecretBinary")!, "base64").toString("utf8") : undefined);
    if (text === undefined) throw new Error("AWS Secrets Manager returned neither SecretString nor SecretBinary");
    return checkSize(pickField(text, ref.field, "the AWS secret"), "the AWS secret");
  }
}

// --- Google Secret Manager -----------------------------------------------------------------

const GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform";

function base64url(data: Buffer | string): string {
  return Buffer.from(data).toString("base64url");
}

/**
 * `versions/*:access`, with a token from a service-account key (JWT bearer) or the metadata server.
 * @experimental
 */
export class GcpProvider {
  private token: CachedToken | undefined;

  constructor(
    private readonly config: GcpSecretsConfig,
    private readonly ctx: ProviderContext,
  ) {}

  private async accessToken(): Promise<string> {
    const now = this.ctx.now();
    if (stillGood(this.token, now)) return this.token.value;
    const keyFile = this.config.credentialsFile || this.ctx.env["GOOGLE_APPLICATION_CREDENTIALS"]?.trim() || "";
    const answer = keyFile !== "" ? await this.fromServiceAccount(keyFile, now) : await this.fromMetadata();
    if (answer.status !== 200) throw refusal(keyFile !== "" ? "the Google token endpoint" : "the Google metadata server", answer);
    const json = parseJson(answer.text, "the Google token endpoint");
    const value = stringAt(json, "access_token");
    if (value === undefined) throw new Error("the Google token endpoint returned no access token");
    const expiresIn = Number((json as { expires_in?: unknown }).expires_in) || 3600;
    this.token = { value, expiresAt: now + expiresIn * 1000 };
    return value;
  }

  private async fromServiceAccount(path: string, now: number): Promise<ProviderResponse> {
    const key = parseJson(await readSecretFile(path, this.ctx), "the service-account key file") as Record<string, unknown>;
    const email = typeof key["client_email"] === "string" ? key["client_email"] : undefined;
    const privateKey = typeof key["private_key"] === "string" ? key["private_key"] : undefined;
    const tokenUri = typeof key["token_uri"] === "string" ? key["token_uri"] : "https://oauth2.googleapis.com/token";
    if (!email || !privateKey) throw new Error("the service-account key file has no client_email or private_key");
    const iat = Math.floor(now / 1000);
    const unsigned = `${base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${base64url(JSON.stringify({ iss: email, scope: GCP_SCOPE, aud: tokenUri, iat, exp: iat + 3600 }))}`;
    let signature: Buffer;
    try {
      signature = sign("RSA-SHA256", Buffer.from(unsigned), privateKey);
    } catch {
      throw new Error("the service-account key file's private_key cannot sign");
    }
    const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${unsigned}.${base64url(signature)}` }).toString();
    return providerRequest(tokenUri, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body, timeoutMs: this.ctx.timeoutMs });
  }

  /**
   * A bearer token on the same chain `read` uses, for a caller that talks to another Google API
   * of its own (the archive tier's Cloud Storage uploads).
   * @experimental
   */
  bearerToken(): Promise<string> {
    return this.accessToken();
  }

  /**
   * Drops the cached token, so the next call asks for a new one: after a 401.
   * @experimental
   */
  forgetToken(): void {
    this.token = undefined;
  }

  private fromMetadata(): Promise<ProviderResponse> {
    return providerRequest(`${trimSlash(this.config.metadataEndpoint)}/computeMetadata/v1/instance/service-accounts/default/token`, {
      headers: { "metadata-flavor": "Google" },
      timeoutMs: this.ctx.timeoutMs,
    });
  }

  /**
   * One authenticated JSON POST to a Google API (Cloud KMS for the key service), with the
   * token `read` uses. A 401 drops the cached token.
   * @experimental
   */
  async postJson(url: string, body: unknown): Promise<ProviderResponse> {
    const token = await this.accessToken();
    const response = await providerRequest(url, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify(body),
      timeoutMs: this.ctx.timeoutMs,
    });
    if (response.status === 401) this.token = undefined;
    return response;
  }

  async read(ref: Extract<SecretReference, { scheme: "gcp-sm" }>): Promise<string> {
    const token = await this.accessToken();
    const response = await providerRequest(`${trimSlash(this.config.endpoint)}/v1/${ref.name}:access`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      timeoutMs: this.ctx.timeoutMs,
    });
    if (response.status !== 200) {
      if (response.status === 401) this.token = undefined;
      throw refusal("Google Secret Manager", response);
    }
    const data = stringAt(parseJson(response.text, "Google Secret Manager"), "payload", "data");
    if (data === undefined) throw new Error("Google Secret Manager returned no payload");
    return checkSize(pickField(Buffer.from(data, "base64").toString("utf8"), ref.field, "the Google secret"), "the Google secret");
  }
}

// --- Azure Key Vault -----------------------------------------------------------------------

/**
 * `GET /secrets/{name}`, with a token from a managed identity, client credentials or workload identity.
 * @experimental
 */
export class AzureProvider {
  private token: CachedToken | undefined;

  /**
   * `resource` is the audience the token is asked for. Unset, it is Key Vault's; the WAF block
   * connector passes Azure Resource Manager's (`https://management.azure.com`), reusing the same
   * identity settings for a different API.
   */
  constructor(
    private readonly config: AzureSecretsConfig,
    private readonly ctx: ProviderContext,
    private readonly resourceOverride?: string,
  ) {}

  private get resource(): string {
    return this.resourceOverride ?? `https://${this.config.vaultSuffix}`;
  }

  /**
   * A bearer token for the configured resource, cached until shortly before it expires.
   * @experimental
   */
  bearerToken(): Promise<string> {
    return this.accessToken();
  }

  /**
   * Drops the cached token, so the next call asks for a new one: after a 401.
   * @experimental
   */
  forgetToken(): void {
    this.token = undefined;
  }

  private tenant(): string {
    const tenant = this.config.tenantId || this.ctx.env["AZURE_TENANT_ID"]?.trim() || "";
    if (tenant === "") throw new Error(`[secrets.azure] auth is "${this.config.auth}" but no tenant_id (or AZURE_TENANT_ID) is configured`);
    return tenant;
  }

  private clientId(): string {
    return this.config.clientId || this.ctx.env["AZURE_CLIENT_ID"]?.trim() || "";
  }

  private async accessToken(): Promise<string> {
    const now = this.ctx.now();
    if (stillGood(this.token, now)) return this.token.value;
    const answer = await this.requestToken();
    if (answer.status !== 200) throw refusal(`the Azure ${this.config.auth} token endpoint`, answer);
    const json = parseJson(answer.text, "the Azure token endpoint");
    const value = stringAt(json, "access_token");
    if (value === undefined) throw new Error("the Azure token endpoint returned no access token");
    const expiresIn = Number((json as { expires_in?: unknown }).expires_in) || 3600;
    this.token = { value, expiresAt: now + expiresIn * 1000 };
    return value;
  }

  private async requestToken(): Promise<ProviderResponse> {
    const form = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    if (this.config.auth === "client-credentials" || this.config.auth === "workload-identity") {
      const clientId = this.clientId();
      if (clientId === "") throw new Error(`[secrets.azure] auth is "${this.config.auth}" but no client_id (or AZURE_CLIENT_ID) is configured`);
      const params = new URLSearchParams({ client_id: clientId, scope: `${this.resource}/.default`, grant_type: "client_credentials" });
      if (this.config.auth === "client-credentials") {
        const secret = this.config.clientSecret !== "" ? this.config.clientSecret : (this.ctx.env["AZURE_CLIENT_SECRET"]?.trim() ?? "");
        if (secret === "") throw new Error('[secrets.azure] auth is "client-credentials" but no client_secret (or AZURE_CLIENT_SECRET) is configured');
        params.set("client_secret", await localSecret(secret, "[secrets.azure] client_secret", this.ctx));
      } else {
        const file = this.config.federatedTokenFile || this.ctx.env["AZURE_FEDERATED_TOKEN_FILE"]?.trim() || "";
        if (file === "") throw new Error('[secrets.azure] auth is "workload-identity" but no federated_token_file (or AZURE_FEDERATED_TOKEN_FILE) is configured');
        params.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        params.set("client_assertion", await readSecretFile(file, this.ctx));
      }
      return providerRequest(`${trimSlash(this.config.authority)}/${encodeURIComponent(this.tenant())}/oauth2/v2.0/token`, { method: "POST", headers: form, body: params.toString(), timeoutMs: this.ctx.timeoutMs });
    }
    const clientId = this.clientId();
    // App Service and Functions expose their own identity endpoint; everything else has IMDS.
    const identityEndpoint = this.ctx.env["IDENTITY_ENDPOINT"]?.trim();
    const identityHeader = this.ctx.env["IDENTITY_HEADER"]?.trim();
    if (identityEndpoint && identityHeader) {
      const url = new URL(identityEndpoint);
      url.searchParams.set("resource", this.resource);
      url.searchParams.set("api-version", "2019-08-01");
      if (clientId !== "") url.searchParams.set("client_id", clientId);
      return providerRequest(url.href, { headers: { "x-identity-header": identityHeader, accept: "application/json" }, timeoutMs: this.ctx.timeoutMs });
    }
    const url = new URL(`${trimSlash(this.config.imdsEndpoint)}/metadata/identity/oauth2/token`);
    url.searchParams.set("api-version", "2018-02-01");
    url.searchParams.set("resource", this.resource);
    if (clientId !== "") url.searchParams.set("client_id", clientId);
    return providerRequest(url.href, { headers: { metadata: "true", accept: "application/json" }, timeoutMs: Math.min(this.ctx.timeoutMs, 2_000) });
  }

  /**
   * The base URL of a vault: `[secrets.azure] endpoint` with `{vault}` filled, else
   * `https://<vault>.<vault_suffix>`.
   * @experimental
   */
  vaultUrl(vault: string): string {
    return this.config.endpoint !== "" ? this.config.endpoint.replace("{vault}", vault) : `https://${vault}.${this.config.vaultSuffix}`;
  }

  /**
   * One authenticated JSON POST to a vault path (`/keys/<key>/wrapkey` for the key service),
   * with the token `read` uses. A 401 drops the cached token.
   * @experimental
   */
  async postJson(vault: string, path: string, body: unknown): Promise<ProviderResponse> {
    const token = await this.accessToken();
    const response = await providerRequest(`${trimSlash(this.vaultUrl(vault))}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify(body),
      timeoutMs: this.ctx.timeoutMs,
    });
    if (response.status === 401) this.token = undefined;
    return response;
  }

  async read(ref: Extract<SecretReference, { scheme: "azure-kv" }>): Promise<string> {
    const token = await this.accessToken();
    const base = this.vaultUrl(ref.vault);
    const response = await providerRequest(`${trimSlash(base)}/secrets/${ref.secret}${ref.version !== undefined ? `/${ref.version}` : ""}?api-version=7.4`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      timeoutMs: this.ctx.timeoutMs,
    });
    if (response.status !== 200) {
      if (response.status === 401) this.token = undefined;
      throw refusal(`Azure Key Vault (${ref.vault})`, response);
    }
    const value = stringAt(parseJson(response.text, "Azure Key Vault"), "value");
    if (value === undefined) throw new Error(`Azure Key Vault (${ref.vault}) returned no value`);
    return checkSize(value, "the Azure secret");
  }
}

/**
 * Every provider, built lazily from `[secrets]`, so an unused one costs nothing.
 * @experimental
 */
export class SecretProviders {
  private vault: VaultProvider | undefined;
  private aws: AwsProvider | undefined;
  private gcp: GcpProvider | undefined;
  private azure: AzureProvider | undefined;

  constructor(
    private readonly config: SecretsConfig,
    readonly ctx: ProviderContext,
  ) {}

  /**
   * The provider for one service, built on first use and shared with reference reads, so the key
   * service reuses a login made for a secret and the other way round.
   * @experimental
   */
  provider(name: "vault"): VaultProvider;
  provider(name: "aws"): AwsProvider;
  provider(name: "gcp"): GcpProvider;
  provider(name: "azure"): AzureProvider;
  provider(name: "vault" | "aws" | "gcp" | "azure"): VaultProvider | AwsProvider | GcpProvider | AzureProvider {
    if (name === "vault") return (this.vault ??= new VaultProvider(this.config.vault, this.ctx));
    if (name === "aws") return (this.aws ??= new AwsProvider(this.config.aws, this.ctx));
    if (name === "gcp") return (this.gcp ??= new GcpProvider(this.config.gcp, this.ctx));
    return (this.azure ??= new AzureProvider(this.config.azure, this.ctx));
  }

  /** The `[secrets]` section these providers were built from. */
  get settings(): SecretsConfig {
    return this.config;
  }

  /** Reads one reference. Rejects with a message that names the provider and never the value. */
  async read(ref: SecretReference): Promise<string> {
    switch (ref.scheme) {
      case "file":
        return readSecretFile(ref.path, this.ctx);
      case "env": {
        const value = this.ctx.env[ref.name];
        if (value === undefined || value.trim() === "") throw new Error(`environment variable ${ref.name} is not set`);
        return checkSize(value.trim(), `environment variable ${ref.name}`);
      }
      case "vault":
        this.vault ??= new VaultProvider(this.config.vault, this.ctx);
        return this.vault.read(ref);
      case "aws-sm":
        this.aws ??= new AwsProvider(this.config.aws, this.ctx);
        return this.aws.read(ref);
      case "gcp-sm":
        this.gcp ??= new GcpProvider(this.config.gcp, this.ctx);
        return this.gcp.read(ref);
      case "azure-kv":
        this.azure ??= new AzureProvider(this.config.azure, this.ctx);
        return this.azure.read(ref);
    }
  }
}
