/**
 * Data keys held by a key service: AWS KMS, Google Cloud KMS, Azure Key Vault keys and Vault
 * Transit, for envelope encryption of what the file store, the triage file and the honeytoken
 * registry write (see `stores/data-keys.ts`).
 *
 * Envelope encryption splits the one key `[store.file] key` names into two: a 256-bit data key
 * that seals the lines, and a key-encryption key that never leaves the key service. What sits
 * on disk next to the data is the data key *wrapped* (encrypted) by the key service; reading
 * the data needs a call the key service authorises, audits and can refuse. Stealing the volume
 * and its backups is then not enough, and revoking this host's access to the key is.
 *
 * Each provider is the documented REST call and nothing more, on the logins `[secrets]`
 * already makes (`providers.ts`): no SDK, the same deadline, the same 1 MiB answer cap, and
 * errors that name the provider and its error code but never a key. The four differ in who
 * makes the data key:
 *
 * - AWS KMS `GenerateDataKey` and Vault Transit `datakey/plaintext` make it and return it in
 *   both forms;
 * - Cloud KMS `encrypt` and Key Vault `wrapkey` only wrap, so the key is drawn here from
 *   `crypto.randomBytes` and sent to be wrapped.
 *
 * A context (purpose, and the tenant when there is one) is bound to the wrapped key where the
 * service supports it: AWS's encryption context and Cloud KMS's additional authenticated data.
 * A wrapped key copied to another tenant's entry then does not unwrap. Key Vault's RSA wrap and
 * a non-derived Transit key have no such field; there the binding is only the label beside the
 * entry, which the docs say.
 */
import { randomBytes } from "node:crypto";
import { parseJson, refusal, stringAt } from "./http.js";
import type { SecretProviders } from "./providers.js";

/**
 * The schemes `[store.file] kms` takes.
 * @experimental
 */
export const KMS_SCHEMES = ["aws-kms", "gcp-kms", "azure-kv-key", "vault-transit"] as const;

/** @experimental */
export type KmsScheme = (typeof KMS_SCHEMES)[number];

/**
 * A parsed `[store.file] kms` value.
 * @experimental
 */
export type KmsReference =
  /** `region` is the ARN's, or empty for a key id or alias resolved against `[secrets.aws] region`. */
  | { scheme: "aws-kms"; keyId: string; region: string }
  | { scheme: "gcp-kms"; name: string; location: string }
  | { scheme: "azure-kv-key"; vault: string; key: string; version: string | undefined }
  | { scheme: "vault-transit"; mount: string; key: string };

/**
 * A data key as the key service wrapped it: what is stored, and enough to unwrap it again.
 * Nothing here is secret.
 * @experimental
 */
export interface WrappedDataKey {
  /** The `kms` reference it was wrapped under, as written. */
  kms: string;
  /** The wrapped key: base64 (AWS, Google), base64url (Azure) or `vault:v<n>:…` (Transit). */
  wrapped: string;
  /** The key version that wrapped it, where the service needs it back: Azure's `kid`. */
  kmsKey?: string;
  /** Bound as encryption context / additional authenticated data where the service has one. */
  context: Record<string, string>;
}

const DATA_KEY_BYTES = 32;
const SEGMENT = /^[A-Za-z0-9._@+=,-]+$/;
const AZURE_VAULT = /^[A-Za-z0-9-]{3,24}$/;
const AZURE_NAME = /^[A-Za-z0-9-]{1,127}$/;

/**
 * Parses a `kms` value. Throws an `Error` saying what is wrong; never returns a half-parsed reference.
 * @experimental
 */
export function parseKmsReference(value: string): KmsReference {
  const colon = value.indexOf(":");
  const scheme = colon > 0 ? value.slice(0, colon) : "";
  const rest = value.slice(colon + 1);
  if (value.length > 1024) throw new Error("is longer than 1024 characters");
  if (scheme === "aws-kms") {
    const arn = /^arn:aws[a-z-]*:kms:([a-z]{2}(?:-[a-z]+)+-\d):\d{12}:(?:key\/[A-Za-z0-9-]+|alias\/[A-Za-z0-9/_-]+)$/.exec(rest);
    if (arn) return { scheme, keyId: rest, region: arn[1]! };
    if (/^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32}|alias\/[A-Za-z0-9/_-]+)$/.test(rest)) return { scheme, keyId: rest, region: "" };
    throw new Error('"aws-kms:" takes a key ARN (arn:aws:kms:<region>:<account>:key/<id> or …:alias/<name>), a key id or alias/<name>');
  }
  if (scheme === "gcp-kms") {
    const match = /^projects\/([^/]+)\/locations\/([^/]+)\/keyRings\/([^/]+)\/cryptoKeys\/([^/]+)$/.exec(rest);
    if (!match || ![match[1], match[2], match[3], match[4]].every((part) => SEGMENT.test(part!))) {
      throw new Error('"gcp-kms:" takes projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>');
    }
    return { scheme, name: rest, location: match[2]! };
  }
  if (scheme === "azure-kv-key") {
    const [vault, key, version, ...extra] = rest.split("/");
    if (vault === undefined || key === undefined || extra.length > 0 || !AZURE_VAULT.test(vault) || !AZURE_NAME.test(key) || (version !== undefined && !/^[A-Za-z0-9]{1,64}$/.test(version))) {
      throw new Error('"azure-kv-key:" takes <vault>/<key> or <vault>/<key>/<version>');
    }
    return { scheme, vault, key, version };
  }
  if (scheme === "vault-transit") {
    const parts = rest.split("/");
    const key = parts.pop();
    const mount = parts.join("/");
    if (key === undefined || mount === "" || !parts.every((part) => SEGMENT.test(part)) || !SEGMENT.test(key) || key === ".." || parts.includes("..")) {
      throw new Error('"vault-transit:" takes <mount>/<key>, such as transit/hackerpot');
    }
    return { scheme, mount, key };
  }
  throw new Error(`must start with one of ${KMS_SCHEMES.map((s) => `${s}:`).join(", ")}`);
}

function exactKey(bytes: Buffer, what: string): Buffer {
  if (bytes.length !== DATA_KEY_BYTES) throw new Error(`${what} returned a ${bytes.length}-byte key; a data key is ${DATA_KEY_BYTES} bytes`);
  return bytes;
}

function trimSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

/** Cloud KMS's AAD: the context as `k=v` pairs, sorted, so the same context always gives the same bytes. */
function aad(context: Record<string, string>): string {
  return Buffer.from(
    Object.keys(context)
      .sort()
      .map((key) => `${key}=${context[key]}`)
      .join("\n"),
  ).toString("base64");
}

/**
 * Generates and unwraps data keys through the providers `[secrets]` configures.
 * @experimental
 */
export class KeyService {
  constructor(private readonly providers: SecretProviders) {}

  private awsRegion(ref: Extract<KmsReference, { scheme: "aws-kms" }>): string {
    const env = this.providers.ctx.env;
    const region = ref.region || this.providers.settings.aws.region || env["AWS_REGION"]?.trim() || env["AWS_DEFAULT_REGION"]?.trim() || "";
    if (region === "") throw new Error("aws-kms: the key is not an ARN and no [secrets.aws] region (or AWS_REGION) is configured");
    return region;
  }

  private awsEndpoint(region: string): string {
    return this.providers.settings.aws.kmsEndpoint || `https://kms.${region}.amazonaws.com`;
  }

  /** A fresh data key, plain and wrapped. The plain key is only ever held in memory. */
  async generate(kms: string, context: Record<string, string>): Promise<{ key: Buffer; wrapped: WrappedDataKey }> {
    const ref = parseKmsReference(kms);
    if (ref.scheme === "aws-kms") {
      const region = this.awsRegion(ref);
      const response = await this.providers.provider("aws").signedJson({
        service: "kms",
        target: "TrentService.GenerateDataKey",
        region,
        endpoint: this.awsEndpoint(region),
        body: JSON.stringify({ KeyId: ref.keyId, KeySpec: "AES_256", EncryptionContext: context }),
      });
      if (response.status !== 200) throw refusal("AWS KMS GenerateDataKey", response);
      const json = parseJson(response.text, "AWS KMS");
      const plain = stringAt(json, "Plaintext");
      const blob = stringAt(json, "CiphertextBlob");
      if (plain === undefined || blob === undefined) throw new Error("AWS KMS GenerateDataKey returned no Plaintext or CiphertextBlob");
      return { key: exactKey(Buffer.from(plain, "base64"), "AWS KMS"), wrapped: { kms, wrapped: blob, context } };
    }
    if (ref.scheme === "vault-transit") {
      const response = await this.providers.provider("vault").post(`/v1/${ref.mount}/datakey/plaintext/${ref.key}`, { bits: 256 });
      if (response.status !== 200) throw refusal(`Vault Transit (${ref.mount}/${ref.key}) datakey`, response);
      const json = parseJson(response.text, "Vault Transit");
      const plain = stringAt(json, "data", "plaintext");
      const ciphertext = stringAt(json, "data", "ciphertext");
      if (plain === undefined || ciphertext === undefined) throw new Error("Vault Transit datakey returned no plaintext or ciphertext");
      return { key: exactKey(Buffer.from(plain, "base64"), "Vault Transit"), wrapped: { kms, wrapped: ciphertext, context } };
    }
    // The other two only wrap: the key is drawn here.
    const key = randomBytes(DATA_KEY_BYTES);
    if (ref.scheme === "gcp-kms") {
      const response = await this.providers.provider("gcp").postJson(`${trimSlash(this.providers.settings.gcp.kmsEndpoint)}/v1/${ref.name}:encrypt`, {
        plaintext: key.toString("base64"),
        additionalAuthenticatedData: aad(context),
      });
      if (response.status !== 200) throw refusal("Google Cloud KMS encrypt", response);
      const ciphertext = stringAt(parseJson(response.text, "Google Cloud KMS"), "ciphertext");
      if (ciphertext === undefined) throw new Error("Google Cloud KMS encrypt returned no ciphertext");
      return { key, wrapped: { kms, wrapped: ciphertext, context } };
    }
    const path = `/keys/${ref.key}${ref.version !== undefined ? `/${ref.version}` : ""}/wrapkey?api-version=7.4`;
    const response = await this.providers.provider("azure").postJson(ref.vault, path, { alg: "RSA-OAEP-256", value: key.toString("base64url") });
    if (response.status !== 200) throw refusal(`Azure Key Vault (${ref.vault}) wrapkey`, response);
    const json = parseJson(response.text, "Azure Key Vault");
    const value = stringAt(json, "value");
    const kid = stringAt(json, "kid");
    if (value === undefined || kid === undefined) throw new Error("Azure Key Vault wrapkey returned no value or kid");
    return { key, wrapped: { kms, wrapped: value, kmsKey: kid, context } };
  }

  /** The plain data key of a wrapped one. Rejects when the service refuses or answers with anything but 32 bytes. */
  async unwrap(entry: WrappedDataKey): Promise<Buffer> {
    const ref = parseKmsReference(entry.kms);
    if (ref.scheme === "aws-kms") {
      const region = this.awsRegion(ref);
      const response = await this.providers.provider("aws").signedJson({
        service: "kms",
        target: "TrentService.Decrypt",
        region,
        endpoint: this.awsEndpoint(region),
        body: JSON.stringify({ CiphertextBlob: entry.wrapped, KeyId: ref.keyId, EncryptionContext: entry.context }),
      });
      if (response.status !== 200) throw refusal("AWS KMS Decrypt", response);
      const plain = stringAt(parseJson(response.text, "AWS KMS"), "Plaintext");
      if (plain === undefined) throw new Error("AWS KMS Decrypt returned no Plaintext");
      return exactKey(Buffer.from(plain, "base64"), "AWS KMS");
    }
    if (ref.scheme === "vault-transit") {
      const response = await this.providers.provider("vault").post(`/v1/${ref.mount}/decrypt/${ref.key}`, { ciphertext: entry.wrapped });
      if (response.status !== 200) throw refusal(`Vault Transit (${ref.mount}/${ref.key}) decrypt`, response);
      const plain = stringAt(parseJson(response.text, "Vault Transit"), "data", "plaintext");
      if (plain === undefined) throw new Error("Vault Transit decrypt returned no plaintext");
      return exactKey(Buffer.from(plain, "base64"), "Vault Transit");
    }
    if (ref.scheme === "gcp-kms") {
      const response = await this.providers.provider("gcp").postJson(`${trimSlash(this.providers.settings.gcp.kmsEndpoint)}/v1/${ref.name}:decrypt`, {
        ciphertext: entry.wrapped,
        additionalAuthenticatedData: aad(entry.context),
      });
      if (response.status !== 200) throw refusal("Google Cloud KMS decrypt", response);
      const plain = stringAt(parseJson(response.text, "Google Cloud KMS"), "plaintext");
      if (plain === undefined) throw new Error("Google Cloud KMS decrypt returned no plaintext");
      return exactKey(Buffer.from(plain, "base64"), "Google Cloud KMS");
    }
    // Unwrap with the version that wrapped, taken from the kid, at the configured vault URL (a
    // private endpoint stays a private endpoint even though the kid names the public one).
    let version = ref.version;
    if (entry.kmsKey !== undefined) {
      let segments: string[] = [];
      try {
        segments = new URL(entry.kmsKey).pathname.split("/").filter((part) => part !== "");
      } catch {
        // A kid that is not a URL: fall back to the configured version.
      }
      if (segments[0] === "keys" && segments[1] === ref.key && segments[2] !== undefined && /^[A-Za-z0-9]{1,64}$/.test(segments[2])) version = segments[2];
    }
    const path = `/keys/${ref.key}${version !== undefined ? `/${version}` : ""}/unwrapkey?api-version=7.4`;
    const response = await this.providers.provider("azure").postJson(ref.vault, path, { alg: "RSA-OAEP-256", value: entry.wrapped });
    if (response.status !== 200) throw refusal(`Azure Key Vault (${ref.vault}) unwrapkey`, response);
    const value = stringAt(parseJson(response.text, "Azure Key Vault"), "value");
    if (value === undefined) throw new Error("Azure Key Vault unwrapkey returned no value");
    return exactKey(Buffer.from(value, "base64url"), "Azure Key Vault");
  }
}
