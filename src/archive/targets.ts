import { createHash, createHmac, randomBytes } from "node:crypto";
import { signRequest, type AwsCredentials } from "../secrets/sigv4.js";
import { objectRequest, storeRefusal, type ObjectHttpResponse } from "./http.js";

/**
 * The three object stores the archive tier writes to, each spoken in its own protocol with its
 * own request signing and no SDK: S3 (and anything S3-compatible: MinIO, Ceph, R2) with SigV4,
 * Google Cloud Storage's JSON API with an OAuth bearer token, and Azure Blob Storage with
 * SharedKey or a SAS token.
 *
 * Every target does the same five things: put an object (optionally write-once until a date),
 * get one, list keys under a prefix, delete one, and place or release a legal hold on one. The
 * write-once settings map onto each vendor's own mechanism:
 *
 * - S3 Object Lock: `x-amz-object-lock-mode` (`GOVERNANCE` or `COMPLIANCE`) and
 *   `x-amz-object-lock-retain-until-date`; the legal hold is `PUT ?legal-hold`. The bucket must
 *   have been created with Object Lock on.
 * - Cloud Storage object retention: `retention.mode` (`Unlocked` or `Locked`) and
 *   `retainUntilTime` in the upload's metadata; the legal hold is the object's `temporaryHold`.
 *   The bucket must have object retention enabled.
 * - Azure immutability: `x-ms-immutability-policy-mode` (`Unlocked` or `Locked`) and
 *   `x-ms-immutability-policy-until-date`; the legal hold is `PUT ?comp=legalhold`. The container
 *   (or account) must have version-level immutability enabled.
 */

/**
 * Write-once retention for one object.
 * @experimental
 */
export interface ObjectRetention {
  /** `governance` can be shortened by a privileged principal; `compliance` by nobody. */
  mode: "governance" | "compliance";
  until: Date;
}

/** @experimental */
export interface PutObjectOptions {
  contentType: string;
  /** SHA-256 of the body, hex. Sent as the vendor's integrity header where there is one, and as metadata. */
  sha256: string;
  retention?: ObjectRetention | undefined;
}

/**
 * An object store, as the archive tier uses it.
 * @experimental
 */
export interface ObjectTarget {
  readonly kind: "s3" | "gcs" | "azure";
  /** The base URL requests go to: the residency check and the startup log read it. */
  readonly endpoint: string;
  /** A short description for the startup log: kind, bucket, endpoint host. */
  readonly describe: string;
  put(key: string, body: Buffer, options: PutObjectOptions): Promise<void>;
  /** The object's bytes, or undefined when there is none. */
  get(key: string): Promise<Buffer | undefined>;
  /** Keys under `prefix`, sorted, at most `limit`. */
  list(prefix: string, limit: number): Promise<string[]>;
  delete(key: string): Promise<void>;
  setLegalHold(key: string, on: boolean): Promise<void>;
}

/** @experimental */
export interface TargetTransport {
  timeoutMs: number;
  /** Most bytes an object read may return. */
  maxObjectBytes: number;
  ca?: string | Buffer | undefined;
  now?: () => number;
}

const sha256Hex = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");
const md5Base64 = (data: Buffer | string): string => createHash("md5").update(data).digest("base64");
const EMPTY_SHA256 = sha256Hex("");
/** Most keys one list call follows pages for. */
const MAX_LIST_PAGES = 1000;

/** An object key as a URL path: each segment encoded, the slashes kept. */
function keyPath(key: string): string {
  return key.split("/").map(encodeURIComponent).join("/");
}

function xmlValues(xml: string, tag: string): string[] {
  const out: string[] = [];
  const pattern = new RegExp(`<${tag}>([^<]*)</${tag}>`, "g");
  for (let match = pattern.exec(xml); match !== null; match = pattern.exec(xml)) out.push(decodeXml(match[1]!));
  return out;
}

function decodeXml(text: string): string {
  return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

// --- S3 ------------------------------------------------------------------------------------

/** @experimental */
export interface S3TargetOptions extends TargetTransport {
  bucket: string;
  region: string;
  /** Default `https://s3.<region>.amazonaws.com`. A MinIO or other S3-compatible server's URL. */
  endpoint?: string | undefined;
  /** `https://endpoint/bucket/key` rather than `https://bucket.endpoint/key`. MinIO wants it. */
  pathStyle: boolean;
  credentials: () => Promise<AwsCredentials>;
  /** Told when S3 refused the credentials, so cached temporary ones are fetched again. */
  onCredentialsRefused?: () => void;
}

/**
 * An S3 or S3-compatible bucket, SigV4-signed (`src/secrets/sigv4.ts`).
 * @experimental
 */
export function s3Target(options: S3TargetOptions): ObjectTarget {
  const endpoint = (options.endpoint || `https://s3.${options.region}.amazonaws.com`).replace(/\/+$/, "");
  const base = (): string => {
    if (options.pathStyle) return `${endpoint}/${encodeURIComponent(options.bucket)}`;
    const url = new URL(endpoint);
    url.hostname = `${options.bucket}.${url.hostname}`;
    return url.href.replace(/\/+$/, "");
  };
  const now = options.now ?? Date.now;
  const call = async (method: string, path: string, query: string, headers: Record<string, string>, body?: Buffer): Promise<ObjectHttpResponse> => {
    const credentials = await options.credentials();
    const url = `${base()}${path}${query !== "" ? `?${query}` : ""}`;
    const payloadHash = body !== undefined ? sha256Hex(body) : EMPTY_SHA256;
    const signed = signRequest({ method, url, headers: { ...headers, "x-amz-content-sha256": payloadHash }, body: "", payloadHash }, credentials, options.region, "s3", new Date(now()));
    const response = await objectRequest(url, { method, headers: signed, body, timeoutMs: options.timeoutMs, maxResponseBytes: options.maxObjectBytes, ca: options.ca });
    if (response.status === 403 || response.status === 400) options.onCredentialsRefused?.();
    return response;
  };
  return {
    kind: "s3",
    endpoint,
    describe: `s3://${options.bucket} (${new URL(endpoint).host})`,
    async put(key, body, put) {
      const headers: Record<string, string> = { "content-type": put.contentType, "content-md5": md5Base64(body), "x-amz-meta-sha256": put.sha256 };
      if (put.retention) {
        headers["x-amz-object-lock-mode"] = put.retention.mode === "compliance" ? "COMPLIANCE" : "GOVERNANCE";
        headers["x-amz-object-lock-retain-until-date"] = put.retention.until.toISOString();
      }
      const response = await call("PUT", `/${keyPath(key)}`, "", headers, body);
      if (response.status !== 200) throw storeRefusal("S3 PutObject", response);
    },
    async get(key) {
      const response = await call("GET", `/${keyPath(key)}`, "", {});
      if (response.status === 404) return undefined;
      if (response.status !== 200) throw storeRefusal("S3 GetObject", response);
      return response.body;
    },
    async list(prefix, limit) {
      const keys: string[] = [];
      let token: string | undefined;
      for (let page = 0; page < MAX_LIST_PAGES && keys.length < limit; page += 1) {
        const query = new URLSearchParams({ "list-type": "2", prefix, "max-keys": String(Math.min(1000, limit - keys.length)) });
        if (token !== undefined) query.set("continuation-token", token);
        const response = await call("GET", "/", query.toString(), {});
        if (response.status !== 200) throw storeRefusal("S3 ListObjectsV2", response);
        const xml = response.body.toString("utf8");
        keys.push(...xmlValues(xml, "Key"));
        token = xmlValues(xml, "NextContinuationToken")[0];
        if (token === undefined) break;
      }
      return keys.slice(0, limit).sort();
    },
    async delete(key) {
      const response = await call("DELETE", `/${keyPath(key)}`, "", {});
      if (response.status !== 204 && response.status !== 200 && response.status !== 404) throw storeRefusal("S3 DeleteObject", response);
    },
    async setLegalHold(key, on) {
      const body = Buffer.from(`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>${on ? "ON" : "OFF"}</Status></LegalHold>`);
      const response = await call("PUT", `/${keyPath(key)}`, "legal-hold=", { "content-type": "application/xml", "content-md5": md5Base64(body) }, body);
      if (response.status !== 200) throw storeRefusal("S3 PutObjectLegalHold", response);
    },
  };
}

// --- Google Cloud Storage ------------------------------------------------------------------

/** @experimental */
export interface GcsTargetOptions extends TargetTransport {
  bucket: string;
  /** Default `https://storage.googleapis.com`. */
  endpoint?: string | undefined;
  /** An OAuth access token with a storage scope: `[secrets.gcp]`'s service account or the metadata server. */
  token: () => Promise<string>;
  onTokenRefused?: () => void;
}

/**
 * A Cloud Storage bucket, through the JSON API with a bearer token.
 * @experimental
 */
export function gcsTarget(options: GcsTargetOptions): ObjectTarget {
  const endpoint = (options.endpoint || "https://storage.googleapis.com").replace(/\/+$/, "");
  const bucket = encodeURIComponent(options.bucket);
  const call = async (method: string, url: string, headers: Record<string, string>, body?: Buffer): Promise<ObjectHttpResponse> => {
    const token = await options.token();
    const response = await objectRequest(url, { method, headers: { ...headers, authorization: `Bearer ${token}` }, body, timeoutMs: options.timeoutMs, maxResponseBytes: options.maxObjectBytes, ca: options.ca });
    if (response.status === 401) options.onTokenRefused?.();
    return response;
  };
  const objectUrl = (key: string): string => `${endpoint}/storage/v1/b/${bucket}/o/${encodeURIComponent(key)}`;
  return {
    kind: "gcs",
    endpoint,
    describe: `gs://${options.bucket} (${new URL(endpoint).host})`,
    async put(key, body, put) {
      const metadata: Record<string, unknown> = { name: key, contentType: put.contentType, metadata: { sha256: put.sha256 } };
      if (put.retention) metadata["retention"] = { mode: put.retention.mode === "compliance" ? "Locked" : "Unlocked", retainUntilTime: put.retention.until.toISOString() };
      // One multipart/related upload: the metadata (and so the retention) is set in the same
      // request that writes the bytes, never in a second call that could fail after the first.
      const boundary = `hackerpot-${randomBytes(12).toString("hex")}`;
      const payload = Buffer.concat([
        Buffer.from(`--${boundary}\r\ncontent-type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n--${boundary}\r\ncontent-type: ${put.contentType}\r\n\r\n`),
        body,
        Buffer.from(`\r\n--${boundary}--\r\n`),
      ]);
      const response = await call("POST", `${endpoint}/upload/storage/v1/b/${bucket}/o?uploadType=multipart`, { "content-type": `multipart/related; boundary=${boundary}` }, payload);
      if (response.status !== 200) throw storeRefusal("Cloud Storage upload", response);
    },
    async get(key) {
      const response = await call("GET", `${objectUrl(key)}?alt=media`, {});
      if (response.status === 404) return undefined;
      if (response.status !== 200) throw storeRefusal("Cloud Storage get", response);
      return response.body;
    },
    async list(prefix, limit) {
      const keys: string[] = [];
      let token: string | undefined;
      for (let page = 0; page < MAX_LIST_PAGES && keys.length < limit; page += 1) {
        const query = new URLSearchParams({ prefix, maxResults: String(Math.min(1000, limit - keys.length)), fields: "items(name),nextPageToken" });
        if (token !== undefined) query.set("pageToken", token);
        const response = await call("GET", `${endpoint}/storage/v1/b/${bucket}/o?${query.toString()}`, { accept: "application/json" });
        if (response.status !== 200) throw storeRefusal("Cloud Storage list", response);
        const json = JSON.parse(response.body.toString("utf8") || "{}") as { items?: Array<{ name?: unknown }>; nextPageToken?: unknown };
        for (const item of json.items ?? []) if (typeof item.name === "string") keys.push(item.name);
        token = typeof json.nextPageToken === "string" ? json.nextPageToken : undefined;
        if (token === undefined) break;
      }
      return keys.slice(0, limit).sort();
    },
    async delete(key) {
      const response = await call("DELETE", objectUrl(key), {});
      if (response.status !== 204 && response.status !== 200 && response.status !== 404) throw storeRefusal("Cloud Storage delete", response);
    },
    async setLegalHold(key, on) {
      const response = await call("PATCH", objectUrl(key), { "content-type": "application/json" }, Buffer.from(JSON.stringify({ temporaryHold: on })));
      if (response.status !== 200) throw storeRefusal("Cloud Storage temporaryHold", response);
    },
  };
}

// --- Azure Blob Storage --------------------------------------------------------------------

/**
 * The `x-ms-version` every request names. 2021-12-02 is the first with version-level immutability
 * policies on Put Blob.
 * @experimental
 */
export const AZURE_STORAGE_VERSION = "2021-12-02";

/** @experimental */
export interface AzureBlobTargetOptions extends TargetTransport {
  account: string;
  container: string;
  /** Default `https://<account>.blob.core.windows.net`. Azurite: `http://127.0.0.1:10000/<account>`. */
  endpoint?: string | undefined;
  /** The storage account key (base64), for SharedKey signing. Give this or `sasToken`. */
  accountKey?: string | undefined;
  /** A SAS token (with or without its leading `?`), appended to every request. */
  sasToken?: string | undefined;
}

/**
 * The SharedKey string-to-sign for a Blob service request, exposed for the tests: the twelve
 * standard headers, the `x-ms-` headers sorted, and the canonical resource
 * (`/<account><path>` then each query parameter on its own line, names lower-cased and sorted).
 * @experimental
 */
export function azureStringToSign(method: string, url: URL, account: string, headers: Record<string, string>): string {
  const lower = new Map<string, string>();
  for (const [name, value] of Object.entries(headers)) lower.set(name.toLowerCase(), value);
  const header = (name: string): string => lower.get(name) ?? "";
  const length = header("content-length");
  const msHeaders = [...lower.entries()]
    .filter(([name]) => name.startsWith("x-ms-"))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, value]) => `${name}:${value.trim()}\n`)
    .join("");
  const params = new Map<string, string[]>();
  for (const [name, value] of url.searchParams.entries()) params.set(name.toLowerCase(), [...(params.get(name.toLowerCase()) ?? []), value]);
  const resource = `/${account}${url.pathname}${[...params.keys()]
    .sort()
    .map((name) => `\n${name}:${params.get(name)!.sort().join(",")}`)
    .join("")}`;
  return [
    method.toUpperCase(),
    header("content-encoding"),
    header("content-language"),
    length === "0" ? "" : length,
    header("content-md5"),
    header("content-type"),
    header("date"),
    header("if-modified-since"),
    header("if-match"),
    header("if-none-match"),
    header("if-unmodified-since"),
    header("range"),
    `${msHeaders}${resource}`,
  ].join("\n");
}

/**
 * An Azure Blob Storage container, with SharedKey or a SAS token.
 * @experimental
 */
export function azureBlobTarget(options: AzureBlobTargetOptions): ObjectTarget {
  const endpoint = (options.endpoint || `https://${options.account}.blob.core.windows.net`).replace(/\/+$/, "");
  const sas = (options.sasToken ?? "").replace(/^\?/, "");
  if ((options.accountKey ?? "") === "" && sas === "") throw new Error("an Azure Blob target needs an account key or a SAS token");
  const now = options.now ?? Date.now;
  const container = encodeURIComponent(options.container);
  const call = async (method: string, path: string, query: Record<string, string>, headers: Record<string, string>, body?: Buffer): Promise<ObjectHttpResponse> => {
    const url = new URL(`${endpoint}/${container}${path}`);
    for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    const all: Record<string, string> = { ...headers, "x-ms-date": new Date(now()).toUTCString(), "x-ms-version": AZURE_STORAGE_VERSION, "content-length": String(body?.length ?? 0) };
    if (sas !== "") {
      for (const [name, value] of new URLSearchParams(sas).entries()) url.searchParams.set(name, value);
    } else {
      const signature = createHmac("sha256", Buffer.from(options.accountKey!, "base64")).update(azureStringToSign(method, url, options.account, all), "utf8").digest("base64");
      all["authorization"] = `SharedKey ${options.account}:${signature}`;
    }
    return objectRequest(url.href, { method, headers: all, body, timeoutMs: options.timeoutMs, maxResponseBytes: options.maxObjectBytes, ca: options.ca });
  };
  return {
    kind: "azure",
    endpoint,
    describe: `azure://${options.account}/${options.container} (${new URL(endpoint).host})`,
    async put(key, body, put) {
      const headers: Record<string, string> = { "x-ms-blob-type": "BlockBlob", "content-type": put.contentType, "content-md5": md5Base64(body), "x-ms-meta-sha256": put.sha256 };
      if (put.retention) {
        headers["x-ms-immutability-policy-mode"] = put.retention.mode === "compliance" ? "Locked" : "Unlocked";
        headers["x-ms-immutability-policy-until-date"] = put.retention.until.toUTCString();
      }
      const response = await call("PUT", `/${keyPath(key)}`, {}, headers, body);
      if (response.status !== 201) throw storeRefusal("Azure Put Blob", response);
    },
    async get(key) {
      const response = await call("GET", `/${keyPath(key)}`, {}, {});
      if (response.status === 404) return undefined;
      if (response.status !== 200) throw storeRefusal("Azure Get Blob", response);
      return response.body;
    },
    async list(prefix, limit) {
      const keys: string[] = [];
      let marker: string | undefined;
      for (let page = 0; page < MAX_LIST_PAGES && keys.length < limit; page += 1) {
        const query: Record<string, string> = { restype: "container", comp: "list", prefix, maxresults: String(Math.min(5000, limit - keys.length)) };
        if (marker !== undefined) query["marker"] = marker;
        const response = await call("GET", "", query, {});
        if (response.status !== 200) throw storeRefusal("Azure List Blobs", response);
        const xml = response.body.toString("utf8");
        keys.push(...xmlValues(xml, "Name"));
        marker = xmlValues(xml, "NextMarker")[0];
        if (marker === undefined || marker === "") break;
      }
      return keys.slice(0, limit).sort();
    },
    async delete(key) {
      const response = await call("DELETE", `/${keyPath(key)}`, {}, {});
      if (response.status !== 202 && response.status !== 200 && response.status !== 404) throw storeRefusal("Azure Delete Blob", response);
    },
    async setLegalHold(key, on) {
      const response = await call("PUT", `/${keyPath(key)}`, { comp: "legalhold" }, { "x-ms-legal-hold": on ? "true" : "false" });
      if (response.status !== 200) throw storeRefusal("Azure Set Legal Hold", response);
    },
  };
}
