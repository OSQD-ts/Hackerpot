import { createHash, createHmac } from "node:crypto";

/**
 * AWS Signature Version 4, written on `node:crypto`.
 *
 * Secrets Manager is one signed POST, and the AWS SDK for it would be the only cloud SDK in
 * the dependency tree, pulling in some hundred packages to compute four HMACs. This is the
 * signing process as AWS documents it, checked in the tests against the published
 * `get-vanilla` vector, so a drift in canonicalisation shows up as a wrong signature there
 * rather than as a 403 in somebody's production.
 */

/** @experimental */
export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
  /** Epoch ms after which these must be fetched again. Undefined for long-lived keys. */
  expiresAt?: number | undefined;
}

/** @experimental */
export interface SignableRequest {
  method: string;
  url: string;
  /** Headers to send; `host` is added from the URL when absent. Names are matched case-insensitively. */
  headers: Record<string, string>;
  body: string;
  /**
   * The payload's SHA-256 in hex, for a binary body (an S3 object) that `body` cannot carry as
   * text. When set, `body` is ignored for signing. S3 wants the same value in `x-amz-content-sha256`.
   */
  payloadHash?: string | undefined;
}

const sha256 = (data: string): string => createHash("sha256").update(data, "utf8").digest("hex");
const hmac = (key: Buffer | string, data: string): Buffer => createHmac("sha256", key).update(data, "utf8").digest();

/** RFC 3986 encoding, which is what SigV4 means by URI-encoding: everything but unreserved characters. */
function encode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * `20150830T123600Z` for a date.
 * @experimental
 */
export function amzDate(at: Date): string {
  return at.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

/**
 * The canonical request string, exposed for the tests.
 * @experimental
 */
export function canonicalRequest(request: SignableRequest): { text: string; signedHeaders: string } {
  const url = new URL(request.url);
  const path = url.pathname === "" ? "/" : url.pathname.split("/").map((segment) => encode(decodeURIComponent(segment))).join("/");
  const query = [...url.searchParams.entries()]
    .map(([k, v]) => [encode(k), encode(v)] as const)
    .sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  const headers = new Map<string, string>();
  for (const [name, value] of Object.entries(request.headers)) headers.set(name.toLowerCase(), value.trim().replace(/\s+/g, " "));
  if (!headers.has("host")) headers.set("host", url.host);
  const names = [...headers.keys()].sort();
  const canonicalHeaders = names.map((name) => `${name}:${headers.get(name)}\n`).join("");
  const signedHeaders = names.join(";");
  return { text: [request.method.toUpperCase(), path, query, canonicalHeaders, signedHeaders, request.payloadHash ?? sha256(request.body)].join("\n"), signedHeaders };
}

/**
 * Signs a request and returns the headers to send: the caller's, plus `x-amz-date`, the session
 * token when there is one, and `authorization`.
 * @experimental
 */
export function signRequest(request: SignableRequest, credentials: AwsCredentials, region: string, service: string, now: Date = new Date()): Record<string, string> {
  const stamp = amzDate(now);
  const day = stamp.slice(0, 8);
  const headers: Record<string, string> = { ...request.headers, "x-amz-date": stamp };
  if (credentials.sessionToken) headers["x-amz-security-token"] = credentials.sessionToken;
  const { text, signedHeaders } = canonicalRequest({ ...request, headers });
  const scope = `${day}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", stamp, scope, sha256(text)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${credentials.secretAccessKey}`, day), region), service), "aws4_request");
  const signature = createHmac("sha256", key).update(stringToSign, "utf8").digest("hex");
  headers["authorization"] = `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}
