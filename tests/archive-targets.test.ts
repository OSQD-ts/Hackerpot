import { createHash, createHmac } from "node:crypto";
import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { azureBlobTarget, gcsTarget, s3Target } from "../src/index.js";
import { portOf } from "./helpers.js";

/**
 * The three object-store targets against local fakes that check what the real services check:
 * the SigV4 signature and payload hash for S3, the bearer token and the multipart metadata for
 * Cloud Storage, and the SharedKey signature (rebuilt here from the published rules, not from the
 * target's own code) for Azure. Nothing here reaches a real service.
 */

interface Seen {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

interface Fake {
  base: string;
  seen: Seen[];
  objects: Map<string, Buffer>;
  close(): Promise<void>;
}

const servers: Fake[] = [];
afterEach(async () => {
  for (const fake of servers.splice(0)) await fake.close();
});

async function fake(handle: (req: Seen, objects: Map<string, Buffer>) => { status: number; body?: string | Buffer; headers?: Record<string, string> }): Promise<Fake> {
  const seen: Seen[] = [];
  const objects = new Map<string, Buffer>();
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const entry: Seen = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks) };
      seen.push(entry);
      let answer: { status: number; body?: string | Buffer; headers?: Record<string, string> };
      try {
        answer = handle(entry, objects);
      } catch (err) {
        answer = { status: 403, body: `<Error><Code>SignatureDoesNotMatch</Code><Message>${(err as Error).message}</Message></Error>` };
      }
      res.writeHead(answer.status, answer.headers ?? {});
      res.end(answer.body ?? "");
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const out: Fake = { base: `http://127.0.0.1:${portOf(server)}`, seen, objects, close: () => new Promise((resolve) => server.close(() => resolve())) };
  servers.push(out);
  return out;
}

const sha256 = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");
const md5 = (data: Buffer): string => createHash("md5").update(data).digest("base64");
const transport = { timeoutMs: 5000, maxObjectBytes: 1 << 20 };

// --- S3 ------------------------------------------------------------------------------------

const ACCESS = "AKIDEXAMPLE";
const SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

/** SigV4 as S3 checks it, written from the AWS documentation rather than from src/secrets/sigv4.ts. */
function checkSigV4(req: Seen, region: string): void {
  const auth = String(req.headers.authorization ?? "");
  const match = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/.exec(auth);
  if (!match) throw new Error(`bad authorization header: ${auth}`);
  const [, access, day, scopeRegion, signedHeaders, signature] = match;
  if (access !== ACCESS || scopeRegion !== region) throw new Error("wrong credential scope");
  const stamp = String(req.headers["x-amz-date"]);
  if (stamp.slice(0, 8) !== day) throw new Error("x-amz-date and scope disagree");
  const payload = String(req.headers["x-amz-content-sha256"]);
  if (payload !== sha256(req.body)) throw new Error("x-amz-content-sha256 does not match the body");
  const names = signedHeaders!.split(";");
  for (const required of ["host", "x-amz-content-sha256", "x-amz-date"]) if (!names.includes(required)) throw new Error(`${required} not signed`);
  const url = new URL(req.url, "http://placeholder");
  const enc = (v: string): string => encodeURIComponent(v).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  const query = [...url.searchParams.entries()]
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .sort()
    .join("&");
  const canonical = [req.method, url.pathname, query, names.map((n) => `${n}:${String(req.headers[n]).trim()}\n`).join(""), signedHeaders, payload].join("\n");
  const scope = `${day}/${region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", stamp, scope, sha256(canonical)].join("\n");
  const h = (key: Buffer | string, data: string): Buffer => createHmac("sha256", key).update(data).digest();
  const key = h(h(h(h(`AWS4${SECRET}`, day!), region), "s3"), "aws4_request");
  if (createHmac("sha256", key).update(toSign).digest("hex") !== signature) throw new Error("signature does not match");
}

function s3Fake(region: string) {
  return fake((req, objects) => {
    checkSigV4(req, region);
    const url = new URL(req.url, "http://placeholder");
    const path = decodeURIComponent(url.pathname);
    if (url.searchParams.has("legal-hold")) return { status: 200 };
    if (req.method === "PUT") {
      if (req.headers["content-md5"] !== md5(req.body)) return { status: 400, body: "<Error><Code>BadDigest</Code></Error>" };
      objects.set(path, req.body);
      return { status: 200 };
    }
    if (req.method === "GET" && url.searchParams.get("list-type") === "2") {
      const prefix = `/bucket/${url.searchParams.get("prefix") ?? ""}`;
      const keys = [...objects.keys()].filter((k) => k.startsWith(prefix)).map((k) => k.slice("/bucket/".length)).sort();
      // Two keys a page, so the continuation token is followed.
      const start = Number(url.searchParams.get("continuation-token") ?? 0);
      const page = keys.slice(start, start + 2);
      const next = start + 2 < keys.length ? `<NextContinuationToken>${start + 2}</NextContinuationToken>` : "";
      return { status: 200, body: `<ListBucketResult>${page.map((k) => `<Contents><Key>${k}</Key></Contents>`).join("")}${next}</ListBucketResult>` };
    }
    if (req.method === "GET") {
      const body = objects.get(path);
      return body === undefined ? { status: 404 } : { status: 200, body };
    }
    if (req.method === "DELETE") {
      objects.delete(path);
      return { status: 204 };
    }
    return { status: 405 };
  });
}

describe("s3Target", () => {
  it("signs every call with SigV4 over the binary payload, and round-trips an object", async () => {
    const server = await s3Fake("eu-central-1");
    const target = s3Target({ ...transport, bucket: "bucket", region: "eu-central-1", endpoint: server.base, pathStyle: true, credentials: async () => ({ accessKeyId: ACCESS, secretAccessKey: SECRET }) });
    const body = Buffer.from([0, 1, 2, 255, 254, 10, 13]);
    await target.put("hackerpot/s1/objects/000000000001-a.hpa", body, { contentType: "application/octet-stream", sha256: sha256(body) });
    const put = server.seen[0]!;
    expect(put.headers["x-amz-meta-sha256"]).toBe(sha256(body));
    expect(put.headers["x-amz-object-lock-mode"]).toBeUndefined();
    expect(await target.get("hackerpot/s1/objects/000000000001-a.hpa")).toEqual(body);
    expect(await target.get("hackerpot/s1/objects/missing")).toBeUndefined();
    for (const n of [2, 3, 4]) await target.put(`hackerpot/s1/objects/00000000000${n}-a.hpa`, body, { contentType: "application/octet-stream", sha256: sha256(body) });
    expect(await target.list("hackerpot/s1/objects/", 100)).toHaveLength(4);
    expect(await target.list("hackerpot/s1/objects/", 3)).toHaveLength(3);
    await target.delete("hackerpot/s1/objects/000000000001-a.hpa");
    expect(await target.get("hackerpot/s1/objects/000000000001-a.hpa")).toBeUndefined();
  });

  it("sends the Object Lock headers and the legal-hold call", async () => {
    const server = await s3Fake("us-east-1");
    const target = s3Target({ ...transport, bucket: "bucket", region: "us-east-1", endpoint: server.base, pathStyle: true, credentials: async () => ({ accessKeyId: ACCESS, secretAccessKey: SECRET }) });
    const until = new Date("2030-01-01T00:00:00Z");
    await target.put("k", Buffer.from("x"), { contentType: "application/json", sha256: sha256("x"), retention: { mode: "compliance", until } });
    expect(server.seen[0]!.headers["x-amz-object-lock-mode"]).toBe("COMPLIANCE");
    expect(server.seen[0]!.headers["x-amz-object-lock-retain-until-date"]).toBe(until.toISOString());
    await target.setLegalHold("k", true);
    const hold = server.seen[1]!;
    expect(hold.url).toBe("/bucket/k?legal-hold=");
    expect(hold.body.toString()).toContain("<Status>ON</Status>");
    expect(hold.headers["content-md5"]).toBe(md5(hold.body));
  });

  it("is refused by a store that checks a different secret, and says so", async () => {
    const server = await s3Fake("us-east-1");
    let refused = 0;
    const target = s3Target({ ...transport, bucket: "bucket", region: "us-east-1", endpoint: server.base, pathStyle: true, credentials: async () => ({ accessKeyId: ACCESS, secretAccessKey: "wrong" }), onCredentialsRefused: () => (refused += 1) });
    await expect(target.put("k", Buffer.from("x"), { contentType: "text/plain", sha256: sha256("x") })).rejects.toThrow(/403/);
    expect(refused).toBe(1);
  });
});

// --- Cloud Storage -------------------------------------------------------------------------

function gcsFake(token: string) {
  return fake((req, objects) => {
    if (req.headers.authorization !== `Bearer ${token}`) return { status: 401 };
    const url = new URL(req.url, "http://placeholder");
    if (req.method === "POST" && url.pathname === "/upload/storage/v1/b/bucket/o") {
      if (url.searchParams.get("uploadType") !== "multipart") return { status: 400 };
      const boundary = /boundary=(.+)$/.exec(String(req.headers["content-type"]))?.[1];
      if (!boundary) return { status: 400 };
      const text = req.body.toString("latin1");
      const parts = text.split(`--${boundary}`);
      const meta = JSON.parse(parts[1]!.split("\r\n\r\n")[1]!.trim()) as { name: string };
      const media = parts[2]!.slice(parts[2]!.indexOf("\r\n\r\n") + 4, -2);
      objects.set(meta.name, Buffer.from(media, "latin1"));
      objects.set(`meta:${meta.name}`, Buffer.from(JSON.stringify(meta)));
      return { status: 200, body: "{}" };
    }
    const objectMatch = /^\/storage\/v1\/b\/bucket\/o\/(.+)$/.exec(url.pathname);
    if (objectMatch) {
      const name = decodeURIComponent(objectMatch[1]!);
      if (req.method === "GET") {
        const body = objects.get(name);
        return body === undefined ? { status: 404 } : { status: 200, body };
      }
      if (req.method === "PATCH") return { status: 200, body: req.body };
      if (req.method === "DELETE") return objects.delete(name) ? { status: 204 } : { status: 404 };
    }
    if (req.method === "GET" && url.pathname === "/storage/v1/b/bucket/o") {
      const prefix = url.searchParams.get("prefix") ?? "";
      const names = [...objects.keys()].filter((k) => !k.startsWith("meta:") && k.startsWith(prefix)).sort();
      const start = Number(url.searchParams.get("pageToken") ?? 0);
      const page = names.slice(start, start + 2);
      return { status: 200, body: JSON.stringify({ items: page.map((name) => ({ name })), ...(start + 2 < names.length ? { nextPageToken: String(start + 2) } : {}) }) };
    }
    return { status: 404 };
  });
}

describe("gcsTarget", () => {
  it("uploads multipart with the bearer token and the retention metadata, and round-trips", async () => {
    const server = await gcsFake("ya29.test");
    const target = gcsTarget({ ...transport, bucket: "bucket", endpoint: server.base, token: async () => "ya29.test" });
    const body = Buffer.from([1, 2, 3, 0, 255]);
    const until = new Date("2031-06-01T00:00:00Z");
    await target.put("hackerpot/s1/objects/a b.hpa", body, { contentType: "application/octet-stream", sha256: sha256(body), retention: { mode: "governance", until } });
    const meta = JSON.parse(server.objects.get("meta:hackerpot/s1/objects/a b.hpa")!.toString()) as Record<string, unknown>;
    expect(meta).toMatchObject({ name: "hackerpot/s1/objects/a b.hpa", metadata: { sha256: sha256(body) }, retention: { mode: "Unlocked", retainUntilTime: until.toISOString() } });
    expect(await target.get("hackerpot/s1/objects/a b.hpa")).toEqual(body);
    for (const n of [1, 2, 3]) await target.put(`hackerpot/s1/objects/${n}`, body, { contentType: "application/octet-stream", sha256: sha256(body) });
    expect(await target.list("hackerpot/s1/objects/", 100)).toHaveLength(4);
    await target.setLegalHold("hackerpot/s1/objects/1", true);
    const patch = server.seen[server.seen.length - 1]!;
    expect(patch.method).toBe("PATCH");
    expect(JSON.parse(patch.body.toString())).toEqual({ temporaryHold: true });
    await target.delete("hackerpot/s1/objects/1");
    expect(await target.get("hackerpot/s1/objects/1")).toBeUndefined();
  });

  it("tells the token source when the token is refused", async () => {
    const server = await gcsFake("good");
    let refused = 0;
    const target = gcsTarget({ ...transport, bucket: "bucket", endpoint: server.base, token: async () => "stale", onTokenRefused: () => (refused += 1) });
    await expect(target.get("k")).rejects.toThrow(/401/);
    expect(refused).toBe(1);
  });
});

// --- Azure Blob ----------------------------------------------------------------------------

const ACCOUNT = "devstoreaccount1";
const ACCOUNT_KEY = Buffer.from("azure-test-account-key-0123456789").toString("base64");

/** The SharedKey check, from the Blob service's "Authorize with Shared Key" rules. */
function checkSharedKey(req: Seen): void {
  const auth = String(req.headers.authorization ?? "");
  const match = /^SharedKey ([^:]+):(.+)$/.exec(auth);
  if (!match || match[1] !== ACCOUNT) throw new Error("no SharedKey authorization");
  if (req.headers["x-ms-version"] !== "2021-12-02") throw new Error("missing x-ms-version");
  if (!req.headers["x-ms-date"]) throw new Error("missing x-ms-date");
  const h = (name: string): string => String(req.headers[name] ?? "");
  const length = h("content-length");
  const ms = Object.keys(req.headers)
    .filter((n) => n.startsWith("x-ms-"))
    .sort()
    .map((n) => `${n}:${h(n)}\n`)
    .join("");
  const url = new URL(req.url, "http://placeholder");
  const params = [...new Set([...url.searchParams.keys()].map((k) => k.toLowerCase()))].sort();
  const resource = `/${ACCOUNT}${url.pathname}${params.map((k) => `\n${k}:${url.searchParams.getAll(k).sort().join(",")}`).join("")}`;
  const lines = [req.method, h("content-encoding"), h("content-language"), length === "0" ? "" : length, h("content-md5"), h("content-type"), h("date"), h("if-modified-since"), h("if-match"), h("if-none-match"), h("if-unmodified-since"), h("range"), `${ms}${resource}`];
  const expected = createHmac("sha256", Buffer.from(ACCOUNT_KEY, "base64")).update(lines.join("\n")).digest("base64");
  if (expected !== match[2]) throw new Error("SharedKey signature does not match");
}

function azureFake(auth: "key" | "sas") {
  return fake((req, objects) => {
    const url = new URL(req.url, "http://placeholder");
    if (auth === "key") checkSharedKey(req);
    else if (url.searchParams.get("sig") !== "c2lnbmF0dXJl" || req.headers.authorization !== undefined) return { status: 403 };
    if (url.searchParams.get("comp") === "legalhold") return { status: 200 };
    if (url.searchParams.get("comp") === "list") {
      const prefix = `/container/${url.searchParams.get("prefix") ?? ""}`;
      const names = [...objects.keys()].filter((k) => k.startsWith(prefix)).map((k) => k.slice("/container/".length)).sort();
      const start = Number(url.searchParams.get("marker") ?? 0);
      const page = names.slice(start, start + 2);
      return { status: 200, body: `<EnumerationResults><Blobs>${page.map((n) => `<Blob><Name>${n}</Name></Blob>`).join("")}</Blobs><NextMarker>${start + 2 < names.length ? start + 2 : ""}</NextMarker></EnumerationResults>` };
    }
    const path = decodeURIComponent(url.pathname);
    if (req.method === "PUT") {
      if (req.headers["x-ms-blob-type"] !== "BlockBlob" || req.headers["content-md5"] !== md5(req.body)) return { status: 400 };
      objects.set(path, req.body);
      return { status: 201 };
    }
    if (req.method === "GET") {
      const body = objects.get(path);
      return body === undefined ? { status: 404 } : { status: 200, body };
    }
    if (req.method === "DELETE") return objects.delete(path) ? { status: 202 } : { status: 404 };
    return { status: 405 };
  });
}

describe("azureBlobTarget", () => {
  it("signs with SharedKey, sends the immutability headers and round-trips", async () => {
    const server = await azureFake("key");
    const target = azureBlobTarget({ ...transport, account: ACCOUNT, container: "container", endpoint: server.base, accountKey: ACCOUNT_KEY });
    const body = Buffer.from([9, 8, 7, 0]);
    const until = new Date("2032-02-02T00:00:00Z");
    await target.put("hackerpot/s1/objects/1.hpa", body, { contentType: "application/octet-stream", sha256: sha256(body), retention: { mode: "compliance", until } });
    const put = server.seen[0]!;
    expect(put.headers["x-ms-immutability-policy-mode"]).toBe("Locked");
    expect(put.headers["x-ms-immutability-policy-until-date"]).toBe(until.toUTCString());
    expect(put.headers["x-ms-meta-sha256"]).toBe(sha256(body));
    expect(await target.get("hackerpot/s1/objects/1.hpa")).toEqual(body);
    for (const n of [2, 3]) await target.put(`hackerpot/s1/objects/${n}.hpa`, body, { contentType: "application/octet-stream", sha256: sha256(body) });
    expect(await target.list("hackerpot/s1/objects/", 100)).toEqual(["hackerpot/s1/objects/1.hpa", "hackerpot/s1/objects/2.hpa", "hackerpot/s1/objects/3.hpa"]);
    await target.setLegalHold("hackerpot/s1/objects/1.hpa", false);
    const hold = server.seen[server.seen.length - 1]!;
    expect(hold.url).toContain("comp=legalhold");
    expect(hold.headers["x-ms-legal-hold"]).toBe("false");
    await target.delete("hackerpot/s1/objects/1.hpa");
    expect(await target.get("hackerpot/s1/objects/1.hpa")).toBeUndefined();
  });

  it("refuses a request signed with another key", async () => {
    const server = await azureFake("key");
    const target = azureBlobTarget({ ...transport, account: ACCOUNT, container: "container", endpoint: server.base, accountKey: Buffer.from("another key").toString("base64") });
    await expect(target.get("k")).rejects.toThrow(/403/);
  });

  it("appends a SAS token instead of signing", async () => {
    const server = await azureFake("sas");
    const target = azureBlobTarget({ ...transport, account: ACCOUNT, container: "container", endpoint: server.base, sasToken: "?sv=2021-12-02&sp=rcwdl&sig=c2lnbmF0dXJl" });
    await target.put("k", Buffer.from("v"), { contentType: "text/plain", sha256: sha256("v") });
    expect((await target.get("k"))?.toString()).toBe("v");
  });

  it("needs an account key or a SAS token", () => {
    expect(() => azureBlobTarget({ ...transport, account: ACCOUNT, container: "c" })).toThrow(/account key or a SAS token/);
  });
});
