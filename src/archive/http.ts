import http from "node:http";
import https from "node:https";

/**
 * The one HTTP call the object-storage tier makes.
 *
 * `secrets/http.ts` answers text and stops at 1 MiB, which is right for a secret and wrong for
 * an archived segment: this carries a binary body both ways, with its own ceiling on what is
 * read back. On `node:http`/`node:https` rather than the global `fetch` for the reason the other
 * outbound calls give: a MinIO behind an internal CA is the common self-hosted case, and a CA
 * bundle cannot be handed to `fetch` without making undici a dependency.
 */

/** @experimental */
export interface ObjectHttpRequest {
  method: string;
  headers?: Record<string, string>;
  body?: Buffer | undefined;
  timeoutMs: number;
  /** Most bytes of the answer read; past it the request is destroyed. */
  maxResponseBytes: number;
  /** PEM CA bundle to trust in place of the system store. */
  ca?: string | Buffer | undefined;
}

/** @experimental */
export interface ObjectHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

/**
 * Performs one request. Rejects on a network error, a timeout or an oversized answer; never on a status.
 * @experimental
 */
export function objectRequest(url: string, options: ObjectHttpRequest): Promise<ObjectHttpResponse> {
  return new Promise((resolve, reject) => {
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      reject(new Error("the object store endpoint is not a valid URL"));
      return;
    }
    if (target.protocol !== "https:" && target.protocol !== "http:") {
      reject(new Error(`the object store endpoint must be http(s), got ${target.protocol}`));
      return;
    }
    const secure = target.protocol === "https:";
    const body = options.body;
    const request = (secure ? https : http).request(
      target,
      {
        method: options.method,
        headers: { ...(options.headers ?? {}), "content-length": String(body?.length ?? 0) },
        ...(secure && options.ca !== undefined ? { ca: options.ca } : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > options.maxResponseBytes) {
            request.destroy(new Error(`the object store answered with more than ${options.maxResponseBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          clearTimeout(timer);
          const headers: Record<string, string> = {};
          for (const [name, value] of Object.entries(response.headers)) if (value !== undefined) headers[name] = Array.isArray(value) ? value.join(", ") : value;
          resolve({ status: response.statusCode ?? 0, headers, body: Buffer.concat(chunks) });
        });
        response.on("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
      },
    );
    const timer = setTimeout(() => request.destroy(new Error(`no answer within ${options.timeoutMs}ms`)), options.timeoutMs);
    timer.unref?.();
    request.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    request.end(body);
  });
}

/**
 * A short, value-free description of a refusal: the status and the vendor's error code, never
 * the body, which can echo the request.
 * @experimental
 */
export function storeRefusal(what: string, response: ObjectHttpResponse): Error {
  const text = response.body.subarray(0, 4096).toString("utf8");
  const code = /<Code>([^<]{1,80})<\/Code>/.exec(text)?.[1] ?? (() => {
    try {
      const json = JSON.parse(text) as { error?: { message?: unknown; status?: unknown } };
      return typeof json.error?.status === "string" ? json.error.status : undefined;
    } catch {
      return undefined;
    }
  })();
  return new Error(`${what} answered ${response.status}${code !== undefined ? ` (${code})` : ""}`);
}
