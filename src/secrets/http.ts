import http from "node:http";
import https from "node:https";

/**
 * The one HTTP call every secrets provider makes.
 *
 * On `node:http`/`node:https` rather than `fetch` for the reason the sinks give: a private CA
 * (a Vault behind an internal PKI is the common case) cannot be handed to the global `fetch`
 * without making undici a dependency. Bounded both ways: a deadline over the whole exchange,
 * and a cap on the answer read back, so a provider that stalls costs one timeout and one that
 * streams forever costs 1 MiB.
 */

/**
 * Most bytes of a provider's answer read. A secret document is a few KB; this is a backstop.
 * @experimental
 */
export const MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024;

/** @experimental */
export interface ProviderRequest {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  /** PEM CA bundle to trust in place of the system store. */
  ca?: string | Buffer | undefined;
}

/** @experimental */
export interface ProviderResponse {
  status: number;
  text: string;
}

/**
 * Performs one request. Rejects on a network error, a timeout or an oversized answer; never on a status.
 * @experimental
 */
export function providerRequest(url: string, options: ProviderRequest): Promise<ProviderResponse> {
  return new Promise((resolve, reject) => {
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      reject(new Error("the provider endpoint is not a valid URL"));
      return;
    }
    if (target.protocol !== "https:" && target.protocol !== "http:") {
      reject(new Error(`the provider endpoint must be http(s), got ${target.protocol}`));
      return;
    }
    const secure = target.protocol === "https:";
    const payload = options.body !== undefined ? Buffer.from(options.body, "utf8") : undefined;
    const request = (secure ? https : http).request(
      target,
      {
        method: options.method ?? "GET",
        headers: { ...(options.headers ?? {}), ...(payload !== undefined ? { "content-length": String(payload.length) } : {}) },
        ...(secure && options.ca !== undefined ? { ca: options.ca } : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_PROVIDER_RESPONSE_BYTES) {
            request.destroy(new Error(`the provider answered with more than ${MAX_PROVIDER_RESPONSE_BYTES} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          clearTimeout(timer);
          resolve({ status: response.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") });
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
    request.end(payload);
  });
}

/**
 * Parses a JSON answer, naming the provider rather than echoing the body when it is not JSON.
 * @experimental
 */
export function parseJson(text: string, what: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${what} did not answer with JSON`);
  }
}

/**
 * A short, value-free description of a refusal. Provider error bodies can echo the request,
 * so only the status and, for the JSON shapes these providers use, their error code or the
 * first error string (truncated) are kept.
 * @experimental
 */
export function refusal(what: string, response: ProviderResponse): Error {
  let detail = "";
  try {
    const body = JSON.parse(response.text) as Record<string, unknown>;
    const errors = body["errors"];
    const error = body["error"];
    if (Array.isArray(errors) && typeof errors[0] === "string") detail = errors[0];
    else if (typeof error === "string") detail = error;
    else if (error && typeof error === "object" && typeof (error as Record<string, unknown>)["code"] === "string") detail = String((error as Record<string, unknown>)["code"]);
    else if (error && typeof error === "object" && typeof (error as Record<string, unknown>)["status"] === "string") detail = String((error as Record<string, unknown>)["status"]);
    else if (typeof body["__type"] === "string") detail = String(body["__type"]).split("#").pop() ?? "";
  } catch {
    // Not JSON: the status alone.
  }
  return new Error(`${what} answered ${response.status}${detail !== "" ? ` (${detail.slice(0, 120)})` : ""}`);
}

/**
 * A JSON object's string field, or undefined.
 * @experimental
 */
export function stringAt(value: unknown, ...path: string[]): string | undefined {
  let at: unknown = value;
  for (const key of path) {
    if (at === null || typeof at !== "object") return undefined;
    at = (at as Record<string, unknown>)[key];
  }
  return typeof at === "string" ? at : undefined;
}
