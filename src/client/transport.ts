/**
 * One HTTP(S) request with a deadline, a bounded answer and TLS material of the caller's own.
 *
 * Built on `node:http`/`node:https` rather than the global `fetch`: Node's `fetch` takes no CA
 * bundle and no client certificate without a dispatcher from `undici`, which is not a
 * dependency, and the management API and the Kubernetes API server are both commonly behind a
 * private CA, the first often with client certificates. Shared by the management client and
 * the operator's Kubernetes client.
 *
 * Bounded everywhere: a deadline per request (the socket is destroyed when it passes), an
 * answer-size ceiling (a misbehaving or hostile server cannot make the client buffer without
 * limit), and an `AbortSignal` that ends the request at once.
 */
import http from "node:http";
import https from "node:https";

/** TLS material, as PEM text or buffers. */
export interface TlsMaterial {
  /** CA bundle the server's certificate is verified against. Default: the system's. */
  ca?: string | Buffer | undefined;
  /** Client certificate, for a server with `client_auth`. */
  cert?: string | Buffer | undefined;
  /** The private key for `cert`. */
  key?: string | Buffer | undefined;
}

export interface TransportRequest extends TlsMaterial {
  method: string;
  url: URL;
  headers?: Record<string, string>;
  body?: string | undefined;
  /** Milliseconds before the request is abandoned. */
  timeoutMs: number;
  /** Largest answer read, in bytes. */
  maxBytes: number;
  signal?: AbortSignal | undefined;
}

export interface TransportResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  /** The answer's bytes, for a binary body. */
  raw: Buffer;
}

/** Why a request produced no HTTP answer. */
export class TransportError extends Error {
  constructor(
    message: string,
    readonly code: "timeout" | "network" | "aborted" | "too-large",
  ) {
    super(message);
    this.name = "TransportError";
  }
}

/** Sends one request. Resolves with any HTTP status; rejects only with a `TransportError`. */
export function send(request: TransportRequest): Promise<TransportResponse> {
  return new Promise((resolve, reject) => {
    if (request.signal?.aborted) {
      reject(new TransportError("the request was aborted", "aborted"));
      return;
    }
    const secure = request.url.protocol === "https:";
    const headers: Record<string, string> = { ...(request.headers ?? {}) };
    if (request.body !== undefined) headers["content-length"] = String(Buffer.byteLength(request.body));
    const options: https.RequestOptions = {
      method: request.method,
      headers,
      ...(secure ? { ca: request.ca, cert: request.cert, key: request.key } : {}),
    };
    let settled = false;
    const fail = (error: TransportError): void => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy();
      reject(error);
    };
    const req = (secure ? https : http).request(request.url, options, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > request.maxBytes) {
          fail(new TransportError(`the answer is larger than ${request.maxBytes} bytes`, "too-large"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        if (settled) return;
        settled = true;
        cleanup();
        const raw = Buffer.concat(chunks);
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body: raw.toString("utf8"), raw });
      });
      res.on("error", (error) => fail(new TransportError(error.message, "network")));
    });
    const timer = setTimeout(() => fail(new TransportError(`no answer within ${request.timeoutMs} ms`, "timeout")), request.timeoutMs);
    timer.unref?.();
    const onAbort = (): void => fail(new TransportError("the request was aborted", "aborted"));
    request.signal?.addEventListener("abort", onAbort, { once: true });
    function cleanup(): void {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", onAbort);
    }
    req.on("error", (error) => fail(new TransportError(error.message, "network")));
    if (request.body !== undefined) req.write(request.body);
    req.end();
  });
}

/** A delay that ends early, rejecting, when `signal` aborts. */
export function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new TransportError("the request was aborted", "aborted"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new TransportError("the request was aborted", "aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
