import { createSign } from "node:crypto";
import { retryAfterMs } from "./paging.js";

/**
 * Access tokens for the cloud SIEM sinks, on the global `fetch` alone.
 *
 * Microsoft Sentinel's Logs Ingestion API takes an Entra ID token from the client-credentials
 * grant; Google SecOps' ingestion API takes an OAuth token a service account gets by signing a
 * JWT with its own key. Both are one form POST, so neither SDK is a dependency. A token is kept
 * until a minute before it expires and dropped at once when the API answers 401, so a revoked
 * secret is asked for again on the next attempt rather than retried into the ground.
 *
 * Nothing here logs a secret or a token: a failure names the service and the status, never the
 * response body, which may echo the request.
 */

/** Longest response body read back, so a hostile or broken endpoint cannot fill memory. */
const MAX_RESPONSE_BYTES = 64 * 1024;

/** @experimental */
export interface CloudResponse {
  status: number;
  text: string;
  /** The `Retry-After` header as a delay, ms, when the service sent one. */
  retryAfterMs?: number;
}

/**
 * One request through the global `fetch`, with a deadline covering the whole exchange and the
 * body read up to a cap. Resolves with any status; the caller decides which are failures.
 * @experimental
 */
export async function cloudFetch(url: string, init: { method: string; headers: Record<string, string>; body?: string }, timeoutMs: number): Promise<CloudResponse> {
  const response = await fetch(url, { method: init.method, headers: init.headers, ...(init.body !== undefined ? { body: init.body } : {}), signal: AbortSignal.timeout(Math.max(1, timeoutMs)), redirect: "error" });
  let text = "";
  const reader = response.body?.getReader();
  if (reader !== undefined) {
    const decoder = new TextDecoder();
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      text += decoder.decode(value, { stream: true });
      if (size >= MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => undefined);
        break;
      }
    }
    text = text.slice(0, MAX_RESPONSE_BYTES);
  }
  const result: CloudResponse = { status: response.status, text };
  const delay = retryAfterMs(response.headers.get("retry-after") ?? undefined);
  if (delay !== undefined) result.retryAfterMs = delay;
  return result;
}

/** Something that hands out a bearer token and forgets it when told it was refused. @experimental */
export interface TokenSource {
  token(): Promise<string>;
  /** Drops the cached token, after a 401. */
  invalidate(): void;
}

/** @experimental */
export interface EntraTokenOptions {
  /** The directory (tenant) id. */
  tenantId: string;
  clientId: string;
  clientSecret: string;
  /** Default `https://login.microsoftonline.com`; a sovereign cloud has its own. */
  authorityUrl?: string;
  /** Default `https://monitor.azure.com/.default`, the Logs Ingestion API's scope. */
  scope?: string;
  timeoutMs?: number;
  /** For tests. */
  now?: () => number;
}

/**
 * Entra ID client-credentials tokens: `POST {authority}/{tenant}/oauth2/v2.0/token`.
 * @experimental
 */
export class EntraTokenSource implements TokenSource {
  private readonly opts: EntraTokenOptions;
  private cached: { value: string; until: number } | undefined;
  private pending: Promise<string> | undefined;

  constructor(options: EntraTokenOptions) {
    if (!/^[A-Za-z0-9.-]{1,128}$/.test(options.tenantId)) throw new Error("Entra ID: tenant_id must be a directory id or domain");
    if (options.clientId === "" || options.clientSecret === "") throw new Error("Entra ID: client_id and client_secret are required");
    this.opts = options;
  }

  token(): Promise<string> {
    const now = (this.opts.now ?? Date.now)();
    if (this.cached !== undefined && this.cached.until > now) return Promise.resolve(this.cached.value);
    // One request for every batch waiting on a token, not one each.
    this.pending ??= this.fetchToken().finally(() => {
      this.pending = undefined;
    });
    return this.pending;
  }

  invalidate(): void {
    this.cached = undefined;
  }

  private async fetchToken(): Promise<string> {
    const authority = (this.opts.authorityUrl ?? "https://login.microsoftonline.com").replace(/\/+$/, "");
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: this.opts.clientId, client_secret: this.opts.clientSecret, scope: this.opts.scope ?? "https://monitor.azure.com/.default" });
    const response = await cloudFetch(`${authority}/${encodeURIComponent(this.opts.tenantId)}/oauth2/v2.0/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body: form.toString() }, this.opts.timeoutMs ?? 10_000);
    return this.remember(response, "Entra ID");
  }

  private remember(response: CloudResponse, service: string): string {
    if (response.status < 200 || response.status >= 300) throw tokenFailure(service, response.status);
    const parsed = parse(response.text) as { access_token?: unknown; expires_in?: unknown } | undefined;
    if (typeof parsed?.access_token !== "string" || parsed.access_token === "") throw new Error(`${service}: the token response carried no access_token`);
    const lifetime = Number(parsed.expires_in);
    this.cached = { value: parsed.access_token, until: (this.opts.now ?? Date.now)() + Math.max(30, (Number.isFinite(lifetime) ? lifetime : 3600) - 60) * 1000 };
    return parsed.access_token;
  }
}

/**
 * A Google service-account key, as the JSON file Google hands out holds it. Only these fields are read.
 * @experimental
 */
export interface GoogleServiceAccount {
  client_email: string;
  private_key: string;
  /** Default `https://oauth2.googleapis.com/token`. */
  token_uri?: string;
}

/** @experimental */
export interface GoogleTokenOptions {
  account: GoogleServiceAccount;
  /** Default the Chronicle ingestion scope, `https://www.googleapis.com/auth/malachite-ingestion`. */
  scope?: string;
  timeoutMs?: number;
  now?: () => number;
}

/**
 * Parses a service-account key file's text; throws naming what is missing, never the key.
 * @experimental
 */
export function parseGoogleServiceAccount(text: string): GoogleServiceAccount {
  const value = parse(text) as Record<string, unknown> | undefined;
  if (value === undefined || typeof value !== "object") throw new Error("the service-account credentials are not JSON");
  if (typeof value["client_email"] !== "string" || value["client_email"] === "") throw new Error("the service-account credentials have no client_email");
  if (typeof value["private_key"] !== "string" || !value["private_key"].includes("PRIVATE KEY")) throw new Error("the service-account credentials have no PEM private_key");
  const account: GoogleServiceAccount = { client_email: value["client_email"], private_key: value["private_key"] };
  if (typeof value["token_uri"] === "string" && /^https:\/\//i.test(value["token_uri"])) account.token_uri = value["token_uri"];
  return account;
}

const base64url = (input: string | Buffer): string => Buffer.from(input).toString("base64url");

/**
 * OAuth tokens for a Google service account: an RS256 JWT signed with the account's key,
 * exchanged at the token endpoint for an access token (RFC 7523 bearer grant).
 * @experimental
 */
export class GoogleServiceAccountTokenSource implements TokenSource {
  private readonly opts: GoogleTokenOptions;
  private cached: { value: string; until: number } | undefined;
  private pending: Promise<string> | undefined;

  constructor(options: GoogleTokenOptions) {
    this.opts = options;
  }

  /** The signed assertion. Public for a test that checks its claims. */
  assertion(nowMs: number = (this.opts.now ?? Date.now)()): string {
    const iat = Math.floor(nowMs / 1000);
    const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = base64url(
      JSON.stringify({ iss: this.opts.account.client_email, scope: this.opts.scope ?? "https://www.googleapis.com/auth/malachite-ingestion", aud: this.opts.account.token_uri ?? "https://oauth2.googleapis.com/token", iat, exp: iat + 3600 }),
    );
    const signature = createSign("RSA-SHA256").update(`${header}.${claims}`).sign(this.opts.account.private_key);
    return `${header}.${claims}.${base64url(signature)}`;
  }

  token(): Promise<string> {
    const now = (this.opts.now ?? Date.now)();
    if (this.cached !== undefined && this.cached.until > now) return Promise.resolve(this.cached.value);
    this.pending ??= this.fetchToken().finally(() => {
      this.pending = undefined;
    });
    return this.pending;
  }

  invalidate(): void {
    this.cached = undefined;
  }

  private async fetchToken(): Promise<string> {
    const form = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: this.assertion() });
    const response = await cloudFetch(this.opts.account.token_uri ?? "https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body: form.toString() }, this.opts.timeoutMs ?? 10_000);
    if (response.status < 200 || response.status >= 300) throw tokenFailure("Google OAuth", response.status);
    const parsed = parse(response.text) as { access_token?: unknown; expires_in?: unknown } | undefined;
    if (typeof parsed?.access_token !== "string" || parsed.access_token === "") throw new Error("Google OAuth: the token response carried no access_token");
    const lifetime = Number(parsed.expires_in);
    this.cached = { value: parsed.access_token, until: (this.opts.now ?? Date.now)() + Math.max(30, (Number.isFinite(lifetime) ? lifetime : 3600) - 60) * 1000 };
    return parsed.access_token;
  }
}

/** A token refusal: 400 and 401 mean wrong credentials, which a retry inside the batch's attempts will not fix. */
function tokenFailure(service: string, status: number): Error {
  const error = new Error(`${service}: the token request answered ${status}${status === 400 || status === 401 ? "; check the credentials" : ""}`) as Error & { retryable: boolean };
  error.retryable = !(status === 400 || status === 401 || status === 403);
  return error;
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
