import { createHash, createPublicKey, constants, randomBytes, verify as verifySignature, type KeyObject, type JsonWebKeyInput } from "node:crypto";
import { FIPS_ID_TOKEN_ALGORITHMS, fipsMode } from "../internal/fips.js";
import { systemClock, type Clock } from "../internal/clock.js";
import { isRole } from "./roles.js";
import type { DashboardOidcOptions, DashboardRole, DashboardRoleMap, DashboardTenantMap } from "./types.js";

/**
 * OpenID Connect for the dashboard, with `node:crypto` and the global `fetch` and nothing else.
 *
 * No client library, on purpose: this is the code that decides who may change what the
 * honeypot does, and the part of OIDC a relying party has to get right is small enough to
 * read in one sitting — discovery, the code flow with PKCE, and verifying one signed token.
 * A dependency for that would be more code to trust than the code it replaces.
 *
 * What is verified, and why each check is here:
 *
 * - **The algorithm comes from a fixed list of asymmetric ones.** `alg: none` is an unsigned
 *   token, and an HMAC algorithm against a provider's *public* key turns that public key into
 *   the shared secret, so anybody holding it can sign. Neither is ever accepted, and the key's
 *   type must match the algorithm, so an RSA key is never used to check an EC signature.
 * - **The key comes from the provider's own JWKS**, found by discovery from the configured
 *   issuer, never from the token (`jku`, `x5u` and embedded `jwk` headers are ignored).
 * - **`iss` is compared exactly** against the issuer the provider publishes in its discovery
 *   document. The configured issuer only has to match that one modulo a trailing slash, since
 *   authentik publishes `https://host/application/o/<slug>/` with the slash and people copy it
 *   with or without; the token's `iss` is then held to the provider's own spelling.
 * - **`aud` must contain the client id**, `azp` must be it when present, and must be present
 *   when there are several audiences — a token minted for another client of the same provider
 *   is not a token for this dashboard.
 * - **`exp`, `iat`, `nbf`** with a small skew, and **`nonce`** against the one this sign-in
 *   started with, so a token captured elsewhere cannot be replayed into a new session.
 */

/** Asymmetric signature algorithms accepted for ID tokens. Never `none`, never `HS*`. */
export const ID_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"] as const;
type Algorithm = (typeof ID_TOKEN_ALGORITHMS)[number];

/** Longest ID token considered. A real one is a few kilobytes; a megabyte is an attack on the parser. */
export const MAX_ID_TOKEN_CHARS = 16 * 1024;
/** Most bytes read from any provider endpoint. Discovery and JWKS documents are a few kilobytes. */
const MAX_DOCUMENT_BYTES = 512 * 1024;
/** Deadline on every call to the provider: a provider that never answers costs a sign-in, not a hung handler. */
const FETCH_TIMEOUT_MS = 10_000;
/** Most often the JWKS is fetched again because a token named a key it did not hold. */
export const JWKS_REFETCH_INTERVAL_MS = 60_000;
/** Most keys kept from one JWKS document. */
const MAX_KEYS = 64;

/** The options with every default applied. */
export interface ResolvedOidc {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scopes: string[];
  tokenEndpointAuth: "client_secret_basic" | "client_secret_post" | "none";
  roleClaim: string;
  roles: DashboardRoleMap;
  defaultRole: DashboardRole | "none";
  /** Groups per tenant; undefined when nobody is tenant-bound. */
  tenants: DashboardTenantMap | undefined;
  allowedDomains: string[];
  requiredClaims: Record<string, string>;
  postLogoutRedirectUri: string;
  sessionIdleMs: number;
  sessionMaxMs: number;
  maxSessions: number;
  clockSkewMs: number;
  discoveryTtlMs: number;
  /** Whether the cookie can be `Secure` (the redirect URI is https). */
  secure: boolean;
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** The scopes sent when none are configured; authentik's `profile` scope carries its `groups` claim. */
export const DEFAULT_OIDC_SCOPES: readonly string[] = ["openid", "profile", "email"];
const AUTHENTIK_SCOPES: readonly string[] = ["openid", "profile", "email"];

/**
 * Validates and fills in the options. Returns the problem as a sentence rather than throwing,
 * so the dashboard can raise it as its own configuration error.
 */
export function resolveOidc(options: DashboardOidcOptions): ResolvedOidc | string {
  const issuerUrl = parseUrl(options.issuer);
  if (issuerUrl === undefined) return "`auth.oidc.issuer` must be an absolute URL, such as https://auth.example.com/application/o/hackerpot/.";
  if (issuerUrl.protocol !== "https:" && !(issuerUrl.protocol === "http:" && LOOPBACK.has(issuerUrl.hostname))) {
    return "`auth.oidc.issuer` must use https: the provider's keys and discovery are fetched from it, and over plain http anybody on the path could substitute their own.";
  }
  if (issuerUrl.search !== "" || issuerUrl.hash !== "") return "`auth.oidc.issuer` must not carry a query or fragment.";
  if (typeof options.clientId !== "string" || options.clientId === "") return "`auth.oidc.clientId` is required.";
  const redirect = parseUrl(options.redirectUri);
  if (redirect === undefined) return "`auth.oidc.redirectUri` must be an absolute URL ending in /auth/callback.";
  const secure = redirect.protocol === "https:";
  if (!secure && !(redirect.protocol === "http:" && LOOPBACK.has(redirect.hostname))) {
    return "`auth.oidc.redirectUri` must use https, or http on a loopback host: a session cookie sent over plain http to any other host can be read off the wire.";
  }
  if (!redirect.pathname.endsWith("/auth/callback")) return "`auth.oidc.redirectUri` must be this dashboard's <base>/auth/callback, as a browser reaches it; that is the one path that finishes a sign-in.";
  const secret = options.clientSecret ?? "";
  const tokenEndpointAuth = options.tokenEndpointAuth ?? (secret === "" ? "none" : "client_secret_basic");
  if (tokenEndpointAuth !== "none" && secret === "") return `\`auth.oidc.tokenEndpointAuth\` is ${tokenEndpointAuth}, which needs \`clientSecret\`.`;
  const provider = options.provider ?? "generic";
  if (provider !== "generic" && provider !== "authentik") return '`auth.oidc.provider` must be "generic" or "authentik".';
  // The authentik preset pins what authentik needs (its `profile` scope mapping carries the
  // `groups` claim) independently of the generic defaults, which may change on their own.
  const presetScopes = provider === "authentik" ? AUTHENTIK_SCOPES : DEFAULT_OIDC_SCOPES;
  const presetRoleClaim = "groups";
  const scopes = [...new Set(["openid", ...(options.scopes ?? presetScopes)])];
  const defaultRole = options.defaultRole ?? "none";
  if (defaultRole !== "none" && !isRole(defaultRole)) return '`auth.oidc.defaultRole` must be "viewer", "analyst", "admin" or "none".';
  const sessionIdleMs = options.sessionIdleMs ?? 30 * 60_000;
  const sessionMaxMs = options.sessionMaxMs ?? 12 * 60 * 60_000;
  const maxSessions = options.maxSessions ?? 1000;
  if (!(sessionIdleMs > 0) || !(sessionMaxMs > 0)) return "`auth.oidc.sessionIdleMs` and `sessionMaxMs` must be greater than 0.";
  if (!Number.isInteger(maxSessions) || maxSessions < 1) return "`auth.oidc.maxSessions` must be a whole number of at least 1.";
  if (options.postLogoutRedirectUri !== undefined && parseUrl(options.postLogoutRedirectUri) === undefined) return "`auth.oidc.postLogoutRedirectUri` must be an absolute URL.";
  return {
    issuer: options.issuer,
    clientId: options.clientId,
    clientSecret: secret,
    redirectUri: redirect.href,
    scopes,
    tokenEndpointAuth,
    roleClaim: options.roleClaim ?? presetRoleClaim,
    roles: options.roles ?? {},
    defaultRole,
    tenants: options.tenants,
    allowedDomains: (options.allowedDomains ?? []).map((domain) => domain.trim().toLowerCase().replace(/^@/, "")).filter((domain) => domain !== ""),
    requiredClaims: { ...(options.requiredClaims ?? {}) },
    postLogoutRedirectUri: options.postLogoutRedirectUri ?? "",
    sessionIdleMs,
    sessionMaxMs: Math.max(sessionMaxMs, 1),
    maxSessions,
    clockSkewMs: Math.max(0, options.clockSkewMs ?? 60_000),
    discoveryTtlMs: Math.max(1_000, options.discoveryTtlMs ?? 60 * 60_000),
    secure,
  };
}

/** The parts of the discovery document this client uses. */
export interface OidcMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
}

/** A sign-in in progress: what the callback needs to finish it. */
export interface PendingLogin {
  nonce: string;
  verifier: string;
}

export class OidcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OidcError";
  }
}

/** Compares two issuer spellings modulo one trailing slash. Nothing else is normalised. */
export function sameIssuer(a: string, b: string): boolean {
  const strip = (value: string): string => (value.endsWith("/") ? value.slice(0, -1) : value);
  return strip(a) === strip(b);
}

export function base64Url(bytes: Buffer): string {
  return bytes.toString("base64url");
}

/**
 * The relying-party half of OpenID Connect for one provider.
 *
 * Holds the discovery document and the provider's keys, each cached with a bounded lifetime,
 * and nothing about any person: a sign-in's state lives with the caller until the callback.
 */
export class OidcClient {
  private metadata: { value: OidcMetadata; fetchedAt: number } | undefined;
  private keys: { all: Array<{ key: KeyObject; kid: string; alg: string | undefined }>; fetchedAt: number } | undefined;
  private lastKeyRefetch = Number.NEGATIVE_INFINITY;
  private inflightMetadata: Promise<OidcMetadata> | undefined;

  constructor(
    readonly options: ResolvedOidc,
    private readonly clock: Clock = systemClock,
  ) {}

  /** The discovery document, fetched again once it is older than `discoveryTtlMs`. */
  async discover(): Promise<OidcMetadata> {
    const now = this.clock.now();
    if (this.metadata !== undefined && now - this.metadata.fetchedAt < this.options.discoveryTtlMs) return this.metadata.value;
    // One fetch for a burst of sign-ins, not one each.
    this.inflightMetadata ??= this.fetchMetadata().finally(() => {
      this.inflightMetadata = undefined;
    });
    return this.inflightMetadata;
  }

  private async fetchMetadata(): Promise<OidcMetadata> {
    const base = this.options.issuer.endsWith("/") ? this.options.issuer.slice(0, -1) : this.options.issuer;
    const document = await fetchJson(`${base}/.well-known/openid-configuration`);
    const issuer = stringField(document, "issuer");
    if (issuer === undefined || !sameIssuer(issuer, this.options.issuer)) {
      throw new OidcError(`the provider's discovery document names issuer ${JSON.stringify(String(issuer).slice(0, 200))}, not the configured ${this.options.issuer}`);
    }
    const metadata: OidcMetadata = {
      issuer,
      authorization_endpoint: requireUrl(document, "authorization_endpoint"),
      token_endpoint: requireUrl(document, "token_endpoint"),
      jwks_uri: requireUrl(document, "jwks_uri"),
    };
    const endSession = stringField(document, "end_session_endpoint");
    if (endSession !== undefined && parseUrl(endSession) !== undefined) metadata.end_session_endpoint = endSession;
    this.metadata = { value: metadata, fetchedAt: this.clock.now() };
    return metadata;
  }

  /** Starts a sign-in: the URL to send the browser to, and what the callback must check. */
  async begin(): Promise<{ url: string; state: string; pending: PendingLogin }> {
    const metadata = await this.discover();
    const state = base64Url(randomBytes(24));
    const nonce = base64Url(randomBytes(24));
    const verifier = base64Url(randomBytes(32));
    const challenge = base64Url(createHash("sha256").update(verifier).digest());
    const url = new URL(metadata.authorization_endpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.options.clientId);
    url.searchParams.set("redirect_uri", this.options.redirectUri);
    url.searchParams.set("scope", this.options.scopes.join(" "));
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    return { url: url.href, state, pending: { nonce, verifier } };
  }

  /** Exchanges the code and returns the verified ID token and its claims. */
  async finish(code: string, pending: PendingLogin): Promise<{ idToken: string; claims: Record<string, unknown> }> {
    const metadata = await this.discover();
    const form = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: this.options.redirectUri, code_verifier: pending.verifier });
    const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    if (this.options.tokenEndpointAuth === "client_secret_basic") {
      // RFC 6749 section 2.3.1: each half is form-encoded before the two are joined.
      const user = encodeURIComponent(this.options.clientId).replace(/%20/g, "+");
      const pass = encodeURIComponent(this.options.clientSecret).replace(/%20/g, "+");
      headers["authorization"] = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
    } else {
      form.set("client_id", this.options.clientId);
      if (this.options.tokenEndpointAuth === "client_secret_post") form.set("client_secret", this.options.clientSecret);
    }
    const answer = await fetchJson(metadata.token_endpoint, { method: "POST", headers, body: form.toString() });
    const idToken = stringField(answer, "id_token");
    if (idToken === undefined) throw new OidcError("the provider's token response carried no id_token; is the openid scope allowed for this client?");
    const claims = await this.verifyIdToken(idToken, pending.nonce, metadata);
    return { idToken, claims };
  }

  /** Verifies an ID token's signature and claims; throws {@link OidcError} with the reason. */
  async verifyIdToken(token: string, nonce: string, metadata?: OidcMetadata): Promise<Record<string, unknown>> {
    const meta = metadata ?? (await this.discover());
    if (token.length > MAX_ID_TOKEN_CHARS) throw new OidcError("the ID token is too long");
    const parts = token.split(".");
    if (parts.length !== 3) throw new OidcError("the ID token is not a signed JWT");
    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
    const header = decodeJson(headerPart, "header");
    const claims = decodeJson(payloadPart, "payload");
    const alg = header["alg"];
    if (typeof alg !== "string" || !(ID_TOKEN_ALGORITHMS as readonly string[]).includes(alg)) {
      throw new OidcError(`the ID token is signed with ${JSON.stringify(String(alg).slice(0, 20))}, which is not an accepted asymmetric algorithm`);
    }
    // EdDSA is outside what a validated FIPS provider performs today (internal/fips.ts).
    if (fipsMode() && !(FIPS_ID_TOKEN_ALGORITHMS as readonly string[]).includes(alg)) {
      throw new OidcError(`the ID token is signed with ${alg}, which FIPS mode does not accept; configure the identity provider to sign with RS256, PS256 or ES256`);
    }
    if (header["crit"] !== undefined) throw new OidcError("the ID token names critical header parameters this client does not implement");
    const kid = typeof header["kid"] === "string" ? header["kid"] : undefined;
    const key = await this.keyFor(meta, kid, alg as Algorithm);
    const signature = Buffer.from(signaturePart, "base64url");
    if (!checkSignature(alg as Algorithm, key, Buffer.from(`${headerPart}.${payloadPart}`), signature)) throw new OidcError("the ID token's signature does not verify");

    if (claims["iss"] !== meta.issuer) throw new OidcError("the ID token was issued by somebody else");
    const aud = claims["aud"];
    const audiences = Array.isArray(aud) ? aud : [aud];
    if (!audiences.includes(this.options.clientId)) throw new OidcError("the ID token was issued to another client");
    const azp = claims["azp"];
    if (azp !== undefined && azp !== this.options.clientId) throw new OidcError("the ID token's authorized party is another client");
    if (audiences.length > 1 && azp === undefined) throw new OidcError("the ID token has several audiences and no authorized party");
    const now = this.clock.now() / 1000;
    const skew = this.options.clockSkewMs / 1000;
    const exp = claims["exp"];
    const iat = claims["iat"];
    const nbf = claims["nbf"];
    if (typeof exp !== "number" || exp + skew <= now) throw new OidcError("the ID token has expired");
    if (typeof iat !== "number" || iat - skew > now) throw new OidcError("the ID token was issued in the future");
    if (nbf !== undefined && (typeof nbf !== "number" || nbf - skew > now)) throw new OidcError("the ID token is not valid yet");
    if (typeof claims["sub"] !== "string" || claims["sub"] === "") throw new OidcError("the ID token names no subject");
    if (typeof claims["nonce"] !== "string" || !constantTimeEqual(claims["nonce"], nonce)) throw new OidcError("the ID token's nonce is not the one this sign-in sent");
    return claims;
  }

  /**
   * The key a token names. An unknown `kid` fetches the JWKS again, at most once a minute,
   * because the provider rotated its keys; a token naming keys that never exist cannot make
   * this fetch on every request.
   */
  private async keyFor(metadata: OidcMetadata, kid: string | undefined, alg: Algorithm): Promise<KeyObject> {
    const now = this.clock.now();
    if (this.keys === undefined || now - this.keys.fetchedAt >= this.options.discoveryTtlMs) await this.loadKeys(metadata);
    let found = this.pickKey(kid, alg);
    if (found === undefined && now - this.lastKeyRefetch >= JWKS_REFETCH_INTERVAL_MS) {
      this.lastKeyRefetch = now;
      await this.loadKeys(metadata);
      found = this.pickKey(kid, alg);
    }
    if (found === undefined) throw new OidcError(kid === undefined ? "no key in the provider's JWKS fits the ID token" : `the provider's JWKS has no usable key ${JSON.stringify(kid.slice(0, 80))}`);
    return found;
  }

  private pickKey(kid: string | undefined, alg: Algorithm): KeyObject | undefined {
    const candidates = (this.keys?.all ?? []).filter((entry) => (kid === undefined || entry.kid === kid) && (entry.alg === undefined || entry.alg === alg) && keyFits(entry.key, alg));
    // Without a kid, only an unambiguous key: guessing among several is how a wrong key gets used.
    if (kid === undefined && candidates.length !== 1) return undefined;
    return candidates[0]?.key;
  }

  private async loadKeys(metadata: OidcMetadata): Promise<void> {
    const document = await fetchJson(metadata.jwks_uri);
    const list = Array.isArray(document["keys"]) ? (document["keys"] as unknown[]).slice(0, MAX_KEYS) : [];
    const all: Array<{ key: KeyObject; kid: string; alg: string | undefined }> = [];
    for (const entry of list) {
      if (typeof entry !== "object" || entry === null) continue;
      const jwk = entry as Record<string, unknown>;
      if (jwk["use"] !== undefined && jwk["use"] !== "sig") continue;
      if (jwk["kty"] === "oct") continue;
      // Only the public members: a JWKS that leaked a private key is still read as public.
      const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, k: _k, ...publicPart } = jwk;
      try {
        const key = createPublicKey({ key: publicPart, format: "jwk" } as JsonWebKeyInput);
        all.push({ key, kid: typeof jwk["kid"] === "string" ? jwk["kid"] : "", alg: typeof jwk["alg"] === "string" ? jwk["alg"] : undefined });
      } catch {
        /* a key this runtime cannot read is skipped, not fatal */
      }
    }
    this.keys = { all, fetchedAt: this.clock.now() };
  }

  /** Where to send the browser to end the provider's session too, when the provider offers it. */
  async endSessionUrl(idToken: string | undefined, fallback: string): Promise<string | undefined> {
    let metadata: OidcMetadata;
    try {
      metadata = await this.discover();
    } catch {
      return undefined;
    }
    if (metadata.end_session_endpoint === undefined) return undefined;
    const url = new URL(metadata.end_session_endpoint);
    if (idToken !== undefined) url.searchParams.set("id_token_hint", idToken);
    url.searchParams.set("client_id", this.options.clientId);
    url.searchParams.set("post_logout_redirect_uri", this.options.postLogoutRedirectUri === "" ? fallback : this.options.postLogoutRedirectUri);
    return url.href;
  }
}

function keyFits(key: KeyObject, alg: Algorithm): boolean {
  const type = key.asymmetricKeyType;
  if (alg.startsWith("RS") || alg.startsWith("PS")) return type === "rsa" || (alg.startsWith("PS") && type === "rsa-pss");
  if (alg === "EdDSA") return type === "ed25519" || type === "ed448";
  if (type !== "ec") return false;
  const curve = key.asymmetricKeyDetails?.namedCurve;
  return (alg === "ES256" && curve === "prime256v1") || (alg === "ES384" && curve === "secp384r1") || (alg === "ES512" && curve === "secp521r1");
}

function checkSignature(alg: Algorithm, key: KeyObject, data: Buffer, signature: Buffer): boolean {
  try {
    if (alg === "EdDSA") return verifySignature(null, data, key, signature);
    const hash = `sha${alg.slice(2)}`;
    if (alg.startsWith("RS")) return verifySignature(hash, data, key, signature);
    if (alg.startsWith("PS")) return verifySignature(hash, data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, signature);
    // JWS carries ECDSA signatures as r||s, not DER.
    return verifySignature(hash, data, { key, dsaEncoding: "ieee-p1363" }, signature);
  } catch {
    return false;
  }
}

function decodeJson(part: string, what: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (typeof value === "object" && value !== null && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    /* fall through */
  }
  throw new OidcError(`the ID token's ${what} is not a JSON object`);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const left = createHash("sha256").update(a).digest();
  const right = createHash("sha256").update(b).digest();
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

function parseUrl(value: unknown): URL | undefined {
  if (typeof value !== "string") return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url : undefined;
  } catch {
    return undefined;
  }
}

function stringField(document: Record<string, unknown>, key: string): string | undefined {
  const value = document[key];
  return typeof value === "string" && value !== "" ? value : undefined;
}

function requireUrl(document: Record<string, unknown>, key: string): string {
  const value = stringField(document, key);
  if (value === undefined || parseUrl(value) === undefined) throw new OidcError(`the provider's discovery document has no usable ${key}`);
  return value;
}

/** A provider call with a deadline and a size cap, answering a JSON object or throwing. */
async function fetchJson(url: string, init: RequestInit = {}): Promise<Record<string, unknown>> {
  let response: Response;
  try {
    response = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  } catch (error) {
    throw new OidcError(`could not reach the provider at ${new URL(url).origin}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const text = await readCapped(response);
  if (!response.ok) throw new OidcError(`the provider answered ${response.status} at ${new URL(url).pathname}`);
  try {
    const value: unknown = JSON.parse(text);
    if (typeof value === "object" && value !== null && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    /* fall through */
  }
  throw new OidcError(`the provider's answer at ${new URL(url).pathname} is not a JSON object`);
}

async function readCapped(response: Response): Promise<string> {
  if (response.body === null) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_DOCUMENT_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new OidcError("the provider's answer is larger than any discovery, key or token document should be");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
