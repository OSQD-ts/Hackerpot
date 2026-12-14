import { constants, createPublicKey, verify as verifySignature, type JsonWebKeyInput, type KeyObject } from "node:crypto";
import { systemClock, type Clock } from "../internal/clock.js";
import { FIPS_ID_TOKEN_ALGORITHMS, fipsMode } from "../internal/fips.js";
import { tenantListProblem } from "../tenancy.js";
import { MANAGEMENT_SCOPES, type AuthenticatedKey, type ManagementScope } from "./keys.js";

/**
 * Bearer tokens from the organisation's identity provider, for the management API.
 *
 * A management key is a long-lived shared secret: it is rotated by hand, and a copy that
 * leaks keeps working until somebody notices. A JWT access token from the identity provider
 * lives minutes, names the person or workload it was issued to, and stops being issued the
 * moment that identity is disabled. This verifies one with `node:crypto` and the global
 * `fetch`, like the dashboard's OpenID Connect (`src/dashboard/oidc.ts`), and nothing else.
 *
 * What is checked, and why:
 *
 * - **The algorithm is asymmetric and on the configured list.** `alg: none` is an unsigned
 *   token. An HMAC algorithm checked against a provider's *public* key turns that key into
 *   the shared secret, and anybody can fetch it. Neither is ever accepted, whatever the list
 *   says, and the key's type must fit the algorithm (an RSA key never checks an EC signature).
 *   In FIPS mode EdDSA is refused (see `internal/fips.ts`).
 * - **The key comes from the configured JWKS URL**, never from the token: `jku`, `x5u`, `jwk`
 *   and `x5c` headers are ignored, and `crit` is refused.
 * - **`iss` equals the configured issuer exactly, and `aud` contains a configured audience.**
 *   A token minted for another API by the same provider is not a token for this one.
 * - **`exp` is required, `nbf` and `iat` are honoured**, each with the configured skew, and
 *   a token whose lifetime is longer than `maxLifetimeSeconds` is refused, so a provider
 *   misconfigured to issue day-long tokens does not quietly make them as durable as a key.
 * - **What it may do comes from mapped claim values only.** A scope claim value (or a group)
 *   is looked up in `scopes`; values not in the table grant nothing, so a provider adding a
 *   scope never widens access here. A token that maps to no scope is refused. With tenant
 *   claims configured, a token must map to at least one tenant (`*` meaning every tenant),
 *   so a person missing from every tenant group is refused rather than reading them all.
 *
 * The JWKS is fetched with a deadline and a size cap, kept for `jwksRefreshSeconds`, and
 * fetched again early when a token names a key it does not hold (a rotation), at most once a
 * minute: tokens naming keys that never exist cannot turn into a fetch per request. A refresh
 * that fails keeps the keys already held.
 *
 * @experimental
 */

/**
 * Asymmetric JWS algorithms a configuration may list. Never `none`, never `HS*`.
 *
 * @experimental
 */
export const MANAGEMENT_JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"] as const;
/** @experimental */
export type ManagementJwtAlgorithm = (typeof MANAGEMENT_JWT_ALGORITHMS)[number];

/**
 * The algorithms accepted when none are configured. EdDSA is dropped from these in FIPS mode.
 *
 * @experimental
 */
export const DEFAULT_MANAGEMENT_JWT_ALGORITHMS: readonly ManagementJwtAlgorithm[] = ["RS256", "ES256", "EdDSA"];

/** Longest token considered. An access token is a few kilobytes. */
export const MAX_MANAGEMENT_JWT_CHARS = 16 * 1024;
/** Most bytes read from the JWKS URL. */
const MAX_JWKS_BYTES = 512 * 1024;
/** Most keys kept from one JWKS document. */
const MAX_JWKS_KEYS = 64;
/** Most often the JWKS is fetched early because a token named a key it did not hold. */
export const MANAGEMENT_JWKS_REFETCH_MS = 60_000;
/** How long a failed first JWKS fetch is not retried; requests meanwhile are refused as unavailable. */
export const MANAGEMENT_JWKS_RETRY_MS = 10_000;
/** Longest subject kept as an actor name. */
const MAX_SUBJECT_CHARS = 128;
/** Most claim values read from one claim. */
const MAX_CLAIM_VALUES = 256;

/**
 * `[management.jwt]`.
 *
 * @experimental
 */
export interface ManagementJwtOptions {
  /** The `iss` every token must carry, exactly. */
  issuer: string;
  /** Accepted `aud` values; a token must name at least one. */
  audience: string[];
  /** Where the provider's signing keys are published. https, or http on loopback. */
  jwksUrl: string;
  /** Accepted algorithms. Default `DEFAULT_MANAGEMENT_JWT_ALGORITHMS`. */
  algorithms?: ManagementJwtAlgorithm[];
  /** Allowed clock difference, seconds. Default 60. */
  clockSkewSeconds?: number;
  /** Longest lifetime (`exp` - `iat`, or `exp` - now without `iat`) accepted, seconds. Default 86400. */
  maxLifetimeSeconds?: number;
  /** The claim naming who the token is for. Default `sub`. */
  subjectClaim?: string;
  /** Claims whose values are mapped to scopes. Dotted paths reach nested claims. Default `scope`, `scp`. */
  scopeClaims?: string[];
  /** Claim value → scopes it grants. */
  scopes: Record<string, ManagementScope[]>;
  /** Claims whose values are mapped to tenants. Empty: tokens are not bound to tenants. */
  tenantClaims?: string[];
  /** Claim value → tenants it binds to. `*` means every tenant (unbound). */
  tenants?: Record<string, string[]>;
  /** How long the JWKS is kept before it is fetched again, seconds. Default 3600. */
  jwksRefreshSeconds?: number;
  /** Deadline on one JWKS fetch, ms. Default 5000. */
  jwksTimeoutMs?: number;
  /** Requests per minute per subject. Unset: the management default. 0: unlimited. */
  rateLimit?: number;
}

/**
 * A verified token, as the management API admits it.
 *
 * @experimental
 */
export interface VerifiedManagementToken extends AuthenticatedKey {
  /** The token's subject, as the provider wrote it (bounded). `name` is `jwt:<subject>`. */
  subject: string;
  /** Epoch ms when the token expires. */
  expiresAt: number;
  rateLimit?: number | undefined;
}

/**
 * Why a token was refused. `unavailable`: the provider's keys could not be fetched.
 *
 * @experimental
 */
export type ManagementJwtCheck = { ok: true; token: VerifiedManagementToken } | { ok: false; reason: "invalid" | "expired" | "forbidden" | "unavailable"; detail: string };

class JwtRefusal extends Error {
  constructor(
    readonly reason: "invalid" | "expired" | "forbidden" | "unavailable",
    message: string,
  ) {
    super(message);
  }
}

/**
 * The actor name a token's subject is recorded under, so it never collides with a key's name.
 *
 * @experimental
 */
export function jwtActorName(subject: string): string {
  return `jwt:${subject}`;
}

/**
 * True when a presented credential has the shape of a JWS compact token: three base64url
 * parts whose first decodes to a JSON object with an `alg`. Only those are verified as tokens;
 * anything else is checked as a management key.
 *
 * @experimental
 */
export function looksLikeJwt(presented: string): boolean {
  if (presented.length > MAX_MANAGEMENT_JWT_CHARS || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(presented)) return false;
  try {
    const header: unknown = JSON.parse(Buffer.from(presented.slice(0, presented.indexOf(".")), "base64url").toString("utf8"));
    return typeof header === "object" && header !== null && !Array.isArray(header) && typeof (header as Record<string, unknown>)["alg"] === "string";
  } catch {
    return false;
  }
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * The problem with a `[management.jwt]` configuration, as a sentence, or undefined. Shared by
 * the config reader and the verifier, so code building the server directly gets the same
 * refusals as the file.
 *
 * @experimental
 */
export function managementJwtProblem(options: ManagementJwtOptions): string | undefined {
  if (typeof options.issuer !== "string" || options.issuer === "") return "issuer is required";
  if (!Array.isArray(options.audience) || options.audience.length === 0 || options.audience.some((a) => typeof a !== "string" || a === "")) return "audience is required: the token's aud must name this API";
  let url: URL;
  try {
    url = new URL(options.jwksUrl);
  } catch {
    return "jwks_url must be an absolute URL";
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.has(url.hostname))) return "jwks_url must use https: over plain http anybody on the path could substitute their own signing keys";
  for (const alg of options.algorithms ?? []) {
    if (!(MANAGEMENT_JWT_ALGORITHMS as readonly string[]).includes(alg)) return `algorithms: ${JSON.stringify(alg)} is not accepted; use asymmetric algorithms only (${MANAGEMENT_JWT_ALGORITHMS.join(", ")}). none and HS* are never accepted`;
  }
  if (options.algorithms !== undefined && options.algorithms.length === 0) return "algorithms is empty, so no token could ever verify; leave it out for the default";
  if (fipsMode() && options.algorithms?.includes("EdDSA")) return "algorithms lists EdDSA, which FIPS mode does not accept; remove it";
  const skew = options.clockSkewSeconds ?? 60;
  if (!Number.isInteger(skew) || skew < 0 || skew > 600) return "clock_skew_seconds must be from 0 to 600";
  const lifetime = options.maxLifetimeSeconds ?? 86_400;
  if (!Number.isInteger(lifetime) || lifetime < 60 || lifetime > 604_800) return "max_lifetime_seconds must be from 60 to 604800";
  const refresh = options.jwksRefreshSeconds ?? 3600;
  if (!Number.isInteger(refresh) || refresh < 60 || refresh > 86_400) return "jwks_refresh_seconds must be from 60 to 86400";
  const timeout = options.jwksTimeoutMs ?? 5000;
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 30_000) return "jwks_timeout_ms must be from 100 to 30000";
  const scopes = Object.entries(options.scopes ?? {});
  if (scopes.length === 0) return "scopes is empty, so no token could be granted anything; map at least one claim value to scopes";
  for (const [value, granted] of scopes) {
    if (!Array.isArray(granted) || granted.length === 0) return `scopes.${JSON.stringify(value)} grants nothing; give at least one scope`;
    const unknown = granted.filter((scope) => !(MANAGEMENT_SCOPES as readonly string[]).includes(scope));
    if (unknown.length > 0) return `scopes.${JSON.stringify(value)}: ${unknown.join(", ")} is not a scope; use ${MANAGEMENT_SCOPES.join(", ")}`;
  }
  const tenantClaims = options.tenantClaims ?? [];
  const tenants = Object.entries(options.tenants ?? {});
  if (tenantClaims.length > 0 && tenants.length === 0) return "tenant_claims is set but tenants maps no claim value, so every token would be refused";
  if (tenantClaims.length === 0 && tenants.length > 0) return "tenants maps claim values but tenant_claims names no claim to read them from";
  for (const [value, bound] of tenants) {
    if (!Array.isArray(bound) || bound.length === 0) return `tenants.${JSON.stringify(value)} binds to nothing; give tenants, or "*" for every tenant`;
    const named = bound.filter((tenant) => tenant !== "*");
    const problem = named.length > 0 ? tenantListProblem(named) : undefined;
    if (problem !== undefined) return `tenants.${JSON.stringify(value)} ${problem}`;
  }
  if (options.rateLimit !== undefined && (!Number.isInteger(options.rateLimit) || options.rateLimit < 0 || options.rateLimit > MAX_RATE_LIMIT_PER_MINUTE)) return `rate_limit must be from 0 to ${MAX_RATE_LIMIT_PER_MINUTE}`;
  return undefined;
}

/** Highest per-minute rate a limit may be set to. Shared with `rate-limit.ts`. */
export const MAX_RATE_LIMIT_PER_MINUTE = 1_000_000;

interface HeldJwk {
  key: KeyObject;
  kid: string;
  alg: string | undefined;
}

/**
 * Verifies management API bearer tokens for one issuer.
 *
 * @experimental
 */
export class ManagementJwtVerifier {
  private readonly options: ManagementJwtOptions;
  private readonly algorithms: ReadonlySet<string>;
  private readonly clock: Clock;
  private keys: { all: HeldJwk[]; fetchedAt: number } | undefined;
  private lastRefetch = Number.NEGATIVE_INFINITY;
  private lastFailure = Number.NEGATIVE_INFINITY;
  private inflight: Promise<void> | undefined;
  private failures = 0;

  constructor(options: ManagementJwtOptions, clock: Clock = systemClock) {
    const problem = managementJwtProblem(options);
    if (problem !== undefined) throw new Error(`management jwt: ${problem}`);
    this.options = options;
    const configured = options.algorithms ?? DEFAULT_MANAGEMENT_JWT_ALGORITHMS;
    this.algorithms = new Set(fipsMode() ? configured.filter((alg) => (FIPS_ID_TOKEN_ALGORITHMS as readonly string[]).includes(alg)) : configured);
    this.clock = clock;
  }

  /** The configured per-subject rate, for the limiter. */
  get rateLimit(): number | undefined {
    return this.options.rateLimit;
  }

  /** JWKS fetches that failed, for the log and tests. */
  get jwksFailures(): number {
    return this.failures;
  }

  /** Verifies a token. Never throws: every failure is a `{ ok: false }` with the reason. */
  async verify(token: string): Promise<ManagementJwtCheck> {
    try {
      return { ok: true, token: await this.verifyOrThrow(token) };
    } catch (error) {
      if (error instanceof JwtRefusal) return { ok: false, reason: error.reason, detail: error.message };
      return { ok: false, reason: "invalid", detail: error instanceof Error ? error.message : String(error) };
    }
  }

  private async verifyOrThrow(token: string): Promise<VerifiedManagementToken> {
    const invalid = (message: string): JwtRefusal => new JwtRefusal("invalid", message);
    if (token.length > MAX_MANAGEMENT_JWT_CHARS) throw invalid("the token is too long");
    const parts = token.split(".");
    if (parts.length !== 3) throw invalid("the token is not a signed JWT");
    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
    const header = decodeJson(headerPart, "header");
    const claims = decodeJson(payloadPart, "payload");
    const alg = header["alg"];
    if (typeof alg !== "string" || !(MANAGEMENT_JWT_ALGORITHMS as readonly string[]).includes(alg)) throw invalid(`the token is signed with ${JSON.stringify(String(alg).slice(0, 20))}, which is never accepted: only asymmetric algorithms are`);
    if (fipsMode() && !(FIPS_ID_TOKEN_ALGORITHMS as readonly string[]).includes(alg)) throw invalid(`the token is signed with ${alg}, which FIPS mode does not accept`);
    if (!this.algorithms.has(alg)) throw invalid(`the token is signed with ${alg}, which is not in [management.jwt] algorithms`);
    if (header["crit"] !== undefined) throw invalid("the token names critical header parameters this verifier does not implement");
    if (signaturePart === "") throw invalid("the token carries no signature");
    const kid = typeof header["kid"] === "string" ? header["kid"] : undefined;
    const key = await this.keyFor(kid, alg as ManagementJwtAlgorithm);
    if (!checkSignature(alg as ManagementJwtAlgorithm, key, Buffer.from(`${headerPart}.${payloadPart}`), Buffer.from(signaturePart, "base64url"))) throw invalid("the token's signature does not verify");

    if (claims["iss"] !== this.options.issuer) throw invalid("the token was issued by somebody else");
    const aud = claims["aud"];
    const audiences = (Array.isArray(aud) ? aud : [aud]).slice(0, MAX_CLAIM_VALUES);
    if (!audiences.some((value) => typeof value === "string" && this.options.audience.includes(value))) throw invalid("the token was issued for another audience");
    const now = this.clock.now() / 1000;
    const skew = this.options.clockSkewSeconds ?? 60;
    const exp = claims["exp"];
    const iat = claims["iat"];
    const nbf = claims["nbf"];
    if (typeof exp !== "number" || !Number.isFinite(exp)) throw invalid("the token has no expiry");
    if (exp + skew <= now) throw new JwtRefusal("expired", "the token has expired");
    if (nbf !== undefined && (typeof nbf !== "number" || nbf - skew > now)) throw invalid("the token is not valid yet");
    if (iat !== undefined && (typeof iat !== "number" || iat - skew > now)) throw invalid("the token was issued in the future");
    const lifetime = exp - (typeof iat === "number" ? iat : now);
    const maxLifetime = this.options.maxLifetimeSeconds ?? 86_400;
    if (lifetime > maxLifetime) throw invalid(`the token lives ${Math.round(lifetime)} s, longer than max_lifetime_seconds (${maxLifetime})`);

    const subjectValue = claimAt(claims, this.options.subjectClaim ?? "sub");
    if (typeof subjectValue !== "string" || subjectValue === "") throw invalid("the token names no subject");
    // A subject is an actor name in the operator log and a label in a log line: no control characters.
    const subject = subjectValue.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, MAX_SUBJECT_CHARS);

    const scopes = new Set<ManagementScope>();
    for (const value of claimValues(claims, this.options.scopeClaims ?? ["scope", "scp"])) {
      if (!Object.hasOwn(this.options.scopes, value)) continue;
      for (const scope of this.options.scopes[value]!) scopes.add(scope);
    }
    if (scopes.size === 0) throw new JwtRefusal("forbidden", "the token's claims map to no management scope");

    let tenants: Set<string> | undefined;
    const tenantClaims = this.options.tenantClaims ?? [];
    if (tenantClaims.length > 0) {
      const bound = new Set<string>();
      let everyTenant = false;
      for (const value of claimValues(claims, tenantClaims)) {
        if (!Object.hasOwn(this.options.tenants ?? {}, value)) continue;
        for (const tenant of this.options.tenants![value]!) {
          if (tenant === "*") everyTenant = true;
          else bound.add(tenant);
        }
      }
      if (!everyTenant && bound.size === 0) throw new JwtRefusal("forbidden", "the token's claims map to no tenant");
      tenants = everyTenant ? undefined : bound;
    }
    return {
      name: jwtActorName(subject),
      subject,
      scopes,
      ...(tenants !== undefined ? { tenants } : {}),
      expiresAt: exp * 1000,
      rateLimit: this.options.rateLimit,
    };
  }

  private async keyFor(kid: string | undefined, alg: ManagementJwtAlgorithm): Promise<KeyObject> {
    const now = this.clock.now();
    const refreshMs = (this.options.jwksRefreshSeconds ?? 3600) * 1000;
    // With no keys yet and a fetch that just failed, refuse at once rather than make every
    // request in the outage wait out the same deadline.
    if (this.keys === undefined && now - this.lastFailure < MANAGEMENT_JWKS_RETRY_MS) throw new JwtRefusal("unavailable", "the identity provider's signing keys could not be fetched");
    if (this.keys === undefined || now - this.keys.fetchedAt >= refreshMs) {
      // A fetch just made counts as the refetch an unknown kid would otherwise trigger.
      this.lastRefetch = now;
      await this.load(this.keys === undefined);
    }
    if (this.keys === undefined) throw new JwtRefusal("unavailable", "the identity provider's signing keys could not be fetched");
    let found = this.pick(kid, alg);
    if (found === undefined && now - this.lastRefetch >= MANAGEMENT_JWKS_REFETCH_MS) {
      this.lastRefetch = now;
      await this.load(this.keys === undefined);
      found = this.pick(kid, alg);
    }
    if (found === undefined) {
      throw new JwtRefusal("invalid", kid === undefined ? "no key in the provider's JWKS fits the token" : `the provider's JWKS has no usable key ${JSON.stringify(kid.slice(0, 80))}`);
    }
    return found;
  }

  private pick(kid: string | undefined, alg: ManagementJwtAlgorithm): KeyObject | undefined {
    const candidates = (this.keys?.all ?? []).filter((entry) => (kid === undefined || entry.kid === kid) && (entry.alg === undefined || entry.alg === alg) && keyFits(entry.key, alg));
    // Without a kid, only an unambiguous key: guessing among several is how a wrong key gets used.
    if (kid === undefined && candidates.length !== 1) return undefined;
    return candidates[0]?.key;
  }

  /**
   * Fetches the JWKS, one fetch for a burst of requests. A failure keeps the keys already held
   * (the provider being unreachable does not make its keys wrong) and is counted; with no keys
   * held at all, `keyFor` refuses as `unavailable`.
   */
  private load(first: boolean): Promise<void> {
    this.inflight ??= this.fetchKeys()
      .catch(() => {
        this.failures += 1;
        this.lastFailure = this.clock.now();
        // Not retried at once on the next request: the same deadline would be spent again.
        if (!first && this.keys !== undefined) this.keys = { ...this.keys, fetchedAt: this.clock.now() };
      })
      .finally(() => {
        this.inflight = undefined;
      });
    return this.inflight;
  }

  private async fetchKeys(): Promise<void> {
    const response = await fetch(this.options.jwksUrl, { redirect: "error", headers: { accept: "application/json" }, signal: AbortSignal.timeout(this.options.jwksTimeoutMs ?? 5000) });
    const text = await readCapped(response);
    if (!response.ok) throw new Error(`the JWKS URL answered ${response.status}`);
    const document: unknown = JSON.parse(text);
    const list = typeof document === "object" && document !== null && Array.isArray((document as Record<string, unknown>)["keys"]) ? ((document as Record<string, unknown>)["keys"] as unknown[]).slice(0, MAX_JWKS_KEYS) : [];
    const all: HeldJwk[] = [];
    for (const entry of list) {
      if (typeof entry !== "object" || entry === null) continue;
      const jwk = entry as Record<string, unknown>;
      if (jwk["use"] !== undefined && jwk["use"] !== "sig") continue;
      if (jwk["kty"] !== "RSA" && jwk["kty"] !== "EC" && jwk["kty"] !== "OKP") continue;
      // Only the public members: a JWKS that leaked a private key is still read as public.
      const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, k: _k, oth: _oth, ...publicPart } = jwk;
      try {
        const key = createPublicKey({ key: publicPart, format: "jwk" } as JsonWebKeyInput);
        all.push({ key, kid: typeof jwk["kid"] === "string" ? jwk["kid"] : "", alg: typeof jwk["alg"] === "string" ? jwk["alg"] : undefined });
      } catch {
        /* a key this runtime cannot read is skipped, not fatal */
      }
    }
    this.keys = { all, fetchedAt: this.clock.now() };
  }
}

/** Whether a key may check a signature made with `alg`: RSA for RS/PS, the matching curve for ES, Ed25519/Ed448 for EdDSA. */
function keyFits(key: KeyObject, alg: ManagementJwtAlgorithm): boolean {
  const type = key.asymmetricKeyType;
  if (alg.startsWith("RS")) return type === "rsa";
  if (alg.startsWith("PS")) return type === "rsa" || type === "rsa-pss";
  if (alg === "EdDSA") return type === "ed25519" || type === "ed448";
  if (type !== "ec") return false;
  const curve = key.asymmetricKeyDetails?.namedCurve;
  return (alg === "ES256" && curve === "prime256v1") || (alg === "ES384" && curve === "secp384r1") || (alg === "ES512" && curve === "secp521r1");
}

function checkSignature(alg: ManagementJwtAlgorithm, key: KeyObject, data: Buffer, signature: Buffer): boolean {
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
  throw new JwtRefusal("invalid", `the token's ${what} is not a JSON object`);
}

/** A claim by name, or by dotted path into nested objects (`realm_access.roles`). Own properties only. */
function claimAt(claims: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(claims, path)) return claims[path];
  let current: unknown = claims;
  for (const segment of path.split(".").slice(0, 8)) {
    if (typeof current !== "object" || current === null || Array.isArray(current) || !Object.hasOwn(current, segment)) return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

/** Every string value of the named claims: a space-separated string (`scope`) or an array of strings (`scp`, `groups`). */
function claimValues(claims: Record<string, unknown>, names: readonly string[]): string[] {
  const out: string[] = [];
  for (const name of names) {
    const value = claimAt(claims, name);
    const values = typeof value === "string" ? value.split(" ") : Array.isArray(value) ? value : [];
    for (const item of values.slice(0, MAX_CLAIM_VALUES)) if (typeof item === "string" && item !== "") out.push(item);
  }
  return out;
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
    if (total > MAX_JWKS_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new Error("the JWKS document is larger than any key set should be");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
