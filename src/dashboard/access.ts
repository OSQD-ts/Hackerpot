import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { IpAllowlist } from "../allowlist.js";
import type { Clock } from "../internal/clock.js";
import { TtlLru } from "../internal/lru.js";
import { OidcClient, OidcError, constantTimeEqual, resolveOidc, type PendingLogin, type ResolvedOidc } from "./oidc.js";
import { claimAt, claimValues, isRole, mapRole, mapTenants, MAX_GROUPS, tenantMapProblem } from "./roles.js";
import { tenantListProblem } from "../tenancy.js";
import { readCookie, SessionStore, type Session } from "./sessions.js";
import { MAX_SAML_RESPONSE_CHARS, resolveSaml, SamlError, SamlServiceProvider, type ResolvedSaml, type SamlPendingLogin } from "./saml.js";
import { readBoundedBody, type DirectoryRefusal, type ScimDirectory } from "./scim.js";
import type { DashboardAccessEvent, DashboardAuth, DashboardForwardAuthOptions, DashboardIdentity, DashboardRole, DashboardRoleMap } from "./types.js";

/**
 * Who is asking: every authentication mode the dashboard has, behind one interface.
 *
 * The router asks one question — "who is this, if anybody" — and gets an identity with a role,
 * or nothing. The older modes (Basic, a token, your `authorize` hook, none) answer as they
 * always did and name an `admin` unless told otherwise, so a deployment that never heard of
 * roles keeps every power it had. The two newer ones bring roles from the identity provider:
 * single sign-on (OpenID Connect, with sessions kept here) and a forward-auth proxy that has
 * already signed the person in.
 */

export interface Admission {
  identity: DashboardIdentity;
  /** Present for a single sign-on session, whose writes must carry its CSRF token. */
  session?: Session;
}

export interface AccessGate {
  /**
   * Answers the sign-in routes under `/auth/` when this mode has any; true when it did. Runs
   * before authentication, because the person reaching them is by definition not signed in.
   */
  route(path: string, request: IncomingMessage, response: ServerResponse, url: URL, peer: string): Promise<boolean>;
  authenticate(request: IncomingMessage, url: URL, peer: string): Promise<Admission | undefined>;
  /**
   * Whether a refusal counts toward the credential throttle. Not for a missing or lapsed
   * session (a 256-bit id is not guessable, and a page whose session lapsed fires a burst of
   * requests that would lock its own person out), and never for a trusted proxy, whose
   * address every person shares.
   */
  countsFailure(peer: string): boolean;
  /** Where a browser that is not signed in is sent for the page itself, when this mode signs people in. */
  readonly loginPath: string | undefined;
  /** Whether an unsafe request from this admission carries what it must (a session's CSRF token). */
  csrfOk(request: IncomingMessage, admission: Admission): boolean;
  /** For the page's header: where its sign-out button posts, when signing out means anything. */
  readonly signOutPath: string | undefined;
  close(): void;
  /**
   * Swaps a credential in place, for a rotation, keeping every signed-in session. Returns false
   * when this mode has no such credential (a token for a basic-auth dashboard).
   */
  rotate?(credentials: DashboardCredentialRotation): boolean;
  /** Ends the sessions of these SCIM directory users; returns how many ended. */
  endSessions?(directoryIds: ReadonlySet<string>): number;
  /** Paths under `/auth/` that an identity provider posts to from its own origin (the SAML ACS). */
  readonly crossSitePaths?: ReadonlySet<string>;
}

/** New credentials for a running dashboard. Only the ones this mode uses may be given. */
export interface DashboardCredentialRotation {
  /** The bearer token, for token auth. */
  token?: string;
  /** The password, for basic auth. */
  password?: string;
  /** The OIDC client secret, for single sign-on. */
  clientSecret?: string;
}

export interface AccessDeps {
  /** `""` for a root mount, else the base path. */
  base: string;
  clock: Clock;
  emit(event: Omit<DashboardAccessEvent, "at">): void;
  onError(error: unknown): void;
  securityHeaders: Record<string, string>;
  /** Counts a refused sign-in toward the credential throttle: a forged callback is somebody trying to get in. */
  failed(peer: string): void;
  /** The SCIM directory, when provisioning is configured: sign-in then needs a provisioned, active user. */
  directory?: ScimDirectory | undefined;
  /** Counts a refusal for the metrics, by kind (`saml`, `directory`) and a short fixed reason. */
  refused?(kind: string, reason: string): void;
}

/** Longest identity header value read. A username is short; a header past this is not one. */
const MAX_IDENTITY_CHARS = 512;
/** Longest groups header read. 256 groups of 32 characters fit. */
const MAX_GROUPS_HEADER_CHARS = 16 * 1024;
/** Sign-ins one address may start per minute. */
const LOGIN_STARTS_PER_MINUTE = 20;
/** Sign-ins in progress at once, across every address; past it the oldest is forgotten. */
const MAX_PENDING_LOGINS = 2_000;
/** How long a sign-in may take at the provider before its state is forgotten. */
const PENDING_LOGIN_MS = 10 * 60_000;
const CSRF_HEADER = "x-hackerpot-csrf";

/** Problems with the single sign-on and forward-auth options, as a sentence, or `undefined`. */
export function validateAccess(auth: DashboardAuth): string | undefined {
  if (auth === false) return undefined;
  if ("oidc" in auth) {
    const resolved = resolveOidc(auth.oidc);
    if (typeof resolved === "string") return resolved;
    return checkRoleMap(auth.oidc.roles, "auth.oidc.roles") ?? tenantMapProblem(auth.oidc.tenants, "auth.oidc.tenants");
  }
  if ("saml" in auth) {
    const resolved = resolveSaml(auth.saml);
    if (typeof resolved === "string") return resolved;
    return checkRoleMap(auth.saml.roles, "auth.saml.roles") ?? tenantMapProblem(auth.saml.tenants, "auth.saml.tenants");
  }
  if ("forwardAuth" in auth) {
    const options = auth.forwardAuth;
    if (!Array.isArray(options.trustedProxies) || options.trustedProxies.length === 0) {
      return "`auth.forwardAuth.trustedProxies` must list the proxies allowed to assert identity. Without it, anybody who can reach the dashboard could send the headers themselves.";
    }
    const list = new IpAllowlist([...options.trustedProxies]);
    if (list.invalid.length > 0) return `\`auth.forwardAuth.trustedProxies\` contains ${list.invalid.join(", ")}, which are not addresses or CIDRs.`;
    if (options.defaultRole !== undefined && options.defaultRole !== "none" && !isRole(options.defaultRole)) return '`auth.forwardAuth.defaultRole` must be "viewer", "analyst", "admin" or "none".';
    if (options.groupsSeparator !== undefined && options.groupsSeparator === "") return "`auth.forwardAuth.groupsSeparator` must not be empty.";
    for (const name of [options.userHeader, options.emailHeader, options.groupsHeader]) {
      if (name !== undefined && !/^[A-Za-z0-9-]{1,64}$/.test(name)) return `\`auth.forwardAuth\` header name ${JSON.stringify(name)} is not a header name.`;
    }
    return checkRoleMap(options.roles, "auth.forwardAuth.roles") ?? tenantMapProblem(options.tenants, "auth.forwardAuth.tenants");
  }
  if ("username" in auth || "token" in auth) {
    if (auth.role !== undefined && !isRole(auth.role)) return '`auth.role` must be "viewer", "analyst" or "admin".';
    if (auth.tenants !== undefined) {
      if (auth.tenants.length === 0) return "`auth.tenants` is empty, so the account would read nothing; leave it out for an account that reads every tenant.";
      const problem = tenantListProblem(auth.tenants);
      if (problem !== undefined) return `\`auth.tenants\` ${problem}.`;
    }
  }
  return undefined;
}

function checkRoleMap(roles: DashboardRoleMap | undefined, where: string): string | undefined {
  if (roles === undefined) return undefined;
  for (const key of Object.keys(roles)) {
    if (!isRole(key)) return `\`${where}\` has ${JSON.stringify(key)}, which is not a role; use admin, analyst or viewer.`;
    const list = roles[key];
    if (!Array.isArray(list) || list.some((entry) => typeof entry !== "string")) return `\`${where}.${key}\` must be a list of group names.`;
  }
  return undefined;
}

export function createAccessGate(auth: DashboardAuth, deps: AccessDeps): AccessGate {
  if (auth !== false && "oidc" in auth) return createSsoGate(resolveOidc(auth.oidc) as ResolvedOidc, deps);
  if (auth !== false && "forwardAuth" in auth) return createForwardAuthGate(auth.forwardAuth, deps);
  if (auth !== false && "saml" in auth) return createSamlGate(resolveSaml(auth.saml) as ResolvedSaml, deps);
  return createCredentialGate(auth, deps);
}

// --- the older modes ----------------------------------------------------------------------

/** Hashing first makes the comparison length-independent, so it reveals neither content nor length. */
function sameSecret(presented: string, expected: string): boolean {
  return timingSafeEqual(createHash("sha256").update(presented).digest(), createHash("sha256").update(expected).digest());
}

function createCredentialGate(initial: DashboardAuth, deps: AccessDeps): AccessGate {
  const admit = (identity: DashboardIdentity): Admission => ({ identity });
  // Replaced, never mutated, by `rotate`: the object may be the caller's options.
  let auth = initial;
  return {
    loginPath: undefined,
    signOutPath: undefined,
    route: async () => false,
    countsFailure: () => true,
    csrfOk: () => true,
    close: () => undefined,
    rotate(credentials) {
      if (credentials.clientSecret !== undefined || auth === false || "authorize" in auth) return false;
      if ("token" in auth) {
        if (credentials.password !== undefined || credentials.token === undefined || credentials.token.length < 16) return false;
        auth = { ...auth, token: credentials.token };
        return true;
      }
      if (!("username" in auth) || credentials.token !== undefined || credentials.password === undefined || credentials.password === "") return false;
      auth = { ...auth, password: credentials.password };
      return true;
    },
    async authenticate(request, url, peer) {
      if (auth === false) return admit({ name: "", role: "admin", via: "none" });
      if ("authorize" in auth) {
        let answer: unknown;
        try {
          answer = await auth.authorize(request);
        } catch {
          return undefined;
        }
        if (answer === true) return admit({ name: "", role: "admin", via: "authorize" });
        if (typeof answer === "string") return answer === "" ? undefined : admit({ name: answer, role: "admin", via: "authorize" });
        if (typeof answer === "object" && answer !== null) {
          const { name, role, tenants } = answer as { name?: unknown; role?: unknown; tenants?: unknown };
          // An empty name or a role this dashboard does not know is a refusal, not an
          // anonymous admin: a lookup that returned "" or a typo has to fail closed.
          if (typeof name !== "string" || name === "") return undefined;
          if (role !== undefined && !isRole(role)) {
            deps.onError(new Error(`the dashboard's authorize hook returned role ${JSON.stringify(String(role)).slice(0, 40)}, which is not viewer, analyst or admin; refused`));
            return undefined;
          }
          // A tenant list that does not parse is a refusal too: admitting the person unbound
          // would show them every tenant because their lookup returned something malformed.
          if (tenants !== undefined) {
            if (!Array.isArray(tenants) || tenants.length === 0 || tenants.some((entry) => typeof entry !== "string") || tenantListProblem(tenants as string[]) !== undefined) {
              deps.onError(new Error("the dashboard's authorize hook returned a tenants list that is empty or not a list of tenant ids; refused"));
              return undefined;
            }
            return admit({ name, role: (role as DashboardRole | undefined) ?? "admin", via: "authorize", tenants: [...(tenants as string[])] });
          }
          return admit({ name, role: (role as DashboardRole | undefined) ?? "admin", via: "authorize" });
        }
        return undefined;
      }
      const header = request.headers.authorization ?? "";
      if ("token" in auth) {
        const presented = header.startsWith("Bearer ") ? header.slice(7) : (url.searchParams.get("token") ?? "");
        if (sameSecret(presented, auth.token)) return admit({ name: "", role: auth.role ?? "admin", via: "token", ...(auth.tenants !== undefined ? { tenants: [...auth.tenants] } : {}) });
        if (presented !== "") deps.emit({ kind: "login-failed", address: peer, reason: "a wrong token" });
        return undefined;
      }
      if (!("username" in auth) || !header.startsWith("Basic ")) return undefined;
      const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
      const separator = decoded.indexOf(":");
      if (separator === -1) return undefined;
      // Both halves are always compared, so a wrong username is not faster than a wrong password.
      const userOk = sameSecret(decoded.slice(0, separator), auth.username);
      const passOk = sameSecret(decoded.slice(separator + 1), auth.password);
      if (userOk && passOk) return admit({ name: auth.username, role: auth.role ?? "admin", via: "basic", ...(auth.tenants !== undefined ? { tenants: [...auth.tenants] } : {}) });
      deps.emit({ kind: "login-failed", address: peer, reason: "a wrong username or password" });
      return undefined;
    },
  };
}

// --- forward auth -------------------------------------------------------------------------

/** One header's value, bounded and free of control characters, or `""`. */
function identityHeader(request: IncomingMessage, name: string, max: number): string {
  const raw = request.headers[name];
  const value = (Array.isArray(raw) ? raw[0] : raw)?.trim() ?? "";
  if (value.length > max || /[\u0000-\u001f\u007f]/.test(value)) return "";
  return value;
}

function createForwardAuthGate(options: DashboardForwardAuthOptions, deps: AccessDeps): AccessGate {
  const trusted = new IpAllowlist([...options.trustedProxies]);
  const userHeader = (options.userHeader ?? "x-authentik-username").toLowerCase();
  const emailHeader = (options.emailHeader ?? "x-authentik-email").toLowerCase();
  const groupsHeader = (options.groupsHeader ?? "x-authentik-groups").toLowerCase();
  const separator = options.groupsSeparator ?? "|";
  return {
    loginPath: undefined,
    signOutPath: undefined,
    route: async () => false,
    // A trusted proxy is every person's address at once; locking it out locks out everybody.
    countsFailure: (peer) => !trusted.allows(peer),
    csrfOk: () => true,
    close: () => undefined,
    async authenticate(request, _url, peer) {
      if (!trusted.allows(peer)) {
        // From anybody else the headers are a claim nobody vouched for. Refused rather than
        // treated as anonymous, so a request that bypassed the proxy is not quietly admitted.
        if (request.headers[userHeader] !== undefined || request.headers[groupsHeader] !== undefined) {
          deps.emit({ kind: "login-failed", address: peer, reason: "identity headers from a peer that is not a trusted proxy" });
        }
        return undefined;
      }
      const user = identityHeader(request, userHeader, MAX_IDENTITY_CHARS);
      const email = identityHeader(request, emailHeader, MAX_IDENTITY_CHARS);
      const name = user !== "" ? user : email;
      if (name === "") return undefined;
      const rawGroups = identityHeader(request, groupsHeader, MAX_GROUPS_HEADER_CHARS);
      let groups = rawGroups === "" ? [] : claimValues(rawGroups.split(separator, MAX_GROUPS).map((group) => group.trim()));
      // Every request is a sign-in here, so every request asks the directory.
      const listed = await throughDirectory(deps, [user, email], groups);
      if ("refused" in listed) {
        deps.emit({ kind: "login-failed", address: peer, identity: { name, role: "viewer", via: "forward-auth" }, reason: directoryReason(listed.refused) });
        return undefined;
      }
      groups = listed.groups;
      const role = mapRole(groups, options.roles, options.defaultRole);
      if (role === undefined) {
        deps.emit({ kind: "login-failed", address: peer, identity: { name, role: "viewer", via: "forward-auth" }, reason: "none of their groups maps to a dashboard role" });
        return undefined;
      }
      const tenants = mapTenants(groups, options.tenants);
      if (tenants === undefined) {
        deps.emit({ kind: "login-failed", address: peer, identity: { name, role, via: "forward-auth" }, reason: "none of their groups maps to a tenant" });
        return undefined;
      }
      return { identity: { name, role, via: "forward-auth", ...(tenants !== "all" ? { tenants } : {}) } };
    },
  };
}

// --- single sign-on -----------------------------------------------------------------------

/** The name people read: authentik and Keycloak send `preferred_username`; Entra and Okta an email. */
function displayName(claims: Record<string, unknown>): string {
  for (const key of ["preferred_username", "email", "name", "sub"]) {
    const value = claims[key];
    if (typeof value === "string" && value !== "") return value.slice(0, MAX_IDENTITY_CHARS);
  }
  return "";
}

/** Why these claims may not sign in, or `undefined`. */
function claimProblem(claims: Record<string, unknown>, options: ResolvedOidc): string | undefined {
  if (options.allowedDomains.length > 0) {
    const email = claims["email"];
    if (typeof email !== "string" || !email.includes("@")) return "the provider sent no email address, and only some email domains may sign in";
    if (claims["email_verified"] === false) return "their email address is not verified";
    const domain = email.slice(email.lastIndexOf("@") + 1).toLowerCase();
    if (!options.allowedDomains.includes(domain)) return "their email domain is not one allowed to sign in";
  }
  for (const [path, expected] of Object.entries(options.requiredClaims)) {
    const values = claimValues(claimAt(claims, path));
    if (!values.includes(expected)) return `the required claim ${path} does not hold ${JSON.stringify(expected)}`;
  }
  return undefined;
}

function createSsoGate(options: ResolvedOidc, deps: AccessDeps): AccessGate {
  const client = new OidcClient(options, deps.clock);
  const sessions = new SessionStore(options.sessionIdleMs, options.sessionMaxMs, options.maxSessions, deps.clock);
  const pending = new TtlLru<PendingLogin>(MAX_PENDING_LOGINS, PENDING_LOGIN_MS, deps.clock);
  const starts = new TtlLru<{ count: number; since: number }>(10_000, 60_000, deps.clock);
  // `__Host-` binds the cookie to this exact host, path `/` and https: a sibling subdomain can
  // neither set nor overwrite it. It needs `Secure`, so a loopback http setup uses plain names.
  const prefix = options.secure ? "__Host-" : "";
  const sessionCookie = `${prefix}hackerpot-session`;
  const loginCookie = `${prefix}hackerpot-login`;
  const attributes = `Path=/; HttpOnly; SameSite=Lax${options.secure ? "; Secure" : ""}`;
  const home = `${deps.base}/`;
  // Where the provider returns the browser after signing it out: the dashboard itself.
  const homeUrl = options.redirectUri.replace(/\/auth\/callback$/, "/");

  const send = (response: ServerResponse, status: number, headers: Record<string, string | string[]>, body = ""): void => {
    response.writeHead(status, { ...deps.securityHeaders, ...headers });
    response.end(body);
  };
  const text = (response: ServerResponse, status: number, body: string, cookies: string[] = []): void =>
    send(response, status, { "content-type": "text/plain; charset=utf-8", ...(cookies.length > 0 ? { "set-cookie": cookies } : {}) }, body);
  const clearLogin = `${loginCookie}=; ${attributes}; Max-Age=0`;

  async function login(request: IncomingMessage, response: ServerResponse, peer: string): Promise<void> {
    if (request.method !== "GET" && request.method !== "HEAD") return text(response, 405, "405 method not allowed\n");
    const now = deps.clock.now();
    const record = starts.get(peer) ?? { count: 0, since: now };
    if (now - record.since >= 60_000) {
      record.count = 0;
      record.since = now;
    }
    record.count += 1;
    starts.set(peer, record);
    if (record.count > LOGIN_STARTS_PER_MINUTE) {
      response.writeHead(429, { ...deps.securityHeaders, "content-type": "text/plain; charset=utf-8", "retry-after": "60" });
      response.end("429 too many sign-in attempts\n");
      return;
    }
    let started: Awaited<ReturnType<OidcClient["begin"]>>;
    try {
      started = await client.begin();
    } catch (error) {
      deps.onError(error);
      return text(response, 502, "502 the identity provider could not be reached\n\nThe dashboard could not read the provider's discovery document. The reason is in the dashboard's error log.\n");
    }
    pending.set(started.state, started.pending);
    send(response, 302, { location: started.url, "set-cookie": `${loginCookie}=${started.state}; ${attributes}; Max-Age=${PENDING_LOGIN_MS / 1000}` });
  }

  async function callback(request: IncomingMessage, response: ServerResponse, url: URL, peer: string): Promise<void> {
    if (request.method !== "GET" && request.method !== "HEAD") return text(response, 405, "405 method not allowed\n");
    const fail = (reason: string, identity?: DashboardIdentity): void => {
      deps.failed(peer);
      deps.emit({ kind: "login-failed", address: peer, reason, ...(identity ? { identity } : {}) });
      // Fixed text and our own reason, in text/plain under nosniff: nothing the caller sent is echoed.
      text(response, 403, `403 sign-in failed\n\n${reason}.\n\nStart again at ${home}auth/login\n`, [clearLogin]);
    };
    const state = url.searchParams.get("state") ?? "";
    const cookieState = readCookie(request.headers.cookie, loginCookie);
    // The state must be the one this browser was given: otherwise somebody could finish their
    // own sign-in in your browser by sending you their callback link, and you would be using
    // the dashboard as them.
    if (state === "" || state.length > 256 || cookieState === "" || !constantTimeEqual(state, cookieState)) return fail("the sign-in state does not match this browser");
    const started = pending.get(state);
    pending.delete(state);
    if (started === undefined) return fail("the sign-in expired or was already used");
    const error = url.searchParams.get("error");
    if (error !== null) {
      // Only an error code's own alphabet is repeated, and only to the audit hook.
      const code = /^[A-Za-z0-9_.-]{1,64}$/.test(error) ? error : "an unreadable error";
      return fail(`the provider refused the sign-in (${code})`);
    }
    const code = url.searchParams.get("code") ?? "";
    if (code === "" || code.length > 4096) return fail("the provider sent no authorization code");
    let claims: Record<string, unknown>;
    let idToken: string;
    try {
      ({ claims, idToken } = await client.finish(code, started));
    } catch (error) {
      if (!(error instanceof OidcError)) deps.onError(error);
      return fail(error instanceof OidcError ? `the provider's answer was refused: ${error.message}` : "the provider's answer could not be checked");
    }
    const name = displayName(claims);
    const problem = claimProblem(claims, options);
    if (problem !== undefined) return fail(problem, { name, role: "viewer", via: "oidc" });
    const claimed = claimValues(claimAt(claims, options.roleClaim));
    const candidates = ["preferred_username", "email", "sub", "upn"].map((key) => (typeof claims[key] === "string" ? (claims[key] as string) : ""));
    const listed = await throughDirectory(deps, candidates, claimed);
    if ("refused" in listed) return fail(directoryReason(listed.refused), { name, role: "viewer", via: "oidc" });
    const groups = listed.groups;
    const role = mapRole(groups, options.roles, options.defaultRole);
    if (role === undefined) return fail(`none of their ${options.roleClaim} maps to a dashboard role`, { name, role: "viewer", via: "oidc" });
    const tenants = mapTenants(groups, options.tenants);
    if (tenants === undefined) return fail(`none of their ${options.roleClaim} maps to a tenant`, { name, role, via: "oidc" });
    const identity: DashboardIdentity = { name, role, via: "oidc", ...(tenants !== "all" ? { tenants } : {}) };
    const { id } = sessions.create(identity, idToken.length <= 8192 ? idToken : undefined, { directoryId: listed.directoryId });
    deps.emit({ kind: "login", address: peer, identity });
    send(response, 303, { location: home, "set-cookie": [`${sessionCookie}=${id}; ${attributes}; Max-Age=${Math.floor(options.sessionMaxMs / 1000)}`, clearLogin] });
  }

  async function logout(request: IncomingMessage, response: ServerResponse, peer: string): Promise<void> {
    if (request.method !== "POST") return send(response, 405, { "content-type": "application/json; charset=utf-8", allow: "POST" }, JSON.stringify({ error: "sign out with a POST from the page" }));
    const id = readCookie(request.headers.cookie, sessionCookie);
    const session = sessions.get(id);
    if (session !== undefined && !csrfMatches(request, session)) {
      return send(response, 403, { "content-type": "application/json; charset=utf-8" }, JSON.stringify({ error: "this request is missing the page's CSRF token; reload the page" }));
    }
    sessions.delete(id);
    if (session !== undefined) deps.emit({ kind: "logout", address: peer, identity: session.identity });
    const redirect = (await client.endSessionUrl(session?.idToken, homeUrl)) ?? home;
    send(response, 200, { "content-type": "application/json; charset=utf-8", "set-cookie": `${sessionCookie}=; ${attributes}; Max-Age=0` }, JSON.stringify({ signedOut: true, redirect }));
  }

  return {
    loginPath: `${home}auth/login`,
    signOutPath: `${home}auth/logout`,
    async route(path, request, response, url, peer) {
      if (path === "/auth/login") {
        await login(request, response, peer);
        return true;
      }
      if (path === "/auth/callback") {
        await callback(request, response, url, peer);
        return true;
      }
      if (path === "/auth/logout") {
        await logout(request, response, peer);
        return true;
      }
      return false;
    },
    async authenticate(request) {
      const id = readCookie(request.headers.cookie, sessionCookie);
      const session = sessions.get(id);
      if (session === undefined || !(await stillListed(deps, session))) {
        if (session !== undefined) sessions.delete(id);
        return undefined;
      }
      return { identity: session.identity, session };
    },
    countsFailure: () => false,
    csrfOk(request, admission) {
      return admission.session === undefined || csrfMatches(request, admission.session);
    },
    endSessions: (ids) => sessions.deleteWhere((session) => session.directoryId !== undefined && ids.has(session.directoryId)),
    // Sessions are server-side random ids, signed by nothing, so a new client secret only
    // changes what the next code exchange presents; nobody signed in is signed out.
    rotate(credentials) {
      if (credentials.token !== undefined || credentials.password !== undefined || options.tokenEndpointAuth === "none") return false;
      if (credentials.clientSecret === undefined || credentials.clientSecret === "") return false;
      options.clientSecret = credentials.clientSecret;
      return true;
    },
    close() {
      sessions.clear();
    },
  };
}

// --- the SCIM directory -------------------------------------------------------------------

/**
 * Asks the directory about a sign-in, when there is one: the groups to map (the sign-in's own
 * plus those SCIM pushed) and the directory id the session is tied to, or the refusal.
 */
async function throughDirectory(deps: AccessDeps, candidates: readonly string[], groups: readonly string[]): Promise<{ groups: string[]; directoryId?: string } | { refused: DirectoryRefusal }> {
  const directory = deps.directory;
  if (directory === undefined) return { groups: [...groups] };
  if (!(await directory.ready())) {
    deps.refused?.("directory", "unavailable");
    return { refused: "unavailable" };
  }
  const answer = directory.admit(candidates.filter((candidate) => candidate !== "").map((candidate) => candidate.slice(0, MAX_IDENTITY_CHARS)));
  if ("refused" in answer) {
    deps.refused?.("directory", answer.refused);
    return answer;
  }
  return { groups: claimValues([...new Set([...groups, ...answer.groups])]), directoryId: answer.user.id };
}

/** Whether a session's person is still provisioned and active; always true without a directory. */
async function stillListed(deps: AccessDeps, session: Session): Promise<boolean> {
  if (deps.directory === undefined || session.directoryId === undefined) return deps.directory === undefined;
  return (await deps.directory.ready()) && deps.directory.isActive(session.directoryId);
}

function directoryReason(refusal: DirectoryRefusal): string {
  if (refusal === "inactive") return "their account is deactivated in the SCIM directory";
  if (refusal === "ambiguous") return "their email address belongs to more than one provisioned user";
  if (refusal === "unavailable") return "the SCIM directory could not be read";
  return "they are not provisioned in the SCIM directory";
}

// --- SAML ---------------------------------------------------------------------------------

/** Longest form body read at the ACS: the largest response accepted plus the RelayState. */
const MAX_ACS_BODY_BYTES = MAX_SAML_RESPONSE_CHARS + 8 * 1024;

function createSamlGate(options: ResolvedSaml, deps: AccessDeps): AccessGate {
  const provider = new SamlServiceProvider(options, deps.clock, deps.onError);
  const sessions = new SessionStore(options.sessionIdleMs, options.sessionMaxMs, options.maxSessions, deps.clock);
  const pending = new TtlLru<SamlPendingLogin>(MAX_PENDING_LOGINS, PENDING_LOGIN_MS, deps.clock);
  const starts = new TtlLru<{ count: number; since: number }>(10_000, 60_000, deps.clock);
  const prefix = options.secure ? "__Host-" : "";
  const sessionCookie = `${prefix}hackerpot-session`;
  const loginCookie = `${prefix}hackerpot-saml`;
  const attributes = `Path=/; HttpOnly; SameSite=Lax${options.secure ? "; Secure" : ""}`;
  // The identity provider posts the response from its own origin, and a SameSite=Lax cookie is
  // not sent on a cross-site POST, so the cookie binding the sign-in to this browser is
  // SameSite=None, which browsers accept only with Secure (http://localhost counts as secure).
  const loginAttributes = "Path=/; HttpOnly; SameSite=None; Secure";
  const clearLogin = `${loginCookie}=; ${loginAttributes}; Max-Age=0`;
  const home = `${deps.base}/`;

  const send = (response: ServerResponse, status: number, headers: Record<string, string | string[]>, body = ""): void => {
    response.writeHead(status, { ...deps.securityHeaders, ...headers });
    response.end(body);
  };
  const text = (response: ServerResponse, status: number, body: string, cookies: string[] = []): void =>
    send(response, status, { "content-type": "text/plain; charset=utf-8", ...(cookies.length > 0 ? { "set-cookie": cookies } : {}) }, body);

  async function login(request: IncomingMessage, response: ServerResponse, peer: string): Promise<void> {
    if (request.method !== "GET" && request.method !== "HEAD") return text(response, 405, "405 method not allowed\n");
    const now = deps.clock.now();
    const record = starts.get(peer) ?? { count: 0, since: now };
    if (now - record.since >= 60_000) {
      record.count = 0;
      record.since = now;
    }
    record.count += 1;
    starts.set(peer, record);
    if (record.count > LOGIN_STARTS_PER_MINUTE) {
      response.writeHead(429, { ...deps.securityHeaders, "content-type": "text/plain; charset=utf-8", "retry-after": "60" });
      response.end("429 too many sign-in attempts\n");
      return;
    }
    const state = randomBytes(24).toString("base64url");
    let started: Awaited<ReturnType<SamlServiceProvider["begin"]>>;
    try {
      started = await provider.begin(state);
    } catch (error) {
      deps.onError(error);
      return text(response, 502, "502 the identity provider could not be reached\n\nThe dashboard could not read the identity provider's metadata. The reason is in the dashboard's error log.\n");
    }
    pending.set(state, started.pending);
    send(response, 302, { location: started.url, "set-cookie": `${loginCookie}=${state}; ${loginAttributes}; Max-Age=${PENDING_LOGIN_MS / 1000}` });
  }

  async function acs(request: IncomingMessage, response: ServerResponse, peer: string): Promise<void> {
    if (request.method !== "POST") return text(response, 405, "405 method not allowed\n\nThe identity provider posts the sign-in here; start at auth/login.\n");
    const fail = (reason: string, code: string, identity?: DashboardIdentity): void => {
      deps.failed(peer);
      deps.refused?.("saml", code);
      deps.emit({ kind: "login-failed", address: peer, reason, ...(identity ? { identity } : {}) });
      text(response, 403, `403 sign-in failed\n\n${reason}.\n\nStart again at ${home}auth/login\n`, [clearLogin]);
    };
    const body = await readBoundedBody(request, MAX_ACS_BODY_BYTES);
    if (body === undefined) return fail("the SAML response is larger than any should be", "size");
    const form = new URLSearchParams(body);
    const relayState = form.get("RelayState") ?? "";
    const encoded = form.get("SAMLResponse") ?? "";
    const cookieState = readCookie(request.headers.cookie, loginCookie);
    // As for OpenID Connect's state: the response must come back to the browser that asked for
    // it, or somebody could sign you in as them by posting their own response from a page.
    if (relayState === "" || relayState.length > 256 || cookieState === "" || !constantTimeEqual(relayState, cookieState)) return fail("the sign-in state does not match this browser", "state");
    const started = pending.get(relayState);
    pending.delete(relayState);
    if (started === undefined) return fail("the sign-in expired or was already used", "replay");
    let result: Awaited<ReturnType<SamlServiceProvider["verifyResponse"]>>;
    try {
      result = await provider.verifyResponse(encoded, started);
    } catch (error) {
      if (!(error instanceof SamlError)) deps.onError(error);
      return error instanceof SamlError ? fail(`the identity provider's answer was refused: ${error.message}`, error.code) : fail("the identity provider's answer could not be checked", "error");
    }
    const first = (key: string): string => (key === "" ? "" : (result.attributes.get(key)?.[0] ?? ""));
    const email = first(options.emailAttribute);
    const name = (first(options.nameAttribute) || result.nameId || email).slice(0, MAX_IDENTITY_CHARS);
    if (name === "") return fail("the assertion names nobody: no NameID and no name attribute", "malformed");
    const claimed = claimValues(result.attributes.get(options.groupsAttribute) ?? []);
    const listed = await throughDirectory(deps, [first(options.nameAttribute), result.nameId, email], claimed);
    if ("refused" in listed) return fail(directoryReason(listed.refused), listed.refused, { name, role: "viewer", via: "saml" });
    const role = mapRole(listed.groups, options.roles, options.defaultRole);
    if (role === undefined) return fail(`none of their ${options.groupsAttribute} maps to a dashboard role`, "no-role", { name, role: "viewer", via: "saml" });
    const tenants = mapTenants(listed.groups, options.tenants);
    if (tenants === undefined) return fail(`none of their ${options.groupsAttribute} maps to a tenant`, "no-tenant", { name, role, via: "saml" });
    const identity: DashboardIdentity = { name, role, via: "saml", ...(tenants !== "all" ? { tenants } : {}) };
    const { id } = sessions.create(identity, undefined, { directoryId: listed.directoryId, until: result.sessionNotOnOrAfter });
    deps.emit({ kind: "login", address: peer, identity });
    const maxAge = Math.floor(Math.min(options.sessionMaxMs, (result.sessionNotOnOrAfter ?? Number.POSITIVE_INFINITY) - deps.clock.now()) / 1000);
    send(response, 303, { location: home, "set-cookie": [`${sessionCookie}=${id}; ${attributes}; Max-Age=${Math.max(1, maxAge)}`, clearLogin] });
  }

  async function logout(request: IncomingMessage, response: ServerResponse, peer: string): Promise<void> {
    if (request.method !== "POST") return send(response, 405, { "content-type": "application/json; charset=utf-8", allow: "POST" }, JSON.stringify({ error: "sign out with a POST from the page" }));
    const id = readCookie(request.headers.cookie, sessionCookie);
    const session = sessions.get(id);
    if (session !== undefined && !csrfMatches(request, session)) {
      return send(response, 403, { "content-type": "application/json; charset=utf-8" }, JSON.stringify({ error: "this request is missing the page's CSRF token; reload the page" }));
    }
    sessions.delete(id);
    if (session !== undefined) deps.emit({ kind: "logout", address: peer, identity: session.identity });
    // Local only: the identity provider's own session is left alone (no SAML Single Logout).
    send(response, 200, { "content-type": "application/json; charset=utf-8", "set-cookie": `${sessionCookie}=; ${attributes}; Max-Age=0` }, JSON.stringify({ signedOut: true, redirect: home }));
  }

  return {
    loginPath: `${home}auth/login`,
    signOutPath: `${home}auth/logout`,
    crossSitePaths: new Set(["/auth/saml/acs"]),
    async route(path, request, response, _url, peer) {
      if (path === "/auth/login") {
        await login(request, response, peer);
        return true;
      }
      if (path === "/auth/saml/acs") {
        await acs(request, response, peer);
        return true;
      }
      if (path === "/auth/saml/metadata") {
        if (request.method !== "GET" && request.method !== "HEAD") text(response, 405, "405 method not allowed\n");
        else send(response, 200, { "content-type": "application/samlmetadata+xml; charset=utf-8" }, provider.metadata());
        return true;
      }
      if (path === "/auth/logout") {
        await logout(request, response, peer);
        return true;
      }
      return false;
    },
    async authenticate(request) {
      const id = readCookie(request.headers.cookie, sessionCookie);
      const session = sessions.get(id);
      if (session === undefined || !(await stillListed(deps, session))) {
        if (session !== undefined) sessions.delete(id);
        return undefined;
      }
      return { identity: session.identity, session };
    },
    countsFailure: () => false,
    csrfOk(request, admission) {
      return admission.session === undefined || csrfMatches(request, admission.session);
    },
    endSessions: (ids) => sessions.deleteWhere((session) => session.directoryId !== undefined && ids.has(session.directoryId)),
    close() {
      sessions.clear();
    },
  };
}

function csrfMatches(request: IncomingMessage, session: Session): boolean {
  const raw = request.headers[CSRF_HEADER];
  const presented = Array.isArray(raw) ? raw[0] : raw;
  return typeof presented === "string" && presented !== "" && constantTimeEqual(presented, session.csrf);
}

/**
 * One access event as a flat line for a JSON log: `kind` is `dashboard-access`, so the
 * service's log can be filtered for it, and the event's own kind is `event`.
 */
export function dashboardAccessLine(event: DashboardAccessEvent): Record<string, unknown> {
  const line: Record<string, unknown> = { kind: "dashboard-access", event: event.kind, at: event.at, address: event.address };
  if (event.identity !== undefined) {
    line["identity"] = event.identity.name;
    line["role"] = event.identity.role;
    line["via"] = event.identity.via;
    if (event.identity.tenants !== undefined) line["tenants"] = event.identity.tenants;
  }
  if (event.reason !== undefined) line["reason"] = event.reason;
  if (event.control !== undefined) line["control"] = event.control;
  return line;
}
