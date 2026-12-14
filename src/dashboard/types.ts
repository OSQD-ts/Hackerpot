import type { IncomingMessage, ServerResponse } from "node:http";
import type { Clock } from "../internal/clock.js";
import type { OperatorLog } from "../oplog.js";
import type { TriageService } from "../triage/service.js";
import type { CaseService } from "../triage/case-service.js";
import type { PolicyChanges } from "../policy/changes.js";

/**
 * How a viewer proves they may read the dashboard.
 *
 * There is no default on a listener anyone else can reach, and that is deliberate. The page
 * shows attacker addresses, captured request bodies, credentials an attacker tried, and
 * which detector fired on what — which for an attacker probing your deployment is a map of
 * exactly what to avoid next. So a dashboard bound anywhere but loopback, or mounted on a
 * server of yours, refuses to start until something explicit has been said about access.
 * Adapted from bothandlerjs.
 */
export type DashboardAuth =
  /**
   * HTTP Basic. Both halves are compared in constant time. `role` is what the one account may
   * do; default `"admin"`, which is what this mode always meant: every granted control.
   */
  | { username: string; password: string; role?: DashboardRole; tenants?: readonly string[] }
  /**
   * A shared secret, accepted as `Authorization: Bearer <token>` or as `?token=<token>` so a
   * link can be opened directly. The query form lands in browser history and proxy logs:
   * fine for a laptop, a poor idea for a shared deployment. `role` as for Basic, default
   * `"admin"`. `tenants`, for either, limits the account to those tenants' data; see
   * {@link DashboardIdentity.tenants}.
   */
  | { token: string; role?: DashboardRole; tenants?: readonly string[] }
  /**
   * Your own check: a session cookie, an SSO header your gateway sets, an mTLS subject.
   * Return `true` or a non-empty string (such as the viewer's name) to admit, and anything
   * else, including `""`, to refuse. A throwing check is a refusal. Return `{ name, role }`
   * to admit with a role; a bare `true` or name is an `"admin"`, as it always was. The name
   * is what a policy change is attributed to and what {@link DashboardOptions.onAccess} reports.
   */
  | { authorize: (request: IncomingMessage) => DashboardAuthorizeAnswer | Promise<DashboardAuthorizeAnswer> }
  /** Single sign-on against an OpenID Connect provider. See {@link DashboardOidcOptions}. */
  | { oidc: DashboardOidcOptions }
  /**
   * Identity asserted by a reverse proxy that already authenticated the person (authentik's
   * proxy outpost, oauth2-proxy, Authelia). See {@link DashboardForwardAuthOptions}.
   */
  | { forwardAuth: DashboardForwardAuthOptions }
  /**
   * Single sign-on against a SAML 2.0 identity provider. See {@link DashboardSamlOptions}.
   * @experimental
   */
  | { saml: DashboardSamlOptions }
  /**
   * No authentication. An explicit, greppable opt-out: write it when something in front of
   * the dashboard already authenticates, never merely to make the startup error go away.
   */
  | false;

/** What an `authorize` hook may answer: refuse, admit, admit by name, or admit with a role. */
export type DashboardAuthorizeAnswer = boolean | string | { name: string; role?: DashboardRole; tenants?: readonly string[] };

/**
 * Tenant id → the group names whose members may read that tenant's data, for single sign-on
 * and forward auth. The key `"*"` names the provider's own staff, who read every tenant. With a
 * map set, somebody in none of its groups is refused: a person the provider forgot to map must
 * not fall through to seeing every customer.
 */
export type DashboardTenantMap = Readonly<Record<string, readonly string[]>>;

/**
 * What a signed-in person may do, within the controls the deployment granted.
 *
 * - `viewer` reads every section the deployment shows, and nothing else.
 * - `analyst` may also probe: try a request (`testRequest`), preview a rule set
 *   (`previewPolicy`), and keep saved filters.
 * - `admin` may also change the engine: replace the running policy (`editPolicy`).
 *
 * A role narrows {@link DashboardControls}; it never widens them.
 */
export type DashboardRole = "viewer" | "analyst" | "admin";

/** Group (or role) names from the identity provider, per dashboard role. The strongest match wins. */
export interface DashboardRoleMap {
  admin?: readonly string[];
  analyst?: readonly string[];
  viewer?: readonly string[];
}

/**
 * OpenID Connect sign-in: the authorization code flow with PKCE (S256), `state` and `nonce`.
 *
 * The provider is found by discovery from `issuer`. The ID token is verified here, with
 * nothing but `node:crypto`: its signature against the provider's published keys (RSA,
 * RSA-PSS, ECDSA, Ed25519; never `none`, never an HMAC), its issuer, audience, authorized
 * party, lifetime and nonce. A session is then kept on the server and the browser holds an
 * opaque random id in an `HttpOnly`, `SameSite=Lax` cookie.
 */
export interface DashboardOidcOptions {
  /**
   * The provider's issuer, exactly as it publishes it. authentik's has a trailing slash
   * (`https://auth.example.com/application/o/hackerpot/`); write it as the provider does.
   * `https` is required except on a loopback host.
   */
  issuer: string;
  clientId: string;
  /** Omit for a public client (no secret; PKCE alone protects the code). */
  clientSecret?: string;
  /**
   * The callback registered with the provider: this dashboard's `<base>/auth/callback`, as a
   * browser reaches it. Its scheme decides the cookie: `https` gives a `Secure`, `__Host-`
   * cookie; `http` is accepted only on a loopback host.
   */
  redirectUri: string;
  /** Default `["openid", "profile", "email"]`. `openid` is always sent. */
  scopes?: readonly string[];
  /** How the secret is presented at the token endpoint. Default `client_secret_basic` with a secret, `none` without. */
  tokenEndpointAuth?: "client_secret_basic" | "client_secret_post" | "none";
  /**
   * Presets for one provider. `"authentik"` sets `roleClaim = "groups"` and the default
   * scopes; anything set explicitly still wins. Default `"generic"`.
   */
  provider?: "generic" | "authentik";
  /** The claim holding groups or roles, as a dotted path (`realm_access.roles`). Default `"groups"`. */
  roleClaim?: string;
  roles?: DashboardRoleMap;
  /** The role of somebody whose groups match nothing. Default `"none"`: refused. */
  defaultRole?: DashboardRole | "none";
  /** Groups per tenant, from the same claim as the roles. Unset: nobody is tenant-bound. See {@link DashboardTenantMap}. */
  tenants?: DashboardTenantMap;
  /** Admit only these email domains (from a verified `email` claim). Empty admits any. */
  allowedDomains?: readonly string[];
  /** Claims that must hold a value: `{ "email_verified": "true" }`. An array claim must contain it. */
  requiredClaims?: Readonly<Record<string, string>>;
  /** Where the provider sends the browser after it signs the person out. Default the dashboard itself. */
  postLogoutRedirectUri?: string;
  /** Idle timeout of a session. Default 30 minutes. */
  sessionIdleMs?: number;
  /** Absolute lifetime of a session, however busy. Default 12 hours. */
  sessionMaxMs?: number;
  /** Most concurrent sessions; past it the oldest is ended. Default 1000. */
  maxSessions?: number;
  /** Clock skew tolerated on `exp`, `iat` and `nbf`. Default 60 seconds. */
  clockSkewMs?: number;
  /** How long discovery is trusted before it is fetched again. Default 1 hour. */
  discoveryTtlMs?: number;
}

/**
 * Identity from a reverse proxy that authenticates in front of the dashboard.
 *
 * The headers are believed only from `trustedProxies`. A request from any other peer is
 * refused, whatever headers it carries — falling back to "anonymous" would turn a
 * misrouted request into an admission. Defaults are authentik's proxy outpost headers.
 */
export interface DashboardForwardAuthOptions {
  /** Addresses or CIDRs of the proxies allowed to assert identity. Required and non-empty. */
  trustedProxies: readonly string[];
  /** Default `"x-authentik-username"`. Authelia: `"remote-user"`; oauth2-proxy: `"x-forwarded-user"`. */
  userHeader?: string;
  /** Default `"x-authentik-email"`. */
  emailHeader?: string;
  /** Default `"x-authentik-groups"`. Authelia: `"remote-groups"`; oauth2-proxy: `"x-forwarded-groups"`. */
  groupsHeader?: string;
  /** Default `"|"` (authentik). Authelia and oauth2-proxy use `","`. */
  groupsSeparator?: string;
  roles?: DashboardRoleMap;
  /** The role of somebody whose groups match nothing. Default `"none"`: refused. */
  defaultRole?: DashboardRole | "none";
  /** Groups per tenant, from the groups header. Unset: nobody is tenant-bound. See {@link DashboardTenantMap}. */
  tenants?: DashboardTenantMap;
}

/**
 * SAML 2.0 sign-in: SP-initiated, the AuthnRequest sent by HTTP-Redirect and the Response
 * received by HTTP-POST at `<base>/auth/saml/acs`.
 *
 * Verified here with nothing but `node:crypto`: the XML signature on the Response or the
 * Assertion against the identity provider's configured certificates (Exclusive C14N,
 * RSA-SHA256 or ECDSA-SHA256, SHA-256 digests; SHA-1 refused), the signed element being the
 * one read (by ID reference, one Assertion only), Destination, Recipient, Audience,
 * InResponseTo against a request this dashboard sent (single use), and the validity window.
 * Encrypted assertions are refused. Sessions and roles work as for OpenID Connect.
 * @experimental
 */
export interface DashboardSamlOptions {
  /** The identity provider's metadata URL (`https`, or `http` on loopback). One of this, `idpMetadataXml`, or the three `idp*` values below. */
  idpMetadataUrl?: string;
  /** The identity provider's metadata document itself, for a file read by the caller. */
  idpMetadataXml?: string;
  /** The identity provider's entity id. With metadata, it picks the entity and must match it. */
  idpEntityId?: string;
  /** The HTTP-Redirect single sign-on URL. Overrides the metadata's. */
  idpSsoUrl?: string;
  /**
   * The identity provider's signing certificates, PEM. Given, they replace the metadata's
   * certificates: a pin, so a metadata URL that starts serving another key changes nothing.
   */
  idpCertificates?: readonly string[];
  /** This dashboard's entity id, as registered at the identity provider (the Audience it must name). */
  spEntityId: string;
  /** The assertion consumer service URL: this dashboard's `<base>/auth/saml/acs`, as a browser reaches it. `https`, or `http` on loopback. */
  acsUrl: string;
  /** The attribute holding the name people read. Default `""`: the Subject's NameID. */
  nameAttribute?: string;
  /** The attribute holding the email address. Default `"email"`. */
  emailAttribute?: string;
  /** The attribute holding groups. Default `"groups"`. */
  groupsAttribute?: string;
  /** The NameIDPolicy Format asked for. Default none: whatever the identity provider sends. */
  nameIdFormat?: string;
  roles?: DashboardRoleMap;
  /** The role of somebody whose groups match nothing. Default `"none"`: refused. */
  defaultRole?: DashboardRole | "none";
  /** Groups per tenant, from the groups attribute. See {@link DashboardTenantMap}. */
  tenants?: DashboardTenantMap;
  /** Require the Assertion itself to be signed, not only the Response around it. Default false. */
  wantAssertionsSigned?: boolean;
  /** Idle timeout of a session. Default 30 minutes. */
  sessionIdleMs?: number;
  /** Absolute lifetime of a session, however busy; capped by the assertion's SessionNotOnOrAfter. Default 12 hours. */
  sessionMaxMs?: number;
  /** Most concurrent sessions. Default 1000. */
  maxSessions?: number;
  /** Clock skew tolerated on the validity windows. Default 60 seconds, at most 5 minutes. */
  clockSkewMs?: number;
  /** How long fetched metadata is trusted before it is fetched again. Default 1 hour. */
  metadataTtlMs?: number;
}

/**
 * SCIM 2.0 provisioning for the dashboard's single sign-on (`<base>/scim/v2/`): the identity
 * provider creates, deactivates and deletes the people who may sign in. With it configured,
 * signing in (OpenID Connect, SAML or forward auth) needs a provisioned, active user, and
 * deactivating or deleting one ends their sessions at once.
 * @experimental
 */
export interface DashboardScimOptions {
  /** The bearer token the identity provider presents. At least 32 characters. One of this or `tokenSha256`. */
  token?: string;
  /** The SHA-256 of the token, as 64 hex digits, so the configuration need not hold the token. */
  tokenSha256?: string;
  /** Where users and groups are kept. Default in memory: the identity provider must push again after a restart. */
  store?: ScimDirectoryStore;
  /** Most users. Default 10000. */
  maxUsers?: number;
  /** Most groups. Default 1000. */
  maxGroups?: number;
  /** Most members in one group. Default 10000. */
  maxMembers?: number;
}

/**
 * One provisioned person as the directory keeps it.
 * @experimental
 */
export interface ScimUserRecord {
  id: string;
  userName: string;
  externalId?: string;
  displayName?: string;
  name?: { formatted?: string; givenName?: string; familyName?: string };
  emails?: string[];
  active: boolean;
  /** Epoch ms. */
  created: number;
  lastModified: number;
  version: number;
}

/**
 * One provisioned group.
 * @experimental
 */
export interface ScimGroupRecord {
  id: string;
  displayName: string;
  externalId?: string;
  /** User ids. */
  members: string[];
  created: number;
  lastModified: number;
  version: number;
}

/**
 * Where the SCIM directory is persisted. The directory keeps its working copy in memory and
 * writes every change through; `version` lets several dashboards share one store and notice
 * each other's writes.
 * @experimental
 */
export interface ScimDirectoryStore {
  load(): Promise<{ users: ScimUserRecord[]; groups: ScimGroupRecord[] }>;
  put(kind: "user", record: ScimUserRecord): Promise<void>;
  put(kind: "group", record: ScimGroupRecord): Promise<void>;
  remove(kind: "user" | "group", id: string): Promise<void>;
  /** A token that changes whenever anybody writes; absent for a store only this process writes. */
  version?(): Promise<string>;
  close?(): Promise<void>;
}

/** Who is looking at the dashboard, as far as the configured authentication can say. */
export interface DashboardIdentity {
  /** A name for people to read: a username, an email, a subject. `""` when the mode names nobody. */
  name: string;
  role: DashboardRole;
  /** How they got in. */
  via: "none" | "basic" | "token" | "authorize" | "oidc" | "forward-auth" | "saml";
  /**
   * The tenants this person may read, when they are bound to some. Absent: every tenant, as
   * before tenants existed. Present: every read, every aggregate, the live feed and the Fleet
   * screen hold only these tenants' data.
   */
  tenants?: readonly string[];
}

/**
 * One access decision, for an audit trail.
 *
 * `login` and `logout` are single sign-on sessions starting and ending; `login-failed` is a
 * sign-in the dashboard refused (a bad token signature, a group that maps to no role, a
 * wrong password); `denied` is a signed-in person reaching for a control their role does
 * not include.
 */
export interface DashboardAccessEvent {
  kind: "login" | "logout" | "login-failed" | "denied";
  /** ISO-8601. */
  at: string;
  /** The socket peer. */
  address: string;
  /** Present when the dashboard could tell who it was. */
  identity?: DashboardIdentity;
  /** For `login-failed` and `denied`: why, in a sentence. */
  reason?: string;
  /** For `denied`: the control reached for, or `"savedFilters"`. */
  control?: string;
}

/**
 * What a caller the dashboard will not serve is told.
 *
 * The default, `unauthorized`, is honest: a person who mistyped a password is told so. The
 * others are concealment, not access control: they raise the cost of *finding* the page and
 * do nothing against somebody who holds the credential.
 */
export type DashboardRefusal =
  /** `401` (with `WWW-Authenticate` for Basic), `421` for a wrong host, `403` for the rest. */
  | "unauthorized"
  /** Byte-identical to the answer for a path that does not exist. Not usable with Basic auth. */
  | "not-found"
  /** The connection is destroyed with nothing written. Not usable with Basic auth. */
  | "close"
  /** Send them to your sign-in page. Announces that something is here. */
  | { redirect: string; status?: 302 | 303 | 307 | 308 };

/**
 * Which parts of the dashboard exist on this listener.
 *
 * A section switched off here is withheld on the server: its screen is removed and its API
 * answers 404, so the data never leaves the process. Hiding a screen in `<hackerpot-dashboard>`
 * is cosmetic by comparison. Every section is on unless you say otherwise.
 */
export interface DashboardSections {
  /** KPIs, volume, top detections and offenders. */
  overview?: boolean;
  /**
   * The incident feed and each incident's detail. Off, the captured request itself stays in
   * the process: incidents reaching the other screens carry no body and no header but the
   * User-Agent.
   */
  incidents?: boolean;
  /** Distributions, heatmaps, paths, identities. */
  statistics?: boolean;
  /** Per-address attack timelines. */
  sessions?: boolean;
  /** Fingerprints seen from several addresses. */
  actors?: boolean;
  /** Indicators of compromise and the Prometheus exposition. */
  intel?: boolean;
  /**
   * Every sensor behind the source: status, version, uptime, config hash, and drift between
   * sensors that should match. Shown only when the source can report sensors — a management API
   * or several of them — since an engine in this process has no fleet to describe.
   */
  fleet?: boolean;
  /**
   * The planted-token inventory: each registered honeytoken, where it was planted, whether it
   * has been used and how often. Never the token material. Shown only when the source has a
   * registry: an engine in this process with `honeytokens`, or a management API serving
   * `/honeytokens` to this dashboard's key.
   */
  honeytokens?: boolean;
}

/**
 * What a viewer of this dashboard may *do*, as opposed to what they may see.
 *
 * {@link DashboardSections} withholds data; this withholds powers, and the two are separate
 * questions. Somebody who may read every incident is not automatically somebody who may change
 * what the honeypot does to the next request.
 *
 * **Every control is off unless you turn it on** — the opposite of sections, which are on
 * unless you turn them off. A section reveals something the dashboard already holds; a control
 * reaches back into the engine, to probe it or to change it, so silence has to mean no.
 *
 * These are the deployment's ceiling. A {@link DashboardRole} narrows them per person: a
 * `viewer` gets none of them, an `analyst` the two that only probe, an `admin` all that are
 * granted here. Roles came late and on purpose: they are read from the identity provider's
 * own groups (single sign-on, a forward-auth proxy, your `authorize` hook), never from a user
 * table kept here, so there is still no second copy of your users to disagree with the first.
 * One listener per capability, each with its own `auth`, remains a valid way to split powers.
 */
export interface DashboardControls {
  /**
   * Run a pasted request through the detectors and show what would have happened. A dry run:
   * every detector runs and the decision is real, including the proof guard, but nothing is
   * recorded, nobody's score moves and no response is served.
   */
  testRequest?: boolean;
  /**
   * Replay the incidents this dashboard can already see against a candidate rule set, and
   * show which of them would be answered differently. Reads; changes nothing.
   */
  previewPolicy?: boolean;
  /**
   * Replace the running policy from the page.
   *
   * Requires authentication: with `auth: false` a dashboard refuses to start with this on,
   * loopback or not. Anything that can reach an unauthenticated page could otherwise decide
   * what the honeypot does to every later request, which is a larger power than reading the
   * captured data that page already shows.
   */
  editPolicy?: boolean;
  /**
   * Work incidents from the page: set a status, take or assign one, comment, and acknowledge a
   * page of them at once. Needs {@link DashboardOptions.triage}. Changes the analysts' notes and
   * nothing the honeypot does; an `analyst` may use it.
   */
  triage?: boolean;
  /**
   * Create and remove suppressions: rules that stop matching new incidents alerting. Needs
   * {@link DashboardOptions.triage} and authentication. A suppression never changes detection,
   * scoring or the proof guard, but it does decide what pages somebody, so it is `admin` only.
   */
  suppress?: boolean;
  /**
   * Retire a planted honeytoken from the Honeytokens screen, so it is no longer watched. Like
   * `editPolicy` it changes what the honeypot does to later requests, so it needs
   * authentication and is an `admin` power. Planting stays off the page: a new token's material
   * would have to be shown, and the page never shows material.
   */
  retireHoneytokens?: boolean;
}

/** What is removed from incidents before they reach a browser. */
export interface DashboardRedaction {
  /**
   * Strip credentials: `Authorization`, `Cookie`, API-key and secret-named headers, secret
   * form and JSON fields, and those values wherever a detector quoted them. Default true.
   *
   * On by default even though the page is an operator's: a captured password is a real
   * person's password as often as it is a guess, and a dashboard is screen-shared,
   * screenshotted and left open far more often than a log is read. Turn it off when you
   * need to see what an attacker tried.
   */
  credentials?: boolean;
  /** Show addresses as their `/24` (IPv4) or `/48` (IPv6). Default false. */
  maskIp?: boolean;
}

export interface DashboardOptions {
  /** Port to listen on. Default 9501. Pass 0 for an ephemeral port and read it from `url`. */
  port?: number;
  /**
   * Address to bind. Default `"127.0.0.1"`. Anything else publishes the page, so it requires
   * an explicit `auth` (or an explicit `auth: false`).
   */
  host?: string;
  auth?: DashboardAuth;
  /** How a refused caller is answered. Default `"unauthorized"`. */
  refusal?: DashboardRefusal;
  /** Path the dashboard is served under, e.g. `"/_hackerpot"`. Default `"/"`. */
  basePath?: string;
  /** Shown in the header and the tab title. Default `"hackerpot"`. */
  title?: string;
  /**
   * Which deployment this is. Default the machine's hostname. A dashboard shows one
   * deployment's store; naming it stops a partial picture from looking like a whole one.
   */
  instance?: string;
  /** Links shown in the header: your runbook, your SIEM. */
  links?: ReadonlyArray<{ label: string; href: string }>;
  sections?: DashboardSections;
  /** What a viewer may *do*: probe the engine, or change it. Every control is off by default. */
  controls?: DashboardControls;
  /**
   * Where filters saved on the Incidents screen are kept. In memory by default, so they survive a
   * reload and a change of browser; set `file` to keep them across restarts as well.
   */
  savedFilters?: { file?: string };
  redact?: DashboardRedaction;
  /**
   * `Host` header values to answer, compared without the port. On a loopback bind the
   * loopback names are always allowed and this adds to them; it is what defeats DNS
   * rebinding. On a public bind or mounted, it is enforced when given, so a dashboard behind
   * a reverse proxy answers only to its public name. `"*"` disables the check.
   */
  allowedHosts?: readonly string[];
  /** Client addresses or CIDRs allowed to reach the dashboard at all, checked before auth. */
  allowedClients?: readonly string[];
  /**
   * Slowing down repeated wrong credentials. Default on: after `maxAttempts` (5) failures
   * from one address, further attempts are refused for a delay that doubles from `lockoutMs`
   * (1s) up to `maxLockoutMs` (5 min). `false` switches it off.
   */
  authThrottle?: { maxAttempts?: number; lockoutMs?: number; maxLockoutMs?: number } | false;
  /** Concurrent live-feed viewers. Default 16; past it the stream answers 503. */
  maxClients?: number;
  /** Incidents per second pushed to each viewer. Default 100; the surplus is counted and skipped. */
  maxEventsPerSecond?: number;
  /**
   * Show actors whose label sets `hideFromFeed`. Default false.
   *
   * Muting applies to the live pane and nowhere else: a hidden actor is still detected,
   * scored, recorded, counted in the statistics and returned by the incident listings. It
   * keeps a known constant source — your uptime checker, a contracted scanner — from
   * scrolling the requests that matter off the screen.
   */
  showHiddenActors?: boolean;
  /** Where "now" comes from: the stream's rate window and the credential throttle. Default the system clock. */
  clock?: Clock;
  /** Called with failures the dashboard absorbs: a source that is down, a viewer's socket error. */
  onError?: (error: unknown) => void;
  /**
   * Where changes made from the page are recorded: a policy applied with `editPolicy`, with
   * the viewer it was attributed to and the rules. Reads and previews are not recorded.
   */
  operatorLog?: OperatorLog;
  /**
   * Controlled policy changes for the engine this dashboard shows: the Policy screen's history,
   * diffs, rollback and proposals, and what `editPolicy` does (a version, or a proposal when
   * approval is required). Only for an engine in this process: a dashboard reading another
   * process's management API would attribute every approval to its own key, so it leaves
   * these to that API and the `hackerpot policy` commands. See `PolicyChanges`.
   */
  policyChanges?: PolicyChanges;
  /**
   * Called with every sign-in, sign-out, refused sign-in and refused control, naming who when
   * the authentication can. For an audit trail. A throwing callback is ignored.
   */
  onAccess?: (event: DashboardAccessEvent) => void;
  /**
   * Incident triage: statuses, owners and comment threads on the Incidents screen, the
   * Suppressions screen, and the noisy-detectors panel. Reading needs only this; changing
   * anything also needs the `triage` or `suppress` control. Share one service with the
   * management API so both surfaces see the same records. See `TriageService`.
   */
  triage?: TriageService;
  /**
   * Explicit cases: the Cases screen, with response-time countdowns, timelines, merge and split.
   * Reading needs only the service (and the Incidents section); every write needs the `triage`
   * control, like the triage writes it sits beside. Share one service with the management API.
   * @experimental
   */
  cases?: CaseService;
  /**
   * SCIM 2.0 provisioning, for single sign-on: see {@link DashboardScimOptions}. Needs `auth`
   * to be `oidc`, `saml` or `forwardAuth`.
   * @experimental
   */
  scim?: DashboardScimOptions;
}

/**
 * Options for `createDashboardHandler`: the listener options without the socket, and `auth`
 * required. Mounted, there is no bind address to inspect, so nothing is assumed about who
 * can reach it.
 */
export type DashboardHandlerOptions = Omit<DashboardOptions, "port" | "host"> & { auth: DashboardAuth };

/** The dashboard as a request handler for a server you already have. */
export interface DashboardRequestHandler {
  (request: IncomingMessage, response: ServerResponse): void;
  /** Live-feed viewers currently connected. */
  readonly clients: number;
  /** Ends every stream and unsubscribes from the source. Does not close your server. */
  close(): Promise<void>;
}

/** A running dashboard with a listener of its own. */
export interface DashboardServer {
  /** The address to open, with the port actually bound. */
  readonly url: string;
  readonly port: number;
  readonly host: string;
  readonly clients: number;
  /**
   * Swaps the token, the basic-auth password or the OIDC client secret in place, keeping every
   * open stream and signed-in session. False when this auth mode has no such credential.
   */
  rotateCredentials(credentials: { token?: string; password?: string; clientSecret?: string }): boolean;
  /**
   * Refused SAML sign-ins, refused SCIM requests and sign-ins the SCIM directory refused, by
   * `<kind>:<reason>`, since start. For `hackerpot_dashboard_refusals_total`.
   * @experimental
   */
  refusalCounts(): Record<string, number>;
  /** Stops listening, drops every stream, unsubscribes. Idempotent. */
  close(): Promise<void>;
}

/** What the page, and an embedded element, are told about the dashboard they are showing. */
export interface DashboardBootstrap {
  /** Where the API lives, relative to the origin. `""` for a root mount. */
  base: string;
  title: string;
  instance: string;
  /** The package version the handler runs, so an embedded element can detect version skew. */
  version: string;
  sections: Required<DashboardSections>;
  /** What this viewer may do. Every control is off unless the deployment turned it on. */
  controls: Required<DashboardControls>;
  links: Array<{ label: string; href: string }>;
  /** Where the data comes from, e.g. `"this process"` or `"management API at http://10.0.0.5:9500"`. */
  source: string;
  /** True when triage is configured, so the page shows statuses and the Suppressions screen. */
  triage?: boolean;
  /** True when case management is configured, so the page shows the Cases screen. @experimental */
  cases?: boolean;
  /**
   * False when the dashboard has no policy history to show (it reads another process, or was
   * started without one), so the page says so instead of asking for one and logging a 404.
   */
  policyHistory?: boolean;
  redaction: Required<DashboardRedaction>;
  /**
   * Who is looking, when the authentication names them, and how to sign out. Absent when the
   * mode names nobody. `csrf` is the token a single sign-on session's writes must carry in
   * `x-hackerpot-csrf`.
   */
  viewer?: { name: string; role: DashboardRole; signOut?: string; csrf?: string; tenants?: string[] };
}
