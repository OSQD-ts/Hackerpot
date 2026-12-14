import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { hostname } from "node:os";
import type { Socket } from "node:net";
import { IpAllowlist } from "../allowlist.js";
import { systemClock, type Clock } from "../internal/clock.js";
import { TtlLru } from "../internal/lru.js";
import { hardenHttpServer } from "../internal/http-hardening.js";
import { maskIp, redactIncident } from "../management/redact.js";
import type { DashboardControls } from "./types.js";
import type { RequestFacts } from "../detectors/types.js";
import { readBody } from "../internal/http.js";
import { parseRequest } from "../explain.js";
import { candidatePolicy, parseRules, previewPolicy } from "./preview.js";
import { FeedCounts, type CountsSnapshot } from "./counts.js";
import { MAX_COUNTED_TENANTS } from "../tenancy.js";
import { cleanSavedFilter, SavedFilterStore } from "./saved-filters.js";
import { createAccessGate, validateAccess, type Admission, type DashboardCredentialRotation } from "./access.js";
import { handleScim, MemoryScimStore, ScimDirectory, scimError, scimTokenDigest, scimTokenMatches, type DirectoryChange } from "./scim.js";
import { controlsFor, mayWriteShared } from "./roles.js";
import { caseSubject, caseTenant, incidentSubject, TriageError, TriageService, type TriageScope, type TriageSubject } from "../triage/service.js";
import { honeytokenInScope } from "../honeytokens/types.js";
import { handleCaseRoute } from "../management/case-routes.js";
import type { CaseFile } from "../triage/cases.js";
import { isTriageStatus, TRIAGE_LIMITS, type Suppression, type TriageQuery, type TriageRecord, type TriageSummary } from "../triage/types.js";
import { dashboardActor, handleDashboardPolicy, isPolicyChangePath, isPolicyChangeWrite } from "./policy-changes.js";
import { draftSpec } from "../policy/spec.js";
import { summarizeVersion } from "../management/policy-routes.js";

/** The chips this dashboard draws, and so the ones a filter may be saved with: the response classes. */
const FILTER_CHIPS: ReadonlySet<string> = new Set(["all", "decoy", "time cost", "block", "protocol capture", "silent 404"]);

// Re-exported where it has always lived, so callers and tests keep their import.
export { maskIp };
import type { Incident } from "../management/types.js";
import { VERSION } from "../version.js";
import { renderDashboardPage } from "./page.js";
import { toDashboardSource, type DashboardSource, type DashboardSourceLike } from "./source.js";
import { mergedSource, type FleetReport } from "./merged.js";
import type {
  DashboardAccessEvent,
  DashboardAuth,
  DashboardBootstrap,
  DashboardHandlerOptions,
  DashboardOptions,
  DashboardRedaction,
  DashboardRefusal,
  DashboardRequestHandler,
  DashboardScimOptions,
  DashboardSections,
  DashboardServer,
  ScimDirectoryStore,
} from "./types.js";

/**
 * The operator dashboard, served by the library. Adapted from bothandlerjs.
 *
 * Three ways to run the same page:
 *
 * - `startDashboard(source)` on a listener of its own: loopback by default, the page at `/`.
 * - `createDashboardHandler(source, { basePath, auth })` mounted on a server you already run.
 * - `<hackerpot-dashboard src="/_hackerpot">` from `@osqd/hackerpot/element`, dropped into
 *   an admin page of yours and backed by a mounted handler.
 *
 * And two kinds of source behind any of them: this process (an engine, a management server,
 * a store) or another HackerPot's management API, which is how `hackerpot dashboard` runs the
 * page as a service beside the stack.
 *
 * Everything on the page is attacker-written text: paths, User-Agents, request bodies, shell
 * commands captured by the protocol honeypots. The page therefore never assembles HTML from
 * data, runs under a nonce CSP with `default-src 'none'`, and sends no CORS headers.
 */

export class DashboardConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DashboardConfigError";
  }
}

/**
 * Beside the management API's 9500, and deliberately not bothandlerjs's 9674: a deployment
 * running both libraries should get both dashboards without editing a port.
 */
const DEFAULT_PORT = 9501;
const DEFAULT_HOST = "127.0.0.1";
const HEARTBEAT_MS = 15_000;
const DEFAULT_EVENTS_PER_SECOND = 100;
/** A viewer stuck this long, or this far behind, is disconnected; its browser reconnects. */
const LAG_LIMIT_MS = 20_000;
const LAG_DROP_LIMIT = 5_000;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost", "[::1]"]);
const MOUNTED = "a server of your own";
const PREVIEW_INCIDENTS = 1000;

/** The only paths that accept a POST, and then only when their control is granted. */
const CONTROL_PATHS = new Set(["/api/test", "/api/policy/preview", "/api/policy/apply"]);

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Most incidents one listing may return. The page asks for its analytics window, never the whole store. */
const MAX_LIST_LIMIT = 5_000;
/**
 * Narrowed sources kept for tenant-bound viewers, one per distinct set of tenants. The sets come
 * from the configured role and tenant mappings, never from a request, so a handful is usual;
 * past the cap the least recently used is closed and rebuilt when next needed.
 */
const MAX_TENANT_SOURCES = 64;

/** Several viewers' counts as one: totals summed, the earliest instant, the series merged by minute. */
function mergeCounts(parts: readonly CountsSnapshot[]): CountsSnapshot {
  let total = 0;
  let oldest: number | undefined;
  const series = new Map<number, number>();
  for (const part of parts) {
    total += part.total;
    if (part.oldest !== undefined) oldest = oldest === undefined ? part.oldest : Math.min(oldest, part.oldest);
    for (const entry of part.series) series.set(entry.at, (series.get(entry.at) ?? 0) + entry.total);
  }
  return { total, oldest, series: [...series.entries()].sort(([a], [b]) => a - b).map(([at, count]) => ({ at, total: count })) };
}

/**
 * Headers on every response. `no-store` because a cached dashboard is a cached evidence
 * trail; `DENY` because a page like this has no business inside somebody else's frame;
 * `no-referrer` because a token can be in the query.
 */
const SECURITY_HEADERS: Record<string, string> = {
  "cache-control": "no-store, max-age=0",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
};

interface Stream {
  response: ServerResponse;
  /** The viewer's tenants, when they are bound to some: the feed then carries only theirs. */
  tenants: ReadonlySet<string> | undefined;
  lagging: boolean;
  laggingSince: number;
  dropped: number;
  windowStart: number;
  windowCount: number;
  skipped: number;
}

interface Dashboard {
  serve(request: IncomingMessage, response: ServerResponse): void;
  readonly clients: number;
  close(): Promise<void>;
  rotateCredentials(credentials: DashboardCredentialRotation): boolean;
  refusalCounts(): Record<string, number>;
}

function buildDashboard(sourceLike: DashboardSourceLike, options: DashboardOptions, host: string | undefined): Dashboard {
  const mounted = host === undefined;
  const clock = options.clock ?? systemClock;
  const source: DashboardSource = toDashboardSource(sourceLike);
  const basePath = normalizeBase(options.basePath ?? "/");
  const auth = validateAuth(options.auth, host ?? MOUNTED);
  const refusal = validateRefusal(options.refusal ?? "unauthorized", auth);
  const allowedHosts = mounted ? resolveMountedHosts(options.allowedHosts) : resolveAllowedHosts(host, options.allowedHosts);
  const allowedClients = validateClients(options.allowedClients);
  const throttle = createAuthThrottle(options.authThrottle, options.clock ?? systemClock);
  const sections = resolveSections(options.sections);
  // The Fleet screen needs a source that can say what sensor is behind it. One remote sensor is a
  // fleet of one: still worth its version, uptime and config hash on screen.
  const fleetOf: (() => Promise<FleetReport>) | undefined =
    source.fleet !== undefined ? () => (source.fleet as () => Promise<FleetReport>)() : source.sensor !== undefined ? singleFleet(source) : undefined;
  sections.fleet = sections.fleet && fleetOf !== undefined;
  // Like the fleet: the screen exists only where the source has a registry to read.
  sections.honeytokens = sections.honeytokens && source.honeytokens !== undefined;
  const controls = resolveControls(options.controls, auth, options.triage !== undefined);
  const triage = options.triage;
  const cases = options.cases;
  const redaction: Required<DashboardRedaction> = { credentials: options.redact?.credentials !== false, maskIp: options.redact?.maskIp === true };
  const maxClients = Math.max(1, options.maxClients ?? 16);
  const maxEventsPerSecond = Math.max(0, options.maxEventsPerSecond ?? DEFAULT_EVENTS_PER_SECOND);
  const showHiddenActors = options.showHiddenActors === true;
  const onError = options.onError ?? (() => undefined);
  const saved = new SavedFilterStore(options.savedFilters?.file, (message) => onError(new Error(message)), FILTER_CHIPS);
  const onAccess = options.onAccess;
  const emitAccess = (event: Omit<DashboardAccessEvent, "at">): void => {
    if (onAccess === undefined) return;
    try {
      onAccess({ ...event, at: new Date(clock.now()).toISOString() });
    } catch {
      /* an audit hook that throws must not take the dashboard with it */
    }
  };
  // Refusals the metrics count: SAML sign-ins, SCIM requests, sign-ins the directory turned
  // away. Keys are `<kind>:<reason>` from fixed vocabularies, so the map stays small.
  const refusals = new Map<string, number>();
  const countRefusal = (kind: string, reason: string): void => {
    const key = `${kind}:${reason}`;
    if (refusals.has(key) || refusals.size < 64) refusals.set(key, (refusals.get(key) ?? 0) + 1);
  };
  // SCIM provisioning: the directory sign-in consults, and the endpoint that fills it.
  const scim = resolveScim(options.scim, auth);
  let endSessions: (ids: ReadonlySet<string>) => number = () => 0;
  const directory =
    scim === undefined
      ? undefined
      : new ScimDirectory(scim.store, scim.limits, clock, onError, (affected) => {
          endSessions(new Set(affected));
        });
  // Who is asking, in every mode: the older ones name an admin, as they always meant; single
  // sign-on and forward auth bring a role from the identity provider. See access.ts.
  const gate = createAccessGate(auth, {
    base: basePath === "/" ? "" : basePath,
    clock,
    securityHeaders: SECURITY_HEADERS,
    onError,
    failed: (address) => throttle.failed(address),
    emit: emitAccess,
    directory,
    refused: countRefusal,
  });
  endSessions = (ids) => gate.endSessions?.(ids) ?? 0;
  /** A SCIM change: the sessions it ends, and the operator log entry naming both. */
  const scimChanged = (change: DirectoryChange): void => {
    const ended = change.affected.length > 0 ? endSessions(new Set(change.affected)) : 0;
    options.operatorLog?.record({ actor: "scim", action: change.action, target: change.target, detail: { ...change.detail, ...(ended > 0 ? { sessionsEnded: ended } : {}) } });
  };

  const bootstrap: DashboardBootstrap = {
    base: basePath === "/" ? "" : basePath,
    title: options.title ?? "hackerpot",
    instance: options.instance ?? hostname(),
    version: VERSION,
    sections,
    controls,
    links: (options.links ?? []).map((link) => ({ label: String(link.label), href: String(link.href) })),
    source: source.description,
    redaction,
    triage: triage !== undefined,
    cases: cases !== undefined,
    policyHistory: options.policyChanges !== undefined,
  };
  const page = renderDashboardPage(bootstrap);
  const bootstrapJson = JSON.stringify(bootstrap);

  /**
   * What one viewer reads. An unbound viewer reads the source; a viewer bound to tenants reads
   * the source's `forTenants` copy, cached per set of tenants. A source with no `forTenants`
   * cannot be narrowed, so such a viewer gets `undefined` and is refused, never shown it whole.
   */
  const tenantSources = new Map<string, { source: DashboardSource; fleet: (() => Promise<FleetReport>) | undefined }>();
  const viewFor = (admission: Admission): { source: DashboardSource; fleet: (() => Promise<FleetReport>) | undefined } | undefined => {
    const tenants = admission.identity.tenants;
    if (tenants === undefined) return { source, fleet: fleetOf };
    if (source.forTenants === undefined) return undefined;
    const key = [...tenants].sort().join(",");
    let view = tenantSources.get(key);
    if (view !== undefined) {
      tenantSources.delete(key);
      tenantSources.set(key, view);
      return view;
    }
    const narrowed = source.forTenants(tenants);
    view = {
      source: narrowed,
      fleet: narrowed.fleet !== undefined ? () => (narrowed.fleet as () => Promise<FleetReport>)() : narrowed.sensor !== undefined ? singleFleet(narrowed) : undefined,
    };
    tenantSources.set(key, view);
    if (tenantSources.size > MAX_TENANT_SOURCES) {
      const [oldestKey, oldest] = tenantSources.entries().next().value as [string, { source: DashboardSource }];
      tenantSources.delete(oldestKey);
      oldest.source.close?.().catch(onError);
    }
    return view;
  };

  /**
   * The bootstrap as one viewer gets it: the controls their role may use, and who they are.
   * A viewer the mode does not name, holding every granted control, gets the shared one, so a
   * deployment without roles renders its page once, as it always did.
   */
  const viewerBootstrap = (admission: Admission): DashboardBootstrap | undefined => {
    const { identity, session } = admission;
    const named = identity.name !== "" || identity.via === "oidc" || identity.via === "saml" || identity.via === "forward-auth";
    if (!named && identity.role === "admin") return undefined;
    const viewer: NonNullable<DashboardBootstrap["viewer"]> = { name: identity.name, role: identity.role };
    if (gate.signOutPath !== undefined) viewer.signOut = gate.signOutPath;
    if (session !== undefined) viewer.csrf = session.csrf;
    if (identity.tenants === undefined) return { ...bootstrap, controls: controlsFor(identity.role, controls), viewer };
    // A tenant-bound viewer's page names only what they may read: the narrowed source's own
    // description (never the full list of sensors), no section their source cannot fill, and
    // none of the controls that act on the whole engine. Triage, suppressions and planted
    // tokens are kept per tenant, so those controls stay as the role grants them, acting on
    // the viewer's own tenants' records only.
    viewer.tenants = [...identity.tenants];
    const view = viewFor(admission);
    return {
      ...bootstrap,
      source: view?.source.description ?? "",
      sections: { ...bootstrap.sections, fleet: bootstrap.sections.fleet && view?.fleet !== undefined },
      controls: { ...controlsFor(identity.role, controls), testRequest: false, editPolicy: false },
      // Cases are shared by every tenant until they are filtered by theirs, so the screen is not offered.
      cases: false,
      viewer,
    };
  };

  const shape = (incident: Incident): Incident => {
    let shaped = redaction.credentials ? redactIncident(incident) : incident;
    if (redaction.maskIp) shaped = { ...shaped, ip: maskIp(shaped.ip) };
    // With the incidents section off, what the other screens still need (path, detections,
    // scores, the User-Agent for the identity charts) is sent, and the captured request is
    // not: no body, and no header but the User-Agent. Withholding a section has to mean the
    // data does not leave the process, not that one route stops answering.
    if (!sections.incidents) {
      const userAgent = shaped.headers["user-agent"];
      const { body: _body, ...rest } = shaped;
      shaped = { ...rest, headers: userAgent === undefined ? {} : { "user-agent": userAgent } };
    }
    return shaped;
  };

  // Counted apart from the incidents themselves: the list the page holds is bounded by
  // retention, by its page size and by what the live feed has dropped, so its length answers
  // "how many rows are here" and never "how many happened".
  const counts = new FeedCounts({ clock });
  /**
   * The same counts per tenant, so a tenant-bound viewer's tally holds only its own incidents.
   * Tenants come from the sensors' stamps, not from requests; bounded all the same.
   */
  const tenantCounts = new Map<string, FeedCounts>();

  const anyControl = controls.testRequest || controls.previewPolicy || controls.editPolicy || controls.triage || controls.suppress || controls.retireHoneytokens;

  /** Triage records as a browser gets them: with addresses masked when the page masks them. */
  const shapeRecord = <T extends TriageRecord | TriageSummary>(record: T): T => {
    if (!redaction.maskIp) return record;
    const shaped = { ...record };
    if (shaped.ip !== undefined) shaped.ip = maskIp(shaped.ip);
    // `case:ip:…` and a tenant's `case@<tenant>:ip:…` alike.
    const caseIp = /^(case(?:@[^:]+)?:ip:)(.*)$/.exec(shaped.target);
    if (caseIp !== null) shaped.target = `${caseIp[1]}${maskIp(caseIp[2]!)}`;
    return shaped;
  };
  /**
   * A case as a masked page gets it: implicit `ip:` members masked, and addresses in the title,
   * the rule key and the timeline (a rule names its case after the source) masked where they are
   * IPv4 or one of the case's own members.
   */
  const shapeCase = (record: CaseFile): CaseFile => {
    if (!redaction.maskIp) return record;
    const known = record.cases.filter((member) => member.startsWith("ip:")).map((member) => member.slice(3));
    const scrub = (text: string): string => {
      let out = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (address) => maskIp(address));
      for (const address of known) if (address.includes(":")) out = out.split(address).join(maskIp(address));
      return out;
    };
    const shaped: CaseFile = {
      ...record,
      title: scrub(record.title),
      cases: record.cases.map((member) => (member.startsWith("ip:") ? `ip:${maskIp(member.slice(3))}` : member)),
      timeline: record.timeline.map((entry) => (entry.detail !== undefined ? { ...entry, detail: scrub(entry.detail) } : entry)),
    };
    if (record.key !== undefined) shaped.key = scrub(record.key);
    return shaped;
  };
  const shapeRule = (rule: Suppression): Suppression => (redaction.maskIp && rule.address !== undefined ? { ...rule, address: maskIp(rule.address) } : rule);

  const streams = new Set<Stream>();
  let nextId = 0;
  let unsubscribe: (() => void) | undefined;
  let heartbeat: ReturnType<typeof setInterval> | undefined;

  function writeFrame(stream: Stream, frame: string, droppable: boolean): void {
    if (stream.lagging && droppable) {
      stream.dropped += 1;
      return;
    }
    if (stream.response.write(frame) || stream.lagging) return;
    stream.lagging = true;
    stream.laggingSince = clock.now();
    stream.response.once("drain", () => {
      stream.lagging = false;
      if (stream.dropped === 0) return;
      const dropped = stream.dropped;
      stream.dropped = 0;
      stream.response.write(frameFor("lagged", { dropped }));
    });
  }

  /** Subscribed only while somebody watches, so an idle dashboard holds no remote connection. */
  function ensureSubscribed(): void {
    if (unsubscribe !== undefined) return;
    unsubscribe = source.subscribe((incident) => {
      // Counted before the mute below, because a muted actor still happened: hiding a known
      // constant source from the pane must not also delete it from the tally somebody reads
      // to decide whether the pane is quiet.
      const at = Date.parse(incident.timestamp);
      counts.record(Number.isNaN(at) ? clock.now() : at);
      const tenant = incident.sensor?.tenant;
      if (tenant !== undefined) {
        let perTenant = tenantCounts.get(tenant);
        if (perTenant === undefined && tenantCounts.size < MAX_COUNTED_TENANTS) {
          perTenant = new FeedCounts({ clock });
          tenantCounts.set(tenant, perTenant);
        }
        perTenant?.record(Number.isNaN(at) ? clock.now() : at);
      }
      // A labelled actor marked `hideFromFeed` is muted here and only here. It is still
      // detected, scored, recorded, counted and listed — this is the pane somebody watches,
      // and a known constant source scrolling through it hides the requests that matter.
      if (incident.actor?.hidden === true && !showHiddenActors) return;
      const frame = frameFor("incident", shape(incident), ++nextId);
      const now = clock.now();
      for (const stream of streams) {
        // A tenant-bound viewer's feed carries only its tenants' incidents; an incident with no
        // tenant is nobody's to show them.
        if (stream.tenants !== undefined && (tenant === undefined || !stream.tenants.has(tenant))) continue;
        if (stream.lagging && (now - stream.laggingSince > LAG_LIMIT_MS || stream.dropped > LAG_DROP_LIMIT)) {
          stream.response.end();
          streams.delete(stream);
          continue;
        }
        if (maxEventsPerSecond > 0) {
          if (now - stream.windowStart >= 1000) {
            if (stream.skipped > 0) writeFrame(stream, frameFor("skipped", { skipped: stream.skipped }), false);
            stream.windowStart = now;
            stream.windowCount = 0;
            stream.skipped = 0;
          }
          if (stream.windowCount >= maxEventsPerSecond) {
            stream.skipped += 1;
            continue;
          }
          stream.windowCount += 1;
        }
        writeFrame(stream, frame, true);
      }
    });
    heartbeat = setInterval(() => {
      for (const stream of streams) writeFrame(stream, ": heartbeat\n\n", false);
    }, HEARTBEAT_MS);
    heartbeat.unref();
  }

  function releaseIfIdle(): void {
    if (streams.size > 0) return;
    unsubscribe?.();
    unsubscribe = undefined;
    if (heartbeat !== undefined) clearInterval(heartbeat);
    heartbeat = undefined;
  }

  function openStream(request: IncomingMessage, response: ServerResponse, tenants: readonly string[] | undefined, description: string): void {
    if (streams.size >= maxClients) {
      sendJson(response, 503, { error: `this dashboard already has ${maxClients} live viewers` });
      return;
    }
    response.writeHead(200, { ...SECURITY_HEADERS, "content-type": "text/event-stream; charset=utf-8", connection: "keep-alive", "x-accel-buffering": "no" });
    const stream: Stream = { response, tenants: tenants === undefined ? undefined : new Set(tenants), lagging: false, laggingSince: 0, dropped: 0, windowStart: clock.now(), windowCount: 0, skipped: 0 };
    streams.add(stream);
    ensureSubscribed();
    response.write(`retry: 3000\n\n${frameFor("hello", { version: VERSION, source: description })}`);
    const close = (): void => {
      streams.delete(stream);
      releaseIfIdle();
    };
    request.on("close", close);
    response.on("error", (err) => {
      onError(err);
      close();
    });
  }

  async function route(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const url = new URL(request.url ?? "/", "http://dashboard.invalid");
    const path = routeOf(url.pathname, basePath, mounted);
    const peer = request.socket.remoteAddress ?? "";

    // Before authentication: these ask whether the request was addressed to this server by
    // something allowed to address it, which credentials cannot settle.
    if (allowedClients !== undefined && !allowedClients.allows(peer)) {
      refuse(request, response, refusal, () => sendText(response, 403, "403 forbidden\n\nThis dashboard answers only the client addresses it was configured for.\n"));
      return;
    }
    const locked = throttle.check(peer);
    if (locked !== undefined) {
      refuse(request, response, refusal, () => {
        response.writeHead(429, { ...SECURITY_HEADERS, "content-type": "text/plain; charset=utf-8", "retry-after": String(Math.ceil(locked / 1000)) });
        response.end("429 too many attempts\n");
      });
      return;
    }
    if (!hostAllowed(request, allowedHosts)) {
      refuse(request, response, refusal, () => sendText(response, 421, "421 misdirected request\n\nThis dashboard answers only the host names it was configured for. Add yours with `allowedHosts`.\n"));
      return;
    }
    // SCIM is called by the identity provider's servers with a bearer token, which a browser
    // never attaches on its own, so there is no cross-site request to forge and it answers
    // before the same-origin check. Every refusal counts toward the throttle above.
    if (path !== undefined && (path === "/scim/v2" || path.startsWith("/scim/v2/"))) {
      if (directory === undefined || scim === undefined) {
        sendText(response, 404, "404 not found\n");
        return;
      }
      if (!scimTokenMatches(request, scim.digest)) {
        throttle.failed(peer);
        countRefusal("scim", "token");
        if (request.headers.authorization !== undefined) emitAccess({ kind: "login-failed", address: peer, reason: "a wrong SCIM token" });
        response.setHeader("www-authenticate", 'Bearer realm="hackerpot scim"');
        scimError(response, SECURITY_HEADERS, 401, "a valid bearer token is required");
        return;
      }
      throttle.succeeded(peer);
      await handleScim(request, response, url, path.slice("/scim/v2".length), { directory, root: `${basePath === "/" ? "" : basePath}/scim/v2`, securityHeaders: SECURITY_HEADERS, changed: scimChanged });
      if (response.statusCode >= 400) countRefusal("scim", String(response.statusCode));
      return;
    }
    // The SAML ACS is posted to by the identity provider's page, from its origin: the sign-in
    // state cookie and the signed response are what protect it, not the origin.
    if (request.method !== undefined && UNSAFE_METHODS.has(request.method) && !isSameOrigin(request) && !(path !== undefined && gate.crossSitePaths?.has(path))) {
      refuse(request, response, refusal, () => sendText(response, 403, "403 cross-site request\n"));
      return;
    }

    // The sign-in routes answer the not-yet-signed-in, so they come before authentication.
    if (path?.startsWith("/auth/") && (await gate.route(path, request, response, url, peer))) return;

    const admission = await gate.authenticate(request, url, peer);
    if (admission) throttle.succeeded(peer);
    else if (gate.countsFailure(peer)) throttle.failed(peer);
    if (!admission) {
      // A browser opening the page without a session is sent to sign in; everything else
      // gets the configured refusal, so the API cannot be mapped by whoever is not signed in.
      if (gate.loginPath !== undefined && refusal === "unauthorized" && path === "/" && (request.method === "GET" || request.method === "HEAD")) {
        response.writeHead(302, { ...SECURITY_HEADERS, location: gate.loginPath });
        response.end();
        return;
      }
      refuse(request, response, refusal, () => {
        const headers: Record<string, string> = { ...SECURITY_HEADERS, "content-type": "text/plain; charset=utf-8" };
        if (auth !== false && "username" in auth) headers["www-authenticate"] = 'Basic realm="hackerpot dashboard", charset="UTF-8"';
        response.writeHead(401, headers);
        response.end("401 unauthorized\n");
      });
      return;
    }

    if (path === undefined) {
      sendText(response, 404, "404 not found\n");
      return;
    }
    const viewer = admission.identity.name;
    const allowed = controlsFor(admission.identity.role, controls);
    const denied = (control: string): void => {
      emitAccess({ kind: "denied", address: peer, identity: admission.identity, control, reason: `the ${admission.identity.role} role does not include it` });
      sendJson(response, 403, { error: `your role (${admission.identity.role}) does not include the ${control} control on this dashboard` });
    };
    // What this viewer reads. Every read below goes through `view.source`, never `source`, so a
    // tenant-bound viewer's answers are computed from their tenants' data alone.
    const view = viewFor(admission);
    if (view === undefined) {
      emitAccess({ kind: "denied", address: peer, identity: admission.identity, reason: "the dashboard's source cannot be limited to a tenant" });
      sendJson(response, 403, { error: "you are bound to tenants, and this dashboard's source cannot be limited to a tenant's data" });
      return;
    }
    const bound = admission.identity.tenants !== undefined;
    /** The viewer's tenants as the triage service and the registry filter take them. */
    const scope: TriageScope = admission.identity.tenants === undefined ? undefined : new Set(admission.identity.tenants);
    // A single sign-on session's writes carry the token the page was handed, on top of the
    // same-origin check above and the session cookie's SameSite=Lax.
    if (request.method !== undefined && UNSAFE_METHODS.has(request.method) && !gate.csrfOk(request, admission)) {
      sendJson(response, 403, { error: "this request is missing the page's CSRF token; reload the page" });
      return;
    }
    // The controls: each a POST, each refused unless the deployment granted it. Every unsafe
    // method already required a same-origin request above, so a page on another origin cannot
    // reach these even while carrying a viewer's credentials.
    // Saved filters: part of the Incidents screen, so they go with it. Not behind a control: a
    // saved filter changes what one screen shows and nothing about what happens to any request,
    // and the unsafe-method check above already keeps other pages out.
    if (path === "/api/filters") {
      if (!sections.incidents) return sectionOff(response, "incidents");
      // Saved filters are one list shared by every viewer, and a filter's name or query can say
      // something about the data it was written against, so tenant-bound viewers neither see
      // the shared list nor write to it.
      if (bound) {
        if (request.method === "GET" || request.method === "HEAD") return sendJson(response, 200, { filters: [] });
        return sendJson(response, 403, { error: "saved filters are shared by every viewer of this dashboard, so they are not offered to viewers bound to tenants" });
      }
      if (request.method === "GET" || request.method === "HEAD") return sendJson(response, 200, { filters: saved.list() });
      if (request.method !== "POST") return sendJson(response, 405, { error: "use GET or POST" });
      // Shared across every viewer, so a read-only role does not write it.
      if (!mayWriteShared(admission.identity.role)) return denied("savedFilters");
      let payload: { action?: unknown; name?: unknown } | null;
      try {
        payload = JSON.parse((await readBody(request)) ?? "") as typeof payload;
      } catch {
        return sendJson(response, 400, { error: "this endpoint takes a JSON object" });
      }
      if (payload?.action === "delete") {
        if (typeof payload.name !== "string") return sendJson(response, 400, { error: "expected a name naming the filter to delete" });
        saved.delete(payload.name);
      } else {
        const entry = cleanSavedFilter(payload, FILTER_CHIPS);
        if (entry === undefined) return sendJson(response, 400, { error: "expected { name, query, filter }" });
        saved.save(entry);
      }
      return sendJson(response, 200, { filters: saved.list() });
    }

    // Triage. Part of the Incidents screen, so it goes with that section. Reading needs only a
    // configured service; status, owner and comments need the triage control and a role that
    // includes it; suppressions need the suppress control, which only an admin role includes.
    if (path === "/api/triage" || path === "/api/triage/bulk" || path === "/api/suppressions" || path.startsWith("/api/suppressions/") || /^\/api\/incidents\/[^/]+\/(triage|comments)$/.test(path)) {
      if (!sections.incidents) return sectionOff(response, "incidents");
      // Records and suppressions carry their incident's tenant. A tenant-bound viewer reads and
      // writes only their own tenants' (every call below passes `scope`), and incidents are
      // looked up through their narrowed source, so another tenant's incident is not found.
      if (triage === undefined) return sendJson(response, 404, { error: "triage is not configured on this dashboard" });
      const by = viewer !== "" ? viewer : "dashboard";
      const writing = request.method !== "GET" && request.method !== "HEAD";
      const needs = path.startsWith("/api/suppressions") ? "suppress" : "triage";
      if (writing) {
        if (!controls[needs]) return controlOff(response, needs);
        if (!allowed[needs]) return denied(needs);
        if (!(headerValue(request, "content-type") ?? "").startsWith("application/json") && request.method !== "DELETE") {
          return sendJson(response, 415, { error: "this endpoint takes application/json" });
        }
      }
      const body = async (): Promise<unknown> => {
        try {
          return JSON.parse((await readBody(request)) ?? "") as unknown;
        } catch {
          throw new TriageError("this endpoint takes a JSON object");
        }
      };
      try {
        if (path === "/api/triage" && !writing) {
          const query: TriageQuery = { limit: MAX_LIST_LIMIT };
          const status = url.searchParams.get("status");
          if (status !== null && isTriageStatus(status)) query.status = status;
          return sendJson(response, 200, { records: (await triage.list(query, scope)).map(shapeRecord) });
        }
        if (path === "/api/triage/bulk" && request.method === "POST") {
          const payload = (await body()) as { ids?: unknown };
          const patch = TriageService.parsePatch(payload);
          if (!Array.isArray(payload?.ids) || payload.ids.some((id) => typeof id !== "string")) throw new TriageError("expected ids: an array of incident ids");
          if (payload.ids.length > TRIAGE_LIMITS.maxBulk) throw new TriageError(`at most ${TRIAGE_LIMITS.maxBulk} incidents in one change`);
          const subjects: TriageSubject[] = [];
          for (const id of payload.ids as string[]) {
            const incident = await view.source.getIncident(id);
            if (incident !== undefined) subjects.push(incidentSubject(incident));
          }
          if (subjects.length === 0) throw new TriageError("none of those incidents exist", 404);
          return sendJson(response, 200, await triage.bulk(subjects, patch, by, scope));
        }
        if (path === "/api/suppressions") {
          if (!writing) return sendJson(response, 200, { suppressions: (await triage.suppressions(scope)).map(shapeRule) });
          if (request.method === "POST") return sendJson(response, 201, { suppression: shapeRule(await triage.suppress(triage.parseSuppression(await body()), by, scope)) });
        }
        const ruleMatch = /^\/api\/suppressions\/([^/]+)$/.exec(path);
        if (ruleMatch && request.method === "DELETE") {
          const id = decodeSegment(ruleMatch[1]!);
          if (id === undefined || !(await triage.unsuppress(id, by, scope))) throw new TriageError("no suppression with that id", 404);
          return sendJson(response, 200, { removed: id });
        }
        const recordMatch = /^\/api\/incidents\/([^/]+)\/(triage|comments)$/.exec(path);
        if (recordMatch) {
          const id = decodeSegment(recordMatch[1]!);
          // `case:ip:…` and `case:actor:…` ride the same route, so a case is triaged from the
          // incident it was opened on without a second route family.
          let subject: TriageSubject | undefined;
          // A tenant-bound viewer's case is their own tenant's (`case@<tenant>:…`).
          if (id !== undefined && id.startsWith("case:")) subject = caseSubject(id.slice("case:".length), caseTenant(scope));
          else if (id !== undefined) {
            const incident = await view.source.getIncident(id);
            if (incident !== undefined) subject = incidentSubject(incident);
          }
          if (subject === undefined) throw new TriageError("no such incident", 404);
          if (recordMatch[2] === "triage" && !writing) return sendJson(response, 200, { triage: shapeRecord(await triage.get(subject, scope)) });
          if (recordMatch[2] === "triage" && request.method === "PATCH") return sendJson(response, 200, { triage: shapeRecord(await triage.update(subject, TriageService.parsePatch(await body()), by, scope)) });
          if (recordMatch[2] === "comments" && request.method === "POST") {
            const payload = (await body()) as { text?: unknown } | null;
            return sendJson(response, 201, { triage: shapeRecord(await triage.comment(subject, payload?.text, by, scope)) });
          }
        }
        return sendJson(response, 405, { error: "no endpoint here takes that method" });
      } catch (error) {
        if (error instanceof TriageError) return sendJson(response, error.status, { error: error.message });
        onError(error);
        return sendJson(response, 502, { error: `triage could not answer: ${error instanceof Error ? error.message : String(error)}` });
      }
    }

    // Explicit cases: the Cases screen, part of the Incidents section like triage. Reading needs a
    // configured service; every write needs the triage control and a role that includes it.
    if (path === "/api/cases" || /^\/api\/cases\//.test(path)) {
      if (!sections.incidents) return sectionOff(response, "incidents");
      // Cases carry a tenant field but are not yet filtered by it, so tenant-bound viewers
      // neither read nor write them, exactly like the triage records they group.
      if (bound) return sendJson(response, 403, { error: "cases are shared by every tenant of this installation, so they are not offered to viewers bound to tenants" });
      if (cases === undefined) return sendJson(response, 404, { error: "case management is not configured on this dashboard" });
      const writing = request.method !== "GET" && request.method !== "HEAD";
      if (writing) {
        if (!controls.triage) return controlOff(response, "triage");
        if (!allowed.triage) return denied("triage");
        if (!(headerValue(request, "content-type") ?? "").startsWith("application/json")) return sendJson(response, 415, { error: "this endpoint takes application/json" });
      }
      try {
        const answer = await handleCaseRoute(
          {
            method: request.method === "HEAD" ? "GET" : (request.method ?? "GET"),
            path: path.slice("/api".length),
            search: url.searchParams,
            actor: viewer !== "" ? viewer : "dashboard",
            body: async () => {
              try {
                return JSON.parse((await readBody(request)) ?? "") as unknown;
              } catch {
                throw new TriageError("this endpoint takes a JSON object");
              }
            },
            incident: (id) => source.getIncident(id),
            shape: shapeCase,
          },
          cases,
        );
        if (answer === undefined) return sendJson(response, 404, { error: "not found" });
        return sendJson(response, answer.status, answer.body);
      } catch (error) {
        onError(error);
        return sendJson(response, 502, { error: `cases could not answer: ${error instanceof Error ? error.message : String(error)}` });
      }
    }

    // The policy's history, diffs, rollback and proposals: part of the Policy screen, so they
    // go with its controls. Reads need previewPolicy or editPolicy; writes need editPolicy.
    if (isPolicyChangePath(path)) {
      // One policy serves every tenant of the process, so its history is not a bound viewer's to read.
      if (bound) return sendJson(response, 403, { error: "the policy is shared by every tenant of this installation, so its history is not offered to viewers bound to tenants" });
      const method = request.method ?? "GET";
      const writing = isPolicyChangeWrite(method, path);
      if (writing ? !controls.editPolicy : !controls.previewPolicy && !controls.editPolicy) return controlOff(response, writing ? "editPolicy" : "previewPolicy");
      if (writing ? !allowed.editPolicy : !allowed.previewPolicy && !allowed.editPolicy) return denied(writing ? "editPolicy" : "previewPolicy");
      if (options.policyChanges === undefined) {
        sendJson(response, 404, { error: "this dashboard has no policy history: it reads another process, or was started without one; use that process's management API or `hackerpot policy`" });
        return;
      }
      let payload: Record<string, unknown> = {};
      if (method === "POST") {
        try {
          const parsed: unknown = JSON.parse((await readBody(request)) || "{}");
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
          payload = parsed as Record<string, unknown>;
        } catch {
          return sendJson(response, 400, { error: "this endpoint takes a JSON object" });
        }
      } else if (method !== "GET" && method !== "HEAD") {
        return sendJson(response, 405, { error: "use GET, or POST for a change" });
      }
      const answer = await handleDashboardPolicy({ method: method === "HEAD" ? "GET" : method, path, search: url.searchParams, identity: admission.identity, payload }, options.policyChanges);
      return sendJson(response, answer.status, answer.body);
    }

    // Retiring a planted token: a control, admin-only, and only where the source can do it.
    const retireMatch = request.method === "POST" ? /^\/api\/honeytokens\/([A-Za-z0-9_-]{1,64})\/retire$/.exec(path) : null;
    if (retireMatch) {
      if (!sections.honeytokens) return sectionOff(response, "honeytokens");
      if (!controls.retireHoneytokens) return controlOff(response, "retireHoneytokens");
      if (!allowed.retireHoneytokens) return denied("retireHoneytokens");
      if (source.retireHoneytoken === undefined) {
        sendJson(response, 404, { error: "this dashboard reads the registry through a management API, which it may only read; retire the token with the management API or `hackerpot tokens retire`" });
        return;
      }
      // A tenant-bound viewer retires only a token planted for one of their tenants; another
      // tenant's (or an untenanted one) is answered exactly like a token that does not exist.
      if (bound) {
        const held = ((await source.honeytokens?.()) ?? []).find((token) => token.id === retireMatch[1]);
        if (held === undefined || !honeytokenInScope(held, scope)) return sendJson(response, 404, { error: "no honeytoken with that id" });
      }
      const by = viewer !== "" ? viewer : "dashboard";
      const retired = await source.retireHoneytoken(retireMatch[1]!, by);
      if (retired === undefined) return sendJson(response, 404, { error: "no honeytoken with that id" });
      options.operatorLog?.record({ actor: by, action: "honeytokens.retire", target: retired.id, detail: { kind: retired.kind, location: retired.location, fingerprint: retired.fingerprint, uses: retired.uses, via: "dashboard" } });
      return sendJson(response, 200, { honeytoken: retired });
    }

    if (request.method === "POST" && CONTROL_PATHS.has(path)) {
      const raw = await readBody(request);
      let payload: Record<string, unknown>;
      try {
        const parsed: unknown = JSON.parse(raw ?? "");
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
        payload = parsed as Record<string, unknown>;
      } catch {
        sendJson(response, 400, { error: "this endpoint takes a JSON object" });
        return;
      }

      if (path === "/api/test") {
        if (!controls.testRequest) return controlOff(response, "testRequest");
        if (!allowed.testRequest) return denied("testRequest");
        if (view.source.evaluate === undefined) {
          sendJson(response, 404, { error: "this dashboard reads recorded incidents from another process, so there is no engine here to try a request against" });
          return;
        }
        let facts: RequestFacts;
        try {
          facts = parseRequest(typeof payload["text"] === "string" ? payload["text"] : "");
        } catch (error) {
          sendJson(response, 400, { error: (error as Error).message });
          return;
        }
        const tried = await view.source.evaluate(facts);
        sendJson(response, 200, {
          request: { method: facts.method, path: facts.path, ip: facts.ip },
          detections: tried.detections,
          shadowDetections: tried.shadowDetections,
          score: tried.score,
          confidence: tried.confidence,
          actionId: tried.actionId,
          rule: tried.rule,
          reason: tried.reason,
          downgradedFrom: tried.downgradedFrom,
        });
        return;
      }

      if (path === "/api/policy/preview" || path === "/api/policy/apply") {
        const applying = path.endsWith("/apply");
        if (applying ? !controls.editPolicy : !controls.previewPolicy) return controlOff(response, applying ? "editPolicy" : "previewPolicy");
        if (applying ? !allowed.editPolicy : !allowed.previewPolicy) return denied(applying ? "editPolicy" : "previewPolicy");
        let rules: ReturnType<typeof parseRules>;
        try {
          rules = parseRules(payload["rules"]);
        } catch (error) {
          sendJson(response, 400, { error: (error as Error).message });
          return;
        }
        if (!applying) {
          // Replayed over what this dashboard can already see. Reads only: no score moves, no
          // incident is recorded, and the running policy is untouched until somebody applies it.
          const incidents = await view.source.listIncidents(new URLSearchParams({ limit: String(PREVIEW_INCIDENTS) }));
          sendJson(response, 200, previewPolicy(incidents.map(shape), candidatePolicy(rules)));
          return;
        }
        const by = viewer !== "" ? viewer : "dashboard";
        // With a policy history, an apply is a version (or a proposal when approval is
        // required), recorded and logged by the controller rather than here.
        if (options.policyChanges !== undefined) {
          const reason = typeof payload["reason"] === "string" ? payload["reason"] : undefined;
          const answer = await submitDraft(options.policyChanges, payload, admission.identity, reason);
          sendJson(response, answer.status, { ...answer.body, ...(answer.status === 200 ? { applied: rules.length, by } : answer.status === 202 ? { by } : {}) });
          return;
        }
        if (view.source.applyPolicy === undefined) {
          sendJson(response, 404, { error: "this dashboard reads recorded incidents from another process, so there is no engine here whose policy could be replaced" });
          return;
        }
        view.source.applyPolicy(candidatePolicy(rules), by);
        options.operatorLog?.record({ actor: by, action: "policy.apply", target: "dashboard", detail: { rules: rules.length, after: rules } });
        sendJson(response, 200, { applied: rules.length, by });
        return;
      }
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      sendJson(response, 405, {
        error: anyControl
          ? "no endpoint here takes that method"
          : "this dashboard is read-only: every control that would accept a POST is switched off",
      });
      return;
    }

    if (path === "/") {
      const nonce = randomBytes(16).toString("base64");
      response.writeHead(200, {
        ...SECURITY_HEADERS,
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      });
      const personal = viewerBootstrap(admission);
      response.end(personal === undefined ? page(nonce) : renderDashboardPage(personal)(nonce));
      return;
    }
    if (path === "/api/bootstrap") {
      const personal = viewerBootstrap(admission);
      return send(response, 200, "application/json; charset=utf-8", personal === undefined ? bootstrapJson : JSON.stringify(personal));
    }
    if (path === "/api/events") {
      if (!sections.incidents && !sections.overview) return sectionOff(response, "incidents");
      return openStream(request, response, admission.identity.tenants, view.source.description);
    }

    // Reads. A source that cannot answer (a remote management API that is down) is a 502
    // with the reason, so the page can say what is wrong rather than show an empty store.
    try {
      if (path === "/api/counts") {
        // Gated with the incidents listing: a count of incidents is a fact about incidents.
        if (!sections.incidents && !sections.overview && !sections.statistics) return sectionOff(response, "incidents");
        if (admission.identity.tenants === undefined) return sendJson(response, 200, counts.snapshot());
        return sendJson(response, 200, mergeCounts(admission.identity.tenants.map((tenant) => tenantCounts.get(tenant)?.snapshot() ?? { total: 0, oldest: undefined, series: [] })));
      }

      if (path === "/api/notices") {
        // On the Overview screen, so it follows that section.
        if (!sections.overview) return sectionOff(response, "overview");
        if (view.source.notices === undefined) {
          sendJson(response, 404, { error: "this dashboard reads recorded incidents from another process, so there is no engine here whose notices it could show" });
          return;
        }
        return sendJson(response, 200, { notices: view.source.notices() });
      }

      if (path === "/api/incidents") {
        if (!sections.incidents && !sections.overview && !sections.statistics) return sectionOff(response, "incidents");
        const query = new URLSearchParams(url.searchParams);
        const limit = Number(query.get("limit") ?? 100);
        query.set("limit", String(Number.isFinite(limit) && limit > 0 ? Math.min(limit, MAX_LIST_LIMIT) : 100));
        return sendJson(response, 200, { incidents: (await view.source.listIncidents(query)).map(shape) });
      }
      const incidentMatch = /^\/api\/incidents\/([^/]+)$/.exec(path);
      if (incidentMatch) {
        if (!sections.incidents) return sectionOff(response, "incidents");
        const id = decodeSegment(incidentMatch[1]!);
        const incident = id === undefined ? undefined : await view.source.getIncident(id);
        return incident === undefined ? sendJson(response, 404, { error: "no such incident" }) : sendJson(response, 200, { incident: shape(incident) });
      }
      if (path === "/api/stats") {
        if (!sections.overview && !sections.statistics) return sectionOff(response, "statistics");
        const stats = await view.source.stats();
        return sendJson(response, 200, redaction.maskIp ? { ...stats, topOffenders: stats.topOffenders.map((entry) => ({ ...entry, ip: maskIp(entry.ip) })) } : stats);
      }
      const sessionMatch = /^\/api\/sessions(?:\/([^/]+))?$/.exec(path);
      if (sessionMatch) {
        if (!sections.sessions) return sectionOff(response, "sessions");
        const ip = sessionMatch[1] === undefined ? undefined : decodeSegment(sessionMatch[1]);
        if (sessionMatch[1] !== undefined && ip === undefined) return sendJson(response, 404, { error: "no session for that address" });
        const sessions = await view.source.sessions(ip);
        const shaped = sessions.map((session) => ({ ...session, ip: redaction.maskIp ? maskIp(session.ip) : session.ip }));
        if (ip !== undefined) return shaped.length === 0 ? sendJson(response, 404, { error: "no session for that address" }) : sendJson(response, 200, { session: shaped[0] });
        return sendJson(response, 200, { sessions: shaped });
      }
      const actorMatch = /^\/api\/actors(?:\/([^/]+))?$/.exec(path);
      if (actorMatch) {
        if (!sections.actors) return sectionOff(response, "actors");
        const fingerprint = actorMatch[1] === undefined ? undefined : decodeSegment(actorMatch[1]);
        const actors = await view.source.actors(fingerprint);
        const shaped = actors.map((actor) => ({ ...actor, ips: redaction.maskIp ? actor.ips.map(maskIp) : actor.ips }));
        if (fingerprint !== undefined) return shaped.length === 0 ? sendJson(response, 404, { error: "no actor with that fingerprint" }) : sendJson(response, 200, { actor: shaped[0] });
        return sendJson(response, 200, { actors: shaped });
      }
      if (path === "/api/ioc") {
        if (!sections.intel) return sectionOff(response, "intel");
        const minScore = Number(url.searchParams.get("min_score") ?? 0) || 0;
        const indicators = await view.source.ioc(minScore);
        return sendJson(response, 200, { indicators: redaction.maskIp ? indicators.map((entry) => ({ ...entry, ip: maskIp(entry.ip) })) : indicators });
      }
      if (path === "/api/honeytokens") {
        if (source.honeytokens === undefined) {
          sendJson(response, 404, { error: "the source behind this dashboard has no honeytoken registry: turn on [honeytokens], or give the management key the honeytokens:read scope" });
          return;
        }
        if (!sections.honeytokens) return sectionOff(response, "honeytokens");
        // A token planted for a tenant is that tenant's: a bound viewer sees only theirs, and
        // none planted without a tenant.
        return sendJson(response, 200, { honeytokens: ((await source.honeytokens()) ?? []).filter((token) => honeytokenInScope(token, scope)) });
      }
      if (path === "/api/fleet") {
        if (view.fleet === undefined) {
          sendJson(response, 404, { error: "this dashboard reads one process directly, so there is no fleet of sensors behind it to describe" });
          return;
        }
        if (!sections.fleet) return sectionOff(response, "fleet");
        // Not masked with `maskIp`: that hides attackers' addresses, and nothing in a sensor
        // summary is an attacker's — the listeners are this deployment's own bind addresses.
        return sendJson(response, 200, { fleet: await view.fleet() });
      }
      if (path === "/api/metrics") {
        if (!sections.intel) return sectionOff(response, "intel");
        return send(response, 200, "text/plain; version=0.0.4; charset=utf-8", await view.source.metrics());
      }
    } catch (err) {
      onError(err);
      return sendJson(response, 502, { error: `the dashboard's source could not answer: ${err instanceof Error ? err.message : String(err)}` });
    }

    sendText(response, 404, "404 not found\n");
  }

  return {
    rotateCredentials: (credentials) => gate.rotate?.(credentials) ?? false,
    refusalCounts: () => Object.fromEntries(refusals),
    serve(request, response) {
      route(request, response).catch((err: unknown) => {
        onError(err);
        if (!response.headersSent) response.writeHead(500, { ...SECURITY_HEADERS, "content-type": "text/plain; charset=utf-8" });
        response.end("dashboard error\n");
      });
    },
    get clients() {
      return streams.size;
    },
    async close() {
      for (const stream of streams) stream.response.end();
      streams.clear();
      releaseIfIdle();
      gate.close();
      await scim?.store.close?.().catch(onError);
      for (const view of tenantSources.values()) await view.source.close?.().catch(onError);
      tenantSources.clear();
      await source.close?.();
    },
  };
}

/**
 * The dashboard as a request handler for a server you already run, e.g.
 * `app.use("/_hackerpot", createDashboardHandler(engine, { basePath: "/_hackerpot", auth }))`.
 *
 * `auth` is required, including the explicit `auth: false`: mounted, there is no bind
 * address to inspect. Routing accepts paths with or without `basePath`, so it works whether
 * or not your framework strips the mount point. Mount it outside the honeypot middleware, so
 * reading the dashboard never shows up in it.
 */
export function createDashboardHandler(source: DashboardSourceLike, options: DashboardHandlerOptions): DashboardRequestHandler {
  const dashboard = buildDashboard(source, options, undefined);
  const handler = ((request: IncomingMessage, response: ServerResponse): void => dashboard.serve(request, response)) as DashboardRequestHandler & { close: () => Promise<void> };
  Object.defineProperty(handler, "clients", { get: () => dashboard.clients });
  handler.close = () => dashboard.close();
  return handler;
}

/**
 * Starts the dashboard on a listener of its own, loopback by default.
 *
 * A separate listener from the honeypot on purpose: the honeypot's port is the one attackers
 * are invited to, and the dashboard describes them. Binding anything but loopback needs an
 * explicit `auth`; the server refuses to start otherwise rather than warn in a log.
 */
export async function startDashboard(source: DashboardSourceLike, options: DashboardOptions = {}): Promise<DashboardServer> {
  const host = options.host ?? DEFAULT_HOST;
  const port = options.port ?? DEFAULT_PORT;
  const basePath = normalizeBase(options.basePath ?? "/");
  const dashboard = buildDashboard(source, options, host);
  const sockets = new Set<Socket>();
  const server = createServer((request, response) => dashboard.serve(request, response));
  hardenHttpServer(server);
  // An event stream never ends on its own, so it must not be cut by the request timeout.
  server.requestTimeout = 0;
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: NodeJS.ErrnoException): void => {
      reject(err.code === "EADDRINUSE" ? new DashboardConfigError(`the dashboard cannot listen on ${host}:${port}: the port is in use. Pass another port, or 0.`) : err);
    };
    server.once("error", onError);
    server.listen(port, host, () => {
      server.removeListener("error", onError);
      server.on("error", (err) => options.onError?.(err));
      resolve();
    });
  });

  const address = server.address();
  const boundPort = typeof address === "object" && address !== null ? address.port : port;
  let closed = false;
  return {
    url: `http://${displayHost(host)}:${boundPort}${basePath === "/" ? "/" : `${basePath}/`}`,
    port: boundPort,
    host,
    get clients() {
      return dashboard.clients;
    },
    rotateCredentials: (credentials) => dashboard.rotateCredentials(credentials),
    refusalCounts: () => dashboard.refusalCounts(),
    async close() {
      if (closed) return;
      closed = true;
      await dashboard.close();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        for (const socket of sockets) socket.destroy();
        sockets.clear();
      });
    },
  };
}

// ---------------------------------------------------------------------------------------

function frameFor(event: string, payload: unknown, id?: number): string {
  return `${id === undefined ? "" : `id: ${id}\n`}event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
}

function send(response: ServerResponse, status: number, contentType: string, body: string): void {
  response.writeHead(status, { ...SECURITY_HEADERS, "content-type": contentType });
  response.end(body);
}

function sendText(response: ServerResponse, status: number, body: string): void {
  send(response, status, "text/plain; charset=utf-8", body);
}

/** A draft from the editor, through the policy change controller: a version, or a proposal. */
async function submitDraft(changes: NonNullable<DashboardOptions["policyChanges"]>, payload: Record<string, unknown>, identity: Parameters<typeof dashboardActor>[0], reason: string | undefined): Promise<{ status: number; body: Record<string, unknown> }> {
  let spec: ReturnType<typeof draftSpec>;
  try {
    spec = draftSpec({ rules: payload["rules"] });
  } catch (error) {
    return { status: 400, body: { error: (error as Error).message } };
  }
  try {
    const result = await changes.submit(spec, dashboardActor(identity), { source: "dashboard", ...(reason !== undefined ? { reason } : {}) });
    return "applied" in result ? { status: 200, body: { version: summarizeVersion(result.applied), ...(result.unchanged ? { unchanged: true } : {}) } } : { status: 202, body: { proposal: result.proposed } };
  } catch (error) {
    const status = (error as { status?: unknown }).status;
    if (typeof status === "number") return { status, body: { error: (error as Error).message } };
    throw error;
  }
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  send(response, status, "application/json; charset=utf-8", JSON.stringify(body));
}

function sectionOff(response: ServerResponse, section: string): void {
  sendJson(response, 404, { error: `the ${section} section is switched off on this dashboard` });
}

/**
 * A control this deployment did not grant.
 *
 * 404 rather than 403: the endpoint does not exist on this dashboard, and saying "forbidden"
 * would tell a caller there is something here to be let into.
 */
function controlOff(response: ServerResponse, control: string): void {
  sendJson(response, 404, { error: `the ${control} control is switched off on this dashboard` });
}

function decodeSegment(segment: string): string | undefined {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

export function normalizeBase(basePath: string): string {
  const trimmed = basePath.trim();
  if (trimmed === "" || trimmed === "/") return "/";
  const withSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withSlash.endsWith("/") ? withSlash.slice(0, -1) : withSlash;
}

/** The path within the mount, or undefined when the request is for something else. */
function routeOf(pathname: string, basePath: string, mounted: boolean): string | undefined {
  if (basePath === "/") return pathname === "" ? "/" : pathname;
  if (pathname === basePath || pathname === `${basePath}/`) return "/";
  if (pathname.startsWith(`${basePath}/`)) return pathname.slice(basePath.length);
  // Mounted, the surrounding router may already have removed the prefix.
  return mounted ? (pathname === "" ? "/" : pathname) : undefined;
}

function displayHost(host: string): string {
  if (host === "0.0.0.0" || host === "::" || host === "") return "localhost";
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function headerValue(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return (Array.isArray(value) ? value[0] : value)?.trim().toLowerCase();
}

function stripPort(host: string): string {
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    return end === -1 ? host : host.slice(0, end + 1);
  }
  const colon = host.lastIndexOf(":");
  return colon !== -1 && /^\d+$/.test(host.slice(colon + 1)) ? host.slice(0, colon) : host;
}

/**
 * On loopback, the names a browser uses to reach loopback plus any you add. This is the DNS
 * rebinding defence: a site pointing its own name at 127.0.0.1 becomes same-origin with this
 * page, but cannot make the browser send a `Host` you did not list. On a public bind, only the
 * names you list, when you list any.
 */
function resolveAllowedHosts(host: string, extra: readonly string[] | undefined): Set<string> | undefined {
  if (extra?.includes("*")) return undefined;
  // A public bind has no rebinding to defend against and cannot guess the name a reverse
  // proxy uses, so it checks nothing by default; but names you list are enforced, which is
  // what a dashboard behind a proxy wants: only its public name answers.
  if (!LOOPBACK_HOSTS.has(host)) return extra === undefined || extra.length === 0 ? undefined : new Set(extra.map((name) => stripPort(name).toLowerCase()));
  const allowed = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
  for (const entry of extra ?? []) allowed.add(stripPort(entry).toLowerCase());
  return allowed;
}

function resolveMountedHosts(extra: readonly string[] | undefined): Set<string> | undefined {
  if (extra === undefined || extra.length === 0 || extra.includes("*")) return undefined;
  return new Set(extra.map((name) => stripPort(name).toLowerCase()));
}

function hostAllowed(request: IncomingMessage, allowed: ReadonlySet<string> | undefined): boolean {
  if (allowed === undefined) return true;
  const host = headerValue(request, "host");
  return host !== undefined && allowed.has(stripPort(host));
}

/** `Sec-Fetch-Site` when the browser sent it (script cannot forge it), `Origin` otherwise. */
function isSameOrigin(request: IncomingMessage): boolean {
  const site = headerValue(request, "sec-fetch-site");
  if (site !== undefined) return site === "same-origin" || site === "none";
  const origin = headerValue(request, "origin");
  if (origin === undefined) return true;
  try {
    return new URL(origin).host === headerValue(request, "host");
  } catch {
    return false;
  }
}

function validateClients(entries: readonly string[] | undefined): IpAllowlist | undefined {
  if (entries === undefined || entries.length === 0) return undefined;
  const list = new IpAllowlist([...entries]);
  if (list.invalid.length > 0) throw new DashboardConfigError(`\`allowedClients\` contains ${list.invalid.join(", ")}, which are not addresses or CIDRs; nothing could reach this dashboard.`);
  return list;
}

/** One answer for every pre-routing refusal, so that under concealment they cannot be told apart. */
function refuse(request: IncomingMessage, response: ServerResponse, refusal: DashboardRefusal, honest: () => void): void {
  if (refusal === "unauthorized") return honest();
  if (refusal === "close") {
    request.socket.destroy();
    return;
  }
  if (refusal === "not-found") return sendText(response, 404, "404 not found\n");
  response.writeHead(refusal.status ?? 302, { ...SECURITY_HEADERS, location: refusal.redirect });
  response.end();
}

function validateRefusal(refusal: DashboardRefusal, auth: DashboardAuth): DashboardRefusal {
  if (typeof refusal === "object") {
    if (typeof refusal.redirect !== "string" || refusal.redirect === "") throw new DashboardConfigError("`refusal.redirect` needs a URL or path to send people to.");
    return refusal;
  }
  if ((refusal === "not-found" || refusal === "close") && auth !== false && "username" in auth) {
    throw new DashboardConfigError(
      `refusal "${refusal}" cannot work with basic auth: a browser prompts for a password only when a 401 asks it to, so nobody could log in. Use \`auth: { token }\` or \`auth: { authorize }\`, or keep refusal "unauthorized".`,
    );
  }
  return refusal;
}

function validateAuth(auth: DashboardAuth | undefined, host: string): DashboardAuth {
  if (auth === undefined) {
    if (host === MOUNTED) {
      throw new DashboardConfigError(
        "A mounted dashboard needs `auth`: there is no bind address to inspect, and the page shows attackers, captured requests and what your detectors caught. Configure `auth: { username, password }`, `{ token }` or `{ authorize }`, or write `auth: false` to state that the server you mount it on already authenticates.",
      );
    }
    if (!LOOPBACK_HOSTS.has(host)) {
      throw new DashboardConfigError(
        `The dashboard is set to bind ${host}, which publishes it beyond this machine, and no \`auth\` was configured. Configure \`auth\`, keep the default host "127.0.0.1", or write \`auth: false\` to state that something in front of it already authenticates.`,
      );
    }
    return false;
  }
  if (auth === false) return false;
  const problem = validateAccess(auth);
  if (problem !== undefined) throw new DashboardConfigError(problem);
  if ("oidc" in auth || "forwardAuth" in auth || "saml" in auth) return auth;
  if ("username" in auth) {
    if (auth.username === "" || auth.password === "") throw new DashboardConfigError("The dashboard's basic auth needs a non-empty username and password.");
    return auth;
  }
  if ("token" in auth) {
    if (auth.token.length < 16) throw new DashboardConfigError(`The dashboard's token is ${auth.token.length} characters. Use at least 16 from a random source.`);
    return auth;
  }
  if (typeof auth.authorize !== "function") throw new DashboardConfigError("`auth.authorize` must be a function.");
  return auth;
}

/** Shortest SCIM token accepted: it is the identity provider's key to who may sign in. */
const MIN_SCIM_TOKEN_CHARS = 32;

/** SCIM's options checked and filled in, or `undefined` when it is off. */
function resolveScim(options: DashboardScimOptions | undefined, auth: DashboardAuth): { digest: Buffer; store: ScimDirectoryStore; limits: { maxUsers: number; maxGroups: number; maxMembers: number } } | undefined {
  if (options === undefined) return undefined;
  if (auth === false || !("oidc" in auth || "saml" in auth || "forwardAuth" in auth)) {
    throw new DashboardConfigError("`scim` provisions the people who sign in through single sign-on, so it needs `auth` to be `oidc`, `saml` or `forwardAuth`; with a shared password or token there is nobody for it to provision.");
  }
  const hasToken = typeof options.token === "string" && options.token !== "";
  const hasDigest = typeof options.tokenSha256 === "string" && options.tokenSha256 !== "";
  if (hasToken === hasDigest) throw new DashboardConfigError("`scim` needs exactly one of `token` and `tokenSha256`.");
  if (hasToken && options.token!.length < MIN_SCIM_TOKEN_CHARS) throw new DashboardConfigError(`\`scim.token\` is ${options.token!.length} characters. Use at least ${MIN_SCIM_TOKEN_CHARS} from a random source.`);
  if (hasDigest && !/^[0-9a-fA-F]{64}$/.test(options.tokenSha256!)) throw new DashboardConfigError("`scim.tokenSha256` must be a SHA-256 digest written as 64 hex digits.");
  const limit = (value: number | undefined, fallback: number, name: string, max: number): number => {
    const resolved = value ?? fallback;
    if (!Number.isInteger(resolved) || resolved < 1 || resolved > max) throw new DashboardConfigError(`\`scim.${name}\` must be a whole number between 1 and ${max}.`);
    return resolved;
  };
  return {
    digest: hasToken ? scimTokenDigest(options.token!) : Buffer.from(options.tokenSha256!, "hex"),
    store: options.store ?? new MemoryScimStore(),
    limits: { maxUsers: limit(options.maxUsers, 10_000, "maxUsers", 100_000), maxGroups: limit(options.maxGroups, 1_000, "maxGroups", 10_000), maxMembers: limit(options.maxMembers, 10_000, "maxMembers", 100_000) },
  };
}

interface AuthThrottle {
  check(address: string): number | undefined;
  failed(address: string): void;
  succeeded(address: string): void;
}

/** Most addresses remembered; past it the least recently seen is forgotten, so a pool cannot grow this. */
const MAX_THROTTLED = 10_000;

function createAuthThrottle(options: DashboardOptions["authThrottle"], clock: Clock): AuthThrottle {
  if (options === false) return { check: () => undefined, failed: () => undefined, succeeded: () => undefined };
  const maxAttempts = Math.max(1, options?.maxAttempts ?? 5);
  const lockoutMs = Math.max(100, options?.lockoutMs ?? 1_000);
  const maxLockoutMs = Math.max(lockoutMs, options?.maxLockoutMs ?? 5 * 60_000);
  // A record older than the longest lockout says nothing, so the cache's lifetime is the
  // forgetting rule and the counter below no longer has to implement one.
  const attempts = new TtlLru<{ failures: number; until: number }>(MAX_THROTTLED, maxLockoutMs * 2, clock);
  return {
    check(address) {
      const record = attempts.peek(address);
      const now = clock.now();
      return record !== undefined && record.until > now ? record.until - now : undefined;
    },
    failed(address) {
      const now = clock.now();
      const record = attempts.get(address) ?? { failures: 0, until: 0 };
      record.failures += 1;
      if (record.failures >= maxAttempts) record.until = now + Math.min(maxLockoutMs, lockoutMs * 2 ** (record.failures - maxAttempts));
      attempts.set(address, record);
    },
    succeeded(address) {
      attempts.delete(address);
    },
  };
}

/**
 * What this dashboard's viewers may do.
 *
 * The inverse default of `resolveSections`, and deliberately so: a section reveals something
 * the dashboard already holds, so it is on unless withheld; a control reaches back into the
 * engine, so it is off unless granted. Silence has to mean no for one and yes for the other.
 */
function resolveControls(controls: DashboardControls | undefined, auth: NonNullable<DashboardOptions["auth"]>, hasTriage = false): Required<DashboardControls> {
  const on = (value: boolean | undefined): boolean => value === true;
  const resolved: Required<DashboardControls> = {
    testRequest: on(controls?.testRequest),
    previewPolicy: on(controls?.previewPolicy),
    editPolicy: on(controls?.editPolicy),
    triage: on(controls?.triage),
    suppress: on(controls?.suppress),
    retireHoneytokens: on(controls?.retireHoneytokens),
  };
  // A granted control with nothing behind it would look configured and answer 404 forever.
  if ((resolved.triage || resolved.suppress) && !hasTriage) {
    throw new DashboardConfigError("`controls.triage` and `controls.suppress` need `triage`: pass a TriageService (or turn on [triage]) so there is somewhere to keep what the page writes.");
  }
  // Same reasoning as editPolicy below: deciding what stops alerting is not a power for
  // whoever can reach an unauthenticated page.
  if (resolved.suppress && auth === false) {
    throw new DashboardConfigError("`controls.suppress` needs authentication: a suppression stops matching incidents alerting, so it cannot be granted to whoever can reach an unauthenticated page.");
  }
  if (resolved.retireHoneytokens && auth === false) {
    throw new DashboardConfigError(
      "`controls.retireHoneytokens` needs authentication: it stops the honeypot watching a planted token, so it cannot be granted to whoever can reach an unauthenticated page. Configure `auth`, or retire tokens with `hackerpot tokens retire`.",
    );
  }
  // Reading captured data behind no authentication is a decision a deployment can make on
  // loopback. Deciding what the honeypot does to every later request is a larger power, and
  // "anything that can open this page" is the wrong set of people to hand it to.
  if (resolved.editPolicy && auth === false) {
    throw new DashboardConfigError(
      "`controls.editPolicy` needs authentication: it replaces the policy the honeypot runs, so it cannot be granted to whoever can reach an unauthenticated page. Configure `auth`, or leave `editPolicy` off and edit the policy in the configuration file.",
    );
  }
  return resolved;
}

/** One remote sensor as a fleet of one. Only `fleet()` is used: the other reads still go to the source itself. */
function singleFleet(source: DashboardSource): () => Promise<FleetReport> {
  return mergedSource({ sources: [{ name: source.description, source }] }).fleet;
}

function resolveSections(sections: DashboardSections | undefined): Required<DashboardSections> {
  const on = (value: boolean | undefined): boolean => value !== false;
  return {
    fleet: on(sections?.fleet),
    honeytokens: on(sections?.honeytokens),
    overview: on(sections?.overview),
    incidents: on(sections?.incidents),
    statistics: on(sections?.statistics),
    sessions: on(sections?.sessions),
    actors: on(sections?.actors),
    intel: on(sections?.intel),
  };
}
