import { randomUUID } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { JiraSink, OPSGENIE_URLS, OpsgenieAdapter, OpsgenieSink, PAGERDUTY_EVENTS_URL, PagerDutyAdapter, PagerDutySink, ServiceNowAdapter, ServiceNowSink } from "../src/index.js";
import type { PagingSink } from "../src/index.js";
import { retryAfterMs } from "../src/notify/paging.js";
import type { HoneypotHit } from "../src/types.js";
import { hit } from "./helpers.js";

/**
 * The paging sinks against fakes that follow each vendor's documented API, not against servers
 * that answer 200 to anything. Every fake checks method, path, auth scheme, content type and the
 * documented field rules and limits, answers with the documented status and body, and records
 * every rule a request broke; each test ends with that list empty.
 *
 * What a fake cannot know (an instance's own mandatory fields, a workflow's transition ids, a
 * real key being accepted, the numbers behind a rate limit) is out of reach here by design.
 *
 * The documents the fakes follow:
 * - PagerDuty Events API v2: https://docs.pagerduty.com/developer/send-alert-event and
 *   https://docs.pagerduty.com/developer/events-api-v2-overview (response codes, retry advice)
 * - Opsgenie Alert API: https://docs.opsgenie.com/docs/alert-api and https://docs.opsgenie.com/docs/response
 * - ServiceNow Table API: https://developer.servicenow.com/dev.do#!/reference/api/latest/rest/c_TableAPI
 * - Jira Cloud REST v3: https://developer.atlassian.com/cloud/jira/platform/rest/v3/ (issues, comments,
 *   transitions, and the enhanced search at /rest/api/3/search/jql that replaced /rest/api/3/search)
 * - Jira Data Center REST v2: https://docs.atlassian.com/software/jira/docs/api/REST/latest/
 */

type Json = Record<string, unknown>;

interface Exchange {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: http.IncomingHttpHeaders;
  raw: string;
  at: number;
}

interface Reply {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}

interface Fake {
  url: string;
  exchanges: Exchange[];
  /** Every documented rule a request broke. */
  violations: string[];
  /** Answers queued ahead of the fake's own, after the request was checked. */
  forced: Reply[];
}

const servers: http.Server[] = [];
const sinks: PagingSink[] = [];
afterEach(async () => {
  await Promise.all(sinks.splice(0).map((sink) => sink.close()));
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

function track<T extends PagingSink>(sink: T): T {
  sinks.push(sink);
  return sink;
}

/** A local server: `route` checks the exchange, pushing what it broke, and answers. */
async function fake(route: (exchange: Exchange, bad: (rule: string) => void, fake: Fake) => Reply): Promise<Fake> {
  const state: Fake = { url: "", exchanges: [], violations: [], forced: [] };
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const parsed = new URL(req.url ?? "/", "http://fake");
      const exchange: Exchange = { method: req.method ?? "", path: parsed.pathname, query: parsed.searchParams, headers: req.headers, raw: Buffer.concat(chunks).toString("utf8"), at: Date.now() };
      state.exchanges.push(exchange);
      let reply = route(exchange, (rule) => state.violations.push(`${exchange.method} ${exchange.path}: ${rule}`), state);
      const forced = state.forced.shift();
      if (forced !== undefined) reply = forced;
      const headers: Record<string, string> = { ...reply.headers };
      if (reply.body !== undefined) headers["content-type"] ??= "application/json;charset=UTF-8";
      res.writeHead(reply.status, headers);
      res.end(reply.body === undefined ? undefined : JSON.stringify(reply.body));
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  state.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return state;
}

async function until(check: () => boolean, ms = 4000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

async function settle(ms = 150): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function proof(overrides: Partial<HoneypotHit> = {}): HoneypotHit {
  return hit({ detections: [{ detector: "honeytoken", summary: "replayed token AKIA…", score: 100, certain: true, family: "honeytoken" }], score: 100, totalScore: 100, ...overrides });
}

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function jsonBody(exchange: Exchange, bad: (rule: string) => void): Json | undefined {
  if (!/^application\/json\b/.test(exchange.headers["content-type"] ?? "")) bad(`Content-Type is ${exchange.headers["content-type"] ?? "missing"}, not application/json`);
  try {
    const value: unknown = JSON.parse(exchange.raw);
    if (isObject(value)) return value;
    bad("body is not a JSON object");
  } catch {
    bad("body is not JSON");
  }
  return undefined;
}

/** A string within [min, max] characters, or a violation naming the field. */
function checkString(value: unknown, field: string, max: number, bad: (rule: string) => void, min = 0): value is string {
  if (typeof value !== "string") {
    bad(`${field} must be a string`);
    return false;
  }
  if (value.length < min) bad(`${field} is shorter than ${min}`);
  if (value.length > max) bad(`${field} is ${value.length} characters, past ${max}`);
  return true;
}

function unknownKeys(body: Json, allowed: readonly string[], where: string, bad: (rule: string) => void): void {
  for (const key of Object.keys(body)) if (!allowed.includes(key)) bad(`${where} carries unknown field ${key}`);
}

// ---- PagerDuty Events API v2 ------------------------------------------------------------

const ROUTING_KEY = "R0UT1NGK3Y0123456789abcdefABCDEF";

interface PagerDutyFake extends Fake {
  events: Json[];
}

async function pagerDuty(): Promise<PagerDutyFake> {
  const events: Json[] = [];
  const state = await fake((exchange, bad) => {
    const errors: string[] = [];
    const fail = (rule: string): void => {
      errors.push(rule);
      bad(rule);
    };
    if (exchange.method !== "POST" || exchange.path !== "/v2/enqueue") {
      fail("only POST /v2/enqueue exists");
      return { status: 404, body: { status: "not found", message: "Not found" } };
    }
    const body = jsonBody(exchange, fail);
    if (body === undefined) return { status: 400, body: { status: "invalid event", message: "Event object is invalid", errors } };
    unknownKeys(body, ["routing_key", "event_action", "dedup_key", "payload", "client", "client_url", "links", "images"], "the event", fail);
    if (typeof body["routing_key"] !== "string" || body["routing_key"].length !== 32) fail("routing_key must be a 32-character integration key");
    const action = body["event_action"];
    if (action !== "trigger" && action !== "acknowledge" && action !== "resolve") fail("event_action must be trigger, acknowledge or resolve");
    if (body["dedup_key"] !== undefined) checkString(body["dedup_key"], "dedup_key", 255, fail, 1);
    else if (action !== "trigger") fail("dedup_key is required to acknowledge or resolve");
    const payload = body["payload"];
    if (action === "trigger" || payload !== undefined) {
      if (!isObject(payload)) fail("payload is required for a trigger");
      else {
        unknownKeys(payload, ["summary", "source", "severity", "timestamp", "component", "group", "class", "custom_details"], "payload", fail);
        checkString(payload["summary"], "payload.summary", 1024, fail, 1);
        checkString(payload["source"], "payload.source", 1024, fail, 1);
        if (!["critical", "error", "warning", "info"].includes(String(payload["severity"]))) fail("payload.severity must be critical, error, warning or info");
        if (payload["timestamp"] !== undefined && (typeof payload["timestamp"] !== "string" || Number.isNaN(Date.parse(payload["timestamp"])))) fail("payload.timestamp must be ISO 8601");
        for (const field of ["component", "group", "class"]) if (payload[field] !== undefined && typeof payload[field] !== "string") fail(`payload.${field} must be a string`);
        if (payload["custom_details"] !== undefined && !isObject(payload["custom_details"])) fail("payload.custom_details must be an object");
      }
    }
    for (const link of Array.isArray(body["links"]) ? body["links"] : body["links"] === undefined ? [] : [null]) {
      if (!isObject(link) || typeof link["href"] !== "string") fail("each link needs an href");
      else if (link["text"] !== undefined && typeof link["text"] !== "string") fail("a link's text must be a string");
    }
    for (const image of Array.isArray(body["images"]) ? body["images"] : body["images"] === undefined ? [] : [null]) {
      if (!isObject(image) || typeof image["src"] !== "string" || !image["src"].startsWith("https://")) fail("each image needs an https src");
    }
    if (errors.length > 0) return { status: 400, body: { status: "invalid event", message: "Event object is invalid", errors } };
    events.push(body);
    const dedup = typeof body["dedup_key"] === "string" ? body["dedup_key"] : randomUUID().replace(/-/g, "");
    return { status: 202, body: { status: "success", message: "Event processed", dedup_key: dedup } };
  });
  return Object.assign(state, { events });
}

describe("PagerDuty Events API v2 contract", () => {
  it("triggers, appends with the same dedup_key, and resolves with it", async () => {
    const pd = await pagerDuty();
    const sink = track(new PagerDutySink({ routingKey: ROUTING_KEY, url: `${pd.url}/v2/enqueue`, component: "web", group: "edge", resolveAfterMs: 400, groupTtlMs: 60_000, dashboardUrl: "https://hp.example.com" }));
    sink.send(proof({ sensor: { id: "edge-1" } }));
    sink.send(proof({ sensor: { id: "edge-1" } }));
    await until(() => sink.stats().sent === 3, 5000);
    expect(pd.violations).toEqual([]);
    const [first, second, resolve] = pd.events as [Json, Json, Json];
    expect(first).toMatchObject({ event_action: "trigger", payload: { severity: "critical", source: "edge-1", component: "web", group: "edge" } });
    expect(second).toMatchObject({ event_action: "trigger", dedup_key: first["dedup_key"] });
    expect(resolve).toMatchObject({ event_action: "resolve", dedup_key: first["dedup_key"] });
    expect(sink.stats()).toMatchObject({ sent: 3, failed: 0 });
  });

  it("sends a valid rate-cap summary", async () => {
    const pd = await pagerDuty();
    await new PagerDutyAdapter({ routingKey: ROUTING_KEY, url: `${pd.url}/v2/enqueue` }).suppressed(12, 3_600_000, "hackerpot-suppressed-1");
    expect(pd.violations).toEqual([]);
    expect(pd.events[0]).toMatchObject({ event_action: "trigger", dedup_key: "hackerpot-suppressed-1", payload: { severity: "warning", custom_details: { suppressed: 12 } } });
  });

  it("does not retry a 400 invalid event, which the docs say not to", async () => {
    const pd = await pagerDuty();
    const errors: string[] = [];
    // A routing key of the wrong length is the documented way to earn a 400.
    const sink = track(new PagerDutySink({ routingKey: "too-short", url: `${pd.url}/v2/enqueue`, maxRetries: 3, backoffMs: 10, onError: (e) => errors.push(e.message) }));
    sink.send(proof());
    await until(() => sink.stats().failed === 1);
    await settle();
    expect(pd.exchanges).toHaveLength(1);
    expect(errors.join("\n")).toMatch(/answered 400/);
  });

  it("retries a 429 and a 5xx after a delay, then delivers", async () => {
    const pd = await pagerDuty();
    pd.forced.push({ status: 429, body: { status: "throttle event", message: "Requests for this service are arriving too quickly. Please retry later." } }, { status: 502 });
    const sink = track(new PagerDutySink({ routingKey: ROUTING_KEY, url: `${pd.url}/v2/enqueue`, maxRetries: 3, backoffMs: 10 }));
    sink.send(proof());
    await until(() => sink.stats().sent === 1);
    expect(pd.exchanges).toHaveLength(3);
    expect(new Set(pd.exchanges.map((e) => JSON.parse(e.raw).dedup_key)).size).toBe(1);
    expect(pd.violations).toEqual([]);
  });

  it("defaults to the documented US endpoint", () => {
    expect(PAGERDUTY_EVENTS_URL).toBe("https://events.pagerduty.com/v2/enqueue");
  });
});

// ---- Opsgenie Alert API v2 --------------------------------------------------------------

const GENIE_KEY = "eb243592-faa2-4ba2-a551q-1afdf565c889";

interface OpsgenieRequest {
  action: string;
  alias: string;
  isSuccess: boolean;
  status: string;
}

interface OpsgenieFake extends Fake {
  alerts: Map<string, { body: Json; open: boolean; notes: string[]; count: number }>;
  requests: Map<string, OpsgenieRequest>;
}

async function opsgenie(): Promise<OpsgenieFake> {
  const alerts: OpsgenieFake["alerts"] = new Map();
  const requests: OpsgenieFake["requests"] = new Map();
  const envelope = (extra: Json): Json => ({ ...extra, took: 0.302, requestId: randomUUID() });
  const state = await fake((exchange, bad) => {
    const errors: Record<string, string> = {};
    const fail = (field: string, rule: string): void => {
      errors[field] = rule;
      bad(`${field}: ${rule}`);
    };
    if (exchange.headers.authorization !== `GenieKey ${GENIE_KEY}`) {
      bad(`Authorization is ${exchange.headers.authorization ?? "missing"}, not GenieKey <key>`);
      return { status: 401, body: envelope({ message: "Key format is not valid!" }) };
    }
    const status = exchange.path.match(/^\/v2\/alerts\/requests\/([^/]+)$/);
    if (exchange.method === "GET" && status) {
      const request = requests.get(status[1]!);
      if (request === undefined) return { status: 404, body: envelope({ message: "Request not found. It might not be processed, yet." }) };
      return { status: 200, body: envelope({ data: { success: request.isSuccess, action: request.action, processedAt: new Date().toISOString(), integrationId: "c9cec2cb", isSuccess: request.isSuccess, status: request.status, alertId: "8418d193", alias: request.alias } }) };
    }
    if (exchange.method !== "POST") return { status: 405, body: envelope({ message: "Method not allowed" }) };
    const body = jsonBody(exchange, (rule) => fail("body", rule));
    if (body === undefined) return { status: 400, body: envelope({ message: "Could not parse request body" }) };
    const accept = (action: string, alias: string, apply: () => string | undefined): Reply => {
      const reply = envelope({ result: "Request will be processed" });
      // Processed later on the real service; the outcome is only visible through the request id.
      const failure = apply();
      requests.set(String(reply["requestId"]), { action, alias, isSuccess: failure === undefined, status: failure ?? `${action} processed` });
      return { status: 202, body: reply };
    };
    const limit = (field: string, max: number, required = false): void => {
      const value = body[field];
      if (value === undefined) {
        if (required) fail(field, "is required");
        return;
      }
      if (typeof value !== "string" || (required && value === "")) fail(field, "must be a non-empty string");
      else if (value.length > max) fail(field, `may be at most ${max} characters`);
    };
    if (exchange.path === "/v2/alerts") {
      unknownKeys(body, ["message", "alias", "description", "responders", "visibleTo", "actions", "tags", "details", "entity", "source", "priority", "user", "note"], "the alert", bad);
      limit("message", 130, true);
      limit("alias", 512);
      limit("description", 15_000);
      limit("entity", 512);
      limit("source", 100);
      limit("user", 100);
      limit("note", 25_000);
      if (body["priority"] !== undefined && !["P1", "P2", "P3", "P4", "P5"].includes(String(body["priority"]))) fail("priority", "should be one of [P1, P2, P3, P4, P5]");
      const tags = body["tags"];
      if (tags !== undefined) {
        if (!Array.isArray(tags) || tags.length > 20) fail("tags", "at most 20 tags");
        else if (tags.some((tag) => typeof tag !== "string" || tag.length > 50)) fail("tags", "each tag at most 50 characters");
      }
      const details = body["details"];
      if (details !== undefined) {
        if (!isObject(details) || Object.values(details).some((value) => typeof value !== "string")) fail("details", "must map strings to strings");
        else if (Object.entries(details).reduce((sum, [key, value]) => sum + key.length + String(value).length, 0) > 8000) fail("details", "at most 8000 characters in total");
      }
      const responders = body["responders"];
      if (responders !== undefined) {
        if (!Array.isArray(responders) || responders.length > 50) fail("responders", "at most 50");
        else
          for (const responder of responders) {
            if (!isObject(responder) || !["team", "user", "escalation", "schedule"].includes(String(responder["type"]))) fail("responders", "type must be team, user, escalation or schedule");
            else if (responder["type"] === "user" ? responder["id"] === undefined && responder["username"] === undefined : responder["id"] === undefined && responder["name"] === undefined)
              fail("responders", `a ${String(responder["type"])} responder needs ${responder["type"] === "user" ? "id or username" : "id or name"}`);
          }
      }
      if (Object.keys(errors).length > 0) return { status: 422, body: envelope({ message: "Request body is not processable. Please check the errors.", errors }) };
      const alias = typeof body["alias"] === "string" ? body["alias"] : randomUUID();
      return accept("Create", alias, () => {
        const open = alerts.get(alias);
        // An open alert with the same alias is deduplicated: its count rises, no new alert.
        if (open?.open) open.count += 1;
        else alerts.set(alias, { body, open: true, notes: [], count: 1 });
        return undefined;
      });
    }
    const action = exchange.path.match(/^\/v2\/alerts\/([^/]+)\/(notes|close|acknowledge)$/);
    if (action === null) return { status: 404, body: envelope({ message: "No handler found" }) };
    const identifierType = exchange.query.get("identifierType") ?? "id";
    if (!["id", "tiny", "alias"].includes(identifierType)) fail("identifierType", "should be one of [id, tiny, alias]");
    if (identifierType !== "alias") bad("the sinks address alerts by alias; identifierType=alias is missing");
    const alias = decodeURIComponent(action[1]!);
    limit("user", 100);
    limit("source", 100);
    if (action[2] === "notes") {
      unknownKeys(body, ["user", "source", "note"], "the note", bad);
      limit("note", 25_000, true);
    } else {
      unknownKeys(body, ["user", "source", "note"], `the ${action[2]} request`, bad);
      limit("note", 25_000);
    }
    if (Object.keys(errors).length > 0) return { status: 422, body: envelope({ message: "Request body is not processable. Please check the errors.", errors }) };
    return accept(action[2] === "notes" ? "AddNote" : action[2] === "close" ? "Close" : "Acknowledge", alias, () => {
      const alert = alerts.get(alias);
      if (alert === undefined) return "Alert does not exist";
      if (action[2] === "notes") alert.notes.push(String(body["note"]));
      if (action[2] === "close") alert.open = false;
      return undefined;
    });
  });
  return Object.assign(state, { alerts, requests });
}

describe("Opsgenie Alert API contract", () => {
  it("creates by alias, notes and closes by alias, and every async request succeeds", async () => {
    const og = await opsgenie();
    const sink = track(
      new OpsgenieSink({
        apiKey: GENIE_KEY,
        url: og.url,
        responders: [
          { type: "team", name: "SecOps" },
          { type: "user", name: "trinity@example.com" },
          { type: "schedule", name: "Primary" },
        ],
        tags: ["honeypot"],
        resolveAfterMs: 400,
        groupTtlMs: 60_000,
      }),
    );
    sink.send(proof({ path: `/${"a".repeat(2000)}` }));
    sink.send(proof());
    await until(() => og.exchanges.length === 3, 5000);
    expect(og.violations).toEqual([]);
    const alias = [...og.alerts.keys()][0]!;
    expect(og.alerts.get(alias)).toMatchObject({ open: false, notes: [expect.stringContaining("2 incident(s)")] });
    expect(og.alerts.get(alias)!.body["responders"]).toEqual([
      { type: "team", name: "SecOps" },
      { type: "user", username: "trinity@example.com" },
      { type: "schedule", name: "Primary" },
    ]);
    // A 202 only says the request was queued; the request status says whether it worked.
    for (const request of og.requests.values()) expect(request).toMatchObject({ isSuccess: true });
    expect([...og.requests.values()].map((r) => r.action)).toEqual(["Create", "AddNote", "Close"]);
  });

  it("reports processing through GET /v2/alerts/requests/{requestId}", async () => {
    const og = await opsgenie();
    const adapter = new OpsgenieAdapter({ apiKey: GENIE_KEY, url: og.url });
    await adapter.resolve({ key: "hackerpot-000000000000000000000000" }, { count: 1, quietMs: 1000, last: undefined as never });
    const requestId = [...og.requests.keys()][0]!;
    const response = await fetch(`${og.url}/v2/alerts/requests/${requestId}`, { headers: { authorization: `GenieKey ${GENIE_KEY}` } });
    expect(response.status).toBe(200);
    // The sink does not poll it: closing an alert that is not there is accepted and fails later.
    expect(((await response.json()) as { data: Json }).data).toMatchObject({ isSuccess: false, status: "Alert does not exist", action: "Close" });
  });

  it("sends a valid rate-cap alert", async () => {
    const og = await opsgenie();
    await new OpsgenieAdapter({ apiKey: GENIE_KEY, url: og.url, tags: ["honeypot"] }).suppressed(7, 3_600_000, "hackerpot-suppressed-1");
    expect(og.violations).toEqual([]);
    expect(og.alerts.get("hackerpot-suppressed-1")?.body).toMatchObject({ priority: "P3", tags: ["honeypot", "rate-cap"], details: { suppressed: "7" } });
  });

  it("does not retry a 422, retries a 429, and gives up on a bad key", async () => {
    const og = await opsgenie();
    og.forced.push({ status: 422, body: { message: "Request body is not processable. Please check the errors.", errors: { message: "Message can not be empty." }, took: 0.01, requestId: randomUUID() } });
    const refused = track(new OpsgenieSink({ apiKey: GENIE_KEY, url: og.url, maxRetries: 3, backoffMs: 10 }));
    refused.send(proof());
    await until(() => refused.stats().failed === 1);
    await settle();
    expect(og.exchanges).toHaveLength(1);

    og.forced.push({ status: 429, body: { message: "You are making too many requests! To avoid errors, we recommend you limit requests.", took: 0.001, requestId: randomUUID() } });
    const throttled = track(new OpsgenieSink({ apiKey: GENIE_KEY, url: og.url, maxRetries: 3, backoffMs: 10 }));
    throttled.send(proof({ ip: "198.51.100.9" }));
    await until(() => throttled.stats().sent === 1);
    expect(og.exchanges).toHaveLength(3);

    const errors: string[] = [];
    const badKey = track(new OpsgenieSink({ apiKey: "wrong", url: og.url, maxRetries: 2, backoffMs: 10, onError: (e) => errors.push(e.message) }));
    badKey.send(proof({ ip: "198.51.100.10" }));
    await until(() => badKey.stats().failed === 1);
    expect(errors.join("\n")).toMatch(/answered 401; check the credentials/);
  });

  it("has the documented US and EU base URLs", () => {
    expect(OPSGENIE_URLS).toEqual({ us: "https://api.opsgenie.com", eu: "https://api.eu.opsgenie.com" });
  });
});

// ---- ServiceNow Table API ---------------------------------------------------------------

/** The base incident close codes since Utah. */
const CLOSE_CODES = ["Duplicate", "Known error", "No resolution provided", "Resolved by caller", "Resolved by change", "Resolved by problem", "Resolved by request", "Solution provided", "Workaround provided", "User error"];
/** Incident columns the sinks may write, with their dictionary lengths. */
const INCIDENT_COLUMNS: Record<string, number> = {
  short_description: 160,
  description: 4000,
  correlation_id: 100,
  correlation_display: 100,
  urgency: 40,
  impact: 40,
  category: 40,
  assignment_group: 32,
  caller_id: 32,
  work_notes: 4000,
  state: 40,
  close_code: 40,
  close_notes: 4000,
};

interface ServiceNowRecord {
  sys_id: string;
  number: string;
  state: string;
  active: string;
  work_notes: string[];
  [field: string]: unknown;
}

interface ServiceNowFake extends Fake {
  records: ServiceNowRecord[];
  tokens: Set<string>;
}

async function serviceNow(auth: { basic?: string; oauth?: { id: string; secret: string } }): Promise<ServiceNowFake> {
  const records: ServiceNowRecord[] = [];
  const tokens = new Set<string>();
  const failure = (status: number, message: string, detail: string | null): Reply => ({ status, body: { error: { message, detail }, status: "failure" } });
  const state = await fake((exchange, bad) => {
    if (exchange.path === "/oauth_token.do") {
      if (exchange.method !== "POST") bad("the token endpoint takes POST");
      if (exchange.headers["content-type"] !== "application/x-www-form-urlencoded") bad("the token request must be form-encoded");
      const form = new URLSearchParams(exchange.raw);
      if (form.get("grant_type") !== "client_credentials" || form.get("client_id") !== auth.oauth?.id || form.get("client_secret") !== auth.oauth?.secret) return { status: 401, body: { error_description: "access_denied", error: "server_error" } };
      const token = randomUUID();
      tokens.add(token);
      return { status: 200, body: { access_token: token, scope: "useraccount", token_type: "Bearer", expires_in: 1799 } };
    }
    const authorization = exchange.headers.authorization ?? "";
    const basicOk = auth.basic !== undefined && authorization === `Basic ${Buffer.from(auth.basic).toString("base64")}`;
    const bearerOk = authorization.startsWith("Bearer ") && tokens.has(authorization.slice(7));
    if (!basicOk && !bearerOk) return failure(401, "User Not Authenticated", "Required to provide Auth information");
    if (!/\bapplication\/json\b/.test(exchange.headers.accept ?? "")) {
      bad("Accept must be application/json");
      return failure(406, "Unsupported Accept header", null);
    }
    const table = exchange.path.match(/^\/api\/now\/table\/incident(?:\/([0-9a-f]{32}))?$/);
    if (table === null) {
      bad("not a Table API path on the incident table");
      return failure(400, "Invalid table", null);
    }
    const sysId = table[1];
    const checkFields = (body: Json): Reply | undefined => {
      for (const [field, value] of Object.entries(body)) {
        const max = INCIDENT_COLUMNS[field];
        if (max === undefined) bad(`${field} is not an incident column the sink should write`);
        else if (typeof value !== "string") bad(`${field} must be sent as a string`);
        else if (value.length > max) bad(`${field} is ${value.length} characters, past its column length ${max}`);
      }
      for (const field of ["urgency", "impact"]) if (body[field] !== undefined && !["1", "2", "3"].includes(String(body[field]))) bad(`${field} must be 1, 2 or 3`);
      return undefined;
    };
    if (exchange.method === "GET" && sysId === undefined) {
      const query = exchange.query.get("sysparm_query") ?? "";
      const limit = Number(exchange.query.get("sysparm_limit") ?? "10000");
      if (!Number.isInteger(limit) || limit < 1) bad("sysparm_limit must be a positive integer");
      const terms = query.split("^").map((term) => term.split("="));
      if (terms.some((term) => term.length !== 2)) bad(`sysparm_query ${query} uses an operator the fake does not know`);
      const fields = exchange.query.get("sysparm_fields")?.split(",");
      const found = records.filter((record) => terms.every(([field, value]) => String(record[field!]) === value)).slice(0, limit);
      return { status: 200, body: { result: found.map((record) => (fields ? Object.fromEntries(fields.map((f) => [f, record[f] ?? ""])) : record)) } };
    }
    if (exchange.method === "POST" && sysId === undefined) {
      const body = jsonBody(exchange, bad);
      if (body === undefined) return failure(400, "Exception while reading request", "The payload is not valid JSON.");
      checkFields(body);
      if (typeof body["short_description"] !== "string" || body["short_description"] === "") bad("short_description is empty");
      const record: ServiceNowRecord = { ...body, sys_id: randomUUID().replace(/-/g, ""), number: `INC${String(10001 + records.length).padStart(7, "0")}`, state: "1", active: "true", work_notes: [] };
      records.push(record);
      return { status: 201, body: { result: { ...record, work_notes: "" } }, headers: { location: `${state.url}/api/now/table/incident/${record.sys_id}` } };
    }
    if ((exchange.method === "PATCH" || exchange.method === "PUT") && sysId !== undefined) {
      const record = records.find((r) => r.sys_id === sysId);
      if (record === undefined) return failure(404, "No Record found", "Record doesn't exist or ACL restricts the record retrieval");
      const body = jsonBody(exchange, bad);
      if (body === undefined) return failure(400, "Exception while reading request", "The payload is not valid JSON.");
      checkFields(body);
      if (body["state"] !== undefined && !["1", "2", "3", "6", "7", "8"].includes(String(body["state"]))) bad("state is not an incident state");
      if (body["state"] === "6" || body["state"] === "7") {
        // The base data policy: resolution code and notes are mandatory once resolved or closed.
        if (typeof body["close_notes"] !== "string" || body["close_notes"] === "") return failure(403, "Operation Failed", "Data Policy Exception: \n Resolution notes are mandatory\n");
        if (!CLOSE_CODES.includes(String(body["close_code"]))) return failure(403, "Operation Failed", "Data Policy Exception: \n Resolution code is mandatory\n");
      }
      const { work_notes: note, ...rest } = body;
      Object.assign(record, rest);
      if (typeof note === "string") record.work_notes.push(note);
      if (record.state === "6" || record.state === "7") record.active = "false";
      return { status: 200, body: { result: { ...record, work_notes: "" } } };
    }
    bad(`${exchange.method} is not what the Table API takes here`);
    return failure(405, "Method not Supported", null);
  });
  return Object.assign(state, { records, tokens });
}

describe("ServiceNow Table API contract", () => {
  it("looks up by correlation_id, creates, notes follow-ups, and only notes on a quiet group", async () => {
    const sn = await serviceNow({ basic: "svc:pw" });
    const sink = track(new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", assignmentGroup: "SOC", resolveAfterMs: 400, groupTtlMs: 60_000 }));
    sink.send(proof({ path: `/${"p".repeat(3000)}` }));
    sink.send(proof());
    await until(() => sn.exchanges.length === 4, 5000);
    expect(sn.violations).toEqual([]);
    expect(sn.exchanges.map((e) => e.method)).toEqual(["GET", "POST", "PATCH", "PATCH"]);
    expect(sn.exchanges[0]!.query.get("sysparm_limit")).toBe("1");
    const [record] = sn.records;
    expect(record).toMatchObject({ correlation_id: expect.stringMatching(/^hackerpot-[0-9a-f]{24}$/), urgency: "1", impact: "2", state: "1", active: "true" });
    expect(record!.work_notes).toEqual([expect.stringContaining("2 incident(s)"), expect.stringContaining("Resolved by HackerPot")]);
  });

  it("adds to the active incident a restart finds, and creates none", async () => {
    const sn = await serviceNow({ basic: "svc:pw" });
    const first = new ServiceNowAdapter({ instance: sn.url, username: "svc", password: "pw" });
    const key = "hackerpot-0123456789abcdef01234567";
    const content = { title: "HackerPot: proof", source: "203.0.113.7", detectors: ["honeytoken"], summaries: [], score: 100, totalScore: 100, proven: true, level: "proof" as const, method: "GET", path: "/", respondedWith: "decoy", incidentId: "i1", timestamp: new Date().toISOString(), count: 1, folded: 0 };
    const created = await first.open({ key }, content);
    const again = await new ServiceNowAdapter({ instance: sn.url, username: "svc", password: "pw" }).open({ key }, { ...content, count: 2 });
    expect(again).toBe(created);
    expect(sn.records).toHaveLength(1);
    expect(sn.records[0]!.work_notes).toHaveLength(1);
    expect(sn.violations).toEqual([]);
  });

  it("resolves with state 6, a base close code and close notes when autoClose is on", async () => {
    const sn = await serviceNow({ basic: "svc:pw" });
    const sink = track(new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", autoClose: true, resolveAfterMs: 400, groupTtlMs: 60_000 }));
    sink.send(proof());
    await until(() => sn.records[0]?.active === "false", 5000);
    expect(sn.violations).toEqual([]);
    expect(sn.records[0]).toMatchObject({ state: "6", close_code: "Resolved by caller", close_notes: expect.stringContaining("Resolved by HackerPot") });
    expect(sink.stats().failed).toBe(0);
  });

  it("drops a close the data policy refuses without retrying it", async () => {
    const sn = await serviceNow({ basic: "svc:pw" });
    const errors: string[] = [];
    const sink = track(new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", autoClose: true, closeCode: "Closed/Resolved by Caller", resolveAfterMs: 400, groupTtlMs: 60_000, backoffMs: 10, onError: (e) => errors.push(e.message) }));
    sink.send(proof());
    await until(() => sink.stats().failed === 1, 5000);
    await settle();
    expect(sn.exchanges.filter((e) => e.method === "PATCH")).toHaveLength(1);
    expect(errors.join("\n")).toMatch(/resolving the incident answered 403/);
  });

  it("uses an OAuth client-credentials token, and fetches a new one after a 401", async () => {
    const sn = await serviceNow({ oauth: { id: "cid", secret: "csecret" } });
    const sink = track(new ServiceNowSink({ instance: sn.url, clientId: "cid", clientSecret: "csecret", backoffMs: 10 }));
    sink.send(proof());
    await until(() => sn.records.length === 1);
    expect(sn.exchanges[1]!.headers.authorization).toMatch(/^Bearer /);
    // The instance revokes every token; the next request is refused once, then re-authenticated.
    sn.tokens.clear();
    sink.send(proof({ ip: "198.51.100.20" }));
    await until(() => sn.records.length === 2);
    expect(sn.exchanges.filter((e) => e.path === "/oauth_token.do")).toHaveLength(2);
    expect(sn.violations).toEqual([]);
  });

  it("does not retry a 400, and retries a 429", async () => {
    const sn = await serviceNow({ basic: "svc:pw" });
    sn.forced.push({ status: 400, body: { error: { message: "Invalid query", detail: null }, status: "failure" } });
    const refused = track(new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", backoffMs: 10 }));
    refused.send(proof());
    await until(() => refused.stats().failed === 1);
    await settle();
    expect(sn.exchanges).toHaveLength(1);

    sn.forced.push({ status: 429, body: { error: { message: "Too Many Requests", detail: "Rate limit exceeded" }, status: "failure" }, headers: { "retry-after": "0", "x-ratelimit-limit": "100" } });
    const throttled = track(new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", backoffMs: 10 }));
    throttled.send(proof({ ip: "198.51.100.21" }));
    await until(() => throttled.stats().sent === 1);
    expect(sn.records).toHaveLength(1);
    expect(sn.violations).toEqual([]);
  });
});

// ---- Jira Cloud REST v3 and Data Center REST v2 -------------------------------------------

interface JiraIssue {
  id: string;
  key: string;
  fields: Json;
  category: "new" | "indeterminate" | "done";
  comments: unknown[];
}

interface JiraFake extends Fake {
  issues: JiraIssue[];
}

const JIRA_TRANSITIONS = [
  { id: "11", name: "To Do", to: { statusCategory: { key: "new" } } },
  { id: "21", name: "In Progress", to: { statusCategory: { key: "indeterminate" } } },
  { id: "31", name: "Done", to: { statusCategory: { key: "done" } } },
];

/** Atlassian Document Format as the sinks may send it: paragraphs of plain text nodes. */
function checkAdf(doc: unknown, field: string, bad: (rule: string) => void): void {
  if (!isObject(doc) || doc["type"] !== "doc" || doc["version"] !== 1 || !Array.isArray(doc["content"])) {
    bad(`${field} must be an ADF doc (type doc, version 1, content)`);
    return;
  }
  for (const block of doc["content"]) {
    if (!isObject(block) || block["type"] !== "paragraph" || !Array.isArray(block["content"])) {
      bad(`${field}: each block must be a paragraph with content`);
      continue;
    }
    for (const inline of block["content"]) {
      // ADF refuses an empty text node.
      if (!isObject(inline) || inline["type"] !== "text" || typeof inline["text"] !== "string" || inline["text"] === "") bad(`${field}: inline nodes must be non-empty text`);
      else if (inline["marks"] !== undefined) bad(`${field}: the sinks never send marks`);
    }
  }
}

async function jira(deployment: "cloud" | "datacenter"): Promise<JiraFake> {
  const issues: JiraIssue[] = [];
  const cloud = deployment === "cloud";
  const version = cloud ? "3" : "2";
  const api = `/rest/api/${version}`;
  const refused = (errors: Record<string, string>, errorMessages: string[] = []): Reply => ({ status: 400, body: { errorMessages, errors } });
  const state = await fake((exchange, bad) => {
    const expected = cloud ? `Basic ${Buffer.from("soc@example.com:atl-token").toString("base64")}` : "Bearer dc-pat";
    if (exchange.headers.authorization !== expected) {
      bad(`Authorization is ${exchange.headers.authorization ?? "missing"}, not ${cloud ? "Basic email:api_token" : "Bearer <PAT>"}`);
      return { status: 401, body: { errorMessages: ["You are not authenticated. Authentication required to perform this operation."], errors: {} } };
    }
    if (!/\bapplication\/json\b/.test(exchange.headers.accept ?? "")) bad("Accept must be application/json");
    if (!exchange.path.startsWith(api)) {
      bad(`${deployment} speaks ${api}, not ${exchange.path}`);
      return { status: 404, body: { errorMessages: ["Not found"], errors: {} } };
    }
    const path = exchange.path.slice(api.length);
    if (cloud && path === "/search") {
      bad("/rest/api/3/search was removed from Jira Cloud; use /rest/api/3/search/jql");
      return { status: 410, body: { errorMessages: ["The requested API has been removed. Please migrate to the /rest/api/3/search/jql API."], errors: {} } };
    }
    if (path === (cloud ? "/search/jql" : "/search")) {
      if (exchange.method !== "POST" && exchange.method !== "GET") bad("search takes GET or POST");
      const body = exchange.method === "POST" ? jsonBody(exchange, bad) : undefined;
      if (exchange.method === "POST" && body === undefined) return refused({}, ["Invalid request payload."]);
      const jql = String(body?.["jql"] ?? exchange.query.get("jql") ?? "");
      unknownKeys(body ?? {}, cloud ? ["jql", "nextPageToken", "maxResults", "fields", "expand", "properties", "fieldsByKeys", "failFast", "reconcileIssues"] : ["jql", "startAt", "maxResults", "fields", "expand", "properties", "fieldsByKeys", "validateQuery"], "the search", bad);
      const maxResults = Number(body?.["maxResults"] ?? 50);
      if (!Number.isInteger(maxResults) || maxResults < 0 || maxResults > (cloud ? 5000 : 1000)) bad("maxResults is out of range");
      if (body?.["fields"] !== undefined && (!Array.isArray(body["fields"]) || body["fields"].some((f) => typeof f !== "string"))) bad("fields must be a list of field ids");
      // Cloud's enhanced search refuses an unbounded query.
      const project = jql.match(/project = "([A-Z][A-Z0-9_]*)"/)?.[1];
      if (cloud && project === undefined) return refused({}, ["Unbounded JQL queries are not allowed here. Please add a search restriction to your query."]);
      const label = jql.match(/labels = "([^"]+)"/)?.[1];
      const openOnly = /statusCategory != Done/.test(jql);
      if (label === undefined || !openOnly) bad(`the fake reads only the sink's own query, not ${jql}`);
      const found = issues
        .filter((issue) => (project === undefined || issue.key.startsWith(`${project}-`)) && (issue.fields["labels"] as string[]).includes(label ?? "") && (!openOnly || issue.category !== "done"))
        .reverse()
        .slice(0, maxResults)
        .map((issue) => ({ id: issue.id, key: issue.key, self: `${state.url}${api}/issue/${issue.id}`, fields: {} }));
      return { status: 200, body: cloud ? { issues: found, isLast: true } : { startAt: 0, maxResults, total: found.length, issues: found } };
    }
    if (path === "/issue" && exchange.method === "POST") {
      const body = jsonBody(exchange, bad);
      if (body === undefined) return refused({}, ["Invalid request payload."]);
      unknownKeys(body, ["fields", "update", "transition", "properties", "historyMetadata"], "the create", bad);
      const fields = isObject(body["fields"]) ? body["fields"] : {};
      const errors: Record<string, string> = {};
      if (!isObject(fields["project"]) || fields["project"]["key"] !== "SEC") errors["project"] = "valid project is required";
      if (!isObject(fields["issuetype"]) || !["Task", "Bug"].includes(String(fields["issuetype"]["name"]))) errors["issuetype"] = "The issue type selected is invalid.";
      const summary = fields["summary"];
      if (typeof summary !== "string" || summary === "") errors["summary"] = "You must specify a summary of the issue.";
      else if (summary.length > 255) errors["summary"] = "Summary must be less than 255 characters.";
      else if (/[\r\n]/.test(summary)) errors["summary"] = "The summary is invalid because it contains newline characters.";
      if (cloud) checkAdf(fields["description"], "description", (rule) => (errors["description"] = rule));
      else if (typeof fields["description"] !== "string") errors["description"] = "Operation value must be a string";
      const labels = fields["labels"];
      if (!Array.isArray(labels)) errors["labels"] = "labels must be a list";
      else for (const label of labels) if (typeof label !== "string" || /\s/.test(label) || label.length > 255) errors["labels"] = `The label '${String(label)}' contains spaces which is invalid.`;
      if (fields["priority"] !== undefined && (!isObject(fields["priority"]) || !["Highest", "High", "Medium", "Low", "Lowest"].includes(String(fields["priority"]["name"])))) errors["priority"] = "Specify the Priority (name) in the string format";
      for (const field of Object.keys(errors)) bad(`${field}: ${errors[field]}`);
      if (Object.keys(errors).length > 0) return refused(errors);
      const id = String(10001 + issues.length);
      const issue: JiraIssue = { id, key: `SEC-${issues.length + 1}`, fields, category: "new", comments: [] };
      issues.push(issue);
      return { status: 201, body: { id, key: issue.key, self: `${state.url}${api}/issue/${id}` } };
    }
    const issuePath = path.match(/^\/issue\/([A-Z][A-Z0-9_]*-\d+)\/(comment|transitions)$/);
    if (issuePath === null) {
      bad(`no such resource ${exchange.method} ${exchange.path}`);
      return { status: 404, body: { errorMessages: ["Not found"], errors: {} } };
    }
    const issue = issues.find((i) => i.key === issuePath[1]);
    if (issue === undefined) return { status: 404, body: { errorMessages: ["Issue does not exist or you do not have permission to see it."], errors: {} } };
    if (issuePath[2] === "comment") {
      if (exchange.method !== "POST") bad("comments are added with POST");
      const body = jsonBody(exchange, bad);
      if (body === undefined) return refused({}, ["Invalid request payload."]);
      unknownKeys(body, ["body", "visibility", "properties"], "the comment", bad);
      if (cloud) checkAdf(body["body"], "comment body", bad);
      else if (typeof body["body"] !== "string" || body["body"] === "") bad("a Data Center comment body is a non-empty string");
      issue.comments.push(body["body"]);
      return { status: 201, body: { id: String(issue.comments.length), self: `${state.url}${api}/issue/${issue.id}/comment/${issue.comments.length}`, body: body["body"] } };
    }
    if (exchange.method === "GET") return { status: 200, body: { expand: "transitions", transitions: JIRA_TRANSITIONS } };
    if (exchange.method !== "POST") bad("transitions are run with POST");
    const body = jsonBody(exchange, bad);
    const transition = isObject(body?.["transition"]) ? body["transition"] : undefined;
    const target = JIRA_TRANSITIONS.find((t) => t.id === transition?.["id"]);
    if (typeof transition?.["id"] !== "string") bad(`transition.id must be a string, got ${JSON.stringify(transition?.["id"])}`);
    if (target === undefined) return refused({ transition: "Transition id is not valid for this issue." });
    issue.category = target.to.statusCategory.key as JiraIssue["category"];
    return { status: 204 };
  });
  return Object.assign(state, { issues });
}

describe("Jira Cloud REST v3 contract", () => {
  const cloudSink = (url: string, extra: Partial<ConstructorParameters<typeof JiraSink>[0]> = {}): JiraSink =>
    track(new JiraSink({ baseUrl: url, email: "soc@example.com", apiToken: "atl-token", project: "SEC", priority: { proof: "Highest" }, labels: ["honeypot"], ...extra }));

  it("searches with /search/jql, creates with ADF, comments, and runs the Done transition", async () => {
    const jc = await jira("cloud");
    const sink = cloudSink(jc.url, { autoClose: true, resolveAfterMs: 400, groupTtlMs: 60_000, dashboardUrl: "https://hp.example.com" });
    sink.send(proof({ path: "/[~admin]{html}<b>x</b>" }));
    sink.send(proof());
    await until(() => jc.issues[0]?.category === "done" && sink.stats().sent === 3, 5000);
    expect(jc.violations).toEqual([]);
    expect(jc.exchanges.map((e) => `${e.method} ${e.path}`)).toEqual([
      "POST /rest/api/3/search/jql",
      "POST /rest/api/3/issue",
      "POST /rest/api/3/issue/SEC-1/comment",
      "POST /rest/api/3/issue/SEC-1/comment",
      "GET /rest/api/3/issue/SEC-1/transitions",
      "POST /rest/api/3/issue/SEC-1/transitions",
    ]);
    expect(jc.issues[0]!.fields).toMatchObject({ priority: { name: "Highest" }, labels: ["honeypot", "hackerpot", expect.stringMatching(/^hackerpot-[0-9a-f]{24}$/)] });
    expect(JSON.parse(jc.exchanges.at(-1)!.raw)).toEqual({ transition: { id: "31" } });
    expect(sink.stats()).toMatchObject({ sent: 3, failed: 0 });
  });

  it("finds the open issue after a restart and comments instead of filing another", async () => {
    const jc = await jira("cloud");
    cloudSink(jc.url).send(proof());
    await until(() => jc.issues.length === 1);
    const restarted = cloudSink(jc.url);
    restarted.send(proof());
    await until(() => jc.issues[0]!.comments.length === 1);
    expect(jc.issues).toHaveLength(1);
    expect(jc.violations).toEqual([]);
  });

  it("does not retry a 400 field error", async () => {
    const jc = await jira("cloud");
    const errors: string[] = [];
    const sink = cloudSink(jc.url, { issueType: "Incident", backoffMs: 10, onError: (e) => errors.push(e.message) });
    sink.send(proof());
    await until(() => sink.stats().failed === 1);
    await settle();
    expect(jc.exchanges.map((e) => e.path)).toEqual(["/rest/api/3/search/jql", "/rest/api/3/issue"]);
    expect(errors.join("\n")).toMatch(/creating the issue answered 400/);
    // The refused issue type is the point of this test, not a sink mistake.
    jc.violations.length = 0;
  });

  it("waits out a 429's Retry-After before trying again", async () => {
    const jc = await jira("cloud");
    jc.forced.push({ status: 429, body: { errorMessages: ["Rate limit exceeded."], errors: {} }, headers: { "retry-after": "1", "x-ratelimit-limit": "100", "x-ratelimit-remaining": "0" } });
    const sink = cloudSink(jc.url, { backoffMs: 10 });
    sink.send(proof());
    await until(() => jc.issues.length === 1, 5000);
    const gap = jc.exchanges[1]!.at - jc.exchanges[0]!.at;
    expect(gap).toBeGreaterThanOrEqual(900);
    expect(jc.violations).toEqual([]);
  });
});

describe("Jira Data Center REST v2 contract", () => {
  it("searches with /rest/api/2/search, creates with a wiki string and a bearer PAT, and comments in wiki markup", async () => {
    const dc = await jira("datacenter");
    const sink = track(new JiraSink({ baseUrl: `${dc.url}/`, deployment: "datacenter", pat: "dc-pat", project: "SEC", resolveAfterMs: 400, groupTtlMs: 60_000 }));
    sink.send(proof({ path: "/[~admin]|{html}" }));
    sink.send(proof());
    await until(() => dc.issues[0]?.comments.length === 2, 5000);
    expect(dc.violations).toEqual([]);
    expect(dc.exchanges.map((e) => `${e.method} ${e.path}`)).toEqual(["POST /rest/api/2/search", "POST /rest/api/2/issue", "POST /rest/api/2/issue/SEC-1/comment", "POST /rest/api/2/issue/SEC-1/comment"]);
    expect(dc.issues[0]!.fields["description"]).toContain("\\[\\~admin\\]\\|\\{html\\}");
    // No autoClose: the issue stays with the people working it.
    expect(dc.issues[0]!.category).toBe("new");
  });
});

describe("Retry-After", () => {
  it("reads delta-seconds and an HTTP date", () => {
    expect(retryAfterMs("120")).toBe(120_000);
    expect(retryAfterMs(new Date(Date.UTC(2030, 0, 1, 0, 0, 30)).toUTCString(), Date.UTC(2030, 0, 1))).toBe(30_000);
    expect(retryAfterMs("soon")).toBeUndefined();
    expect(retryAfterMs(undefined)).toBeUndefined();
  });
});
