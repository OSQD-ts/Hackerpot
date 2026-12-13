import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  IncidentCounters,
  JiraSink,
  OpsgenieSink,
  PagerDutySink,
  PagingSink,
  ServiceNowSink,
  groupKey,
  jiraWikiText,
  parseConfig,
  pseudonymizingSink,
  Pseudonymizer,
  serviceNowText,
  applyEnvOverrides,
  createPagingSinks,
  describeConfig,
  planReload,
} from "../src/index.js";
import type { PagingAdapter, PagingContent, PagingGroupRef, PagingResolution } from "../src/index.js";
import type { HoneypotHit } from "../src/types.js";
import { hit } from "./helpers.js";

/**
 * The paging and ticketing sinks: grouping a burst into one alert, the hourly cap and its one
 * follow-up, resolving after silence, each service's request shape against a local server, and
 * what attacker text looks like once it reaches each format.
 */

interface Received {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const servers: http.Server[] = [];
afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

/** A local service: `answer` picks the status and body for each request. */
async function service(answer: (req: Received) => { status?: number; body?: unknown } = () => ({})): Promise<{ url: string; received: Received[] }> {
  const received: Received[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const entry = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      received.push(entry);
      const reply = answer(entry);
      res.writeHead(reply.status ?? 202, { "content-type": "application/json" });
      res.end(JSON.stringify(reply.body ?? { status: "success" }));
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, received };
}

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** A proven incident: a replayed honeytoken. */
function proof(overrides: Partial<HoneypotHit> = {}): HoneypotHit {
  return hit({ detections: [{ detector: "honeytoken", summary: "replayed token AKIA…", score: 100, certain: true, family: "honeytoken" }], score: 100, totalScore: 100, ...overrides });
}

/** An adapter that records calls instead of making them. */
function recorder(): PagingAdapter & { calls: Array<{ op: string; key: string; content?: PagingContent; resolution?: PagingResolution; count?: number }> } {
  const calls: Array<{ op: string; key: string; content?: PagingContent; resolution?: PagingResolution; count?: number }> = [];
  return {
    id: "recorder",
    calls,
    open: async (group: PagingGroupRef, content: PagingContent) => {
      calls.push({ op: "open", key: group.key, content });
      return undefined;
    },
    update: async (group: PagingGroupRef, content: PagingContent) => void calls.push({ op: "update", key: group.key, content }),
    resolve: async (group: PagingGroupRef, resolution: PagingResolution) => void calls.push({ op: "resolve", key: group.key, resolution }),
    suppressed: async (count: number, _windowMs: number, key: string) => void calls.push({ op: "suppressed", key, count }),
  };
}

describe("grouping a burst", () => {
  it("opens one alert for a burst and folds the rest past max_updates", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, { maxUpdates: 2 });
    for (let i = 0; i < 50; i += 1) sink.send(proof());
    await vi.advanceTimersByTimeAsync(100);
    expect(adapter.calls.map((c) => c.op)).toEqual(["open", "update", "update"]);
    expect(new Set(adapter.calls.map((c) => c.key)).size).toBe(1);
    expect(sink.stats()).toMatchObject({ opened: 1, folded: 47, sent: 3 });
  });

  it("reports what was folded on the next update once the window rolls", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, { maxUpdates: 1, updateWindowMs: 60_000 });
    for (let i = 0; i < 5; i += 1) sink.send(proof());
    await vi.advanceTimersByTimeAsync(61_000);
    sink.send(proof());
    await vi.advanceTimersByTimeAsync(10);
    const last = adapter.calls.at(-1)!;
    expect(last.op).toBe("update");
    expect(last.content?.folded).toBe(3);
    expect(last.content?.count).toBe(6);
  });

  it("keys by source and detector family by default, and as configured otherwise", () => {
    const a = proof({ ip: "198.51.100.1" });
    const b = proof({ ip: "198.51.100.2" });
    expect(groupKey(a, "source_detector")).not.toBe(groupKey(b, "source_detector"));
    expect(groupKey(a, "detector")).toBe(groupKey(b, "detector"));
    expect(groupKey(a, "source")).toMatch(/^hackerpot-[0-9a-f]{24}$/);
    expect(groupKey({ ...a, fingerprint: "fp1" }, "actor")).toBe(groupKey({ ...b, fingerprint: "fp1" }, "actor"));
    // Stable across processes: the same input, the same key.
    expect(groupKey(a, "source_detector")).toBe(groupKey(proof({ ip: "198.51.100.1" }), "source_detector"));
  });

  it("pages for proof only by default, and on min_score when told to", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const strict = new PagingSink(adapter, {});
    strict.send(hit({ totalScore: 500 }));
    const loose = new PagingSink(adapter, { proofOnly: false, minScore: 50 });
    loose.send(hit({ ip: "192.0.2.1", totalScore: 49 }));
    loose.send(hit({ ip: "192.0.2.2", totalScore: 50 }));
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls.map((c) => c.content?.source)).toEqual(["192.0.2.2"]);
    expect(adapter.calls[0]!.content?.level).toBe("high");
  });

  it("never pages for an incident triage marked alert: false", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, {});
    sink.send({ ...proof(), alert: false } as HoneypotHit);
    sink.notify({ type: "anomaly", at: new Date().toISOString() });
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls).toEqual([]);
  });
});

describe("the hourly cap", () => {
  it("suppresses past max_per_hour and sends one summary when the hour ends", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, { maxPerHour: 3, maxUpdates: 0 });
    for (let i = 0; i < 10; i += 1) sink.send(proof({ ip: `192.0.2.${i}` }));
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls.filter((c) => c.op === "open")).toHaveLength(3);
    expect(sink.stats().suppressed).toBe(7);
    await vi.advanceTimersByTimeAsync(3_600_000);
    const summaries = adapter.calls.filter((c) => c.op === "suppressed");
    expect(summaries).toEqual([{ op: "suppressed", key: expect.stringMatching(/^hackerpot-suppressed-\d+$/), count: 7 }]);
    // A new hour, a new budget (the summary took one of it).
    sink.send(proof({ ip: "192.0.2.200" }));
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls.filter((c) => c.op === "open")).toHaveLength(4);
  });

  it("counts suppressions in the sink metrics", () => {
    const text = new IncidentCounters().render(undefined, undefined, undefined, { sinks: { pagerduty: { sent: 2, dropped: 0, failed: 1, queued: 0, suppressed: 5 } } });
    expect(text).toContain('hackerpot_sink_dropped_total{sink="pagerduty",reason="rate_capped"} 5');
    expect(text).toContain('hackerpot_sink_dropped_total{sink="pagerduty",reason="failed"} 1');
  });
});

describe("resolving after silence", () => {
  it("resolves a group resolve_after after its last incident, and not before", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, { resolveAfterMs: 600_000 });
    sink.send(proof());
    await vi.advanceTimersByTimeAsync(300_000);
    sink.send(proof());
    await vi.advanceTimersByTimeAsync(500_000);
    expect(adapter.calls.some((c) => c.op === "resolve")).toBe(false);
    await vi.advanceTimersByTimeAsync(300_000);
    const resolve = adapter.calls.find((c) => c.op === "resolve");
    expect(resolve?.resolution?.count).toBe(2);
    expect(sink.openGroups).toBe(0);
    // The next incident opens a fresh alert.
    sink.send(proof());
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls.filter((c) => c.op === "open")).toHaveLength(2);
    await sink.close();
  });

  it("forgets the least recently seen group past max_groups", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    const sink = new PagingSink(adapter, { maxGroups: 2, maxPerHour: 0 });
    sink.send(proof({ ip: "192.0.2.1" }));
    sink.send(proof({ ip: "192.0.2.2" }));
    sink.send(proof({ ip: "192.0.2.1" }));
    sink.send(proof({ ip: "192.0.2.3" }));
    expect(sink.openGroups).toBe(2);
    sink.send(proof({ ip: "192.0.2.1" }));
    await vi.advanceTimersByTimeAsync(10);
    // 192.0.2.1 stayed (seen most recently), 192.0.2.2 was evicted.
    expect(adapter.calls.filter((c) => c.op === "open").map((c) => c.content?.source)).toEqual(["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
  });
});

describe("PagerDuty", () => {
  it("triggers with a dedup key, severity, links and no body or headers, then resolves", async () => {
    const pd = await service();
    const sink = new PagerDutySink({ routingKey: "R0UT1NG", url: `${pd.url}/v2/enqueue`, resolveAfterMs: 400, groupTtlMs: 60_000, dashboardUrl: "https://hp.example.com/" });
    sink.send(proof({ body: "password=hunter2", headers: { authorization: "Bearer secret-token" }, sensor: { id: "edge-1", site: "fra" } }));
    await until(() => pd.received.length === 1);
    const event = JSON.parse(pd.received[0]!.body);
    expect(pd.received[0]!.url).toBe("/v2/enqueue");
    expect(event).toMatchObject({ routing_key: "R0UT1NG", event_action: "trigger", dedup_key: expect.stringMatching(/^hackerpot-/) });
    expect(event.payload).toMatchObject({ severity: "critical", source: "edge-1", class: "honeytoken" });
    expect(event.payload.summary).toBe("HackerPot: proof, honeytoken from 203.0.113.7 on edge-1");
    expect(event.links[0].href).toMatch(/^https:\/\/hp\.example\.com\/#incidents\?id=/);
    expect(event.payload.custom_details.sensor).toBe("edge-1 (site fra)");
    expect(pd.received[0]!.body).not.toContain("hunter2");
    expect(pd.received[0]!.body).not.toContain("secret-token");
    await until(() => pd.received.length === 2, 5000);
    const resolve = JSON.parse(pd.received[1]!.body);
    expect(resolve).toMatchObject({ event_action: "resolve", dedup_key: event.dedup_key });
    await sink.close();
  });

  it("retries a refused request with backoff, then drops and counts it", async () => {
    const pd = await service(() => ({ status: 500 }));
    const errors: string[] = [];
    const sink = new PagerDutySink({ routingKey: "k", url: pd.url, maxRetries: 2, backoffMs: 10, onError: (e) => errors.push(e.message) });
    sink.send(proof());
    await until(() => sink.stats().failed === 1);
    expect(pd.received).toHaveLength(2);
    expect(errors.join("\n")).toMatch(/pagerduty: the Events API answered 500/);
  });
});

describe("Opsgenie", () => {
  it("creates an alert keyed by alias, notes follow-ups, and closes by alias", async () => {
    const og = await service();
    const sink = new OpsgenieSink({ apiKey: "g3n1e", url: og.url, responders: [{ type: "team", name: "SecOps" }], tags: ["honeypot"], resolveAfterMs: 400, groupTtlMs: 60_000 });
    sink.send(proof());
    sink.send(proof());
    await until(() => og.received.length === 2);
    const create = JSON.parse(og.received[0]!.body);
    expect(og.received[0]!.url).toBe("/v2/alerts");
    expect(og.received[0]!.headers.authorization).toBe("GenieKey g3n1e");
    expect(create).toMatchObject({ alias: expect.stringMatching(/^hackerpot-/), priority: "P1", responders: [{ type: "team", name: "SecOps" }], tags: ["honeypot", "proof"], entity: "203.0.113.7" });
    expect(create.message.length).toBeLessThanOrEqual(130);
    expect(og.received[1]!.url).toBe(`/v2/alerts/${create.alias}/notes?identifierType=alias`);
    await until(() => og.received.length === 3, 5000);
    expect(og.received[2]!.url).toBe(`/v2/alerts/${create.alias}/close?identifierType=alias`);
    await sink.close();
  });
});

describe("ServiceNow", () => {
  it("looks up the correlation id, creates an incident, and only notes on resolve", async () => {
    const sn = await service((req) => {
      if (req.method === "GET") return { status: 200, body: { result: [] } };
      if (req.method === "POST") return { status: 201, body: { result: { sys_id: "abc123" } } };
      return { status: 200, body: { result: {} } };
    });
    const sink = new ServiceNowSink({ instance: sn.url, username: "svc", password: "pw", assignmentGroup: "SOC", caller: "hackerpot", resolveAfterMs: 400, groupTtlMs: 60_000 });
    sink.send(proof({ path: "/x[code]<script>alert(1)</script>[/code]" }));
    await until(() => sn.received.length === 2);
    expect(sn.received[0]!.method).toBe("GET");
    expect(decodeURIComponent(sn.received[0]!.url)).toMatch(/^\/api\/now\/table\/incident\?sysparm_query=correlation_id=hackerpot-[0-9a-f]{24}\^active=true/);
    expect(sn.received[1]!.headers.authorization).toBe(`Basic ${Buffer.from("svc:pw").toString("base64")}`);
    const created = JSON.parse(sn.received[1]!.body);
    expect(created).toMatchObject({ urgency: "1", impact: "2", category: "security", assignment_group: "SOC", caller_id: "hackerpot", correlation_display: "HackerPot" });
    expect(created.description).not.toMatch(/\[code\]/i);
    expect(created.description).toContain("(code)");
    await until(() => sn.received.length === 3, 5000);
    expect(sn.received[2]!.method).toBe("PATCH");
    expect(sn.received[2]!.url).toBe("/api/now/table/incident/abc123");
    expect(JSON.parse(sn.received[2]!.body)).toEqual({ work_notes: expect.stringContaining("Resolved by HackerPot") });
    await sink.close();
  });

  it("adds to the open incident it finds, and gets an OAuth token first", async () => {
    const sn = await service((req) => {
      if (req.url === "/oauth_token.do") return { status: 200, body: { access_token: "tok", expires_in: 1800 } };
      if (req.method === "GET") return { status: 200, body: { result: [{ sys_id: "open1" }] } };
      return { status: 200, body: { result: {} } };
    });
    const sink = new ServiceNowSink({ instance: sn.url, clientId: "cid", clientSecret: "csecret" });
    sink.send(proof());
    await until(() => sn.received.length === 3);
    expect(sn.received[0]!.body).toBe("grant_type=client_credentials&client_id=cid&client_secret=csecret");
    expect(sn.received[1]!.headers.authorization).toBe("Bearer tok");
    expect(sn.received[2]).toMatchObject({ method: "PATCH", url: "/api/now/table/incident/open1" });
    expect(sn.received.some((r) => r.method === "POST" && r.url.startsWith("/api/now"))).toBe(false);
  });
});

describe("Jira", () => {
  it("searches once per group, comments on the open issue at most max_updates times", async () => {
    const jira = await service((req) => {
      if (req.url.endsWith("/search/jql")) return { status: 200, body: { issues: [{ key: "SEC-7" }] } };
      return { status: 201, body: {} };
    });
    const sink = new JiraSink({ baseUrl: jira.url, email: "a@example.com", apiToken: "t0k", project: "SEC", maxUpdates: 2 });
    for (let i = 0; i < 20; i += 1) sink.send(proof());
    await until(() => jira.received.length === 4);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(jira.received.map((r) => `${r.method} ${r.url}`)).toEqual([
      "POST /rest/api/3/search/jql",
      "POST /rest/api/3/issue/SEC-7/comment",
      "POST /rest/api/3/issue/SEC-7/comment",
      "POST /rest/api/3/issue/SEC-7/comment",
    ]);
    const search = JSON.parse(jira.received[0]!.body);
    expect(search.jql).toMatch(/^project = "SEC" AND labels = "hackerpot-[0-9a-f]{24}" AND statusCategory != Done/);
    expect(JSON.parse(jira.received[1]!.body).body.type).toBe("doc");
    expect(sink.stats().folded).toBe(17);
  });

  it("creates an issue with labels, priority and custom fields, as ADF on Cloud", async () => {
    const jira = await service((req) => (req.url.endsWith("/search/jql") ? { status: 200, body: { issues: [] } } : { status: 201, body: { key: "SEC-8" } }));
    const sink = new JiraSink({ baseUrl: jira.url, email: "a@example.com", apiToken: "t0k", project: "SEC", labels: ["honeypot"], priority: { proof: "Highest" }, fields: { customfield_10010: "{source} / {level}" } });
    sink.send(proof({ path: "/[~admin]{html}<b>" }));
    await until(() => jira.received.length === 2);
    const fields = JSON.parse(jira.received[1]!.body).fields;
    expect(jira.received[1]!.headers.authorization).toBe(`Basic ${Buffer.from("a@example.com:t0k").toString("base64")}`);
    expect(fields).toMatchObject({ project: { key: "SEC" }, issuetype: { name: "Task" }, priority: { name: "Highest" }, customfield_10010: "203.0.113.7 / proof" });
    expect(fields.labels).toEqual(["honeypot", "hackerpot", expect.stringMatching(/^hackerpot-/)]);
    expect(fields.description.type).toBe("doc");
    const texts = JSON.stringify(fields.description);
    expect(texts).toContain("[~admin]{html}<b>");
    expect(texts).not.toContain('"type":"mention"');
  });

  it("speaks REST v2 and escaped wiki markup on Data Center, with a bearer PAT", async () => {
    const jira = await service((req) => (req.url.endsWith("/search") ? { status: 200, body: { issues: [] } } : { status: 201, body: { key: "SEC-9" } }));
    const sink = new JiraSink({ baseUrl: jira.url, deployment: "datacenter", pat: "p4t", project: "SEC" });
    sink.send(proof({ path: "/a|b*c[~admin]{html}!x.png!http://evil" }));
    await until(() => jira.received.length === 2);
    expect(jira.received[0]!.url).toBe("/rest/api/2/search");
    expect(jira.received[1]!.headers.authorization).toBe("Bearer p4t");
    const description = JSON.parse(jira.received[1]!.body).fields.description as string;
    expect(description).toContain("\\|b\\*c\\[\\~admin\\]\\{html\\}\\!x.png\\!http:\\/\\/evil");
  });

  it("comments on resolve and runs the close transition only with autoClose", async () => {
    const jira = await service((req) => {
      if (req.url.endsWith("/search/jql")) return { status: 200, body: { issues: [] } };
      if (req.method === "GET") return { status: 200, body: { transitions: [{ id: "31", name: "Done" }] } };
      return { status: 201, body: { key: "SEC-10" } };
    });
    const sink = new JiraSink({ baseUrl: jira.url, email: "a@example.com", apiToken: "t", project: "SEC", resolveAfterMs: 300, groupTtlMs: 60_000, autoClose: true });
    sink.send(proof());
    await until(() => jira.received.length === 5, 5000);
    expect(jira.received.slice(2).map((r) => `${r.method} ${r.url}`)).toEqual([
      "POST /rest/api/3/issue/SEC-10/comment",
      "GET /rest/api/3/issue/SEC-10/transitions",
      "POST /rest/api/3/issue/SEC-10/transitions",
    ]);
    expect(JSON.parse(jira.received[4]!.body)).toEqual({ transition: { id: "31" } });
    await sink.close();
  });
});

describe("hostile text", () => {
  it("strips controls and bidi overrides, and escapes each format", () => {
    expect(serviceNowText("a\r\nb\u202ec[CODE]x[/code]")).toBe("a b c(code)x(/code)");
    expect(jiraWikiText("{noformat}[link|http://x]")).toBe("\\{noformat\\}\\[link\\|http:\\/\\/x\\]");
  });

  it("sends pseudonyms, not addresses, when wrapped for [privacy] scope sinks", async () => {
    const pd = await service();
    const sink = new PagerDutySink({ routingKey: "k", url: pd.url });
    const wrapped = pseudonymizingSink(sink, new Pseudonymizer({ key: "k".repeat(40) }));
    await wrapped.notify({ type: "hit", at: new Date().toISOString(), incident: proof({ ip: "198.51.100.77" }) });
    await until(() => pd.received.length === 1);
    expect(pd.received[0]!.body).not.toContain("198.51.100.77");
  });

  it("masks the address with mask_ip", async () => {
    vi.useFakeTimers();
    const adapter = recorder();
    new PagingSink(adapter, { maskIp: true }).send(proof({ ip: "198.51.100.77" }));
    await vi.advanceTimersByTimeAsync(10);
    expect(adapter.calls[0]!.content?.source).toBe("198.51.100.0/24");
  });
});

describe("configuration", () => {
  it("is off by default and builds nothing", () => {
    expect(createPagingSinks(parseConfig({}, "<t>"))).toEqual([]);
  });

  it("builds each sink from its section, with secrets from the environment", async () => {
    const config = applyEnvOverrides(
      parseConfig(
        {
          pagerduty: { enabled: true, resolve_after: "30m" },
          opsgenie: { enabled: true, region: "eu", responders: ["team:SecOps"] },
          servicenow: { instance: "acme", username: "svc" },
          jira: { base_url: "https://acme.atlassian.net", email: "a@example.com", project: "SEC" },
          dashboard: { public_url: "https://hp.example.com" },
        },
        "<t>",
      ),
      { PAGERDUTY_ROUTING_KEY: "r", OPSGENIE_API_KEY: "o", SERVICENOW_PASSWORD: "p", JIRA_API_TOKEN: "j" },
    );
    const sinks = createPagingSinks(config);
    expect(sinks.map((sink) => sink.id)).toEqual(["pagerduty", "opsgenie", "servicenow", "jira"]);
    const printed = describeConfig(config);
    for (const secret of ['"r"', '"o"', '"p"', '"j"']) expect(printed).not.toContain(`: ${secret}`);
    await Promise.all(sinks.map((sink) => sink.close()));
  });

  it("refuses a missing secret, a bad responder, a bad project and resolve_after past group_ttl", () => {
    expect(() => applyEnvOverrides(parseConfig({ pagerduty: { enabled: true } }, "<t>"), {})).toThrow(/PAGERDUTY_ROUTING_KEY/);
    expect(() => parseConfig({ opsgenie: { responders: ["SecOps"] } }, "<t>")).toThrow(/responders/);
    expect(() => parseConfig({ jira: { base_url: "https://x", project: "sec" } }, "<t>")).toThrow(/project/);
    expect(() => parseConfig({ pagerduty: { resolve_after: "2d" } }, "<t>")).toThrow(/resolve_after/);
    expect(() => parseConfig({ pagerduty: { severity: { proof: "loud" } } }, "<t>")).toThrow(/severity\.proof/);
    expect(() => parseConfig({ jira: { fields: { "bad field": "x" } } }, "<t>")).toThrow(/field id/);
  });

  it("is restart-only on reload", () => {
    const before = parseConfig({}, "<t>");
    const after = parseConfig({ jira: { group_by: "source" } }, "<t>");
    expect(planReload(before, after).requiresRestart.map((r) => r.key)).toContain("jira");
  });
});
