import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { openApiStale } from "../scripts/openapi.js";
import { validateJsonSchema, type JsonSchema } from "../src/internal/json-schema.js";
import { DEFAULT_ROUTE_SCOPES, MANAGEMENT_OPERATIONS, MANAGEMENT_SCHEMAS, RouteScopes, buildOpenApiDocument, operationAccess, unversionedPath } from "../src/management/index.js";
import { samplePath } from "../src/management/openapi.js";
import { ADMIN_KEY, READER_KEY, SECOND_ADMIN_KEY, startFixture, type ManagementFixture } from "./management-fixture.js";

/**
 * The OpenAPI document against the server it describes.
 *
 * Every operation is called on a real ManagementServer holding fixture data, under `/v1`, and
 * each answer is validated against the schema the document gives for its status. An operation
 * with no probe here, a route in the table with no operation, or an answer its schema refuses
 * fails the suite: the document cannot drift from the server without somebody noticing.
 */

let fixture: ManagementFixture;
beforeAll(async () => {
  fixture = await startFixture({ requireApproval: true });
});
afterAll(async () => {
  await fixture.close();
});

const byId = new Map(MANAGEMENT_OPERATIONS.map((operation) => [operation.operationId, operation]));

async function call(operationId: string, path: string, init: { body?: unknown; key?: string } = {}): Promise<{ status: number; body: unknown; type: string }> {
  const operation = byId.get(operationId);
  if (operation === undefined) throw new Error(`no operation ${operationId}`);
  const response = await fetch(`${fixture.base}/v1${path}`, {
    method: operation.method,
    headers: { authorization: `Bearer ${init.key ?? ADMIN_KEY}`, accept: "application/taxii+json;version=2.1, application/json", ...(init.body !== undefined ? { "content-type": "application/json" } : {}) },
    ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
  });
  const type = response.headers.get("content-type") ?? "";
  const text = await response.text();
  const body = type.includes("json") ? JSON.parse(text) : text;
  const declared = operation.responses[response.status];
  expect(declared, `${operation.method} ${path} answered ${response.status}, which the document does not list: ${text.slice(0, 300)}`).toBeDefined();
  if (declared?.schema !== undefined) {
    const errors = validateJsonSchema(body, declared.schema, MANAGEMENT_SCHEMAS);
    expect(errors, `${operation.method} ${path} (${response.status}) does not match its schema`).toEqual([]);
  } else {
    expect(type.split(";")[0]).toBe((declared?.contentType ?? "application/json").split(";")[0]);
  }
  probed.add(operationId);
  return { status: response.status, body, type };
}

const probed = new Set<string>();

describe("the OpenAPI document", () => {
  it("has an operation for every route in the route table, and nothing the table does not know", () => {
    const routes = new RouteScopes(DEFAULT_ROUTE_SCOPES);
    for (const route of DEFAULT_ROUTE_SCOPES) {
      const covered = MANAGEMENT_OPERATIONS.some((operation) => {
        if (operation.method !== route.method) return false;
        const sample = samplePath(operation.path);
        return typeof route.path === "string" ? route.path === sample : route.path.test(sample);
      });
      expect(covered, `${route.method} ${String(route.path)} has no operation in src/management/openapi.ts`).toBe(true);
    }
    for (const operation of MANAGEMENT_OPERATIONS) {
      const sample = samplePath(operation.path);
      const mapped = DEFAULT_ROUTE_SCOPES.some((route) => route.method === operation.method && (typeof route.path === "string" ? route.path === sample : route.path.test(sample)));
      expect(mapped, `${operation.method} ${operation.path} is in the document but not the route table`).toBe(true);
      // The document's scope is the table's, by construction.
      expect(operationAccess(operation, routes).access).toBe(routes.lookup(operation.method, sample).access);
    }
  });

  it("names each operation once, uses only schemas it defines, and every schema is one the validator checks", () => {
    const ids = MANAGEMENT_OPERATIONS.map((operation) => operation.operationId);
    expect(new Set(ids).size).toBe(ids.length);
    const text = JSON.stringify(buildOpenApiDocument());
    for (const match of text.matchAll(/"#\/components\/schemas\/([A-Za-z]+)"/g)) expect(MANAGEMENT_SCHEMAS[match[1]!], match[1]).toBeDefined();
    // Validating an empty object surfaces any keyword outside the validator's subset.
    for (const [name, schema] of Object.entries(MANAGEMENT_SCHEMAS)) {
      const unknown = validateJsonSchema({}, schema, MANAGEMENT_SCHEMAS).filter((error) => error.includes("does not check"));
      expect(unknown, name).toEqual([]);
    }
  });

  it("is checked in up to date at openapi/hackerpot.openapi.json (npm run openapi)", () => {
    expect(openApiStale(), "run `npm run openapi` and commit openapi/hackerpot.openapi.json").toBe(false);
  });

  it("is served at /v1/openapi.json and /openapi.json without a key, the same bytes as the generator", async () => {
    const versioned = await fetch(`${fixture.base}/v1/openapi.json`);
    expect(versioned.status).toBe(200);
    const served = (await versioned.json()) as Record<string, unknown>;
    expect(served).toEqual(JSON.parse(JSON.stringify(buildOpenApiDocument())));
    expect(served["openapi"]).toBe("3.1.0");
    expect((await fetch(`${fixture.base}/openapi.json`)).status).toBe(200);
    // Nothing installation-specific: no version string of the package, no host.
    const text = JSON.stringify(served);
    expect(text).not.toContain("127.0.0.1");
  });

  it("answers every operation under /v1 with what its schema says", async () => {
    await call("getHealth", "/health");
    await call("getReady", "/ready");
    await call("getOpenApi", "/openapi.json");
    await call("listIncidents", "/incidents");
    await call("listIncidents", "/incidents?limit=1&until=2100-01-01T00:00:00Z");
    await call("getIncident", "/incidents/a1");
    await call("getIncident", "/incidents/missing");
    await call("listSessions", "/sessions");
    await call("getSession", "/sessions/203.0.113.7");
    await call("listActors", "/actors");
    await call("getActor", "/actors/0123456789abcdef");
    await call("getStats", "/stats");
    await call("listIoc", "/ioc");
    await call("listIocText", "/ioc.txt");
    await call("getMetrics", "/metrics");
    await call("listOperatorLog", "/oplog");
    await call("getSensor", "/sensor");
    await call("getMispEvent", "/misp/event.json");
    await call("getTaxiiDiscovery", "/taxii2/");
    await call("getTaxiiApiRoot", "/taxii2/api/");
    const collections = (await call("listTaxiiCollections", "/taxii2/api/collections/")).body as { collections: Array<{ id: string }> };
    const collection = collections.collections[0]!.id;
    await call("getTaxiiCollection", `/taxii2/api/collections/${collection}/`);
    await call("listTaxiiObjects", `/taxii2/api/collections/${collection}/objects/`);
    await call("getTaxiiManifest", `/taxii2/api/collections/${collection}/manifest/`);

    // Triage.
    await call("updateIncidentTriage", "/incidents/a1/triage", { body: { status: "acknowledged", owner: "alice" } });
    await call("getIncidentTriage", "/incidents/a1/triage");
    await call("commentIncident", "/incidents/a1/comments", { body: { text: "looked at it" } });
    await call("updateCaseTriage", "/cases/ip:203.0.113.7/triage", { body: { status: "resolved" } });
    await call("getCaseTriage", "/cases/ip:203.0.113.7/triage");
    await call("commentCase", "/cases/ip:203.0.113.7/comments", { body: { text: "closed" } });
    await call("bulkTriage", "/triage/bulk", { body: { ids: ["a2", "a3", "gone"], status: "false_positive" } });
    await call("listTriage", "/triage");
    // Explicit cases.
    const opened = (await call("createCase", "/cases", { body: { title: "scan from 203.0.113.7", severity: "high", incidents: ["a1"], cases: ["ip:198.51.100.9"] } })).body as { case: { id: string } };
    const other = (await call("createCase", "/cases", { body: { title: "follow-up" } })).body as { case: { id: string } };
    await call("listCases", "/cases?open=true");
    await call("getCase", `/cases/${opened.case.id}`);
    await call("getCase", "/cases/c_0000000000000000");
    await call("updateCase", `/cases/${opened.case.id}`, { body: { owner: "alice", status: "acknowledged" } });
    await call("commentCaseFile", `/cases/${opened.case.id}/comments`, { body: { text: "looking" } });
    await call("linkCase", `/cases/${opened.case.id}/links`, { body: { case: other.case.id } });
    await call("mergeIntoCase", `/cases/${opened.case.id}/merge`, { body: { incidents: ["a2"] } });
    await call("splitCase", `/cases/${opened.case.id}/split`, { body: { incidents: ["a2"], into: { title: "second wave" } } });
    await call("bulkCases", "/cases/bulk", { body: { ids: [other.case.id], severity: "low" } });
    await call("listCaseBreaches", "/cases/breaches");
    // Ticket sync, against the fixture's in-memory Jira stand-in.
    const ticketed = (await call("linkCaseTicket", `/cases/${other.case.id}/tickets`, { body: { system: "jira" } })).body as { case: { tickets: Array<{ id: string; key: string }> } };
    expect(ticketed.case.tickets[0]?.key).toMatch(/^FX-/);
    const applied = (await call("jiraTicketWebhook", "/cases/sync/jira", { body: { ticket: ticketed.case.tickets[0]?.id, status: "acknowledged" } })).body as { applied?: string[] };
    expect(applied.applied).toEqual(["status"]);
    await call("serviceNowTicketWebhook", "/cases/sync/servicenow", { body: {} });
    await call("getCaseSync", "/cases/sync");
    await call("pollCaseSync", "/cases/sync/poll");
    await call("unlinkCaseTicket", `/cases/${other.case.id}/tickets/jira`);
    const created = (await call("createSuppression", "/suppressions", { body: { detector: "decoy-path", reason: "test", expiresAt: new Date(Date.now() + 86_400_000).toISOString() } })).body as { suppression: { id: string } };
    await call("listSuppressions", "/suppressions");
    await call("deleteSuppression", `/suppressions/${created.suppression.id}`);

    // Policy, with approval required: a proposal, approved by a second key.
    await call("listPolicyVersions", "/policy/versions");
    await call("getPolicyVersion", "/policy/versions/1");
    const proposed = await call("proposePolicy", "/policy/proposals", { body: { rules: [{ id: "block-proven", match: { certain: true }, respondWith: "block" }], reason: "proof only" } });
    expect(proposed.status).toBe(202);
    const proposalId = (proposed.body as { proposal: { id: string } }).proposal.id;
    await call("listPolicyProposals", "/policy/proposals");
    await call("getPolicyProposal", `/policy/proposals/${proposalId}`);
    await call("approvePolicyProposal", `/policy/proposals/${proposalId}/approve`, { body: {}, key: SECOND_ADMIN_KEY });
    await call("diffPolicyVersions", "/policy/diff?from=1");
    const second = (await call("proposePolicy", "/policy/proposals", { body: { rules: [], reason: "back" } })).body as { proposal: { id: string } };
    await call("rejectPolicyProposal", `/policy/proposals/${second.proposal.id}/reject`, { body: { note: "no" }, key: SECOND_ADMIN_KEY });
    await call("rollbackPolicy", "/policy/rollback/1", { body: { reason: "undo" } });

    // Honeytokens.
    const planted = (await call("plantHoneytoken", "/honeytokens", { body: { kind: "aws", location: "repo infra/.env" } })).body as { honeytoken: { id: string } };
    await call("plantHoneytoken", "/honeytokens", { body: { kind: "document", location: "wiki", format: "html" } });
    await call("listHoneytokens", "/honeytokens");
    await call("getHoneytoken", `/honeytokens/${planted.honeytoken.id}`);
    await call("retireHoneytoken", `/honeytokens/${planted.honeytoken.id}/retire`);

    // Block push, with approval required: a hand nomination, approved by a second key, then
    // taken off again.
    await call("getBlockPush", "/blockpush");
    const nominated = (await call("nominateBlock", "/blockpush/pending", { body: { address: "203.0.113.50", reason: "seen in the trap" } })).body as { pending: { id: string } };
    await call("listPendingBlocks", "/blockpush/pending");
    await call("approvePendingBlock", `/blockpush/pending/${nominated.pending.id}/approve`, { body: { note: "agreed" }, key: SECOND_ADMIN_KEY });
    await fixture.blockPush.flush();
    await call("listBlockPushEntries", "/blockpush/entries");
    await call("getBlockPushFeed", "/blockpush/edl.txt");
    const again = (await call("nominateBlock", "/blockpush/pending", { body: { address: "203.0.113.51" } })).body as { pending: { id: string } };
    await call("rejectPendingBlock", `/blockpush/pending/${again.pending.id}/reject`, { body: { note: "no" }, key: SECOND_ADMIN_KEY });
    await call("unblockAddress", "/blockpush/entries/203.0.113.50");

    // Playbooks: two runs waiting for approval; one approved then cancelled, one rejected.
    await call("listPlaybooks", "/playbooks");
    const scanned = fixture.store.list().find((entry) => entry.id === "a2")!;
    fixture.playbooks.observe(scanned);
    fixture.playbooks.observe({ ...scanned, id: "a2-again" });
    await fixture.playbooks.tick();
    await fixture.playbooks.idle();
    const runs = (await call("listPlaybookRuns", "/playbooks/runs?status=active")).body as { runs: Array<{ id: string }> };
    const [first, latter] = runs.runs;
    await call("getPlaybookRun", `/playbooks/runs/${first!.id}`);
    await call("approvePlaybookStep", `/playbooks/runs/${first!.id}/steps/note/approve`, { body: { note: "fine" } });
    await call("rejectPlaybookStep", `/playbooks/runs/${latter!.id}/steps/note/reject`, { body: { note: "no" } });
    await fixture.playbooks.tick();
    await fixture.playbooks.idle();
    await call("cancelPlaybookRun", `/playbooks/runs/${first!.id}/cancel`, { body: { reason: "done" } });
    // The evidence bundle: 404 until a builder is attached, then the bytes (a stand-in builder:
    // the bundle's content is tested in compliance-evidence.test.ts).
    await call("getEvidenceBundle", "/compliance/evidence?framework=soc2");
    fixture.server.useEvidence(async () => ({ bytes: Buffer.from([0x1f, 0x8b]), sha256: "0".repeat(64) }));
    expect((await call("getEvidenceBundle", "/compliance/evidence?framework=nope")).status).toBe(400);
    expect((await call("getEvidenceBundle", "/compliance/evidence?framework=soc2&from=2026-11-01T00:00:00Z&to=2026-12-01T00:00:00Z")).status).toBe(200);
    fixture.server.useEvidence(undefined);
    // Change control: a change held by a reload, claimed, approved by another admin; another rejected.
    const changeId = fixture.proposeChange("next");
    await call("listChanges", "/changes");
    await call("getChange", `/changes/${changeId}`);
    await call("claimChange", `/changes/${changeId}/claim`, { body: { note: "rotating the ops key" } });
    await call("approveChange", `/changes/${changeId}/approve`, { body: { note: "agreed" }, key: SECOND_ADMIN_KEY });
    const otherChange = fixture.proposeChange("other");
    await call("rejectChange", `/changes/${otherChange}/reject`, { body: { note: "no" } });
    await call("getEffectiveConfig", "/config/effective");

    // Time-limited access: the reader asks, an admin approves and revokes; another is turned down.
    const requested = (await call("requestAccessGrant", "/access/grants", { body: { scope: "admin", duration: "30m", reason: "incident 42" }, key: READER_KEY })).body as { grant: { id: string } };
    await call("listAccessGrants", "/access/grants");
    await call("getAccessGrant", `/access/grants/${requested.grant.id}`, { key: READER_KEY });
    await call("approveAccessGrant", `/access/grants/${requested.grant.id}/approve`, { body: { note: "ok" } });
    await call("revokeAccessGrant", `/access/grants/${requested.grant.id}/revoke`, { body: { note: "done" } });
    const declined = (await call("requestAccessGrant", "/access/grants", { body: { scope: "ioc:read", duration: 600, reason: "feed check" }, key: READER_KEY })).body as { grant: { id: string } };
    await call("rejectAccessGrant", `/access/grants/${declined.grant.id}/reject`, {});
    // Deception kits: list, the active set, a rollback, an activation, a refusal, a deactivation.
    await call("listKits", "/kits");
    await call("getActiveKits", "/kits/active");
    await call("rollbackKit", "/kits/wiki/rollback");
    await call("activateKit", "/kits/activate", { body: { kit: "wiki", version: "1.1.0" } });
    expect((await call("activateKit", "/kits/activate", { body: { kit: "wiki", version: "9.9.9" } })).status).toBe(409);
    await call("deactivateKit", "/kits/wiki/deactivate");
    // Legal holds: one set, read, refused an erasure, then lifted.
    const hold = (await call("setHold", "/holds", { body: { reason: "matter 1", ips: ["198.51.100.9"] } })).body as { hold: { id: string } };
    await call("listHolds", "/holds?state=active");
    await call("getHold", `/holds/${hold.hold.id}`);
    await call("eraseSubject", "/privacy/subjects/198.51.100.9");
    await call("liftHold", `/holds/${hold.hold.id}?reason=closed`);

    // Data-subject requests last: the erasure removes the address.
    await call("exportSubject", "/privacy/subjects/198.51.100.9");
    await call("eraseSubject", "/privacy/subjects/198.51.100.9");
  });

  it("documents the live feed's messages, and serves it at /v1/stream", async () => {
    const ws = new WebSocket(`${fixture.base.replace("http", "ws")}/v1/stream`, { headers: { authorization: `Bearer ${ADMIN_KEY}` } });
    const first = await new Promise<string>((resolve, reject) => {
      ws.once("message", (data) => resolve(String(data)));
      ws.once("error", reject);
    });
    ws.close();
    expect(validateJsonSchema(JSON.parse(first), MANAGEMENT_SCHEMAS["StreamMessage"] as JsonSchema, MANAGEMENT_SCHEMAS)).toEqual([]);
    probed.add("streamIncidents");
  });

  it("probed every operation the document lists", () => {
    const missing = MANAGEMENT_OPERATIONS.map((operation) => operation.operationId).filter((id) => !probed.has(id));
    expect(missing, "add a probe for these operations").toEqual([]);
  });
});

describe("the /v1 prefix", () => {
  it("comes off once, and only as a whole segment", () => {
    expect(unversionedPath("/v1/incidents")).toBe("/incidents");
    expect(unversionedPath("/v1")).toBe("/");
    expect(unversionedPath("/v1/")).toBe("/");
    expect(unversionedPath("/v1x/incidents")).toBe("/v1x/incidents");
    expect(unversionedPath("/v1/v1/incidents")).toBe("/v1/incidents");
    expect(unversionedPath("/incidents")).toBe("/incidents");
  });

  it("is scoped exactly like the alias: the same 401, 403 and 200", async () => {
    for (const path of ["/incidents", "/stats", "/oplog", "/policy/versions", "/honeytokens"]) {
      for (const key of [undefined, "fixture-reader-key-001", ADMIN_KEY]) {
        const headers: Record<string, string> = key === undefined ? {} : { authorization: `Bearer ${key}` };
        const plain = await fetch(`${fixture.base}${path}`, { headers });
        const versioned = await fetch(`${fixture.base}/v1${path}`, { headers });
        expect(versioned.status, `${path} with ${key ?? "no key"}`).toBe(plain.status);
      }
    }
    // A doubled prefix is not a route: unmapped, so admin-only, and then not found.
    expect((await fetch(`${fixture.base}/v1/v1/incidents`, { headers: { authorization: "Bearer fixture-reader-key-001" } })).status).toBe(403);
  });
});

describe("the schema validator", () => {
  it("refuses what the schemas refuse", () => {
    const incident = MANAGEMENT_SCHEMAS["Incident"]!;
    expect(validateJsonSchema({}, incident, MANAGEMENT_SCHEMAS).some((error) => error.includes('missing required "id"'))).toBe(true);
    expect(validateJsonSchema({ type: "incident", incident: { id: 1 } }, MANAGEMENT_SCHEMAS["StreamMessage"]!, MANAGEMENT_SCHEMAS).length).toBeGreaterThan(0);
    expect(validateJsonSchema(1.5, { type: "integer" })).toEqual(["$: expected integer, got number"]);
    expect(validateJsonSchema(2, { type: "number" })).toEqual([]);
    expect(validateJsonSchema("x", { enum: ["a", "b"] })).toHaveLength(1);
    expect(validateJsonSchema({ a: 1, b: 2 }, { type: "object", properties: { a: { type: "integer" } }, additionalProperties: false })).toEqual(['$: unexpected field "b"']);
    expect(validateJsonSchema([1, "x"], { type: "array", items: { type: "integer" } })).toEqual(["$[1]: expected integer, got string"]);
    expect(validateJsonSchema(null, { type: ["string", "null"] })).toEqual([]);
    expect(validateJsonSchema("x", { $ref: "#/components/schemas/Nope" })).toEqual(["$: unresolved $ref #/components/schemas/Nope"]);
    expect(validateJsonSchema("x", { not: {} } as unknown as JsonSchema)[0]).toContain("does not check");
    // A $ref cycle is an error, not a stack overflow.
    const cyclic = { Loop: { $ref: "#/components/schemas/Loop" } };
    expect(validateJsonSchema({}, cyclic.Loop, cyclic)[0]).toContain("nested too deeply");
  });
});
