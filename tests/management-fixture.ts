import { HoneypotEngine } from "../src/core.js";
import { edlConnector } from "../src/blockpush/edl.js";
import { BlockPushService } from "../src/blockpush/service.js";
import { policyFromSpec } from "../src/config/index.js";
import { HoldService } from "../src/holds/index.js";
import { MemoryHoneytokenRegistry } from "../src/honeytokens/index.js";
import { ManagementServer, type ManagementServerOptions } from "../src/management/index.js";
import type { OperatorAction, OperatorLogEntry } from "../src/oplog.js";
import { PlaybookService } from "../src/playbooks/service.js";
import { parsePlaybooks } from "../src/playbooks/schema.js";
import { PolicyChanges } from "../src/policy/changes.js";
import { MemoryPolicyHistory } from "../src/policy/history.js";
import { SubjectRequests } from "../src/privacy/subjects.js";
import { MemoryStore } from "../src/stores/memory.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { CaseService } from "../src/triage/case-service.js";
import { TriageService } from "../src/triage/service.js";
import { DeceptionKits } from "../src/kits/service.js";
import { CaseTicketSync, type TicketConnector } from "../src/triage/ticket-sync.js";
import { hit } from "./helpers.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChangeControl } from "../src/change-control/index.js";
import { AccessGrants } from "../src/change-control/access.js";
import { describeConfig, parseConfig } from "../src/config/index.js";
import { kitToml, tempDir, writeKit } from "./kit-helpers.js";

/**
 * A management server with every optional feature on and some data in each, for the suites that
 * drive the whole API: the OpenAPI conformance test and the typed client's.
 */

export const ADMIN_KEY = "fixture-admin-key-0001";
export const READER_KEY = "fixture-reader-key-001";
export const SECOND_ADMIN_KEY = "fixture-second-admin-01";

export interface ManagementFixture {
  server: ManagementServer;
  base: string;
  store: MemoryStore;
  changes: PolicyChanges;
  blockPush: BlockPushService;
  /** One playbook: a scanner signature starts a run whose first step waits for approval, then a long wait. */
  playbooks: PlaybookService;
  changeControl: ChangeControl;
  accessGrants: AccessGrants;
  /** Proposes a change to the management keys through the controller, as a reload would. */
  proposeChange(name: string): string;
  kits: DeceptionKits;
  close(): Promise<void>;
}

export async function startFixture(options: { requireApproval?: boolean; overrides?: Partial<ManagementServerOptions> } = {}): Promise<ManagementFixture> {
  const store = new MemoryStore();
  const now = Date.now();
  const hits = [
    hit({ id: "a1", ip: "203.0.113.7", path: "/.env", fingerprint: "0123456789abcdef", timestamp: new Date(now - 120_000).toISOString(), sensor: { id: "s1", tenant: "acme" } }),
    hit({ id: "a2", ip: "203.0.113.7", path: "/wp-login.php", fingerprint: "0123456789abcdef", timestamp: new Date(now - 60_000).toISOString(), detections: [{ detector: "scanner-signature", summary: "probe", score: 30, certainty: "certain" }], score: 30, totalScore: 40 }),
    hit({ id: "a3", ip: "198.51.100.9", path: "/admin", timestamp: new Date(now - 30_000).toISOString(), headers: { "user-agent": "curl/8.4.0", accept: ["a", "b"] } }),
  ];
  for (const entry of hits) await store.record(entry);
  const entries: OperatorLogEntry[] = [];
  const operatorLog = {
    record: (action: OperatorAction) =>
      void entries.push({ seq: entries.length + 1, ts: new Date().toISOString(), actor: action.actor, action: action.action, outcome: action.outcome ?? "ok", prev: "0", hash: "0", ...(action.target !== undefined ? { target: action.target } : {}) }),
    query: () => entries,
  };
  operatorLog.record({ actor: "system", action: "service.start" });
  const engine = new HoneypotEngine({ enricher: null });
  const changes = new PolicyChanges({
    history: new MemoryPolicyHistory(),
    apply: (policy, by) => void engine.reconfigure({ policy }, { by }),
    build: policyFromSpec,
    operatorLog,
    requireApproval: options.requireApproval ?? false,
    hits: engine,
  });
  await changes.start({ blockThreshold: 40, tarpitThreshold: 15, rules: [] });
  const triageStore = new MemoryTriageStore();
  const triage = new TriageService({ store: triageStore, operatorLog });
  const cases = new CaseService({ store: triageStore, operatorLog });
  const caseSync = new CaseTicketSync({ cases, connectors: [fakeTicketConnector()], operatorLog });
  const edl = edlConnector({ secret: "fixture-edl-secret-0001" });
  const blockPush = new BlockPushService({
    connectors: [{ connector: edl, policy: { requireProof: true, minScore: 0, ttlMs: 3_600_000, maxEntries: 100, dryRun: false }, maxCallsPerMinute: 60 }],
    requireApproval: true,
    operatorLog,
  });
  const playbooks = new PlaybookService({
    playbooks: parsePlaybooks(
      {
        playbooks: [
          {
            name: "proof-note",
            trigger: { detector: ["scanner-signature"], dedup_by: "incident" },
            steps: [
              { id: "note", kind: "annotate", text: "proof from {ip}", approval: true },
              { id: "pause", kind: "wait", duration: "1h" },
            ],
          },
        ],
      },
      "fixture",
    ),
    effects: { annotate: async (h, text, by) => void (await triage.comment({ target: `incident:${h.id}`, kind: "incident", ip: h.ip }, text, by)) },
    operatorLog,
  });
  // Change control with a baseline and a way to propose, and time-limited access, kept in a
  // directory of their own.
  const stateDir = mkdtempSync(join(tmpdir(), "hackerpot-fixture-changes-"));
  const changeControl = new ChangeControl({ statePath: join(stateDir, "changes.json"), areas: ["auth"], operatorLog });
  const fileWith = (name: string): Record<string, unknown> => ({ management: { enabled: true, keys: [{ name, key: `${name}-secret-value-0001`, scopes: ["admin"] }] } });
  changeControl.plan(fileWith("baseline"), "baseline", "fixture.toml").commit("system");
  const proposeChange = (name: string): string => changeControl.plan(fileWith(name), name, "fixture.toml").commit("signal")?.id ?? "";
  const accessGrants = new AccessGrants({ statePath: join(stateDir, "grants.json"), maxDurationMs: 4 * 3_600_000, requestTtlMs: 3_600_000, operatorLog });
  const effective = parseConfig({ management: { enabled: true, keys: [{ name: "ops", key: ADMIN_KEY, scopes: ["admin"] }] }, store: { redis: { url: "redis://:hunter2-redis-password@redis:6379" } } }, "fixture.toml");
  // Two versions of one kit installed, the second active, so rollback has somewhere to go.
  const kits = new DeceptionKits({ dir: tempDir(), verify: { signers: [], allowUnsigned: true }, placeholders: { sensor: "s1", site: "" }, operatorLog });
  kits.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") }), "fixture");
  kits.install(writeKit({ "kit.toml": kitToml("wiki", "1.1.0") }), "fixture");
  kits.activate("wiki", "1.0.0", "fixture");
  kits.activate("wiki", "1.1.0", "fixture");
  // In memory only: a hold set by one suite is gone with its server.
  const holds = new HoldService({ path: "" });
  const server = new ManagementServer({
    store,
    host: "127.0.0.1",
    port: 0,
    keys: [
      { name: "ops", key: ADMIN_KEY, scopes: ["admin"] },
      { name: "ops2", key: SECOND_ADMIN_KEY, scopes: ["admin"] },
      { name: "reader", key: READER_KEY, scopes: ["incidents:read", "stats:read"] },
    ],
    operatorLog,
    intelExport: { taxii: true },
    privacy: new SubjectRequests({ store, triage, holds }),
    holds,
    triage,
    cases,
    caseSync,
    blockPush: { service: blockPush, edl },
    playbooks,
    kits,
    policyChanges: changes,
    changeControl,
    accessGrants,
    effectiveConfig: () => ({ config: JSON.parse(describeConfig(effective)) as Record<string, unknown>, configHash: "fixture", source: effective.source, changeControl: { enabled: true, areas: changeControl.areas } }),
    honeytokens: { registry: new MemoryHoneytokenRegistry(), defaults: { publicUrl: "https://files.example.com", urlPrefix: "/t/", dnsZone: "canary.example.com", databaseHost: "db.example.com" }, operatorLog },
    ...options.overrides,
  });
  await server.listen();
  const port = (server.address() as { port: number }).port;
  return {
    server,
    base: `http://127.0.0.1:${port}`,
    store,
    changes,
    blockPush,
    playbooks,
    changeControl,
    accessGrants,
    proposeChange,
    kits,
    close: async () => {
      await server.close();
      await blockPush.close();
      await playbooks.close();
      await caseSync.close();
    },
  };
}

/**
 * A Jira stand-in kept in memory: tickets FX-1, FX-2, … A webhook body is
 * `{ "ticket": "FX-1", "status": "resolved" }` and verifies by itself; the real connectors'
 * signatures are covered in case-ticket-sync.test.ts.
 */
function fakeTicketConnector(): TicketConnector {
  let next = 0;
  return {
    system: "jira",
    comments: true,
    open: async () => {
      next += 1;
      return { id: String(10_000 + next), key: `FX-${next}`, url: `https://tickets.example.com/browse/FX-${next}`, comments: [] };
    },
    lookup: async (key) => ({ id: key, key, comments: [] }),
    setStatus: async () => true,
    setAssignee: async () => true,
    addComment: async () => undefined,
    poll: async () => [],
    verify: (request) => ({ ok: true, timestampMs: request.nowMs, nonce: `${request.nowMs}:${request.rawBody}` }),
    parseWebhook: (body) => {
      const value = body as { ticket?: string; status?: "new" | "acknowledged" | "resolved" | "false_positive" };
      if (typeof value.ticket !== "string") return undefined;
      return { ticketId: value.ticket, updatedAt: new Date().toISOString(), actor: "fixture", ...(value.status !== undefined ? { status: value.status } : {}), comments: [], unmapped: [] };
    },
  };
}
