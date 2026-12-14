import { HoneypotEngine } from "../src/core.js";
import { edlConnector } from "../src/blockpush/edl.js";
import { BlockPushService } from "../src/blockpush/service.js";
import { policyFromSpec } from "../src/config/index.js";
import { MemoryHoneytokenRegistry } from "../src/honeytokens/index.js";
import { ManagementServer, type ManagementServerOptions } from "../src/management/index.js";
import type { OperatorAction, OperatorLogEntry } from "../src/oplog.js";
import { PolicyChanges } from "../src/policy/changes.js";
import { MemoryPolicyHistory } from "../src/policy/history.js";
import { SubjectRequests } from "../src/privacy/subjects.js";
import { MemoryStore } from "../src/stores/memory.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { CaseService } from "../src/triage/case-service.js";
import { TriageService } from "../src/triage/service.js";
import { hit } from "./helpers.js";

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
  const edl = edlConnector({ secret: "fixture-edl-secret-0001" });
  const blockPush = new BlockPushService({
    connectors: [{ connector: edl, policy: { requireProof: true, minScore: 0, ttlMs: 3_600_000, maxEntries: 100, dryRun: false }, maxCallsPerMinute: 60 }],
    requireApproval: true,
    operatorLog,
  });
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
    privacy: new SubjectRequests({ store, triage }),
    triage,
    cases,
    blockPush: { service: blockPush, edl },
    policyChanges: changes,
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
    close: async () => {
      await server.close();
      await blockPush.close();
    },
  };
}
