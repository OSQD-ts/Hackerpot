import { afterEach, describe, expect, it } from "vitest";
import { IpAllowlist } from "../src/allowlist.js";
import { CompositeBlocklist, MemoryBlocklist } from "../src/blocklist.js";
import { HoneypotServer } from "../src/adapters/server.js";
import { applyIocEntries } from "../src/intel/index.js";
import { ManagementServer, MemoryStore, TAXII_MEDIA_TYPE, type HoneypotHit } from "../src/index.js";
import { acceptsTaxii, taxiiCollectionId } from "../src/management/taxii.js";
import { parseConfig, planReload } from "../src/config/index.js";
import { hit, portOf } from "./helpers.js";

/**
 * The read-only TAXII 2.1 server and the MISP event route on the management API: discovery,
 * paging, filters, the date headers, content negotiation, the refusal of writes, and the rule
 * that everything published was observed first-hand.
 */

const KEY = "taxii-test-key";
const COLLECTION = "/taxii2/api/collections/hackerpot-indicators";

function seed(count: number): HoneypotHit[] {
  return Array.from({ length: count }, (_, i) =>
    hit({ ip: `198.51.100.${i + 1}`, timestamp: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString(), score: 10 + i }),
  );
}

describe("TAXII 2.1 on the management API", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  async function start(hits: HoneypotHit[], intelExport: ConstructorParameters<typeof ManagementServer>[0]["intelExport"] = { taxii: true, sensorName: "edge-1" }): Promise<number> {
    const store = new MemoryStore();
    for (const h of hits) store.record(h);
    server = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [KEY], ...(intelExport ? { intelExport } : {}) });
    await server.listen();
    return portOf(server);
  }

  async function get(port: number, path: string, headers: Record<string, string> = {}, method = "GET"): Promise<{ status: number; headers: Headers; body: any }> {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { authorization: `Bearer ${KEY}`, accept: TAXII_MEDIA_TYPE, ...headers } });
    const text = await res.text();
    return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : undefined };
  }

  it("is not served unless turned on", async () => {
    const port = await start(seed(1), { sensorName: "edge-1" });
    expect((await get(port, "/taxii2/")).status).toBe(404);
  });

  it("requires a management key like every other read", async () => {
    const port = await start(seed(1));
    const res = await fetch(`http://127.0.0.1:${port}/taxii2/`, { headers: { accept: TAXII_MEDIA_TYPE } });
    expect(res.status).toBe(401);
  });

  it("serves discovery, the API root, and the collection", async () => {
    const port = await start(seed(1));
    const discovery = await get(port, "/taxii2/");
    expect(discovery.status).toBe(200);
    expect(discovery.headers.get("content-type")).toBe(TAXII_MEDIA_TYPE);
    expect(discovery.body).toMatchObject({ default: "/taxii2/api/", api_roots: ["/taxii2/api/"] });
    expect((await get(port, "/taxii2/api/")).body).toMatchObject({ versions: [TAXII_MEDIA_TYPE], max_content_length: 0 });
    const collections = (await get(port, "/taxii2/api/collections/")).body.collections;
    expect(collections).toEqual([expect.objectContaining({ id: taxiiCollectionId(), alias: "hackerpot-indicators", can_read: true, can_write: false, media_types: ["application/stix+json;version=2.1"] })]);
    // Addressable by id or alias, with or without the trailing slash.
    expect((await get(port, `/taxii2/api/collections/${taxiiCollectionId()}/`)).body.id).toBe(taxiiCollectionId());
    expect((await get(port, COLLECTION)).status).toBe(200);
    expect((await get(port, "/taxii2/api/collections/nope/")).status).toBe(404);
  });

  it("pages objects with limit and next, and reports the date range of each page", async () => {
    const port = await start(seed(5));
    const seen: string[] = [];
    let next: string | undefined;
    let pages = 0;
    do {
      const page = await get(port, `${COLLECTION}/objects/?limit=4${next ? `&next=${next}` : ""}`);
      expect(page.status).toBe(200);
      const objects = page.body.objects as Array<{ id: string; modified?: string; created: string }>;
      expect(objects.length).toBeLessThanOrEqual(4);
      const added = objects.map((o) => o.modified ?? o.created);
      expect(page.headers.get("x-taxii-date-added-first")).toBe(added[0]);
      expect(page.headers.get("x-taxii-date-added-last")).toBe(added[added.length - 1]);
      seen.push(...objects.map((o) => o.id));
      next = page.body.more ? page.body.next : undefined;
      if (page.body.more) expect(typeof page.body.next).toBe("string");
      pages += 1;
    } while (next !== undefined);
    // marking + identity + attack pattern + 5 indicators + 5 sightings + 5 relationships.
    expect(seen).toHaveLength(18);
    expect(new Set(seen).size).toBe(18);
    expect(pages).toBe(5);
  });

  it("caps limit at the ceiling and refuses a malformed one", async () => {
    const port = await start(seed(1));
    expect((await get(port, `${COLLECTION}/objects/?limit=999999`)).status).toBe(200);
    expect((await get(port, `${COLLECTION}/objects/?limit=abc`)).status).toBe(400);
    expect((await get(port, `${COLLECTION}/objects/?limit=0`)).status).toBe(400);
    expect((await get(port, `${COLLECTION}/objects/?next=garbage`)).status).toBe(400);
    const bad = await get(port, `${COLLECTION}/objects/?added_after=yesterday`);
    expect(bad.status).toBe(400);
    expect(bad.body).toMatchObject({ http_status: "400", title: "Bad added_after" });
  });

  it("filters by added_after, match[type] and match[id]", async () => {
    const port = await start(seed(3));
    const after = await get(port, `${COLLECTION}/objects/?added_after=2026-11-01T00:01:00.000Z`);
    // Only the source last seen at 00:02 is newer: its indicator, sighting and relationship.
    expect(after.body.objects.map((o: { type: string }) => o.type).sort()).toEqual(["indicator", "relationship", "sighting"]);
    const indicators = await get(port, `${COLLECTION}/objects/?match[type]=indicator`);
    expect(indicators.body.objects).toHaveLength(3);
    const id = indicators.body.objects[0].id as string;
    const one = await get(port, `${COLLECTION}/objects/?match[id]=${id}`);
    expect(one.body.objects.map((o: { id: string }) => o.id)).toEqual([id]);
    const byPath = await get(port, `${COLLECTION}/objects/${id}/`);
    expect(byPath.body.objects.map((o: { id: string }) => o.id)).toEqual([id]);
    expect((await get(port, `${COLLECTION}/objects/indicator--00000000-0000-5000-8000-000000000000/`)).status).toBe(404);
    const none = await get(port, `${COLLECTION}/objects/?match[type]=malware`);
    expect(none.body).toEqual({ more: false });
    expect(none.headers.get("x-taxii-date-added-first")).toBeNull();
  });

  it("serves a manifest of the same objects", async () => {
    const port = await start(seed(2));
    const manifest = await get(port, `${COLLECTION}/manifest/?match[type]=indicator`);
    expect(manifest.status).toBe(200);
    expect(manifest.body.objects).toHaveLength(2);
    for (const entry of manifest.body.objects) {
      expect(entry).toEqual({ id: expect.stringMatching(/^indicator--/), date_added: expect.any(String), version: entry.date_added, media_type: "application/stix+json;version=2.1" });
    }
  });

  it("applies the configured minimum score", async () => {
    const port = await start(seed(5), { taxii: true, minScore: 13 });
    const indicators = await get(port, `${COLLECTION}/objects/?match[type]=indicator`);
    expect(indicators.body.objects).toHaveLength(2);
  });

  it("answers 406 to an Accept it does not speak", async () => {
    const port = await start(seed(1));
    expect((await get(port, "/taxii2/", { accept: "application/vnd.oasis.taxii+json; version=2.0" })).status).toBe(406);
    expect((await get(port, "/taxii2/", { accept: "application/taxii+json;version=2.0" })).status).toBe(406);
    expect((await get(port, "/taxii2/", { accept: "text/html" })).status).toBe(406);
    expect((await get(port, "/taxii2/", { accept: "application/taxii+json" })).status).toBe(200);
    expect(acceptsTaxii(undefined)).toBe(true);
    expect(acceptsTaxii("text/html, */*;q=0.1")).toBe(true);
    expect(acceptsTaxii("application/taxii+json;version=2.1;q=0")).toBe(false);
  });

  it("is read only: a write is refused with 405", async () => {
    const port = await start(seed(1));
    for (const method of ["POST", "PUT", "DELETE"]) {
      const res = await get(port, `${COLLECTION}/objects/`, { "content-type": TAXII_MEDIA_TYPE }, method);
      expect(res.status).toBe(405);
      expect(res.headers.get("allow")).toBe("GET");
    }
  });
});

describe("GET /misp/event.json", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it("serves the MISP event, honouring min_score", async () => {
    const store = new MemoryStore();
    for (const h of seed(3)) store.record(h);
    server = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [KEY], intelExport: { sensorName: "edge-1", toIdsScore: 11 } });
    await server.listen();
    const port = portOf(server);
    const res = await fetch(`http://127.0.0.1:${port}/misp/event.json`, { headers: { "x-api-key": KEY } });
    expect(res.status).toBe(200);
    const { Event } = (await res.json()) as { Event: { Attribute: Array<{ value: string; to_ids: boolean }>; Orgc: { name: string } } };
    expect(Event.Orgc.name).toBe("edge-1");
    expect(Event.Attribute.map((a) => [a.value, a.to_ids])).toEqual([
      ["198.51.100.3", true],
      ["198.51.100.2", true],
      ["198.51.100.1", false],
    ]);
    const filtered = (await (await fetch(`http://127.0.0.1:${port}/misp/event.json?min_score=12`, { headers: { "x-api-key": KEY } })).json()) as { Event: { Attribute: unknown[] } };
    expect(filtered.Event.Attribute).toHaveLength(1);
  });
});

/**
 * The same composition `ioc-first-hand.test.ts` pins for `/ioc.txt`, through the new exports: an
 * address ingested from a peer's feed must not appear in a STIX object, a TAXII page or a MISP
 * attribute, because each of them would republish hearsay as this sensor's observation.
 */
describe("intel exports publish first-hand observations only", () => {
  it("never exports an address learned from a peer feed", async () => {
    const store = new MemoryStore();
    const feed = new MemoryBlocklist();
    const honeypot = new HoneypotServer({ store, blocklist: new CompositeBlocklist(new MemoryBlocklist(), feed), trustProxy: true, enricher: null });
    await honeypot.listen(0, "127.0.0.1");
    const management = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [KEY], intelExport: { taxii: true } });
    await management.listen();
    try {
      const ingested = "203.0.113.50";
      const observed = "198.51.100.60";
      applyIocEntries([ingested], { blocklist: feed, allowlist: new IpAllowlist([]) });
      const probe = (ip: string): Promise<Response> => fetch(`http://127.0.0.1:${portOf(honeypot)}/.env`, { headers: { "x-forwarded-for": ip } });
      expect((await probe(ingested)).status).toBe(403);
      await probe(observed);

      const headers = { authorization: `Bearer ${KEY}` };
      const taxii = await (await fetch(`http://127.0.0.1:${portOf(management)}${COLLECTION}/objects/?limit=1000`, { headers })).text();
      const misp = await (await fetch(`http://127.0.0.1:${portOf(management)}/misp/event.json`, { headers })).text();
      for (const document of [taxii, misp]) {
        expect(document).toContain(observed);
        expect(document).not.toContain(ingested);
      }
    } finally {
      await management.close();
      await honeypot.close();
    }
  });
});

describe("[intel.export] configuration", () => {
  it("defaults to TAXII off, TLP:AMBER and a 30-day TTL", () => {
    expect(parseConfig({}, "<test>").intel.export).toEqual({ sensorName: "hackerpot", tlp: "amber", indicatorTtlSeconds: 2_592_000, minScore: 0, toIdsScore: 40, taxii: false });
  });

  it("reads every key and refuses what would publish something invalid", () => {
    const config = parseConfig({ intel: { export: { sensor_name: "edge-1", tlp: "amber+strict", indicator_ttl_seconds: 60, min_score: 5, to_ids_score: 70, taxii: true } } }, "<test>");
    expect(config.intel.export).toEqual({ sensorName: "edge-1", tlp: "amber+strict", indicatorTtlSeconds: 60, minScore: 5, toIdsScore: 70, taxii: true });
    expect(config.intel.enabled).toBe(false);
    expect(() => parseConfig({ intel: { export: { tlp: "white" } } }, "<test>")).toThrow(/tlp/);
    expect(() => parseConfig({ intel: { export: { indicator_ttl_seconds: 0 } } }, "<test>")).toThrow(/indicator_ttl_seconds/);
    expect(() => parseConfig({ intel: { export: { indicator_ttl_seconds: 400_000_000 } } }, "<test>")).toThrow(/ten years/);
    expect(() => parseConfig({ intel: { export: { sensor_name: "" } } }, "<test>")).toThrow(/sensor_name/);
    expect(() => parseConfig({ intel: { export: { taxi: true } } }, "<test>")).toThrow(/unknown key.*taxi/);
  });

  it("names a changed export setting as needing a restart", () => {
    const running = parseConfig({}, "<test>");
    const next = parseConfig({ intel: { export: { taxii: true } } }, "<test>");
    expect(planReload(running, next).requiresRestart.map((r) => r.key)).toContain("intel.export");
  });
});
