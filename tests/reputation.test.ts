import { describe, expect, it, vi } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { ManualClock } from "../src/internal/clock.js";
import {
  MAX_REPUTATION_SCORE_BUMP,
  ReputationQuotaError,
  ReputationService,
  abuseIpdbProvider,
  describeReputation,
  greyNoiseProvider,
  type ReputationProvider,
  type ReputationSource,
  type ReputationVerdict,
} from "../src/reputation/index.js";
import { MemoryStore } from "../src/stores/memory.js";
import type { HoneypotHit, ReputationLookup } from "../src/types.js";

const IP = "203.0.113.9"; // documentation range: treated as non-global
const PUBLIC = "8.8.8.8";
const PUBLIC2 = "1.1.1.1";

const flush = async (): Promise<void> => {
  for (let i = 0; i < 10; i++) await new Promise((resolve) => setImmediate(resolve));
};

function provider(answer: (ip: string) => Promise<ReputationSource | undefined>, id: "abuseipdb" | "greynoise" = "abuseipdb"): ReputationProvider & { calls: string[] } {
  const calls: string[] = [];
  return {
    id,
    calls,
    lookup: async (ip) => {
      calls.push(ip);
      return answer(ip);
    },
  };
}

const malicious = async (): Promise<ReputationSource> => ({ provider: "abuseipdb", verdict: "malicious", score: 100, reports: 42 });

function response(status: number, body: unknown, headers: Record<string, string> = {}) {
  return { status, headers: { get: (name: string) => headers[name.toLowerCase()] ?? null }, json: async () => body };
}

describe("the providers", () => {
  it("reads AbuseIPDB's check answer into a verdict, with the key in a header", async () => {
    const fetch = vi.fn(async () => response(200, { data: { abuseConfidenceScore: 90, totalReports: 12, usageType: "Data Center/Web Hosting/Transit", countryCode: "NL" } }));
    const source = await abuseIpdbProvider({ apiKey: "k", fetch }).lookup(PUBLIC, AbortSignal.timeout(1000));
    expect(source).toMatchObject({ provider: "abuseipdb", verdict: "malicious", score: 90, reports: 12, country: "NL" });
    const [url, init] = fetch.mock.calls[0] as unknown as [string, { headers: Record<string, string> }];
    expect(url).toContain("api.abuseipdb.com/api/v2/check");
    expect(url).not.toContain("k&");
    expect(init.headers["Key"]).toBe("k");
  });

  it("turns AbuseIPDB's 429 into a quota error that says when to come back", async () => {
    const fetch = async () => response(429, {}, { "retry-after": "120" });
    await expect(abuseIpdbProvider({ apiKey: "k", fetch, clock: new ManualClock(0) }).lookup(PUBLIC, AbortSignal.timeout(1000))).rejects.toMatchObject({ name: "ReputationQuotaError", retryAt: 120_000 });
  });

  it("reads GreyNoise community answers, and a 404 as unseen", async () => {
    const seen = async () => response(200, { noise: true, riot: false, classification: "malicious", name: "unknown", last_seen: "2026-12-12" });
    expect(await greyNoiseProvider({ fetch: seen }).lookup(PUBLIC, AbortSignal.timeout(1000))).toMatchObject({ provider: "greynoise", verdict: "malicious", noise: true });
    const benign = async () => response(200, { noise: false, riot: true, classification: "benign", name: "Google" });
    expect(await greyNoiseProvider({ fetch: benign }).lookup(PUBLIC, AbortSignal.timeout(1000))).toMatchObject({ verdict: "benign", name: "Google" });
    expect(await greyNoiseProvider({ fetch: async () => response(404, {}) }).lookup(PUBLIC, AbortSignal.timeout(1000))).toBeUndefined();
  });

  it("refuses the enterprise edition without a key", () => {
    expect(() => greyNoiseProvider({ edition: "enterprise" })).toThrow(/API key/);
  });
});

describe("the service", () => {
  it("returns at once and answers later: nothing on the caller's path waits", async () => {
    let release!: (s: ReputationSource) => void;
    const p = provider(() => new Promise((resolve) => (release = resolve)));
    const service = new ReputationService({ providers: [{ provider: p }] });
    const results: ReputationVerdict[] = [];
    service.request(PUBLIC, (v) => void results.push(v));
    expect(service.peek(PUBLIC)).toBeUndefined();
    expect(results).toEqual([]);
    release({ provider: "abuseipdb", verdict: "suspicious", score: 40 });
    await flush();
    expect(results[0]?.verdict).toBe("suspicious");
    expect(service.peek(PUBLIC)?.verdict).toBe("suspicious");
  });

  it("caches answers and non-answers, each for its own time", async () => {
    const clock = new ManualClock(Date.parse("2026-12-13T12:00:00Z"));
    const p = provider(async (ip) => (ip === PUBLIC ? malicious() : undefined));
    const service = new ReputationService({ providers: [{ provider: p }], clock, ttlMs: 60_000, negativeTtlMs: 10_000 });
    service.request(PUBLIC);
    service.request(PUBLIC2);
    await flush();
    service.request(PUBLIC);
    service.request(PUBLIC2);
    await flush();
    expect(p.calls).toEqual([PUBLIC, PUBLIC2]);
    expect(service.peek(PUBLIC2)?.verdict).toBe("unknown");
    clock.advance(11_000);
    expect(service.peek(PUBLIC2)).toBeUndefined();
    expect(service.peek(PUBLIC)?.verdict).toBe("malicious");
    service.request(PUBLIC2);
    await flush();
    expect(p.calls).toEqual([PUBLIC, PUBLIC2, PUBLIC2]);
    expect(service.stats().cacheHits).toBeGreaterThan(0);
  });

  it("never sends a private or documentation address", async () => {
    const p = provider(malicious);
    const service = new ReputationService({ providers: [{ provider: p }] });
    for (const ip of [IP, "10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "not-an-ip"]) service.request(ip);
    await flush();
    expect(p.calls).toEqual([]);
  });

  it("asks once for an address already being looked up", async () => {
    const p = provider(async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
      return malicious();
    });
    const service = new ReputationService({ providers: [{ provider: p }] });
    const results: string[] = [];
    for (let i = 0; i < 5; i++) service.request(PUBLIC, (v) => void results.push(v.verdict));
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(p.calls).toHaveLength(1);
    expect(results).toHaveLength(5);
  });

  it("keeps to the per-minute rate limit", async () => {
    const clock = new ManualClock(Date.parse("2026-12-13T12:00:00Z"));
    const p = provider(malicious);
    const service = new ReputationService({ providers: [{ provider: p, limits: { requestsPerMinute: 2, dailyQuota: 0 } }], clock });
    for (let i = 1; i <= 5; i++) service.request(`8.8.4.${i}`);
    await flush();
    expect(p.calls).toHaveLength(2);
    clock.advance(61_000);
    service.request("8.8.4.5");
    await flush();
    expect(p.calls).toHaveLength(3);
  });

  it("stops at the daily quota, says so once, and resumes the next UTC day", async () => {
    const clock = new ManualClock(Date.parse("2026-12-13T12:00:00Z"));
    const notices: string[] = [];
    const p = provider(malicious);
    const service = new ReputationService({ providers: [{ provider: p, limits: { requestsPerMinute: 100, dailyQuota: 2 } }], clock, onNotice: (m) => void notices.push(m) });
    for (let i = 1; i <= 4; i++) service.request(`8.8.4.${i}`);
    await flush();
    expect(p.calls).toHaveLength(2);
    expect(notices.filter((n) => n.includes("stopped"))).toHaveLength(1);
    expect(service.stats().exhausted["abuseipdb"]).toBe("2026-12-14T00:00:00.000Z");
    clock.advance(12 * 3_600_000 + 1000);
    service.request("8.8.4.9");
    await flush();
    expect(p.calls).toHaveLength(3);
    expect(notices.some((n) => n.includes("resume"))).toBe(true);
  });

  it("pauses a provider that reports its quota spent", async () => {
    const clock = new ManualClock(Date.parse("2026-12-13T12:00:00Z"));
    const p = provider(async () => {
      throw new ReputationQuotaError("spent", clock.now() + 3_600_000);
    });
    const service = new ReputationService({ providers: [{ provider: p }], clock });
    service.request("8.8.4.1");
    await flush();
    service.request("8.8.4.2");
    await flush();
    expect(p.calls).toHaveLength(1);
  });

  it("gives up on a slow provider at the timeout and counts the failure", async () => {
    const errors: string[] = [];
    const p: ReputationProvider = {
      id: "greynoise",
      lookup: (_ip, signal) => new Promise((_resolve, reject) => signal.addEventListener("abort", () => reject(new Error("aborted")))),
    };
    const service = new ReputationService({ providers: [{ provider: p }], timeoutMs: 20, onError: (e) => void errors.push(e.message) });
    service.request(PUBLIC);
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(errors).toEqual(["aborted"]);
    expect(service.stats().failures["greynoise"]).toBe(1);
    expect(service.peek(PUBLIC)).toBeUndefined();
  });

  it("drops lookups past the waiting list rather than queueing without end", () => {
    const p = provider(() => new Promise(() => undefined));
    const service = new ReputationService({ providers: [{ provider: p }], concurrency: 1, maxPending: 2 });
    for (let i = 1; i <= 10; i++) service.request(`8.8.4.${i}`);
    expect(service.stats().dropped).toBe(7);
  });

  it("refuses a bump above the cap", () => {
    expect(() => new ReputationService({ providers: [], scoreBump: MAX_REPUTATION_SCORE_BUMP + 1 })).toThrow(RangeError);
    const service = new ReputationService({ providers: [], scoreBump: 3 });
    expect(service.scoreBump({ verdict: "malicious", checkedAt: "", sources: [] })).toBe(3);
    expect(service.scoreBump({ verdict: "suspicious", checkedAt: "", sources: [] })).toBe(0);
  });

  it("forgets an address on request and keeps no address in a verdict", async () => {
    const service = new ReputationService({ providers: [{ provider: provider(malicious) }] });
    service.request(PUBLIC);
    await flush();
    expect(JSON.stringify(service.peek(PUBLIC))).not.toContain(PUBLIC);
    expect(service.forget(PUBLIC)).toBe(1);
    expect(service.peek(PUBLIC)).toBeUndefined();
  });

  it("describes a verdict in one line", () => {
    expect(describeReputation({ verdict: "malicious", checkedAt: "x", sources: [{ provider: "abuseipdb", verdict: "malicious", score: 97 }] })).toContain("malicious");
  });
});

/** A lookup that already knows the answer, for driving the engine. */
function known(verdict: ReputationVerdict, bump: number): ReputationLookup & { requested: string[] } {
  const requested: string[] = [];
  return {
    requested,
    peek: () => verdict,
    scoreBump: () => bump,
    request: (ip) => void requested.push(ip),
  };
}

const MALICIOUS: ReputationVerdict = { verdict: "malicious", checkedAt: "2026-12-13T00:00:00.000Z", sources: [{ provider: "abuseipdb", verdict: "malicious", score: 100 }] };
const CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";
const facts = (ip = PUBLIC) => ({ method: "GET", path: "/.env", query: {}, headers: { host: "x", "user-agent": CHROME }, ip });

describe("reputation in the engine", () => {
  it("attaches a cached verdict and adds the bump, capped", async () => {
    const hits: HoneypotHit[] = [];
    const plain = new HoneypotEngine({ enricher: null, onHit: (h) => void hits.push(h) });
    const base = await plain.evaluate(facts());
    const engine = new HoneypotEngine({ enricher: null, reputation: known(MALICIOUS, 1000), onHit: (h) => void hits.push(h) });
    const result = await engine.evaluate(facts());
    expect(result.score).toBe(base.score + MAX_REPUTATION_SCORE_BUMP);
    expect(hits[1]?.reputation).toMatchObject({ verdict: "malicious", scoreBump: MAX_REPUTATION_SCORE_BUMP });
  });

  it("adds nothing for a NaN or negative bump", async () => {
    const plain = await new HoneypotEngine({ enricher: null }).evaluate(facts());
    expect((await new HoneypotEngine({ enricher: null, reputation: known(MALICIOUS, Number.NaN) }).evaluate(facts())).score).toBe(plain.score);
    expect((await new HoneypotEngine({ enricher: null, reputation: known(MALICIOUS, -10) }).evaluate(facts())).score).toBe(plain.score);
  });

  it("is never proof: the verdict adds no certain detection", async () => {
    const result = await new HoneypotEngine({ enricher: null, reputation: known(MALICIOUS, 5) }).evaluate(facts());
    expect(result.detections.some((d) => d.certain === true)).toBe(false);
    expect(result.detections.some((d) => d.detector.includes("reputation"))).toBe(false);
  });

  it("never blocks on its own points: a block the bump alone reached is decided again without it", async () => {
    // Blocks at a score threshold the request reaches only with the reputation points.
    const plain = await new HoneypotEngine({ enricher: null }).evaluate(facts());
    const threshold = plain.score + 1;
    const policy = (ctx: { score?: number }) => ((ctx.score ?? 0) >= threshold ? "block" : "not-found");
    const engine = new HoneypotEngine({ enricher: null, policy, reputation: known(MALICIOUS, 5) });
    const result = await engine.evaluate(facts());
    expect(result.actionId).toBe("not-found");
    expect(result.reason).toMatch(/Reputation points alone may not cause a block/);
  });

  it("leaves a block that stands without the points", async () => {
    const engine = new HoneypotEngine({ enricher: null, policy: () => "block", reputation: known(MALICIOUS, 5) });
    expect((await engine.evaluate(facts())).actionId).toBe("block");
  });

  it("is still refused by the proof guard: a reputation-backed block without proof is downgraded", async () => {
    const engine = new HoneypotEngine({ enricher: null, policy: () => "block", reputation: known(MALICIOUS, 5) });
    const result = await engine.evaluate(facts(), { blockRequiresProof: true, unprovenBlockFallback: "not-found" });
    expect(result.actionId).toBe("not-found");
    expect(result.downgradedFrom).toBe("block");
  });

  it("asks for a lookup only after the hit is recorded, and annotates the stored record", async () => {
    const store = new MemoryStore();
    let answer!: (v: ReputationVerdict) => void;
    const lookup: ReputationLookup = {
      peek: () => undefined,
      scoreBump: () => 0,
      request: (_ip, onResult) => void (answer = onResult!),
    };
    const order: string[] = [];
    const engine = new HoneypotEngine({ enricher: null, store, reputation: lookup, onHit: () => void order.push("hit") });
    const evaluated = engine.evaluate(facts());
    await evaluated;
    expect(order).toEqual(["hit"]);
    const [before] = await store.list();
    expect(before?.reputation).toBeUndefined();
    answer(MALICIOUS);
    await flush();
    const [after] = await store.list();
    expect(after?.reputation?.verdict).toBe("malicious");
  });

  it("survives a lookup that throws", async () => {
    const errors: unknown[] = [];
    const lookup: ReputationLookup = {
      peek: () => {
        throw new Error("boom");
      },
      scoreBump: () => 0,
      request: () => {
        throw new Error("boom");
      },
    };
    const engine = new HoneypotEngine({ enricher: null, reputation: lookup, onError: (e: unknown) => void errors.push(e) });
    const result = await engine.evaluate(facts());
    expect(result.detections.length).toBeGreaterThan(0);
    expect(errors.length).toBeGreaterThan(0);
  });
});
