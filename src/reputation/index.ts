/**
 * What third parties already say about an address: AbuseIPDB and GreyNoise lookups, off the
 * request path.
 *
 * Context, never evidence. A reputation verdict is somebody else's report about an address
 * that may since have been reassigned, shared behind a NAT or a VPN exit, or listed by
 * mistake. So a verdict is attached to incidents and may add a small, capped number of points,
 * and that is all it can do: it is never proof (`certain`), and the engine refuses a block that
 * only the reputation points made. See docs/operations/reputation.md.
 *
 * Never on the request path. The engine reads only what is already cached (`peek`, one map
 * lookup) and asks for a lookup after the incident is recorded (`request`, which returns at
 * once). The lookup runs later, bounded on every side: a per-provider rate limit and daily
 * quota, a timeout per call, a cap on lookups in flight and waiting (past it new ones are
 * dropped and counted, never queued without bound), and a cache with separate lifetimes for
 * an answer and for "this provider has never seen it".
 *
 * Pseudonymisation is respected by construction: the address is used in memory to ask, and
 * only the verdict, which names no address, is stored with an incident.
 */
import { isIP } from "node:net";
import { defaultIpEnricher } from "../enrichment.js";
import { systemClock, type Clock } from "../internal/clock.js";
import { TtlLru } from "../internal/lru.js";

/**
 * Most points a reputation verdict may add to an incident. Small on purpose: reputation is
 * hearsay, and a deployment's own detections must stay what decides. Public so a configured
 * bump above it is refused rather than silently capped.
 * @experimental
 */
export const MAX_REPUTATION_SCORE_BUMP = 5;

/**
 * Most entries the verdict cache holds. Public so a configured `cache_size` above it is refused.
 * @experimental
 */
export const MAX_REPUTATION_CACHE = 100_000;

/** @experimental */
export type ReputationProviderId = "abuseipdb" | "greynoise";

/**
 * One provider's reading, folded into four words.
 * @experimental
 */
export type ReputationClass = "malicious" | "suspicious" | "benign" | "unknown";

/**
 * What one provider said. No address: this is what is stored.
 * @experimental
 */
export interface ReputationSource {
  provider: ReputationProviderId;
  verdict: ReputationClass;
  /** AbuseIPDB: confidence of abuse, 0–100. */
  score?: number;
  /** AbuseIPDB: distinct reports in the window asked for. */
  reports?: number;
  /** AbuseIPDB: usage type ("Data Center/Web Hosting/Transit", …). */
  usage?: string;
  /** AbuseIPDB: two-letter country code. */
  country?: string;
  /** GreyNoise: `malicious`, `benign` or `unknown`. */
  classification?: string;
  /** GreyNoise: seen scanning the internet. */
  noise?: boolean;
  /** GreyNoise: a known business service (RIOT). */
  riot?: boolean;
  /** GreyNoise: the actor or service name. */
  name?: string;
  /** ISO-8601 or a date, as the provider gives it. */
  lastSeen?: string;
}

/**
 * The combined verdict an incident carries.
 * @experimental
 */
export interface ReputationVerdict {
  /** The worst reading across providers. */
  verdict: ReputationClass;
  /** ISO-8601, when the lookup finished. */
  checkedAt: string;
  sources: ReputationSource[];
  /** Points this verdict added to the incident it is attached to. Absent when none. */
  scoreBump?: number;
}

/**
 * Thrown by a provider when its quota or rate limit is spent, with when to try again.
 * @experimental
 */
export class ReputationQuotaError extends Error {
  override name = "ReputationQuotaError";
  constructor(
    message: string,
    /** Epoch ms after which the provider may be asked again. */
    readonly retryAt: number,
  ) {
    super(message);
  }
}

/**
 * One provider: asks about one address. Undefined means the provider has no record of it.
 * @experimental
 */
export interface ReputationProvider {
  readonly id: ReputationProviderId;
  lookup(ip: string, signal: AbortSignal): Promise<ReputationSource | undefined>;
}

type FetchLike = (url: string, init: { headers: Record<string, string>; signal: AbortSignal }) => Promise<{ status: number; headers: { get(name: string): string | null }; json(): Promise<unknown> }>;

const RANK: Record<ReputationClass, number> = { unknown: 0, benign: 1, suspicious: 2, malicious: 3 };

function startOfNextUtcDay(now: number): number {
  const d = new Date(now);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
}

function retryAfter(header: string | null, now: number): number {
  const seconds = Number(header);
  return Number.isFinite(seconds) && seconds > 0 ? now + Math.min(seconds, 86_400) * 1000 : startOfNextUtcDay(now);
}

function obj(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function text(value: unknown, max = 128): string | undefined {
  return typeof value === "string" && value !== "" ? value.slice(0, max) : undefined;
}

/** @experimental */
export interface AbuseIpdbOptions {
  apiKey: string;
  /** Reports older than this are ignored by AbuseIPDB. Default 90, at most 365. */
  maxAgeDays?: number;
  /** Confidence at or above which an address reads as malicious. Default 75. */
  maliciousAt?: number;
  /** Confidence at or above which it reads as suspicious. Default 25. */
  suspiciousAt?: number;
  fetch?: FetchLike;
  clock?: Clock;
}

/**
 * AbuseIPDB's `check` endpoint.
 * @experimental
 */
export function abuseIpdbProvider(options: AbuseIpdbOptions): ReputationProvider {
  const doFetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const clock = options.clock ?? systemClock;
  const maxAge = Math.min(Math.max(options.maxAgeDays ?? 90, 1), 365);
  const maliciousAt = options.maliciousAt ?? 75;
  const suspiciousAt = options.suspiciousAt ?? 25;
  return {
    id: "abuseipdb",
    async lookup(ip, signal) {
      const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=${maxAge}`;
      const response = await doFetch(url, { headers: { Key: options.apiKey, Accept: "application/json" }, signal });
      const now = clock.now();
      if (response.status === 429) throw new ReputationQuotaError("AbuseIPDB refused the lookup: the daily quota or rate limit is spent", retryAfter(response.headers.get("retry-after"), now));
      if (response.status === 401 || response.status === 403) throw new Error(`AbuseIPDB refused the API key (${response.status})`);
      if (response.status !== 200) throw new Error(`AbuseIPDB answered ${response.status}`);
      const data = obj(obj(await response.json())["data"]);
      const score = typeof data["abuseConfidenceScore"] === "number" ? Math.max(0, Math.min(100, data["abuseConfidenceScore"])) : 0;
      const reports = typeof data["totalReports"] === "number" && data["totalReports"] >= 0 ? Math.floor(data["totalReports"]) : 0;
      let verdict: ReputationClass = score >= maliciousAt ? "malicious" : score >= suspiciousAt ? "suspicious" : reports > 0 ? "benign" : "unknown";
      if (data["isWhitelisted"] === true) verdict = "benign";
      const source: ReputationSource = { provider: "abuseipdb", verdict, score, reports };
      const usage = text(data["usageType"]);
      if (usage !== undefined) source.usage = usage;
      const country = text(data["countryCode"], 2);
      if (country !== undefined) source.country = country;
      const last = text(data["lastReportedAt"], 40);
      if (last !== undefined) source.lastSeen = last;
      // The provider says how many lookups remain; at zero, stop before it starts refusing.
      if (response.headers.get("x-ratelimit-remaining") === "0") {
        const reset = Number(response.headers.get("x-ratelimit-reset"));
        throw Object.assign(new ReputationQuotaError("AbuseIPDB's daily quota is spent", Number.isFinite(reset) && reset > now / 1000 ? reset * 1000 : startOfNextUtcDay(now)), { source });
      }
      return reports === 0 && score === 0 && verdict === "unknown" ? undefined : source;
    },
  };
}

/** @experimental */
export interface GreyNoiseOptions {
  /** Required for the enterprise API; optional, but recommended, for the community API. */
  apiKey?: string;
  /** `community` (`/v3/community/{ip}`) or `enterprise` (`/v2/noise/context/{ip}`). Default community. */
  edition?: "community" | "enterprise";
  fetch?: FetchLike;
  clock?: Clock;
}

/**
 * GreyNoise's community or enterprise IP lookup.
 * @experimental
 */
export function greyNoiseProvider(options: GreyNoiseOptions = {}): ReputationProvider {
  const doFetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const clock = options.clock ?? systemClock;
  const enterprise = options.edition === "enterprise";
  if (enterprise && !options.apiKey) throw new Error("the GreyNoise enterprise API needs an API key");
  return {
    id: "greynoise",
    async lookup(ip, signal) {
      const url = enterprise ? `https://api.greynoise.io/v2/noise/context/${encodeURIComponent(ip)}` : `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`;
      const headers: Record<string, string> = { Accept: "application/json" };
      if (options.apiKey) headers["key"] = options.apiKey;
      const response = await doFetch(url, { headers, signal });
      const now = clock.now();
      if (response.status === 429) throw new ReputationQuotaError("GreyNoise refused the lookup: the quota or rate limit is spent", retryAfter(response.headers.get("retry-after"), now));
      if (response.status === 401 || response.status === 403) throw new Error(`GreyNoise refused the API key (${response.status})`);
      // The community API answers 404 for an address it has not observed.
      if (response.status === 404) return undefined;
      if (response.status !== 200) throw new Error(`GreyNoise answered ${response.status}`);
      const body = obj(await response.json());
      const classification = text(body["classification"], 32);
      if (enterprise && body["seen"] === false) return undefined;
      const riot = body["riot"] === true;
      const noise = enterprise ? body["seen"] === true : body["noise"] === true;
      let verdict: ReputationClass = "unknown";
      if (riot || classification === "benign") verdict = "benign";
      else if (classification === "malicious") verdict = "malicious";
      else if (noise) verdict = "suspicious";
      const source: ReputationSource = { provider: "greynoise", verdict, noise, riot };
      if (classification !== undefined) source.classification = classification;
      const name = text(enterprise ? body["actor"] : body["name"]);
      if (name !== undefined && name !== "unknown") source.name = name;
      const last = text(body["last_seen"], 40);
      if (last !== undefined) source.lastSeen = last;
      return source;
    },
  };
}

/** @experimental */
export interface ProviderLimits {
  /** Lookups a minute. Default 30. */
  requestsPerMinute?: number;
  /** Lookups a UTC day. 0 means no limit of our own (the provider's still applies). Default 1000. */
  dailyQuota?: number;
}

/** @experimental */
export interface ReputationServiceOptions {
  providers: ReadonlyArray<{ provider: ReputationProvider; limits?: ProviderLimits }>;
  /** Points a `malicious` verdict adds. Default 0; at most `MAX_REPUTATION_SCORE_BUMP`. */
  scoreBump?: number;
  /** Verdicts held. Default 10000. */
  cacheSize?: number;
  /** How long an answer is kept. Default 24 hours. */
  ttlMs?: number;
  /** How long "no provider has seen it" is kept. Default 6 hours. */
  negativeTtlMs?: number;
  /** Per lookup. Default 5000 ms. */
  timeoutMs?: number;
  /** Lookups running at once. Default 4. */
  concurrency?: number;
  /** Lookups waiting for a slot; past it new ones are dropped and counted. Default 200. */
  maxPending?: number;
  clock?: Clock;
  /** Failures (a provider down, a refused key). Each provider's failure is also counted. */
  onError?: (error: Error, provider: ReputationProviderId) => void;
  /** Operator-facing news: a quota spent, a quota renewed. Said once per change. */
  onNotice?: (message: string) => void;
}

/**
 * What the service counts, for `/metrics` and the startup line.
 * @experimental
 */
export interface ReputationStats {
  lookups: number;
  cacheHits: number;
  dropped: number;
  failures: Record<string, number>;
  /** Providers currently stopped by a spent quota, with when they resume (ISO-8601). */
  exhausted: Record<string, string>;
}

interface Gate {
  provider: ReputationProvider;
  perMinute: number;
  daily: number;
  minute: { start: number; count: number };
  day: { start: number; count: number };
  /** Epoch ms until which the provider is not asked. */
  pausedUntil: number;
}

/**
 * Looks addresses up, caches the answers and says what it knows. One per process.
 * See the module comment for the bounds.
 * @experimental
 */
export class ReputationService {
  private readonly gates: Gate[];
  private readonly positive: TtlLru<ReputationVerdict>;
  private readonly negative: TtlLru<ReputationVerdict>;
  /** Addresses whose last lookup failed, skipped for a minute so a dead provider is not hammered. */
  private readonly failed: TtlLru<true>;
  private readonly inFlight = new Map<string, Array<(verdict: ReputationVerdict) => void>>();
  private readonly waiting: string[] = [];
  private running = 0;
  private closed = false;
  private readonly clock: Clock;
  readonly bump: number;
  private readonly timeoutMs: number;
  private readonly concurrency: number;
  private readonly maxPending: number;
  private readonly onError: ReputationServiceOptions["onError"];
  private readonly onNotice: ReputationServiceOptions["onNotice"];
  private readonly counters = { lookups: 0, cacheHits: 0, dropped: 0 };
  private readonly failures: Record<string, number> = {};
  private readonly classify = defaultIpEnricher();

  constructor(options: ReputationServiceOptions) {
    this.clock = options.clock ?? systemClock;
    const bump = options.scoreBump ?? 0;
    if (!Number.isFinite(bump) || bump < 0 || bump > MAX_REPUTATION_SCORE_BUMP) throw new RangeError(`a reputation score bump must be between 0 and ${MAX_REPUTATION_SCORE_BUMP}, got ${bump}`);
    this.bump = bump;
    const size = options.cacheSize ?? 10_000;
    if (!Number.isInteger(size) || size < 1 || size > MAX_REPUTATION_CACHE) throw new RangeError(`a reputation cache size must be between 1 and ${MAX_REPUTATION_CACHE}`);
    this.positive = new TtlLru(size, options.ttlMs ?? 86_400_000, this.clock);
    this.negative = new TtlLru(size, options.negativeTtlMs ?? 21_600_000, this.clock);
    this.failed = new TtlLru(size, 60_000, this.clock);
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.concurrency = Math.max(1, options.concurrency ?? 4);
    this.maxPending = Math.max(0, options.maxPending ?? 200);
    this.onError = options.onError;
    this.onNotice = options.onNotice;
    const now = this.clock.now();
    this.gates = options.providers.map(({ provider, limits }) => {
      this.failures[provider.id] = 0;
      return {
        provider,
        perMinute: Math.max(1, limits?.requestsPerMinute ?? 30),
        daily: Math.max(0, limits?.dailyQuota ?? 1000),
        minute: { start: now, count: 0 },
        day: { start: startOfNextUtcDay(now) - 86_400_000, count: 0 },
        pausedUntil: 0,
      };
    });
  }

  /** The verdict already known for `ip`, without waiting and without asking anybody. */
  peek(ip: string): ReputationVerdict | undefined {
    if (this.gates.length === 0) return undefined;
    return this.positive.peek(ip) ?? this.negative.peek(ip);
  }

  /** Points `verdict` earns: the configured bump for `malicious`, nothing otherwise. */
  scoreBump(verdict: ReputationVerdict): number {
    return verdict.verdict === "malicious" ? this.bump : 0;
  }

  /**
   * Asks for a lookup of `ip` and returns at once. `onResult` is called with the verdict if one
   * arrives. Nothing happens for an address already known, one that is not publicly routable,
   * or when the waiting list is full (counted as dropped). Never throws.
   */
  request(ip: string, onResult?: (verdict: ReputationVerdict) => void): void {
    try {
      if (this.closed || this.gates.length === 0 || isIP(ip) === 0) return;
      if (this.peek(ip) !== undefined) {
        this.counters.cacheHits++;
        return;
      }
      // A private, loopback or documentation address means nothing to a public reputation
      // service, and sending it would describe the operator's own network to a third party.
      const category = this.classify.enrich(ip);
      if (category && "global" in category && category.global === false) return;
      if (this.failed.peek(ip) !== undefined) return;
      const callbacks = this.inFlight.get(ip);
      if (callbacks) {
        if (onResult && callbacks.length < 16) callbacks.push(onResult);
        return;
      }
      if (this.running >= this.concurrency && this.waiting.length >= this.maxPending) {
        this.counters.dropped++;
        return;
      }
      this.inFlight.set(ip, onResult ? [onResult] : []);
      if (this.running < this.concurrency) this.start(ip);
      else this.waiting.push(ip);
    } catch (err) {
      this.onError?.(err as Error, "abuseipdb");
    }
  }

  private start(ip: string): void {
    this.running++;
    this.lookup(ip)
      .catch(() => undefined)
      .finally(() => {
        this.running--;
        const next = this.waiting.shift();
        if (next !== undefined && !this.closed) this.start(next);
      });
  }

  /** Takes one lookup from a provider's budget, or says why it cannot. */
  private admit(gate: Gate, now: number): boolean {
    if (now < gate.pausedUntil) return false;
    if (gate.pausedUntil !== 0) {
      gate.pausedUntil = 0;
      this.onNotice?.(`reputation: ${gate.provider.id} lookups resume`);
    }
    if (now - gate.minute.start >= 60_000) gate.minute = { start: now, count: 0 };
    if (now >= gate.day.start + 86_400_000) gate.day = { start: startOfNextUtcDay(now) - 86_400_000, count: 0 };
    if (gate.minute.count >= gate.perMinute) return false;
    if (gate.daily > 0 && gate.day.count >= gate.daily) {
      this.pause(gate, startOfNextUtcDay(now), `the configured daily_quota of ${gate.daily} is spent`);
      return false;
    }
    gate.minute.count++;
    gate.day.count++;
    return true;
  }

  private pause(gate: Gate, until: number, why: string): void {
    if (gate.pausedUntil >= until) return;
    gate.pausedUntil = until;
    this.onNotice?.(`reputation: ${gate.provider.id} lookups stopped until ${new Date(until).toISOString()}: ${why}`);
  }

  private async lookup(ip: string): Promise<void> {
    const sources: ReputationSource[] = [];
    let answered = 0;
    let asked = 0;
    for (const gate of this.gates) {
      const now = this.clock.now();
      if (!this.admit(gate, now)) continue;
      asked++;
      this.counters.lookups++;
      try {
        const source = await gate.provider.lookup(ip, AbortSignal.timeout(this.timeoutMs));
        answered++;
        if (source) sources.push(source);
      } catch (err) {
        if (err instanceof ReputationQuotaError) {
          this.pause(gate, err.retryAt, err.message);
          const partial = (err as ReputationQuotaError & { source?: ReputationSource }).source;
          if (partial) {
            answered++;
            sources.push(partial);
          }
          continue;
        }
        this.failures[gate.provider.id] = (this.failures[gate.provider.id] ?? 0) + 1;
        this.onError?.(err as Error, gate.provider.id);
      }
    }
    const callbacks = this.inFlight.get(ip) ?? [];
    this.inFlight.delete(ip);
    if (asked === 0) return;
    if (answered === 0) {
      this.failed.set(ip, true);
      return;
    }
    let verdict: ReputationClass = "unknown";
    for (const source of sources) if (RANK[source.verdict] > RANK[verdict]) verdict = source.verdict;
    const result: ReputationVerdict = { verdict, checkedAt: new Date(this.clock.now()).toISOString(), sources };
    (sources.length > 0 ? this.positive : this.negative).set(ip, result);
    for (const callback of callbacks) {
      try {
        callback(result);
      } catch (err) {
        this.onError?.(err as Error, sources[0]?.provider ?? "abuseipdb");
      }
    }
  }

  /** Forgets one address, for an erasure request. */
  forget(ip: string): number {
    let removed = 0;
    if (this.positive.delete(ip)) removed++;
    if (this.negative.delete(ip)) removed++;
    if (this.failed.delete(ip)) removed++;
    return removed;
  }

  stats(): ReputationStats {
    const now = this.clock.now();
    const exhausted: Record<string, string> = {};
    for (const gate of this.gates) if (gate.pausedUntil > now) exhausted[gate.provider.id] = new Date(gate.pausedUntil).toISOString();
    return { ...this.counters, failures: { ...this.failures }, exhausted };
  }

  /** Stops starting lookups. Those in flight finish or time out on their own. */
  close(): void {
    this.closed = true;
    this.waiting.length = 0;
  }
}

/**
 * A one-line summary of a verdict, for a log line or an alert.
 * @experimental
 */
export function describeReputation(verdict: ReputationVerdict): string {
  const parts = verdict.sources.map((s) => {
    if (s.provider === "abuseipdb") return `AbuseIPDB ${s.score ?? 0}% (${s.reports ?? 0} reports)`;
    return `GreyNoise ${s.riot ? "RIOT" : (s.classification ?? "unknown")}${s.name ? ` (${s.name})` : ""}`;
  });
  return `${verdict.verdict}${parts.length > 0 ? `: ${parts.join(", ")}` : ""}`;
}
