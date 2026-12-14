import { ConfigError, type Section } from "./reader.js";
import type { HackerpotConfig } from "./schema.js";
import { MAX_BLOCK_PUSH_ENTRIES, MAX_BLOCK_PUSH_PENDING, BlockPushService, type BlockPushConnectorSetup } from "../blockpush/service.js";
import { cloudflareConnector } from "../blockpush/cloudflare.js";
import { awsWafConnector } from "../blockpush/aws.js";
import { azureWafConnector } from "../blockpush/azure.js";
import { edlConnector, type EdlConnector } from "../blockpush/edl.js";
import type { BlockConnector } from "../blockpush/types.js";
import { AwsProvider, AzureProvider, type ProviderContext } from "../secrets/providers.js";
import type { OperatorLog } from "../oplog.js";
import type { CrawlerRanges } from "../crawler-ranges.js";

/**
 * `[blockpush]`: pushing proven attackers to the operator's own defences. Parsed here rather
 * than in `schema.ts` so the section, its cross-checks and the builder are read in one place.
 */

/**
 * The filter and limits one connector runs under; each connector section may override the
 * `[blockpush]` value of any of them.
 * @experimental
 */
export interface BlockPushPolicyConfig {
  dryRun: boolean;
  requireProof: boolean;
  minScore: number;
  ttlSeconds: number;
  maxEntries: number;
  maxCallsPerMinute: number;
}

/** @experimental */
export interface CloudflareBlockPushConfig extends BlockPushPolicyConfig {
  enabled: boolean;
  mode: "list" | "access_rules";
  apiToken: string;
  accountId: string;
  listId: string;
  zoneId: string;
  endpoint: string;
}

/** @experimental */
export interface AwsBlockPushConfig extends BlockPushPolicyConfig {
  enabled: boolean;
  /** Empty: `[secrets.aws] region`, then AWS_REGION. */
  region: string;
  scope: "REGIONAL" | "CLOUDFRONT";
  ipSetName: string;
  ipSetId: string;
  ipSetV6Name: string;
  ipSetV6Id: string;
  endpoint: string;
}

/** @experimental */
export interface AzureBlockPushConfig extends BlockPushPolicyConfig {
  enabled: boolean;
  kind: "front-door" | "application-gateway";
  subscriptionId: string;
  resourceGroup: string;
  policyName: string;
  ruleName: string;
  priority: number;
  endpoint: string;
}

/** @experimental */
export interface EdlBlockPushConfig extends BlockPushPolicyConfig {
  enabled: boolean;
  secret: string;
}

/** @experimental */
export interface BlockPushConfig extends BlockPushPolicyConfig {
  enabled: boolean;
  /** Ranges never pushed, besides the special-use ones built in: your own, your partners'. */
  neverBlock: string[];
  /** Never push an address inside a verified crawler's published range. Default true. */
  skipCrawlers: boolean;
  requireApproval: boolean;
  approversMin: number;
  approvalTtlSeconds: number;
  maxPending: number;
  batchSize: number;
  flushIntervalMs: number;
  maxAttempts: number;
  timeoutMs: number;
  statePath: string;
  cloudflare: CloudflareBlockPushConfig;
  aws: AwsBlockPushConfig;
  azure: AzureBlockPushConfig;
  edl: EdlBlockPushConfig;
}

const VENDOR_MAX = { cloudflareList: 10_000, aws: 10_000, azure: 600 } as const;

function policyOf(section: Section, defaults: BlockPushPolicyConfig, vendorMax: number): BlockPushPolicyConfig {
  const policy: BlockPushPolicyConfig = {
    dryRun: section.boolean("dry_run", defaults.dryRun),
    requireProof: section.boolean("require_proof", defaults.requireProof),
    minScore: section.integer("min_score", defaults.minScore),
    ttlSeconds: section.duration("ttl", defaults.ttlSeconds),
    maxEntries: section.integer("max_entries", Math.min(defaults.maxEntries, vendorMax)),
    maxCallsPerMinute: section.integer("max_calls_per_minute", defaults.maxCallsPerMinute),
  };
  if (policy.ttlSeconds < 60) section.fail("ttl", `must be at least 60 seconds, got ${policy.ttlSeconds}`);
  if (policy.maxEntries < 1 || policy.maxEntries > vendorMax) section.fail("max_entries", `must be from 1 to ${vendorMax}${vendorMax < MAX_BLOCK_PUSH_ENTRIES ? " (the vendor's own ceiling)" : ""}, got ${policy.maxEntries}`);
  if (policy.maxCallsPerMinute < 1 || policy.maxCallsPerMinute > 600) section.fail("max_calls_per_minute", `must be from 1 to 600, got ${policy.maxCallsPerMinute}`);
  return policy;
}

const httpUrl = (section: Section, key: string, value: string): string => {
  if (value !== "" && !/^https?:\/\/[^/\s]+/i.test(value)) section.fail(key, `must be an http(s) URL, got "${value}"`);
  return value;
};

/**
 * `[blockpush]` and its connector sections.
 * @experimental
 */
export function parseBlockPush(section: Section): BlockPushConfig {
  const base: BlockPushPolicyConfig = {
    dryRun: section.boolean("dry_run", false),
    requireProof: section.boolean("require_proof", true),
    minScore: section.integer("min_score", 0),
    ttlSeconds: section.duration("ttl", 86_400),
    maxEntries: section.integer("max_entries", 5000),
    maxCallsPerMinute: section.integer("max_calls_per_minute", 30),
  };
  if (base.ttlSeconds < 60) section.fail("ttl", `must be at least 60 seconds, got ${base.ttlSeconds}`);
  if (base.maxEntries < 1 || base.maxEntries > MAX_BLOCK_PUSH_ENTRIES) section.fail("max_entries", `must be from 1 to ${MAX_BLOCK_PUSH_ENTRIES}, got ${base.maxEntries}`);
  if (base.maxCallsPerMinute < 1 || base.maxCallsPerMinute > 600) section.fail("max_calls_per_minute", `must be from 1 to 600, got ${base.maxCallsPerMinute}`);

  const cf = section.section("cloudflare");
  const cloudflare: CloudflareBlockPushConfig = {
    enabled: cf.boolean("enabled", false),
    mode: cf.enum("mode", ["list", "access_rules"] as const, "list"),
    apiToken: cf.string("api_token", ""),
    accountId: cf.string("account_id", ""),
    listId: cf.string("list_id", ""),
    zoneId: cf.string("zone_id", ""),
    endpoint: httpUrl(cf, "endpoint", cf.string("endpoint", "https://api.cloudflare.com/client/v4")),
    ...policyOf(cf, base, cf.string("mode", "list") === "list" ? VENDOR_MAX.cloudflareList : MAX_BLOCK_PUSH_ENTRIES),
  };
  if (cloudflare.enabled) {
    if (cloudflare.mode === "list" && (cloudflare.accountId === "" || cloudflare.listId === "")) cf.fail(cloudflare.accountId === "" ? "account_id" : "list_id", 'is required with mode = "list"');
    if (cloudflare.mode === "access_rules" && cloudflare.zoneId === "" && cloudflare.accountId === "") cf.fail("zone_id", 'or account_id is required with mode = "access_rules"');
  }
  cf.done();

  const aw = section.section("aws");
  const aws: AwsBlockPushConfig = {
    enabled: aw.boolean("enabled", false),
    region: aw.string("region", ""),
    scope: aw.enum("scope", ["REGIONAL", "CLOUDFRONT"] as const, "REGIONAL"),
    ipSetName: aw.string("ip_set_name", ""),
    ipSetId: aw.string("ip_set_id", ""),
    ipSetV6Name: aw.string("ip_set_v6_name", ""),
    ipSetV6Id: aw.string("ip_set_v6_id", ""),
    endpoint: httpUrl(aw, "endpoint", aw.string("endpoint", "")),
    ...policyOf(aw, base, VENDOR_MAX.aws),
  };
  if (aws.enabled && (aws.ipSetName === "" || aws.ipSetId === "")) aw.fail(aws.ipSetName === "" ? "ip_set_name" : "ip_set_id", "is required");
  if ((aws.ipSetV6Name === "") !== (aws.ipSetV6Id === "")) aw.fail(aws.ipSetV6Name === "" ? "ip_set_v6_name" : "ip_set_v6_id", "is required with the other: an IPv6 set needs both its name and its id");
  // CloudFront's ACLs live in us-east-1 whatever the file says; a different region would be ignored.
  if (aws.scope === "CLOUDFRONT" && aws.region !== "" && aws.region !== "us-east-1") aw.fail("region", `must be "us-east-1" (or empty) with scope = "CLOUDFRONT", got "${aws.region}"`);
  aw.done();

  const az = section.section("azure");
  const azure: AzureBlockPushConfig = {
    enabled: az.boolean("enabled", false),
    kind: az.enum("kind", ["front-door", "application-gateway"] as const, "front-door"),
    subscriptionId: az.string("subscription_id", ""),
    resourceGroup: az.string("resource_group", ""),
    policyName: az.string("policy_name", ""),
    ruleName: az.string("rule_name", "HackerpotBlock"),
    priority: az.integer("priority", 90),
    endpoint: httpUrl(az, "endpoint", az.string("endpoint", "https://management.azure.com")),
    ...policyOf(az, base, VENDOR_MAX.azure),
  };
  if (azure.enabled) {
    for (const [key, value] of [["subscription_id", azure.subscriptionId], ["resource_group", azure.resourceGroup], ["policy_name", azure.policyName]] as const) {
      if (value === "") az.fail(key, "is required");
    }
  }
  if (!/^[A-Za-z][A-Za-z0-9]{0,127}$/.test(azure.ruleName)) az.fail("rule_name", `must start with a letter and hold only letters and digits (Front Door's rule), got "${azure.ruleName}"`);
  const maxPriority = azure.kind === "application-gateway" ? 100 : 2_147_483_647;
  if (azure.priority < 1 || azure.priority > maxPriority) az.fail("priority", `must be from 1 to ${maxPriority} for ${azure.kind}, got ${azure.priority}`);
  az.done();

  const ed = section.section("edl");
  const edl: EdlBlockPushConfig = {
    enabled: ed.boolean("enabled", false),
    secret: ed.string("secret", ""),
    ...policyOf(ed, base, MAX_BLOCK_PUSH_ENTRIES),
  };
  ed.done();

  const config: BlockPushConfig = {
    ...base,
    enabled: section.boolean("enabled", false),
    neverBlock: section.ipList("never_block", []),
    skipCrawlers: section.boolean("skip_crawlers", true),
    requireApproval: section.boolean("require_approval", false),
    approversMin: section.integer("approvers_min", 1),
    approvalTtlSeconds: section.duration("approval_ttl", 86_400),
    maxPending: section.integer("max_pending", 1000),
    batchSize: section.integer("batch_size", 100),
    flushIntervalMs: section.integer("flush_interval_ms", 5000),
    maxAttempts: section.integer("max_attempts", 5),
    timeoutMs: section.integer("timeout_ms", 10_000),
    statePath: section.string("state_path", ""),
    cloudflare,
    aws,
    azure,
    edl,
  };
  if (config.approversMin < 1 || config.approversMin > 5) section.fail("approvers_min", `must be from 1 to 5, got ${config.approversMin}`);
  if (config.approvalTtlSeconds < 60) section.fail("approval_ttl", `must be at least 60 seconds, got ${config.approvalTtlSeconds}`);
  if (config.maxPending < 1 || config.maxPending > MAX_BLOCK_PUSH_PENDING) section.fail("max_pending", `must be from 1 to ${MAX_BLOCK_PUSH_PENDING}, got ${config.maxPending}`);
  if (config.batchSize < 1 || config.batchSize > 1000) section.fail("batch_size", `must be from 1 to 1000, got ${config.batchSize}`);
  if (config.flushIntervalMs < 1000 || config.flushIntervalMs > 600_000) section.fail("flush_interval_ms", `must be from 1000 to 600000, got ${config.flushIntervalMs}`);
  if (config.maxAttempts < 1 || config.maxAttempts > 20) section.fail("max_attempts", `must be from 1 to 20, got ${config.maxAttempts}`);
  if (config.timeoutMs < 1000 || config.timeoutMs > 60_000) section.fail("timeout_ms", `must be from 1000 to 60000, got ${config.timeoutMs}`);
  const anyConnector = cloudflare.enabled || aws.enabled || azure.enabled || edl.enabled;
  // Both ways round, because both are "looks configured but is not".
  if (config.enabled && !anyConnector) section.fail("enabled", "is true but no connector is: enable [blockpush.cloudflare], [blockpush.aws], [blockpush.azure] or [blockpush.edl]");
  if (!config.enabled && anyConnector) section.fail("enabled", "is false, so the connector sections enabled below it would push nothing; set [blockpush] enabled = true");
  section.done();
  return config;
}

/**
 * The environment's part: the Cloudflare token, and the checks that need it applied first.
 * Called from `applyEnvOverrides`.
 * @experimental
 */
export function applyBlockPushEnv(config: HackerpotConfig, env: NodeJS.ProcessEnv): void {
  const token = env["CLOUDFLARE_API_TOKEN"]?.trim();
  const cf = config.blockpush.cloudflare;
  if (cf.apiToken === "" && token) cf.apiToken = token;
  if (config.blockpush.enabled && cf.enabled && cf.apiToken === "") throw new ConfigError("[blockpush.cloudflare] api_token: is required; set it in the file (a secret reference is best) or in CLOUDFLARE_API_TOKEN");
  if (config.blockpush.enabled && config.blockpush.edl.enabled && !config.management.enabled) {
    throw new ConfigError("[blockpush.edl] is enabled, but the feed is served by the management API and [management] is disabled");
  }
}

/** @experimental */
export interface BlockPushDependencies {
  operatorLog?: OperatorLog;
  isAllowlisted?: (ip: string) => boolean;
  /** The published crawler ranges, when the crawler detector loads them. */
  crawlerRanges?: CrawlerRanges;
  onError?: (error: Error, connector?: string) => void;
  onEvent?: (event: Record<string, unknown>) => void;
  env?: NodeJS.ProcessEnv;
}

/**
 * Builds the block push service from `[blockpush]`, or undefined when it is off. The EDL
 * connector is handed back on its own as well, for the management route that serves it.
 * @experimental
 */
export function createBlockPush(config: HackerpotConfig, deps: BlockPushDependencies = {}): { service: BlockPushService; edl: EdlConnector | undefined } | undefined {
  const bp = config.blockpush;
  if (!bp.enabled) return undefined;
  const env = deps.env ?? process.env;
  const ctx: ProviderContext = { timeoutMs: bp.timeoutMs, env, now: Date.now, warn: (message) => deps.onError?.(new Error(message)) };
  const setups: BlockPushConnectorSetup[] = [];
  const setup = (connector: BlockConnector, policy: BlockPushPolicyConfig): void => {
    setups.push({
      connector,
      policy: { dryRun: policy.dryRun, requireProof: policy.requireProof, minScore: policy.minScore, ttlMs: policy.ttlSeconds * 1000, maxEntries: policy.maxEntries },
      maxCallsPerMinute: policy.maxCallsPerMinute,
    });
  };
  if (bp.cloudflare.enabled) {
    const cf = bp.cloudflare;
    setup(cloudflareConnector({ mode: cf.mode, apiToken: cf.apiToken, accountId: cf.accountId, listId: cf.listId, zoneId: cf.zoneId, endpoint: cf.endpoint, timeoutMs: bp.timeoutMs }), cf);
  }
  if (bp.aws.enabled) {
    const aw = bp.aws;
    const region = aw.scope === "CLOUDFRONT" ? "us-east-1" : aw.region || config.secrets.aws.region || env["AWS_REGION"]?.trim() || env["AWS_DEFAULT_REGION"]?.trim() || "";
    if (region === "") throw new ConfigError("[blockpush.aws] region: is required (or [secrets.aws] region, or AWS_REGION) with scope = \"REGIONAL\"");
    const provider = new AwsProvider(config.secrets.aws, ctx);
    setup(
      awsWafConnector({
        region,
        scope: aw.scope,
        ipv4: { name: aw.ipSetName, id: aw.ipSetId },
        ...(aw.ipSetV6Name !== "" ? { ipv6: { name: aw.ipSetV6Name, id: aw.ipSetV6Id } } : {}),
        credentials: () => provider.credentialsFor(region),
        onCredentialsRefused: () => provider.forgetCredentials(),
        ...(aw.endpoint !== "" ? { endpoint: aw.endpoint } : {}),
        timeoutMs: bp.timeoutMs,
      }),
      aw,
    );
  }
  if (bp.azure.enabled) {
    const az = bp.azure;
    // The token's audience is Resource Manager itself: the public cloud's, or a sovereign one's.
    const provider = new AzureProvider(config.secrets.azure, ctx, az.endpoint.replace(/\/+$/, ""));
    setup(
      azureWafConnector({
        kind: az.kind,
        subscriptionId: az.subscriptionId,
        resourceGroup: az.resourceGroup,
        policyName: az.policyName,
        ruleName: az.ruleName,
        priority: az.priority,
        token: () => provider.bearerToken(),
        onTokenRefused: () => provider.forgetToken(),
        endpoint: az.endpoint,
        timeoutMs: bp.timeoutMs,
      }),
      az,
    );
  }
  let edl: EdlConnector | undefined;
  if (bp.edl.enabled) {
    edl = edlConnector({ ...(bp.edl.secret !== "" ? { secret: bp.edl.secret } : {}) });
    setup(edl, bp.edl);
  }
  const crawlers = bp.skipCrawlers ? deps.crawlerRanges : undefined;
  const service = new BlockPushService({
    connectors: setups,
    requireApproval: bp.requireApproval,
    approversMin: bp.approversMin,
    approvalTtlMs: bp.approvalTtlSeconds * 1000,
    maxPending: bp.maxPending,
    batchSize: bp.batchSize,
    flushIntervalMs: bp.flushIntervalMs,
    maxAttempts: bp.maxAttempts,
    neverBlock: bp.neverBlock,
    ...(deps.isAllowlisted ? { isAllowlisted: deps.isAllowlisted } : {}),
    ...(crawlers ? { isCrawler: (ip: string) => crawlers.list().some((entry) => crawlers.contains(entry.id, ip) === true) } : {}),
    statePath: bp.statePath,
    ...(deps.operatorLog ? { operatorLog: deps.operatorLog } : {}),
    ...(deps.onError ? { onError: deps.onError } : {}),
    ...(deps.onEvent ? { onEvent: deps.onEvent } : {}),
  });
  return { service, edl };
}
