import { createHash, createHmac } from "node:crypto";
import { ConfigError, type Section } from "./reader.js";
import type { HackerpotConfig } from "./schema.js";
import { defaultIpEnricher } from "../enrichment.js";
import type { OperatorLog } from "../oplog.js";
import type { PagingContent } from "../notify/paging.js";
import { loadPlaybookFiles, PlaybookError, type Playbook, type PlaybookTriggerHit } from "../playbooks/schema.js";
import { filePlaybookState, PlaybookService, redisPlaybookShared, type PlaybookEffects, type PlaybookRedisClient, type PlaybookRunView } from "../playbooks/service.js";
import type { ReputationService } from "../reputation/index.js";
import type { SecretProviders } from "../secrets/providers.js";
import { isSecretReference, parseSecretReference, unescapeLiteral } from "../secrets/refs.js";
import type { CaseService } from "../triage/case-service.js";
import type { CaseSeverity } from "../triage/cases.js";
import type { TriageService } from "../triage/service.js";
import type { TriageStatus } from "../triage/types.js";

/**
 * `[playbooks]`: response playbooks, read from the files it names and run off the request path.
 * Parsed here rather than in `schema.ts` so the section, its cross-checks against the other
 * sections and the builder are read in one place, like `[blockpush]`.
 */

/** @experimental */
export interface PlaybooksConfig {
  enabled: boolean;
  /** Playbook files, or directories of `.toml` files. */
  files: string[];
  /** Where runs are kept between restarts. Empty: memory only (with `[cluster]`, Redis). */
  statePath: string;
  maxRunsPerMinute: number;
  maxConcurrent: number;
  maxActive: number;
  maxRuns: number;
  maxQueue: number;
  approversMin: number;
  approvalTtlSeconds: number;
  resumeInFlight: boolean;
  /** Hosts (`host` or `host:port`) a webhook step may POST to. Empty: no webhook step loads. */
  webhookHosts: string[];
  /** Paging sinks a run whose failed step says `escalate` is sent to. */
  escalationPaging: Array<"pagerduty" | "opsgenie" | "servicenow" | "jira">;
  tickMs: number;
}

const PAGING_NAMES = ["pagerduty", "opsgenie", "servicenow", "jira"] as const;

/** The defaults: off, nothing loaded. @experimental */
export function defaultPlaybooksConfig(): PlaybooksConfig {
  return {
    enabled: false,
    files: [],
    statePath: "",
    maxRunsPerMinute: 30,
    maxConcurrent: 4,
    maxActive: 1000,
    maxRuns: 1000,
    maxQueue: 1000,
    approversMin: 1,
    approvalTtlSeconds: 86_400,
    resumeInFlight: false,
    webhookHosts: [],
    escalationPaging: [],
    tickMs: 1000,
  };
}

/** `[playbooks]`. Every bound refused rather than clamped. @experimental */
export function parsePlaybooksSection(section: Section): PlaybooksConfig {
  const d = defaultPlaybooksConfig();
  const config: PlaybooksConfig = {
    enabled: section.boolean("enabled", d.enabled),
    files: section.stringArray("files", d.files),
    statePath: section.string("state_path", d.statePath),
    maxRunsPerMinute: section.integer("max_runs_per_minute", d.maxRunsPerMinute),
    maxConcurrent: section.integer("max_concurrent", d.maxConcurrent),
    maxActive: section.integer("max_active", d.maxActive),
    maxRuns: section.integer("max_runs", d.maxRuns),
    maxQueue: section.integer("max_queue", d.maxQueue),
    approversMin: section.integer("approvers_min", d.approversMin),
    approvalTtlSeconds: section.duration("approval_ttl", d.approvalTtlSeconds),
    resumeInFlight: section.boolean("resume_in_flight", d.resumeInFlight),
    webhookHosts: section.stringArray("webhook_hosts", d.webhookHosts).map((host) => host.toLowerCase()),
    escalationPaging: [],
    tickMs: section.integer("tick_ms", d.tickMs),
  };
  const capped = (key: string, value: number, min: number, max: number): void => {
    if (value < min || value > max) section.fail(key, `must be from ${min} to ${max}, got ${value}`);
  };
  capped("max_runs_per_minute", config.maxRunsPerMinute, 1, 6000);
  capped("max_concurrent", config.maxConcurrent, 1, 64);
  capped("max_active", config.maxActive, 1, 10_000);
  capped("max_runs", config.maxRuns, 10, 100_000);
  capped("max_queue", config.maxQueue, 1, 100_000);
  capped("approvers_min", config.approversMin, 1, 10);
  capped("approval_ttl", config.approvalTtlSeconds, 60, 30 * 86_400);
  capped("tick_ms", config.tickMs, 100, 60_000);
  if (config.files.length > 64) section.fail("files", "holds more than 64 paths");
  if (config.files.some((path) => path.trim() === "")) section.fail("files", "holds an empty path");
  for (const host of config.webhookHosts) if (!/^[a-z0-9.-]+(:\d{1,5})?$|^\[[0-9a-f:]+\](:\d{1,5})?$/.test(host)) section.fail("webhook_hosts", `"${host.slice(0, 64)}" is not a host or host:port`);
  for (const name of section.stringArray("escalation_paging", [])) {
    if (!(PAGING_NAMES as readonly string[]).includes(name)) section.fail("escalation_paging", `"${name}" is not a paging sink; use ${PAGING_NAMES.join(", ")}`);
    if (!config.escalationPaging.includes(name as (typeof PAGING_NAMES)[number])) config.escalationPaging.push(name as (typeof PAGING_NAMES)[number]);
  }
  if (config.enabled && config.files.length === 0) section.fail("files", "is empty, so there is nothing to run; name the playbook files");
  section.done();
  return config;
}

/**
 * What a loaded set of playbooks asks for that this configuration does not have: a case step
 * without `[cases]`, a page to a sink that is off, a webhook to a host not in `webhook_hosts`.
 * Empty when every step can run.
 * @experimental
 */
export function playbookProblems(playbooks: readonly Playbook[], config: HackerpotConfig): string[] {
  const problems: string[] = [];
  const pb = config.playbooks;
  const sinkOn = (name: string): boolean => (config as unknown as Record<string, { enabled?: boolean } | undefined>)[name]?.enabled === true;
  for (const name of pb.escalationPaging) if (!sinkOn(name)) problems.push(`[playbooks] escalation_paging names "${name}", but [${name}] is not enabled`);
  for (const playbook of playbooks) {
    for (const step of playbook.steps) {
      const where = `${playbook.origin}: playbook "${playbook.name}" step "${step.id}"`;
      if (step.kind === "case" && !config.cases.enabled) problems.push(`${where} needs [cases] enabled = true`);
      if (step.kind === "annotate" && !config.triage.enabled) problems.push(`${where} needs [triage] enabled = true: the comment is kept on the incident's triage record`);
      if (step.kind === "block" && !config.blockpush.enabled) problems.push(`${where} needs [blockpush] enabled = true: a block step nominates through block push's approval queue`);
      if (step.kind === "enrich" && step.reputation === true && !config.reputation.enabled) problems.push(`${where} asks for reputation, and [reputation] is off; set reputation = false on the step or enable [reputation]`);
      if (step.kind === "page") for (const sink of step.sinks ?? []) if (!sinkOn(sink)) problems.push(`${where} pages "${sink}", but [${sink}] is not enabled`);
      if (step.kind === "webhook") {
        let host = "";
        try {
          host = new URL(step.url ?? "").host.toLowerCase();
        } catch {
          /* refused below */
        }
        if (!pb.webhookHosts.includes(host)) problems.push(`${where} posts to ${host || "an unparsable URL"}, which is not in [playbooks] webhook_hosts`);
      }
      if (step.onFailure === "escalate" && pb.escalationPaging.length === 0) problems.push(`${where} escalates on failure, and [playbooks] escalation_paging is empty, so nobody would be told`);
    }
  }
  return problems;
}

/**
 * The playbooks `[playbooks] files` names, read and checked against the configuration now.
 * @experimental
 */
export function configuredPlaybooks(config: HackerpotConfig): Playbook[] {
  let playbooks: Playbook[];
  try {
    playbooks = loadPlaybookFiles(config.playbooks.files);
  } catch (err) {
    if (err instanceof PlaybookError || err instanceof ConfigError) throw new ConfigError(`${config.source}: [playbooks] ${err.message}`);
    throw err;
  }
  const problems = playbookProblems(playbooks, config);
  if (problems.length > 0) throw new ConfigError(`${config.source}: [playbooks] ${problems.join("; ")}`);
  return playbooks;
}

/**
 * The webhook steps whose `secret` is written inline rather than as a secret reference, as
 * `<file>: <playbook>.<step>`: what `hackerpot playbooks validate` warns about.
 * @experimental
 */
export function inlinePlaybookSecrets(playbooks: readonly Playbook[]): string[] {
  const out: string[] = [];
  for (const playbook of playbooks) for (const step of playbook.steps) if (step.kind === "webhook" && step.secret !== undefined && !isSecretReference(step.secret)) out.push(`${playbook.origin}: ${playbook.name}.${step.id}`);
  return out;
}

/**
 * The webhook secrets playbooks name by reference (`vault:…`, `env:…`, the schemes of
 * `secrets/refs.ts`), read with the config's own providers when the playbooks load and again on
 * a SIGHUP and every `[secrets] refresh_seconds`. As with a reference in the config file, a
 * reference that cannot be read fails the load, and on a later pass keeps the value already in
 * use. Values stay in this object: the playbooks keep the reference, so no view, dry run, state
 * file or operator-log entry can hold more than that.
 * @experimental
 */
export class PlaybookSecrets {
  private values = new Map<string, string>();

  constructor(private readonly providers: Pick<SecretProviders, "read">) {}

  /**
   * Reads every reference these playbooks use. With `keep`, a failure keeps the value read
   * before and is answered, not thrown (a reference with no earlier value still throws).
   */
  async load(playbooks: readonly Playbook[], options: { keep?: boolean } = {}): Promise<{ kept: Array<{ step: string; error: string }> }> {
    const wanted = new Map<string, string>();
    for (const playbook of playbooks) for (const step of playbook.steps) if (step.kind === "webhook" && step.secret !== undefined && isSecretReference(step.secret)) wanted.set(step.secret, `${playbook.name}.${step.id}`);
    const next = new Map<string, string>();
    const kept: Array<{ step: string; error: string }> = [];
    const failed: string[] = [];
    for (const [reference, where] of wanted) {
      try {
        const value = await this.providers.read(parseSecretReference(reference)!);
        if (value === "") throw new Error("resolved to an empty value");
        next.set(reference, value);
      } catch (err) {
        // The provider's message names the provider, never the value; the step is named, not the reference.
        const error = (err as Error).message;
        const before = this.values.get(reference);
        if (options.keep === true && before !== undefined) {
          next.set(reference, before);
          kept.push({ step: where, error });
        } else failed.push(`${where}: the webhook secret could not be read (${error})`);
      }
    }
    if (failed.length > 0) throw new ConfigError(`[playbooks] ${failed.join("; ")}`);
    this.values = next;
    return { kept };
  }

  /** The key a step's `secret` stands for: the resolved value of a reference, or the inline value. */
  value(written: string): string {
    if (!isSecretReference(written)) return unescapeLiteral(written);
    const value = this.values.get(written);
    if (value === undefined) throw new Error("the webhook secret is a reference that has not been read");
    return value;
  }
}

/** What the service already has that the steps call. Read lazily: some are built after this. @experimental */
export interface PlaybookDependencies {
  operatorLog?: OperatorLog;
  isLeader?: () => boolean;
  cases?: CaseService | undefined;
  triage?: TriageService | undefined;
  /** Block push, read when a block step runs. */
  blockPush?: () => { nominate(address: string, actor: { name: string; distinct: boolean }, reason?: string): { id: string } } | undefined;
  /** The paging sinks that are running, by id, read when a page step runs. */
  pagingSinks?: () => ReadonlyArray<{ id: string; escalate(key: string, content: PagingContent): boolean }>;
  reputation?: ReputationService | undefined;
  /** What an address becomes before it leaves the process: the pseudonym when sinks are pseudonymised. */
  outgoingAddress?: (ip: string) => string;
  /** The webhook secrets read from references. Without it, a step whose secret is a reference fails. */
  secrets?: PlaybookSecrets | undefined;
  /** `[store.redis]`'s connection, when `[cluster]` coordinates: runs and the trigger queue live there. */
  shared?: { client: PlaybookRedisClient; keyPrefix: string } | undefined;
  fetch?: typeof fetch;
  onError?: (error: Error) => void;
  onEvent?: (event: Record<string, unknown>) => void;
}

function pagingContent(title: string, hit: PlaybookTriggerHit, source: string, extra: { playbook: string; run: string }): PagingContent {
  return {
    title: title.slice(0, 120),
    source,
    detectors: hit.detectors,
    summaries: [`playbook ${extra.playbook}, run ${extra.run}`],
    score: hit.score,
    totalScore: hit.totalScore,
    proven: hit.proof,
    level: hit.proof ? "proof" : "high",
    method: hit.method,
    path: hit.path,
    respondedWith: hit.action,
    incidentId: hit.id,
    timestamp: hit.at,
    ...(hit.site !== undefined ? { site: hit.site } : {}),
    count: 1,
    folded: 0,
  };
}

/** The step effects over the service's own parts. Exported for a test and for embedding. @experimental */
export function playbookEffects(config: HackerpotConfig, deps: PlaybookDependencies): PlaybookEffects {
  const outgoing = deps.outgoingAddress ?? ((ip: string) => ip);
  const doFetch = deps.fetch ?? fetch;
  const enricher = defaultIpEnricher();
  const sink = (name: string): { id: string; escalate(key: string, content: PagingContent): boolean } => {
    const found = deps.pagingSinks?.().find((candidate) => candidate.id === name);
    if (found === undefined) throw new Error(`paging sink "${name}" is not running`);
    return found;
  };
  const effects: PlaybookEffects = {
    async enrich(ip, options) {
      const local = (await enricher.enrich(ip)) ?? { category: "unknown", global: false };
      const out: Record<string, unknown> = { ...local };
      const reputation = deps.reputation;
      if (options.reputation && reputation !== undefined) {
        const known = reputation.peek(ip);
        const verdict =
          known ??
          (await new Promise<ReturnType<ReputationService["peek"]>>((resolve) => {
            // The lookup has its own timeout and quota; this only stops waiting for it.
            const timer = setTimeout(() => resolve(undefined), Math.max(100, options.timeoutMs - 100));
            timer.unref?.();
            reputation.request(ip, (answer) => {
              clearTimeout(timer);
              resolve(answer);
            });
          }));
        out["reputation"] = verdict?.verdict ?? "unknown";
        if (verdict !== undefined) out["sources"] = verdict.sources.map((source) => ({ provider: source.provider, verdict: source.verdict, ...(source.score !== undefined ? { score: source.score } : {}) }));
      }
      return out;
    },
    async page(name, key, alert) {
      if (!sink(name).escalate(key, pagingContent(alert.title, alert.hit, outgoing(alert.hit.ip), alert))) throw new Error(`paging sink "${name}" is closed`);
    },
    async webhook(url, written, body, timeoutMs) {
      const headers: Record<string, string> = { "Content-Type": "application/json", "User-Agent": "hackerpot-playbook" };
      const secret = written === undefined ? undefined : deps.secrets !== undefined ? deps.secrets.value(written) : isSecretReference(written) ? undefined : unescapeLiteral(written);
      if (written !== undefined && secret === undefined) throw new Error("the webhook secret is a reference, and no secret resolver was given");
      if (secret !== undefined) {
        const timestamp = String(Math.floor(Date.now() / 1000));
        headers["X-Hackerpot-Signature"] = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
        headers["X-Hackerpot-Timestamp"] = timestamp;
        headers["X-Hackerpot-Signature-V2"] = `sha256=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
      }
      // Never follows a redirect: the host was checked against webhook_hosts, the next one was not.
      const response = await doFetch(url, { method: "POST", headers, body: deps.outgoingAddress !== undefined ? rewriteAddresses(body, outgoing) : body, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
      await response.body?.cancel().catch(() => undefined);
      if (response.status < 200 || response.status >= 300) throw new Error(`the webhook answered HTTP ${response.status}`);
      return { status: response.status };
    },
  };
  const cases = deps.cases;
  if (cases !== undefined) {
    effects.openCase = async (input, incident, by) => {
      const opened = await cases.create({ title: input.title, severity: input.severity as CaseSeverity, ...(input.owner !== undefined ? { owner: input.owner } : {}), ...(input.group !== undefined ? { group: input.group } : {}), tags: input.tags }, by, { incidents: [incident] });
      return { caseId: opened.id };
    };
    effects.commentCase = async (caseId, text, by) => {
      await cases.comment(caseId, text, by);
    };
    effects.updateCase = async (caseId, patch, by) => {
      await cases.update(
        caseId,
        {
          ...(patch.severity !== undefined ? { severity: patch.severity as CaseSeverity } : {}),
          ...(patch.status !== undefined ? { status: patch.status as TriageStatus } : {}),
          ...(patch.owner !== undefined ? { owner: patch.owner } : {}),
          ...(patch.group !== undefined ? { group: patch.group } : {}),
          ...(patch.tags !== undefined ? { tags: patch.tags } : {}),
        },
        by,
      );
    };
  }
  const triage = deps.triage;
  if (triage !== undefined) {
    effects.annotate = async (hit, text, by) => {
      await triage.comment({ target: `incident:${hit.id}`, kind: "incident", ip: hit.ip, detector: hit.detectors[0], ...(hit.tenant !== undefined ? { tenant: hit.tenant } : {}) }, text, by);
    };
  }
  if (deps.blockPush !== undefined) {
    const blockPush = deps.blockPush;
    effects.nominateBlock = async (ip, by, reason) => {
      const service = blockPush();
      if (service === undefined) throw new Error("block push is not running");
      try {
        // The playbook is the nominator: block push still needs a named person to approve it.
        return { pending: service.nominate(ip, { name: by, distinct: true }, reason).id };
      } catch (err) {
        // Already waiting for approval: what the step wanted is done.
        if ((err as { status?: unknown }).status === 409 && /already waiting/.test((err as Error).message)) return { already: true };
        throw err;
      }
    };
  }
  if (config.playbooks.escalationPaging.length > 0) {
    effects.escalate = async (run: PlaybookRunView) => {
      const failures: string[] = [];
      for (const name of config.playbooks.escalationPaging) {
        try {
          const failed = run.steps.find((step) => step.status === "failed");
          const content = pagingContent(`Playbook ${run.playbook} failed${failed !== undefined ? ` at ${failed.id}` : ""}`, run.trigger, outgoing(run.trigger.ip), { playbook: run.playbook, run: run.id });
          content.summaries = [run.reason ?? "a step failed"];
          if (!sink(name).escalate(`hackerpot-${createHash("sha256").update(`playbook-escalation:${run.id}`).digest("hex").slice(0, 24)}`, content)) throw new Error("closed");
        } catch (err) {
          failures.push(`${name}: ${(err as Error).message}`);
        }
      }
      if (failures.length > 0) throw new Error(failures.join("; "));
    };
  }
  return effects;
}

/** Replaces the incident's address in an outgoing JSON body with what `outgoing` makes of it. */
function rewriteAddresses(body: string, outgoing: (ip: string) => string): string {
  const doc = JSON.parse(body) as { incident?: { ip?: string } };
  if (doc.incident?.ip !== undefined) doc.incident.ip = outgoing(doc.incident.ip);
  return JSON.stringify(doc);
}

/**
 * The playbook service `[playbooks]` describes, or undefined when it is off. Throws a
 * `ConfigError` for a playbook that does not parse or asks for something this configuration
 * does not have. Not started: the caller starts it once the parts its steps call exist.
 * @experimental
 */
export function createPlaybooks(config: HackerpotConfig, deps: PlaybookDependencies = {}): PlaybookService | undefined {
  const pb = config.playbooks;
  if (!pb.enabled) return undefined;
  const playbooks = configuredPlaybooks(config);
  const onError = deps.onError ?? (() => undefined);
  const shared = deps.shared !== undefined ? redisPlaybookShared(deps.shared.client, deps.shared.keyPrefix, pb.maxQueue, onError) : undefined;
  return new PlaybookService({
    playbooks,
    effects: playbookEffects(config, deps),
    ...(deps.operatorLog !== undefined ? { operatorLog: deps.operatorLog } : {}),
    ...(deps.isLeader !== undefined ? { isLeader: deps.isLeader } : {}),
    tickMs: pb.tickMs,
    maxRunsPerMinute: pb.maxRunsPerMinute,
    maxConcurrent: pb.maxConcurrent,
    maxActive: pb.maxActive,
    maxRuns: pb.maxRuns,
    maxQueue: pb.maxQueue,
    approversMin: pb.approversMin,
    approvalTtlMs: pb.approvalTtlSeconds * 1000,
    resumeInFlight: pb.resumeInFlight,
    ...(shared !== undefined ? { state: shared.state, shared: shared.queue } : pb.statePath !== "" ? { state: filePlaybookState(pb.statePath) } : {}),
    onError,
    ...(deps.onEvent !== undefined ? { onEvent: deps.onEvent } : {}),
  });
}
