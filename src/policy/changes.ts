import { systemClock, type Clock } from "../internal/clock.js";
import { NO_OPERATOR_LOG, type OperatorLog } from "../oplog.js";
import {
  MAX_PENDING_PROPOSALS,
  proposalId,
  type PolicyHistoryBackend,
  type PolicyProposal,
  type PolicySource,
  type PolicyVersion,
  type ProposalApproval,
  type ProposalDecision,
  type StoredProposal,
} from "./history.js";
import { PolicyShadow, type HitSource, type ShadowReport } from "./shadow.js";
import { diffPolicies, formatPolicyDiff, policyHash, type PolicyDiff, type PolicySpec } from "./spec.js";
import type { ResponsePolicy } from "./types.js";

/**
 * Controlled policy changes: the history, four-eyes approval, and the shadow comparison.
 *
 * Without this, an admin with `edit_policy` applied a rule list and it was live on the next
 * request. That is the right default for a lab and the wrong one for a sensor in front of
 * paying customers, where "who changed the policy, and did anybody look" is a question an
 * auditor asks. Everything here sits between the surfaces that change the policy (the
 * dashboard, the management API, a SIGHUP) and `engine.reconfigure`:
 *
 * - **Every applied policy becomes a version** in a {@link PolicyHistoryBackend}, from all three
 *   surfaces, so the history is complete rather than a record of the polite ones.
 * - **With `requireApproval`, an apply becomes a proposal.** A different person must approve it,
 *   and "different" has to be provable: identities that cannot be told apart (a dashboard
 *   without authentication, one shared password) cannot approve anything, and say why.
 * - **A proposal can run in shadow** while it waits, so the approver reads what it would have
 *   done to today's traffic rather than only its diff.
 *
 * The file and a runtime change: a policy applied from the dashboard or the API stays live
 * until the next SIGHUP that changes `[policy]` in the file. That reload is recorded as a
 * version of its own, with a warning naming the runtime version it replaced, so the history
 * says plainly that the file won. A reload that changes anything else leaves it alone.
 *
 * Nothing here is on the request path. The shadow comparison listens to recorded hits and
 * compares them on a later turn of the event loop; see `shadow.ts`.
 */

/**
 * Who is changing the policy, and whether that name is provably one person.
 * @experimental
 */
export interface PolicyActor {
  /** A dashboard identity, a management key's name. */
  name: string;
  /**
   * True when this name cannot be shared by several people: a single sign-on or forward-auth
   * identity, a named `authorize` answer, a named management key. False for a dashboard with
   * no authentication, one Basic account or one token, where everybody is the same name.
   */
  distinct: boolean;
  /** Why the name is not distinct, in words for the refusal. */
  why?: string | undefined;
}

/** @experimental */
export interface PolicyChangeSettings {
  /** Turn every apply into a proposal another person must approve. Default false. */
  requireApproval: boolean;
  /** Approvals, from people other than the proposer, before a proposal goes live. Default 1. */
  approversMin: number;
  /** How long a proposal waits for approval, in ms. Default 24 hours. */
  proposalTtlMs: number;
  /** How long a proposal runs in shadow, in ms. 0 runs none. Default 0. */
  shadowMs: number;
  /** Fraction of hits the shadow compares, in (0, 1]. Default 1. */
  shadowSampleRate: number;
}

/** @experimental */
export interface PolicyChangesOptions extends Partial<PolicyChangeSettings> {
  history: PolicyHistoryBackend;
  /** Puts a policy live: `(policy, by) => engine.reconfigure({ policy }, { by })`. */
  apply: (policy: ResponsePolicy, by: string) => void;
  /** Builds the function a spec describes: `policyFromSpec`. Throws on a spec that cannot be built. */
  build: (spec: PolicySpec) => ResponsePolicy;
  /** Where the shadow comparison hears hits: the engine. Without it proposals do not shadow. */
  hits?: HitSource;
  operatorLog?: OperatorLog;
  clock?: Clock;
  /** Judge shadowed blocks with the proof guard on, as middleware runs. Default false (the standalone server). */
  blockRequiresProof?: boolean;
  /** Operator-facing notices: a runtime version replaced by the file, a replica adopting a version. `engine.warn` fits. */
  onNotice?: (message: string) => void;
  onError?: (error: Error) => void;
}

/**
 * A refusal with the HTTP status a route answers it with.
 * @experimental
 */
export class PolicyChangeError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409 | 503,
    message: string,
  ) {
    super(message);
    this.name = "PolicyChangeError";
  }
}

/** @experimental */
export type ProposalStatus = "pending" | "approved" | "rejected" | "expired";

/**
 * A proposal as the API and the dashboard show it.
 * @experimental
 */
export interface ProposalView extends PolicyProposal {
  status: ProposalStatus;
  approvals: ProposalApproval[];
  /** Approvals it needs in all. */
  approversMin: number;
  decision?: ProposalDecision | undefined;
  /** The version an approval produced. */
  version?: string | undefined;
  /** Rule-level difference from the version that was live when it was proposed. */
  diff?: PolicyDiff | undefined;
  /** The same, as lines. */
  diffText?: string[] | undefined;
  /** What it did in shadow, when it ran in shadow on this process. */
  shadow?: ShadowReport | undefined;
}

/**
 * What an apply came to: live at once, or waiting for approval.
 * @experimental
 */
export type SubmitResult = { applied: PolicyVersion; unchanged?: boolean } | { proposed: ProposalView };

/** @experimental */
export const DEFAULT_PROPOSAL_TTL_MS = 24 * 3_600_000;
/** Longest a reason may be. One sentence, not a design document. */
const MAX_REASON_CHARS = 500;
/** Longest name recorded for an actor. */
const MAX_ACTOR_CHARS = 128;
/** How often expired proposals are swept and, with a shared history, the newest version checked. */
const SWEEP_MS = 15_000;
/** Shadow reports kept for decided proposals, so the dashboard can still show what one did. */
const MAX_REPORTS = 50;

const nameKey = (name: string): string => name.trim().toLowerCase();
const cleanReason = (reason: string | undefined, fallback: string): string => {
  const text = (reason ?? "").replace(/\s+/g, " ").trim();
  return (text === "" ? fallback : text).slice(0, MAX_REASON_CHARS);
};
const cleanName = (name: string): string => name.trim().slice(0, MAX_ACTOR_CHARS);

/** @experimental */
export class PolicyChanges {
  readonly settings: PolicyChangeSettings;
  private readonly history: PolicyHistoryBackend;
  private readonly clock: Clock;
  private readonly oplog: OperatorLog;
  private liveVersion: PolicyVersion | undefined;
  private readonly shadows = new Map<string, PolicyShadow>();
  private timer: ReturnType<typeof setInterval> | undefined;

  constructor(private readonly options: PolicyChangesOptions) {
    const approversMin = options.approversMin ?? 1;
    if (!Number.isInteger(approversMin) || approversMin < 1) throw new Error(`approversMin must be a whole number of at least 1, got ${approversMin}`);
    const shadowSampleRate = options.shadowSampleRate ?? 1;
    if (!(shadowSampleRate > 0 && shadowSampleRate <= 1)) throw new Error(`shadowSampleRate must be in (0, 1], got ${shadowSampleRate}`);
    this.settings = {
      requireApproval: options.requireApproval === true,
      approversMin,
      proposalTtlMs: options.proposalTtlMs ?? DEFAULT_PROPOSAL_TTL_MS,
      shadowMs: options.shadowMs ?? 0,
      shadowSampleRate,
    };
    if (this.settings.proposalTtlMs <= 0) throw new Error("proposalTtlMs must be greater than 0: a proposal that expires at once can never be approved");
    this.history = options.history;
    this.clock = options.clock ?? systemClock;
    this.oplog = options.operatorLog ?? NO_OPERATOR_LOG;
  }

  /** Where the history is kept: `memory`, `file` or `redis`. */
  get backend(): PolicyHistoryBackend["kind"] {
    return this.history.kind;
  }

  /** The version running now, as this process knows it. */
  get live(): PolicyVersion | undefined {
    return this.liveVersion;
  }

  private now(): string {
    return new Date(this.clock.now()).toISOString();
  }

  private notice(message: string): void {
    try {
      this.options.onNotice?.(message);
    } catch {
      /* a notice hook that throws must not undo a change that already happened */
    }
  }

  /**
   * Records the policy the process started with, and settles which version is live.
   *
   * The file wins when it has changed since it was last recorded: a new or edited `[policy]`
   * becomes a version and runs. When the file is unchanged and a runtime version (dashboard,
   * API) is newer, that version is put back live, so a restart, or one replica of several
   * restarting, does not quietly undo a reviewed change. With the memory history there is
   * nothing to find, and the file always runs.
   */
  async start(spec: PolicySpec, options: { author?: string; reason?: string } = {}): Promise<PolicyVersion> {
    const hash = policyHash(spec);
    const versions = await this.history.versions();
    const head = versions.at(-1);
    const lastFile = [...versions].reverse().find((version) => version.source === "file");
    if (head === undefined || lastFile === undefined || lastFile.hash !== hash) {
      const version = await this.history.append({ createdAt: this.now(), author: options.author ?? "startup", source: "file", reason: cleanReason(options.reason, "Loaded from the configuration file at startup."), hash, spec });
      this.liveVersion = version;
      if (head !== undefined && head.source !== "file") this.notice(`policy version ${version.id} from the file replaces runtime version ${head.id} (${head.source}, by ${head.author}): [policy] changed in the file since it was last recorded.`);
      return version;
    }
    if (head.hash !== hash) {
      this.options.apply(this.options.build(head.spec), "policy history");
      this.notice(`policy version ${head.id} (${head.source}, by ${head.author}) is live again: [policy] in the file is unchanged since version ${lastFile.id}, so the newer runtime version was kept.`);
    }
    this.liveVersion = head;
    return head;
  }

  /** Sweeps expired proposals and, with a shared history, follows other replicas. Unref'd. */
  startTimers(): void {
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => {
      void this.expireDue().catch((err: unknown) => this.options.onError?.(err as Error));
      if (this.history.kind === "redis") void this.follow().catch((err: unknown) => this.options.onError?.(err as Error));
    }, SWEEP_MS);
    this.timer.unref?.();
  }

  /**
   * Puts the newest shared version live when another replica recorded it. Only the Redis
   * history is shared; with the others this does nothing.
   */
  async follow(): Promise<PolicyVersion | undefined> {
    const head = (await this.history.versions()).at(-1);
    const live = this.liveVersion;
    if (head === undefined || (live !== undefined && head.seq <= live.seq)) return undefined;
    if (live === undefined || head.hash !== live.hash) {
      this.options.apply(this.options.build(head.spec), "policy history");
      this.notice(`policy version ${head.id} (${head.source}, by ${head.author}) recorded by another replica is now live here.`);
      this.oplog.record({ actor: "system", action: "policy.follow", target: `version ${head.id}`, detail: { version: head.id, hash: head.hash, source: head.source, author: head.author } });
    }
    this.liveVersion = head;
    return head;
  }

  /** Versions, newest first. */
  async versions(limit = 100): Promise<PolicyVersion[]> {
    const all = await this.history.versions();
    return all.reverse().slice(0, Math.max(1, limit));
  }

  async version(id: string): Promise<PolicyVersion> {
    const found = (await this.history.versions()).find((version) => version.id === id);
    if (found === undefined) throw new PolicyChangeError(404, `no policy version "${id}" in the history (it keeps the most recent ones)`);
    return found;
  }

  /** The rule-level difference between two versions. `to` defaults to the live one. */
  async diff(fromId: string, toId?: string): Promise<{ from: PolicyVersion; to: PolicyVersion; diff: PolicyDiff; text: string[] }> {
    const from = await this.version(fromId);
    const to = toId === undefined || toId === "" ? this.liveVersion : await this.version(toId);
    if (to === undefined) throw new PolicyChangeError(404, "no live version is recorded yet");
    const diff = diffPolicies(from.spec, to.spec);
    return { from, to, diff, text: formatPolicyDiff(diff) };
  }

  /**
   * Records a version and puts it live. Refuses, applying nothing, when the history cannot
   * record it: an unrecorded change is the one this exists to prevent.
   */
  private async applyVersion(spec: PolicySpec, meta: { author: string; source: PolicySource; reason: string; rollbackOf?: string | undefined; proposal?: string | undefined; approvedBy?: string[] | undefined }): Promise<PolicyVersion> {
    let policy: ResponsePolicy;
    try {
      policy = this.options.build(spec);
    } catch (err) {
      throw new PolicyChangeError(400, (err as Error).message);
    }
    let version: PolicyVersion;
    try {
      version = await this.history.append({ createdAt: this.now(), ...meta, hash: policyHash(spec), spec });
    } catch (err) {
      throw new PolicyChangeError(503, `the policy history could not record this change, so it was not applied: ${(err as Error).message}`);
    }
    this.options.apply(policy, meta.author);
    const replaced = this.liveVersion;
    this.liveVersion = version;
    this.oplog.record({
      actor: meta.approvedBy !== undefined ? meta.approvedBy.at(-1) ?? meta.author : meta.author,
      action: meta.rollbackOf !== undefined ? "policy.rollback" : "policy.apply",
      target: meta.source,
      detail: {
        version: version.id,
        hash: version.hash,
        author: meta.author,
        reason: meta.reason,
        ...(replaced !== undefined ? { replaced: replaced.id } : {}),
        ...(meta.rollbackOf !== undefined ? { rollbackOf: meta.rollbackOf } : {}),
        ...(meta.proposal !== undefined ? { proposal: meta.proposal, approvedBy: meta.approvedBy } : {}),
        rules: spec.rules.length,
        after: spec.rules,
      },
    });
    return version;
  }

  /**
   * Applies a policy, or proposes it when approval is required.
   *
   * A policy identical to the live one (equal hashes) is not recorded again: applying it is
   * answered with the live version and `unchanged`, and proposing it is refused.
   */
  async submit(spec: PolicySpec, actor: PolicyActor, options: { source: Exclude<PolicySource, "file">; reason?: string; rollbackOf?: string }): Promise<SubmitResult> {
    const name = cleanName(actor.name);
    if (name === "") throw new PolicyChangeError(403, "this change cannot be attributed to anybody, so it is refused");
    try {
      this.options.build(spec);
    } catch (err) {
      throw new PolicyChangeError(400, (err as Error).message);
    }
    const hash = policyHash(spec);
    const reason = cleanReason(options.reason, options.rollbackOf !== undefined ? `Rollback to version ${options.rollbackOf}.` : "No reason given.");
    const live = this.liveVersion;
    if (!this.settings.requireApproval) {
      if (live !== undefined && live.hash === hash) return { applied: live, unchanged: true };
      return { applied: await this.applyVersion(spec, { author: name, source: options.source, reason, ...(options.rollbackOf !== undefined ? { rollbackOf: options.rollbackOf } : {}) }) };
    }

    if (!actor.distinct) {
      throw new PolicyChangeError(403, `[policy.change] require_approval is on, and ${actor.why ?? `"${name}" may be several people`}, so nobody could prove they are not the one approving it. Propose it from a single sign-on session or with a named management key.`);
    }
    if (live !== undefined && live.hash === hash) throw new PolicyChangeError(409, `this is the policy already running (version ${live.id}); there is nothing to propose`);
    await this.expireDue();
    const stored = await this.readProposals();
    if (stored.filter((entry) => entry.decision === undefined).length >= MAX_PENDING_PROPOSALS) {
      throw new PolicyChangeError(409, `${MAX_PENDING_PROPOSALS} proposals are already waiting; approve or reject some first`);
    }
    const now = this.clock.now();
    const proposal: PolicyProposal = {
      id: proposalId(),
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.settings.proposalTtlMs).toISOString(),
      author: name,
      source: options.source,
      reason,
      hash,
      spec,
      ...(live !== undefined ? { base: live.id } : {}),
      ...(options.rollbackOf !== undefined ? { rollbackOf: options.rollbackOf } : {}),
    };
    try {
      await this.history.propose(proposal);
    } catch (err) {
      throw new PolicyChangeError(503, `the policy history could not record this proposal: ${(err as Error).message}`);
    }
    this.oplog.record({ actor: name, action: "policy.propose", target: proposal.id, detail: { proposal: proposal.id, hash, source: options.source, reason, base: live?.id, ...(options.rollbackOf !== undefined ? { rollbackOf: options.rollbackOf } : {}), rules: spec.rules.length, after: spec.rules } });
    this.startNextShadow();
    return { proposed: await this.view({ proposal, approvals: [] }) };
  }

  /** Puts an older version's rules back. A new version (or proposal) of its own; history is never rewritten. */
  async rollback(versionId: string, actor: PolicyActor, options: { source: Exclude<PolicySource, "file">; reason?: string }): Promise<SubmitResult> {
    const target = await this.version(versionId);
    if (this.liveVersion !== undefined && this.liveVersion.hash === target.hash) {
      throw new PolicyChangeError(409, `version ${target.id} decides exactly as the live version ${this.liveVersion.id}; there is nothing to roll back`);
    }
    return this.submit(target.spec, actor, { ...options, rollbackOf: target.id });
  }

  private async readProposals(): Promise<StoredProposal[]> {
    try {
      return await this.history.proposals();
    } catch (err) {
      throw new PolicyChangeError(503, `the policy history could not be read: ${(err as Error).message}`);
    }
  }

  private async find(id: string): Promise<StoredProposal> {
    const entry = (await this.readProposals()).find((candidate) => candidate.proposal.id === id);
    if (entry === undefined) throw new PolicyChangeError(404, `no proposal "${id}"`);
    return entry;
  }

  /**
   * Approves a proposal. When it has `approversMin` approvals it goes live as a new version.
   *
   * Refused when the approver proposed it, when the approver's name may be several people,
   * when it has expired or was already decided.
   */
  async approve(id: string, actor: PolicyActor, note?: string): Promise<ProposalView> {
    const name = cleanName(actor.name);
    let entry = await this.find(id);
    if (entry.decision !== undefined) throw new PolicyChangeError(409, `proposal ${id} was already ${entry.decision.status} by ${entry.decision.by}`);
    if (this.clock.now() >= Date.parse(entry.proposal.expiresAt)) {
      await this.expire(entry);
      throw new PolicyChangeError(409, `proposal ${id} expired at ${entry.proposal.expiresAt} and can no longer be approved; propose it again`);
    }
    const refuse = (message: string): never => {
      this.oplog.record({ actor: name || "unknown", action: "policy.approve", target: id, outcome: "refused", detail: { proposal: id, reason: message } });
      throw new PolicyChangeError(403, message);
    };
    if (name === "") refuse("this approval cannot be attributed to anybody, so it is refused");
    if (!actor.distinct) refuse(`${actor.why ?? `"${name}" may be several people`}, so this approval could be the proposer's own; approve from a single sign-on session or with a named management key`);
    if (nameKey(name) === nameKey(entry.proposal.author)) refuse(`${name} proposed this change and cannot also approve it; a second person has to`);
    if (entry.approvals.some((approval) => nameKey(approval.by) === nameKey(name))) refuse(`${name} has already approved this proposal; it needs a different person`);

    let approvals: ProposalApproval[];
    try {
      approvals = await this.history.approve(id, { by: name, at: this.now() });
    } catch (err) {
      throw new PolicyChangeError(503, `the policy history could not record this approval: ${(err as Error).message}`);
    }
    const stale = entry.proposal.base !== undefined && this.liveVersion !== undefined && entry.proposal.base !== this.liveVersion.id;
    this.oplog.record({ actor: name, action: "policy.approve", target: id, detail: { proposal: id, approvals: approvals.length, needs: this.settings.approversMin, ...(note ? { note: cleanReason(note, "") } : {}), ...(stale ? { base: entry.proposal.base, live: this.liveVersion?.id } : {}) } });
    entry = { ...entry, approvals };
    if (approvals.length < this.settings.approversMin) return this.view(entry);

    const decision: ProposalDecision = { status: "approved", by: name, at: this.now(), ...(note ? { note: cleanReason(note, "") } : {}) };
    // The first decision wins, across replicas: only the caller whose decision was recorded applies it.
    if (!(await this.history.decide(id, decision))) return this.view(await this.find(id));
    this.stopShadow(id);
    if (stale) this.notice(`proposal ${id} was made against policy version ${entry.proposal.base}, and version ${this.liveVersion?.id} was live when it was approved; it replaces that version.`);
    let version: PolicyVersion;
    try {
      version = await this.applyVersion(entry.proposal.spec, {
        author: entry.proposal.author,
        source: entry.proposal.source,
        reason: entry.proposal.reason,
        proposal: id,
        approvedBy: approvals.map((approval) => approval.by),
        ...(entry.proposal.rollbackOf !== undefined ? { rollbackOf: entry.proposal.rollbackOf } : {}),
      });
    } catch (err) {
      // The decision is already recorded and cannot be taken back; say loudly that it did not
      // take, so nobody believes the approved rules are running.
      this.oplog.record({ actor: name, action: "policy.apply", target: id, outcome: "failed", detail: { proposal: id, error: (err as Error).message } });
      this.notice(`proposal ${id} was approved but could not be applied: ${(err as Error).message}. Propose it again once the history is reachable.`);
      throw err;
    }
    this.startNextShadow();
    return this.view({ ...entry, decision: { ...decision, version: version.id } });
  }

  /** Rejects a proposal. Anybody who may change the policy may reject, the proposer included (a withdrawal). */
  async reject(id: string, actor: PolicyActor, note?: string): Promise<ProposalView> {
    const name = cleanName(actor.name) || "unknown";
    const entry = await this.find(id);
    if (entry.decision !== undefined) throw new PolicyChangeError(409, `proposal ${id} was already ${entry.decision.status} by ${entry.decision.by}`);
    const decision: ProposalDecision = { status: "rejected", by: name, at: this.now(), ...(note ? { note: cleanReason(note, "") } : {}) };
    if (!(await this.history.decide(id, decision))) return this.view(await this.find(id));
    this.stopShadow(id);
    this.oplog.record({ actor: name, action: "policy.reject", target: id, detail: { proposal: id, author: entry.proposal.author, ...(decision.note ? { note: decision.note } : {}) } });
    this.startNextShadow();
    return this.view({ ...entry, decision });
  }

  private async expire(entry: StoredProposal): Promise<void> {
    const decision: ProposalDecision = { status: "expired", by: "system", at: this.now() };
    if (!(await this.history.decide(entry.proposal.id, decision))) return;
    this.stopShadow(entry.proposal.id);
    this.oplog.record({ actor: "system", action: "policy.expire", target: entry.proposal.id, detail: { proposal: entry.proposal.id, author: entry.proposal.author, approvals: entry.approvals.length, expiresAt: entry.proposal.expiresAt } });
  }

  /** Marks every pending proposal past its time as expired. Answers how many. */
  async expireDue(): Promise<number> {
    const now = this.clock.now();
    let expired = 0;
    for (const entry of await this.readProposals()) {
      if (entry.decision === undefined && now >= Date.parse(entry.proposal.expiresAt)) {
        await this.expire(entry);
        expired += 1;
      }
    }
    if (expired > 0) this.startNextShadow();
    return expired;
  }

  /**
   * Records a version for a SIGHUP that changed `[policy]`, after the reload applied it. When
   * the live version was a runtime change, says so: the file has just overwritten it.
   */
  async recordReload(spec: PolicySpec, by = "SIGHUP"): Promise<PolicyVersion | undefined> {
    const replaced = this.liveVersion;
    const hash = policyHash(spec);
    if (replaced !== undefined && replaced.hash === hash) return undefined;
    const version = await this.history.append({ createdAt: this.now(), author: by, source: "file", reason: "Reloaded from the configuration file.", hash, spec });
    this.liveVersion = version;
    if (replaced !== undefined && replaced.source !== "file") {
      this.notice(`[policy] changed in the file and the reload replaced runtime policy version ${replaced.id} (${replaced.source}, by ${replaced.author}) with version ${version.id}; to keep a runtime change, write it into the file.`);
    }
    this.oplog.record({ actor: by === "SIGHUP" ? "signal" : by, action: "policy.reload", target: "file", detail: { version: version.id, hash, ...(replaced !== undefined ? { replaced: replaced.id, replacedSource: replaced.source } : {}), rules: spec.rules.length } });
    return version;
  }

  /** Proposals, newest first, with their status and shadow reports. */
  async proposals(): Promise<ProposalView[]> {
    await this.expireDue();
    const stored = await this.readProposals();
    const versions = await this.history.versions().catch(() => [] as PolicyVersion[]);
    return Promise.all(stored.reverse().map((entry) => this.view(entry, versions)));
  }

  async proposal(id: string): Promise<ProposalView> {
    await this.expireDue();
    return this.view(await this.find(id));
  }

  private async view(entry: StoredProposal, versions?: PolicyVersion[]): Promise<ProposalView> {
    const now = this.clock.now();
    const status: ProposalStatus = entry.decision?.status ?? (now >= Date.parse(entry.proposal.expiresAt) ? "expired" : "pending");
    const all = versions ?? (await this.history.versions().catch(() => [] as PolicyVersion[]));
    const produced = entry.decision?.version ?? (status === "approved" ? all.find((version) => version.proposal === entry.proposal.id)?.id : undefined);
    const base = entry.proposal.base !== undefined ? all.find((version) => version.id === entry.proposal.base) : undefined;
    const diff = base !== undefined ? diffPolicies(base.spec, entry.proposal.spec) : undefined;
    const shadow = this.shadows.get(entry.proposal.id)?.report();
    return {
      ...entry.proposal,
      status,
      approvals: entry.approvals,
      approversMin: this.settings.approversMin,
      ...(entry.decision !== undefined ? { decision: entry.decision } : {}),
      ...(produced !== undefined ? { version: produced } : {}),
      ...(diff !== undefined ? { diff, diffText: formatPolicyDiff(diff) } : {}),
      ...(shadow !== undefined ? { shadow } : {}),
    };
  }

  /**
   * Starts the shadow comparison for the oldest pending proposal that has not had one, when
   * none is running. One at a time: each candidate is one more policy consulted per hit, and
   * a reviewer reads one proposal's report at a time anyway.
   */
  private startNextShadow(): void {
    if (this.settings.shadowMs <= 0 || this.options.hits === undefined) return;
    for (const shadow of this.shadows.values()) if (shadow.running) return;
    void this.readProposals()
      .then((stored) => {
        for (const shadow of this.shadows.values()) if (shadow.running) return;
        const now = this.clock.now();
        const next = stored.find((entry) => entry.decision === undefined && now < Date.parse(entry.proposal.expiresAt) && !this.shadows.has(entry.proposal.id));
        if (next === undefined || this.options.hits === undefined) return;
        let candidate: ResponsePolicy;
        try {
          candidate = this.options.build(next.proposal.spec);
        } catch (err) {
          this.options.onError?.(err as Error);
          return;
        }
        const shadow = new PolicyShadow({
          source: this.options.hits,
          candidate,
          proposal: next.proposal.id,
          durationMs: Math.min(this.settings.shadowMs, Math.max(1, Date.parse(next.proposal.expiresAt) - now)),
          sampleRate: this.settings.shadowSampleRate,
          blockRequiresProof: this.options.blockRequiresProof === true,
          clock: this.clock,
          onFinished: () => this.startNextShadow(),
        });
        this.shadows.set(next.proposal.id, shadow.start());
        while (this.shadows.size > MAX_REPORTS) {
          const oldest = this.shadows.keys().next().value as string;
          this.shadows.get(oldest)?.stop();
          this.shadows.delete(oldest);
        }
      })
      .catch((err: unknown) => this.options.onError?.(err as Error));
  }

  private stopShadow(id: string): void {
    this.shadows.get(id)?.stop();
  }

  /** Stops the timers and every shadow comparison, and lets the history finish writing. */
  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    for (const shadow of this.shadows.values()) shadow.stop();
    await this.history.close?.();
  }
}
