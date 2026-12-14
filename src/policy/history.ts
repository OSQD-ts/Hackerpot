import { randomBytes } from "node:crypto";
import { appendFile, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { withDeadline } from "../internal/async.js";
import { normalizeSpec, type PolicySpec } from "./spec.js";

/**
 * Every policy this deployment has run, and every change somebody proposed.
 *
 * A policy applied from the dashboard used to be live at once and remembered nowhere but a
 * notice: nobody could say afterwards what the rules had been at 3am, who replaced them, or
 * put back the ones from yesterday. Each applied policy is now a version — who, when, from
 * where, why, the rules themselves and a hash of them — kept in a bounded list, and a
 * rollback is simply another version whose rules are an older one's.
 *
 * Three backings, one contract. Memory is the default and forgets on restart. A JSONL file
 * survives restarts on one host. Redis is shared, so every replica and every dashboard reads
 * the same history and the same proposals, and a decision on a proposal is taken exactly once
 * however many replicas are asked at the same moment (`HSETNX`: the first decision wins).
 *
 * Every method may reject; callers treat a rejection as "no answer" and say so to the operator
 * who asked. None of this is on the request path: it runs when somebody changes the policy,
 * never when a request is answered.
 */

/**
 * Where a version came from. A rollback keeps the source of whoever asked for it and names the version it restores.
 * @experimental
 */
export type PolicySource = "dashboard" | "api" | "file";

/**
 * One policy that ran (or runs) here.
 * @experimental
 */
export interface PolicyVersion {
  /** The sequence number as text: what the API, the CLI and the dashboard call it. */
  id: string;
  seq: number;
  /** ISO-8601. */
  createdAt: string;
  /** A dashboard identity, a management key name, or `SIGHUP`/`startup` for the file. */
  author: string;
  source: PolicySource;
  /** One short sentence: why. */
  reason: string;
  /** `policyHash(spec)`. Two versions with one hash decide every request alike. */
  hash: string;
  spec: PolicySpec;
  /** The version whose rules this one restores. */
  rollbackOf?: string | undefined;
  /** The proposal this version is the outcome of, and who approved it. */
  proposal?: string | undefined;
  approvedBy?: string[] | undefined;
}

/**
 * A change waiting for a second person.
 * @experimental
 */
export interface PolicyProposal {
  id: string;
  createdAt: string;
  /** After this the proposal can no longer be approved. */
  expiresAt: string;
  author: string;
  source: Exclude<PolicySource, "file">;
  reason: string;
  hash: string;
  spec: PolicySpec;
  /** The version that was live when this was proposed: what the reviewer compares against. */
  base?: string | undefined;
  rollbackOf?: string | undefined;
}

/** @experimental */
export interface ProposalApproval {
  by: string;
  at: string;
}

/** @experimental */
export type ProposalOutcome = "approved" | "rejected" | "expired";

/**
 * How a proposal ended. Written once: the first decision wins.
 * @experimental
 */
export interface ProposalDecision {
  status: ProposalOutcome;
  by: string;
  at: string;
  note?: string | undefined;
  /** The version an approval produced. */
  version?: string | undefined;
}

/**
 * A proposal with what has happened to it so far.
 * @experimental
 */
export interface StoredProposal {
  proposal: PolicyProposal;
  approvals: ProposalApproval[];
  decision?: ProposalDecision | undefined;
}

/**
 * Storage for the history. Every method may reject.
 *
 * Ordering is part of the contract: `versions()` answers oldest first and at most the
 * configured number, the most recent kept; `proposals()` oldest first.
 * @experimental
 */
export interface PolicyHistoryBackend {
  readonly kind: "memory" | "file" | "redis";
  versions(): Promise<PolicyVersion[]>;
  /** Stores a version and answers it with its sequence number and id assigned. */
  append(version: Omit<PolicyVersion, "id" | "seq">): Promise<PolicyVersion>;
  proposals(): Promise<StoredProposal[]>;
  propose(proposal: PolicyProposal): Promise<void>;
  /** Adds an approval (once per name) and answers every approval the proposal now has. */
  approve(id: string, approval: ProposalApproval): Promise<ProposalApproval[]>;
  /** Records how a proposal ended. False when another decision was recorded first. */
  decide(id: string, decision: ProposalDecision): Promise<boolean>;
  close?(): Promise<void>;
}

/**
 * Versions kept by default. A policy changes a few times a week; two hundred is months of history.
 * @experimental
 */
export const DEFAULT_MAX_VERSIONS = 200;
/**
 * The most `[policy.history] max_versions` may be. Each version holds a whole rule list (at most 100 rules).
 * @experimental
 */
export const MAX_POLICY_VERSIONS = 10_000;
/**
 * Proposals kept, decided ones first to go. Pending proposals are refused past
 * `MAX_PENDING_PROPOSALS`, so this bound is never reached by pending work alone.
 * @experimental
 */
export const MAX_KEPT_PROPOSALS = 100;
/**
 * The most approvals `[policy.change] approvers_min` may ask for. Past this, nothing would ever be approved in practice.
 * @experimental
 */
export const MAX_APPROVERS = 10;
/**
 * Proposals that may wait at once. More than this is a queue nobody is reviewing.
 * @experimental
 */
export const MAX_PENDING_PROPOSALS = 20;

/**
 * The format marker a later version may write as the history file's first line. This version
 * does not write it, but skips it on load, so a file that carries it still opens after a rollback.
 */
export const POLICY_HISTORY_FORMAT = "hackerpot-policy-history/1";

/**
 * A new proposal id. Random rather than sequential: replicas create them without asking each other.
 * @experimental
 */
export function proposalId(): string {
  return `p-${randomBytes(5).toString("hex")}`;
}

const nameKey = (name: string): string => name.trim().toLowerCase();

/** Drops the oldest decided proposals past the bound. Pending ones are never dropped here. */
function trimProposals(list: StoredProposal[]): StoredProposal[] {
  let excess = list.length - MAX_KEPT_PROPOSALS;
  if (excess <= 0) return list;
  return list.filter((entry) => {
    if (excess > 0 && entry.decision !== undefined) {
      excess -= 1;
      return false;
    }
    return true;
  });
}

/**
 * The default: in this process, gone on restart.
 * @experimental
 */
export class MemoryPolicyHistory implements PolicyHistoryBackend {
  readonly kind: "memory" | "file" = "memory";
  protected list: PolicyVersion[] = [];
  protected pending: StoredProposal[] = [];
  protected seq = 0;

  constructor(protected readonly maxVersions: number = DEFAULT_MAX_VERSIONS) {}

  async versions(): Promise<PolicyVersion[]> {
    return [...this.list];
  }

  async append(version: Omit<PolicyVersion, "id" | "seq">): Promise<PolicyVersion> {
    this.seq += 1;
    const stored: PolicyVersion = { ...version, spec: normalizeSpec(version.spec), seq: this.seq, id: String(this.seq) };
    this.list.push(stored);
    if (this.list.length > this.maxVersions) this.list.splice(0, this.list.length - this.maxVersions);
    await this.persist({ type: "version", ...stored });
    return stored;
  }

  async proposals(): Promise<StoredProposal[]> {
    return this.pending.map((entry) => ({ ...entry, approvals: [...entry.approvals] }));
  }

  async propose(proposal: PolicyProposal): Promise<void> {
    this.pending.push({ proposal, approvals: [] });
    this.pending = trimProposals(this.pending);
    await this.persist({ type: "proposal", ...proposal });
  }

  async approve(id: string, approval: ProposalApproval): Promise<ProposalApproval[]> {
    const entry = this.pending.find((candidate) => candidate.proposal.id === id);
    if (entry === undefined) throw new Error(`no proposal "${id}"`);
    if (!entry.approvals.some((existing) => nameKey(existing.by) === nameKey(approval.by))) {
      entry.approvals.push(approval);
      await this.persist({ type: "approval", id, ...approval });
    }
    return [...entry.approvals];
  }

  async decide(id: string, decision: ProposalDecision): Promise<boolean> {
    const entry = this.pending.find((candidate) => candidate.proposal.id === id);
    if (entry === undefined || entry.decision !== undefined) return false;
    entry.decision = decision;
    await this.persist({ type: "decision", id, ...decision });
    return true;
  }

  /** Overridden by the file backing; memory keeps nothing beyond the process. */
  protected async persist(_line: Record<string, unknown>): Promise<void> {}
}

/**
 * A JSONL file: one line per version, proposal, approval and decision, appended as they
 * happen and compacted to the retained set when the file has grown well past it.
 *
 * One process per file. Two replicas appending to one file would each number their own
 * versions; replicas share a history through Redis instead.
 * @experimental
 */
export class FilePolicyHistory extends MemoryPolicyHistory {
  override readonly kind = "file" as const;
  private lines = 0;
  /** Writes in order: an approval must never land before the proposal it approves. */
  private chain: Promise<void> = Promise.resolve();
  readonly ready: Promise<void>;

  constructor(
    readonly path: string,
    maxVersions: number = DEFAULT_MAX_VERSIONS,
    private readonly onError: (error: Error) => void = () => undefined,
  ) {
    super(maxVersions);
    this.ready = this.load().catch((err: unknown) => this.onError(new Error(`policy history ${path}: ${(err as Error).message}`)));
  }

  private async load(): Promise<void> {
    let text: string;
    try {
      text = await readFile(this.path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      throw err;
    }
    const byId = new Map<string, StoredProposal>();
    let damaged = 0;
    for (const line of text.split("\n")) {
      if (line.trim() === "") continue;
      this.lines += 1;
      let record: Record<string, unknown>;
      try {
        record = JSON.parse(line) as Record<string, unknown>;
      } catch {
        // A damaged line is not a reason to lose the intact ones around it.
        damaged += 1;
        continue;
      }
      const { type, ...rest } = record;
      if (type === "format" && rest["format"] === POLICY_HISTORY_FORMAT) continue;
      if (type === "version" && typeof rest["seq"] === "number" && typeof rest["hash"] === "string" && typeof rest["spec"] === "object" && rest["spec"] !== null) {
        const version = rest as unknown as PolicyVersion;
        this.list.push(version);
        this.seq = Math.max(this.seq, version.seq);
      } else if (type === "proposal" && typeof rest["id"] === "string") {
        byId.set(rest["id"], { proposal: rest as unknown as PolicyProposal, approvals: [] });
      } else if (type === "approval" && typeof rest["id"] === "string") {
        const entry = byId.get(rest["id"]);
        if (entry !== undefined && typeof rest["by"] === "string" && !entry.approvals.some((a) => nameKey(a.by) === nameKey(rest["by"] as string))) entry.approvals.push({ by: rest["by"], at: String(rest["at"] ?? "") });
      } else if (type === "decision" && typeof rest["id"] === "string") {
        const entry = byId.get(rest["id"]);
        if (entry !== undefined && entry.decision === undefined) {
          const { id: _id, ...decision } = rest;
          entry.decision = decision as unknown as ProposalDecision;
        }
      } else {
        damaged += 1;
      }
    }
    if (damaged > 0) this.onError(new Error(`policy history ${this.path}: ${damaged} damaged line(s) skipped`));
    this.list.sort((a, b) => a.seq - b.seq);
    if (this.list.length > this.maxVersions) this.list.splice(0, this.list.length - this.maxVersions);
    this.pending = trimProposals([...byId.values()]);
  }

  override async versions(): Promise<PolicyVersion[]> {
    await this.ready;
    return super.versions();
  }

  override async append(version: Omit<PolicyVersion, "id" | "seq">): Promise<PolicyVersion> {
    await this.ready;
    return super.append(version);
  }

  override async proposals(): Promise<StoredProposal[]> {
    await this.ready;
    return super.proposals();
  }

  override async propose(proposal: PolicyProposal): Promise<void> {
    await this.ready;
    return super.propose(proposal);
  }

  override async approve(id: string, approval: ProposalApproval): Promise<ProposalApproval[]> {
    await this.ready;
    return super.approve(id, approval);
  }

  override async decide(id: string, decision: ProposalDecision): Promise<boolean> {
    await this.ready;
    return super.decide(id, decision);
  }

  protected override persist(line: Record<string, unknown>): Promise<void> {
    const write = async (): Promise<void> => {
      await mkdir(dirname(this.path), { recursive: true });
      await appendFile(this.path, `${JSON.stringify(line)}\n`, { mode: 0o600 });
      this.lines += 1;
      // Compacted once the file holds well over what is retained, so it stays bounded by the
      // retention rather than by how often the policy changes.
      if (this.lines > this.maxVersions * 2 + MAX_KEPT_PROPOSALS * 4) await this.compact();
    };
    const next = this.chain.then(write, write);
    this.chain = next.catch(() => undefined);
    return next;
  }

  /** Rewrites the file with the retained set, through a temporary file so a reader never sees half of one. */
  private async compact(): Promise<void> {
    const out: string[] = this.list.map((version) => JSON.stringify({ type: "version", ...version }));
    for (const entry of this.pending) {
      out.push(JSON.stringify({ type: "proposal", ...entry.proposal }));
      for (const approval of entry.approvals) out.push(JSON.stringify({ type: "approval", id: entry.proposal.id, ...approval }));
      if (entry.decision !== undefined) out.push(JSON.stringify({ type: "decision", id: entry.proposal.id, ...entry.decision }));
    }
    const temporary = `${this.path}.${process.pid}.tmp`;
    await writeFile(temporary, out.length > 0 ? `${out.join("\n")}\n` : "", { mode: 0o600 });
    await rename(temporary, this.path);
    this.lines = out.length;
  }

  async close(): Promise<void> {
    await this.chain;
  }
}

/**
 * The structural slice of an ioredis client the shared history needs.
 * @experimental
 */
export interface PolicyHistoryRedis {
  incr(key: string): Promise<number>;
  rpush(key: string, value: string): Promise<number>;
  ltrim(key: string, start: number, stop: number): Promise<unknown>;
  lrange(key: string, start: number, stop: number): Promise<string[]>;
  hset(key: string, field: string, value: string): Promise<number>;
  hsetnx(key: string, field: string, value: string): Promise<number>;
  hgetall(key: string): Promise<Record<string, string>>;
  hdel(key: string, ...fields: string[]): Promise<number>;
}

/** Longest one Redis call may take before it is reported as failed. A dead Redis costs the answer, not the dashboard. */
const REDIS_DEADLINE_MS = 2_000;

/**
 * Shared through Redis, on the store's own connection.
 *
 * Keys under the prefix: `policy:seq` (a counter), `policy:versions` (a list, trimmed to the
 * retention), `policy:proposals`, `policy:approvals` and `policy:decisions` (hashes). An
 * approval is an `HSETNX` on `<proposal>|<name>`, so one person approving twice counts once;
 * a decision is an `HSETNX` on the proposal id, so two replicas approving at the same moment
 * apply it once.
 * @experimental
 */
export class RedisPolicyHistory implements PolicyHistoryBackend {
  readonly kind = "redis" as const;
  private readonly keys: { seq: string; versions: string; proposals: string; approvals: string; decisions: string };

  constructor(
    private readonly redis: PolicyHistoryRedis,
    keyPrefix = "hackerpot:",
    private readonly maxVersions: number = DEFAULT_MAX_VERSIONS,
  ) {
    const base = `${keyPrefix}policy:`;
    this.keys = { seq: `${base}seq`, versions: `${base}versions`, proposals: `${base}proposals`, approvals: `${base}approvals`, decisions: `${base}decisions` };
  }

  private call<T>(work: Promise<T>, what: string): Promise<T> {
    return withDeadline(work, REDIS_DEADLINE_MS, `policy history ${what}`);
  }

  async versions(): Promise<PolicyVersion[]> {
    const raw = await this.call(this.redis.lrange(this.keys.versions, -this.maxVersions, -1), "read");
    const out: PolicyVersion[] = [];
    for (const line of raw) {
      try {
        const version = JSON.parse(line) as PolicyVersion;
        if (typeof version.seq === "number" && typeof version.hash === "string") out.push(version);
      } catch {
        /* a damaged entry is skipped; the rest still answer */
      }
    }
    return out.sort((a, b) => a.seq - b.seq);
  }

  async append(version: Omit<PolicyVersion, "id" | "seq">): Promise<PolicyVersion> {
    const seq = await this.call(this.redis.incr(this.keys.seq), "sequence");
    const stored: PolicyVersion = { ...version, spec: normalizeSpec(version.spec), seq, id: String(seq) };
    await this.call(this.redis.rpush(this.keys.versions, JSON.stringify(stored)), "append");
    await this.call(Promise.resolve(this.redis.ltrim(this.keys.versions, -this.maxVersions, -1)), "trim");
    return stored;
  }

  async proposals(): Promise<StoredProposal[]> {
    const [proposals, approvals, decisions] = await Promise.all([
      this.call(this.redis.hgetall(this.keys.proposals), "proposals"),
      this.call(this.redis.hgetall(this.keys.approvals), "approvals"),
      this.call(this.redis.hgetall(this.keys.decisions), "decisions"),
    ]);
    const byId = new Map<string, StoredProposal>();
    for (const [id, json] of Object.entries(proposals ?? {})) {
      try {
        byId.set(id, { proposal: JSON.parse(json) as PolicyProposal, approvals: [] });
      } catch {
        /* skipped, as above */
      }
    }
    for (const [field, json] of Object.entries(approvals ?? {})) {
      const entry = byId.get(field.slice(0, field.indexOf("|")));
      if (entry === undefined) continue;
      try {
        entry.approvals.push(JSON.parse(json) as ProposalApproval);
      } catch {
        /* skipped */
      }
    }
    for (const [id, json] of Object.entries(decisions ?? {})) {
      const entry = byId.get(id);
      if (entry === undefined) continue;
      try {
        entry.decision = JSON.parse(json) as ProposalDecision;
      } catch {
        /* skipped */
      }
    }
    for (const entry of byId.values()) entry.approvals.sort((a, b) => a.at.localeCompare(b.at));
    return [...byId.values()].sort((a, b) => a.proposal.createdAt.localeCompare(b.proposal.createdAt));
  }

  async propose(proposal: PolicyProposal): Promise<void> {
    await this.call(this.redis.hset(this.keys.proposals, proposal.id, JSON.stringify(proposal)), "propose");
    // Bounded like the other backings: the oldest decided proposals go, with what hangs off them.
    const all = await this.proposals();
    const kept = new Set(trimProposals(all).map((entry) => entry.proposal.id));
    const dropped = all.filter((entry) => !kept.has(entry.proposal.id));
    for (const entry of dropped) {
      const id = entry.proposal.id;
      await this.call(this.redis.hdel(this.keys.proposals, id), "trim");
      await this.call(this.redis.hdel(this.keys.decisions, id), "trim");
      if (entry.approvals.length > 0) await this.call(this.redis.hdel(this.keys.approvals, ...entry.approvals.map((a) => `${id}|${nameKey(a.by)}`)), "trim");
    }
  }

  async approve(id: string, approval: ProposalApproval): Promise<ProposalApproval[]> {
    await this.call(this.redis.hsetnx(this.keys.approvals, `${id}|${nameKey(approval.by)}`, JSON.stringify(approval)), "approve");
    const entry = (await this.proposals()).find((candidate) => candidate.proposal.id === id);
    return entry?.approvals ?? [approval];
  }

  async decide(id: string, decision: ProposalDecision): Promise<boolean> {
    return (await this.call(this.redis.hsetnx(this.keys.decisions, id, JSON.stringify(decision)), "decide")) === 1;
  }
}
