import { createHash, timingSafeEqual } from "node:crypto";
import { systemClock, type Clock } from "../internal/clock.js";
import type { OperatorLog } from "../oplog.js";
import { BatchQueue } from "../notify/batch.js";
import type { CaseChange, CaseService } from "./case-service.js";
import { CASE_SEVERITIES, CLOSED_CASE_STATUSES, isCaseId, TICKET_SYSTEMS, type CaseFile, type CaseSeverity, type CaseTicket, type TicketSystem } from "./cases.js";
import { TriageError } from "./service.js";
import { isTriageStatus, type TriageComment, type TriageStatus } from "./types.js";

/**
 * Two-way ticket sync: a case and its Jira issue or ServiceNow incident kept in step.
 *
 * The paging sinks push incidents one way, into tickets nobody on this side hears from again.
 * A case is different: analysts work it here and in the ticketing system both, so each side
 * has to see what the other did. This keeps four things in step — the status (through a
 * configurable mapping, because neither Jira's workflows nor ServiceNow's state codes are the
 * four triage statuses), the assignee (through a user mapping; a person who is not in it is
 * left alone), comments (both ways), and closure — and stores the link on the case.
 *
 * **Out.** `CaseService` tells `caseChanged` after every change an operator or a rule made; the
 * sync queues one job per case and system (repeats coalesce) on a bounded, retrying queue, and
 * the job pushes the case's current values, not the change, so a retry is idempotent.
 *
 * **In.** Webhooks (`POST /cases/sync/jira`, `/cases/sync/servicenow`), verified in constant
 * time with the system's own scheme and refused outside a timestamp window or as a repeat of a
 * delivery already taken (a bounded nonce cache). With `[cluster]` the nonces are kept in Redis
 * instead (`SET … NX PX`), so a delivery is taken once by the whole cluster rather than once per
 * replica; a Redis that cannot be reached then refuses the delivery (503, `Retry-After`) rather
 * than risk taking a replay, since the sender retries and polling catches up. Where inbound
 * webhooks cannot reach this process, polling asks for what changed since the last poll; only
 * the cluster leader polls.
 *
 * **Echo loops** are cut on both sides. A change read from a ticket is applied through
 * `CaseService.applyRemote`, which never tells `caseChanged`, so it is never pushed back; a
 * comment sent to a ticket carries an origin marker, and a ticket comment carrying one is never
 * copied in. A pushed status or assignee that comes back by webhook already matches the case
 * and changes nothing.
 *
 * **Conflicts**: last writer wins, by the ticket's update time against the time of the newest
 * change made here to the same field (see `applyRemote`). A ticket change that loses is a
 * `conflict` line on the case and our value is pushed back, so both sides end on the winner.
 *
 * Off the request path: nothing here runs while a honeypot request is answered.
 */

/**
 * A ticket as a connector found or made it.
 * @experimental
 */
export interface TicketRef {
  id: string;
  key: string;
  url?: string;
  /** Comment ids already on it: never copied into the case. */
  comments: string[];
}

/**
 * What a ticket says now, read from a webhook or a poll, already mapped to case terms.
 * @experimental
 */
export interface RemoteSnapshot {
  ticketId: string;
  /** A case id the ticket names itself (a Jira label, a ServiceNow correlation id). */
  caseHint?: string;
  updatedAt: string;
  actor: string;
  status?: TriageStatus;
  owner?: string | null;
  comments: Array<{ remoteId: string; author: string; text: string; at: string }>;
  /** Fields the ticket set to a value no mapping covers. */
  unmapped: Array<"status" | "owner">;
}

/**
 * An inbound webhook, as the route hands it over.
 * @experimental
 */
export interface WebhookRequest {
  headers: Record<string, string | string[] | undefined>;
  rawBody: string;
  /** The path as requested, version prefix included: Jira's query-string hash covers it. */
  rawPath: string;
  query: URLSearchParams;
  nowMs: number;
}

/** @experimental */
export type WebhookVerdict = { ok: true; timestampMs: number | undefined; nonce: string } | { ok: false; reason: "signature" | "stale" | "replay" | "malformed" };

/**
 * One ticketing system's half of the sync.
 * @experimental
 */
export interface TicketConnector {
  readonly system: TicketSystem;
  /** Copy comments both ways. */
  readonly comments: boolean;
  open(record: CaseFile, assignee: string | undefined): Promise<TicketRef>;
  lookup(idOrKey: string): Promise<TicketRef>;
  /** False when no mapping or transition covers the status. */
  setStatus(ticket: CaseTicket, status: TriageStatus, caseId: string): Promise<boolean>;
  /** False when the owner is not in the user mapping. */
  setAssignee(ticket: CaseTicket, owner: string | undefined): Promise<boolean>;
  /** Resolves with the remote comment id when the system answers one. */
  addComment(ticket: CaseTicket, comment: TriageComment, caseId: string): Promise<string | undefined>;
  poll(tickets: readonly CaseTicket[], sinceMs: number, nowMs: number): Promise<RemoteSnapshot[]>;
  verify(request: WebhookRequest): WebhookVerdict;
  parseWebhook(body: unknown): RemoteSnapshot | undefined;
}

/**
 * The ticketing system refused or did not answer while an operator waited: a 502 for the route.
 * @experimental
 */
export class TicketSyncError extends Error {
  readonly status = 502;
  constructor(message: string) {
    super(message);
    this.name = "TicketSyncError";
  }
}

const ORIGIN = "hackerpot-origin:";

/** The marker every comment, description and close note sent to a ticket ends with. @experimental */
export function originMarker(caseId: string, what: string): string {
  return `(${ORIGIN}${caseId}/${what})`;
}

/** True when ticket text was written by this sync. @experimental */
export function hasOriginMarker(text: string): boolean {
  return text.includes(ORIGIN);
}

/** Constant-time string equality: both sides hashed first, so neither content nor length leaks. @experimental */
export function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
}

/** A remote status through an inbound table, matched without regard to case. @experimental */
export function statusFromTable(table: Readonly<Record<string, TriageStatus>>, value: string): TriageStatus | undefined {
  const lower = value.toLowerCase();
  for (const [name, status] of Object.entries(table)) if (name.toLowerCase() === lower) return status;
  return undefined;
}

/** A remote user back to a case owner, through the owner → user table. @experimental */
export function userFromTable(users: Readonly<Record<string, string>>, remote: string): string | undefined {
  for (const [owner, user] of Object.entries(users)) if (user === remote) return owner;
  return undefined;
}

/**
 * Where delivery nonces are recorded when every replica must agree on them.
 * @experimental
 */
export interface WebhookNonceStore {
  /** Records `key` for `ttlMs`: true when it was new, false for a repeat. Rejects when the store cannot be reached. */
  claim(key: string, ttlMs: number): Promise<boolean>;
}

/**
 * The Redis command the shared nonce store uses. An ioredis client satisfies it.
 * @experimental
 */
export interface WebhookNonceRedisClient {
  set(key: string, value: string, px: "PX", ms: number, nx: "NX"): Promise<"OK" | null>;
}

/** How long a shared nonce claim may take before Redis counts as unreachable. */
const NONCE_CLAIM_TIMEOUT_MS = 2000;

/**
 * Delivery nonces in Redis, one key each under `<prefix>case-sync:nonce:`, hashed so an
 * attacker-chosen identifier never becomes a key name.
 * @experimental
 */
export function redisWebhookNonces(client: WebhookNonceRedisClient, keyPrefix: string): WebhookNonceStore {
  return {
    claim: async (key, ttlMs) => (await client.set(`${keyPrefix}case-sync:nonce:${createHash("sha256").update(key).digest("hex")}`, "1", "PX", Math.max(1, Math.round(ttlMs)), "NX")) === "OK",
  };
}

/** @experimental */
export interface CaseTicketSyncOptions {
  cases: CaseService;
  connectors: readonly TicketConnector[];
  /** Per system: the severity from which an open case gets a ticket by itself. Absent: by request only. */
  openAt?: Partial<Record<TicketSystem, CaseSeverity>>;
  /** Poll every this many ms. 0: webhooks only. */
  pollMs?: number;
  /** Webhooks older or newer than this (by their own timestamp) are refused. Default 300000. */
  webhookWindowMs?: number;
  /** Most delivery nonces remembered. Default 10000. */
  maxNonces?: number;
  /** Record nonces here instead of in this process: `[cluster]`'s Redis. Unreachable means refused, not taken. */
  sharedNonces?: WebhookNonceStore;
  /** Jobs waiting at most. Default 1000. */
  maxQueued?: number;
  maxRetries?: number;
  backoffMs?: number;
  /** Most linked tickets one poll asks about, most recently active first. Default 500. */
  maxPollTickets?: number;
  isLeader?: () => boolean;
  operatorLog?: OperatorLog;
  clock?: Clock;
  onError?: (error: Error) => void;
}

interface SyncJob {
  run: () => Promise<void>;
}

interface Counters {
  ok: { inbound: number; outbound: number };
  failed: { inbound: number; outbound: number };
  conflicts: number;
  refused: Record<string, number>;
  unmapped: Record<string, number>;
  lagSeconds: number | undefined;
  lastSuccess: number | undefined;
  lastPoll: number | undefined;
}

/**
 * What the sync reports about itself, for `GET /cases/sync`.
 * @experimental
 */
export interface CaseSyncState {
  systems: Array<{
    system: TicketSystem;
    openAt: CaseSeverity | "off";
    comments: boolean;
    ok: { inbound: number; outbound: number };
    failed: { inbound: number; outbound: number };
    conflicts: number;
    refused: Record<string, number>;
    unmapped: Record<string, number>;
    lagSeconds?: number;
    lastSuccess?: string;
    lastPoll?: string;
  }>;
  polling: { everySeconds: number; leader: boolean };
  queued: number;
}

const SEVERITY_RANK: Readonly<Record<CaseSeverity, number>> = { low: 0, medium: 1, high: 2, critical: 3 };
const MAX_PUSH_COMMENTS = 20;

function escapeLabel(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

/** @experimental */
export class CaseTicketSync {
  private readonly cases: CaseService;
  private readonly connectors = new Map<TicketSystem, TicketConnector>();
  private readonly openAt: Partial<Record<TicketSystem, CaseSeverity>>;
  private readonly pollMs: number;
  private readonly windowMs: number;
  private readonly maxNonces: number;
  private readonly sharedNonces: WebhookNonceStore | undefined;
  private readonly maxPollTickets: number;
  private readonly isLeader: (() => boolean) | undefined;
  private readonly oplog: OperatorLog | undefined;
  private readonly clock: Clock;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly queue: BatchQueue<SyncJob>;
  /** Pushes waiting to start, by `case\u0000system`, with the fields asked for; repeats fold in until the job starts. */
  private readonly pending = new Map<string, Set<CaseChange["fields"][number] | "open">>();
  /** Delivery nonce → when it can be forgotten. Insertion order is age order. */
  private readonly nonces = new Map<string, number>();
  /** Ticket → case, rebuilt on a miss at most every 10 s. */
  private index = new Map<string, string>();
  private indexedAt = 0;
  private timer: ReturnType<typeof setInterval> | undefined;
  private polling = false;
  /** Pushes in flight now. */
  private running = 0;
  private readonly counters = new Map<TicketSystem, Counters>();

  constructor(options: CaseTicketSyncOptions) {
    this.cases = options.cases;
    for (const connector of options.connectors) this.connectors.set(connector.system, connector);
    this.openAt = { ...options.openAt };
    this.pollMs = options.pollMs ?? 0;
    this.windowMs = options.webhookWindowMs ?? 300_000;
    this.maxNonces = options.maxNonces ?? 10_000;
    this.sharedNonces = options.sharedNonces;
    this.maxPollTickets = options.maxPollTickets ?? 500;
    this.isLeader = options.isLeader;
    this.oplog = options.operatorLog;
    this.clock = options.clock ?? systemClock;
    this.onError = options.onError;
    for (const system of this.connectors.keys()) {
      this.counters.set(system, { ok: { inbound: 0, outbound: 0 }, failed: { inbound: 0, outbound: 0 }, conflicts: 0, refused: {}, unmapped: {}, lagSeconds: undefined, lastSuccess: undefined, lastPoll: undefined });
    }
    this.queue = new BatchQueue<SyncJob>({
      name: "case sync",
      batchSize: 1,
      flushMs: 1,
      maxQueued: Math.max(1, options.maxQueued ?? 1000),
      maxRetries: options.maxRetries ?? 3,
      backoffMs: options.backoffMs ?? 1000,
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      send: (batch) => Promise.all(batch.map((job) => job.run())).then(() => undefined),
    });
  }

  /** The systems configured. */
  get systems(): TicketSystem[] {
    return [...this.connectors.keys()];
  }

  /** Starts the poll timer, when polling is on. Unref'd. */
  start(): void {
    if (this.pollMs <= 0 || this.timer !== undefined) return;
    this.timer = setInterval(() => {
      this.poll().catch((error: unknown) => this.report(error));
    }, this.pollMs);
    this.timer.unref();
  }

  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.queue.close();
  }

  private report(error: unknown): void {
    this.onError?.(error instanceof Error ? error : new Error(String(error)));
  }

  private count(system: TicketSystem): Counters {
    return this.counters.get(system) as Counters;
  }

  private log(actor: string, action: string, target: string, detail: Record<string, unknown>): void {
    try {
      this.oplog?.record({ actor, action, target, detail });
    } catch {
      /* the operator log never throws by contract */
    }
  }

  // ---- out -------------------------------------------------------------------------------

  /**
   * The `CaseService` change hook. Synchronous and never throws: queues a push per linked
   * ticket, and an open per system whose `open_at` the case now reaches.
   */
  caseChanged(record: CaseFile, change: CaseChange): void {
    try {
      for (const connector of this.connectors.values()) {
        const linked = record.tickets?.some((t) => t.system === connector.system) === true;
        if (linked) {
          const fields = change.fields.filter((field) => field === "status" || field === "owner" || (field === "comment" && connector.comments));
          if (fields.length > 0) this.enqueue(record.id, connector.system, fields);
          continue;
        }
        const threshold = this.openAt[connector.system];
        if (threshold !== undefined && record.mergedInto === undefined && !CLOSED_CASE_STATUSES.has(record.status) && SEVERITY_RANK[record.severity] >= SEVERITY_RANK[threshold]) this.enqueue(record.id, connector.system, ["open"]);
      }
    } catch (error) {
      this.report(error);
    }
  }

  private enqueue(caseId: string, system: TicketSystem, fields: ReadonlyArray<CaseChange["fields"][number] | "open">): void {
    const key = `${caseId}\u0000${system}`;
    const waiting = this.pending.get(key);
    if (waiting !== undefined) {
      for (const field of fields) waiting.add(field);
      return;
    }
    const asked = new Set(fields);
    this.pending.set(key, asked);
    const dropped = this.queue.snapshot().dropped;
    this.queue.push({
      run: async () => {
        // From here on a new change queues a job of its own; a retry of this one pushes `asked` again.
        if (this.pending.get(key) === asked) this.pending.delete(key);
        this.running += 1;
        try {
          await this.push(caseId, system, asked);
          this.success(system, "outbound");
        } catch (error) {
          this.count(system).failed.outbound += 1;
          throw error;
        } finally {
          this.running -= 1;
        }
      },
    });
    // A full queue dropped it: forget it, or every later change to this case would fold into a job that never runs.
    if (this.queue.snapshot().dropped > dropped) this.pending.delete(key);
  }

  /** Brings one ticket up to the case's current values for the fields asked for. */
  private async push(caseId: string, system: TicketSystem, asked: ReadonlySet<CaseChange["fields"][number] | "open">): Promise<void> {
    const connector = this.connectors.get(system) as TicketConnector;
    let record = await this.cases.get(caseId).catch(() => undefined);
    if (record === undefined || record.mergedInto !== undefined) return;
    let ticket = record.tickets?.find((t) => t.system === system);
    if (ticket === undefined) {
      if (!asked.has("open")) return;
      const opened = await connector.open(record, record.owner);
      record = await this.cases.linkTicket(caseId, { system, id: opened.id, key: opened.key, ...(opened.url !== undefined ? { url: opened.url } : {}), seen: opened.comments, pushed: record.comments.map((c) => c.id) }, "system", true);
      this.indexTicket(system, opened.id, caseId);
      ticket = record.tickets?.find((t) => t.system === system) as CaseTicket;
      // A new ticket starts at the case's status, which `open` itself does not set.
      if (record.status !== "new") await this.pushStatus(connector, ticket, record);
      return;
    }
    if (asked.has("status")) await this.pushStatus(connector, ticket, record);
    if (asked.has("owner") && !(await connector.setAssignee(ticket, record.owner))) this.unmapped(system, "owner");
    if (asked.has("comment") && connector.comments) {
      const fresh = record.comments.filter((comment) => !ticket.pushed.includes(comment.id)).slice(0, MAX_PUSH_COMMENTS);
      for (const comment of fresh) {
        const remoteId = await connector.addComment(ticket, comment, caseId);
        // Recorded one by one, so a failure halfway does not send the first ones twice on the retry.
        await this.cases.touchTicket(caseId, system, (t) => {
          t.pushed.push(comment.id);
          if (remoteId !== undefined) t.seen.push(remoteId);
        });
        ticket.pushed.push(comment.id);
      }
    }
    await this.cases.touchTicket(caseId, system, (t) => {
      t.syncedAt = new Date(this.clock.now()).toISOString();
    });
  }

  private async pushStatus(connector: TicketConnector, ticket: CaseTicket, record: CaseFile): Promise<void> {
    if (!(await connector.setStatus(ticket, record.status, record.id))) this.unmapped(connector.system, "status");
  }

  private unmapped(system: TicketSystem, field: string): void {
    const counters = this.count(system);
    counters.unmapped[field] = (counters.unmapped[field] ?? 0) + 1;
  }

  private success(system: TicketSystem, direction: "inbound" | "outbound"): void {
    const counters = this.count(system);
    counters.ok[direction] += 1;
    counters.lastSuccess = this.clock.now();
  }

  // ---- links requested by an operator ---------------------------------------------------

  /**
   * Opens a ticket for a case (`id` absent) or links an existing one, now rather than queued:
   * the operator waits for the answer. Comments already on either side stay where they are.
   */
  async link(caseId: string, system: string, remoteId: string | undefined, by: string): Promise<CaseFile> {
    const connector = this.connectorFor(system);
    const record = await this.cases.get(caseId);
    if (record.mergedInto !== undefined) throw new TriageError(`this case was merged into ${record.mergedInto}; link the ticket to that one`, 409);
    if (record.tickets?.some((t) => t.system === connector.system)) throw new TriageError(`this case already has a ${connector.system} ticket; unlink it first`, 409);
    let ref: TicketRef;
    try {
      ref = remoteId === undefined ? await connector.open(record, record.owner) : await connector.lookup(remoteId);
      this.success(connector.system, "outbound");
    } catch (error) {
      this.count(connector.system).failed.outbound += 1;
      throw new TicketSyncError(`${connector.system}: ${error instanceof Error ? error.message : String(error)}`);
    }
    const linked = await this.cases.linkTicket(caseId, { system: connector.system, id: ref.id, key: ref.key, ...(ref.url !== undefined ? { url: ref.url } : {}), seen: ref.comments, pushed: record.comments.map((c) => c.id) }, by, remoteId === undefined);
    this.indexTicket(connector.system, ref.id, caseId);
    if (remoteId === undefined && record.status !== "new") this.enqueue(caseId, connector.system, ["status"]);
    return linked;
  }

  async unlink(caseId: string, system: string, by: string): Promise<CaseFile> {
    const connector = this.connectorFor(system);
    const record = await this.cases.unlinkTicket(caseId, connector.system, by);
    for (const [key, value] of this.index) if (value === caseId && key.startsWith(`${connector.system}\u0000`)) this.index.delete(key);
    return record;
  }

  private connectorFor(system: string): TicketConnector {
    if (!(TICKET_SYSTEMS as readonly string[]).includes(system)) throw new TriageError(`system must be one of ${TICKET_SYSTEMS.join(", ")}`);
    const connector = this.connectors.get(system as TicketSystem);
    if (connector === undefined) throw new TriageError(`${system} sync is off: set [cases.sync.${system}] enabled = true`, 404);
    return connector;
  }

  // ---- in --------------------------------------------------------------------------------

  /**
   * One inbound webhook. Verifies it, refuses a stale or repeated delivery, finds the case and
   * applies the change. Never throws: every outcome is an answer.
   */
  async webhook(system: string, request: WebhookRequest): Promise<{ status: number; body: Record<string, unknown>; headers?: Record<string, string> }> {
    const connector = (TICKET_SYSTEMS as readonly string[]).includes(system) ? this.connectors.get(system as TicketSystem) : undefined;
    if (connector === undefined) return { status: 404, body: { error: `${system} sync is off` } };
    const refuse = (reason: "signature" | "stale" | "replay" | "malformed" | "unavailable", status: number, error: string): { status: number; body: Record<string, unknown>; headers?: Record<string, string> } => {
      const counters = this.count(connector.system);
      counters.refused[reason] = (counters.refused[reason] ?? 0) + 1;
      return { status, body: { error }, ...(reason === "unavailable" ? { headers: { "retry-after": "30" } } : {}) };
    };
    let verdict: WebhookVerdict;
    try {
      verdict = connector.verify(request);
    } catch {
      verdict = { ok: false, reason: "signature" };
    }
    if (!verdict.ok) return verdict.reason === "stale" ? refuse("stale", 401, "the delivery is outside the accepted time window") : refuse(verdict.reason, 401, "the delivery's signature or secret does not verify");
    // Without a timestamp a delivery cannot be placed in the window, and a replay of it never ages out.
    if (verdict.timestampMs === undefined || Math.abs(request.nowMs - verdict.timestampMs) > this.windowMs) return refuse("stale", 401, "the delivery is outside the accepted time window");
    if (this.sharedNonces !== undefined) {
      // Not the local cache as well: a delivery refused here is retried by its sender, and a
      // local entry would then turn the retry into a replay.
      let fresh: boolean;
      try {
        fresh = await this.claim(this.sharedNonces, `${connector.system}\u0000${verdict.nonce}`);
      } catch (error) {
        this.report(new Error(`${connector.system} webhook refused: the shared nonce store could not be reached (${(error as Error).message})`));
        return refuse("unavailable", 503, "replay protection is unavailable; deliver again later");
      }
      if (!fresh) return refuse("replay", 409, "this delivery was already taken");
    } else if (!this.remember(verdict.nonce, request.nowMs)) return refuse("replay", 409, "this delivery was already taken");
    let body: unknown;
    try {
      body = JSON.parse(request.rawBody);
    } catch {
      return refuse("malformed", 400, "the body is not JSON");
    }
    const snapshot = connector.parseWebhook(body);
    if (snapshot === undefined) return refuse("malformed", 400, "the body does not describe a ticket");
    try {
      const outcome = await this.apply(connector, snapshot);
      return { status: 200, body: outcome };
    } catch (error) {
      this.count(connector.system).failed.inbound += 1;
      this.report(error);
      return { status: 500, body: { error: "the change could not be applied; it will be read again by the next poll or delivery" } };
    }
  }

  /** One shared claim, for as long as a nonce can be replayed inside the window; a slow store is an unreachable one. */
  private async claim(store: WebhookNonceStore, key: string): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`no answer within ${NONCE_CLAIM_TIMEOUT_MS} ms`)), NONCE_CLAIM_TIMEOUT_MS);
      timer.unref?.();
    });
    try {
      return await Promise.race([store.claim(key, 2 * this.windowMs), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Remembers a nonce; false when it is already known. Bounded: the oldest go first. */
  private remember(nonce: string, now: number): boolean {
    for (const [key, until] of this.nonces) {
      if (until > now) break;
      this.nonces.delete(key);
    }
    if (this.nonces.has(nonce)) return false;
    this.nonces.set(nonce, now + 2 * this.windowMs);
    while (this.nonces.size > this.maxNonces) this.nonces.delete(this.nonces.keys().next().value as string);
    return true;
  }

  /** Applies one snapshot to its case. */
  private async apply(connector: TicketConnector, snapshot: RemoteSnapshot): Promise<Record<string, unknown>> {
    const system = connector.system;
    for (const field of snapshot.unmapped) this.unmapped(system, field);
    const caseId = await this.caseFor(system, snapshot.ticketId, snapshot.caseHint);
    if (caseId === undefined) return { ignored: "no case is linked to that ticket" };
    const change: Parameters<CaseService["applyRemote"]>[1] = { system, ticket: snapshot.ticketId, updatedAt: snapshot.updatedAt, actor: snapshot.actor };
    if (snapshot.status !== undefined) change.status = snapshot.status;
    if (snapshot.owner !== undefined) change.owner = snapshot.owner;
    if (snapshot.comments.length > 0 && connector.comments) change.comments = snapshot.comments;
    const result = await this.cases.applyRemote(caseId, change);
    const counters = this.count(system);
    counters.conflicts += result.conflicts.length;
    if (result.applied.length > 0 || result.comments > 0) {
      const lag = (this.clock.now() - Date.parse(snapshot.updatedAt)) / 1000;
      if (Number.isFinite(lag)) counters.lagSeconds = Math.max(0, lag);
    }
    // The newer change made here wins: pushed back, so the ticket ends where the case is.
    if (result.conflicts.length > 0) {
      this.enqueue(caseId, system, result.conflicts);
      this.log("system", "cases.sync-conflict", caseId, { system, ticket: snapshot.ticketId, kept: result.conflicts, remoteUpdatedAt: snapshot.updatedAt });
    }
    if (result.commentsRefused > 0) this.report(new Error(`case ${caseId} is at its comment limit; ${result.commentsRefused} ${system} comment(s) were not copied`));
    this.success(system, "inbound");
    return { case: caseId, applied: result.applied, conflicts: result.conflicts, comments: result.comments };
  }

  private indexTicket(system: TicketSystem, ticketId: string, caseId: string): void {
    this.index.set(`${system}\u0000${ticketId}`, caseId);
  }

  /** The case linked to a ticket: from the index, the ticket's own hint, or a fresh read of every case. */
  private async caseFor(system: TicketSystem, ticketId: string, hint: string | undefined): Promise<string | undefined> {
    const key = `${system}\u0000${ticketId}`;
    const known = this.index.get(key);
    if (known !== undefined) return known;
    if (hint !== undefined && isCaseId(hint)) {
      const record = await this.cases.get(hint).catch(() => undefined);
      if (record?.tickets?.some((t) => t.system === system && t.id === ticketId)) {
        this.indexTicket(system, ticketId, hint);
        return hint;
      }
    }
    const now = this.clock.now();
    if (now - this.indexedAt < 10_000) return undefined;
    await this.reindex();
    return this.index.get(key);
  }

  private async reindex(): Promise<CaseFile[]> {
    this.indexedAt = this.clock.now();
    const all = await (this.cases.store.listCases as () => CaseFile[] | Promise<CaseFile[]>)();
    const index = new Map<string, string>();
    for (const record of all) for (const ticket of record.tickets ?? []) if (record.mergedInto === undefined) index.set(`${ticket.system}\u0000${ticket.id}`, record.id);
    this.index = index;
    return all;
  }

  /**
   * Asks each system what changed on the linked tickets since the last poll, and applies it.
   * Skipped where `isLeader` answers false, so N replicas poll once. Public for a test, a CLI
   * and `POST /cases/sync/poll`.
   */
  async poll(): Promise<{ polled: boolean; changes: number }> {
    let leader = true;
    try {
      leader = this.isLeader === undefined || this.isLeader();
    } catch (error) {
      this.report(error);
      leader = false;
    }
    if (!leader || this.polling) return { polled: false, changes: 0 };
    this.polling = true;
    let changes = 0;
    try {
      const all = await this.reindex();
      const now = this.clock.now();
      const dayAgo = now - 86_400_000;
      // Open cases, and closed ones for a day, so a reopen on the ticket is still heard.
      const linked = all
        .filter((record) => record.mergedInto === undefined && record.tickets !== undefined && (!CLOSED_CASE_STATUSES.has(record.status) || Date.parse(record.resolvedAt ?? record.updatedAt) > dayAgo))
        .sort((a, b) => b.lastActivity.localeCompare(a.lastActivity));
      for (const connector of this.connectors.values()) {
        const tickets = linked
          .flatMap((record) => record.tickets?.filter((t) => t.system === connector.system) ?? [])
          .slice(0, this.maxPollTickets);
        const counters = this.count(connector.system);
        const since = counters.lastPoll ?? now - 2 * Math.max(this.pollMs, 60_000);
        if (tickets.length === 0) {
          counters.lastPoll = now;
          continue;
        }
        let snapshots: RemoteSnapshot[];
        try {
          snapshots = await connector.poll(tickets, since, now);
        } catch (error) {
          counters.failed.inbound += 1;
          this.report(new Error(`case sync: polling ${connector.system} failed: ${error instanceof Error ? error.message : String(error)}`));
          continue;
        }
        // Moved only after a poll that answered, so a failed one is covered by the next window.
        counters.lastPoll = now;
        for (const snapshot of snapshots) {
          try {
            const outcome = await this.apply(connector, snapshot);
            if (Array.isArray(outcome["applied"]) && ((outcome["applied"] as unknown[]).length > 0 || Number(outcome["comments"]) > 0)) changes += 1;
          } catch (error) {
            counters.failed.inbound += 1;
            this.report(error);
          }
        }
        if (snapshots.length === 0) this.success(connector.system, "inbound");
      }
    } finally {
      this.polling = false;
    }
    return { polled: true, changes };
  }

  /** Resolves once every queued push has run (or been dropped). For tests and shutdown. */
  async idle(): Promise<void> {
    for (let i = 0; i < 200 && (this.queue.snapshot().queued > 0 || this.pending.size > 0 || this.running > 0); i++) await new Promise((resolve) => setTimeout(resolve, 10));
  }

  // ---- reporting -------------------------------------------------------------------------

  state(): CaseSyncState {
    let leader = true;
    try {
      leader = this.isLeader === undefined || this.isLeader();
    } catch {
      leader = false;
    }
    return {
      systems: [...this.counters].map(([system, c]) => ({
        system,
        openAt: this.openAt[system] ?? "off",
        comments: this.connectors.get(system)?.comments ?? false,
        ok: { ...c.ok },
        failed: { ...c.failed },
        conflicts: c.conflicts,
        refused: { ...c.refused },
        unmapped: { ...c.unmapped },
        ...(c.lagSeconds !== undefined ? { lagSeconds: Math.round(c.lagSeconds) } : {}),
        ...(c.lastSuccess !== undefined ? { lastSuccess: new Date(c.lastSuccess).toISOString() } : {}),
        ...(c.lastPoll !== undefined ? { lastPoll: new Date(c.lastPoll).toISOString() } : {}),
      })),
      polling: { everySeconds: Math.round(this.pollMs / 1000), leader },
      queued: this.queue.snapshot().queued,
    };
  }

  /** The Prometheus lines `/metrics` appends. */
  metricsText(): string {
    const lines = [
      "# HELP hackerpot_case_sync_operations_total Ticket sync exchanges with Jira or ServiceNow, by system, direction (inbound, outbound) and outcome (ok, failed).",
      "# TYPE hackerpot_case_sync_operations_total counter",
    ];
    for (const [system, c] of this.counters) {
      for (const direction of ["inbound", "outbound"] as const) {
        lines.push(`hackerpot_case_sync_operations_total{system="${system}",direction="${direction}",outcome="ok"} ${c.ok[direction]}`);
        lines.push(`hackerpot_case_sync_operations_total{system="${system}",direction="${direction}",outcome="failed"} ${c.failed[direction]}`);
      }
    }
    lines.push("# HELP hackerpot_case_sync_conflicts_total Ticket changes that lost to a newer change made in HackerPot (last writer wins), by system.", "# TYPE hackerpot_case_sync_conflicts_total counter");
    for (const [system, c] of this.counters) lines.push(`hackerpot_case_sync_conflicts_total{system="${system}"} ${c.conflicts}`);
    lines.push("# HELP hackerpot_case_sync_webhooks_refused_total Inbound ticket webhooks refused, by system and reason (signature, stale, replay, malformed, unavailable).", "# TYPE hackerpot_case_sync_webhooks_refused_total counter");
    for (const [system, c] of this.counters) for (const [reason, count] of Object.entries(c.refused)) lines.push(`hackerpot_case_sync_webhooks_refused_total{system="${system}",reason="${escapeLabel(reason)}"} ${count}`);
    lines.push("# HELP hackerpot_case_sync_unmapped_total Ticket values no status or user mapping covers, left alone, by system and field.", "# TYPE hackerpot_case_sync_unmapped_total counter");
    for (const [system, c] of this.counters) for (const [field, count] of Object.entries(c.unmapped)) lines.push(`hackerpot_case_sync_unmapped_total{system="${system}",field="${escapeLabel(field)}"} ${count}`);
    lines.push("# HELP hackerpot_case_sync_lag_seconds Seconds between the last applied ticket change and its arrival here, by system.", "# TYPE hackerpot_case_sync_lag_seconds gauge");
    for (const [system, c] of this.counters) if (c.lagSeconds !== undefined) lines.push(`hackerpot_case_sync_lag_seconds{system="${system}"} ${Math.round(c.lagSeconds)}`);
    lines.push("# HELP hackerpot_case_sync_last_success_timestamp_seconds When the last exchange with the system succeeded, as a Unix time.", "# TYPE hackerpot_case_sync_last_success_timestamp_seconds gauge");
    for (const [system, c] of this.counters) if (c.lastSuccess !== undefined) lines.push(`hackerpot_case_sync_last_success_timestamp_seconds{system="${system}"} ${Math.floor(c.lastSuccess / 1000)}`);
    lines.push("# HELP hackerpot_case_sync_queued Ticket pushes waiting.", "# TYPE hackerpot_case_sync_queued gauge", `hackerpot_case_sync_queued ${this.queue.snapshot().queued}`);
    return `${lines.join("\n")}\n`;
  }
}

/** Parses an inbound mapping table's values, refusing a value that is not a case status. @experimental */
export function caseStatusOf(value: unknown): TriageStatus | undefined {
  return isTriageStatus(value) ? value : undefined;
}

/** Severities, for `open_at`. @experimental */
export const SYNC_OPEN_AT = ["off", ...CASE_SEVERITIES] as const;
