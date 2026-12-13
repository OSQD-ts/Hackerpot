import { createHash, randomBytes } from "node:crypto";
import type { Clock } from "../internal/clock.js";
import type { DashboardIdentity } from "./types.js";

/**
 * Single sign-on sessions, kept on the server.
 *
 * The browser holds 256 random bits and nothing else: no claims, no role, no expiry it could
 * edit. The table is keyed by a hash of that value, so a dump of the process's memory does not
 * hand out live cookies, and lookups are by hash so their timing says nothing about the id.
 *
 * Bounded three ways. An idle timeout, because a dashboard left open on a shared screen should
 * stop being signed in; an absolute lifetime, because a busy session must still be re-checked
 * against the provider sometimes (somebody removed from the admins' group stays an admin until
 * then, and that is the cost of not asking the provider on every request); and a count, past
 * which the oldest session ends, so signing in in a loop cannot grow the table.
 */

export interface Session {
  identity: DashboardIdentity;
  /** Carried by the page in `x-hackerpot-csrf` on every write. */
  csrf: string;
  /** For RP-initiated logout's `id_token_hint`. */
  idToken: string | undefined;
  created: number;
  lastSeen: number;
}

export class SessionStore {
  /** Insertion order is creation order, so the first key is always the oldest session. */
  private readonly sessions = new Map<string, Session>();

  constructor(
    private readonly idleMs: number,
    private readonly maxMs: number,
    private readonly capacity: number,
    private readonly clock: Clock,
  ) {}

  get size(): number {
    return this.sessions.size;
  }

  /** Starts a session; returns the opaque id for the cookie. */
  create(identity: DashboardIdentity, idToken: string | undefined): { id: string; session: Session } {
    const id = randomBytes(32).toString("base64url");
    const now = this.clock.now();
    const session: Session = { identity, csrf: randomBytes(24).toString("base64url"), idToken, created: now, lastSeen: now };
    this.sessions.set(digest(id), session);
    while (this.sessions.size > this.capacity) {
      const oldest = this.sessions.keys().next().value;
      if (oldest === undefined) break;
      this.sessions.delete(oldest);
    }
    return { id, session };
  }

  /** The live session for an id, refreshing its idle clock; `undefined` once it has lapsed either way. */
  get(id: string): Session | undefined {
    if (id === "" || id.length > 128) return undefined;
    const key = digest(id);
    const session = this.sessions.get(key);
    if (session === undefined) return undefined;
    const now = this.clock.now();
    if (now - session.lastSeen >= this.idleMs || now - session.created >= this.maxMs) {
      this.sessions.delete(key);
      return undefined;
    }
    session.lastSeen = now;
    return session;
  }

  /** Ends a session; returns it when there was one. */
  delete(id: string): Session | undefined {
    if (id === "" || id.length > 128) return undefined;
    const key = digest(id);
    const session = this.sessions.get(key);
    this.sessions.delete(key);
    return session;
  }

  clear(): void {
    this.sessions.clear();
  }
}

function digest(id: string): string {
  return createHash("sha256").update(id).digest("base64url");
}

/** One cookie by name from a `Cookie` header, or `""`. Bounded: a header past 8 KB is not read. */
export function readCookie(header: string | undefined, name: string): string {
  if (header === undefined || header.length > 8192) return "";
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim();
  }
  return "";
}
