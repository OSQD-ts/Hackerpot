import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Redis } from "ioredis";
import { systemClock, type Clock } from "../internal/clock.js";
import type { ScimDirectoryStore, ScimGroupRecord, ScimUserRecord } from "./types.js";

/**
 * SCIM 2.0 provisioning (RFC 7643 and 7644, the subset identity providers use) for the
 * dashboard's single sign-on.
 *
 * On the dashboard, not the management API, because what it governs lives there: the
 * dashboard's sessions and its sign-in. A separate `hackerpot dashboard` process holds its own
 * sessions, and deactivating somebody has to end those, in the process that holds them. The
 * management API's keys and scopes govern the engine; nothing it does would reach a session.
 *
 * What it does: the identity provider creates, updates, deactivates and deletes Users and
 * Groups; with SCIM configured, a sign-in (OpenID Connect, SAML or forward auth) is admitted
 * only for a provisioned, active user, every session request re-checks that, and a
 * deactivation, deletion or group change ends the person's sessions at once rather than at the
 * session's next timeout. Group memberships pushed by SCIM add to the groups the sign-in
 * carries, for the role and tenant maps.
 *
 * Bounded everywhere: users, groups, members, request bodies, filter lengths, page sizes,
 * PATCH operations. Authenticated with one bearer token compared by hash in constant time.
 */

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/** Most bytes of one SCIM request body. A group PATCH with a few thousand members fits. */
export const MAX_SCIM_BODY_BYTES = 512 * 1024;
/** Most resources on one page of a list. */
export const MAX_SCIM_PAGE = 200;
/** Most operations in one PATCH. */
const MAX_PATCH_OPERATIONS = 200;
const MAX_STRING = 256;
const MAX_EMAILS = 10;
const MAX_EMAIL_CHARS = 320;
/** How often a store shared with other processes is asked whether anybody else wrote. */
const VERSION_CHECK_MS = 1_000;
/** After a failed load, how long until the next request tries again. */
const RELOAD_BACKOFF_MS = 5_000;

export class ScimError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly scimType?: string,
  ) {
    super(message);
    this.name = "ScimError";
  }
}

export interface ScimLimits {
  maxUsers: number;
  maxGroups: number;
  maxMembers: number;
}

export type DirectoryRefusal = "not-provisioned" | "inactive" | "ambiguous" | "unavailable";

/** One change to the directory: what the operator log and the session table need to know. */
export interface DirectoryChange {
  action: "scim.user.create" | "scim.user.update" | "scim.user.delete" | "scim.group.create" | "scim.group.update" | "scim.group.delete";
  id: string;
  target: string;
  /** Users whose sessions must end: deactivated, deleted, renamed, or whose groups changed. */
  affected: string[];
  detail: Record<string, unknown>;
}

const controlChars = /[\u0000-\u001f\u007f]/;

function cleanString(value: unknown, field: string, max = MAX_STRING): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new ScimError(400, `${field} must be a string`, "invalidValue");
  if (value.length > max || controlChars.test(value)) throw new ScimError(400, `${field} is too long or holds control characters`, "invalidValue");
  return value;
}

function cleanBoolean(value: unknown, field: string): boolean {
  // Entra ID sends "True" and "False" as strings in PATCH values.
  if (typeof value === "boolean") return value;
  if (typeof value === "string" && /^(true|false)$/i.test(value)) return value.toLowerCase() === "true";
  throw new ScimError(400, `${field} must be a boolean`, "invalidValue");
}

function cleanEmails(value: unknown): string[] | undefined {
  if (value === undefined || value === null) return undefined;
  const list = Array.isArray(value) ? value : [value];
  const out: string[] = [];
  // The primary first, so it is the one matched first.
  const sorted = [...list].sort((a, b) => Number((b as { primary?: unknown })?.primary === true) - Number((a as { primary?: unknown })?.primary === true));
  for (const entry of sorted.slice(0, MAX_EMAILS)) {
    const address = typeof entry === "string" ? entry : (entry as { value?: unknown } | null)?.value;
    const clean = cleanString(address, "emails.value", MAX_EMAIL_CHARS);
    if (clean !== undefined && clean !== "" && !out.includes(clean)) out.push(clean);
  }
  return out;
}

function cleanName(value: unknown): ScimUserRecord["name"] {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) throw new ScimError(400, "name must be an object", "invalidValue");
  const source = value as Record<string, unknown>;
  const name: NonNullable<ScimUserRecord["name"]> = {};
  for (const key of ["formatted", "givenName", "familyName"] as const) {
    const clean = cleanString(source[key], `name.${key}`);
    if (clean !== undefined) name[key] = clean;
  }
  return Object.keys(name).length > 0 ? name : undefined;
}

/** A record read back from a store is checked like input: the store may be shared, or edited by hand. */
function sanitizeUser(raw: unknown): ScimUserRecord | undefined {
  try {
    const r = raw as Record<string, unknown>;
    const id = cleanString(r["id"], "id");
    const userName = cleanString(r["userName"], "userName");
    if (id === undefined || id === "" || userName === undefined || userName === "") return undefined;
    const user: ScimUserRecord = { id, userName, active: r["active"] === true, created: Number(r["created"]) || 0, lastModified: Number(r["lastModified"]) || 0, version: Number(r["version"]) || 1 };
    const externalId = cleanString(r["externalId"], "externalId");
    if (externalId !== undefined) user.externalId = externalId;
    const displayName = cleanString(r["displayName"], "displayName");
    if (displayName !== undefined) user.displayName = displayName;
    const name = cleanName(r["name"]);
    if (name !== undefined) user.name = name;
    const emails = cleanEmails(r["emails"]);
    if (emails !== undefined && emails.length > 0) user.emails = emails;
    return user;
  } catch {
    return undefined;
  }
}

function sanitizeGroup(raw: unknown, maxMembers: number): ScimGroupRecord | undefined {
  try {
    const r = raw as Record<string, unknown>;
    const id = cleanString(r["id"], "id");
    const displayName = cleanString(r["displayName"], "displayName");
    if (id === undefined || id === "" || displayName === undefined || displayName === "") return undefined;
    const members = Array.isArray(r["members"]) ? (r["members"] as unknown[]).filter((m): m is string => typeof m === "string" && m.length <= MAX_STRING).slice(0, maxMembers) : [];
    const group: ScimGroupRecord = { id, displayName, members: [...new Set(members)], created: Number(r["created"]) || 0, lastModified: Number(r["lastModified"]) || 0, version: Number(r["version"]) || 1 };
    const externalId = cleanString(r["externalId"], "externalId");
    if (externalId !== undefined) group.externalId = externalId;
    return group;
  } catch {
    return undefined;
  }
}

/**
 * The directory: users and groups in memory, every change written through to a store.
 *
 * Until the store has loaded, nobody is admitted (`unavailable`): with SCIM configured, the
 * directory is what says who may sign in, and an unread directory says nothing.
 */
export class ScimDirectory {
  private users = new Map<string, ScimUserRecord>();
  private groups = new Map<string, ScimGroupRecord>();
  private byUserName = new Map<string, string>();
  private byEmail = new Map<string, Set<string>>();
  private memberOf = new Map<string, Set<string>>();
  private loaded = false;
  private loading: Promise<void> | undefined;
  private failedAt = Number.NEGATIVE_INFINITY;
  private knownVersion: string | undefined;
  private versionCheckedAt = Number.NEGATIVE_INFINITY;
  /** One write at a time, so the store sees changes in the order they were made. */
  private writes: Promise<void> = Promise.resolve();

  constructor(
    private readonly store: ScimDirectoryStore,
    readonly limits: ScimLimits,
    private readonly clock: Clock = systemClock,
    private readonly onError: (error: unknown) => void = () => undefined,
    /** Called with users whose standing changed through another process's writes. */
    private readonly onExternalChange: (affected: string[]) => void = () => undefined,
  ) {}

  get userCount(): number {
    return this.users.size;
  }

  get groupCount(): number {
    return this.groups.size;
  }

  /** Loads on first use and notices other processes' writes; false while the directory cannot be read. */
  async ready(): Promise<boolean> {
    const now = this.clock.now();
    if (!this.loaded) {
      if (now - this.failedAt < RELOAD_BACKOFF_MS) return false;
      await this.load();
      return this.loaded;
    }
    if (this.store.version !== undefined && now - this.versionCheckedAt >= VERSION_CHECK_MS) {
      this.versionCheckedAt = now;
      try {
        const version = await this.store.version();
        if (version !== this.knownVersion) {
          const before = new Map([...this.users].map(([id, user]) => [id, { active: user.active, userName: user.userName, groups: this.groupKeyOf(id) }]));
          await this.load();
          const affected: string[] = [];
          for (const [id, was] of before) {
            const current = this.users.get(id);
            if (current === undefined || (was.active && !current.active) || current.userName !== was.userName || this.groupKeyOf(id) !== was.groups) affected.push(id);
          }
          if (affected.length > 0) this.onExternalChange(affected);
        }
      } catch (error) {
        // Keep what is held: a shared store briefly unreachable must not sign everybody out.
        this.onError(error);
      }
    }
    return true;
  }

  private groupKeyOf(userId: string): string {
    return [...(this.memberOf.get(userId) ?? [])]
      .map((id) => {
        const group = this.groups.get(id);
        return group === undefined ? "" : `${group.displayName}\u0000${group.externalId ?? ""}`;
      })
      .sort()
      .join("\u0001");
  }

  private load(): Promise<void> {
    this.loading ??= (async () => {
      try {
        const version = this.store.version !== undefined ? await this.store.version() : undefined;
        const snapshot = await this.store.load();
        this.users = new Map();
        this.groups = new Map();
        for (const raw of snapshot.users) {
          if (this.users.size >= this.limits.maxUsers) break;
          const user = sanitizeUser(raw);
          if (user !== undefined) this.users.set(user.id, user);
        }
        for (const raw of snapshot.groups) {
          if (this.groups.size >= this.limits.maxGroups) break;
          const group = sanitizeGroup(raw, this.limits.maxMembers);
          if (group === undefined) continue;
          group.members = group.members.filter((id) => this.users.has(id));
          this.groups.set(group.id, group);
        }
        this.reindex();
        this.knownVersion = version;
        this.versionCheckedAt = this.clock.now();
        this.loaded = true;
      } catch (error) {
        this.failedAt = this.clock.now();
        this.onError(error);
      }
    })().finally(() => {
      this.loading = undefined;
    });
    return this.loading;
  }

  private reindex(): void {
    this.byUserName = new Map();
    this.byEmail = new Map();
    this.memberOf = new Map();
    for (const user of this.users.values()) this.indexUser(user);
    for (const group of this.groups.values()) for (const member of group.members) this.addMembership(member, group.id);
  }

  private indexUser(user: ScimUserRecord): void {
    this.byUserName.set(user.userName.toLowerCase(), user.id);
    for (const email of user.emails ?? []) {
      const key = email.toLowerCase();
      const set = this.byEmail.get(key) ?? new Set<string>();
      set.add(user.id);
      this.byEmail.set(key, set);
    }
  }

  private unindexUser(user: ScimUserRecord): void {
    if (this.byUserName.get(user.userName.toLowerCase()) === user.id) this.byUserName.delete(user.userName.toLowerCase());
    for (const email of user.emails ?? []) {
      const set = this.byEmail.get(email.toLowerCase());
      set?.delete(user.id);
      if (set?.size === 0) this.byEmail.delete(email.toLowerCase());
    }
  }

  private addMembership(userId: string, groupId: string): void {
    const set = this.memberOf.get(userId) ?? new Set<string>();
    set.add(groupId);
    this.memberOf.set(userId, set);
  }

  /**
   * Whether somebody signing in is provisioned and active. `candidates` are the names the
   * sign-in carries (a username, a NameID, an email), tried in order against `userName`, then
   * against email addresses; an address two users share admits neither.
   */
  admit(candidates: readonly string[]): { user: ScimUserRecord; groups: string[] } | { refused: DirectoryRefusal } {
    if (!this.loaded) return { refused: "unavailable" };
    let user: ScimUserRecord | undefined;
    for (const candidate of candidates) {
      if (candidate === "") continue;
      const id = this.byUserName.get(candidate.toLowerCase());
      if (id !== undefined) {
        user = this.users.get(id);
        break;
      }
    }
    if (user === undefined) {
      for (const candidate of candidates) {
        const set = candidate === "" ? undefined : this.byEmail.get(candidate.toLowerCase());
        if (set === undefined) continue;
        if (set.size > 1) return { refused: "ambiguous" };
        user = this.users.get([...set][0]!);
        break;
      }
    }
    if (user === undefined) return { refused: "not-provisioned" };
    if (!user.active) return { refused: "inactive" };
    return { user, groups: this.groupNamesOf(user.id) };
  }

  /** The names a user's groups match by in the role and tenant maps: display names and external ids. */
  groupNamesOf(userId: string): string[] {
    const out: string[] = [];
    for (const id of this.memberOf.get(userId) ?? []) {
      const group = this.groups.get(id);
      if (group === undefined) continue;
      out.push(group.displayName);
      if (group.externalId !== undefined && group.externalId !== "") out.push(group.externalId);
    }
    return out;
  }

  /** Whether a session's person is still provisioned and active. */
  isActive(userId: string): boolean {
    return this.loaded && this.users.get(userId)?.active === true;
  }

  getUser(id: string): ScimUserRecord | undefined {
    return this.users.get(id);
  }

  getGroup(id: string): ScimGroupRecord | undefined {
    return this.groups.get(id);
  }

  listUsers(): ScimUserRecord[] {
    return [...this.users.values()];
  }

  listGroups(): ScimGroupRecord[] {
    return [...this.groups.values()];
  }

  groupsOfUser(userId: string): ScimGroupRecord[] {
    return [...(this.memberOf.get(userId) ?? [])].map((id) => this.groups.get(id)).filter((group): group is ScimGroupRecord => group !== undefined);
  }

  private persist(work: () => Promise<void>): Promise<void> {
    const next = this.writes.then(work);
    // The chain continues past a failure; the failing write's caller still sees it.
    this.writes = next.catch(() => undefined);
    return next;
  }

  private ensureLoaded(): void {
    if (!this.loaded) throw new ScimError(503, "the directory could not be read from its store; try again shortly");
  }

  // --- users --------------------------------------------------------------------------------

  async createUser(body: Record<string, unknown>): Promise<{ user: ScimUserRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const userName = cleanString(body["userName"], "userName");
    if (userName === undefined || userName === "") throw new ScimError(400, "userName is required", "invalidValue");
    if (this.byUserName.has(userName.toLowerCase())) throw new ScimError(409, "a user with this userName already exists", "uniqueness");
    if (this.users.size >= this.limits.maxUsers) throw new ScimError(400, `the directory holds its limit of ${this.limits.maxUsers} users`, "tooMany");
    const now = this.clock.now();
    const user: ScimUserRecord = { id: randomUUID(), userName, active: body["active"] === undefined ? true : cleanBoolean(body["active"], "active"), created: now, lastModified: now, version: 1 };
    this.applyUserFields(user, body);
    await this.persist(() => this.store.put("user", user));
    this.users.set(user.id, user);
    this.indexUser(user);
    return { user, change: { action: "scim.user.create", id: user.id, target: user.userName, affected: [], detail: { id: user.id, active: user.active } } };
  }

  private applyUserFields(user: ScimUserRecord, body: Record<string, unknown>): void {
    if ("externalId" in body) {
      const value = cleanString(body["externalId"], "externalId");
      if (value === undefined || value === "") Reflect.deleteProperty(user, "externalId");
      else user.externalId = value;
    }
    if ("displayName" in body) {
      const value = cleanString(body["displayName"], "displayName");
      if (value === undefined || value === "") Reflect.deleteProperty(user, "displayName");
      else user.displayName = value;
    }
    if ("name" in body) {
      const value = cleanName(body["name"]);
      if (value === undefined) Reflect.deleteProperty(user, "name");
      else user.name = value;
    }
    if ("emails" in body) {
      const value = cleanEmails(body["emails"]);
      if (value === undefined || value.length === 0) Reflect.deleteProperty(user, "emails");
      else user.emails = value;
    }
  }

  /** Writes a changed user (a copy of the stored one) and swaps it in; returns the change. */
  private async commitUser(before: ScimUserRecord, after: ScimUserRecord): Promise<DirectoryChange> {
    if (after.userName.toLowerCase() !== before.userName.toLowerCase()) {
      const holder = this.byUserName.get(after.userName.toLowerCase());
      if (holder !== undefined && holder !== after.id) throw new ScimError(409, "a user with this userName already exists", "uniqueness");
    }
    after.lastModified = this.clock.now();
    after.version = before.version + 1;
    await this.persist(() => this.store.put("user", after));
    this.unindexUser(before);
    this.users.set(after.id, after);
    this.indexUser(after);
    const deactivated = before.active && !after.active;
    const renamed = before.userName !== after.userName;
    return {
      action: "scim.user.update",
      id: after.id,
      target: after.userName,
      affected: deactivated || renamed ? [after.id] : [],
      detail: { id: after.id, active: after.active, ...(deactivated ? { deactivated: true } : {}), ...(!before.active && after.active ? { reactivated: true } : {}), ...(renamed ? { renamedFrom: before.userName } : {}) },
    };
  }

  async replaceUser(id: string, body: Record<string, unknown>): Promise<{ user: ScimUserRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const before = this.users.get(id);
    if (before === undefined) throw new ScimError(404, "no such user", "noTarget");
    const userName = cleanString(body["userName"], "userName");
    if (userName === undefined || userName === "") throw new ScimError(400, "userName is required", "invalidValue");
    // A replace clears what it does not carry, except `active`: a PUT that leaves it out keeps
    // the person's standing rather than quietly reactivating somebody deactivated.
    const after: ScimUserRecord = { id, userName, active: body["active"] === undefined ? before.active : cleanBoolean(body["active"], "active"), created: before.created, lastModified: before.lastModified, version: before.version };
    this.applyUserFields(after, { externalId: body["externalId"], displayName: body["displayName"], name: body["name"], emails: body["emails"] });
    const change = await this.commitUser(before, after);
    return { user: after, change };
  }

  async patchUser(id: string, body: Record<string, unknown>): Promise<{ user: ScimUserRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const before = this.users.get(id);
    if (before === undefined) throw new ScimError(404, "no such user", "noTarget");
    const after: ScimUserRecord = structuredClone(before);
    for (const operation of patchOperations(body)) {
      const { op, path, value } = operation;
      if (path === undefined) {
        if (op === "remove") throw new ScimError(400, "a remove needs a path", "noTarget");
        if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ScimError(400, "an operation without a path needs an object value", "invalidValue");
        for (const [key, entry] of Object.entries(value as Record<string, unknown>)) this.patchUserPath(after, op, key, entry);
      } else this.patchUserPath(after, op, path, value);
    }
    const change = await this.commitUser(before, after);
    return { user: after, change };
  }

  private patchUserPath(user: ScimUserRecord, op: string, path: string, value: unknown): void {
    const key = path.toLowerCase().replace(/^urn:ietf:params:scim:schemas:core:2\.0:user:/, "");
    const remove = op === "remove";
    if (key === "active") {
      if (!remove) user.active = cleanBoolean(value, "active");
    } else if (key === "username") {
      if (remove) throw new ScimError(400, "userName cannot be removed", "mutability");
      const clean = cleanString(value, "userName");
      if (clean === undefined || clean === "") throw new ScimError(400, "userName must not be empty", "invalidValue");
      user.userName = clean;
    } else if (key === "displayname" || key === "externalid") {
      const field = key === "displayname" ? "displayName" : "externalId";
      this.applyUserFields(user, { [field]: remove ? undefined : value });
    } else if (key === "name") {
      this.applyUserFields(user, { name: remove ? undefined : value });
    } else if (key === "name.givenname" || key === "name.familyname" || key === "name.formatted") {
      const part = key === "name.givenname" ? "givenName" : key === "name.familyname" ? "familyName" : "formatted";
      const name = { ...(user.name ?? {}) };
      if (remove) Reflect.deleteProperty(name, part);
      else {
        const clean = cleanString(value, `name.${part}`);
        if (clean === undefined) Reflect.deleteProperty(name, part);
        else name[part] = clean;
      }
      if (Object.keys(name).length > 0) user.name = name;
      else Reflect.deleteProperty(user, "name");
    } else if (key === "emails" || key.startsWith("emails[") || key.startsWith("emails.")) {
      this.applyUserFields(user, { emails: remove ? undefined : typeof value === "string" ? [value] : value });
    }
    // Anything else (a title, a manager, an enterprise extension) is not kept, so it is not refused.
  }

  async deleteUser(id: string): Promise<DirectoryChange> {
    this.ensureLoaded();
    const user = this.users.get(id);
    if (user === undefined) throw new ScimError(404, "no such user", "noTarget");
    const touched = [...(this.memberOf.get(id) ?? [])].map((groupId) => this.groups.get(groupId)).filter((group): group is ScimGroupRecord => group !== undefined);
    await this.persist(async () => {
      await this.store.remove("user", id);
      for (const group of touched) await this.store.put("group", { ...group, members: group.members.filter((member) => member !== id) });
    });
    for (const group of touched) group.members = group.members.filter((member) => member !== id);
    this.unindexUser(user);
    this.users.delete(id);
    this.memberOf.delete(id);
    return { action: "scim.user.delete", id, target: user.userName, affected: [id], detail: { id } };
  }

  // --- groups -------------------------------------------------------------------------------

  private checkMembers(value: unknown): string[] {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) throw new ScimError(400, "members must be a list", "invalidValue");
    if (value.length > this.limits.maxMembers) throw new ScimError(400, `a group holds at most ${this.limits.maxMembers} members`, "tooMany");
    const out: string[] = [];
    for (const entry of value) {
      const id = typeof entry === "string" ? entry : (entry as { value?: unknown } | null)?.value;
      if (typeof id !== "string" || !this.users.has(id)) throw new ScimError(400, "a member is not a provisioned user; provision users before their groups", "invalidValue");
      if (!out.includes(id)) out.push(id);
    }
    return out;
  }

  async createGroup(body: Record<string, unknown>): Promise<{ group: ScimGroupRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const displayName = cleanString(body["displayName"], "displayName");
    if (displayName === undefined || displayName === "") throw new ScimError(400, "displayName is required", "invalidValue");
    if ([...this.groups.values()].some((group) => group.displayName.toLowerCase() === displayName.toLowerCase())) throw new ScimError(409, "a group with this displayName already exists", "uniqueness");
    if (this.groups.size >= this.limits.maxGroups) throw new ScimError(400, `the directory holds its limit of ${this.limits.maxGroups} groups`, "tooMany");
    const now = this.clock.now();
    const group: ScimGroupRecord = { id: randomUUID(), displayName, members: this.checkMembers(body["members"]), created: now, lastModified: now, version: 1 };
    const externalId = cleanString(body["externalId"], "externalId");
    if (externalId !== undefined && externalId !== "") group.externalId = externalId;
    await this.persist(() => this.store.put("group", group));
    this.groups.set(group.id, group);
    for (const member of group.members) this.addMembership(member, group.id);
    return { group, change: { action: "scim.group.create", id: group.id, target: displayName, affected: [...group.members], detail: { id: group.id, members: group.members.length } } };
  }

  private async commitGroup(before: ScimGroupRecord, after: ScimGroupRecord): Promise<DirectoryChange> {
    if (after.members.length > this.limits.maxMembers) throw new ScimError(400, `a group holds at most ${this.limits.maxMembers} members`, "tooMany");
    if (after.displayName.toLowerCase() !== before.displayName.toLowerCase() && [...this.groups.values()].some((group) => group.id !== after.id && group.displayName.toLowerCase() === after.displayName.toLowerCase())) {
      throw new ScimError(409, "a group with this displayName already exists", "uniqueness");
    }
    after.lastModified = this.clock.now();
    after.version = before.version + 1;
    await this.persist(() => this.store.put("group", after));
    for (const member of before.members) this.memberOf.get(member)?.delete(before.id);
    this.groups.set(after.id, after);
    for (const member of after.members) this.addMembership(member, after.id);
    const renamed = before.displayName !== after.displayName || before.externalId !== after.externalId;
    const added = after.members.filter((member) => !before.members.includes(member));
    const removed = before.members.filter((member) => !after.members.includes(member));
    // A renamed group may now map to another role or tenant, so all its members re-sign in.
    const affected = renamed ? [...new Set([...before.members, ...after.members])] : [...added, ...removed];
    return { action: "scim.group.update", id: after.id, target: after.displayName, affected, detail: { id: after.id, added: added.length, removed: removed.length, ...(renamed ? { renamed: true } : {}) } };
  }

  async replaceGroup(id: string, body: Record<string, unknown>): Promise<{ group: ScimGroupRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const before = this.groups.get(id);
    if (before === undefined) throw new ScimError(404, "no such group", "noTarget");
    const displayName = cleanString(body["displayName"], "displayName");
    if (displayName === undefined || displayName === "") throw new ScimError(400, "displayName is required", "invalidValue");
    const after: ScimGroupRecord = { id, displayName, members: this.checkMembers(body["members"]), created: before.created, lastModified: before.lastModified, version: before.version };
    const externalId = cleanString(body["externalId"], "externalId");
    if (externalId !== undefined && externalId !== "") after.externalId = externalId;
    const change = await this.commitGroup(before, after);
    return { group: after, change };
  }

  async patchGroup(id: string, body: Record<string, unknown>): Promise<{ group: ScimGroupRecord; change: DirectoryChange }> {
    this.ensureLoaded();
    const before = this.groups.get(id);
    if (before === undefined) throw new ScimError(404, "no such group", "noTarget");
    const after: ScimGroupRecord = structuredClone(before);
    for (const { op, path, value } of patchOperations(body)) {
      if (path === undefined) {
        if (op === "remove") throw new ScimError(400, "a remove needs a path", "noTarget");
        if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ScimError(400, "an operation without a path needs an object value", "invalidValue");
        for (const [key, entry] of Object.entries(value as Record<string, unknown>)) this.patchGroupPath(after, op, key, entry);
      } else this.patchGroupPath(after, op, path, value);
    }
    const change = await this.commitGroup(before, after);
    return { group: after, change };
  }

  private patchGroupPath(group: ScimGroupRecord, op: string, path: string, value: unknown): void {
    const key = path.toLowerCase().replace(/^urn:ietf:params:scim:schemas:core:2\.0:group:/, "");
    const member = /^members\[value eq "([^"]{1,256})"\]$/i.exec(path);
    if (member !== null) {
      if (op !== "remove") throw new ScimError(400, "a filtered members path is only for remove", "invalidPath");
      group.members = group.members.filter((id) => id !== member[1]);
    } else if (key === "members") {
      if (op === "remove") {
        if (value === undefined || value === null) group.members = [];
        else {
          const drop = new Set((Array.isArray(value) ? value : [value]).map((entry) => (typeof entry === "string" ? entry : (entry as { value?: unknown } | null)?.value)));
          group.members = group.members.filter((id) => !drop.has(id));
        }
      } else {
        const listed = this.checkMembers(Array.isArray(value) ? value : [value]);
        group.members = op === "replace" ? listed : [...new Set([...group.members, ...listed])];
      }
    } else if (key === "displayname") {
      if (op === "remove") throw new ScimError(400, "displayName cannot be removed", "mutability");
      const clean = cleanString(value, "displayName");
      if (clean === undefined || clean === "") throw new ScimError(400, "displayName must not be empty", "invalidValue");
      group.displayName = clean;
    } else if (key === "externalid") {
      const clean = op === "remove" ? undefined : cleanString(value, "externalId");
      if (clean === undefined || clean === "") Reflect.deleteProperty(group, "externalId");
      else group.externalId = clean;
    }
  }

  async deleteGroup(id: string): Promise<DirectoryChange> {
    this.ensureLoaded();
    const group = this.groups.get(id);
    if (group === undefined) throw new ScimError(404, "no such group", "noTarget");
    await this.persist(() => this.store.remove("group", id));
    for (const member of group.members) this.memberOf.get(member)?.delete(id);
    this.groups.delete(id);
    return { action: "scim.group.delete", id, target: group.displayName, affected: [...group.members], detail: { id, members: group.members.length } };
  }
}

/** A PATCH body's operations, normalised: lower-case op names (Entra writes "Replace"), bounded. */
function patchOperations(body: Record<string, unknown>): Array<{ op: "add" | "replace" | "remove"; path: string | undefined; value: unknown }> {
  const schemas = body["schemas"];
  if (!Array.isArray(schemas) || !schemas.includes(PATCH_SCHEMA)) throw new ScimError(400, `a PATCH body names the ${PATCH_SCHEMA} schema`, "invalidSyntax");
  const operations = body["Operations"] ?? body["operations"];
  if (!Array.isArray(operations) || operations.length === 0) throw new ScimError(400, "a PATCH body carries Operations", "invalidSyntax");
  if (operations.length > MAX_PATCH_OPERATIONS) throw new ScimError(400, `a PATCH carries at most ${MAX_PATCH_OPERATIONS} operations`, "tooMany");
  return operations.map((raw) => {
    const entry = (raw ?? {}) as Record<string, unknown>;
    const op = typeof entry["op"] === "string" ? entry["op"].toLowerCase() : "";
    if (op !== "add" && op !== "replace" && op !== "remove") throw new ScimError(400, "op must be add, replace or remove", "invalidSyntax");
    const path = entry["path"];
    if (path !== undefined && (typeof path !== "string" || path.length > 512)) throw new ScimError(400, "path must be a string", "invalidPath");
    return { op, path: path === "" ? undefined : (path as string | undefined), value: entry["value"] };
  });
}

// --- stores ---------------------------------------------------------------------------------

/**
 * Keeps nothing: the directory's working copy is all there is, and a restart forgets every
 * user until the identity provider pushes them again (most re-push on their next cycle).
 * @experimental
 */
export class MemoryScimStore implements ScimDirectoryStore {
  async load(): Promise<{ users: ScimUserRecord[]; groups: ScimGroupRecord[] }> {
    return { users: [], groups: [] };
  }
  async put(): Promise<void> {}
  async remove(): Promise<void> {}
}

/**
 * One JSON file, written whole through a temporary file and a rename after every change, so a
 * crash leaves the old file or the new one and never half of either. Mode 0600: it lists the
 * people who may sign in.
 * @experimental
 */
export class FileScimStore implements ScimDirectoryStore {
  private users = new Map<string, ScimUserRecord>();
  private groups = new Map<string, ScimGroupRecord>();

  constructor(readonly path: string) {}

  async load(): Promise<{ users: ScimUserRecord[]; groups: ScimGroupRecord[] }> {
    let text: string;
    try {
      text = await readFile(this.path, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { users: [], groups: [] };
      throw error;
    }
    // A file that does not parse is an error, not an empty directory: starting empty would
    // refuse everybody and then overwrite the file with whatever the next push carries.
    const parsed = JSON.parse(text) as { users?: unknown; groups?: unknown };
    const users = Array.isArray(parsed.users) ? (parsed.users as ScimUserRecord[]) : [];
    const groups = Array.isArray(parsed.groups) ? (parsed.groups as ScimGroupRecord[]) : [];
    this.users = new Map(users.filter((user) => typeof user?.id === "string").map((user) => [user.id, user]));
    this.groups = new Map(groups.filter((group) => typeof group?.id === "string").map((group) => [group.id, group]));
    return { users: [...this.users.values()], groups: [...this.groups.values()] };
  }

  async put(kind: "user" | "group", record: ScimUserRecord | ScimGroupRecord): Promise<void> {
    if (kind === "user") this.users.set(record.id, record as ScimUserRecord);
    else this.groups.set(record.id, record as ScimGroupRecord);
    await this.write();
  }

  async remove(kind: "user" | "group", id: string): Promise<void> {
    if (kind === "user") this.users.delete(id);
    else this.groups.delete(id);
    await this.write();
  }

  private async write(): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
    const temporary = `${this.path}.${process.pid}.tmp`;
    await writeFile(temporary, `${JSON.stringify({ version: 1, users: [...this.users.values()], groups: [...this.groups.values()] })}\n`, { encoding: "utf8", mode: 0o600 });
    await rename(temporary, this.path);
  }
}

/** @experimental */
export interface RedisScimStoreOptions {
  client: Redis;
  /** Default `"hackerpot:"`; the store uses `<prefix>scim:users`, `scim:groups` and `scim:version`. */
  keyPrefix?: string;
  /** Close the client with the store, for a connection opened for it alone. Default false. */
  ownsClient?: boolean;
}

/**
 * Users and groups in two Redis hashes, one field per record, and a version counter every
 * write increments in the same transaction, so several dashboards sharing the store notice
 * each other's changes within a second and end the sessions they hold for somebody
 * deactivated elsewhere.
 * @experimental
 */
export class RedisScimStore implements ScimDirectoryStore {
  private readonly client: Redis;
  private readonly prefix: string;
  private readonly ownsClient: boolean;

  constructor(options: RedisScimStoreOptions) {
    this.client = options.client;
    this.prefix = `${options.keyPrefix ?? "hackerpot:"}scim:`;
    this.ownsClient = options.ownsClient === true;
  }

  async close(): Promise<void> {
    if (this.ownsClient) await this.client.quit().catch(() => this.client.disconnect());
  }

  async load(): Promise<{ users: ScimUserRecord[]; groups: ScimGroupRecord[] }> {
    const [users, groups] = await Promise.all([this.client.hgetall(`${this.prefix}users`), this.client.hgetall(`${this.prefix}groups`)]);
    const parse = <T>(values: Record<string, string>): T[] => {
      const out: T[] = [];
      for (const value of Object.values(values)) {
        try {
          out.push(JSON.parse(value) as T);
        } catch {
          /* a foreign or corrupt field is skipped */
        }
      }
      return out;
    };
    return { users: parse<ScimUserRecord>(users), groups: parse<ScimGroupRecord>(groups) };
  }

  async put(kind: "user" | "group", record: ScimUserRecord | ScimGroupRecord): Promise<void> {
    await this.client
      .multi()
      .hset(`${this.prefix}${kind}s`, record.id, JSON.stringify(record))
      .incr(`${this.prefix}version`)
      .exec();
  }

  async remove(kind: "user" | "group", id: string): Promise<void> {
    await this.client
      .multi()
      .hdel(`${this.prefix}${kind}s`, id)
      .incr(`${this.prefix}version`)
      .exec();
  }

  async version(): Promise<string> {
    return (await this.client.get(`${this.prefix}version`)) ?? "0";
  }
}

// --- the HTTP side --------------------------------------------------------------------------

/** The SHA-256 of a token, for comparing a presented one by hash. */
export function scimTokenDigest(token: string): Buffer {
  return createHash("sha256").update(token).digest();
}

/** Whether `Authorization: Bearer <token>` carries the token whose digest is `expected`. */
export function scimTokenMatches(request: IncomingMessage, expected: Buffer): boolean {
  const header = request.headers.authorization ?? "";
  if (!/^Bearer /i.test(header) || header.length > 4096) return false;
  return timingSafeEqual(scimTokenDigest(header.slice(7).trim()), expected);
}

/**
 * Reads a request body up to `max` bytes; `undefined` when it is larger, which the caller
 * refuses. Unlike the engine's `readBody`, nothing is truncated: a SAML response or a SCIM
 * document cut short is not a smaller one, it is a different one.
 */
export function readBoundedBody(request: IncomingMessage, max: number): Promise<string | undefined> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;
    const finish = (value: string | undefined): void => {
      if (done) return;
      done = true;
      resolve(value);
    };
    request.on("data", (chunk: Buffer) => {
      if (done) return;
      total += chunk.length;
      if (total > max) {
        finish(undefined);
        request.resume();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => finish(Buffer.concat(chunks).toString("utf8")));
    request.on("error", () => finish(undefined));
    // A connection that closes before the body ended sent no body worth reading.
    request.on("close", () => finish(undefined));
  });
}

export interface ScimHandlerContext {
  directory: ScimDirectory;
  /** Where the SCIM root is, for `meta.location`: `<base>/scim/v2`. */
  root: string;
  securityHeaders: Record<string, string>;
  /** A change was made: record it and end the sessions it names. */
  changed(change: DirectoryChange): void;
}

function send(response: ServerResponse, status: number, headers: Record<string, string>, body: unknown): void {
  response.writeHead(status, { ...headers, "content-type": "application/scim+json; charset=utf-8" });
  response.end(body === undefined ? "" : JSON.stringify(body));
}

/** A SCIM error document. */
export function scimError(response: ServerResponse, headers: Record<string, string>, status: number, detail: string, scimType?: string): void {
  send(response, status, headers, { schemas: [ERROR_SCHEMA], status: String(status), ...(scimType !== undefined ? { scimType } : {}), detail });
}

function isoOf(ms: number): string {
  return new Date(ms).toISOString();
}

function userJson(user: ScimUserRecord, context: ScimHandlerContext): Record<string, unknown> {
  return {
    schemas: [USER_SCHEMA],
    id: user.id,
    userName: user.userName,
    ...(user.externalId !== undefined ? { externalId: user.externalId } : {}),
    ...(user.displayName !== undefined ? { displayName: user.displayName } : {}),
    ...(user.name !== undefined ? { name: user.name } : {}),
    ...(user.emails !== undefined ? { emails: user.emails.map((value, index) => ({ value, primary: index === 0 })) } : {}),
    active: user.active,
    groups: context.directory.groupsOfUser(user.id).map((group) => ({ value: group.id, display: group.displayName, $ref: `${context.root}/Groups/${group.id}` })),
    meta: { resourceType: "User", created: isoOf(user.created), lastModified: isoOf(user.lastModified), location: `${context.root}/Users/${user.id}`, version: `W/"${user.version}"` },
  };
}

function groupJson(group: ScimGroupRecord, context: ScimHandlerContext, withMembers = true): Record<string, unknown> {
  return {
    schemas: [GROUP_SCHEMA],
    id: group.id,
    displayName: group.displayName,
    ...(group.externalId !== undefined ? { externalId: group.externalId } : {}),
    ...(withMembers
      ? {
          members: group.members.map((id) => {
            const user = context.directory.getUser(id);
            return { value: id, ...(user !== undefined ? { display: user.displayName ?? user.userName } : {}), $ref: `${context.root}/Users/${id}` };
          }),
        }
      : {}),
    meta: { resourceType: "Group", created: isoOf(group.created), lastModified: isoOf(group.lastModified), location: `${context.root}/Groups/${group.id}`, version: `W/"${group.version}"` },
  };
}

/** `attr eq "value"`, optionally `and members[value eq "id"]` (Entra's membership probe). */
function parseFilter(filter: string, allowed: readonly string[]): { attribute: string; value: string; member: string | undefined } {
  if (filter.length > 1024) throw new ScimError(400, "the filter is too long", "invalidFilter");
  const match = /^\s*([A-Za-z][A-Za-z0-9.]*)\s+eq\s+"((?:[^"\\]|\\.){0,512})"(?:\s+and\s+members\[value\s+eq\s+"([^"]{1,256})"\])?\s*$/i.exec(filter);
  if (match === null) throw new ScimError(400, `only \`<attribute> eq "<value>"\` filters are supported, on ${allowed.join(", ")}`, "invalidFilter");
  const attribute = match[1]!.toLowerCase();
  if (!allowed.map((name) => name.toLowerCase()).includes(attribute)) throw new ScimError(400, `filtering is supported on ${allowed.join(", ")}`, "invalidFilter");
  return { attribute, value: match[2]!.replace(/\\(.)/g, "$1"), member: match[3] };
}

function page<T>(items: T[], url: URL): { slice: T[]; startIndex: number; total: number } {
  const startIndex = Math.max(1, Number.parseInt(url.searchParams.get("startIndex") ?? "1", 10) || 1);
  const rawCount = url.searchParams.get("count");
  const count = rawCount === null ? 100 : Math.max(0, Math.min(MAX_SCIM_PAGE, Number.parseInt(rawCount, 10) || 0));
  return { slice: items.slice(startIndex - 1, startIndex - 1 + count), startIndex, total: items.length };
}

const SERVICE_PROVIDER_CONFIG = {
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
  patch: { supported: true },
  bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
  filter: { supported: true, maxResults: MAX_SCIM_PAGE },
  changePassword: { supported: false },
  sort: { supported: false },
  etag: { supported: false },
  authenticationSchemes: [{ type: "oauthbearertoken", name: "OAuth Bearer Token", description: "The bearer token configured for this dashboard's SCIM endpoint.", primary: true }],
};

/**
 * Answers one authenticated SCIM request. `path` is what follows `/scim/v2`.
 */
export async function handleScim(request: IncomingMessage, response: ServerResponse, url: URL, path: string, context: ScimHandlerContext): Promise<void> {
  const headers = context.securityHeaders;
  const method = request.method ?? "GET";
  try {
    if (path === "/ServiceProviderConfig" && method === "GET") return send(response, 200, headers, SERVICE_PROVIDER_CONFIG);
    if (path === "/ResourceTypes" && method === "GET") {
      const types = [
        { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: USER_SCHEMA },
        { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "Group", name: "Group", endpoint: "/Groups", schema: GROUP_SCHEMA },
      ];
      return send(response, 200, headers, { schemas: [LIST_SCHEMA], totalResults: types.length, startIndex: 1, itemsPerPage: types.length, Resources: types });
    }
    if (path === "/Schemas" && method === "GET") {
      const schemas = [
        { id: USER_SCHEMA, name: "User", attributes: [] },
        { id: GROUP_SCHEMA, name: "Group", attributes: [] },
      ];
      return send(response, 200, headers, { schemas: [LIST_SCHEMA], totalResults: schemas.length, startIndex: 1, itemsPerPage: schemas.length, Resources: schemas });
    }
    const match = /^\/(Users|Groups)(?:\/([A-Za-z0-9-]{1,64}))?$/.exec(path);
    if (match === null) return scimError(response, headers, 404, "no such SCIM endpoint; this one serves /Users, /Groups, /ServiceProviderConfig, /ResourceTypes and /Schemas", "noTarget");
    if (!(await context.directory.ready())) return scimError(response, headers, 503, "the directory could not be read from its store; try again shortly");
    const users = match[1] === "Users";
    const id = match[2];
    const directory = context.directory;

    const readJson = async (): Promise<Record<string, unknown>> => {
      const text = await readBoundedBody(request, MAX_SCIM_BODY_BYTES);
      if (text === undefined) throw new ScimError(413, `the request body is larger than ${MAX_SCIM_BODY_BYTES} bytes`, "tooLarge");
      let value: unknown;
      try {
        value = JSON.parse(text);
      } catch {
        throw new ScimError(400, "the body is not JSON", "invalidSyntax");
      }
      if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ScimError(400, "the body is not a JSON object", "invalidSyntax");
      return value as Record<string, unknown>;
    };

    if (id === undefined) {
      if (method === "GET") {
        const filter = url.searchParams.get("filter");
        const excluded = (url.searchParams.get("excludedAttributes") ?? "").toLowerCase().split(",").map((entry) => entry.trim());
        if (users) {
          let list = directory.listUsers();
          if (filter !== null) {
            const { attribute, value } = parseFilter(filter, ["userName", "externalId", "id", "emails.value"]);
            const lower = value.toLowerCase();
            list = list.filter((user) =>
              attribute === "username" ? user.userName.toLowerCase() === lower : attribute === "externalid" ? user.externalId === value : attribute === "id" ? user.id === value : (user.emails ?? []).some((email) => email.toLowerCase() === lower),
            );
          }
          const { slice, startIndex, total } = page(list, url);
          return send(response, 200, headers, { schemas: [LIST_SCHEMA], totalResults: total, startIndex, itemsPerPage: slice.length, Resources: slice.map((user) => userJson(user, context)) });
        }
        let list = directory.listGroups();
        if (filter !== null) {
          const { attribute, value, member } = parseFilter(filter, ["displayName", "externalId", "id"]);
          list = list.filter(
            (group) =>
              (attribute === "displayname" ? group.displayName.toLowerCase() === value.toLowerCase() : attribute === "externalid" ? group.externalId === value : group.id === value) &&
              (member === undefined || group.members.includes(member)),
          );
        }
        const { slice, startIndex, total } = page(list, url);
        return send(response, 200, headers, { schemas: [LIST_SCHEMA], totalResults: total, startIndex, itemsPerPage: slice.length, Resources: slice.map((group) => groupJson(group, context, !excluded.includes("members"))) });
      }
      if (method === "POST") {
        const body = await readJson();
        if (users) {
          const { user, change } = await directory.createUser(body);
          context.changed(change);
          response.setHeader("location", `${context.root}/Users/${user.id}`);
          return send(response, 201, headers, userJson(user, context));
        }
        const { group, change } = await directory.createGroup(body);
        context.changed(change);
        response.setHeader("location", `${context.root}/Groups/${group.id}`);
        return send(response, 201, headers, groupJson(group, context));
      }
      return scimError(response, headers, 405, "use GET or POST here");
    }

    if (method === "GET") {
      if (users) {
        const user = directory.getUser(id);
        return user === undefined ? scimError(response, headers, 404, "no such user", "noTarget") : send(response, 200, headers, userJson(user, context));
      }
      const group = directory.getGroup(id);
      const excluded = (url.searchParams.get("excludedAttributes") ?? "").toLowerCase().includes("members");
      return group === undefined ? scimError(response, headers, 404, "no such group", "noTarget") : send(response, 200, headers, groupJson(group, context, !excluded));
    }
    if (method === "PUT" || method === "PATCH") {
      const body = await readJson();
      if (users) {
        const { user, change } = method === "PUT" ? await directory.replaceUser(id, body) : await directory.patchUser(id, body);
        context.changed(change);
        return send(response, 200, headers, userJson(user, context));
      }
      const { group, change } = method === "PUT" ? await directory.replaceGroup(id, body) : await directory.patchGroup(id, body);
      context.changed(change);
      return send(response, 200, headers, groupJson(group, context));
    }
    if (method === "DELETE") {
      context.changed(users ? await directory.deleteUser(id) : await directory.deleteGroup(id));
      response.writeHead(204, headers);
      response.end();
      return;
    }
    return scimError(response, headers, 405, "use GET, PUT, PATCH or DELETE here");
  } catch (error) {
    if (error instanceof ScimError) return scimError(response, headers, error.status, error.message, error.scimType);
    throw error;
  }
}
