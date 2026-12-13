import type { DashboardControls, DashboardRole, DashboardRoleMap } from "./types.js";

/**
 * Roles: which of the granted controls one signed-in person may use.
 *
 * The deployment's `controls` stay the ceiling. A role can only narrow them, never widen
 * them: an `admin` on a dashboard whose `editPolicy` is off still cannot edit the policy,
 * because the endpoint does not exist there. That keeps the old promise intact — silence in
 * `controls` means no — and makes a role a statement about people rather than a second
 * place where powers are switched on.
 *
 * Three roles and not a permission list, because the powers fall into three groups that
 * differ in kind: reading what is already held, probing the engine without changing it, and
 * changing what it does to the next request.
 */

/** The roles, weakest first. The order is the ranking a mapping uses when several match. */
export const DASHBOARD_ROLES: readonly DashboardRole[] = ["viewer", "analyst", "admin"];

/**
 * What each role may do. `viewer` reads; `analyst` probes (a dry-run request, a policy
 * preview) and keeps saved filters; `admin` may also replace the running policy.
 */
const GRANTS: Record<DashboardRole, Required<DashboardControls>> = {
  viewer: { testRequest: false, previewPolicy: false, editPolicy: false },
  analyst: { testRequest: true, previewPolicy: true, editPolicy: false },
  admin: { testRequest: true, previewPolicy: true, editPolicy: true },
};

export function isRole(value: unknown): value is DashboardRole {
  return value === "viewer" || value === "analyst" || value === "admin";
}

/** The controls a role may use on a deployment that granted `controls`: the intersection. */
export function controlsFor(role: DashboardRole, controls: Required<DashboardControls>): Required<DashboardControls> {
  const grant = GRANTS[role];
  return {
    testRequest: controls.testRequest && grant.testRequest,
    previewPolicy: controls.previewPolicy && grant.previewPolicy,
    editPolicy: controls.editPolicy && grant.editPolicy,
  };
}

/** Whether a role may write shared state that changes nothing in the engine (saved filters). */
export function mayWriteShared(role: DashboardRole): boolean {
  return role !== "viewer";
}

/** Most values one claim or header may contribute. A token with ten thousand groups is somebody's mistake or somebody's attack. */
export const MAX_GROUPS = 256;
/** Longest single group name considered; a longer one matches nothing. */
const MAX_GROUP_CHARS = 256;
/** Deepest dotted claim path followed. */
const MAX_CLAIM_DEPTH = 8;

/**
 * A claim by dotted path, so `realm_access.roles` (Keycloak) and `groups` read the same way.
 *
 * A key that itself contains a dot (some providers publish namespaced claims such as
 * `https://example.com/roles`) is found by trying the whole path as one key first.
 */
export function claimAt(claims: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(claims, path)) return claims[path];
  const parts = path.split(".");
  if (parts.length > MAX_CLAIM_DEPTH) return undefined;
  let current: unknown = claims;
  for (const part of parts) {
    if (typeof current !== "object" || current === null || Array.isArray(current)) return undefined;
    if (!Object.hasOwn(current, part)) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/** A claim value as a bounded list of strings: a string is one value, an array its strings. */
export function claimValues(value: unknown): string[] {
  const out: string[] = [];
  const add = (entry: unknown): void => {
    if (out.length >= MAX_GROUPS) return;
    if (typeof entry === "string" && entry !== "" && entry.length <= MAX_GROUP_CHARS) out.push(entry);
    else if (typeof entry === "number" || typeof entry === "boolean") out.push(String(entry));
  };
  if (Array.isArray(value)) for (const entry of value.slice(0, MAX_GROUPS)) add(entry);
  else add(value);
  return out;
}

/**
 * The strongest role whose group list names any of `groups`, else `fallback`.
 *
 * Strongest, not first: a person in both the viewers' and the admins' group is an admin,
 * which is what an administrator adding somebody to a second group expects. `undefined`
 * means refuse.
 */
export function mapRole(groups: readonly string[], roles: DashboardRoleMap | undefined, fallback: DashboardRole | "none" | undefined): DashboardRole | undefined {
  if (roles !== undefined && groups.length > 0) {
    const held = new Set(groups);
    for (let index = DASHBOARD_ROLES.length - 1; index >= 0; index -= 1) {
      const role = DASHBOARD_ROLES[index]!;
      if ((roles[role] ?? []).some((group) => held.has(group))) return role;
    }
  }
  return fallback === undefined || fallback === "none" ? undefined : fallback;
}
