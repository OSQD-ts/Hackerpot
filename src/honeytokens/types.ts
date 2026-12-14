/**
 * The shapes of the honeytoken registry: what one planted token is, and the part of it that may
 * be shown.
 */

/**
 * The kinds of token `generateHoneytoken` can make.
 * @experimental
 */
export const HONEYTOKEN_KINDS = ["aws", "database", "bearer", "url", "hostname", "document"] as const;
/** @experimental */
export type HoneytokenKind = (typeof HONEYTOKEN_KINDS)[number];

/**
 * `active`: watched, never used. `triggered`: used at least once, still watched. `retired`: no
 * longer watched; a use would no longer be reported.
 * @experimental
 */
export type HoneytokenStatus = "active" | "triggered" | "retired";

/**
 * How a request is matched against the token.
 *
 * - `path`: the token is a secret path segment under the URL prefix (URL and document tokens).
 * - `substring`: the token's material appears anywhere in the request.
 * - `sha256`: only the SHA-256 of the material is held, and candidates of the generated shape
 *   are hashed and compared. Used for bearer tokens, whose material never needs to be stored.
 * @experimental
 */
export type HoneytokenMatch = "path" | "substring" | "sha256";

/**
 * One planted token, as the registry holds it. The registry file is a secret: see `value`.
 * @experimental
 */
export interface HoneytokenRecord {
  /** Public id: safe to log, list and show. Not the material. */
  id: string;
  kind: HoneytokenKind;
  match: HoneytokenMatch;
  /** The material matched against requests, for `path` and `substring` tokens. Secret. */
  value?: string;
  /** The SHA-256 of the material, hex, for `sha256` tokens. */
  sha256?: string;
  /** A short hash of the material, shown wherever the token is mentioned. */
  fingerprint: string;
  /** Where it was planted, in the operator's words: "wiki: deploy runbook", "repo infra/.env". */
  location: string;
  /** Who planted it, or who owns the place it was planted. */
  owner?: string;
  /** The system it sits in: "github", "confluence", "jenkins". */
  system?: string;
  /**
   * The customer it was planted for. Readers bound to tenants see, and may retire, only tokens
   * of theirs; a token with no tenant only unbound readers see. Matching is unaffected: a token
   * is watched on every sensor, because an attacker replays bait wherever they like.
   * @experimental
   */
  tenant?: string;
  tags?: string[];
  /** ISO-8601. */
  createdAt: string;
  /** ISO-8601. Past it the token is no longer watched. */
  expiresAt?: string;
  status: HoneytokenStatus;
  /** ISO-8601, when retired. */
  retiredAt?: string;
  /** ISO-8601, first and most recent use. */
  firstUsedAt?: string;
  lastUsedAt?: string;
  /** Uses seen. Counted by every replica sharing a Redis registry. */
  uses: number;
  /** ISO-8601, the last change to this record. Merging two copies keeps the later one. */
  updatedAt: string;
}

/**
 * A record without its material: what lists, the API and the dashboard show.
 * @experimental
 */
export type HoneytokenView = Omit<HoneytokenRecord, "value" | "sha256">;

/**
 * What an incident caused by a registered token carries. Never the material.
 * @experimental
 */
export interface HoneytokenHitInfo {
  id: string;
  kind: HoneytokenKind;
  location: string;
  owner?: string;
  fingerprint: string;
}

/**
 * The view of a record: every field but the material.
 * @experimental
 */
export function honeytokenView(record: HoneytokenRecord): HoneytokenView {
  const { value: _value, sha256: _sha256, ...view } = record;
  return view;
}

/**
 * True when a token is visible to a reader bound to `tenants` (undefined: unbound, every token).
 * A token with no tenant is never in a bound reader's scope.
 * @experimental
 */
export function honeytokenInScope(token: { tenant?: string | undefined }, tenants: ReadonlySet<string> | undefined): boolean {
  return tenants === undefined || (token.tenant !== undefined && tenants.has(token.tenant));
}

/**
 * True when the token is watched at `now`: not retired and not past its expiry.
 * @experimental
 */
export function isWatched(record: HoneytokenRecord, now: number): boolean {
  if (record.status === "retired") return false;
  if (record.expiresAt !== undefined) {
    const at = Date.parse(record.expiresAt);
    if (Number.isFinite(at) && now >= at) return false;
  }
  return true;
}
