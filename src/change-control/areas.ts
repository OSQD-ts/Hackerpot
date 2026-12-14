/**
 * The protected areas of a configuration file: the parts `[change_control]` will not let one
 * person change alone.
 *
 * Each area is named twice. `raw` is where it sits in the TOML file as parsed, before the schema
 * reads it: the hold works there, splicing the approved tables back into what the file says, so
 * the schema validates and builds the result exactly as it would a file. `parsed` is where it
 * sits in the resolved configuration as `hackerpot config` prints it (camelCase, durations in
 * their unit), which is what `config diff --live` compares.
 */

/**
 * The areas an operator can list in `[change_control] areas`.
 * @experimental
 */
export const CHANGE_AREAS = ["auth", "blockpush", "privacy", "rules", "cluster", "stores", "oplog"] as const;

/** @experimental */
export type ChangeArea = (typeof CHANGE_AREAS)[number] | "change_control";

/** @experimental */
export interface ChangeAreaDefinition {
  /** Paths into the parsed TOML, one array of keys each. */
  raw: readonly (readonly string[])[];
  /** Dotted prefixes into the resolved configuration. */
  parsed: readonly string[];
  /** One line for the docs and the refusal. */
  what: string;
}

/**
 * Every area. `change_control` is not listed by an operator: it is always protected, or the
 * first change anybody would make alone is switching the control off.
 * @experimental
 */
export const CHANGE_AREA_DEFINITIONS: Readonly<Record<ChangeArea, ChangeAreaDefinition>> = {
  auth: {
    raw: [
      ["management", "api_keys"],
      ["management", "keys"],
      ["management", "jwt"],
      ["management", "client_auth"],
      ["management", "client_cert_auth_only"],
      ["management", "tls_ca"],
      ["dashboard", "auth"],
      ["dashboard", "username"],
      ["dashboard", "password"],
      ["dashboard", "token"],
      ["dashboard", "role"],
      ["dashboard", "roles"],
      ["dashboard", "oidc"],
      ["dashboard", "saml"],
      ["dashboard", "scim"],
      ["dashboard", "forward_auth"],
    ],
    parsed: [
      "management.apiKeys",
      "management.keys",
      "management.jwt",
      "management.clientAuth",
      "management.clientCertAuthOnly",
      "management.tlsCa",
      "dashboard.auth",
      "dashboard.role",
      "dashboard.roles",
      "dashboard.oidc",
      "dashboard.saml",
      "dashboard.scim",
      "dashboard.forwardAuth",
    ],
    what: "management keys, bearer tokens (JWT) and client certificates; dashboard sign-in and roles",
  },
  blockpush: { raw: [["blockpush"]], parsed: ["blockpush"], what: "pushing addresses to the operator's own defences" },
  privacy: {
    raw: [["privacy"], ["tenants"], ["store", "memory", "retention"], ["store", "file", "retention"], ["store", "redis", "retention"], ["store", "elastic", "retention"], ["triage", "retention"]],
    parsed: ["privacy", "tenants", "store.memory.retentionSeconds", "store.file.retentionSeconds", "store.redis.retentionSeconds", "store.elastic.retentionSeconds", "triage.retentionSeconds"],
    what: "pseudonymisation, per-tenant settings and every retention period",
  },
  rules: { raw: [["rules"]], parsed: ["rules"], what: "signed rule packs and the keys they are verified with" },
  cluster: { raw: [["cluster"]], parsed: ["cluster"], what: "the replica lease and shared paging" },
  stores: { raw: [["store"]], parsed: ["store"], what: "where incidents are kept, and how they are encrypted" },
  oplog: { raw: [["oplog"]], parsed: ["oplog"], what: "the operator log, which records every change" },
  change_control: { raw: [["change_control"], ["access"]], parsed: ["changeControl", "access"], what: "change control and time-limited access themselves" },
};

/** The areas in force for a list from the config: the listed ones and `change_control`. @experimental */
export function protectedAreas(listed: readonly string[]): ChangeArea[] {
  return [...CHANGE_AREAS.filter((area) => listed.includes(area)), "change_control"];
}

/** The protected area a resolved-config path belongs to, if any. @experimental */
export function areaOfParsedPath(path: string, areas: readonly ChangeArea[]): ChangeArea | undefined {
  for (const area of areas) {
    if (CHANGE_AREA_DEFINITIONS[area].parsed.some((prefix) => path === prefix || path.startsWith(`${prefix}.`) || path.startsWith(`${prefix}[`))) return area;
  }
  return undefined;
}
