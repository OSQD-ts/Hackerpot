import net from "node:net";
import { providerRequest, type ProviderResponse } from "../secrets/http.js";
import { normalizeAddress } from "../internal/ip.js";
import { ipv6Slash64, valueKey } from "./values.js";
import type { BlockConnector, BlockPushEntry } from "./types.js";

/**
 * Cloudflare, through its v4 API with an API token.
 *
 * Two places an address can go, and the operator picks one:
 *
 * - **`list`**: an account-level IP list (Rules Lists), which a WAF custom rule refers to with
 *   `ip.src in $list_name`. Items are added in batches with one `POST`, and removed in batches
 *   with one `DELETE` naming item ids, which a paged `GET` of the list finds first. Cloudflare
 *   lists hold IPv4 addresses and IPv6 prefixes from /12 to /64, not single IPv6 addresses, so
 *   an IPv6 address is pushed as its /64: the unit one subscriber is usually given.
 * - **`access_rules`**: IP Access Rules on a zone (or an account), `mode = "block"`. One rule
 *   per address, so one call per address; the rule id is kept to remove it.
 *
 * The token needs `Account Filter Lists: Edit` for `list` and `Zone Firewall Services: Edit`
 * (or the account equivalent) for `access_rules`, and nothing else.
 */

/** @experimental */
export interface CloudflareConnectorOptions {
  mode: "list" | "access_rules";
  /** API token, sent as a bearer token. */
  apiToken: string;
  /** The account the list (or account-level rules) belongs to. */
  accountId: string;
  /** The IP list's id, for `list`. */
  listId: string;
  /** The zone, for `access_rules`. Empty with `access_rules` puts the rules on the account. */
  zoneId: string;
  /** API base. Default `https://api.cloudflare.com/client/v4`. */
  endpoint?: string;
  timeoutMs?: number;
}

/** Cloudflare's own ceiling on items per bulk request, and on items per list on the larger plans. */
const LIST_BATCH = 1000;
const LIST_MAX_ITEMS = 10_000;
/** Most pages read looking for item ids: 50 x 500 covers the largest list. */
const MAX_PAGES = 50;
const COMMENT_CHARS = 120;

interface Envelope {
  success?: boolean;
  errors?: Array<{ code?: number; message?: string }>;
  result?: unknown;
  result_info?: { cursors?: { after?: string } };
}

function comment(entry: BlockPushEntry): string {
  const why = entry.proof ? "proof" : `score ${entry.score}`;
  return `hackerpot: ${why} ${entry.detectors.slice(0, 3).join(",")} until ${new Date(entry.expiresAt).toISOString()}`.slice(0, COMMENT_CHARS);
}

/**
 * A Cloudflare connector.
 * @experimental
 */
export function cloudflareConnector(options: CloudflareConnectorOptions): BlockConnector {
  const base = (options.endpoint ?? "https://api.cloudflare.com/client/v4").replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 10_000;
  const headers = { authorization: `Bearer ${options.apiToken}`, "content-type": "application/json", accept: "application/json", "user-agent": "hackerpot-blockpush" };

  const call = async (method: string, url: string, body?: unknown): Promise<Envelope> => {
    const response: ProviderResponse = await providerRequest(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), timeoutMs });
    let parsed: Envelope;
    try {
      parsed = JSON.parse(response.text) as Envelope;
    } catch {
      throw new Error(`Cloudflare answered ${response.status} without JSON`);
    }
    if (response.status < 200 || response.status >= 300 || parsed.success === false) {
      // Codes and messages only: Cloudflare's error bodies do not echo the token.
      const first = parsed.errors?.[0];
      throw new Error(`Cloudflare answered ${response.status}${first ? ` (${first.code ?? "?"}: ${String(first.message ?? "").slice(0, 120)})` : ""}`);
    }
    return parsed;
  };

  if (options.mode === "list") {
    const itemsUrl = `${base}/accounts/${encodeURIComponent(options.accountId)}/rules/lists/${encodeURIComponent(options.listId)}/items`;
    return {
      id: "cloudflare",
      maxBatch: LIST_BATCH,
      vendorMaxEntries: LIST_MAX_ITEMS,
      valueFor(address) {
        const ip = normalizeAddress(address);
        if (net.isIPv4(ip)) return ip;
        if (net.isIPv6(ip)) return ipv6Slash64(ip);
        return undefined;
      },
      async add(entries) {
        await call("POST", itemsUrl, entries.map((entry) => ({ ip: entry.value, comment: comment(entry) })));
        return undefined;
      },
      async remove(entries) {
        const wanted = new Set(entries.map((entry) => valueKey(entry.value)));
        const ids: string[] = [];
        let cursor: string | undefined;
        for (let page = 0; page < MAX_PAGES && wanted.size > 0; page += 1) {
          const url = `${itemsUrl}?per_page=500${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`;
          const answer = await call("GET", url);
          const items = Array.isArray(answer.result) ? (answer.result as Array<{ id?: unknown; ip?: unknown }>) : [];
          for (const item of items) {
            if (typeof item.id === "string" && typeof item.ip === "string" && wanted.delete(valueKey(item.ip))) ids.push(item.id);
          }
          cursor = answer.result_info?.cursors?.after;
          if (!cursor) break;
        }
        // Values not found are already gone, which is what a removal wants.
        if (ids.length > 0) await call("DELETE", itemsUrl, { items: ids.map((id) => ({ id })) });
      },
    };
  }

  const rulesUrl = options.zoneId !== "" ? `${base}/zones/${encodeURIComponent(options.zoneId)}/firewall/access_rules/rules` : `${base}/accounts/${encodeURIComponent(options.accountId)}/firewall/access_rules/rules`;
  return {
    id: "cloudflare",
    // One rule per address, and one call per rule.
    maxBatch: 1,
    valueFor(address) {
      const ip = normalizeAddress(address);
      return net.isIP(ip) === 0 ? undefined : ip;
    },
    async add(entries) {
      const refs: Record<string, string> = {};
      for (const entry of entries) {
        const answer = await call("POST", rulesUrl, { mode: "block", configuration: { target: net.isIPv6(entry.value) ? "ip6" : "ip", value: entry.value }, notes: comment(entry) });
        const id = (answer.result as { id?: unknown } | undefined)?.id;
        if (typeof id === "string") refs[entry.value] = id;
      }
      return refs;
    },
    async remove(entries) {
      for (const entry of entries) {
        let id = entry.ref;
        if (id === undefined) {
          const answer = await call("GET", `${rulesUrl}?configuration.value=${encodeURIComponent(entry.value)}&per_page=5`);
          const found = Array.isArray(answer.result) ? (answer.result as Array<{ id?: unknown }>)[0]?.id : undefined;
          if (typeof found !== "string") continue;
          id = found;
        }
        try {
          await call("DELETE", `${rulesUrl}/${encodeURIComponent(id)}`);
        } catch (err) {
          // Somebody removed it in the dashboard already: the removal is done.
          if (!/answered 404/.test((err as Error).message)) throw err;
        }
      }
    },
  };
}
