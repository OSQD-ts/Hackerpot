import net from "node:net";
import { providerRequest } from "../secrets/http.js";
import { signRequest, type AwsCredentials } from "../secrets/sigv4.js";
import { normalizeAddress } from "../internal/ip.js";
import type { BlockConnector, BlockPushEntry } from "./types.js";
import { valueKey } from "./values.js";

/**
 * AWS WAF v2: an IP set a web ACL rule refers to, kept in step with `GetIPSet` and `UpdateIPSet`.
 *
 * `UpdateIPSet` replaces the whole address list, and carries the `LockToken` the preceding
 * `GetIPSet` returned: if anybody changed the set in between (a person in the console, another
 * tool, another replica), AWS refuses with `WAFOptimisticLockException` and this reads the set
 * again and retries, a few times. So addresses others put in the set are kept, and only the
 * values this process pushed are ever removed.
 *
 * An IP set holds one address family. IPv4 goes to one set; IPv6 to a second, when one is
 * configured, and is otherwise not pushed. Requests are signed with SigV4 (`src/secrets/sigv4.ts`)
 * using the credentials `[secrets.aws]` already resolves: the environment, web identity, or the
 * instance role. The role needs `wafv2:GetIPSet` and `wafv2:UpdateIPSet` on the sets, nothing more.
 */

/** @experimental */
export interface AwsIpSetRef {
  name: string;
  id: string;
}

/** @experimental */
export interface AwsWafConnectorOptions {
  region: string;
  /** `REGIONAL` for an ALB, API Gateway or AppSync ACL; `CLOUDFRONT` (always us-east-1) for CloudFront. */
  scope: "REGIONAL" | "CLOUDFRONT";
  ipv4: AwsIpSetRef;
  ipv6?: AwsIpSetRef | undefined;
  /** Credentials, asked for before each call; the provider caches them. */
  credentials: () => Promise<AwsCredentials>;
  /** Told when AWS refused the credentials, so cached temporary ones are fetched again. */
  onCredentialsRefused?: () => void;
  /** Override for the endpoint (a VPC endpoint, a test). Default `https://wafv2.<region>.amazonaws.com`. */
  endpoint?: string;
  timeoutMs?: number;
  now?: () => number;
}

/** AWS's ceiling on addresses in one IP set. */
const IP_SET_MAX = 10_000;
/** Lock conflicts retried before a batch is reported failed. */
const LOCK_RETRIES = 3;

interface IpSetState {
  addresses: string[];
  lockToken: string;
  description?: string | undefined;
}

/**
 * An AWS WAF v2 connector.
 * @experimental
 */
export function awsWafConnector(options: AwsWafConnectorOptions): BlockConnector {
  const region = options.scope === "CLOUDFRONT" ? "us-east-1" : options.region;
  const url = `${(options.endpoint || `https://wafv2.${region}.amazonaws.com`).replace(/\/+$/, "")}/`;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const now = options.now ?? Date.now;

  const call = async (action: "GetIPSet" | "UpdateIPSet", payload: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const credentials = await options.credentials();
    const body = JSON.stringify(payload);
    const headers = signRequest(
      { method: "POST", url, headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `AWSWAF_20190729.${action}` }, body },
      credentials,
      region,
      "wafv2",
      new Date(now()),
    );
    const response = await providerRequest(url, { method: "POST", headers, body, timeoutMs });
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(response.text || "{}") as Record<string, unknown>;
    } catch {
      throw new Error(`AWS WAF ${action} answered ${response.status} without JSON`);
    }
    if (response.status !== 200) {
      const type = String(json["__type"] ?? "").split("#").pop() ?? "";
      if (response.status === 403 || type === "UnrecognizedClientException" || type === "ExpiredTokenException") options.onCredentialsRefused?.();
      const error = new Error(`AWS WAF ${action} answered ${response.status}${type ? ` (${type})` : ""}`);
      (error as Error & { awsType?: string }).awsType = type;
      throw error;
    }
    return json;
  };

  const read = async (set: AwsIpSetRef): Promise<IpSetState> => {
    const answer = await call("GetIPSet", { Name: set.name, Scope: options.scope, Id: set.id });
    const ipSet = answer["IPSet"] as { Addresses?: unknown; Description?: unknown } | undefined;
    const lockToken = answer["LockToken"];
    if (typeof lockToken !== "string") throw new Error("AWS WAF GetIPSet returned no LockToken");
    const addresses = Array.isArray(ipSet?.Addresses) ? ipSet.Addresses.filter((a): a is string => typeof a === "string") : [];
    return { addresses, lockToken, description: typeof ipSet?.Description === "string" ? ipSet.Description : undefined };
  };

  /** Reads the set, applies the change, writes it back; on a lock conflict, again. */
  const update = async (set: AwsIpSetRef, add: readonly string[], remove: readonly string[]): Promise<void> => {
    for (let attempt = 0; ; attempt += 1) {
      const current = await read(set);
      // Compared by value, not spelling: AWS may hand an IPv6 address back expanded.
      const drop = new Set(remove.map(valueKey));
      const next = current.addresses.filter((address) => !drop.has(valueKey(address)));
      const present = new Set(next.map(valueKey));
      for (const value of add) if (!present.has(valueKey(value))) next.push(value);
      if (next.length > IP_SET_MAX) throw new Error(`AWS WAF IP set ${set.name} would hold ${next.length} addresses, above AWS's ${IP_SET_MAX}`);
      try {
        await call("UpdateIPSet", { Name: set.name, Scope: options.scope, Id: set.id, Addresses: next, LockToken: current.lockToken, ...(current.description !== undefined ? { Description: current.description } : {}) });
        return;
      } catch (err) {
        if ((err as Error & { awsType?: string }).awsType === "WAFOptimisticLockException" && attempt < LOCK_RETRIES) continue;
        throw err;
      }
    }
  };

  const byFamily = (entries: readonly BlockPushEntry[]): { v4: string[]; v6: string[] } => ({
    v4: entries.filter((entry) => entry.value.endsWith("/32")).map((entry) => entry.value),
    v6: entries.filter((entry) => entry.value.endsWith("/128")).map((entry) => entry.value),
  });

  return {
    id: "aws",
    maxBatch: 1000,
    vendorMaxEntries: IP_SET_MAX,
    valueFor(address) {
      const ip = normalizeAddress(address);
      if (net.isIPv4(ip)) return `${ip}/32`;
      if (net.isIPv6(ip) && options.ipv6 !== undefined) return `${ip}/128`;
      return undefined;
    },
    async add(entries) {
      const { v4, v6 } = byFamily(entries);
      if (v4.length > 0) await update(options.ipv4, v4, []);
      if (v6.length > 0 && options.ipv6 !== undefined) await update(options.ipv6, v6, []);
      return undefined;
    },
    async remove(entries) {
      const { v4, v6 } = byFamily(entries);
      if (v4.length > 0) await update(options.ipv4, [], v4);
      if (v6.length > 0 && options.ipv6 !== undefined) await update(options.ipv6, [], v6);
    },
  };
}
