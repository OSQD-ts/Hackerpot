import { createHash, createHmac } from "node:crypto";
import net from "node:net";
import { normalizeAddress } from "../internal/ip.js";
import type { BlockConnector } from "./types.js";

/**
 * A blocklist feed for firewalls that poll one: a Palo Alto External Dynamic List, a Fortinet
 * threat feed, a Check Point or OPNsense URL table, an `ipset` refreshed by cron.
 *
 * The format all of them read is the plain one: one address per line, UTF-8, `\n` line ends,
 * nothing else. No comments, because not every reader skips them, and no CIDR wider than a
 * single address, because the honeypot saw an address, not a network. The feed is served by
 * the management API at `GET /blockpush/edl.txt` under its own `edl:read` scope, so the key a
 * firewall holds reads this list and nothing captured.
 *
 * Unlike the vendor connectors nothing is called: "pushing" is changing what the next poll
 * reads. The body carries an `ETag` (a SHA-256 of the body) so a poller that sends
 * `If-None-Match` is answered `304` while nothing changed, and, with a secret, an
 * `X-Hackerpot-Signature: sha256=<hmac>` header over the body, for a fetcher that can check one.
 */

/** @experimental */
export interface EdlConnectorOptions {
  /** HMAC-SHA256 key for the signature header. Empty: unsigned. */
  secret?: string;
  /** Most addresses served; the service's `max_entries` is refused above it. Default 100000. */
  maxEntries?: number;
}

/**
 * What the route serves.
 * @experimental
 */
export interface EdlFeed {
  body: string;
  etag: string;
  /** `sha256=<hex>`, when a secret is configured. */
  signature?: string | undefined;
  /** Epoch ms of the last change. */
  updatedAt: number;
  count: number;
}

/** @experimental */
export interface EdlConnector extends BlockConnector {
  /** The current feed. Rebuilt only after a change, so a busy poller costs a property read. */
  feed(): EdlFeed;
}

/**
 * The EDL connector.
 * @experimental
 */
export function edlConnector(options: EdlConnectorOptions = {}): EdlConnector {
  const values = new Set<string>();
  let cached: EdlFeed | undefined;
  let updatedAt = Date.now();
  const changed = (): void => {
    cached = undefined;
    updatedAt = Date.now();
  };
  return {
    id: "edl",
    maxBatch: 10_000,
    volatile: true,
    vendorMaxEntries: options.maxEntries ?? 100_000,
    valueFor(address) {
      const ip = normalizeAddress(address);
      return net.isIP(ip) === 0 ? undefined : ip;
    },
    async add(entries) {
      for (const entry of entries) values.add(entry.value);
      changed();
      return undefined;
    },
    async remove(entries) {
      for (const entry of entries) values.delete(entry.value);
      changed();
    },
    feed() {
      if (cached !== undefined) return cached;
      const body = values.size > 0 ? `${[...values].join("\n")}\n` : "";
      const etag = `"${createHash("sha256").update(body).digest("hex").slice(0, 32)}"`;
      const signature = options.secret ? `sha256=${createHmac("sha256", options.secret).update(body).digest("hex")}` : undefined;
      cached = { body, etag, signature, updatedAt, count: values.size };
      return cached;
    },
  };
}
