import { timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

/**
 * Extract a presented API key from `Authorization: Bearer <key>`, `X-API-Key`, or a `?api_key=`
 * query param (for WebSocket clients that can't set headers). With `basic`, also `Authorization:
 * Basic` (the password is the key, the user name is ignored): what a firewall polling the EDL feed
 * can send, and only accepted there, so a key never travels as a reusable password elsewhere.
 */
export function extractApiKey(req: IncomingMessage, options: { basic?: boolean } = {}): string | undefined {
  const auth = req.headers["authorization"];
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const header = req.headers["x-api-key"];
  if (typeof header === "string" && header.trim()) return header.trim();
  if (Array.isArray(header) && header[0]?.trim()) return header[0].trim();
  // After X-API-Key, so a client behind a proxy that adds its own Basic credentials keeps working.
  if (options.basic === true && typeof auth === "string" && auth.toLowerCase().startsWith("basic ")) {
    const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
    const colon = decoded.indexOf(":");
    const password = colon === -1 ? "" : decoded.slice(colon + 1);
    if (password !== "") return password;
  }

  const url = req.url ?? "";
  const q = url.indexOf("?");
  if (q !== -1) {
    const fromQuery = new URLSearchParams(url.slice(q)).get("api_key");
    if (fromQuery) return fromQuery;
  }
  return undefined;
}

/** Constant-time check of a presented key against the accepted set. */
export function isAuthorized(presented: string | undefined, acceptedKeys: string[]): boolean {
  if (!presented || acceptedKeys.length === 0) return false;
  const presentedBuf = Buffer.from(presented);
  let ok = false;
  for (const key of acceptedKeys) {
    const keyBuf = Buffer.from(key);
    // Compare against a same-length buffer so timingSafeEqual never throws. Compute the
    // content and length comparisons UNCONDITIONALLY (not `length === … && timingSafeEqual`)
    // so a length mismatch never short-circuits the compare and leaks the key's length by
    // timing — the value the code above claims to protect. `ok |=` accumulates without a
    // short-circuit that could reveal which candidate matched.
    const padded = Buffer.alloc(presentedBuf.length);
    keyBuf.copy(padded);
    const contentEqual = timingSafeEqual(presentedBuf, padded);
    const lengthEqual = presentedBuf.length === keyBuf.length;
    ok = Boolean(Number(ok) | Number(contentEqual && lengthEqual));
  }
  return ok;
}
