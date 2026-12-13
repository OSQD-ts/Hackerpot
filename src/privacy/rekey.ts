/**
 * Moving stored pseudonyms from a previous key to the current one.
 *
 * A token is an HMAC, so it cannot be turned back into its address, and so it cannot be
 * translated to a new key by itself: the only way to know that `ph:K3F…` under the old key is
 * `ph:Q7M…` under the new one is to know the address and compute both. A rekey therefore works
 * from candidate addresses and moves exactly the tokens it can name:
 *
 * - addresses the operator supplies (`--addresses <file>`: a firewall's block list, a blocklist
 *   export, an incident's address list), and
 * - every address inside a network kept in clear (`keep_prefix_v4 = 24` writes
 *   `ph:203.0.113.0/24~…`, which leaves 256 candidates), up to 65 536 per network.
 *
 * Tokens it cannot name stay under the old key. They are still found while that key is listed
 * in `previous_keys`, and are split from the address's new history once it is removed — which
 * is the documented cost of rotating a pseudonymisation key, and the reason it is not done
 * lightly. Enumerating the whole IPv4 space would name everything, and is refused on purpose:
 * it is a few billion HMACs, and a tool that does it routinely is a tool for reversing tokens.
 */
import { networkHosts, PSEUDONYM_TOKENS, remapPseudonymText, type Pseudonymizer } from "./pseudonym.js";

/**
 * Most distinct tokens collected from the stores in one run. Past it the run says so and moves what it found.
 * @experimental
 */
export const MAX_REKEY_TOKENS = 1_000_000;

/**
 * Most candidate addresses tried in one run, every network and the address list together.
 * @experimental
 */
export const MAX_REKEY_CANDIDATES = 4_194_304;

/**
 * Largest clear network enumerated: a /16 of IPv4, a /112 of IPv6.
 * @experimental
 */
export const MAX_REKEY_NETWORK_HOSTS = 65_536;

/** @experimental */
export interface RekeyMapping {
  /** Old token to new token, for every token named. */
  mapping: Map<string, string>;
  /**
   * Tokens found and not moved: already under the current key, or under a previous key for an
   * address no candidate named. Tokens are opaque, so the two cannot be told apart.
   */
  unmapped: number;
  /** Candidate addresses tried. */
  candidates: number;
  /** True when the candidate budget ran out before every network was tried. */
  truncated: boolean;
}

/** The clear network in front of a token (`203.0.113.0/24`), or undefined. */
function networkOfToken(token: string): string | undefined {
  const tilde = token.indexOf("~");
  return tilde === -1 ? undefined : token.slice(3, tilde);
}

/**
 * Works out which found tokens can be moved, and to what. `pseudonymizer` carries the current
 * key and the previous ones; a found token that is already under the current key maps nowhere.
 * @experimental
 */
export function buildRekeyMapping(found: ReadonlySet<string>, pseudonymizer: Pseudonymizer, addresses: Iterable<string> = []): RekeyMapping {
  const mapping = new Map<string, string>();
  let candidates = 0;
  let truncated = false;
  const tryAddress = (address: string): void => {
    candidates += 1;
    for (const older of pseudonymizer.previous) {
      const token = older.pseudonym(address);
      if (found.has(token) && !mapping.has(token)) mapping.set(token, pseudonymizer.pseudonym(address));
    }
  };
  for (const address of addresses) {
    if (candidates >= MAX_REKEY_CANDIDATES) {
      truncated = true;
      break;
    }
    tryAddress(address);
  }
  const networks = new Set<string>();
  for (const token of found) {
    const network = networkOfToken(token);
    if (network !== undefined) networks.add(network);
  }
  for (const network of networks) {
    const hosts = networkHosts(network, MAX_REKEY_NETWORK_HOSTS);
    if (hosts === undefined) continue;
    if (candidates + hosts.length > MAX_REKEY_CANDIDATES) {
      truncated = true;
      break;
    }
    for (const host of hosts) tryAddress(host);
  }
  return { mapping, unmapped: found.size - mapping.size, candidates, truncated };
}

/**
 * Every token in a piece of text, added to `into` until it holds `limit`.
 * @experimental
 */
export function collectTokens(text: string, into: Set<string>, limit: number): void {
  if (!text.includes("ph:")) return;
  for (const token of text.match(PSEUDONYM_TOKENS) ?? []) {
    if (into.size >= limit) return;
    into.add(token);
  }
}

export { remapPseudonymText };
