import net from "node:net";
import { v6ToBigInt } from "../internal/ip.js";

/**
 * Values as the connectors write them, and as vendors write them back.
 */

/**
 * The /64 an IPv6 address belongs to: the unit one subscriber is usually given.
 * @experimental
 */
export function ipv6Slash64(address: string): string | undefined {
  const value = v6ToBigInt(address);
  if (value === undefined) return undefined;
  const network = value >> 64n;
  const groups: string[] = [];
  for (let i = 3; i >= 0; i -= 1) groups.push(((network >> BigInt(i * 16)) & 0xffffn).toString(16));
  // Trailing zero groups of the network half compress into the `::` that the host half already needs.
  while (groups.length > 0 && groups.at(-1) === "0") groups.pop();
  return `${groups.join(":")}::/64`;
}

/**
 * One spelling per value, for matching what a vendor lists back against what was pushed: it
 * may write an IPv6 address or prefix in another valid form than the one sent.
 * @experimental
 */
export function valueKey(text: string): string {
  const slash = text.indexOf("/");
  const address = (slash === -1 ? text : text.slice(0, slash)).toLowerCase();
  const prefix = slash === -1 ? "" : text.slice(slash);
  if (!net.isIPv6(address)) return `${address}${prefix}`;
  const value = v6ToBigInt(address);
  return value === undefined ? text.toLowerCase() : `${value.toString(16)}${prefix}`;
}
