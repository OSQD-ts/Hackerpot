/**
 * Name-based (version 5) UUIDs, per RFC 9562.
 *
 * Threat-intel exports are re-read by the platforms that subscribe to them, and a STIX object
 * or a MISP attribute is matched across pulls by its id. A random id on every export made the
 * same address a new object each time, so a consumer polling hourly accumulated one duplicate
 * indicator per hour per address. Deriving the id from a stable name (sensor plus address) makes
 * a re-export the same object, updated in place.
 */
import { createHash } from "node:crypto";

/** The namespace every HackerPot export id is derived in. Fixed: changing it renames every exported object. */
export const HACKERPOT_UUID_NAMESPACE = "7f0a8b4e-3c2d-5e1f-9a6b-0c4d8e2f1a3b";

function bytesOf(uuid: string): Buffer {
  return Buffer.from(uuid.replace(/-/g, ""), "hex");
}

/** A version-5 UUID for `name` within `namespace` (HackerPot's own by default). */
export function uuidv5(name: string, namespace: string = HACKERPOT_UUID_NAMESPACE): string {
  const hash = createHash("sha1").update(bytesOf(namespace)).update(name, "utf8").digest();
  const bytes = hash.subarray(0, 16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x50;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
