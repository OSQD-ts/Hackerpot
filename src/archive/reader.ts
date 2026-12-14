/**
 * Reading the archive back: the manifests of one sensor, checked as a chain, and the records in
 * an object, checked against its manifest. What `hackerpot archive list|verify|restore|replay`
 * stand on.
 */
import { createHash } from "node:crypto";
import { ARCHIVE_GENESIS, checkManifest, openObject, type ArchiveManifest, type ArchiveVerifier } from "./format.js";
import { MAX_ARCHIVE_MANIFESTS, sensorPrefix, type ArchiveKeyring } from "./service.js";
import type { ObjectTarget } from "./targets.js";

/**
 * One manifest as read, with what was wrong with it.
 * @experimental
 */
export interface ArchiveEntry {
  key: string;
  manifest: ArchiveManifest | undefined;
  /** SHA-256 of the stored bytes. */
  hash: string;
  problems: string[];
}

/** @experimental */
export interface ArchiveChain {
  entries: ArchiveEntry[];
  /** True when every manifest verifies and links to the one before it. */
  ok: boolean;
  /** The last manifest's hash: the head a running tier would chain onto. */
  head: string;
}

/**
 * Every manifest of a sensor, oldest first, each checked: its signature against the trusted keys,
 * its `seq` (contiguous from 1) and its `prev` (the previous manifest's hash).
 * @experimental
 */
export async function readChain(target: ObjectTarget, prefix: string, sensorId: string, verifiers: readonly ArchiveVerifier[], options: { fips?: boolean } = {}): Promise<ArchiveChain> {
  const keys = await target.list(`${sensorPrefix(prefix, sensorId)}manifests/`, MAX_ARCHIVE_MANIFESTS);
  const entries: ArchiveEntry[] = [];
  let prevHash = ARCHIVE_GENESIS;
  let expected = 1;
  for (const key of keys) {
    const bytes = await target.get(key);
    if (bytes === undefined) {
      entries.push({ key, manifest: undefined, hash: "", problems: ["listed but could not be read"] });
      continue;
    }
    const check = checkManifest(bytes, verifiers, options);
    const problems = check.problem !== undefined ? [check.problem] : [];
    const manifest = check.manifest;
    if (manifest !== undefined) {
      if (manifest.seq !== expected) problems.push(manifest.seq > expected ? `seq ${manifest.seq} follows ${expected - 1}: manifest${manifest.seq - expected > 1 ? "s" : ""} ${expected}${manifest.seq - expected > 1 ? `–${manifest.seq - 1}` : ""} missing` : `seq ${manifest.seq} is out of order (expected ${expected})`);
      if (manifest.prev !== prevHash) problems.push("prev does not match the previous manifest's hash: the chain was cut, reordered or rewritten here");
      if (manifest.sensor?.id !== undefined && sensorPrefix(prefix, manifest.sensor.id) !== sensorPrefix(prefix, sensorId)) problems.push(`names sensor ${manifest.sensor.id}`);
      expected = manifest.seq + 1;
    }
    prevHash = check.hash;
    entries.push({ key, manifest, hash: check.hash, problems });
  }
  return { entries, ok: entries.every((entry) => entry.problems.length === 0), head: prevHash };
}

/** @experimental */
export interface ArchivedRecords {
  lines: string[];
  problem?: string;
  /** The object is gone: deleted by expiry or by a lifecycle rule. */
  missing?: boolean;
}

/**
 * The plain lines of one object, after checking its size and hash against the manifest, opening
 * it with its data key, and checking the plain hash and the record count.
 * @experimental
 */
export async function readRecords(target: ObjectTarget, manifest: ArchiveManifest, keyring: ArchiveKeyring): Promise<ArchivedRecords> {
  const stored = await target.get(manifest.object.key);
  if (stored === undefined) return { lines: [], missing: true, problem: "the object is missing" };
  if (stored.length !== manifest.object.bytes) return { lines: [], problem: `the object is ${stored.length} bytes, the manifest says ${manifest.object.bytes}` };
  if (createHash("sha256").update(stored).digest("hex") !== manifest.object.sha256) return { lines: [], problem: "the object does not match its SHA-256 in the manifest" };
  let plain: Buffer;
  try {
    plain = openObject(stored, manifest.object.key, await keyring.open(manifest.encryption));
  } catch (err) {
    return { lines: [], problem: (err as Error).message };
  }
  if (createHash("sha256").update(plain).digest("hex") !== manifest.object.plainSha256) return { lines: [], problem: "the opened records do not match the manifest's plain SHA-256" };
  const lines = plain.toString("utf8").split("\n").filter((line) => line !== "");
  if (lines.length !== manifest.object.records) return { lines: [], problem: `the object holds ${lines.length} records, the manifest says ${manifest.object.records}` };
  return { lines };
}

/**
 * Which seqs a `<seq>`, `<from>-<to>` or `all` argument names, among those present.
 * @experimental
 */
export function selectSeqs(argument: string, present: readonly number[]): number[] | undefined {
  if (argument === "all") return [...present];
  const one = /^(\d+)$/.exec(argument);
  if (one) return present.includes(Number(one[1])) ? [Number(one[1])] : [];
  const range = /^(\d+)-(\d+)$/.exec(argument);
  if (range) return present.filter((seq) => seq >= Number(range[1]) && seq <= Number(range[2]));
  return undefined;
}
