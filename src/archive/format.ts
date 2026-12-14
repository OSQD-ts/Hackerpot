/**
 * What one archived object and its manifest look like, and how both are sealed and signed.
 *
 * An object is one rolled segment of the file store: its records as plain JSON Lines (lines the
 * store sealed are opened first, as a backup does, so the object does not need the store key in
 * force on the day it was written), gzip-compressed, then sealed with a data key of its own:
 *
 *     hpa1: | nonce (12) | AES-256-GCM ciphertext | tag (16)
 *
 * with the object's key name as associated data, so an object copied over another's name fails
 * to open. The data key is wrapped by the key service when `[store.file] kms` is set, or sealed
 * with the store key otherwise, and the wrapped key rides in the manifest. With no store key the
 * object is the gzip alone.
 *
 * Each object has a manifest, a small JSON document stored beside it:
 *
 * - `seq`, counted from 1, and `prev`: the SHA-256 of the previous manifest's exact bytes (64
 *   zeros for the first), so a removed, inserted or reordered manifest breaks the chain;
 * - the object's key, size and SHA-256 as stored, and the SHA-256 and record count of the plain
 *   lines inside, so damage to the object and a wrong key are told apart;
 * - the time range the records span, and a keyed index of the source addresses (a truncated
 *   HMAC under a key derived from the object's data key, so the manifest names no address in
 *   clear), which is what lets a legal hold find the objects it covers without opening them all;
 * - the wrapped data key, and the write-once retention it was stored with;
 * - `signature`: Ed25519 or ECDSA (P-256, P-384) over the manifest's JSON without the signature,
 *   by `[archive] signing_key`, with the key's id (the rule packs' key id: the first 16 hex of the
 *   SHA-256 of its SPKI). Verifying needs only the public key.
 */
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import type { WrappedDataKey } from "../secrets/kms.js";
import { keyIdOf } from "../rules/pack.js";

/**
 * The manifest's format tag.
 * @experimental
 */
export const ARCHIVE_MANIFEST_FORMAT = "hackerpot-archive/1";

/**
 * The `prev` of the first manifest.
 * @experimental
 */
export const ARCHIVE_GENESIS = "0".repeat(64);

/**
 * Most entries in one object's address index. Past it the index says it is truncated, and a hold
 * by address treats the object as possibly held.
 * @experimental
 */
export const MAX_ARCHIVE_INDEX = 10_000;

/** Marks a sealed object. */
const SEALED_PREFIX = Buffer.from("hpa1:");
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/** @experimental */
export type ArchiveSignatureAlgorithm = "ed25519" | "ecdsa-p256-sha256" | "ecdsa-p384-sha384";

/**
 * How an object's data key is kept.
 * @experimental
 */
export type ArchiveEncryption = { mode: "none" } | { mode: "key"; keyId: string; storeKeyId: string; sealed: string } | ({ mode: "kms"; keyId: string } & WrappedDataKey);

/**
 * One manifest.
 * @experimental
 */
export interface ArchiveManifest {
  format: typeof ARCHIVE_MANIFEST_FORMAT;
  seq: number;
  prev: string;
  created: string;
  sensor: { id: string; tenant: string };
  /** The segment's file name on the sensor. */
  source: string;
  object: {
    key: string;
    bytes: number;
    sha256: string;
    plainSha256: string;
    records: number;
    /** Lines the store's keys could not open, kept sealed as they were. */
    unreadable: number;
    /** ISO-8601 of the earliest and latest record, when any record has a timestamp. */
    first?: string;
    last?: string;
    /** Sorted keyed tags of the source addresses. See `addressTag`. */
    index: string[];
    indexTruncated: boolean;
  };
  encryption: ArchiveEncryption;
  retention?: { mode: "governance" | "compliance"; until: string };
  signature?: { algorithm: ArchiveSignatureAlgorithm; keyId: string; value: string };
}

/** @experimental */
export interface ArchiveSigner {
  key: KeyObject;
  algorithm: ArchiveSignatureAlgorithm;
  keyId: string;
}

/** @experimental */
export interface ArchiveVerifier {
  key: KeyObject;
  algorithm: ArchiveSignatureAlgorithm;
  keyId: string;
}

function algorithmOf(key: KeyObject): ArchiveSignatureAlgorithm {
  if (key.asymmetricKeyType === "ed25519") return "ed25519";
  if (key.asymmetricKeyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === "prime256v1" || curve === "P-256") return "ecdsa-p256-sha256";
    if (curve === "secp384r1" || curve === "P-384") return "ecdsa-p384-sha384";
  }
  throw new Error(`a ${key.asymmetricKeyType ?? "unknown"} key cannot sign archive manifests; use Ed25519, or ECDSA on P-256 or P-384`);
}

const digestOf = (algorithm: ArchiveSignatureAlgorithm): string | null => (algorithm === "ed25519" ? null : algorithm === "ecdsa-p256-sha256" ? "sha256" : "sha384");

/**
 * A signer from a PEM private key.
 * @experimental
 */
export function archiveSigner(pem: string | Buffer): ArchiveSigner {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch (err) {
    throw new Error(`the archive signing key is not a PEM private key: ${(err as Error).message}`);
  }
  return { key, algorithm: algorithmOf(key), keyId: keyIdOf(key) };
}

/**
 * A verifier from a PEM public key (a private key is accepted and its public half used).
 * @experimental
 */
export function archiveVerifier(pem: string | Buffer): ArchiveVerifier {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch (err) {
    throw new Error(`not a PEM public key: ${(err as Error).message}`);
  }
  return { key, algorithm: algorithmOf(key), keyId: keyIdOf(key) };
}

/** The bytes a signature covers: the manifest's JSON without its signature, keys in written order. */
function signedBytes(manifest: ArchiveManifest): Buffer {
  const { signature: _signature, ...rest } = manifest;
  return Buffer.from(JSON.stringify(rest));
}

/**
 * The manifest as stored: signed, one line of JSON and a newline.
 * @experimental
 */
export function signManifest(manifest: Omit<ArchiveManifest, "signature">, signer: ArchiveSigner): Buffer {
  const body = manifest as ArchiveManifest;
  const raw = cryptoSign(digestOf(signer.algorithm), signedBytes(body), signer.algorithm === "ed25519" ? signer.key : { key: signer.key, dsaEncoding: "der" });
  return Buffer.from(`${JSON.stringify({ ...body, signature: { algorithm: signer.algorithm, keyId: signer.keyId, value: raw.toString("base64") } })}\n`);
}

/** @experimental */
export interface ManifestCheck {
  manifest: ArchiveManifest | undefined;
  /** SHA-256 of the stored bytes: the next manifest's `prev`. */
  hash: string;
  problem?: string;
}

/**
 * Parses a stored manifest and checks its signature against the trusted keys.
 * @experimental
 */
export function checkManifest(bytes: Buffer, verifiers: readonly ArchiveVerifier[], options: { fips?: boolean } = {}): ManifestCheck {
  const hash = createHash("sha256").update(bytes).digest("hex");
  let manifest: ArchiveManifest;
  try {
    manifest = JSON.parse(bytes.toString("utf8")) as ArchiveManifest;
  } catch {
    return { manifest: undefined, hash, problem: "the manifest is not JSON" };
  }
  if (manifest === null || typeof manifest !== "object" || manifest.format !== ARCHIVE_MANIFEST_FORMAT || typeof manifest.seq !== "number" || typeof manifest.object?.key !== "string") {
    return { manifest: undefined, hash, problem: `the manifest is not a ${ARCHIVE_MANIFEST_FORMAT} manifest` };
  }
  const signature = manifest.signature;
  if (signature === undefined || typeof signature.value !== "string" || typeof signature.keyId !== "string") return { manifest, hash, problem: "the manifest is not signed" };
  if (options.fips && signature.algorithm === "ed25519") return { manifest, hash, problem: "the manifest is signed with Ed25519, which FIPS mode does not accept" };
  const trusted = verifiers.find((candidate) => candidate.keyId === signature.keyId);
  if (trusted === undefined) return { manifest, hash, problem: `the manifest is signed by key ${signature.keyId.slice(0, 16)}, which is not a trusted archive key` };
  if (trusted.algorithm !== signature.algorithm) return { manifest, hash, problem: `the manifest claims ${String(signature.algorithm)}, but key ${trusted.keyId} is ${trusted.algorithm}` };
  const ok = cryptoVerify(digestOf(trusted.algorithm), signedBytes(manifest), trusted.algorithm === "ed25519" ? trusted.key : { key: trusted.key, dsaEncoding: "der" }, Buffer.from(signature.value, "base64"));
  if (!ok) return { manifest, hash, problem: "the signature does not match: the manifest was changed after it was signed, or signed by another key" };
  return { manifest, hash };
}

/**
 * Compresses and seals an object's plain lines. `dataKey` undefined: gzip only.
 * @experimental
 */
export function sealObject(plain: Buffer, objectKey: string, dataKey: Buffer | undefined): Buffer {
  const compressed = gzipSync(plain);
  if (dataKey === undefined) return compressed;
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", dataKey, nonce);
  cipher.setAAD(Buffer.from(`hpa1:${objectKey}`));
  const body = Buffer.concat([cipher.update(compressed), cipher.final()]);
  return Buffer.concat([SEALED_PREFIX, nonce, body, cipher.getAuthTag()]);
}

/**
 * Opens and decompresses an object. Throws when the key does not open it or the data is damaged.
 * @experimental
 */
export function openObject(stored: Buffer, objectKey: string, dataKey: Buffer | undefined): Buffer {
  const sealed = stored.subarray(0, SEALED_PREFIX.length).equals(SEALED_PREFIX);
  if (sealed !== (dataKey !== undefined)) throw new Error(sealed ? "the object is sealed but its manifest names no key" : "the manifest names a key but the object is not sealed");
  if (!sealed) return gunzipSync(stored);
  if (stored.length < SEALED_PREFIX.length + NONCE_BYTES + TAG_BYTES) throw new Error("the object is too short to be sealed");
  const nonce = stored.subarray(SEALED_PREFIX.length, SEALED_PREFIX.length + NONCE_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", dataKey!, nonce);
  decipher.setAAD(Buffer.from(`hpa1:${objectKey}`));
  decipher.setAuthTag(stored.subarray(stored.length - TAG_BYTES));
  let compressed: Buffer;
  try {
    compressed = Buffer.concat([decipher.update(stored.subarray(SEALED_PREFIX.length + NONCE_BYTES, stored.length - TAG_BYTES)), decipher.final()]);
  } catch {
    throw new Error("the object does not open with its data key: it was changed, or stored under another name");
  }
  return gunzipSync(compressed);
}

/**
 * The key an object's address index is tagged with: derived from the object's data key, or a
 * fixed key for an unencrypted object (whose lines name the addresses in clear anyway).
 * @experimental
 */
export function indexKeyFor(dataKey: Buffer | undefined): Buffer {
  return dataKey === undefined ? createHash("sha256").update("hackerpot-archive-index/v1").digest() : createHmac("sha256", dataKey).update("hackerpot-archive-index/v1").digest();
}

/**
 * One address's tag in an object's index: 16 hex digits of an HMAC. Short enough that the index
 * of a large segment stays small, long enough that a false match is one in 2^64.
 * @experimental
 */
export function addressTag(indexKey: Buffer, ip: string): string {
  return createHmac("sha256", indexKey).update(ip).digest("hex").slice(0, 16);
}
