import { createHash, randomBytes, verify as verifySignature, X509Certificate, type KeyObject } from "node:crypto";
import { appendFileSync, readFileSync, statSync } from "node:fs";
import { systemClock, type Clock } from "./internal/clock.js";
import {
  children,
  DerError,
  encodeBoolean,
  encodeInteger,
  encodeNull,
  encodeOctetString,
  encodeOid,
  encodeSequence,
  expectTag,
  parseDer,
  readGeneralizedTime,
  readIntegerHex,
  readOid,
  readSmallInteger,
  TAG,
  type DerNode,
} from "./internal/der.js";
import { fipsMode } from "./internal/fips.js";

/**
 * Anchoring the operator log with an RFC 3161 time-stamping authority.
 *
 * The hash chain (`src/oplog.ts`) shows an edit, an insertion or a deletion to anybody holding
 * the file, but not a rewrite: whoever can write the file can recompute every hash from the
 * point they change, and cut the tail off without leaving a gap. An anchor closes both. The
 * chain's head hash is sent to a time-stamping authority, which signs "this value existed at
 * this time" with a key the operator of this host does not hold. Afterwards, a rewritten chain
 * no longer contains the anchored hash at the anchored position, and a chain that ends before
 * the latest anchored position was cut short. Both are found by `hackerpot oplog verify`.
 *
 * What is sent is only the head hash: 32 bytes that say nothing about what the log records.
 * The authority learns that this host anchors something, and when.
 *
 * The token is DER: a CMS SignedData whose content is a TSTInfo. Parsing it uses the small
 * reader in `internal/der.ts` and checking it uses `node:crypto` (`X509Certificate` for the
 * chain, `verify` for the signature). Every check a relying party needs is made here:
 *
 * - **The imprint.** TSTInfo's messageImprint must be SHA-256 over exactly the head hash
 *   recorded beside the token. The head is itself a SHA-256 output, so it is sent as the
 *   hashed message directly.
 * - **The signed attributes.** `contentType` must be TSTInfo and `messageDigest` must be the
 *   digest of the TSTInfo actually present, or the signature would cover some other content.
 * - **The signer.** The ESS signing-certificate attribute (v1 or v2) names the signer's
 *   certificate by hash; that certificate must carry the time-stamping extended key usage,
 *   chain to a certificate in the configured CA bundle, and every certificate on the way must
 *   have been valid at the token's time.
 * - **The signature**, over the DER of the signed attributes, with RSA (PKCS #1 v1.5) or
 *   ECDSA and SHA-256, -384 or -512. SHA-1 is refused for the digest and the signature.
 * - **The nonce**, when this process asked for the token, so a replayed answer to somebody
 *   else's request is not taken for a fresh one.
 *
 * Anything that does not parse, or parses into something other than this, is refused. Never
 * accepted: a token with no signed attributes, more than one signer, or a signer certificate
 * that is not the one the signed attributes name.
 */

/** OIDs this module reads or writes. */
export const OID = {
  signedData: "1.2.840.113549.1.7.2",
  tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
  sha1: "1.3.14.3.2.26",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
  rsaEncryption: "1.2.840.113549.1.1.1",
  sha256WithRSA: "1.2.840.113549.1.1.11",
  sha384WithRSA: "1.2.840.113549.1.1.12",
  sha512WithRSA: "1.2.840.113549.1.1.13",
  ecPublicKey: "1.2.840.10045.2.1",
  ecdsaWithSHA256: "1.2.840.10045.4.3.2",
  ecdsaWithSHA384: "1.2.840.10045.4.3.3",
  ecdsaWithSHA512: "1.2.840.10045.4.3.4",
  timeStamping: "1.3.6.1.5.5.7.3.8",
} as const;

const DIGESTS: Record<string, "sha256" | "sha384" | "sha512"> = { [OID.sha256]: "sha256", [OID.sha384]: "sha384", [OID.sha512]: "sha512" };
const RSA_SIGNATURES: Record<string, "sha256" | "sha384" | "sha512"> = { [OID.sha256WithRSA]: "sha256", [OID.sha384WithRSA]: "sha384", [OID.sha512WithRSA]: "sha512" };
const EC_SIGNATURES: Record<string, "sha256" | "sha384" | "sha512"> = { [OID.ecdsaWithSHA256]: "sha256", [OID.ecdsaWithSHA384]: "sha384", [OID.ecdsaWithSHA512]: "sha512" };

/** Longest certificate chain followed from the signer to a trust anchor. */
const MAX_CHAIN = 8;
/** Most bytes read from the authority's answer. A response with a chain is a few kilobytes. */
export const MAX_TSA_RESPONSE_BYTES = 64 * 1024;
/** Most bytes of the anchors file read by `readAnchors`. At a few kilobytes a token, years of hourly anchors. */
export const MAX_ANCHORS_FILE_BYTES = 256 * 1024 * 1024;

/**
 * Builds a TimeStampReq for a SHA-256 value: version 1, the imprint, an optional policy,
 * the nonce, and `certReq` so the answer carries the signer's certificate.
 *
 * @experimental
 */
export function buildTimeStampRequest(digest: Buffer, options: { nonce: Buffer; policy?: string | undefined; certReq?: boolean }): Buffer {
  if (digest.length !== 32) throw new Error("a time-stamp request here is for a SHA-256 value: 32 bytes");
  const imprint = encodeSequence(encodeSequence(encodeOid(OID.sha256), encodeNull()), encodeOctetString(digest));
  const parts = [encodeInteger(1), imprint];
  if (options.policy !== undefined && options.policy !== "") parts.push(encodeOid(options.policy));
  parts.push(encodeInteger(options.nonce));
  if (options.certReq ?? true) parts.push(encodeBoolean(true));
  return encodeSequence(...parts);
}

/**
 * What a TimeStampResp says.
 *
 * @experimental
 */
export interface TimeStampResponse {
  /** PKIStatus: 0 granted, 1 granted with modifications, anything else refused. */
  status: number;
  /** The authority's own words, when it gave any. */
  statusText?: string;
  /** The TimeStampToken's DER, when granted. */
  token?: Buffer;
}

/**
 * Parses a TimeStampResp. Throws {@link DerError} on anything that is not one.
 *
 * @experimental
 */
export function parseTimeStampResponse(der: Buffer): TimeStampResponse {
  const top = children(expectTag(parseDer(der), TAG.SEQUENCE, "TimeStampResp"));
  const statusInfo = children(expectTag(top[0], TAG.SEQUENCE, "PKIStatusInfo"));
  const status = readSmallInteger(expectTag(statusInfo[0], TAG.INTEGER, "PKIStatus"));
  const out: TimeStampResponse = { status };
  const freeText = statusInfo[1];
  if (freeText !== undefined && freeText.tag === TAG.SEQUENCE) {
    const texts = children(freeText)
      .filter((node) => node.tag === TAG.UTF8_STRING)
      .map((node) => node.value.toString("utf8").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200));
    if (texts.length > 0) out.statusText = texts.join("; ");
  }
  if (top[1] !== undefined) out.token = Buffer.from(expectTag(top[1], TAG.SEQUENCE, "TimeStampToken").raw);
  return out;
}

/**
 * A token that verified.
 *
 * @experimental
 */
export interface VerifiedTimeStamp {
  ok: true;
  /** When the authority says the value existed, ISO-8601. */
  genTime: string;
  /** The token's serial number, hex. */
  serial: string;
  /** The authority's policy OID. */
  policy: string;
  /** The signer certificate's subject. */
  signer: string;
}

/** @experimental */
export type TimeStampVerification = VerifiedTimeStamp | { ok: false; reason: string };

/** @experimental */
export interface VerifyTimeStampOptions {
  /** The SHA-256 value the token must vouch for. */
  digest: Buffer;
  /** Certificates the signer must chain to: PEM text, or parsed certificates. */
  trusted: string | Buffer | readonly X509Certificate[];
  /** The nonce the request carried; when given, the token must carry the same one. */
  nonce?: Buffer;
}

/** Every certificate in a PEM bundle, at most 256. Text outside the blocks is ignored. */
export function parsePemBundle(pem: string | Buffer): X509Certificate[] {
  const text = typeof pem === "string" ? pem : pem.toString("utf8");
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  return blocks.slice(0, 256).map((block) => new X509Certificate(block));
}

const digestOf = (algorithm: string, data: Buffer): Buffer => createHash(algorithm).update(data).digest();
const sameBytes = (a: Buffer, b: Buffer): boolean => a.length === b.length && a.equals(b);

/** The algorithm OID of an AlgorithmIdentifier. */
function algorithmOf(node: DerNode | undefined, what: string): string {
  return readOid(expectTag(children(expectTag(node, TAG.SEQUENCE, what))[0], TAG.OID, `${what} algorithm`));
}

/**
 * Checks a TimeStampToken against a value and a set of trusted certificates. Never throws:
 * every failure, a parse error included, is a `{ ok: false, reason }`.
 *
 * @experimental
 */
export function verifyTimeStampToken(token: Buffer, options: VerifyTimeStampOptions): TimeStampVerification {
  try {
    return verifyOrThrow(token, options);
  } catch (error) {
    return { ok: false, reason: error instanceof DerError ? `the token does not parse: ${error.message}` : error instanceof Error ? error.message : String(error) };
  }
}

function verifyOrThrow(token: Buffer, options: VerifyTimeStampOptions): TimeStampVerification {
  const fail = (reason: string): TimeStampVerification => ({ ok: false, reason });
  const contentInfo = children(expectTag(parseDer(token), TAG.SEQUENCE, "ContentInfo"));
  if (readOid(expectTag(contentInfo[0], TAG.OID, "contentType")) !== OID.signedData) return fail("the token is not CMS SignedData");
  const explicit = children(expectTag(contentInfo[1], 0xa0, "SignedData wrapper"));
  const signedData = children(expectTag(explicit[0], TAG.SEQUENCE, "SignedData"));
  // version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
  const encap = children(expectTag(signedData[2], TAG.SEQUENCE, "encapContentInfo"));
  if (readOid(expectTag(encap[0], TAG.OID, "eContentType")) !== OID.tstInfo) return fail("the token's content is not a TSTInfo");
  const eContentWrapper = children(expectTag(encap[1], 0xa0, "eContent wrapper"));
  const tstInfoBytes = Buffer.from(expectTag(eContentWrapper[0], TAG.OCTET_STRING, "eContent").value);
  let embedded: X509Certificate[] = [];
  let signerInfosNode: DerNode | undefined;
  for (const node of signedData.slice(3)) {
    if (node.tag === 0xa0) embedded = children(node).slice(0, 64).filter((cert) => cert.tag === TAG.SEQUENCE).map((cert) => new X509Certificate(cert.raw));
    else if (node.tag === TAG.SET) signerInfosNode = node;
  }
  const signerInfos = children(expectTag(signerInfosNode, TAG.SET, "signerInfos"));
  if (signerInfos.length !== 1) return fail(`the token has ${signerInfos.length} signers; a time-stamp token has exactly one`);

  // TSTInfo: version, policy, messageImprint, serialNumber, genTime, then optional fields.
  const tst = children(expectTag(parseDer(tstInfoBytes), TAG.SEQUENCE, "TSTInfo"));
  if (readSmallInteger(expectTag(tst[0], TAG.INTEGER, "TSTInfo version")) !== 1) return fail("the TSTInfo is not version 1");
  const policy = readOid(expectTag(tst[1], TAG.OID, "TSTInfo policy"));
  const imprint = children(expectTag(tst[2], TAG.SEQUENCE, "messageImprint"));
  if (algorithmOf(imprint[0], "messageImprint hash") !== OID.sha256) return fail("the token's imprint is not SHA-256");
  if (!sameBytes(Buffer.from(expectTag(imprint[1], TAG.OCTET_STRING, "hashedMessage").value), options.digest)) return fail("the token vouches for a different value than the anchored head");
  const serial = readIntegerHex(expectTag(tst[3], TAG.INTEGER, "serialNumber"));
  const genTime = readGeneralizedTime(expectTag(tst[4], TAG.GENERALIZED_TIME, "genTime"));
  if (options.nonce !== undefined) {
    // After genTime: accuracy (SEQUENCE)?, ordering (BOOLEAN)?, nonce (INTEGER)?
    const nonceNode = tst.slice(5).find((node) => node.tag === TAG.INTEGER);
    if (nonceNode === undefined || readIntegerHex(nonceNode) !== (options.nonce.toString("hex").replace(/^0+/, "") || "0")) return fail("the token does not carry the nonce this request sent");
  }

  // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1]?
  const signer = children(expectTag(signerInfos[0], TAG.SEQUENCE, "SignerInfo"));
  const sid = signer[1];
  const digestAlgorithm = DIGESTS[algorithmOf(signer[2], "digestAlgorithm")];
  if (digestAlgorithm === undefined) return fail("the token's digest algorithm is not SHA-256, -384 or -512");
  const signedAttrs = expectTag(signer[3], 0xa0, "signedAttrs");
  const signatureAlgorithm = algorithmOf(signer[4], "signatureAlgorithm");
  const signature = Buffer.from(expectTag(signer[5], TAG.OCTET_STRING, "signature").value);

  let contentTypeOk = false;
  let digestOk = false;
  let essHash: { algorithm: string; hash: Buffer } | undefined;
  for (const attribute of children(signedAttrs)) {
    const parts = children(expectTag(attribute, TAG.SEQUENCE, "attribute"));
    const type = readOid(expectTag(parts[0], TAG.OID, "attribute type"));
    const values = children(expectTag(parts[1], TAG.SET, "attribute values"));
    if (type === OID.contentType) contentTypeOk = readOid(expectTag(values[0], TAG.OID, "contentType value")) === OID.tstInfo;
    else if (type === OID.messageDigest) digestOk = sameBytes(Buffer.from(expectTag(values[0], TAG.OCTET_STRING, "messageDigest value").value), digestOf(digestAlgorithm, tstInfoBytes));
    else if (type === OID.signingCertificate || type === OID.signingCertificateV2) {
      const certs = children(expectTag(children(expectTag(values[0], TAG.SEQUENCE, "SigningCertificate"))[0], TAG.SEQUENCE, "ESSCertIDs"));
      const first = children(expectTag(certs[0], TAG.SEQUENCE, "ESSCertID"));
      if (type === OID.signingCertificate) essHash = { algorithm: "sha1", hash: Buffer.from(expectTag(first[0], TAG.OCTET_STRING, "certHash").value) };
      else {
        // ESSCertIDv2: hashAlgorithm DEFAULT sha256, so the first element is the hash when absent.
        const hasAlgorithm = first[0]?.tag === TAG.SEQUENCE;
        const algorithm = hasAlgorithm ? DIGESTS[algorithmOf(first[0], "ESSCertIDv2 hash")] : "sha256";
        if (algorithm === undefined) return fail("the signing-certificate attribute uses a hash this verifier does not accept");
        essHash = { algorithm, hash: Buffer.from(expectTag(first[hasAlgorithm ? 1 : 0], TAG.OCTET_STRING, "certHash").value) };
      }
    }
  }
  if (!contentTypeOk) return fail("the signed attributes do not name TSTInfo as the content type");
  if (!digestOk) return fail("the signed message digest does not match the TSTInfo: the content was changed after signing");
  if (essHash === undefined) return fail("the token has no signing-certificate attribute naming its signer");

  const trusted = Array.isArray(options.trusted) ? (options.trusted as readonly X509Certificate[]) : parsePemBundle(options.trusted as string | Buffer);
  if (trusted.length === 0) return fail("no trusted certificates were given to check the authority against");
  const pool = [...embedded, ...trusted];
  const signerCert = pool.find((cert) => sameBytes(digestOf(essHash.algorithm, cert.raw), essHash.hash));
  if (signerCert === undefined) return fail("the certificate the token names as its signer is neither in the token nor in the trusted bundle");
  // An IssuerAndSerialNumber sid must name the same certificate the attribute does.
  if (sid?.tag === TAG.SEQUENCE) {
    const sidSerial = readIntegerHex(expectTag(children(sid)[1], TAG.INTEGER, "sid serial"));
    if (sidSerial !== signerCert.serialNumber.toLowerCase().replace(/^0+/, "")) return fail("the signer identifier and the signing-certificate attribute name different certificates");
  }
  if (!(signerCert.keyUsage ?? []).includes(OID.timeStamping)) return fail("the signer certificate is not issued for time-stamping (extended key usage)");

  const signedData2 = Buffer.from(signedAttrs.raw);
  // The signature covers the attributes encoded as a SET, not as the [0] they are carried in.
  signedData2[0] = TAG.SET;
  if (!checkSignature(signatureAlgorithm, digestAlgorithm, signerCert.publicKey, signedData2, signature)) return fail("the token's signature does not verify against its signer certificate");

  const chainProblem = chainToTrusted(signerCert, embedded, trusted, Date.parse(genTime));
  if (chainProblem !== undefined) return fail(chainProblem);
  return { ok: true, genTime, serial, policy, signer: signerCert.subject.replace(/\n/g, ", ") };
}

function checkSignature(algorithm: string, digest: string, key: KeyObject, data: Buffer, signature: Buffer): boolean {
  if (fipsMode() && key.asymmetricKeyType !== "rsa" && key.asymmetricKeyType !== "ec") return false;
  try {
    if (algorithm === OID.rsaEncryption || RSA_SIGNATURES[algorithm] !== undefined) {
      if (key.asymmetricKeyType !== "rsa") return false;
      return verifySignature(RSA_SIGNATURES[algorithm] ?? digest, data, key, signature);
    }
    if (algorithm === OID.ecPublicKey || EC_SIGNATURES[algorithm] !== undefined) {
      if (key.asymmetricKeyType !== "ec") return false;
      // CMS carries ECDSA signatures DER-encoded, which is what `verify` expects by default.
      return verifySignature(EC_SIGNATURES[algorithm] ?? digest, data, key, signature);
    }
  } catch {
    return false;
  }
  return false;
}

const validAt = (cert: X509Certificate, at: number): boolean => at >= Date.parse(cert.validFrom) && at <= Date.parse(cert.validTo);

/** Undefined when `leaf` chains to a trusted certificate, each link valid at `at`; otherwise why not. */
function chainToTrusted(leaf: X509Certificate, embedded: readonly X509Certificate[], trusted: readonly X509Certificate[], at: number): string | undefined {
  const isTrusted = (cert: X509Certificate): boolean => trusted.some((anchor) => anchor.fingerprint256 === cert.fingerprint256);
  let current = leaf;
  for (let depth = 0; depth < MAX_CHAIN; depth += 1) {
    if (!validAt(current, at)) return `the certificate ${JSON.stringify(current.subject.replace(/\n/g, ", "))} was not valid at the token's time`;
    if (isTrusted(current)) return undefined;
    const issuer = [...trusted, ...embedded].find((candidate) => candidate.fingerprint256 !== current.fingerprint256 && candidate.ca && current.checkIssued(candidate) && current.verify(candidate.publicKey));
    if (issuer === undefined) return `the certificate ${JSON.stringify(current.subject.replace(/\n/g, ", "))} does not chain to the trusted bundle`;
    current = issuer;
  }
  return "the certificate chain is longer than any time-stamping authority's should be";
}

// --- requesting -------------------------------------------------------------------------

/** @experimental */
export interface RequestTimestampOptions {
  /** The authority's URL. `http` is fine: the token authenticates itself. */
  url: string;
  trusted: string | Buffer | readonly X509Certificate[];
  /** Policy OID to ask for. Unset leaves it to the authority. */
  policy?: string | undefined;
  /** Deadline for the whole exchange, ms. Default 10000. */
  timeoutMs?: number;
}

/**
 * Asks the authority to time-stamp a SHA-256 value, and verifies what it answers before
 * returning it. Throws with the reason on any failure: the network, a refusal, a token that
 * does not verify.
 *
 * @experimental
 */
export async function requestTimestamp(digest: Buffer, options: RequestTimestampOptions): Promise<{ token: Buffer; verified: VerifiedTimeStamp }> {
  const nonce = randomBytes(8);
  const request = buildTimeStampRequest(digest, { nonce, policy: options.policy, certReq: true });
  let response: Response;
  try {
    response = await fetch(options.url, {
      method: "POST",
      headers: { "content-type": "application/timestamp-query", accept: "application/timestamp-reply" },
      body: new Uint8Array(request),
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
    });
  } catch (error) {
    throw new Error(`could not reach the time-stamping authority at ${safeOrigin(options.url)}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const body = await readCapped(response);
  if (!response.ok) throw new Error(`the time-stamping authority answered ${response.status}`);
  let parsed: TimeStampResponse;
  try {
    parsed = parseTimeStampResponse(body);
  } catch (error) {
    throw new Error(`the time-stamping authority's answer does not parse: ${(error as Error).message}`);
  }
  if (parsed.status !== 0 && parsed.status !== 1) throw new Error(`the time-stamping authority refused the request (status ${parsed.status}${parsed.statusText ? `: ${parsed.statusText}` : ""})`);
  if (parsed.token === undefined) throw new Error("the time-stamping authority granted the request but sent no token");
  const verified = verifyTimeStampToken(parsed.token, { digest, trusted: options.trusted, nonce });
  if (!verified.ok) throw new Error(`the time-stamping authority's token does not verify: ${verified.reason}`);
  return { token: parsed.token, verified };
}

function safeOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "(unparsable URL)";
  }
}

async function readCapped(response: Response): Promise<Buffer> {
  if (response.body === null) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_TSA_RESPONSE_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new Error(`the time-stamping authority's answer is larger than ${MAX_TSA_RESPONSE_BYTES} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

// --- the anchors file -------------------------------------------------------------------

/**
 * One line of the anchors file: which chain position was anchored, its hash, and the token.
 *
 * @experimental
 */
export interface OperatorLogAnchorRecord {
  /** The anchored entry's `seq`. */
  seq: number;
  /** The anchored entry's `hash`: the chain head when it was anchored. */
  head: string;
  /** The authority's time, ISO-8601. */
  genTime: string;
  /** The authority's URL, for the reader's information. Not verified. */
  tsa: string;
  /** The TimeStampToken, base64 DER. */
  token: string;
}

/**
 * Where the anchors for a live operator log file are kept: beside it.
 *
 * @experimental
 */
export function anchorsPathFor(oplogPath: string): string {
  return `${oplogPath}.anchors`;
}

/**
 * Appends one anchor. Synchronous, like the log it anchors.
 *
 * @experimental
 */
export function appendAnchor(path: string, record: OperatorLogAnchorRecord): void {
  appendFileSync(path, `${JSON.stringify(record)}\n`, { mode: 0o600 });
}

/**
 * Reads an anchors file. A missing file is no anchors; a line that does not parse is reported,
 * not skipped, since an anchors file somebody edited is itself a finding.
 *
 * @experimental
 */
export function readAnchors(path: string): { anchors: OperatorLogAnchorRecord[]; problems: Array<{ line: number; reason: string }> } {
  let size: number;
  try {
    size = statSync(path).size;
  } catch {
    return { anchors: [], problems: [] };
  }
  if (size > MAX_ANCHORS_FILE_BYTES) return { anchors: [], problems: [{ line: 0, reason: `the anchors file is larger than ${MAX_ANCHORS_FILE_BYTES} bytes` }] };
  const anchors: OperatorLogAnchorRecord[] = [];
  const problems: Array<{ line: number; reason: string }> = [];
  const lines = readFileSync(path, "utf8").split("\n");
  lines.forEach((line, index) => {
    if (line === "") return;
    try {
      const value = JSON.parse(line) as Partial<OperatorLogAnchorRecord> | null;
      if (value === null || typeof value !== "object" || typeof value.seq !== "number" || typeof value.head !== "string" || !/^[0-9a-f]{64}$/.test(value.head) || typeof value.token !== "string") {
        problems.push({ line: index + 1, reason: "not an anchor record" });
        return;
      }
      anchors.push({ seq: value.seq, head: value.head, genTime: String(value.genTime ?? ""), tsa: String(value.tsa ?? ""), token: value.token });
    } catch {
      problems.push({ line: index + 1, reason: "not JSON" });
    }
  });
  return { anchors, problems };
}

/**
 * What `verifyAnchors` found.
 *
 * @experimental
 */
export interface AnchorVerification {
  ok: boolean;
  /** Anchors whose token verified and whose position in the chain holds the anchored hash. */
  verified: number;
  /** Anchors for positions not in the files given (rotated away): their tokens verified, the chain could not be compared. */
  outside: number;
  /** The newest verified anchor. */
  latest?: { seq: number; genTime: string };
  problems: Array<{ seq: number | undefined; line: number; reason: string }>;
}

/**
 * Checks every anchor against the chain: each token must verify for its head, and where the
 * chain holds that position, the entry there must carry that hash. A chain ending before the
 * newest anchored position was cut short.
 *
 * @experimental
 */
export function verifyAnchors(
  path: string,
  chain: { hashes: ReadonlyMap<number, string>; lastSeq: number | undefined },
  trusted: string | Buffer | readonly X509Certificate[],
): AnchorVerification {
  const { anchors, problems: lineProblems } = readAnchors(path);
  const result: AnchorVerification = { ok: true, verified: 0, outside: 0, problems: lineProblems.map((p) => ({ seq: undefined, ...p })) };
  let certs: readonly X509Certificate[];
  try {
    certs = Array.isArray(trusted) ? (trusted as readonly X509Certificate[]) : parsePemBundle(trusted as string | Buffer);
  } catch (error) {
    result.problems.push({ seq: undefined, line: 0, reason: `the trusted bundle does not parse: ${(error as Error).message}` });
    result.ok = false;
    return result;
  }
  anchors.forEach((anchor, index) => {
    const line = index + 1;
    const check = verifyTimeStampToken(Buffer.from(anchor.token, "base64"), { digest: Buffer.from(anchor.head, "hex"), trusted: certs });
    if (!check.ok) {
      result.problems.push({ seq: anchor.seq, line, reason: check.reason });
      return;
    }
    const held = chain.hashes.get(anchor.seq);
    if (held === undefined) {
      if (chain.lastSeq !== undefined && anchor.seq > chain.lastSeq) {
        result.problems.push({ seq: anchor.seq, line, reason: `anchored at seq ${anchor.seq} on ${check.genTime}, but the chain ends at seq ${chain.lastSeq}: entries were cut off the end` });
        return;
      }
      result.outside += 1;
    } else if (held !== anchor.head) {
      result.problems.push({ seq: anchor.seq, line, reason: `the entry at seq ${anchor.seq} no longer carries the hash anchored on ${check.genTime}: the chain was rewritten` });
      return;
    } else {
      result.verified += 1;
    }
    if (result.latest === undefined || anchor.seq > result.latest.seq) result.latest = { seq: anchor.seq, genTime: check.genTime };
  });
  result.ok = result.problems.length === 0;
  return result;
}

// --- periodic anchoring -----------------------------------------------------------------

/**
 * The chain an anchor reads: its head and position. `FileOperatorLog` fits.
 *
 * @experimental
 */
export interface AnchorableLog {
  readonly path: string;
  readonly chainHead: string;
  readonly chainSeq: number;
}

/** @experimental */
export interface OperatorLogAnchorOptions {
  log: AnchorableLog;
  tsaUrl: string;
  /** The CA bundle the authority's certificate chains to, PEM. */
  trusted: string | Buffer;
  /** Seconds between anchors. 0 anchors only on demand. */
  intervalSeconds: number;
  policy?: string | undefined;
  timeoutMs?: number;
  /** Where anchors are written. Default beside the log (`anchorsPathFor`). */
  anchorsPath?: string;
  onAnchor?: (record: OperatorLogAnchorRecord) => void;
  onError?: (error: Error) => void;
  clock?: Clock;
}

/**
 * Anchors a live operator log on a timer.
 *
 * A tick with nothing new since the last anchor sends nothing: the head it would anchor is
 * already anchored. Ticks never overlap, and a failure is reported and counted and retried on
 * the next tick; nothing here touches the request path.
 *
 * @experimental
 */
export class OperatorLogAnchor {
  private readonly options: OperatorLogAnchorOptions;
  private readonly trusted: X509Certificate[];
  readonly anchorsPath: string;
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<OperatorLogAnchorRecord | undefined> | undefined;
  private lastHead: string | undefined;
  private okCount = 0;
  private failedCount = 0;
  private lastSuccessMs: number | undefined;

  constructor(options: OperatorLogAnchorOptions) {
    this.options = options;
    this.trusted = parsePemBundle(options.trusted);
    if (this.trusted.length === 0) throw new Error("operator log anchoring: the CA bundle holds no certificate");
    this.anchorsPath = options.anchorsPath ?? anchorsPathFor(options.log.path);
    // Resuming: the newest anchor already written is not sent again after a restart.
    const { anchors } = readAnchors(this.anchorsPath);
    this.lastHead = anchors[anchors.length - 1]?.head;
  }

  /** Anchors that succeeded and failed, and when the last success was, for `/metrics`. */
  get counters(): { ok: number; failed: number; lastSuccessSeconds: number | undefined } {
    return { ok: this.okCount, failed: this.failedCount, lastSuccessSeconds: this.lastSuccessMs === undefined ? undefined : Math.floor(this.lastSuccessMs / 1000) };
  }

  start(): void {
    if (this.timer !== undefined || this.options.intervalSeconds <= 0) return;
    this.timer = setInterval(() => void this.anchorNow().catch(() => undefined), this.options.intervalSeconds * 1000);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }

  /**
   * Anchors the current head now, unless it is already anchored or the chain is empty.
   * Resolves to the record written, or undefined when there was nothing to do. Rejects on
   * failure, after reporting it through `onError`.
   */
  anchorNow(): Promise<OperatorLogAnchorRecord | undefined> {
    this.running ??= this.anchorOnce().finally(() => {
      this.running = undefined;
    });
    return this.running;
  }

  private async anchorOnce(): Promise<OperatorLogAnchorRecord | undefined> {
    const head = this.options.log.chainHead;
    const seq = this.options.log.chainSeq;
    if (seq === 0 || head === this.lastHead) return undefined;
    try {
      const { token, verified } = await requestTimestamp(Buffer.from(head, "hex"), {
        url: this.options.tsaUrl,
        trusted: this.trusted,
        policy: this.options.policy,
        ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
      });
      const record: OperatorLogAnchorRecord = { seq, head, genTime: verified.genTime, tsa: this.options.tsaUrl, token: token.toString("base64") };
      appendAnchor(this.anchorsPath, record);
      this.lastHead = head;
      this.okCount += 1;
      this.lastSuccessMs = (this.options.clock ?? systemClock).now();
      this.options.onAnchor?.(record);
      return record;
    } catch (error) {
      this.failedCount += 1;
      const err = error instanceof Error ? error : new Error(String(error));
      this.options.onError?.(err);
      throw err;
    }
  }
}
