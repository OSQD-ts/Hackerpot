import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { children, encode, encodeInteger, encodeNull, encodeOctetString, encodeOid, encodeSequence, encodeSet, parseDer } from "../src/internal/der.js";
import { OID } from "../src/oplog-anchor.js";
import { hasOpenssl } from "./tls-fixtures.js";

/**
 * A throwaway time-stamping authority for the anchoring tests, made at test time.
 *
 * Certificates come from `openssl` (as in tls-fixtures.ts: nothing committed, nothing that
 * expires in somebody's CI years from now). Tokens are built by hand here with the project's
 * own DER writer and signed with `node:crypto`, so a test can change any one field and see the
 * verifier refuse it; `openssl ts -reply` makes a second kind, so the verifier is also checked
 * against an implementation it did not write.
 */

export { hasOpenssl };

export interface TsaFixtures {
  dir: string;
  /** PEM of the CA the authority chains to: what `ca_file` would hold. */
  caPem: Buffer;
  caPath: string;
  /** A CA nobody configured. */
  otherCaPem: Buffer;
  tsaCertPem: Buffer;
  tsaCertDer: Buffer;
  tsaKeyPem: Buffer;
  /** A certificate from the same CA without the time-stamping key usage. */
  plainCertPem: Buffer;
  plainKeyPem: Buffer;
  cleanup(): void;
}

function openssl(dir: string, args: string[]): void {
  execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
}

const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];

export function makeTsaFixtures(): TsaFixtures {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-tsa-"));
  const ca = (name: string): void => openssl(dir, ["req", "-x509", ...EC, "-keyout", `${name}.key`, "-out", `${name}.pem`, "-days", "2", "-subj", `/CN=${name}`]);
  const leaf = (name: string, ext: string): void => {
    writeFileSync(join(dir, `${name}.ext`), ext);
    openssl(dir, ["req", ...EC, "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`]);
    openssl(dir, ["x509", "-req", "-in", `${name}.csr`, "-CA", "test-tsa-ca.pem", "-CAkey", "test-tsa-ca.key", "-CAcreateserial", "-out", `${name}.pem`, "-days", "2", "-extfile", `${name}.ext`]);
  };
  ca("test-tsa-ca");
  ca("other-ca");
  leaf("tsa", "extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n");
  leaf("plain", "extendedKeyUsage=serverAuth\n");
  const tsaCertPem = readFileSync(join(dir, "tsa.pem"));
  const tsaCertDer = Buffer.from(
    tsaCertPem
      .toString("utf8")
      .replace(/-----[^-]+-----/g, "")
      .replace(/\s+/g, ""),
    "base64",
  );
  return {
    dir,
    caPem: readFileSync(join(dir, "test-tsa-ca.pem")),
    caPath: join(dir, "test-tsa-ca.pem"),
    otherCaPem: readFileSync(join(dir, "other-ca.pem")),
    tsaCertPem,
    tsaCertDer,
    tsaKeyPem: readFileSync(join(dir, "tsa.key")),
    plainCertPem: readFileSync(join(dir, "plain.pem")),
    plainKeyPem: readFileSync(join(dir, "plain.key")),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

const pemToDer = (pem: Buffer): Buffer =>
  Buffer.from(
    pem
      .toString("utf8")
      .replace(/-----[^-]+-----/g, "")
      .replace(/\s+/g, ""),
    "base64",
  );

export interface TokenOptions {
  digest: Buffer;
  certPem: Buffer;
  keyPem: Buffer;
  nonce?: Buffer;
  genTime?: Date;
  /** Change the TSTInfo after signing it: the messageDigest no longer matches. */
  tamperContent?: boolean;
  /** Leave the signing-certificate attribute out. */
  omitEss?: boolean;
  /** Put the wrong value in the contentType attribute. */
  wrongContentType?: boolean;
  /** Leave the certificate out of the token. */
  omitCertificate?: boolean;
  /** Flip a bit in the signature. */
  badSignature?: boolean;
}

const generalizedTime = (at: Date): Buffer => encode(0x18, Buffer.from(at.toISOString().replace(/[-:T]/g, "").replace(/\.\d+Z$/, "Z"), "latin1"));

/** A TimeStampToken (ContentInfo) built field by field. */
export function buildToken(options: TokenOptions): Buffer {
  const certDer = pemToDer(options.certPem);
  const tbs = children(children(parseDer(certDer))[0]!);
  const hasVersion = tbs[0]!.tag === 0xa0;
  const serialNode = tbs[hasVersion ? 1 : 0]!;
  const issuerNode = tbs[hasVersion ? 3 : 2]!;
  const tstParts = [
    encodeInteger(1),
    encodeOid("1.2.3.4.1"),
    encodeSequence(encodeSequence(encodeOid(OID.sha256), encodeNull()), encodeOctetString(options.digest)),
    encodeInteger(Buffer.from("0a1b2c", "hex")),
    generalizedTime(options.genTime ?? new Date()),
  ];
  if (options.nonce !== undefined) tstParts.push(encodeInteger(options.nonce));
  const tstInfo = encodeSequence(...tstParts);
  const attrs = [
    encodeSequence(encodeOid(OID.contentType), encodeSet(encodeOid(options.wrongContentType ? "1.2.840.113549.1.7.1" : OID.tstInfo))),
    encodeSequence(encodeOid(OID.messageDigest), encodeSet(encodeOctetString(createHash("sha256").update(tstInfo).digest()))),
  ];
  if (!options.omitEss) {
    const essCertIdV2 = encodeSequence(encodeOctetString(createHash("sha256").update(certDer).digest()));
    attrs.push(encodeSequence(encodeOid(OID.signingCertificateV2), encodeSet(encodeSequence(encodeSequence(essCertIdV2)))));
  }
  const toSign = encode(0x31, ...attrs);
  const signature = sign("sha256", toSign, createPrivateKey(options.keyPem));
  if (options.badSignature) signature[signature.length - 1]! ^= 0x01;
  const signerInfo = encodeSequence(
    encodeInteger(1),
    encodeSequence(Buffer.from(issuerNode.raw), Buffer.from(serialNode.raw)),
    encodeSequence(encodeOid(OID.sha256), encodeNull()),
    encode(0xa0, ...attrs),
    encodeSequence(encodeOid(OID.ecdsaWithSHA256)),
    encodeOctetString(signature),
  );
  const content = options.tamperContent ? Buffer.from(tstInfo.toString("hex").replace(/0a1b2c/, "0a1b2d"), "hex") : tstInfo;
  const signedData = encodeSequence(
    encodeInteger(3),
    encodeSet(encodeSequence(encodeOid(OID.sha256), encodeNull())),
    encodeSequence(encodeOid(OID.tstInfo), encode(0xa0, encodeOctetString(content))),
    ...(options.omitCertificate ? [] : [encode(0xa0, certDer)]),
    encodeSet(signerInfo),
  );
  return encodeSequence(encodeOid(OID.signedData), encode(0xa0, signedData));
}

/** A TimeStampResp around a token, or a refusal with a status and text. */
export function buildResponse(token: Buffer | undefined, status = 0, text?: string): Buffer {
  const statusInfo = encodeSequence(encodeInteger(status), ...(text !== undefined ? [encodeSequence(encode(0x0c, Buffer.from(text, "utf8")))] : []));
  return encodeSequence(statusInfo, ...(token !== undefined ? [token] : []));
}

/** The digest and nonce out of a TimeStampReq, as a test authority reads them. */
export function readRequest(der: Buffer): { digest: Buffer; nonce: Buffer | undefined } {
  const parts = children(parseDer(der));
  const imprint = children(parts[1]!);
  const nonce = parts.slice(2).find((node) => node.tag === 0x02);
  return { digest: Buffer.from(imprint[1]!.value), nonce: nonce === undefined ? undefined : Buffer.from(nonce.value) };
}

/** A real token from `openssl ts -reply`, for the same digest. */
export function opensslToken(fixtures: TsaFixtures, digest: Buffer): Buffer {
  const dir = fixtures.dir;
  writeFileSync(
    join(dir, "tsa.cnf"),
    [
      "[ tsa ]",
      "default_tsa = tsa_config",
      "[ tsa_config ]",
      `dir = ${dir}`,
      "serial = $dir/tsaserial",
      "signer_digest = sha256",
      "default_policy = 1.2.3.4.1",
      "digests = sha256",
      "ess_cert_id_alg = sha256",
      "accuracy = secs:1",
      "ordering = no",
      "tsa_name = no",
      "ess_cert_id_chain = no",
      "",
    ].join("\n"),
  );
  writeFileSync(join(dir, "tsaserial"), "01\n");
  openssl(dir, ["ts", "-query", "-digest", digest.toString("hex"), "-sha256", "-cert", "-out", "req.tsq"]);
  openssl(dir, ["ts", "-reply", "-config", "tsa.cnf", "-queryfile", "req.tsq", "-signer", "tsa.pem", "-inkey", "tsa.key", "-out", "resp.tsr"]);
  return readFileSync(join(dir, "resp.tsr"));
}
