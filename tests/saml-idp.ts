import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { canonicalize, parseXml, descendants, attr, type XmlElement } from "../src/dashboard/xml.js";

/**
 * A SAML identity provider that lives in the tests: keys and a self-signed certificate made at
 * test time with `node:crypto` (no private key is checked in), and responses signed the way
 * authentik, Keycloak, Entra ID and Okta sign them (enveloped, Exclusive C14N, SHA-256).
 */

export const SAML_P = "urn:oasis:names:tc:SAML:2.0:protocol";
export const SAML_A = "urn:oasis:names:tc:SAML:2.0:assertion";
export const DS = "http://www.w3.org/2000/09/xmldsig#";
export const EXC = "http://www.w3.org/2001/10/xml-exc-c14n#";
export const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
export const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
export const ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
export const RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
export const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
export const SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1";

// --- a minimal DER writer, for one self-signed certificate ------------------------------------

function length(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let value = n; value > 0; value >>= 8) bytes.unshift(value & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, content: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), length(content.length), content]);
const seq = (...parts: Buffer[]): Buffer => tlv(0x30, Buffer.concat(parts));
const set = (...parts: Buffer[]): Buffer => tlv(0x31, Buffer.concat(parts));
const integer = (n: number): Buffer => tlv(0x02, Buffer.from([n]));
const nul = (): Buffer => Buffer.from([0x05, 0x00]);
const utf8 = (text: string): Buffer => tlv(0x0c, Buffer.from(text, "utf8"));
const utcTime = (date: Date): Buffer => tlv(0x17, Buffer.from(`${date.toISOString().slice(2, 19).replace(/[-:T]/g, "")}Z`, "ascii"));
function oid(dotted: string): Buffer {
  const parts = dotted.split(".").map(Number);
  const bytes = [40 * parts[0]! + parts[1]!];
  for (const part of parts.slice(2)) {
    const chunk: number[] = [];
    let value = part;
    do {
      chunk.unshift(value & 0x7f);
      value >>= 7;
    } while (value > 0);
    for (let index = 0; index < chunk.length - 1; index += 1) chunk[index]! |= 0x80;
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
}

export interface TestKey {
  type: "rsa" | "ec";
  privateKey: KeyObject;
  /** The self-signed certificate, PEM. */
  pem: string;
  /** The same certificate as metadata carries it: bare base64 DER. */
  base64: string;
}

export function makeTestKey(type: "rsa" | "ec" = "rsa", bits = 2048): TestKey {
  const pair = type === "ec" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("rsa", { modulusLength: bits });
  const algorithm = type === "ec" ? seq(oid("1.2.840.10045.4.3.2")) : seq(oid("1.2.840.113549.1.1.11"), nul());
  const name = seq(set(seq(oid("2.5.4.3"), utf8("test identity provider"))));
  const tbs = seq(
    tlv(0xa0, integer(2)),
    integer(7),
    algorithm,
    name,
    seq(utcTime(new Date("2026-01-01T00:00:00Z")), utcTime(new Date("2036-01-01T00:00:00Z"))),
    name,
    pair.publicKey.export({ type: "spki", format: "der" }),
  );
  const signature = sign("sha256", tbs, pair.privateKey);
  const der = seq(tbs, algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const base64 = der.toString("base64");
  const pem = `-----BEGIN CERTIFICATE-----\n${base64.replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`;
  return { type, privateKey: pair.privateKey, pem, base64 };
}

// --- responses ------------------------------------------------------------------------------

export interface ResponseOptions {
  requestId: string;
  idpEntityId?: string;
  acsUrl?: string;
  audience?: string;
  nameId?: string;
  /** Attribute name → values. */
  attributes?: Record<string, string[]>;
  /** Epoch ms. */
  now: number;
  notOnOrAfterMs?: number;
  notBeforeMs?: number;
  recipient?: string;
  destination?: string | null;
  inResponseTo?: string;
  status?: string;
  responseId?: string;
  assertionId?: string;
  sessionNotOnOrAfter?: number;
  /** Write AttributeValue with xsi:type="xs:string", as Okta and Entra do. */
  typedValues?: boolean;
}

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** An assertion, unsigned, as the identity provider would write it inside a Response. */
export function assertionXml(o: ResponseOptions): string {
  const notOnOrAfter = iso(o.now + (o.notOnOrAfterMs ?? 5 * 60_000));
  const notBefore = iso(o.now + (o.notBeforeMs ?? -60_000));
  const acs = o.acsUrl ?? "http://127.0.0.1/auth/saml/acs";
  const attributes = Object.entries(o.attributes ?? { email: ["alice@example.com"], groups: ["hp-admins"] })
    .map(
      ([name, values]) =>
        `<saml:Attribute Name="${name}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">${values
          .map((value) => (o.typedValues ? `<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">${value}</saml:AttributeValue>` : `<saml:AttributeValue>${value}</saml:AttributeValue>`))
          .join("")}</saml:Attribute>`,
    )
    .join("");
  return (
    `<saml:Assertion Version="2.0" ID="${o.assertionId ?? "_a1"}" IssueInstant="${iso(o.now)}">` +
    `<saml:Issuer>${o.idpEntityId ?? "https://idp.example.test/metadata"}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${o.nameId ?? "alice@example.com"}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="${o.inResponseTo ?? o.requestId}" NotOnOrAfter="${notOnOrAfter}" Recipient="${o.recipient ?? acs}"/></saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>${o.audience ?? "https://hackerpot.example.test/saml"}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${iso(o.now)}" SessionIndex="_s1"${o.sessionNotOnOrAfter !== undefined ? ` SessionNotOnOrAfter="${iso(o.sessionNotOnOrAfter)}"` : ""}><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>${attributes}</saml:AttributeStatement>` +
    "</saml:Assertion>"
  );
}

/** A Response around `inner` (an assertion, signed or not). */
export function responseXml(o: ResponseOptions, inner: string): string {
  const acs = o.acsUrl ?? "http://127.0.0.1/auth/saml/acs";
  const destination = o.destination === null ? "" : ` Destination="${o.destination ?? acs}"`;
  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n<samlp:Response xmlns:samlp="${SAML_P}" xmlns:saml="${SAML_A}" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="${o.responseId ?? "_r1"}" Version="2.0" IssueInstant="${iso(o.now)}"${destination} InResponseTo="${o.inResponseTo ?? o.requestId}">` +
    `<saml:Issuer>${o.idpEntityId ?? "https://idp.example.test/metadata"}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="${o.status ?? "urn:oasis:names:tc:SAML:2.0:status:Success"}"/></samlp:Status>` +
    inner +
    "</samlp:Response>"
  );
}

export interface SignOptions {
  signatureAlgorithm?: string;
  digestAlgorithm?: string;
  /** The Reference URI; default `#<id>`. */
  uri?: string;
  inclusivePrefixes?: string;
  /** Change the digested text, for a digest that must not match. */
  tamperDigest?: boolean;
}

/** The SignedInfo, written already in its canonical form (with the ds declaration it gets there). */
export function signedInfoXml(uri: string, digest: string, o: SignOptions, signatureAlgorithm: string): string {
  const inclusive = o.inclusivePrefixes !== undefined ? `<ec:InclusiveNamespaces xmlns:ec="${EXC}" PrefixList="${o.inclusivePrefixes}"></ec:InclusiveNamespaces>` : "";
  return (
    `<ds:SignedInfo xmlns:ds="${DS}"><ds:CanonicalizationMethod Algorithm="${EXC}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="${signatureAlgorithm}"></ds:SignatureMethod>` +
    `<ds:Reference URI="${uri}"><ds:Transforms><ds:Transform Algorithm="${ENVELOPED}"></ds:Transform><ds:Transform Algorithm="${EXC}">${inclusive}</ds:Transform></ds:Transforms>` +
    `<ds:DigestMethod Algorithm="${o.digestAlgorithm ?? SHA256}"></ds:DigestMethod><ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`
  );
}

/**
 * Signs the element with `ID="<id>"` in `xml` and puts the Signature right after its Issuer,
 * where the SAML schema has it. The digest is over the element's canonical form, as computed by
 * the canonicalizer under test; `canonicalForm` in the tests checks that form independently.
 */
export function signElement(xml: string, id: string, key: TestKey, o: SignOptions = {}): string {
  // A bare assertion is signed in the namespace context the Response gives it; Exclusive C14N
  // makes the result the same wherever the element ends up.
  const wrapped = xml.startsWith("<saml:Assertion") ? `<w xmlns:samlp="${SAML_P}" xmlns:saml="${SAML_A}" xmlns:xs="http://www.w3.org/2001/XMLSchema">${xml}</w>` : xml;
  const root = parseXml(wrapped);
  const element = descendants(root).find((candidate) => attr(candidate, "ID") === id) as XmlElement;
  const inclusive = o.inclusivePrefixes?.split(" ").filter((prefix) => prefix !== "") ?? [];
  let canonical = canonicalize(element, { inclusivePrefixes: inclusive });
  if (o.tamperDigest) canonical += " ";
  const hash = (o.digestAlgorithm ?? SHA256) === SHA1 ? "sha1" : "sha256";
  const digest = createHash(hash).update(canonical).digest("base64");
  const signatureAlgorithm = o.signatureAlgorithm ?? (key.type === "ec" ? ECDSA_SHA256 : RSA_SHA256);
  const info = signedInfoXml(o.uri ?? `#${id}`, digest, o, signatureAlgorithm);
  const signHash = signatureAlgorithm === RSA_SHA1 ? "sha1" : "sha256";
  const value = (key.type === "ec" ? sign(signHash, Buffer.from(info), { key: key.privateKey, dsaEncoding: "ieee-p1363" }) : sign(signHash, Buffer.from(info), key.privateKey)).toString("base64");
  // In the document the SignedInfo inherits ds from the Signature, so its own declaration goes.
  const signature = `<ds:Signature xmlns:ds="${DS}">${info.replace(` xmlns:ds="${DS}"`, "")}<ds:SignatureValue>${value.replace(/.{76}/g, "$&\n")}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${key.base64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`;
  const start = xml.indexOf(`ID="${id}"`);
  const issuerEnd = xml.indexOf("</saml:Issuer>", start) + "</saml:Issuer>".length;
  return xml.slice(0, issuerEnd) + signature + xml.slice(issuerEnd);
}

export const encode = (xml: string): string => Buffer.from(xml, "utf8").toString("base64");

/** The AuthnRequest a login redirect carries, inflated. */
export function readAuthnRequest(location: string): { xml: string; id: string; relayState: string; url: URL } {
  const url = new URL(location);
  const xml = inflateRawSync(Buffer.from(url.searchParams.get("SAMLRequest") ?? "", "base64")).toString("utf8");
  const id = /\bID="([^"]+)"/.exec(xml)?.[1] ?? "";
  return { xml, id, relayState: url.searchParams.get("RelayState") ?? "", url };
}

/** Metadata for the test provider. */
export function idpMetadataXml(entityId: string, ssoUrl: string, keys: TestKey[]): string {
  return (
    `<?xml version="1.0"?>\n<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="${DS}" entityID="${entityId}">` +
    `<md:IDPSSODescriptor protocolSupportEnumeration="${SAML_P}">` +
    keys.map((key) => `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\n${key.base64.replace(/.{64}/g, "$&\n")}\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`).join("") +
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${ssoUrl}/post"/>` +
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${ssoUrl}"/>` +
    "</md:IDPSSODescriptor></md:EntityDescriptor>\n"
  );
}
