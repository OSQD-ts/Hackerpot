import { createHash, createPublicKey, randomBytes, verify as verifySignature, X509Certificate, type KeyObject } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { systemClock, type Clock } from "../internal/clock.js";
import { constantTimeEqual } from "./oidc.js";
import { isRole } from "./roles.js";
import type { DashboardRole, DashboardRoleMap, DashboardSamlOptions, DashboardTenantMap } from "./types.js";
import { attr, canonicalize, childrenOf, descendants, elementChildren, parseXml, textOf, XmlError, type XmlElement } from "./xml.js";

/**
 * SAML 2.0 for the dashboard: the service-provider half of SP-initiated Web Browser SSO, with
 * `node:crypto`, `node:zlib` and the global `fetch` and nothing else.
 *
 * No SAML or XML-DSig library, for the reasons `oidc.ts` has none, and one more: the history
 * of SAML libraries is a history of signature wrapping, where the code that checks a signature
 * and the code that reads the identity look at two different elements. Here they cannot,
 * because there is one function that does both on one node object. What is checked, and why:
 *
 * - **The signature is verified against the configured certificates only**, never a key the
 *   message carries in its own KeyInfo. Exclusive C14N, RSA-SHA256 or ECDSA-SHA256, a SHA-256
 *   digest, the enveloped-signature transform; anything else, SHA-1 above all, is refused.
 * - **Wrapping:** the signature must be a direct child of the Response or of the Assertion, its
 *   single Reference must name that parent's `ID`, no two elements may share an `ID`, and the
 *   document must hold exactly one Assertion, a direct child of the Response. The identity is
 *   then read from that same parsed element, not looked up again by ID or by path.
 * - **Binding to this sign-in:** `InResponseTo` must be the ID of a request this dashboard sent
 *   to this browser, which is forgotten when used, so a response cannot be replayed, and
 *   IdP-initiated sign-in (no request to answer) is refused. Assertion IDs are remembered too.
 * - **Addressing:** Destination (required when the Response is signed), every bearer
 *   SubjectConfirmation's Recipient, and the Audience, against this dashboard's own values.
 * - **Time:** Conditions and SubjectConfirmationData windows with a small skew; a session never
 *   outlives the assertion's SessionNotOnOrAfter.
 * - **Encrypted assertions are refused**, with a message saying so. Decrypting them needs the
 *   dashboard to hold a private key and an XML-Enc implementation, and TLS to the dashboard
 *   already keeps the assertion from the network; see docs/operations/single-sign-on.md.
 * - **The XML itself** is read by `xml.ts`, which has no DTDs and no entities, and is bounded.
 */

export const SAML_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
export const SAML_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
export const SAML_METADATA_NS = "urn:oasis:names:tc:SAML:2.0:metadata";
export const XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
/** The signature algorithms accepted. Both are SHA-256; nothing on SHA-1 is. */
export const SAML_SIGNATURE_ALGORITHMS = {
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "rsa",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": "ec",
} as const;
const SHA1_URIS = new Set(["http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2000/09/xmldsig#dsa-sha1", "http://www.w3.org/2000/09/xmldsig#sha1", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"]);
const BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
const HTTP_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const HTTP_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/** Longest base64 `SAMLResponse` accepted, in characters. */
export const MAX_SAML_RESPONSE_CHARS = 384 * 1024;
/** Most bytes read from a metadata URL. Federation aggregates are larger; one entity's metadata is a few kilobytes. */
const MAX_METADATA_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 10_000;
/** Most signing certificates kept from metadata or configuration. */
const MAX_CERTIFICATES = 16;
/** Most values one attribute contributes, and the longest value kept. */
const MAX_ATTRIBUTE_VALUES = 256;
const MAX_ATTRIBUTE_CHARS = 1024;
/** Most attributes read from one assertion. */
const MAX_ATTRIBUTES = 128;
/** The skew may not be set past this: a window of minutes is clock drift, a window of hours is a replay allowance. */
export const MAX_SAML_CLOCK_SKEW_MS = 5 * 60_000;
const MIN_RSA_BITS = 2048;

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export class SamlError extends Error {
  /** A short, fixed reason for metrics: `signature`, `audience`, `replay`, `expired`, ... */
  constructor(
    message: string,
    readonly code: string = "invalid",
  ) {
    super(message);
    this.name = "SamlError";
  }
}

/** The options with every default applied. */
export interface ResolvedSaml {
  idpMetadataUrl: string;
  idpMetadataXml: string;
  idpEntityId: string;
  idpSsoUrl: string;
  idpCertificates: string[];
  spEntityId: string;
  acsUrl: string;
  nameAttribute: string;
  emailAttribute: string;
  groupsAttribute: string;
  nameIdFormat: string;
  roles: DashboardRoleMap;
  defaultRole: DashboardRole | "none";
  tenants: DashboardTenantMap | undefined;
  wantAssertionsSigned: boolean;
  sessionIdleMs: number;
  sessionMaxMs: number;
  maxSessions: number;
  clockSkewMs: number;
  metadataTtlMs: number;
  /** Whether the cookies can be `Secure` with a `__Host-` name (the ACS URL is https). */
  secure: boolean;
}

function parseUrl(value: unknown): URL | undefined {
  if (typeof value !== "string" || value === "") return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url : undefined;
  } catch {
    return undefined;
  }
}

function secureOrLoopback(url: URL): boolean {
  return url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname));
}

/** Validates and fills in the options; the problem as a sentence rather than a throw. */
export function resolveSaml(options: DashboardSamlOptions): ResolvedSaml | string {
  if (typeof options.spEntityId !== "string" || options.spEntityId === "" || options.spEntityId.length > 1024) return "`auth.saml.spEntityId` is required: the entity id this dashboard is registered under at the identity provider.";
  const acs = parseUrl(options.acsUrl);
  if (acs === undefined) return "`auth.saml.acsUrl` must be an absolute URL ending in /auth/saml/acs.";
  if (!secureOrLoopback(acs)) return "`auth.saml.acsUrl` must use https, or http on a loopback host: the assertion and the session cookie would otherwise cross the network in the clear.";
  if (!acs.pathname.endsWith("/auth/saml/acs") || acs.search !== "" || acs.hash !== "") return "`auth.saml.acsUrl` must be this dashboard's <base>/auth/saml/acs, as a browser reaches it, with no query.";
  const metadataUrl = options.idpMetadataUrl ?? "";
  const metadataXml = options.idpMetadataXml ?? "";
  if (metadataUrl !== "" && metadataXml !== "") return "`auth.saml.idpMetadataUrl` and `idpMetadataXml` are two sources for one thing; give one.";
  if (metadataUrl !== "") {
    const url = parseUrl(metadataUrl);
    if (url === undefined || !secureOrLoopback(url)) return "`auth.saml.idpMetadataUrl` must be an https URL: the identity provider's signing certificates come from it, and over plain http anybody on the path could substitute their own.";
  }
  const certificates = [...(options.idpCertificates ?? [])];
  if (certificates.length > MAX_CERTIFICATES) return `\`auth.saml.idpCertificates\` lists more than ${MAX_CERTIFICATES} certificates.`;
  for (const pem of certificates) {
    const problem = certificateProblem(pem);
    if (problem !== undefined) return `\`auth.saml.idpCertificates\`: ${problem}.`;
  }
  if (metadataUrl === "" && metadataXml === "") {
    if (!options.idpEntityId || !options.idpSsoUrl || certificates.length === 0) return "`auth.saml` needs the identity provider's metadata (`idpMetadataUrl` or `idpMetadataXml`), or all of `idpEntityId`, `idpSsoUrl` and `idpCertificates`.";
  }
  if (options.idpSsoUrl !== undefined && options.idpSsoUrl !== "") {
    const sso = parseUrl(options.idpSsoUrl);
    if (sso === undefined || !secureOrLoopback(sso)) return "`auth.saml.idpSsoUrl` must be an https URL.";
  }
  if (metadataXml !== "") {
    try {
      readMetadata(metadataXml, options.idpEntityId ?? "");
    } catch (error) {
      return `\`auth.saml.idpMetadataXml\`: ${error instanceof Error ? error.message : String(error)}.`;
    }
  }
  const defaultRole = options.defaultRole ?? "none";
  if (defaultRole !== "none" && !isRole(defaultRole)) return '`auth.saml.defaultRole` must be "viewer", "analyst", "admin" or "none".';
  const sessionIdleMs = options.sessionIdleMs ?? 30 * 60_000;
  const sessionMaxMs = options.sessionMaxMs ?? 12 * 60 * 60_000;
  const maxSessions = options.maxSessions ?? 1000;
  if (!(sessionIdleMs > 0) || !(sessionMaxMs > 0)) return "`auth.saml.sessionIdleMs` and `sessionMaxMs` must be greater than 0.";
  if (!Number.isInteger(maxSessions) || maxSessions < 1) return "`auth.saml.maxSessions` must be a whole number of at least 1.";
  const clockSkewMs = options.clockSkewMs ?? 60_000;
  if (!(clockSkewMs >= 0) || clockSkewMs > MAX_SAML_CLOCK_SKEW_MS) return `\`auth.saml.clockSkewMs\` must be between 0 and ${MAX_SAML_CLOCK_SKEW_MS}: a longer window is an allowance for replaying old assertions, not for clock drift.`;
  const metadataTtlMs = options.metadataTtlMs ?? 60 * 60_000;
  if (!(metadataTtlMs >= 1000)) return "`auth.saml.metadataTtlMs` must be at least 1000.";
  for (const [key, value] of [["nameAttribute", options.nameAttribute], ["emailAttribute", options.emailAttribute], ["groupsAttribute", options.groupsAttribute]] as const) {
    if (value !== undefined && (typeof value !== "string" || value.length > 512)) return `\`auth.saml.${key}\` must be an attribute name.`;
  }
  return {
    idpMetadataUrl: metadataUrl,
    idpMetadataXml: metadataXml,
    idpEntityId: options.idpEntityId ?? "",
    idpSsoUrl: options.idpSsoUrl ?? "",
    idpCertificates: certificates,
    spEntityId: options.spEntityId,
    acsUrl: acs.href,
    nameAttribute: options.nameAttribute ?? "",
    emailAttribute: options.emailAttribute ?? "email",
    groupsAttribute: options.groupsAttribute ?? "groups",
    nameIdFormat: options.nameIdFormat ?? "",
    roles: options.roles ?? {},
    defaultRole,
    tenants: options.tenants,
    wantAssertionsSigned: options.wantAssertionsSigned === true,
    sessionIdleMs,
    sessionMaxMs,
    maxSessions,
    clockSkewMs,
    metadataTtlMs,
    secure: acs.protocol === "https:",
  };
}

/** Why a PEM (or bare base64 DER) certificate cannot be used to check signatures, or `undefined`. */
function certificateProblem(pem: string): string | undefined {
  try {
    keyOfCertificate(pem);
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

/**
 * The public key of a certificate given as PEM or as the bare base64 DER that metadata carries.
 * The certificate's validity dates are not checked: SAML identity providers sign with
 * long-lived self-signed certificates that metadata, not a CA, vouches for, and many keep
 * signing after the dates printed in them.
 */
function keyOfCertificate(text: string): KeyObject {
  const trimmed = text.trim();
  let der: Buffer;
  if (trimmed.startsWith("-----BEGIN CERTIFICATE-----")) {
    const body = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(trimmed)?.[1];
    if (body === undefined) throw new SamlError("a PEM certificate without its END line");
    der = Buffer.from(body.replace(/\s+/g, ""), "base64");
  } else {
    const compact = trimmed.replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) throw new SamlError("a certificate that is neither PEM nor base64");
    der = Buffer.from(compact, "base64");
  }
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(der);
  } catch {
    throw new SamlError("a certificate this runtime cannot read");
  }
  const key = createPublicKey(certificate.publicKey.export({ type: "spki", format: "pem" }));
  const type = key.asymmetricKeyType;
  if (type === "rsa") {
    if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_BITS) throw new SamlError(`an RSA key shorter than ${MIN_RSA_BITS} bits`);
  } else if (type === "ec") {
    if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new SamlError("an EC key on a curve other than P-256, which ECDSA-SHA256 uses");
  } else throw new SamlError(`a ${String(type)} key; signatures are checked with RSA or EC P-256 keys`);
  return key;
}

/** What the identity provider's metadata says, as far as signing in needs. */
export interface SamlIdpMetadata {
  entityId: string;
  ssoUrl: string;
  certificates: string[];
}

/** Reads an EntityDescriptor (or picks one from an EntitiesDescriptor). Throws {@link SamlError}. */
export function readMetadata(xml: string, wantedEntityId: string): SamlIdpMetadata {
  let root: XmlElement;
  try {
    root = parseXml(xml);
  } catch (error) {
    throw new SamlError(`the metadata is not XML this dashboard reads: ${error instanceof Error ? error.message : String(error)}`, "metadata");
  }
  if (root.ns !== SAML_METADATA_NS) throw new SamlError("the metadata is not a SAML 2.0 metadata document", "metadata");
  let entities: XmlElement[];
  if (root.local === "EntityDescriptor") entities = [root];
  else if (root.local === "EntitiesDescriptor") entities = descendants(root).filter((element) => element.ns === SAML_METADATA_NS && element.local === "EntityDescriptor");
  else throw new SamlError("the metadata holds no EntityDescriptor", "metadata");
  const candidates = entities.filter((entity) => childrenOf(entity, SAML_METADATA_NS, "IDPSSODescriptor").length > 0 && (wantedEntityId === "" || attr(entity, "entityID") === wantedEntityId));
  if (candidates.length !== 1) {
    throw new SamlError(wantedEntityId === "" ? `the metadata describes ${candidates.length} identity providers; set the entity id to pick one` : `the metadata describes no identity provider ${JSON.stringify(wantedEntityId.slice(0, 200))}`, "metadata");
  }
  const entity = candidates[0]!;
  const now = Date.now();
  for (const element of [root, entity]) {
    const validUntil = attr(element, "validUntil");
    if (validUntil !== undefined && Date.parse(validUntil) < now) throw new SamlError("the metadata's validUntil has passed", "metadata");
  }
  const idp = childrenOf(entity, SAML_METADATA_NS, "IDPSSODescriptor")[0]!;
  const sso = childrenOf(idp, SAML_METADATA_NS, "SingleSignOnService").find((service) => attr(service, "Binding") === HTTP_REDIRECT);
  const certificates: string[] = [];
  for (const descriptor of childrenOf(idp, SAML_METADATA_NS, "KeyDescriptor")) {
    const use = attr(descriptor, "use");
    if (use !== undefined && use !== "signing") continue;
    for (const keyInfo of childrenOf(descriptor, XMLDSIG_NS, "KeyInfo")) {
      for (const data of childrenOf(keyInfo, XMLDSIG_NS, "X509Data")) {
        for (const certificate of childrenOf(data, XMLDSIG_NS, "X509Certificate")) {
          if (certificates.length < MAX_CERTIFICATES) certificates.push(textOf(certificate).replace(/\s+/g, ""));
        }
      }
    }
  }
  return { entityId: attr(entity, "entityID") ?? "", ssoUrl: sso === undefined ? "" : (attr(sso, "Location") ?? ""), certificates };
}

/** One verified sign-in, as read from the assertion. */
export interface SamlAssertionResult {
  nameId: string;
  nameIdFormat: string;
  /** Attribute name (and friendly name) → values. */
  attributes: Map<string, string[]>;
  /** Epoch ms, when the assertion bounds the session. */
  sessionNotOnOrAfter: number | undefined;
  assertionId: string;
  /** Which elements carried a verified signature. */
  signed: { response: boolean; assertion: boolean };
}

/** A sign-in in progress: what the ACS needs to finish it. */
export interface SamlPendingLogin {
  requestId: string;
}

interface ActiveIdp {
  entityId: string;
  ssoUrl: string;
  keys: KeyObject[];
}

/**
 * The service-provider half of SAML for one identity provider. Holds the provider's metadata,
 * cached with a bounded lifetime, and the assertion ids already used; a sign-in's state lives
 * with the caller until the ACS.
 */
export class SamlServiceProvider {
  private idp: { value: ActiveIdp; fetchedAt: number } | undefined;
  private inflight: Promise<ActiveIdp> | undefined;
  /** Assertion id → when it may be forgotten. Bounded: past the cap the oldest go first. */
  private readonly usedAssertions = new Map<string, number>();

  constructor(
    readonly options: ResolvedSaml,
    private readonly clock: Clock = systemClock,
    private readonly onError: (error: unknown) => void = () => undefined,
  ) {}

  /** The identity provider as configured and described, fetched again once older than `metadataTtlMs`. */
  async provider(): Promise<ActiveIdp> {
    const now = this.clock.now();
    if (this.idp !== undefined && now - this.idp.fetchedAt < this.options.metadataTtlMs) return this.idp.value;
    this.inflight ??= this.loadProvider()
      .then(
        (value) => {
          this.idp = { value, fetchedAt: this.clock.now() };
          return value;
        },
        (error: unknown) => {
          // A refresh that fails keeps the provider already in use: metadata being briefly
          // unreachable must not sign everybody out of a working setup. The first load has
          // nothing to keep and fails the sign-in.
          if (this.idp === undefined) throw error;
          this.onError(error);
          this.idp = { value: this.idp.value, fetchedAt: this.clock.now() };
          return this.idp.value;
        },
      )
      .finally(() => {
        this.inflight = undefined;
      });
    return this.inflight;
  }

  private async loadProvider(): Promise<ActiveIdp> {
    const o = this.options;
    let metadata: SamlIdpMetadata | undefined;
    if (o.idpMetadataXml !== "") metadata = readMetadata(o.idpMetadataXml, o.idpEntityId);
    else if (o.idpMetadataUrl !== "") metadata = readMetadata(await fetchText(o.idpMetadataUrl), o.idpEntityId);
    const entityId = o.idpEntityId !== "" ? o.idpEntityId : (metadata?.entityId ?? "");
    const ssoUrl = o.idpSsoUrl !== "" ? o.idpSsoUrl : (metadata?.ssoUrl ?? "");
    if (entityId === "") throw new SamlError("the identity provider's entity id is unknown: the metadata names none", "metadata");
    const sso = parseUrl(ssoUrl);
    if (sso === undefined || !secureOrLoopback(sso)) throw new SamlError("the identity provider's metadata has no usable https HTTP-Redirect SingleSignOnService", "metadata");
    // Configured certificates are a pin and replace the metadata's.
    const sources = o.idpCertificates.length > 0 ? o.idpCertificates : (metadata?.certificates ?? []);
    const keys: KeyObject[] = [];
    for (const source of sources) {
      try {
        keys.push(keyOfCertificate(source));
      } catch (error) {
        this.onError(new SamlError(`a signing certificate in the identity provider's metadata was skipped: ${error instanceof Error ? error.message : String(error)}`, "metadata"));
      }
    }
    if (keys.length === 0) throw new SamlError("the identity provider has no usable signing certificate", "metadata");
    return { entityId, ssoUrl, keys };
  }

  /** Starts a sign-in: the URL to send the browser to, and the request id the response must answer. */
  async begin(relayState: string): Promise<{ url: string; pending: SamlPendingLogin }> {
    const idp = await this.provider();
    // An NCName: it starts with a letter or underscore.
    const requestId = `_${randomBytes(20).toString("hex")}`;
    const issueInstant = new Date(this.clock.now()).toISOString().replace(/\.\d{3}Z$/, "Z");
    const o = this.options;
    const policy = `<samlp:NameIDPolicy AllowCreate="true"${o.nameIdFormat !== "" ? ` Format="${escapeXml(o.nameIdFormat)}"` : ""}/>`;
    const request =
      `<samlp:AuthnRequest xmlns:samlp="${SAML_PROTOCOL_NS}" xmlns:saml="${SAML_ASSERTION_NS}" ID="${requestId}" Version="2.0" IssueInstant="${issueInstant}"` +
      ` Destination="${escapeXml(idp.ssoUrl)}" AssertionConsumerServiceURL="${escapeXml(o.acsUrl)}" ProtocolBinding="${HTTP_POST}">` +
      `<saml:Issuer>${escapeXml(o.spEntityId)}</saml:Issuer>${policy}</samlp:AuthnRequest>`;
    const url = new URL(idp.ssoUrl);
    url.searchParams.set("SAMLRequest", deflateRawSync(Buffer.from(request, "utf8")).toString("base64"));
    url.searchParams.set("RelayState", relayState);
    return { url: url.href, pending: { requestId } };
  }

  /** This dashboard's metadata, for registering it at the identity provider. */
  metadata(): string {
    const o = this.options;
    return (
      `<?xml version="1.0" encoding="UTF-8"?>\n<md:EntityDescriptor xmlns:md="${SAML_METADATA_NS}" entityID="${escapeXml(o.spEntityId)}">` +
      `<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="${o.wantAssertionsSigned ? "true" : "false"}" protocolSupportEnumeration="${SAML_PROTOCOL_NS}">` +
      (o.nameIdFormat !== "" ? `<md:NameIDFormat>${escapeXml(o.nameIdFormat)}</md:NameIDFormat>` : "") +
      `<md:AssertionConsumerService Binding="${HTTP_POST}" Location="${escapeXml(o.acsUrl)}" index="0" isDefault="true"/>` +
      "</md:SPSSODescriptor></md:EntityDescriptor>\n"
    );
  }

  /**
   * Verifies a base64 `SAMLResponse` posted to the ACS against the request it must answer.
   * Throws {@link SamlError} with the reason; returns what the assertion says on success.
   */
  async verifyResponse(encoded: string, pending: SamlPendingLogin): Promise<SamlAssertionResult> {
    if (encoded.length > MAX_SAML_RESPONSE_CHARS) throw new SamlError("the SAML response is larger than any should be", "size");
    const compact = encoded.replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(compact) || compact === "") throw new SamlError("the SAML response is not base64", "malformed");
    const xml = Buffer.from(compact, "base64").toString("utf8");
    const idp = await this.provider();
    let root: XmlElement;
    try {
      root = parseXml(xml);
    } catch (error) {
      throw new SamlError(`the SAML response is not XML this dashboard reads: ${error instanceof XmlError ? error.message : "unreadable"}`, "malformed");
    }
    const result = checkResponse(root, {
      idpEntityId: idp.entityId,
      keys: idp.keys,
      spEntityId: this.options.spEntityId,
      acsUrl: this.options.acsUrl,
      requestId: pending.requestId,
      now: this.clock.now(),
      skewMs: this.options.clockSkewMs,
      wantAssertionsSigned: this.options.wantAssertionsSigned,
    });
    this.rememberAssertion(result.assertionId, result.expiresAt);
    return result.assertion;
  }

  private rememberAssertion(id: string, until: number): void {
    const now = this.clock.now();
    const known = this.usedAssertions.get(id);
    if (known !== undefined && known > now) throw new SamlError("this assertion was already used to sign in", "replay");
    for (const [key, expiry] of this.usedAssertions) {
      if (expiry > now && this.usedAssertions.size < 10_000) break;
      this.usedAssertions.delete(key);
    }
    this.usedAssertions.set(id, until + this.options.clockSkewMs);
  }
}

export interface ResponseCheck {
  idpEntityId: string;
  keys: readonly KeyObject[];
  spEntityId: string;
  acsUrl: string;
  requestId: string;
  now: number;
  skewMs: number;
  wantAssertionsSigned: boolean;
}

/**
 * Every check on a parsed Response, in one function, so the element whose signature verified
 * is the element the identity is read from. Exported for the tests.
 */
export function checkResponse(root: XmlElement, check: ResponseCheck): { assertion: SamlAssertionResult; assertionId: string; expiresAt: number } {
  if (root.ns !== SAML_PROTOCOL_NS || root.local !== "Response") throw new SamlError("the message is not a SAML 2.0 Response", "malformed");
  if (attr(root, "Version") !== "2.0") throw new SamlError("the Response is not SAML version 2.0", "malformed");
  const all = descendants(root);
  // No two elements may share an ID: with one ID per element, "the element the Reference
  // names" has one answer.
  const ids = new Set<string>();
  for (const element of all) {
    for (const attribute of element.attributes) {
      if (attribute.ns !== "" || (attribute.local !== "ID" && attribute.local !== "Id" && attribute.local !== "id")) continue;
      if (ids.has(attribute.value)) throw new SamlError("two elements in the response share an ID, which is how signature wrapping hides a second assertion", "wrapping");
      ids.add(attribute.value);
    }
  }
  if (all.some((element) => element.ns === SAML_ASSERTION_NS && element.local === "EncryptedAssertion")) {
    throw new SamlError("the response carries an encrypted assertion, which this dashboard does not decrypt; turn assertion encryption off for it at the identity provider", "encrypted");
  }
  if (all.some((element) => element.ns === SAML_ASSERTION_NS && (element.local === "EncryptedID" || element.local === "EncryptedAttribute"))) {
    throw new SamlError("the response carries encrypted identifiers or attributes, which this dashboard does not decrypt", "encrypted");
  }
  const assertions = all.filter((element) => element.ns === SAML_ASSERTION_NS && element.local === "Assertion");
  if (assertions.length !== 1) throw new SamlError(assertions.length === 0 ? "the response carries no assertion" : "the response carries more than one assertion", assertions.length === 0 ? "malformed" : "wrapping");
  const assertion = assertions[0]!;
  if (assertion.parent !== root) throw new SamlError("the assertion is not a direct child of the response", "wrapping");
  // Signatures only where SAML puts them: directly under the Response or the Assertion.
  const signatures = all.filter((element) => element.ns === XMLDSIG_NS && element.local === "Signature");
  for (const signature of signatures) {
    if (signature.parent !== root && signature.parent !== assertion) throw new SamlError("a signature sits somewhere other than on the response or the assertion", "wrapping");
  }
  const responseSignatures = childrenOf(root, XMLDSIG_NS, "Signature");
  const assertionSignatures = childrenOf(assertion, XMLDSIG_NS, "Signature");
  if (responseSignatures.length > 1 || assertionSignatures.length > 1) throw new SamlError("an element carries more than one signature", "wrapping");
  // Every signature present must verify: a bad one is never skipped in favour of another.
  const responseSigned = responseSignatures.length === 1 && verifyEnveloped(root, responseSignatures[0]!, check.keys);
  const assertionSigned = assertionSignatures.length === 1 && verifyEnveloped(assertion, assertionSignatures[0]!, check.keys);
  if (!responseSigned && !assertionSigned) throw new SamlError("neither the response nor the assertion is signed", "unsigned");
  if (check.wantAssertionsSigned && !assertionSigned) throw new SamlError("the assertion itself is not signed, and this dashboard requires it", "unsigned");

  const status = childrenOf(root, SAML_PROTOCOL_NS, "Status")[0];
  const code = status === undefined ? undefined : childrenOf(status, SAML_PROTOCOL_NS, "StatusCode")[0];
  const value = code === undefined ? undefined : attr(code, "Value");
  if (value !== SUCCESS) {
    const shown = value !== undefined && /^urn:oasis:names:tc:SAML:2\.0:status:[A-Za-z]{1,64}$/.test(value) ? value.slice(value.lastIndexOf(":") + 1) : "no status";
    throw new SamlError(`the identity provider refused the sign-in (${shown})`, "status");
  }
  const destination = attr(root, "Destination");
  if (destination !== undefined ? destination !== check.acsUrl : responseSigned) throw new SamlError("the response is addressed to another destination", "destination");
  const inResponseTo = attr(root, "InResponseTo");
  if (inResponseTo === undefined || !constantTimeEqual(inResponseTo, check.requestId)) throw new SamlError("the response does not answer the request this browser started", "replay");
  const responseIssuer = childrenOf(root, SAML_ASSERTION_NS, "Issuer")[0];
  if (responseIssuer !== undefined && textOf(responseIssuer).trim() !== check.idpEntityId) throw new SamlError("the response was issued by somebody else", "issuer");

  if (attr(assertion, "Version") !== "2.0") throw new SamlError("the assertion is not SAML version 2.0", "malformed");
  const assertionId = attr(assertion, "ID");
  if (assertionId === undefined || assertionId === "") throw new SamlError("the assertion has no ID", "malformed");
  const issuer = childrenOf(assertion, SAML_ASSERTION_NS, "Issuer")[0];
  if (issuer === undefined || textOf(issuer).trim() !== check.idpEntityId) throw new SamlError("the assertion was issued by somebody else", "issuer");
  const skew = check.skewMs;
  const now = check.now;

  const subject = childrenOf(assertion, SAML_ASSERTION_NS, "Subject")[0];
  if (subject === undefined) throw new SamlError("the assertion has no subject", "malformed");
  const nameIdElement = childrenOf(subject, SAML_ASSERTION_NS, "NameID")[0];
  // A bearer confirmation for this request, to this ACS, still in its window. At least one
  // must hold; one that names another request is refused outright rather than skipped.
  let confirmedUntil: number | undefined;
  for (const confirmation of childrenOf(subject, SAML_ASSERTION_NS, "SubjectConfirmation")) {
    if (attr(confirmation, "Method") !== BEARER) continue;
    const data = childrenOf(confirmation, SAML_ASSERTION_NS, "SubjectConfirmationData")[0];
    if (data === undefined) continue;
    const recipient = attr(data, "Recipient");
    const notOnOrAfter = instant(attr(data, "NotOnOrAfter"));
    const notBefore = instant(attr(data, "NotBefore"));
    const answers = attr(data, "InResponseTo");
    if (answers !== undefined && !constantTimeEqual(answers, check.requestId)) throw new SamlError("the assertion answers another request", "replay");
    if (recipient !== check.acsUrl) continue;
    if (notOnOrAfter === undefined || notOnOrAfter + skew <= now) continue;
    if (notBefore !== undefined && notBefore - skew > now) continue;
    confirmedUntil = notOnOrAfter;
    break;
  }
  if (confirmedUntil === undefined) throw new SamlError("no bearer subject confirmation is addressed to this dashboard and still valid", "recipient");

  const conditions = childrenOf(assertion, SAML_ASSERTION_NS, "Conditions");
  if (conditions.length !== 1) throw new SamlError("the assertion must carry exactly one Conditions element", "audience");
  const condition = conditions[0]!;
  const notBefore = instant(attr(condition, "NotBefore"));
  const notOnOrAfter = instant(attr(condition, "NotOnOrAfter"));
  if (notBefore !== undefined && notBefore - skew > now) throw new SamlError("the assertion is not valid yet", "expired");
  if (notOnOrAfter !== undefined && notOnOrAfter + skew <= now) throw new SamlError("the assertion has expired", "expired");
  if (attr(condition, "NotBefore") !== undefined && notBefore === undefined) throw new SamlError("the assertion's NotBefore is not a time", "malformed");
  if (attr(condition, "NotOnOrAfter") !== undefined && notOnOrAfter === undefined) throw new SamlError("the assertion's NotOnOrAfter is not a time", "malformed");
  let restrictions = 0;
  for (const element of elementChildren(condition)) {
    if (element.ns === SAML_ASSERTION_NS && element.local === "AudienceRestriction") {
      restrictions += 1;
      // Each restriction must include this dashboard; several restrictions are all required.
      if (!childrenOf(element, SAML_ASSERTION_NS, "Audience").some((audience) => textOf(audience).trim() === check.spEntityId)) throw new SamlError("the assertion is meant for another audience", "audience");
    } else if (element.ns === SAML_ASSERTION_NS && (element.local === "OneTimeUse" || element.local === "ProxyRestriction")) {
      // OneTimeUse is what the request binding already enforces; ProxyRestriction limits
      // what this dashboard may issue onward, which is nothing.
    } else throw new SamlError("the assertion carries a condition this dashboard does not understand, and SAML says to refuse it then", "audience");
  }
  if (restrictions === 0) throw new SamlError("the assertion names no audience", "audience");

  const statements = childrenOf(assertion, SAML_ASSERTION_NS, "AuthnStatement");
  if (statements.length === 0) throw new SamlError("the assertion carries no authentication statement", "malformed");
  let sessionNotOnOrAfter: number | undefined;
  for (const statement of statements) {
    const bound = instant(attr(statement, "SessionNotOnOrAfter"));
    if (bound !== undefined) sessionNotOnOrAfter = Math.min(sessionNotOnOrAfter ?? bound, bound);
  }
  if (sessionNotOnOrAfter !== undefined && sessionNotOnOrAfter <= now) throw new SamlError("the identity provider's session has already ended", "expired");

  const attributes = new Map<string, string[]>();
  let attributeCount = 0;
  for (const statement of childrenOf(assertion, SAML_ASSERTION_NS, "AttributeStatement")) {
    for (const attribute of childrenOf(statement, SAML_ASSERTION_NS, "Attribute")) {
      if (attributeCount >= MAX_ATTRIBUTES) break;
      attributeCount += 1;
      const values = childrenOf(attribute, SAML_ASSERTION_NS, "AttributeValue")
        .slice(0, MAX_ATTRIBUTE_VALUES)
        .map((element) => textOf(element).trim())
        .filter((text) => text !== "" && text.length <= MAX_ATTRIBUTE_CHARS);
      for (const key of [attr(attribute, "Name"), attr(attribute, "FriendlyName")]) {
        if (key === undefined || key === "") continue;
        const list = attributes.get(key) ?? [];
        for (const entry of values) if (list.length < MAX_ATTRIBUTE_VALUES) list.push(entry);
        attributes.set(key, list);
      }
    }
  }
  const nameId = nameIdElement === undefined ? "" : textOf(nameIdElement).trim();
  if (nameId.length > MAX_ATTRIBUTE_CHARS || /[\u0000-\u001f\u007f]/.test(nameId)) throw new SamlError("the subject's NameID is not a usable name", "malformed");
  const expiresAt = Math.max(confirmedUntil, notOnOrAfter ?? confirmedUntil);
  return {
    assertion: {
      nameId,
      nameIdFormat: nameIdElement === undefined ? "" : (attr(nameIdElement, "Format") ?? ""),
      attributes,
      sessionNotOnOrAfter,
      assertionId,
      signed: { response: responseSigned, assertion: assertionSigned },
    },
    assertionId,
    expiresAt,
  };
}

/** An xs:dateTime as epoch ms, or `undefined` when absent or unreadable. */
function instant(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  // xs:dateTime as SAML uses it: UTC, `Z`, optional fraction.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return undefined;
  const ms = Date.parse(value.replace(/(\.\d{3})\d+/, "$1"));
  return Number.isNaN(ms) ? undefined : ms;
}

/**
 * Verifies one enveloped signature over `parent`. True when it verifies; throws
 * {@link SamlError} for a signature that is malformed, uses a refused algorithm, references
 * another element, or does not verify — a present signature that fails is never ignored.
 */
export function verifyEnveloped(parent: XmlElement, signature: XmlElement, keys: readonly KeyObject[]): boolean {
  const fail = (message: string, code = "signature"): never => {
    throw new SamlError(message, code);
  };
  const parts = elementChildren(signature);
  const signedInfo = parts[0];
  const signatureValue = parts[1];
  if (signedInfo === undefined || signedInfo.ns !== XMLDSIG_NS || signedInfo.local !== "SignedInfo") fail("the signature has no SignedInfo first");
  if (signatureValue === undefined || signatureValue.ns !== XMLDSIG_NS || signatureValue.local !== "SignatureValue") fail("the signature has no SignatureValue");
  for (const extra of parts.slice(2)) if (extra.ns !== XMLDSIG_NS || extra.local !== "KeyInfo") fail("the signature carries elements other than SignedInfo, SignatureValue and KeyInfo");
  const info = elementChildren(signedInfo!);
  const c14n = info[0];
  const method = info[1];
  const references = info.slice(2);
  if (c14n === undefined || c14n.ns !== XMLDSIG_NS || c14n.local !== "CanonicalizationMethod") fail("the signature names no canonicalization method");
  if (attr(c14n!, "Algorithm") !== EXC_C14N) fail("the signature uses a canonicalization other than Exclusive XML Canonicalization without comments");
  if (method === undefined || method.ns !== XMLDSIG_NS || method.local !== "SignatureMethod") fail("the signature names no signature method");
  const algorithm = attr(method!, "Algorithm") ?? "";
  if (SHA1_URIS.has(algorithm)) fail("the signature uses SHA-1, which is refused; configure the identity provider to sign with RSA-SHA256", "sha1");
  const keyType = (SAML_SIGNATURE_ALGORITHMS as Record<string, "rsa" | "ec">)[algorithm];
  if (keyType === undefined) fail(`the signature algorithm ${JSON.stringify(algorithm.slice(0, 100))} is not RSA-SHA256 or ECDSA-SHA256`);
  if (elementChildren(method!).length > 0) fail("the signature method carries parameters");
  if (references.length !== 1) fail("the signature must carry exactly one reference");
  const reference = references[0]!;
  if (reference.ns !== XMLDSIG_NS || reference.local !== "Reference") fail("the signature's SignedInfo holds something other than a reference");
  // The reference names the element the signature sits on, by its ID, and nothing else: no
  // XPointer, no empty URI meaning "the whole document".
  const id = attr(parent, "ID");
  const uri = attr(reference, "URI");
  if (id === undefined || id === "" || uri !== `#${id}`) fail("the signature references an element other than the one it signs", "wrapping");
  const referenceParts = elementChildren(reference);
  const transforms = referenceParts.find((element) => element.ns === XMLDSIG_NS && element.local === "Transforms");
  const digestMethod = referenceParts.find((element) => element.ns === XMLDSIG_NS && element.local === "DigestMethod");
  const digestValue = referenceParts.find((element) => element.ns === XMLDSIG_NS && element.local === "DigestValue");
  if (referenceParts.length !== 3 || transforms === undefined || digestMethod === undefined || digestValue === undefined) fail("the signature's reference is not Transforms, DigestMethod, DigestValue");
  const steps = elementChildren(transforms!);
  if (steps.length !== 2 || steps.some((step) => step.ns !== XMLDSIG_NS || step.local !== "Transform")) fail("the reference must apply exactly the enveloped-signature and Exclusive C14N transforms");
  if (attr(steps[0]!, "Algorithm") !== ENVELOPED || attr(steps[1]!, "Algorithm") !== EXC_C14N) fail("the reference must apply exactly the enveloped-signature and Exclusive C14N transforms");
  const digestAlgorithm = attr(digestMethod!, "Algorithm") ?? "";
  if (SHA1_URIS.has(digestAlgorithm)) fail("the reference uses a SHA-1 digest, which is refused", "sha1");
  if (digestAlgorithm !== SHA256) fail("the reference's digest is not SHA-256");

  const digest = createHash("sha256")
    .update(canonicalize(parent, { omit: signature, inclusivePrefixes: inclusivePrefixes(steps[1]!) }), "utf8")
    .digest();
  const expected = Buffer.from(textOf(digestValue!).replace(/\s+/g, ""), "base64");
  if (expected.length !== digest.length || !digest.equals(expected)) fail("the signed element was changed after it was signed (digest mismatch)");

  const data = Buffer.from(canonicalize(signedInfo!, { inclusivePrefixes: inclusivePrefixes(c14n!) }), "utf8");
  const value = Buffer.from(textOf(signatureValue!).replace(/\s+/g, ""), "base64");
  for (const key of keys) {
    if (key.asymmetricKeyType !== keyType) continue;
    try {
      const ok = keyType === "ec" ? verifySignature("sha256", data, { key, dsaEncoding: "ieee-p1363" }, value) : verifySignature("sha256", data, key, value);
      if (ok) return true;
    } catch {
      /* a malformed signature value is a failure, decided below */
    }
  }
  return fail("the signature does not verify with the identity provider's certificates");
}

function inclusivePrefixes(method: XmlElement): string[] {
  const list = childrenOf(method, EXC_C14N, "InclusiveNamespaces")[0];
  const prefixes = list === undefined ? "" : (attr(list, "PrefixList") ?? "");
  return prefixes.split(/\s+/).filter((prefix) => prefix !== "").slice(0, 32);
}

function escapeXml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** A metadata fetch with a deadline and a size cap. */
async function fetchText(url: string): Promise<string> {
  let response: Response;
  try {
    response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  } catch (error) {
    throw new SamlError(`could not reach the identity provider's metadata at ${new URL(url).origin}: ${error instanceof Error ? error.message : String(error)}`, "metadata");
  }
  if (response.body === null) throw new SamlError("the identity provider's metadata answer is empty", "metadata");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_METADATA_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new SamlError("the identity provider's metadata is larger than one entity's should be", "metadata");
    }
    chunks.push(value);
  }
  if (!response.ok) throw new SamlError(`the identity provider's metadata URL answered ${response.status}`, "metadata");
  return Buffer.concat(chunks).toString("utf8");
}
