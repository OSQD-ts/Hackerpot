import { X509Certificate, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { startDashboard } from "../src/dashboard/index.js";
import type { DashboardAccessEvent, DashboardSamlOptions, DashboardServer } from "../src/dashboard/index.js";
import { ManualClock } from "../src/internal/clock.js";
import { canonicalize, parseXml, XmlError } from "../src/dashboard/xml.js";
import { checkResponse, readMetadata, resolveSaml, SamlError } from "../src/dashboard/saml.js";
import { parseConfigText } from "../src/config/index.js";
import {
  assertionXml,
  encode,
  idpMetadataXml,
  makeTestKey,
  readAuthnRequest,
  responseXml,
  RSA_SHA1,
  SHA1,
  signElement,
  type ResponseOptions,
  type TestKey,
} from "./saml-idp.js";

/**
 * SAML 2.0 sign-in against an identity provider that lives in this test. Every check the
 * dashboard makes gets a response crafted to fail it, signature wrapping above all, because a
 * verifier that only ever sees good responses has not been tested.
 */

const IDP = "https://idp.example.test/metadata";
const SSO = "https://idp.example.test/sso";
const SP = "https://hackerpot.example.test/saml";
const ACS = "http://127.0.0.1/auth/saml/acs";
const START = Date.parse("2026-12-01T12:00:00Z");

const rsa = makeTestKey("rsa");
const ec = makeTestKey("ec");
const stranger = makeTestKey("rsa");

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

interface Setup {
  dashboard: DashboardServer;
  clock: ManualClock;
  events: DashboardAccessEvent[];
}

async function setup(saml: Partial<DashboardSamlOptions> = {}): Promise<Setup> {
  const clock = new ManualClock(START);
  const events: DashboardAccessEvent[] = [];
  const dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
    port: 0,
    clock,
    authThrottle: false,
    onAccess: (event) => events.push(event),
    auth: {
      saml: {
        idpEntityId: IDP,
        idpSsoUrl: SSO,
        idpCertificates: [rsa.pem, ec.pem],
        spEntityId: SP,
        acsUrl: ACS,
        roles: { admin: ["hp-admins"], viewer: ["hp-viewers"] },
        ...saml,
      },
    },
  });
  cleanups.push(() => dashboard.close());
  return { dashboard, clock, events };
}

const cookieValue = (response: Response, name: string): string | undefined => {
  for (const line of response.headers.getSetCookie()) if (line.startsWith(`${name}=`)) return line.slice(name.length + 1).split(";")[0];
  return undefined;
};

interface Started {
  requestId: string;
  relayState: string;
  cookie: string;
}

async function begin(s: Setup): Promise<Started> {
  const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
  expect(login.status).toBe(302);
  const request = readAuthnRequest(login.headers.get("location")!);
  const cookie = cookieValue(login, "hackerpot-saml")!;
  expect(login.headers.getSetCookie().find((line) => line.startsWith("hackerpot-saml="))).toMatch(/SameSite=None; Secure/);
  return { requestId: request.id, relayState: request.relayState, cookie };
}

async function post(s: Setup, started: Started, samlResponse: string, override: { cookie?: string; relayState?: string } = {}): Promise<{ status: number; body: string; session: string | undefined }> {
  const response = await fetch(`${s.dashboard.url}auth/saml/acs`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: `hackerpot-saml=${override.cookie ?? started.cookie}`, "sec-fetch-site": "cross-site", origin: "https://idp.example.test" },
    body: new URLSearchParams({ SAMLResponse: samlResponse, RelayState: override.relayState ?? started.relayState }).toString(),
  });
  return { status: response.status, body: await response.text(), session: cookieValue(response, "hackerpot-session") };
}

const base = (s: Setup, started: Started, extra: Partial<ResponseOptions> = {}): ResponseOptions => ({ requestId: started.requestId, idpEntityId: IDP, audience: SP, acsUrl: ACS, now: s.clock.now(), ...extra });

/** A response with a signed assertion (authentik, Entra and Okta's default). */
function signedAssertion(o: ResponseOptions, key: TestKey = rsa): string {
  return responseXml(o, signElement(assertionXml(o), o.assertionId ?? "_a1", key));
}

/** A response signed as a whole (Keycloak's default). */
function signedResponse(o: ResponseOptions, key: TestKey = rsa): string {
  return signElement(responseXml(o, assertionXml(o)), o.responseId ?? "_r1", key);
}

async function viewer(s: Setup, session: string): Promise<{ name: string; role: string; tenants?: string[] } | undefined> {
  const response = await fetch(`${s.dashboard.url}api/bootstrap`, { headers: { cookie: `hackerpot-session=${session}` } });
  if (response.status !== 200) return undefined;
  return ((await response.json()) as { viewer?: { name: string; role: string; tenants?: string[] } }).viewer;
}

describe("SAML sign-in", () => {
  it("sends an HTTP-Redirect AuthnRequest naming this dashboard", async () => {
    const s = await setup();
    const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
    const request = readAuthnRequest(login.headers.get("location")!);
    expect(request.url.origin + request.url.pathname).toBe(SSO);
    expect(request.xml).toContain(`AssertionConsumerServiceURL="${ACS}"`);
    expect(request.xml).toContain(`Destination="${SSO}"`);
    expect(request.xml).toContain(`<saml:Issuer>${SP}</saml:Issuer>`);
    expect(request.id).toMatch(/^_[0-9a-f]{40}$/);
    expect(request.relayState).toBe(cookieValue(login, "hackerpot-saml"));
  });

  it("signs in with a signed assertion and maps groups to a role", async () => {
    const s = await setup();
    const started = await begin(s);
    const result = await post(s, started, encode(signedAssertion(base(s, started))));
    expect(result.status, result.body).toBe(303);
    expect(result.session).toBeDefined();
    expect(await viewer(s, result.session!)).toMatchObject({ name: "alice@example.com", role: "admin" });
    expect(s.events.at(-1)).toMatchObject({ kind: "login", identity: { name: "alice@example.com", role: "admin", via: "saml" } });
  });

  it("signs in with a signed response (Keycloak's default) and with ECDSA-SHA256", async () => {
    const s = await setup();
    let started = await begin(s);
    expect((await post(s, started, encode(signedResponse(base(s, started))))).status).toBe(303);
    started = await begin(s);
    expect((await post(s, started, encode(signedAssertion(base(s, started, { assertionId: "_ec" }), ec)))).status).toBe(303);
  });

  it("reads the name, email and groups from configured attributes, and maps tenants", async () => {
    const s = await setup({ nameAttribute: "uid", groupsAttribute: "http://schemas.xmlsoap.org/claims/Group", tenants: { acme: ["acme-staff"] } });
    const started = await begin(s);
    const o = base(s, started, { attributes: { uid: ["alice"], "http://schemas.xmlsoap.org/claims/Group": ["hp-viewers", "acme-staff"] } });
    const result = await post(s, started, encode(signedAssertion(o)));
    expect(result.status, result.body).toBe(303);
    expect(await viewer(s, result.session!)).toMatchObject({ name: "alice", role: "viewer", tenants: ["acme"] });
  });

  it("refuses somebody whose groups map to no role", async () => {
    const s = await setup();
    const started = await begin(s);
    const result = await post(s, started, encode(signedAssertion(base(s, started, { attributes: { groups: ["other"] } }))));
    expect(result.status).toBe(403);
    expect(result.body).toContain("maps to a dashboard role");
    expect(s.dashboard.refusalCounts()["saml:no-role"]).toBe(1);
  });

  it("caps the session at the assertion's SessionNotOnOrAfter, and logs out locally", async () => {
    const s = await setup();
    const started = await begin(s);
    const result = await post(s, started, encode(signedAssertion(base(s, started, { sessionNotOnOrAfter: START + 10 * 60_000 }))));
    expect(result.status).toBe(303);
    s.clock.advance(5 * 60_000);
    expect(await viewer(s, result.session!)).toBeDefined();
    s.clock.advance(6 * 60_000);
    expect(await viewer(s, result.session!)).toBeUndefined();

    const again = await begin(s);
    const second = await post(s, again, encode(signedAssertion(base(s, again, { assertionId: "_a2" }))));
    const csrf = ((await (await fetch(`${s.dashboard.url}api/bootstrap`, { headers: { cookie: `hackerpot-session=${second.session}` } })).json()) as { viewer: { csrf: string } }).viewer.csrf;
    const out = await fetch(`${s.dashboard.url}auth/logout`, { method: "POST", headers: { cookie: `hackerpot-session=${second.session}`, "x-hackerpot-csrf": csrf } });
    expect(await out.json()).toMatchObject({ signedOut: true, redirect: "/" });
    expect(await viewer(s, second.session!)).toBeUndefined();
  });

  it("serves this dashboard's metadata", async () => {
    const s = await setup();
    const response = await fetch(`${s.dashboard.url}auth/saml/metadata`);
    const text = await response.text();
    expect(response.headers.get("content-type")).toContain("samlmetadata+xml");
    expect(text).toContain(`entityID="${SP}"`);
    expect(text).toContain(`Location="${ACS}"`);
    expect(() => parseXml(text)).not.toThrow();
  });

  it("reads the identity provider's metadata from a URL", async () => {
    const server: Server = createServer((_request, response) => {
      response.writeHead(200, { "content-type": "application/samlmetadata+xml" });
      response.end(idpMetadataXml(IDP, SSO, [rsa]));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
    const s = await setup({ idpCertificates: [], idpEntityId: "", idpSsoUrl: "", idpMetadataUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/metadata` });
    const started = await begin(s);
    expect((await post(s, started, encode(signedAssertion(base(s, started))))).status).toBe(303);
  });
});

describe("SAML refusals", () => {
  const refused = async (make: (s: Setup, started: Started) => string, expected: RegExp, override: { cookie?: string; relayState?: string } = {}, options: Partial<DashboardSamlOptions> = {}): Promise<Setup> => {
    const s = await setup(options);
    const started = await begin(s);
    const result = await post(s, started, make(s, started), override);
    expect(result.status, result.body).toBe(403);
    expect(result.session).toBeUndefined();
    expect(result.body).toMatch(expected);
    return s;
  };

  it("refuses an unsigned response", async () => {
    const s = await refused((s, st) => encode(responseXml(base(s, st), assertionXml(base(s, st)))), /neither the response nor the assertion is signed/);
    expect(s.dashboard.refusalCounts()["saml:unsigned"]).toBe(1);
  });

  it("refuses a response-only signature when the assertion must be signed", async () => {
    await refused((s, st) => encode(signedResponse(base(s, st))), /assertion itself is not signed/, {}, { wantAssertionsSigned: true });
  });

  it("refuses SHA-1 signatures and digests", async () => {
    await refused((s, st) => encode(responseXml(base(s, st), signElement(assertionXml(base(s, st)), "_a1", rsa, { signatureAlgorithm: RSA_SHA1 }))), /SHA-1/);
    await refused((s, st) => encode(responseXml(base(s, st), signElement(assertionXml(base(s, st)), "_a1", rsa, { digestAlgorithm: SHA1 }))), /SHA-1/);
  });

  it("refuses a signature by a key that is not the identity provider's", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st), stranger)), /does not verify/);
  });

  it("refuses an assertion changed after signing", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st)).replace("<saml:AttributeValue>hp-viewers", "<saml:AttributeValue>hp-admins").replace(">alice@example.com</saml:NameID>", ">mallory@example.com</saml:NameID>")), /digest mismatch/);
    await refused((s, st) => encode(responseXml(base(s, st), signElement(assertionXml(base(s, st)), "_a1", rsa, { tamperDigest: true }))), /digest mismatch/);
  });

  it("reads the whole NameID when a comment splits it, as the signature covers it", async () => {
    const s = await setup();
    const started = await begin(s);
    const signed = signedAssertion(base(s, started, { nameId: "alice@example.com.evil.test", attributes: { groups: ["hp-admins"] } }));
    // Comments are outside the canonical form, so inserting one keeps the signature valid.
    const result = await post(s, started, encode(signed.replace("alice@example.com.evil.test", "alice@example.com<!---->.evil.test")));
    expect(result.status, result.body).toBe(303);
    expect((await viewer(s, result.session!))?.name).toBe("alice@example.com.evil.test");
  });

  describe("signature wrapping", () => {
    it("refuses a second, unsigned assertion beside the signed one", async () => {
      await refused((s, st) => {
        const o = base(s, st);
        const evil = assertionXml({ ...o, assertionId: "_evil", nameId: "mallory@example.com" });
        return encode(responseXml(o, evil + signElement(assertionXml(o), "_a1", rsa)));
      }, /more than one assertion/);
    });

    it("refuses the signed assertion moved under another element with an evil one in its place", async () => {
      await refused((s, st) => {
        const o = base(s, st);
        const good = signElement(assertionXml(o), "_a1", rsa);
        // The evil copy keeps the ID and carries the original's signature; the original hides in Extensions.
        const evil = good.replace(">alice@example.com</saml:NameID>", ">mallory@example.com</saml:NameID>");
        const xml = responseXml(o, evil).replace("<samlp:Status>", `<samlp:Extensions>${good}</samlp:Extensions><samlp:Status>`);
        return encode(xml);
      }, /share an ID|more than one assertion/);
    });

    it("refuses a signature that references another element than the one it sits on", async () => {
      await refused((s, st) => {
        const o = base(s, st);
        const good = signElement(assertionXml(o), "_a1", rsa);
        // An evil assertion with a fresh ID carrying the good assertion's signature (URI="#_a1").
        const evil = good.replace('ID="_a1"', 'ID="_evil"').replace(">alice@example.com</saml:NameID>", ">mallory@example.com</saml:NameID>");
        return encode(responseXml(o, evil));
      }, /references an element other than the one it signs/);
    });

    it("refuses a signature tucked somewhere other than on the response or the assertion", async () => {
      await refused((s, st) => {
        const o = base(s, st);
        const signedResponseXml = signedResponse(o);
        const signature = /<ds:Signature[\s\S]*<\/ds:Signature>/.exec(signedResponseXml)![0];
        return encode(responseXml(o, assertionXml(o)).replace("</saml:Subject>", `</saml:Subject><saml:Advice>${signature}</saml:Advice>`));
      }, /signature sits somewhere other/);
    });

    it("refuses a Response signature whose reference names the assertion", async () => {
      await refused((s, st) => {
        const o = base(s, st);
        return encode(signElement(responseXml(o, assertionXml(o)), "_r1", rsa, { uri: "#_a1" }));
      }, /references an element other/);
    });
  });

  it("refuses the wrong audience, destination and recipient", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st, { audience: "https://other.example.test" }))), /another audience/);
    await refused((s, st) => encode(signedResponse(base(s, st, { destination: "https://other.example.test/acs" }))), /another destination/);
    await refused((s, st) => encode(signedResponse(base(s, st, { destination: null }))), /another destination/);
    await refused((s, st) => encode(signedAssertion(base(s, st, { recipient: "https://other.example.test/acs" }))), /no bearer subject confirmation/);
  });

  it("refuses an assertion from another issuer", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st, { idpEntityId: "https://evil.example.test" }))), /issued by somebody else/);
  });

  it("refuses a response to another request, and IdP-initiated sign-in", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st, { requestId: "_somebody_else" }))), /does not answer the request|answers another request/);
  });

  it("refuses a replayed response", async () => {
    const s = await setup();
    const started = await begin(s);
    const xml = encode(signedAssertion(base(s, started)));
    expect((await post(s, started, xml)).status).toBe(303);
    const again = await post(s, started, xml);
    expect(again.status).toBe(403);
    expect(again.body).toContain("expired or was already used");
  });

  it("refuses a response posted without this browser's state", async () => {
    await refused((s, st) => encode(signedAssertion(base(s, st))), /state does not match/, { cookie: "somebody-elses" });
    await refused((s, st) => encode(signedAssertion(base(s, st))), /state does not match/, { relayState: "forged" });
  });

  it("refuses an expired assertion, and one not valid yet", async () => {
    const s = await setup();
    const started = await begin(s);
    const xml = encode(signedAssertion(base(s, started)));
    s.clock.advance(7 * 60_000);
    const late = await post(s, started, xml);
    expect(late.status).toBe(403);
    expect(late.body).toMatch(/no bearer subject confirmation|expired/);
    await refused((s, st) => encode(signedAssertion(base(s, st, { notBeforeMs: 10 * 60_000, notOnOrAfterMs: 20 * 60_000 }))), /not valid yet/);
  });

  it("refuses encrypted assertions, saying so", async () => {
    await refused((s, st) => {
      const o = base(s, st);
      return encode(signElement(responseXml(o, `<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>`), "_r1", rsa));
    }, /encrypted assertion/);
  });

  it("refuses a DTD and entities (XXE)", async () => {
    await refused(
      (s, st) => encode(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>${signedAssertion(base(s, st)).replace(/^<\?xml[^>]*>\n/, "")}`),
      /document type declaration/,
    );
  });

  it("refuses a status other than success, and an oversized body", async () => {
    await refused((s, st) => encode(signedResponse(base(s, st, { status: "urn:oasis:names:tc:SAML:2.0:status:Responder" }))), /refused the sign-in \(Responder\)/);
    await refused(() => "A".repeat(600 * 1024), /larger than any should be/);
  });
});

describe("the XML reader and canonicalization", () => {
  it("canonicalizes an assertion as Exclusive C14N writes it, independently of the verifier", () => {
    // Namespaces declared on the response, unused ones among them; attributes out of order;
    // self-closed elements; a comment; an entity; CRLF line ends.
    const document =
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:unused="urn:x">\r\n' +
      '<saml:Assertion Version="2.0" IssueInstant="2026-12-01T12:00:00Z" ID="_a1"><!-- note --><saml:Issuer>a &amp; b</saml:Issuer>' +
      '<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string" b="1" a="&#xA;"/></saml:Assertion></samlp:Response>';
    const assertion = parseXml(document).children.find((node) => node.kind === "element")!;
    if (assertion.kind !== "element") throw new Error("no assertion");
    const expected =
      '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" IssueInstant="2026-12-01T12:00:00Z" Version="2.0"><saml:Issuer>a &amp; b</saml:Issuer>' +
      '<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" a="&#xA;" b="1" xsi:type="xs:string"></saml:AttributeValue></saml:Assertion>';
    expect(canonicalize(assertion)).toBe(expected);
    // With xs in the InclusiveNamespaces PrefixList, as Okta signs: rendered where in scope.
    const withXs = parseXml(document.replace('xmlns:unused="urn:x"', 'xmlns:xs="http://www.w3.org/2001/XMLSchema"')).children.find((node) => node.kind === "element")!;
    if (withXs.kind !== "element") throw new Error("no assertion");
    expect(canonicalize(withXs, { inclusivePrefixes: ["xs"] })).toBe(expected.replace('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"', '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema"'));
  });

  it("renders xmlns=\"\" only where an output ancestor set a default namespace", () => {
    const root = parseXml('<a xmlns="urn:a"><b xmlns=""><c/></b></a>');
    expect(canonicalize(root)).toBe('<a xmlns="urn:a"><b xmlns=""><c></c></b></a>');
    const inner = (root.children[0] as typeof root);
    expect(canonicalize(inner)).toBe("<b><c></c></b>");
  });

  it("verifies an Okta-style signature over typed attribute values with InclusiveNamespaces", () => {
    const o: ResponseOptions = { requestId: "_req", idpEntityId: IDP, audience: SP, acsUrl: ACS, now: START, typedValues: true };
    const xml = responseXml(o, signElement(assertionXml(o), "_a1", rsa, { inclusivePrefixes: "xs" }));
    const result = checkResponse(parseXml(xml), { idpEntityId: IDP, keys: [publicKeyOf(rsa)], spEntityId: SP, acsUrl: ACS, requestId: "_req", now: START, skewMs: 60_000, wantAssertionsSigned: true });
    expect(result.assertion.attributes.get("groups")).toEqual(["hp-admins"]);
    // Without the prefix list the digest covers a form without xs, and moving xs breaks it.
    const moved = xml.replace(' xmlns:xs="http://www.w3.org/2001/XMLSchema"', "").replace("<saml:Assertion ", '<saml:Assertion xmlns:xs="urn:not-xml-schema" ');
    expect(() => checkResponse(parseXml(moved), { idpEntityId: IDP, keys: [publicKeyOf(rsa)], spEntityId: SP, acsUrl: ACS, requestId: "_req", now: START, skewMs: 60_000, wantAssertionsSigned: true })).toThrow(SamlError);
  });

  it("refuses what is outside the subset", () => {
    for (const bad of [
      '<!DOCTYPE a><a/>',
      "<a>&custom;</a>",
      "<a>&#0;</a>",
      "<p:a/>",
      '<a b="1" b="2"/>',
      '<a xmlns:x="urn:x" xmlns:y="urn:x" x:b="1" y:b="2"/>',
      "<a><b></a>",
      "<a/><b/>",
      "<a>&amp</a>",
      `<a>${"<b>".repeat(70)}${"</b>".repeat(70)}</a>`,
    ]) {
      expect(() => parseXml(bad), bad.slice(0, 40)).toThrow(XmlError);
    }
  });

  it("reads metadata and refuses an expired document", () => {
    const xml = idpMetadataXml(IDP, SSO, [rsa, ec]);
    expect(readMetadata(xml, "")).toMatchObject({ entityId: IDP, ssoUrl: SSO });
    expect(readMetadata(xml, "").certificates).toHaveLength(2);
    expect(() => readMetadata(xml.replace(`entityID="${IDP}"`, `entityID="${IDP}" validUntil="2001-01-01T00:00:00Z"`), "")).toThrow(/validUntil/);
    expect(() => readMetadata(xml, "https://other.example.test")).toThrow(/no identity provider/);
  });

  it("validates the options", () => {
    const good: DashboardSamlOptions = { idpEntityId: IDP, idpSsoUrl: SSO, idpCertificates: [rsa.pem], spEntityId: SP, acsUrl: ACS };
    expect(typeof resolveSaml(good)).toBe("object");
    expect(resolveSaml({ ...good, acsUrl: "http://dashboard.example.test/auth/saml/acs" })).toMatch(/https/);
    expect(resolveSaml({ ...good, acsUrl: "https://dashboard.example.test/acs" })).toMatch(/auth\/saml\/acs/);
    expect(resolveSaml({ ...good, idpCertificates: [] })).toMatch(/metadata/);
    expect(resolveSaml({ ...good, idpCertificates: [makeTestKey("rsa", 1024).pem] })).toMatch(/shorter than 2048/);
    expect(resolveSaml({ ...good, clockSkewMs: 3_600_000 })).toMatch(/replaying/);
    expect(resolveSaml({ ...good, idpMetadataUrl: "http://idp.example.test/metadata" })).toMatch(/https/);
  });
});

describe("[dashboard.saml] in the configuration", () => {
  const toml = (extra: string): string => `[dashboard]\nenabled = true\nauth = "saml"\n[dashboard.saml]\nsp_entity_id = "${SP}"\nacs_url = "https://hackerpot.example.test/auth/saml/acs"\n${extra}`;

  it("accepts a metadata URL and refuses what cannot work", () => {
    expect(() => parseConfigText(toml('idp_metadata_url = "https://idp.example.test/metadata"\n[dashboard.saml.roles]\nadmin = ["hp-admins"]\n'), "test.toml")).not.toThrow();
    expect(() => parseConfigText(toml(""), "test.toml")).toThrow(/metadata/);
    expect(() => parseConfigText(toml('idp_metadata_url = "http://idp.example.test/metadata"'), "test.toml")).toThrow(/https/);
    expect(() => parseConfigText(toml('idp_metadata_url = "https://idp.example.test/m"\nclock_skew_ms = 900000'), "test.toml")).toThrow(/clock_skew_ms/);
    expect(() => parseConfigText(`[dashboard]\nauth = "basic"\nusername = "a"\npassword = "b"\n[dashboard.saml]\nsp_entity_id = "x"\n`, "test.toml")).toThrow(/auth is not "saml"/);
  });
});

function publicKeyOf(key: TestKey): KeyObject {
  return new X509Certificate(key.pem).publicKey;
}
