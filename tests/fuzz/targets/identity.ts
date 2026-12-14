/**
 * The parsers in front of identity and evidence, which take bytes from people who are not signed
 * in: the SAML ACS reads an XML document anybody can post, a management credential is checked as
 * a JWT when it is shaped like one, and an RFC 3161 answer is DER from a time-stamping authority.
 * Plus the regular expressions a rule pack may hold, whose checker promises that what it accepts
 * runs quickly on any request.
 */
import { canonicalize, parseXml, XmlError } from "../../../src/dashboard/xml.js";
import { DerError } from "../../../src/internal/der.js";
import { looksLikeJwt } from "../../../src/management/jwt.js";
import { parseTimeStampResponse } from "../../../src/oplog-anchor.js";
import { RULE_LIMITS, regexProblem } from "../../../src/rules/schema.js";
import { check, type FuzzTarget, mutate } from "../harness.js";

// ── SAML's XML reader ────────────────────────────────────────────────────────

const XML_SEEDS = [
  '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0"><saml:Issuer>https://idp.example</saml:Issuer><saml:Assertion ID="_a1"><saml:Subject><saml:NameID>alice<!-- x -->@example.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>',
  '<a xmlns="urn:x" xmlns:b="urn:b" b:c="1" d="&lt;&amp;&quot;"><b:e>text &#x41;&#65;</b:e><?pi data?><![CDATA[<raw>]]></a>',
  '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs"/></ds:Transform></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>',
  '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
];
const XML_DICT = ["<", ">", "</", "/>", "=", '"', "'", "xmlns", "xmlns:", ":", "&amp;", "&lt;", "&#", ";", "<!--", "-->", "<![CDATA[", "]]>", "<?", "?>", "<!DOCTYPE", "<!ENTITY", "ID=", "xml:"];

export const xmlTarget: FuzzTarget = {
  name: "saml-xml",
  description: "The SAML XML reader and Exclusive C14N: XmlError only, and canonical text reads back to itself",
  budgetMs: 1_000,
  generate: (rand) => mutate(rand, XML_SEEDS, { dictionary: XML_DICT, maxLength: 32_768 }),
  run(input) {
    let root: ReturnType<typeof parseXml>;
    try {
      root = parseXml(input);
    } catch (error) {
      if (error instanceof XmlError) return;
      throw error;
    }
    let canonical: string;
    try {
      canonical = canonicalize(root);
    } catch (error) {
      // A canonicalizer refusal is still a refusal of the document, never a crash.
      if (error instanceof XmlError) return;
      throw error;
    }
    // The signature check digests this text: it must be stable under a second pass.
    const again = canonicalize(parseXml(canonical));
    check(again === canonical, "canonical XML does not canonicalize to itself");
  },
};

// ── RFC 3161 answers ─────────────────────────────────────────────────────────

/** A granted answer's outer shape: SEQUENCE { PKIStatusInfo { 0 }, SEQUENCE { … } }. */
const DER_SEEDS = [
  Buffer.from("3082000d3003020100300602010006012a", "hex").toString("latin1"),
  Buffer.from("30153003020102300e0c0c6e6f7420677261" + "6e746564", "hex").toString("latin1"),
  Buffer.from("3080020100", "hex").toString("latin1"),
  Buffer.from("308400000005020100", "hex").toString("latin1"),
];

export const derTarget: FuzzTarget = {
  name: "tsa-der",
  description: "RFC 3161 answers through the bounded DER reader: DerError or a documented refusal only",
  budgetMs: 500,
  generate: (rand) => mutate(rand, DER_SEEDS, { dictionary: ["0", "\u0002", "\u0004", "\u0006", " ", "\u0080", "\u0081", "\u0082", "\u0084", "ÿ", "\u0000"], maxLength: 8_192 }),
  run(input) {
    try {
      const answer = parseTimeStampResponse(Buffer.from(input, "latin1"));
      check(Number.isInteger(answer.status), "a parsed answer has no integer status");
    } catch (error) {
      if (error instanceof DerError) return;
      if (error instanceof Error && error.constructor === Error) return;
      throw error;
    }
  },
};

// ── Credentials shaped like a JWT ────────────────────────────────────────────

const JWT_SEEDS = [
  "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJhbGljZSJ9.c2ln",
  "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
  "ops-key-0123456789abcdef",
  "a.b.c",
  "eyJ.eyJ.eyJ",
];

export const jwtTarget: FuzzTarget = {
  name: "jwt-shape",
  description: "Whether a presented management credential is read as a JWT: never throws, false for anything not three parts",
  budgetMs: 250,
  generate: (rand) => mutate(rand, JWT_SEEDS, { dictionary: [".", "-", "_", "=", "eyJ", '{"alg":"RS256"}', "\u0000", "%2e"], maxLength: 16_384 }),
  run(input) {
    const shaped = looksLikeJwt(input);
    check(typeof shaped === "boolean", "looksLikeJwt answered something other than a boolean");
    if (shaped) check(input.split(".").length === 3, "a credential that is not three parts was read as a JWT");
  },
};

// ── Rule-pack regular expressions ───────────────────────────────────────────

const REGEX_SEEDS = ["^/wp-(admin|login)\\.php$", "admin[^/]{0,400}\\.php", "union\\s+select", "(\\.\\.[/\\\\]){2,4}", "[^/]*/[^/]*\\.env", ".*\\.git/", "a{0,16}b{0,8}", "x+y*z?"];
const REGEX_DICT = [".*", ".+", "*", "+", "?", "{0,16}", "{0,400}", "{2,}", "(", ")", "|", "[^/]", "\\w", "\\d", "\\s", "^", "$", "a", "/", "\\."];

/** Inputs a slow pattern struggles with, independent of the probe's own choices. */
function hostileInputs(pattern: string): string[] {
  const letters = pattern.replace(/[^A-Za-z0-9/._-]/g, "");
  const units = [letters || "a", "a", "/a", "a/", " ", "0", letters.slice(0, -1) || "x"];
  return units.map((unit) => unit.repeat(Math.ceil(RULE_LIMITS.regexScanChars / unit.length)).slice(0, RULE_LIMITS.regexScanChars));
}

export const ruleRegexTarget: FuzzTarget = {
  name: "rule-regex",
  description: "The rule-pack regex checker: what it accepts runs within a small budget on 4 KB of hostile input",
  budgetMs: 2_000,
  scaling: false,
  generate: (rand) => mutate(rand, REGEX_SEEDS, { dictionary: REGEX_DICT, maxLength: 200 }),
  run(input) {
    if (regexProblem(input, "i") !== undefined) return;
    const pattern = new RegExp(input, "i");
    for (const value of hostileInputs(input)) {
      const started = performance.now();
      pattern.test(value);
      const took = performance.now() - started;
      // Four times the load-time budget: room for a busy machine, not for a slow pattern.
      check(took < RULE_LIMITS.regexProbeMs * 4, `an accepted pattern took ${Math.round(took)} ms on ${JSON.stringify(value.slice(0, 16))}… (${value.length} characters)`);
    }
  },
};
