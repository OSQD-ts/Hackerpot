/**
 * A strict, bounded XML reader and Exclusive XML Canonicalization, for SAML and nothing else.
 *
 * No XML library, on purpose, for the same reason `oidc.ts` has no JWT library: the part of XML
 * a SAML service provider must get right is small, and every general-purpose parser carries the
 * features that make SAML dangerous — document type declarations, external entities, entity
 * expansion, XInclude — behind switches somebody has to remember to turn off. This one has no
 * such switches because it has no such features:
 *
 * - **No DTD, ever.** `<!DOCTYPE` (and any other `<!` that is not a comment or CDATA) is a parse
 *   error, so there is nothing to declare an entity in: XXE and entity expansion ("billion
 *   laughs") have no syntax to arrive through.
 * - **Only the five predefined entities and character references**, each checked against the
 *   characters XML 1.0 allows.
 * - **Bounded** in characters, depth, element count and attributes per element, so a hostile
 *   document costs a refusal, not memory.
 * - **Namespaces are resolved while parsing**, and an undeclared prefix is an error, so every
 *   element is matched by namespace URI and local name, never by a prefix an attacker chose.
 *
 * Canonicalization is Exclusive XML Canonicalization 1.0 without comments
 * (`http://www.w3.org/2001/10/xml-exc-c14n#`), with the InclusiveNamespaces PrefixList some
 * identity providers send, applied to one element subtree with one element optionally left out
 * (the enveloped-signature transform). That is the only canonicalization a SAML signature is
 * verified with here; see `saml.ts`.
 */

export const XML_NS = "http://www.w3.org/XML/1998/namespace";

/** Longest document parsed, in characters. A SAML response with a few hundred groups is under 100 KB. */
export const MAX_XML_CHARS = 512 * 1024;
const MAX_DEPTH = 64;
const MAX_NODES = 20_000;
const MAX_ATTRIBUTES = 64;

export class XmlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "XmlError";
  }
}

export interface XmlAttribute {
  /** As written: `ID`, `xml:lang`, `xsi:type`. */
  name: string;
  prefix: string;
  local: string;
  /** `""` for an unprefixed attribute, which is in no namespace. */
  ns: string;
  /** After XML attribute-value normalization. */
  value: string;
}

export interface XmlElement {
  kind: "element";
  name: string;
  prefix: string;
  local: string;
  /** The element's namespace URI; `""` for none. */
  ns: string;
  attributes: XmlAttribute[];
  /** Every prefix in scope here (`""` for the default namespace), declared here or above. */
  scope: ReadonlyMap<string, string>;
  children: XmlNode[];
  parent: XmlElement | undefined;
}

export type XmlNode = XmlElement | { kind: "text"; value: string } | { kind: "comment" } | { kind: "pi"; target: string; data: string };

const NAME = /^[\p{L}_][\p{L}\p{N}._-]*(?::[\p{L}_][\p{L}\p{N}._-]*)?$/u;
// XML 1.0 forbids these anywhere, written or referenced.
const FORBIDDEN_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]/;

function allowedCodePoint(code: number): boolean {
  return code === 0x9 || code === 0xa || code === 0xd || (code >= 0x20 && code <= 0xd7ff) || (code >= 0xe000 && code <= 0xfffd) || (code >= 0x10000 && code <= 0x10ffff);
}

function decodeReferences(raw: string): string {
  if (!raw.includes("&")) return raw;
  return raw.replace(/&([^;&\s]{0,16});?/g, (match, body: string) => {
    if (!match.endsWith(";")) throw new XmlError("an ampersand that does not start a reference");
    if (body === "lt") return "<";
    if (body === "gt") return ">";
    if (body === "amp") return "&";
    if (body === "quot") return '"';
    if (body === "apos") return "'";
    let code = Number.NaN;
    if (/^#x[0-9a-fA-F]{1,6}$/.test(body)) code = Number.parseInt(body.slice(2), 16);
    else if (/^#[0-9]{1,7}$/.test(body)) code = Number.parseInt(body.slice(1), 10);
    if (Number.isNaN(code)) throw new XmlError(`the entity reference &${body.slice(0, 16)}; is not one of XML's five, and this reader declares no others`);
    if (!allowedCodePoint(code)) throw new XmlError("a character reference to a character XML does not allow");
    return String.fromCodePoint(code);
  });
}

/**
 * Parses one document into a tree. Throws {@link XmlError} for anything outside the subset:
 * a DTD, an unknown entity, an undeclared prefix, a duplicate attribute, a limit passed.
 */
export function parseXml(input: string): XmlElement {
  if (input.length > MAX_XML_CHARS) throw new XmlError("the document is larger than any SAML message should be");
  // XML 2.11: every line ending reaches the application as a single LF.
  const text = input.replace(/\r\n?/g, "\n");
  if (FORBIDDEN_CHARS.test(text)) throw new XmlError("the document contains characters XML does not allow");
  let at = 0;
  let nodes = 0;
  let root: XmlElement | undefined;
  const stack: XmlElement[] = [];
  const baseScope = new Map<string, string>([["xml", XML_NS]]);

  const fail = (what: string): never => {
    throw new XmlError(`${what} (at character ${at})`);
  };
  const count = (): void => {
    nodes += 1;
    if (nodes > MAX_NODES) fail("the document has more nodes than any SAML message should");
  };
  const append = (node: XmlNode): void => {
    const parent = stack[stack.length - 1];
    if (parent === undefined) {
      if (node.kind === "text" && node.value.trim() !== "") fail("text outside the root element");
      return;
    }
    const last = parent.children[parent.children.length - 1];
    if (node.kind === "text" && last?.kind === "text") last.value += node.value;
    else parent.children.push(node);
  };

  // The XML declaration, if any, is not a processing instruction and is not kept.
  if (text.startsWith("<?xml") && /^<\?xml[\s?]/.test(text)) {
    const end = text.indexOf("?>");
    if (end === -1) fail("an unterminated XML declaration");
    at = end + 2;
  }

  while (at < text.length) {
    const lt = text.indexOf("<", at);
    if (lt === -1) {
      append({ kind: "text", value: decodeReferences(text.slice(at)) });
      at = text.length;
      break;
    }
    if (lt > at) {
      const raw = text.slice(at, lt);
      if (raw.includes("]]>")) fail("]]> in text");
      append({ kind: "text", value: decodeReferences(raw) });
    }
    at = lt;
    if (text.startsWith("<!--", at)) {
      const end = text.indexOf("-->", at + 4);
      if (end === -1) fail("an unterminated comment");
      count();
      append({ kind: "comment" });
      at = end + 3;
      continue;
    }
    if (text.startsWith("<![CDATA[", at)) {
      if (stack.length === 0) fail("CDATA outside the root element");
      const end = text.indexOf("]]>", at + 9);
      if (end === -1) fail("an unterminated CDATA section");
      append({ kind: "text", value: text.slice(at + 9, end) });
      at = end + 3;
      continue;
    }
    if (text.startsWith("<!", at)) fail("a document type declaration or other markup declaration, which this reader refuses (no DTDs, no entities)");
    if (text.startsWith("<?", at)) {
      const end = text.indexOf("?>", at + 2);
      if (end === -1) fail("an unterminated processing instruction");
      const body = text.slice(at + 2, end);
      const match = /^([^\s?]+)(?:\s+([\s\S]*))?$/.exec(body);
      if (match === null || !NAME.test(match[1]!) || match[1]!.toLowerCase() === "xml") fail("a malformed processing instruction");
      count();
      append({ kind: "pi", target: match![1]!, data: match![2] ?? "" });
      at = end + 2;
      continue;
    }
    if (text.startsWith("</", at)) {
      const end = text.indexOf(">", at);
      if (end === -1) fail("an unterminated end tag");
      const name = text.slice(at + 2, end).trimEnd();
      const open = stack.pop();
      if (open === undefined || open.name !== name) fail(`an end tag </${name.slice(0, 40)}> that closes nothing open`);
      at = end + 1;
      continue;
    }
    // A start tag.
    if (root !== undefined && stack.length === 0) fail("a second root element");
    let cursor = at + 1;
    const nameMatch = /^[^\s/>]+/.exec(text.slice(cursor, cursor + 512));
    if (nameMatch === null || !NAME.test(nameMatch[0])) fail("a malformed element name");
    const name = nameMatch![0];
    cursor += name.length;
    const rawAttributes: Array<{ name: string; value: string }> = [];
    let selfClosing = false;
    for (;;) {
      const space = /^\s*/.exec(text.slice(cursor, cursor + 4096))![0];
      cursor += space.length;
      if (cursor >= text.length) fail("an unterminated start tag");
      if (text.startsWith("/>", cursor)) {
        selfClosing = true;
        cursor += 2;
        break;
      }
      if (text[cursor] === ">") {
        cursor += 1;
        break;
      }
      if (space === "" && rawAttributes.length > 0) fail("attributes not separated by whitespace");
      const attribute = /^([^\s=/>]+)\s*=\s*(["'])/.exec(text.slice(cursor, cursor + 600));
      if (attribute === null || !NAME.test(attribute[1]!)) fail("a malformed attribute");
      const quote = attribute![2]!;
      const valueStart = cursor + attribute![0].length;
      const valueEnd = text.indexOf(quote, valueStart);
      if (valueEnd === -1) fail("an unterminated attribute value");
      const raw = text.slice(valueStart, valueEnd);
      if (raw.includes("<")) fail("< in an attribute value");
      if (rawAttributes.length >= MAX_ATTRIBUTES) fail("more attributes on one element than any SAML message has");
      if (rawAttributes.some((existing) => existing.name === attribute![1])) fail(`the attribute ${attribute![1]!.slice(0, 40)} twice on one element`);
      // Attribute-value normalization for CDATA attributes (no DTD declares any other type):
      // literal whitespace becomes a space; a character reference keeps its character.
      rawAttributes.push({ name: attribute![1]!, value: decodeReferences(raw.replace(/[\t\n]/g, " ")) });
      cursor = valueEnd + 1;
    }
    at = cursor;
    if (stack.length >= MAX_DEPTH) fail("elements nested deeper than any SAML message is");
    count();

    const parent = stack[stack.length - 1];
    const scope = new Map(parent?.scope ?? baseScope);
    const plain: Array<{ name: string; value: string }> = [];
    for (const attribute of rawAttributes) {
      if (attribute.name === "xmlns") {
        if (attribute.value === XML_NS) fail("the XML namespace bound as the default namespace");
        scope.set("", attribute.value);
      } else if (attribute.name.startsWith("xmlns:")) {
        const prefix = attribute.name.slice(6);
        if (prefix === "xmlns" || (prefix === "xml" && attribute.value !== XML_NS) || (prefix !== "xml" && attribute.value === XML_NS)) fail("a reserved namespace prefix rebound");
        if (attribute.value === "") fail("a namespace prefix undeclared (XML Namespaces 1.0 does not allow it)");
        scope.set(prefix, attribute.value);
      } else plain.push(attribute);
    }
    const split = (qualified: string): [string, string] => {
      const colon = qualified.indexOf(":");
      return colon === -1 ? ["", qualified] : [qualified.slice(0, colon), qualified.slice(colon + 1)];
    };
    const [prefix, local] = split(name);
    const ns = prefix === "" ? (scope.get("") ?? "") : scope.get(prefix);
    if (ns === undefined) fail(`the prefix ${prefix.slice(0, 40)} is not declared`);
    const attributes: XmlAttribute[] = [];
    const seen = new Set<string>();
    for (const attribute of plain) {
      const [attrPrefix, attrLocal] = split(attribute.name);
      const attrNs = attrPrefix === "" ? "" : scope.get(attrPrefix);
      if (attrNs === undefined) fail(`the prefix ${attrPrefix.slice(0, 40)} is not declared`);
      const key = `${attrNs}\u0000${attrLocal}`;
      if (seen.has(key)) fail("two attributes with the same namespace and name");
      seen.add(key);
      attributes.push({ name: attribute.name, prefix: attrPrefix, local: attrLocal, ns: attrNs!, value: attribute.value });
    }
    const element: XmlElement = { kind: "element", name, prefix, local, ns: ns!, attributes, scope, children: [], parent };
    if (parent === undefined) root = element;
    else parent.children.push(element);
    if (!selfClosing) stack.push(element);
  }
  if (stack.length > 0) fail(`the element ${stack[stack.length - 1]!.name.slice(0, 40)} is never closed`);
  if (root === undefined) fail("no root element");
  return root!;
}

/** An attribute in no namespace, by name. */
export function attr(element: XmlElement, local: string): string | undefined {
  return element.attributes.find((attribute) => attribute.ns === "" && attribute.local === local)?.value;
}

/** Child elements with this namespace and local name. */
export function childrenOf(element: XmlElement, ns: string, local: string): XmlElement[] {
  return element.children.filter((child): child is XmlElement => child.kind === "element" && child.ns === ns && child.local === local);
}

/** Every element child. */
export function elementChildren(element: XmlElement): XmlElement[] {
  return element.children.filter((child): child is XmlElement => child.kind === "element");
}

/**
 * The element's own text: its text children joined, comments skipped.
 *
 * Joined rather than the first text node, because the signature covers the canonical form,
 * which has no comments: `admin@example.com<!---->.evil.test` is signed as
 * `admin@example.com.evil.test`, and reading only up to the comment would sign somebody in as
 * a different person than the one the identity provider vouched for.
 */
export function textOf(element: XmlElement): string {
  let out = "";
  for (const child of element.children) if (child.kind === "text") out += child.value;
  return out;
}

/** Every element in the subtree, the root included, in document order. */
export function descendants(element: XmlElement): XmlElement[] {
  const out: XmlElement[] = [];
  const walk = (node: XmlElement): void => {
    out.push(node);
    for (const child of node.children) if (child.kind === "element") walk(child);
  };
  walk(element);
  return out;
}

function escapeText(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#xD;");
}

function escapeAttribute(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;").replace(/\t/g, "&#x9;").replace(/\n/g, "&#xA;").replace(/\r/g, "&#xD;");
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Exclusive XML Canonicalization 1.0, without comments, of `apex` and its subtree.
 *
 * `omit` is left out with everything under it (the enveloped-signature transform removes the
 * Signature element this way). `inclusivePrefixes` is the InclusiveNamespaces PrefixList, with
 * `#default` for the default namespace: those prefixes are rendered as inclusive
 * canonicalization would, wherever they are in scope.
 */
export function canonicalize(apex: XmlElement, options: { omit?: XmlElement | undefined; inclusivePrefixes?: readonly string[] } = {}): string {
  const inclusive = new Set((options.inclusivePrefixes ?? []).map((prefix) => (prefix === "#default" ? "" : prefix)));
  const parts: string[] = [];
  const render = (element: XmlElement, rendered: ReadonlyMap<string, string>): void => {
    // Visibly utilized: the element's own prefix (the default namespace when it has none) and
    // every prefixed attribute's, `xml` aside, which is never declared.
    const wanted = new Set<string>([element.prefix]);
    for (const attribute of element.attributes) if (attribute.prefix !== "" && attribute.prefix !== "xml") wanted.add(attribute.prefix);
    for (const prefix of inclusive) if (element.scope.has(prefix)) wanted.add(prefix);
    const declarations: Array<[string, string]> = [];
    const next = new Map(rendered);
    for (const prefix of wanted) {
      if (prefix === "xml") continue;
      const uri = element.scope.get(prefix) ?? "";
      if (prefix === "") {
        if ((rendered.get("") ?? "") === uri) continue;
      } else if (rendered.get(prefix) === uri) continue;
      declarations.push([prefix, uri]);
      next.set(prefix, uri);
    }
    declarations.sort((a, b) => compareCodeUnits(a[0], b[0]));
    const attributes = [...element.attributes].sort((a, b) => compareCodeUnits(a.ns, b.ns) || compareCodeUnits(a.local, b.local));
    parts.push(`<${element.name}`);
    for (const [prefix, uri] of declarations) parts.push(prefix === "" ? ` xmlns="${escapeAttribute(uri)}"` : ` xmlns:${prefix}="${escapeAttribute(uri)}"`);
    for (const attribute of attributes) parts.push(` ${attribute.name}="${escapeAttribute(attribute.value)}"`);
    parts.push(">");
    for (const child of element.children) {
      if (child.kind === "element") {
        if (child !== options.omit) render(child, next);
      } else if (child.kind === "text") parts.push(escapeText(child.value));
      else if (child.kind === "pi") parts.push(child.data === "" ? `<?${child.target}?>` : `<?${child.target} ${child.data}?>`);
    }
    parts.push(`</${element.name}>`);
  };
  render(apex, new Map());
  return parts.join("");
}
