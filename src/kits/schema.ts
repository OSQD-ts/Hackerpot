import { createHash } from "node:crypto";
import { parse as parseToml } from "smol-toml";
import { ConfigError, Section } from "../config/reader.js";
import { MIN_SUBSTRING_TOKEN_CHARS } from "../honeytokens/matcher.js";
import type { HoneytokenKind } from "../honeytokens/types.js";
import { contentFiles, PACK_LIMITS, type PackAlgorithm, type PackSource } from "../rules/pack.js";
import { RuleError } from "../rules/schema.js";
import { cleanPackPath } from "../rules/tar.js";

/**
 * The deception kit: decoy content an organisation authors once and rolls out like a rule pack.
 *
 * ```
 * internal-wiki/
 *   kit.toml          name, version, routes, banners, shell files, honeytokens, robots, labels
 *   content/…         the bodies and files kit.toml points at (UTF-8 text only)
 *   README.md         optional
 *   manifest.json     every other file's SHA-256 — written by `hackerpot kits sign`
 *   manifest.sig      the signature over manifest.json's exact bytes
 * ```
 *
 * A kit is data. Its pages are static bodies with a handful of placeholders filled in once when
 * the kit is activated (`{{hostname}}`, `{{token:<id>}}`…), never a template language: nothing in
 * a kit runs on the server, and nothing from a request is ever written into a kit's output. The
 * format, the signature and the size limits are the rule packs' own (src/rules/pack.ts); only
 * the contents differ. Every check here runs before a kit can be installed or activated, and a
 * kit that fails one is refused whole.
 */

/** @experimental */
export class KitError extends RuleError {
  constructor(message: string) {
    super(message);
    this.name = "KitError";
  }
}

/**
 * Limits on what one kit may hold, on top of the pack limits (`PACK_LIMITS`: 1 MiB a file,
 * 8 MiB and 256 files a kit).
 * @experimental
 */
export const KIT_LIMITS = Object.freeze({
  routes: 200,
  shellFiles: 200,
  honeytokens: 100,
  labels: 16,
  headersPerRoute: 16,
  /** A route body, after placeholders are filled in. */
  bodyBytes: 256 * 1024,
  /** A fake file the shell's `cat` answers with. */
  shellFileBytes: 64 * 1024,
  bannerChars: 200,
  motdChars: 4096,
  /** Kits active at once. */
  active: 16,
});

/**
 * The response content types a kit route may declare: text a browser or a scanner reads, and
 * nothing a browser would run as a document of its own kind (no SVG, no JavaScript).
 * @experimental
 */
export const KIT_CONTENT_TYPES: readonly string[] = ["text/html", "text/plain", "text/css", "text/csv", "text/xml", "text/markdown", "application/json", "application/xml", "application/yaml"];

/**
 * The placeholders a kit's text may use. `token:<id>` is one of the kit's own honeytokens. All
 * are filled in once, when the kit is activated; none reads the request.
 * @experimental
 */
export const KIT_PLACEHOLDERS: readonly string[] = ["hostname", "sensor", "site", "kit", "version", "year", "date", "token:<id>"];

/** Headers a route may not set: framing and connection management belong to the server. */
const REFUSED_HEADERS = new Set(["content-type", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer", "proxy-authenticate", "proxy-authorization", "host"]);

/** Token kinds a kit may plant: material matched as a substring. URL and document tokens need the registry's own prefix. */
const KIT_TOKEN_KINDS = ["aws", "database", "bearer", "hostname"] as const satisfies readonly HoneytokenKind[];

const KIT_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
const KIT_VERSION = /^[0-9A-Za-z.+-]{1,64}$/;
const ITEM_ID = /^[a-z0-9][a-z0-9-]{0,47}$/;
const LABEL = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
const PLACEHOLDER = /\{\{\s*([^{}]*?)\s*\}\}/g;
// Control characters other than tab, LF and CR. A kit's text goes to terminals and browsers.
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const META_FILE = "kit.toml";
const ALLOWED_TOP = new Set([META_FILE, "README.md", "manifest.json", "manifest.sig"]);

/** @experimental */
export interface KitRoute {
  /** Unique in the kit. The decoy id is `<kit>.<id>`. */
  id: string;
  description: string;
  /** An absolute request path. */
  path: string;
  match: "exact" | "prefix" | "anywhere";
  /** Only this method; undefined: any. */
  method?: string | undefined;
  score: number;
  status: number;
  contentType: string;
  headers: Record<string, string>;
  /** The body with its placeholders still in. */
  body: string;
  /** The response action. Default `decoy-content`. */
  respondWith: string;
  labels: string[];
}

/** @experimental */
export interface KitBanners {
  ssh?: { ident?: string | undefined; hostname?: string | undefined; motd?: string | undefined } | undefined;
  ftp?: { banner?: string | undefined } | undefined;
  smtp?: { banner?: string | undefined; hostname?: string | undefined } | undefined;
  telnet?: { banner?: string | undefined; hostname?: string | undefined; motd?: string | undefined } | undefined;
}

/** @experimental */
export interface KitShellFile {
  /** An absolute path on the fake box: what `cat` and `ls` answer for. */
  path: string;
  content: string;
}

/** @experimental */
export interface KitHoneytoken {
  /** Unique in the kit; `{{token:<id>}}` names it. */
  id: string;
  value: string;
  kind: (typeof KIT_TOKEN_KINDS)[number];
  /** Where the kit plants it, as the registry and the incident show it. */
  location: string;
}

/** @experimental */
export interface DeceptionKit {
  name: string;
  version: string;
  description: string;
  /** Higher wins where two active kits set the same thing. Default 100. */
  priority: number;
  /** Added to every detection the kit's routes raise. */
  labels: string[];
  routes: KitRoute[];
  banners: KitBanners;
  shell: { hostname?: string | undefined; files: KitShellFile[] };
  honeytokens: KitHoneytoken[];
  robots: { disallow: string[]; advertiseRoutes: boolean };
  /** Where it was read from. */
  origin: string;
  /** SHA-256 of every content file, by path: what `kits diff` compares. */
  files: Record<string, string>;
  /** Who signed it; undefined for an unsigned kit loaded with `allow_unsigned`. */
  signer?: { keyId: string; algorithm: PackAlgorithm } | undefined;
}

const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

/**
 * The placeholders a piece of kit text uses, refused when one is not in `KIT_PLACEHOLDERS` or
 * names a token the kit does not plant.
 */
function checkPlaceholders(text: string, tokens: ReadonlySet<string>, where: string): void {
  for (const match of text.matchAll(PLACEHOLDER)) {
    const name = match[1] ?? "";
    if (name.startsWith("token:")) {
      if (!tokens.has(name.slice(6))) throw new KitError(`${where} uses {{${name}}}, but the kit plants no honeytoken "${name.slice(6)}"`);
      continue;
    }
    if (!KIT_PLACEHOLDERS.includes(name)) throw new KitError(`${where} uses {{${name}}}; the placeholders are ${KIT_PLACEHOLDERS.map((p) => `{{${p}}}`).join(", ")}`);
  }
}

/**
 * The values the placeholders are filled with.
 * @experimental
 */
export interface PlaceholderValues {
  hostname: string;
  sensor: string;
  site: string;
  /** Epoch ms the kit is activated at. */
  now: number;
}

/**
 * A kit's text with its placeholders filled in. Only names `checkPlaceholders` admitted can be
 * present; anything else is left as written.
 * @experimental
 */
export function fillPlaceholders(text: string, kit: Pick<DeceptionKit, "name" | "version" | "honeytokens">, values: PlaceholderValues): string {
  if (!text.includes("{{")) return text;
  const date = new Date(values.now).toISOString();
  return text.replace(PLACEHOLDER, (whole, raw: string) => {
    if (raw.startsWith("token:")) return kit.honeytokens.find((token) => token.id === raw.slice(6))?.value ?? whole;
    switch (raw) {
      case "hostname":
        return values.hostname;
      case "sensor":
        return values.sensor;
      case "site":
        return values.site;
      case "kit":
        return kit.name;
      case "version":
        return kit.version;
      case "year":
        return date.slice(0, 4);
      case "date":
        return date.slice(0, 10);
      default:
        return whole;
    }
  });
}

function text(source: PackSource, path: string, where: string, limit: number): string {
  const clean = cleanPackPath(path);
  if (clean === undefined || clean !== path || path.startsWith("/")) throw new KitError(`${where}: "${path}" is not a relative path inside the kit (no "..", no leading "/")`);
  if (!clean.startsWith("content/")) throw new KitError(`${where}: "${path}" must be under content/`);
  const data = source.files.get(clean);
  if (data === undefined) throw new KitError(`${where}: ${path} is not in the kit`);
  if (data.length > limit) throw new KitError(`${where}: ${path} is larger than ${limit} bytes`);
  return data.toString("utf8");
}

function inlineOrFile(section: Section, inlineKey: string, fileKey: string, source: PackSource, where: string, limit: number): string | undefined {
  const inline = section.string(inlineKey);
  const file = section.string(fileKey);
  if (inline !== undefined && file !== undefined) section.fail(inlineKey, `give ${inlineKey} or ${fileKey}, not both`);
  const value = file !== undefined ? text(source, file, `${where} ${fileKey}`, limit) : inline;
  if (value !== undefined && Buffer.byteLength(value) > limit) section.fail(inlineKey, `is larger than ${limit} bytes`);
  return value;
}

function oneLine(section: Section, key: string, max: number): string | undefined {
  const value = section.string(key);
  if (value === undefined) return undefined;
  if (value.length === 0 || value.length > max || /[\r\n]/.test(value) || CONTROL.test(value)) section.fail(key, `must be one line of 1 to ${max} printable characters`);
  return value;
}

function labels(section: Section, key: string): string[] {
  const list = section.stringArray(key, []);
  if (list.length > KIT_LIMITS.labels) section.fail(key, `holds more than ${KIT_LIMITS.labels} labels`);
  for (const label of list) if (!LABEL.test(label)) section.fail(key, `"${label.slice(0, 64)}" is not a label: letters, digits and ":._-", at most 64`);
  return list;
}

/** A request path a route may claim: absolute, no `..`, no query, nothing a terminal or a log would choke on. */
function routePathProblem(path: string): string | undefined {
  if (!path.startsWith("/") || path.length > 512) return "must be an absolute path of at most 512 characters";
  if (/[?#\s]/.test(path) || CONTROL.test(path)) return "must not hold a query, a fragment, whitespace or control characters";
  if (path.split("/").some((segment) => segment === ".." || segment === ".")) return 'must not hold "." or ".." segments';
  return undefined;
}

/** A path on the fake box. */
function shellPathProblem(path: string): string | undefined {
  if (!path.startsWith("/") || path.length > 256) return "must be an absolute path of at most 256 characters";
  if (/\s/.test(path) || CONTROL.test(path) || path.endsWith("/")) return "must name a file: no whitespace, no control characters, no trailing /";
  if (path.split("/").some((segment) => segment === ".." || segment === ".")) return 'must not hold "." or ".." segments';
  return undefined;
}

function contentTypeProblem(value: string): string | undefined {
  const [type, ...params] = value.split(";").map((part) => part.trim());
  if (!KIT_CONTENT_TYPES.includes((type ?? "").toLowerCase())) return `"${(type ?? "").slice(0, 64)}" is not one of ${KIT_CONTENT_TYPES.join(", ")}`;
  if (params.some((param) => !/^charset=[A-Za-z0-9._-]{1,32}$/i.test(param))) return "may carry only a charset parameter";
  return undefined;
}

/**
 * The kit's name and version from `kit.toml`, without the rest: what the manifest is checked against.
 * @experimental
 */
export function kitMeta(source: PackSource): { name: string; version: string } {
  const raw = readKitToml(source);
  const name = raw["name"];
  const version = raw["version"];
  if (typeof name !== "string" || !KIT_NAME.test(name)) throw new KitError(`deception kit ${source.origin}: kit.toml name must be lower-case letters, digits and dashes (at most 63)`);
  if (typeof version !== "string" || !KIT_VERSION.test(version)) throw new KitError(`deception kit ${source.origin}: kit.toml version must be a version string such as 1.2.0`);
  return { name, version };
}

function readKitToml(source: PackSource): Record<string, unknown> {
  const data = source.files.get(META_FILE);
  if (data === undefined) throw new KitError(`deception kit ${source.origin} has no ${META_FILE}`);
  try {
    return parseToml(data.toString("utf8")) as Record<string, unknown>;
  } catch (err) {
    throw new KitError(`deception kit ${source.origin}: ${META_FILE} is not valid TOML: ${(err as Error).message.split("\n")[0]}`);
  }
}

/**
 * Parses and validates a kit, without looking at any signature. Every refusal is a `KitError`
 * naming the file and the key. Use `loadKit` to read one for real.
 * @experimental
 */
export function parseKit(source: PackSource): DeceptionKit {
  const where = `deception kit ${source.origin}`;
  // The layout first: only kit.toml, a README and content/, and only text in content/.
  let total = 0;
  for (const [path, data] of contentFiles(source)) {
    total += data.length;
    if (data.length > PACK_LIMITS.fileBytes) throw new KitError(`${where}: ${path} is larger than ${PACK_LIMITS.fileBytes} bytes`);
    if (cleanPackPath(path) !== path) throw new KitError(`${where}: "${path}" is not a usable path`);
    if (!ALLOWED_TOP.has(path) && !path.startsWith("content/")) throw new KitError(`${where}: ${path} is not part of a kit; put files under content/`);
    if (path.startsWith("content/") && (data.includes(0) || !Buffer.from(data.toString("utf8"), "utf8").equals(data))) throw new KitError(`${where}: ${path} is not UTF-8 text; a kit holds text only`);
  }
  if (source.files.size > PACK_LIMITS.files) throw new KitError(`${where} holds more than ${PACK_LIMITS.files} files`);
  if (total > PACK_LIMITS.packBytes) throw new KitError(`${where} holds more than ${PACK_LIMITS.packBytes} bytes`);

  const meta = kitMeta(source);
  const root = new Section(`${where}: ${META_FILE}`, "", readKitToml(source));
  try {
    root.string("name");
    root.string("version");
    const description = root.string("description", "").slice(0, 500);
    const priority = root.integer("priority", 100);
    if (priority < 0 || priority > 1000) root.fail("priority", `must be from 0 to 1000, got ${priority}`);
    const kitLabels = labels(root, "labels");

    // Honeytokens first: the text below may name them.
    const tokenSections = root.sections("honeytokens") ?? [];
    if (tokenSections.length > KIT_LIMITS.honeytokens) root.fail("honeytokens", `holds more than ${KIT_LIMITS.honeytokens} tokens`);
    const honeytokens: KitHoneytoken[] = tokenSections.map((section: Section) => {
      const id = section.string("id");
      if (id === undefined || !ITEM_ID.test(id)) section.fail("id", "is required: lower-case letters, digits and dashes, at most 48");
      const value = section.string("value");
      if (value === undefined || value.length < MIN_SUBSTRING_TOKEN_CHARS || value.length > 256 || /\s/.test(value) || CONTROL.test(value)) {
        section.fail("value", `is required: ${MIN_SUBSTRING_TOKEN_CHARS} to 256 characters without whitespace, long enough never to appear in ordinary traffic`);
      }
      if (value.includes("{{")) section.fail("value", "cannot hold a placeholder");
      const kind = section.enum("kind", KIT_TOKEN_KINDS, "database");
      const location = oneLine(section, "location", 200) ?? `deception kit ${meta.name}`;
      section.done();
      return { id, value, kind, location };
    });
    const tokenIds = new Set<string>();
    const tokenValues = new Set<string>();
    for (const token of honeytokens) {
      if (tokenIds.has(token.id)) root.fail("honeytokens", `has two tokens with the id "${token.id}"`);
      if (tokenValues.has(token.value)) root.fail("honeytokens", `token "${token.id}" has the same value as another; each value must be unique, or a use could not say which was harvested`);
      tokenIds.add(token.id);
      tokenValues.add(token.value);
    }
    for (const a of tokenValues) {
      for (const b of tokenValues) if (a !== b && a.includes(b)) root.fail("honeytokens", "one token's value contains another's, so a use of the longer would also report the shorter");
    }

    const routeSections = root.sections("routes") ?? [];
    if (routeSections.length > KIT_LIMITS.routes) root.fail("routes", `holds more than ${KIT_LIMITS.routes} routes`);
    const routes: KitRoute[] = routeSections.map((section: Section) => {
      const id = section.string("id");
      if (id === undefined || !ITEM_ID.test(id)) section.fail("id", "is required: lower-case letters, digits and dashes, at most 48");
      const path = section.string("path");
      if (path === undefined) section.fail("path", "is required");
      const pathProblem = routePathProblem(path);
      if (pathProblem !== undefined) section.fail("path", pathProblem);
      const match = section.enum("match", ["exact", "prefix", "anywhere"] as const, "exact");
      const method = section.string("method");
      if (method !== undefined && !/^[A-Z]{1,16}$/.test(method)) section.fail("method", "must be an upper-case method such as GET");
      const score = section.integer("score", 8);
      if (score < 0 || score > 100) section.fail("score", `must be from 0 to 100, got ${score}`);
      const status = section.integer("status", 200);
      if (status < 200 || status > 599) section.fail("status", `must be from 200 to 599, got ${status}`);
      const contentType = section.string("content_type", "text/html; charset=utf-8");
      const typeProblem = contentTypeProblem(contentType);
      if (typeProblem !== undefined) section.fail("content_type", typeProblem);
      const headers = section.stringTable("headers") ?? {};
      if (Object.keys(headers).length > KIT_LIMITS.headersPerRoute) section.fail("headers", `holds more than ${KIT_LIMITS.headersPerRoute} headers`);
      for (const [name, value] of Object.entries(headers)) {
        if (!HEADER_NAME.test(name)) section.fail(`headers.${name.slice(0, 64)}`, "is not a header name");
        if (REFUSED_HEADERS.has(name.toLowerCase())) section.fail(`headers.${name}`, "is set by the server; a kit cannot set it (use content_type for the type)");
        if (value.length > 1024 || /[\r\n]/.test(value) || CONTROL.test(value)) section.fail(`headers.${name}`, "must be one line of at most 1024 printable characters");
        checkPlaceholders(value, tokenIds, `${where}: route "${id}" header ${name}`);
      }
      const body = inlineOrFile(section, "body", "body_file", source, `${where}: route "${id}"`, KIT_LIMITS.bodyBytes) ?? "";
      checkPlaceholders(body, tokenIds, `${where}: route "${id}" body`);
      const description = oneLine(section, "description", 200) ?? `Deception kit ${meta.name}: ${path}`;
      const respondWith = section.string("respond_with", "decoy-content");
      if (!/^[a-z][a-z0-9-]{0,63}$/.test(respondWith)) section.fail("respond_with", "must be a response action id");
      const routeLabels = labels(section, "labels");
      section.done();
      return { id, description, path, match, method, score, status, contentType, headers, body, respondWith, labels: routeLabels };
    });
    const routeIds = new Set<string>();
    const routeKeys = new Set<string>();
    for (const route of routes) {
      if (routeIds.has(route.id)) root.fail("routes", `has two routes with the id "${route.id}"`);
      const key = `${route.method ?? "*"} ${route.match} ${route.path.toLowerCase()}`;
      if (routeKeys.has(key)) root.fail("routes", `route "${route.id}" claims the same path as another route in the kit`);
      routeIds.add(route.id);
      routeKeys.add(key);
    }

    const banners: KitBanners = {};
    const sshSection = root.section("ssh");
    const sshIdent = sshSection.string("ident");
    if (sshIdent !== undefined && !/^[A-Za-z0-9._+-]{1,64}$/.test(sshIdent)) sshSection.fail("ident", 'must be the software part of "SSH-2.0-<ident>": letters, digits and "._+-", at most 64');
    const ssh = { ident: sshIdent, hostname: hostnameOf(sshSection), motd: inlineOrFile(sshSection, "motd", "motd_file", source, `${where}: [ssh]`, KIT_LIMITS.motdChars) };
    sshSection.done();
    if (ssh.ident !== undefined || ssh.hostname !== undefined || ssh.motd !== undefined) banners.ssh = ssh;
    const ftpSection = root.section("ftp");
    const ftp = { banner: oneLine(ftpSection, "banner", KIT_LIMITS.bannerChars) };
    ftpSection.done();
    if (ftp.banner !== undefined) banners.ftp = ftp;
    const smtpSection = root.section("smtp");
    const smtp = { banner: oneLine(smtpSection, "banner", KIT_LIMITS.bannerChars), hostname: hostnameOf(smtpSection) };
    smtpSection.done();
    if (smtp.banner !== undefined || smtp.hostname !== undefined) banners.smtp = smtp;
    const telnetSection = root.section("telnet");
    const telnet = { banner: oneLine(telnetSection, "banner", KIT_LIMITS.bannerChars), hostname: hostnameOf(telnetSection), motd: inlineOrFile(telnetSection, "motd", "motd_file", source, `${where}: [telnet]`, KIT_LIMITS.motdChars) };
    telnetSection.done();
    if (telnet.banner !== undefined || telnet.hostname !== undefined || telnet.motd !== undefined) banners.telnet = telnet;
    for (const [protocol, values] of Object.entries(banners) as Array<[string, Record<string, string | undefined>]>) {
      for (const [key, value] of Object.entries(values)) if (value !== undefined) checkPlaceholders(value, tokenIds, `${where}: [${protocol}] ${key}`);
    }

    const shellSection = root.section("shell");
    const shellHostname = hostnameOf(shellSection);
    const fileSections = shellSection.sections("files") ?? [];
    if (fileSections.length > KIT_LIMITS.shellFiles) shellSection.fail("files", `holds more than ${KIT_LIMITS.shellFiles} files`);
    const shellFiles: KitShellFile[] = fileSections.map((section: Section) => {
      const path = section.string("path");
      if (path === undefined) section.fail("path", "is required");
      const problem = shellPathProblem(path);
      if (problem !== undefined) section.fail("path", problem);
      const content = inlineOrFile(section, "content", "file", source, `${where}: shell file ${path}`, KIT_LIMITS.shellFileBytes);
      if (content === undefined) section.fail("content", "give content or file");
      checkPlaceholders(content, tokenIds, `${where}: shell file ${path}`);
      section.done();
      return { path, content };
    });
    shellSection.done();
    const shellPaths = new Set<string>();
    for (const file of shellFiles) {
      if (shellPaths.has(file.path)) root.fail("shell.files", `names ${file.path} twice`);
      shellPaths.add(file.path);
    }

    const robotsSection = root.section("robots");
    const disallow = robotsSection.stringArray("disallow", []);
    if (disallow.length > KIT_LIMITS.routes) robotsSection.fail("disallow", `holds more than ${KIT_LIMITS.routes} paths`);
    for (const path of disallow) {
      const problem = routePathProblem(path);
      if (problem !== undefined) robotsSection.fail("disallow", `"${path.slice(0, 64)}" ${problem}`);
    }
    const advertiseRoutes = robotsSection.boolean("advertise_routes", true);
    robotsSection.done();
    root.done();

    return {
      ...meta,
      description,
      priority,
      labels: kitLabels,
      routes,
      banners,
      shell: { hostname: shellHostname, files: shellFiles },
      honeytokens,
      robots: { disallow, advertiseRoutes },
      origin: source.origin,
      files: Object.fromEntries(contentFiles(source).map(([path, data]) => [path, sha256(data)])),
    };
  } catch (err) {
    if (err instanceof ConfigError) throw new KitError(err.message);
    throw err;
  }
}

function hostnameOf(section: Section): string | undefined {
  const value = section.string("hostname");
  if (value !== undefined && !/^[A-Za-z0-9]([A-Za-z0-9.-]{0,62})$/.test(value)) section.fail("hostname", "must be a host name: letters, digits, dots and dashes, at most 63");
  return value;
}
