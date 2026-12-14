/**
 * Making honeytokens to plant: fake credentials in the formats an attacker expects, each
 * registered so a use says where it was planted.
 *
 * Everything here is offline and points at nothing but the operator's own infrastructure. The
 * AWS pair is format-valid and random, never a real key, and names the account `000000000000`,
 * which AWS never issues. A database URL names the host the operator gives. URL and document
 * tokens point at this honeypot's own public URL. A hostname token is made only under a DNS
 * zone the operator says they own.
 */
import { randomInt } from "node:crypto";
import { tenantNameProblem } from "../tenancy.js";
import { buildDocx, buildHtmlDocument } from "./document.js";
import { MIN_SUBSTRING_TOKEN_CHARS, sha256Hex, tokenFingerprint } from "./matcher.js";
import { MAX_HONEYTOKEN_FIELD_CHARS } from "./registry.js";
import { HONEYTOKEN_KINDS, type HoneytokenKind, type HoneytokenRecord } from "./types.js";

/**
 * The AWS account id written beside a generated key pair. AWS never issues it.
 * @experimental
 */
export const FAKE_AWS_ACCOUNT_ID = "000000000000";

/** @experimental */
export class HoneytokenGenerateError extends Error {
  override name = "HoneytokenGenerateError";
}

/** @experimental */
export interface GenerateHoneytokenOptions {
  kind: HoneytokenKind;
  /** Where it will be planted. Required: a token nobody can place is a token nobody can act on. */
  location: string;
  owner?: string;
  system?: string;
  /**
   * The tenant the token is planted for: only readers bound to it (and unbound ones) see it.
   * @experimental
   */
  tenant?: string;
  tags?: string[];
  /** ISO-8601 instant after which the token is no longer watched. */
  expiresAt?: string;
  /** This honeypot's public base URL, for URL and document tokens: `https://files.example.com`. */
  publicUrl?: string;
  /** Path prefix URL and document tokens are served under. Default `/t/`. */
  urlPrefix?: string;
  /** A DNS zone the operator owns, for hostname tokens. */
  dnsZone?: string;
  /** Database tokens: the host the URL names, the engine, port and database name. */
  databaseHost?: string;
  databaseEngine?: "postgres" | "mysql";
  databasePort?: number;
  databaseName?: string;
  /** Bearer tokens: the prefix before the underscore. Default `api`. */
  bearerPrefix?: string;
  /** Document tokens: `html` (default) or `docx`. */
  documentFormat?: "html" | "docx";
  /** Document tokens: the title and file name stem. Default "Credentials". */
  documentTitle?: string;
  now?: Date;
}

/** @experimental */
export interface GeneratedHoneytoken {
  /** The record to register. Holds the material for `path` and `substring` tokens. */
  record: HoneytokenRecord;
  /**
   * The material to plant, by name: `aws_access_key_id`, `url`, `connection_string`, `token`.
   * Shown once, to the operator planting it; never logged.
   */
  material: Record<string, string>;
  /** A ready-to-paste snippet: a credentials file, an `.env` line, a link. */
  snippet: string;
  /** Document tokens: the file to plant. */
  file?: { name: string; contentType: string; bytes: Buffer };
}

const BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const LOWER = "abcdefghijklmnopqrstuvwxyz234567";
const SECRET_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * `length` characters drawn uniformly from `alphabet` (`randomInt` has no modulo bias).
 * @experimental
 */
export function randomString(alphabet: string, length: number): string {
  let out = "";
  while (out.length < length) {
    out += alphabet[randomInt(alphabet.length)];
  }
  return out;
}

function newId(): string {
  return `ht_${randomString(LOWER, 12)}`;
}

function field(value: string | undefined, name: string): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed === "") return undefined;
  if (trimmed.length > MAX_HONEYTOKEN_FIELD_CHARS) throw new HoneytokenGenerateError(`${name} is longer than ${MAX_HONEYTOKEN_FIELD_CHARS} characters`);
  // One line: these are shown in log lines and alerts.
  if (/[\r\n]/.test(trimmed)) throw new HoneytokenGenerateError(`${name} must be one line`);
  return trimmed;
}

function baseUrl(options: GenerateHoneytokenOptions): string {
  const raw = options.publicUrl?.trim() ?? "";
  if (raw === "") throw new HoneytokenGenerateError(`a ${options.kind} token needs this honeypot's public URL: set [honeytokens] public_url (or pass --public-url)`);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new HoneytokenGenerateError(`public_url "${raw}" is not a URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new HoneytokenGenerateError(`public_url must be http or https, got ${url.protocol}`);
  return raw.replace(/\/+$/, "");
}

/** A DNS label sequence the operator could own: letters, digits, hyphens, at least one dot. */
const ZONE = /^(?=.{3,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/**
 * Generates one token. Throws `HoneytokenGenerateError` for options that cannot make one.
 * @experimental
 */
export function generateHoneytoken(options: GenerateHoneytokenOptions): GeneratedHoneytoken {
  if (!(HONEYTOKEN_KINDS as readonly string[]).includes(options.kind)) {
    throw new HoneytokenGenerateError(`unknown token kind "${String(options.kind)}": expected one of ${HONEYTOKEN_KINDS.join(", ")}`);
  }
  const location = field(options.location, "location");
  if (location === undefined) throw new HoneytokenGenerateError("a token needs a location: where it will be planted");
  const now = (options.now ?? new Date()).toISOString();
  const base: Omit<HoneytokenRecord, "match" | "fingerprint"> = { id: newId(), kind: options.kind, location, createdAt: now, status: "active", uses: 0, updatedAt: now };
  const owner = field(options.owner, "owner");
  if (owner !== undefined) base.owner = owner;
  const system = field(options.system, "system");
  if (system !== undefined) base.system = system;
  if (options.tenant !== undefined) {
    const problem = tenantNameProblem(options.tenant);
    if (problem !== undefined) throw new HoneytokenGenerateError(`tenant ${problem}`);
    base.tenant = options.tenant;
  }
  const tags = (options.tags ?? []).map((tag) => field(tag, "tag")).filter((tag): tag is string => tag !== undefined);
  if (tags.length > 0) base.tags = tags;
  if (options.expiresAt !== undefined) {
    if (!Number.isFinite(Date.parse(options.expiresAt))) throw new HoneytokenGenerateError(`expires "${options.expiresAt}" is not a date`);
    base.expiresAt = new Date(options.expiresAt).toISOString();
  }
  const prefix = options.urlPrefix ?? "/t/";

  switch (options.kind) {
    case "aws": {
      const keyId = `AKIA${randomString(BASE32, 16)}`;
      const secret = randomString(SECRET_CHARS, 40);
      return {
        record: { ...base, match: "substring", value: keyId, fingerprint: tokenFingerprint(keyId) },
        material: { aws_access_key_id: keyId, aws_secret_access_key: secret, account_id: FAKE_AWS_ACCOUNT_ID, region: "us-east-1" },
        snippet: `[default]\naws_access_key_id = ${keyId}\naws_secret_access_key = ${secret}\nregion = us-east-1\n`,
      };
    }
    case "database": {
      const host = field(options.databaseHost, "database host");
      if (host === undefined) throw new HoneytokenGenerateError("a database token needs a host you control: set [honeytokens] database_host (or pass --host)");
      if (!/^[A-Za-z0-9.:[\]-]+$/.test(host)) throw new HoneytokenGenerateError(`database host "${host}" is not a host name or address`);
      const engine = options.databaseEngine ?? "postgres";
      const port = options.databasePort ?? (engine === "mysql" ? 3306 : 5432);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HoneytokenGenerateError(`database port ${port} is not a port`);
      const name = field(options.databaseName, "database name") ?? "app";
      if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new HoneytokenGenerateError(`database name "${name}" must be letters, digits, "_" or "-"`);
      const user = `svc_${randomString("abcdefghijklmnopqrstuvwxyz0123456789", 8)}`;
      const password = randomString(BASE62, 24);
      const url = `${engine === "mysql" ? "mysql" : "postgres"}://${user}:${password}@${host}:${port}/${name}`;
      return {
        record: { ...base, match: "substring", value: password, fingerprint: tokenFingerprint(password) },
        material: { connection_string: url, user, password, host, port: String(port), database: name },
        snippet: `DATABASE_URL=${url}\n`,
      };
    }
    case "bearer": {
      const head = options.bearerPrefix ?? "api";
      if (!/^[A-Za-z][A-Za-z0-9]{1,15}$/.test(head)) throw new HoneytokenGenerateError(`bearer prefix "${head}" must be 2–16 letters and digits, starting with a letter`);
      const token = `${head}_${randomString(BASE62, 32)}`;
      // Only the hash is kept: a bearer token is matched by candidates of this shape.
      return {
        record: { ...base, match: "sha256", sha256: sha256Hex(token), fingerprint: tokenFingerprint(token) },
        material: { token },
        snippet: `Authorization: Bearer ${token}\n`,
      };
    }
    case "url":
    case "document": {
      const root = baseUrl(options);
      const secret = randomString(BASE62, 24);
      const url = `${root}${prefix}${secret}`;
      const record: HoneytokenRecord = { ...base, match: "path", value: secret, fingerprint: tokenFingerprint(secret) };
      if (options.kind === "url") return { record, material: { url }, snippet: `${url}\n` };
      const title = field(options.documentTitle, "document title") ?? "Credentials";
      const stem = title.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "document";
      const format = options.documentFormat ?? "html";
      const file =
        format === "docx"
          ? { name: `${stem}.docx`, contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", bytes: buildDocx({ title, beaconUrl: url }) }
          : { name: `${stem}.html`, contentType: "text/html; charset=utf-8", bytes: Buffer.from(buildHtmlDocument({ title, beaconUrl: url }), "utf8") };
      return { record, material: { url }, snippet: `${file.name} (opens ${url})\n`, file };
    }
    case "hostname": {
      const zone = options.dnsZone?.trim().toLowerCase().replace(/\.$/, "") ?? "";
      if (zone === "") throw new HoneytokenGenerateError("a hostname token needs a DNS zone you own: set [honeytokens] dns_zone (or pass --zone)");
      if (!ZONE.test(zone)) throw new HoneytokenGenerateError(`dns_zone "${zone}" is not a DNS name`);
      const host = `${randomString(LOWER, 20)}.${zone}`;
      if (host.length < MIN_SUBSTRING_TOKEN_CHARS) throw new HoneytokenGenerateError("the hostname is too short to watch");
      return {
        record: { ...base, match: "substring", value: host, fingerprint: tokenFingerprint(host) },
        material: { hostname: host, url: `https://${host}/` },
        snippet: `${host}\n`,
      };
    }
  }
}
