/**
 * The grammar of a secret reference.
 *
 * A secret-bearing config value may name where the secret lives instead of holding it:
 * `file:/run/secrets/x`, `env:NAME`, `vault:secret/hackerpot#api_key`, `aws-sm:<id>`,
 * `gcp-sm:projects/p/secrets/s/versions/latest`, `azure-kv:<vault>/<secret>`. The file then
 * says where a credential comes from and can be committed, printed and reviewed, while the
 * value stays with whatever already guards it.
 *
 * The grammar is strict on purpose. A value that starts with a known scheme and does not parse
 * is an error rather than a literal, so a typo in a reference fails at load instead of
 * quietly becoming a password nobody can type. The price is that a literal secret which really
 * does start with `file:` or `env:` has to be written with the escape: `literal:` followed by
 * the value, verbatim. Only the schemes below are recognised, and only in secret-bearing keys,
 * so a random secret would have to begin with one of these exact words and a colon to collide.
 */

/**
 * Every scheme recognised, in the order the documentation lists them.
 * @experimental
 */
export const SECRET_SCHEMES = ["file", "env", "vault", "aws-sm", "gcp-sm", "azure-kv"] as const;
/** @experimental */
export type SecretScheme = (typeof SECRET_SCHEMES)[number];

/**
 * The escape for a literal value that would otherwise read as a reference.
 * @experimental
 */
export const LITERAL_PREFIX = "literal:";

/**
 * Longest reference accepted. A reference is a short locator; a long one is a pasted value.
 * @experimental
 */
export const MAX_REFERENCE_CHARS = 1024;

/** @experimental */
export type SecretReference =
  | { scheme: "file"; path: string }
  | { scheme: "env"; name: string }
  | { scheme: "vault"; mount: string; path: string; field: string | undefined }
  | { scheme: "aws-sm"; secretId: string; field: string | undefined }
  | { scheme: "gcp-sm"; name: string; field: string | undefined }
  | { scheme: "azure-kv"; vault: string; secret: string; version: string | undefined };

/**
 * Thrown for a value that starts like a reference and is not a valid one.
 * @experimental
 */
export class SecretReferenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecretReferenceError";
  }
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** A path segment as Vault and the cloud providers spell them: no spaces, no `#`, no `..`. */
const SEGMENT = /^[A-Za-z0-9._@+=,-]+$/;
const AZURE_VAULT = /^[A-Za-z0-9-]{3,24}$/;
const AZURE_NAME = /^[A-Za-z0-9-]{1,127}$/;

/**
 * The scheme a value starts with, or undefined when it starts with none of them.
 * @experimental
 */
export function schemeOf(value: string): SecretScheme | undefined {
  const colon = value.indexOf(":");
  if (colon <= 0) return undefined;
  const scheme = value.slice(0, colon);
  return (SECRET_SCHEMES as readonly string[]).includes(scheme) ? (scheme as SecretScheme) : undefined;
}

/**
 * True when the value is a reference (well-formed or not), and so is not a secret in itself.
 * @experimental
 */
export function isSecretReference(value: unknown): value is string {
  return typeof value === "string" && schemeOf(value) !== undefined;
}

/**
 * True when the value is written with the `literal:` escape.
 * @experimental
 */
export function isEscapedLiteral(value: unknown): value is string {
  return typeof value === "string" && value.startsWith(LITERAL_PREFIX);
}

/**
 * The value with the `literal:` escape removed, or unchanged.
 * @experimental
 */
export function unescapeLiteral(value: string): string {
  return value.startsWith(LITERAL_PREFIX) ? value.slice(LITERAL_PREFIX.length) : value;
}

function splitField(rest: string, what: string): [string, string | undefined] {
  const hash = rest.indexOf("#");
  if (hash === -1) return [rest, undefined];
  const field = rest.slice(hash + 1);
  if (field === "" || field.includes("#")) throw new SecretReferenceError(`${what}: the field after "#" must be one non-empty name`);
  return [rest.slice(0, hash), field];
}

function segments(path: string, what: string): string[] {
  const parts = path.split("/");
  // Which segment is said by position, never by quoting it: a reference that does not parse may
  // be a secret pasted where a reference was meant, and this message reaches the log.
  parts.forEach((part, index) => {
    if (part === "" || part === "." || part === ".." || !SEGMENT.test(part)) {
      throw new SecretReferenceError(`${what}: path segment ${index + 1} is empty, "." or "..", or has a character other than letters, digits and ._@+=,-`);
    }
  });
  return parts;
}

/**
 * Parses a reference. Returns undefined for a value that is not one (a literal); throws
 * `SecretReferenceError` for a value that starts with a scheme and does not parse.
 * Messages describe the shape expected and never repeat the value.
 * @experimental
 */
export function parseSecretReference(value: string): SecretReference | undefined {
  const scheme = schemeOf(value);
  if (scheme === undefined) return undefined;
  if (value.length > MAX_REFERENCE_CHARS) throw new SecretReferenceError(`a ${scheme}: reference may be at most ${MAX_REFERENCE_CHARS} characters`);
  const rest = value.slice(scheme.length + 1);
  const escapeHint = `; to use a literal value that starts with "${scheme}:", write it as "literal:${scheme}:…"`;
  switch (scheme) {
    case "file": {
      if (!rest.startsWith("/") || rest.includes("\0")) throw new SecretReferenceError(`file: needs an absolute path, such as file:/run/secrets/name${escapeHint}`);
      return { scheme, path: rest };
    }
    case "env": {
      if (!ENV_NAME.test(rest)) throw new SecretReferenceError(`env: needs a variable name of letters, digits and "_", such as env:DASHBOARD_PASSWORD${escapeHint}`);
      return { scheme, name: rest };
    }
    case "vault": {
      const [path, field] = splitField(rest, "vault:");
      const parts = segments(path, "vault:");
      if (parts.length < 2) throw new SecretReferenceError(`vault: needs <mount>/<path>[#field], such as vault:secret/hackerpot#api_key${escapeHint}`);
      return { scheme, mount: parts[0]!, path: parts.slice(1).join("/"), field };
    }
    case "aws-sm": {
      const [secretId, field] = splitField(rest, "aws-sm:");
      if (secretId === "" || !/^[A-Za-z0-9/_+=.@:-]{1,2048}$/.test(secretId)) throw new SecretReferenceError(`aws-sm: needs a secret name or ARN, such as aws-sm:prod/hackerpot#api_key${escapeHint}`);
      return { scheme, secretId, field };
    }
    case "gcp-sm": {
      const [name, field] = splitField(rest, "gcp-sm:");
      const parts = segments(name, "gcp-sm:");
      const shaped = parts[0] === "projects" && parts[2] === "secrets" && (parts.length === 4 || (parts.length === 6 && parts[4] === "versions"));
      if (!shaped) throw new SecretReferenceError(`gcp-sm: needs projects/<project>/secrets/<secret>[/versions/<version>][#field]${escapeHint}`);
      return { scheme, name: parts.length === 4 ? `${name}/versions/latest` : name, field };
    }
    case "azure-kv": {
      const parts = rest.split("/");
      if (parts.length < 2 || parts.length > 3 || !AZURE_VAULT.test(parts[0]!) || !AZURE_NAME.test(parts[1]!) || (parts[2] !== undefined && !/^[A-Za-z0-9]{1,64}$/.test(parts[2]))) {
        throw new SecretReferenceError(`azure-kv: needs <vault>/<secret>[/<version>], such as azure-kv:my-vault/hackerpot-api-key${escapeHint}`);
      }
      return { scheme, vault: parts[0]!, secret: parts[1]!, version: parts[2] };
    }
  }
}

/**
 * True for a value that is not the secret itself yet: a reference, or a value written with the
 * `literal:` escapeHint. Checks on a secret's shape (a minimum length, a key encoding) skip these
 * when the file is parsed and run on the resolved value instead.
 * @experimental
 */
export function isIndirectSecret(value: unknown): boolean {
  return isSecretReference(value) || isEscapedLiteral(value);
}

/**
 * The references a resolved config was built from, by key, so printing it can show where each
 * secret came from rather than a redaction marker. Held beside the config rather than in it, so
 * the config keeps its shape and a comparison of two configs compares values.
 */
const REFERENCES = new WeakMap<object, ReadonlyMap<string, string>>();

/** @experimental */
export function rememberReferences(config: object, references: ReadonlyMap<string, string>): void {
  REFERENCES.set(config, references);
}

/**
 * The references a config was resolved from, by display key, or undefined when none were.
 * @experimental
 */
export function referencesOf(config: object): ReadonlyMap<string, string> | undefined {
  return REFERENCES.get(config);
}
