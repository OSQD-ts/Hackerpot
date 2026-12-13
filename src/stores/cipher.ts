/**
 * Encryption at rest for the file store, one record at a time.
 *
 * A hit log on disk is a list of who probed this host, with what, and from where, kept for
 * weeks and copied into every backup of the volume it sits on. Encrypting the whole file
 * would make it unreadable to `tail`, break append-only writing and turn one damaged byte into
 * a lost file, so each line is sealed on its own instead: AES-256-GCM under a fresh 96-bit
 * nonce, written as
 *
 *     hpe1:<key id>:<base64 of nonce | ciphertext | tag>
 *
 * The versioned prefix is what lets plain and encrypted lines sit in the same file: turning
 * encryption on does not require rewriting history first, and `hackerpot store rekey` can
 * migrate a file a line at a time. The key id names which key sealed the line, so a rotated
 * key is a new current key plus the old one kept as decrypt-only, and every line still opens.
 * The prefix and key id are authenticated as associated data, so a line cannot be relabelled
 * to another key without the tag failing.
 *
 * Random nonces under one key are safe for about 2^32 records before the collision risk is
 * worth thinking about; rotate the key long before a single deployment writes four billion
 * hits.
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import { base32 } from "../privacy/pseudonym.js";

/** Marks an encrypted line. The digit is the format version. */
export const ENCRYPTED_LINE_PREFIX = "hpe1:";

const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Decodes a key as written in config: 64 hex characters, or base64 of exactly 32 bytes.
 * Anything else is refused, because a passphrase stretched here would be a weak key that
 * looks like a strong one.
 */
export function parseFileKey(value: string): Buffer {
  const text = value.trim();
  if (/^[0-9a-f]{64}$/i.test(text)) return Buffer.from(text, "hex");
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) {
    const bytes = Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    if (bytes.length === 32) return bytes;
  }
  throw new Error("an encryption key must be 32 bytes, written as 64 hex characters or as base64 (openssl rand -base64 32)");
}

/** The public id of a key: 8 base32 characters, safe to log and to write beside each line. */
export function fileKeyId(key: Buffer): string {
  return base32(createHmac("sha256", key).update("hackerpot/file-key-id/v1").digest().subarray(0, 5));
}

export interface RecordCipherOptions {
  /** The key new lines are sealed with. Absent means "decrypt only": nothing new is encrypted. */
  key?: string | Buffer | undefined;
  /** Retired keys, kept so lines they sealed still open. Never used to encrypt. */
  oldKeys?: ReadonlyArray<string | Buffer>;
}

/** Seals and opens single lines. See the module comment. */
export class RecordCipher {
  /** The id of the current key, or undefined when this cipher only decrypts. */
  readonly keyId: string | undefined;
  private readonly current: Buffer | undefined;
  private readonly keys = new Map<string, Buffer>();

  constructor(options: RecordCipherOptions) {
    const asKey = (value: string | Buffer): Buffer => (typeof value === "string" ? parseFileKey(value) : value);
    for (const old of options.oldKeys ?? []) {
      const key = asKey(old);
      if (key.length !== 32) throw new Error("an encryption key must be 32 bytes");
      this.keys.set(fileKeyId(key), key);
    }
    if (options.key !== undefined) {
      const key = asKey(options.key);
      if (key.length !== 32) throw new Error("an encryption key must be 32 bytes");
      this.current = key;
      this.keyId = fileKeyId(key);
      this.keys.set(this.keyId, key);
    }
  }

  /** True when this cipher seals new lines. */
  get encrypts(): boolean {
    return this.current !== undefined;
  }

  /** Seals one line of text. Without a current key the line is returned unchanged. */
  seal(plain: string): string {
    if (!this.current || this.keyId === undefined) return plain;
    const header = `${ENCRYPTED_LINE_PREFIX}${this.keyId}:`;
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", this.current, nonce);
    cipher.setAAD(Buffer.from(header));
    const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
    return `${header}${Buffer.concat([nonce, body, cipher.getAuthTag()]).toString("base64")}`;
  }

  /**
   * The plain text of one line: decrypted when sealed, unchanged when it was never encrypted,
   * and undefined when it is sealed but no known key opens it (a wrong key, a retired key not
   * listed, or a damaged line). Never throws: a reader treats undefined as a damaged record.
   */
  open(line: string): string | undefined {
    if (!line.startsWith(ENCRYPTED_LINE_PREFIX)) return line;
    const rest = line.slice(ENCRYPTED_LINE_PREFIX.length);
    const colon = rest.indexOf(":");
    if (colon === -1) return undefined;
    const key = this.keys.get(rest.slice(0, colon));
    if (!key) return undefined;
    try {
      const raw = Buffer.from(rest.slice(colon + 1).trim(), "base64");
      if (raw.length < NONCE_BYTES + TAG_BYTES) return undefined;
      const decipher = createDecipheriv("aes-256-gcm", key, raw.subarray(0, NONCE_BYTES));
      decipher.setAAD(Buffer.from(`${ENCRYPTED_LINE_PREFIX}${rest.slice(0, colon)}:`));
      decipher.setAuthTag(raw.subarray(raw.length - TAG_BYTES));
      return Buffer.concat([decipher.update(raw.subarray(NONCE_BYTES, raw.length - TAG_BYTES)), decipher.final()]).toString("utf8");
    } catch {
      return undefined;
    }
  }

  /** The key id a sealed line names, or undefined for a plain line. */
  static keyIdOf(line: string): string | undefined {
    if (!line.startsWith(ENCRYPTED_LINE_PREFIX)) return undefined;
    const rest = line.slice(ENCRYPTED_LINE_PREFIX.length);
    const colon = rest.indexOf(":");
    return colon === -1 ? undefined : rest.slice(0, colon);
  }
}
