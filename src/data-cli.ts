/**
 * The command-line half of data governance: `hackerpot privacy …` and `hackerpot store …`.
 *
 * These work offline, against the stores the configuration describes, so an operator can
 * answer an access or erasure request, find a known address in pseudonymised data, read an
 * encrypted hit log or rotate its key without a running service or a management API key.
 * The service has the same requests over its management API (`/privacy/subjects/:ip`), which
 * also clears the running process's memory; these commands cannot reach that, and say so.
 *
 * stdout is the artifact (the token, the export, the decrypted lines); stderr is the
 * conversation, so `hackerpot privacy export 203.0.113.7 > export.json` produces a file that
 * is exactly the export.
 */
import { existsSync } from "node:fs";
import { ConfigError } from "./config/reader.js";
import { buildPseudonymizer, createStore, fileEncryption } from "./config/build.js";
import type { HackerpotConfig } from "./config/schema.js";
import { SubjectError, SubjectRequests } from "./privacy/subjects.js";
import { RecordCipher } from "./stores/cipher.js";
import { listArchives } from "./stores/archive.js";
import { forEachLine, rewriteSegment } from "./stores/rewrite.js";

export const PRIVACY_USAGE = `privacy commands
  hackerpot privacy pseudonym <ip>       The token [privacy] key gives this address
  hackerpot privacy export <ip>          Every stored record from this address, as JSON
  hackerpot privacy erase <ip> [--yes]   Remove this address from every configured store`;

export const STORE_USAGE = `store commands
  hackerpot store decrypt <file>         A hit log or archive (.jsonl or .jsonl.gz) as plain JSONL
  hackerpot store rekey [--plain]        Re-seal the file store and its archives under the
                                         current key (--plain: write every line unencrypted)`;

interface Io {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: Io = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

function onlyAddress(args: string[], command: string): string {
  const [address, ...extra] = args;
  if (address === undefined) throw new ConfigError(`${command}: expects an IP address`);
  if (extra.length > 0) throw new ConfigError(`${command}: unexpected argument "${extra[0]}"`);
  try {
    return SubjectRequests.address(address);
  } catch (err) {
    if (err instanceof SubjectError) throw new ConfigError(`${command}: ${err.message}`);
    throw err;
  }
}

/** `hackerpot privacy <pseudonym|export|erase> …`. Resolves to the exit code. */
export async function privacyCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb === "pseudonym") {
    const address = onlyAddress(rest, "privacy pseudonym");
    if (config.privacy.key === "") throw new ConfigError("privacy pseudonym: no [privacy] key is configured (or PRIVACY_KEY)");
    // Built from the key alone: an operator may look up a token while pseudonymisation is
    // still off, to check what turning it on will write.
    const pseudonymizer = buildPseudonymizer({ ...config, privacy: { ...config.privacy, pseudonymize: true } });
    io.out(`${pseudonymizer!.pseudonym(address)}\n`);
    return 0;
  }
  if (verb === "export" || verb === "erase") {
    const yes = rest.includes("--yes");
    const args = rest.filter((arg) => arg !== "--yes");
    if (verb === "export" && yes) throw new ConfigError('privacy export: unexpected argument "--yes"');
    const address = onlyAddress(args, `privacy ${verb}`);
    return verb === "export" ? exportSubject(config, address, io) : eraseSubject(config, address, yes, io);
  }
  io.err(`${verb === undefined ? "privacy: expects a command" : `privacy: unknown command "${verb}"`}\n\n${PRIVACY_USAGE}\n`);
  return 1;
}

/** The configured stores, opened for one request and always closed. */
async function withStores<T>(config: HackerpotConfig, io: Io, run: (requests: SubjectRequests) => Promise<T>): Promise<T> {
  const onError = (error: Error): void => io.err(`hackerpot: store: ${error.message}\n`);
  const built = createStore(config, onError);
  if (!config.store.file.enabled && !config.store.redis.enabled && !config.store.elastic.enabled) {
    io.err("note: no persistent store is configured; a memory store lives only inside the running service, so use its management API (GET/DELETE /privacy/subjects/:ip)\n");
  }
  try {
    const requests = new SubjectRequests({ store: built.store, pseudonymizer: built.privacy?.pseudonymizer, onPrivacyAction: (event) => io.err(`${JSON.stringify({ kind: "privacy", ...event })}\n`) });
    return await run(requests);
  } finally {
    await built.close();
  }
}

async function exportSubject(config: HackerpotConfig, address: string, io: Io): Promise<number> {
  return withStores(config, io, async (requests) => {
    const report = await requests.export(address, { by: "cli" });
    io.out(`${JSON.stringify(report, null, 2)}\n`);
    const total = report.stores.reduce((sum, part) => sum + part.hits.length, 0);
    io.err(`${total} record(s) from ${report.stores.length} store(s)${report.stores.some((part) => part.truncated) ? "; at least one store returned a truncated export" : ""}\n`);
    return 0;
  });
}

async function eraseSubject(config: HackerpotConfig, address: string, yes: boolean, io: Io): Promise<number> {
  return withStores(config, io, async (requests) => {
    if (!yes) {
      // A dry run first: erasure cannot be undone, so the default is to say what it would do.
      const preview = await requests.export(address, { by: "cli (dry run)" });
      const total = preview.stores.reduce((sum, part) => sum + part.hits.length, 0);
      io.err(`would erase ${total} record(s) from ${preview.stores.map((part) => `${part.store} (${part.hits.length})`).join(", ") || "no store"}, plus the address's scores.\nRe-run with --yes to erase. Stop the service first when the file store is configured, or use the running service's management API instead.\n`);
      return 1;
    }
    const report = await requests.erase(address, { by: "cli" });
    io.out(`${JSON.stringify(report, null, 2)}\n`);
    io.err("note: this erased the stores only; a running service still holds the address in memory until it restarts or the management API's erasure is used\n");
    return report.errors.length > 0 ? 1 : 0;
  });
}

/** `hackerpot store <decrypt|rekey> …`. Resolves to the exit code. */
export async function storeCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb === "decrypt") {
    const [file, ...extra] = rest;
    if (file === undefined) throw new ConfigError("store decrypt: expects a file");
    if (extra.length > 0) throw new ConfigError(`store decrypt: unexpected argument "${extra[0]}"`);
    if (!existsSync(file)) throw new ConfigError(`store decrypt: "${file}" does not exist`);
    const encryption = fileEncryption(config);
    if (!encryption) throw new ConfigError("store decrypt: no [store.file] key, key_file, old_keys or HIT_LOG_KEY is configured");
    const cipher = new RecordCipher(encryption);
    let lines = 0;
    let failed = 0;
    await forEachLine(file, (line) => {
      lines += 1;
      const plain = cipher.open(line);
      if (plain === undefined) failed += 1;
      else io.out(`${plain}\n`);
    });
    io.err(`${lines - failed} of ${lines} line(s) written${failed > 0 ? `; ${failed} could not be opened with the configured keys` : ""}\n`);
    return failed > 0 ? 1 : 0;
  }
  if (verb === "rekey") {
    const plain = rest.includes("--plain");
    const extra = rest.filter((arg) => arg !== "--plain");
    if (extra.length > 0) throw new ConfigError(`store rekey: unexpected argument "${extra[0]}"`);
    if (!config.store.file.enabled) throw new ConfigError("store rekey: no [store.file] is configured");
    const encryption = fileEncryption(config);
    if (!plain && encryption?.key === undefined) throw new ConfigError("store rekey: [store.file] encrypt is off or has no key; set encrypt = true with a key, or pass --plain to decrypt everything");
    if (!encryption) throw new ConfigError("store rekey --plain: no key is configured to read encrypted lines with");
    const cipher = new RecordCipher(encryption);
    const path = config.store.file.path;
    const segments = [...listArchives(path).reverse(), path];
    let changed = 0;
    let unreadable = 0;
    let files = 0;
    for (const segment of segments) {
      const result = await rewriteSegment(segment, (line) => {
        if (!plain && RecordCipher.keyIdOf(line) === cipher.keyId) return line;
        const text = cipher.open(line);
        if (text === undefined) {
          unreadable += 1;
          return line;
        }
        return plain ? text : cipher.seal(text);
      });
      changed += result.changed;
      if (result.rewritten) files += 1;
    }
    io.err(`${changed} line(s) ${plain ? "decrypted" : `re-sealed under key ${cipher.keyId}`} across ${files} of ${segments.length} file(s)${unreadable > 0 ? `; ${unreadable} line(s) could not be opened and were left as they were` : ""}\nRun this with the service stopped: a live writer appending meanwhile would race the rewrite.\n`);
    return unreadable > 0 ? 1 : 0;
  }
  io.err(`${verb === undefined ? "store: expects a command" : `store: unknown command "${verb}"`}\n\n${STORE_USAGE}\n`);
  return 1;
}
