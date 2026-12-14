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
import { readFile } from "node:fs/promises";
import net from "node:net";
import { ConfigError } from "./config/reader.js";
import { buildPseudonymizer, createStore, effectiveFilePath, fileEncryption } from "./config/build.js";
import { SecretResolver } from "./config/secrets.js";
import { KeyService } from "./secrets/kms.js";
import { pruneRetiredDataKeys, rotateDataKey } from "./stores/data-keys.js";
import type { HackerpotConfig } from "./config/schema.js";
import { SubjectError, SubjectHoldError, SubjectRequests } from "./privacy/subjects.js";
import { createHolds } from "./archive/build.js";
import { isPseudonym } from "./privacy/pseudonym.js";
import { RecordCipher } from "./stores/cipher.js";
import { listArchives } from "./stores/archive.js";
import { forEachLine, rewriteSegment } from "./stores/rewrite.js";
import { buildRekeyMapping, collectTokens, MAX_REKEY_CANDIDATES, MAX_REKEY_TOKENS, remapPseudonymText } from "./privacy/rekey.js";
import { canonicalAddress } from "./privacy/pseudonym.js";
import type { RedisStore } from "./stores/redis.js";
import type { ElasticStore } from "./stores/elastic.js";
import type { PostgresStore } from "./stores/postgres.js";
import type { HoneypotHit } from "./types.js";

export const PRIVACY_USAGE = `privacy commands
  hackerpot privacy pseudonym <ip>       The token [privacy] key gives this address
  hackerpot privacy export <ip>          Every stored record from this address, as JSON
  hackerpot privacy erase <ip> [--yes]   Remove this address from every configured store
  hackerpot privacy rekey [--addresses <file>] [--yes]
                                         Move stored tokens from [privacy] previous_keys to key,
                                         for the addresses it can name (see docs/operations/privacy.md)`;

export const STORE_USAGE = `store commands
  hackerpot store decrypt <file>         A hit log or archive (.jsonl or .jsonl.gz) as plain JSONL
  hackerpot store rekey [--plain]        Re-seal the file store, its archives, the triage file and
                                         the honeytoken registry file under the current key; with
                                         [store.file] kms, under a new data key first
                                         (--plain: write every line unencrypted)
  hackerpot store migrate                Apply the [store.postgres] schema migrations this version needs
                                         (under an advisory lock: safe beside running replicas)
  hackerpot store status                 The [store.postgres] migrations applied and pending, and its
                                         partitions; exits 1 while any is pending`;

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
    // stderr, so the token alone is still the artifact: during a rotation the same address may
    // also be stored under these.
    pseudonymizer!.previousPseudonyms(address).forEach((token, index) => io.err(`previous key ${pseudonymizer!.previous[index]!.keyId}: ${token}\n`));
    return 0;
  }
  if (verb === "rekey") return rekeyCommand(config, rest, io);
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
  // Legal holds: an erasure that reaches held records is refused, as the service refuses it.
  const holds = createHolds(config, { pseudonymizer: buildPseudonymizer(config) });
  const built = createStore(config, onError, holds ? { holds } : {});
  await built.start?.();
  if (!config.store.file.enabled && !config.store.redis.enabled && !config.store.elastic.enabled && !config.store.postgres.enabled && !config.store.clickhouse.enabled) {
    io.err("note: no persistent store is configured; a memory store lives only inside the running service, so use its management API (GET/DELETE /privacy/subjects/:ip)\n");
  }
  try {
    const requests = new SubjectRequests({ store: built.store, pseudonymizer: built.privacy?.pseudonymizer, holds, onPrivacyAction: (event) => io.err(`${JSON.stringify({ kind: "privacy", ...event })}\n`) });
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
    let report: Awaited<ReturnType<SubjectRequests["erase"]>>;
    try {
      report = await requests.erase(address, { by: "cli" });
    } catch (err) {
      if (err instanceof SubjectHoldError) {
        io.err(`privacy erase: ${err.message}\n`);
        return 1;
      }
      throw err;
    }
    io.out(`${JSON.stringify(report, null, 2)}\n`);
    io.err("note: this erased the stores only; a running service still holds the address in memory until it restarts or the management API's erasure is used\n");
    return report.errors.length > 0 ? 1 : 0;
  });
}

/** Reads `--name value` / `--name=value` out of `args`. */
function takeOption(args: string[], name: string): string | undefined {
  const at = args.findIndex((arg) => arg === `--${name}` || arg.startsWith(`--${name}=`));
  if (at === -1) return undefined;
  const arg = args[at]!;
  if (arg.includes("=")) {
    args.splice(at, 1);
    return arg.slice(name.length + 3);
  }
  const value = args[at + 1];
  if (value === undefined || value.startsWith("-")) throw new ConfigError(`--${name}: expects a value`);
  args.splice(at, 2);
  return value;
}

/** The addresses in a list file: one per line, `#` comments and blank lines skipped, at most the candidate cap. */
async function readAddressList(path: string): Promise<{ addresses: string[]; skipped: number }> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    throw new ConfigError(`privacy rekey: --addresses "${path}" cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  const addresses: string[] = [];
  let skipped = 0;
  for (const raw of text.split("\n")) {
    const line = raw.replace(/#.*/, "").trim();
    if (line === "") continue;
    if (net.isIP(line) === 0) skipped += 1;
    else if (addresses.length < MAX_REKEY_CANDIDATES) addresses.push(canonicalAddress(line));
  }
  return { addresses, skipped };
}

/**
 * `hackerpot privacy rekey`: collects the tokens every configured store holds, works out which
 * it can move from a previous key to the current one (see privacy/rekey.ts), and with `--yes`
 * moves them. A dry run first, as erasure does. Each store's move is idempotent, so a run that
 * stops part-way (a timeout, a kill) is finished by running it again.
 */
async function rekeyCommand(config: HackerpotConfig, argv: string[], io: Io): Promise<number> {
  const args = [...argv];
  const addressFile = takeOption(args, "addresses");
  const yes = args.includes("--yes");
  const extra = args.filter((arg) => arg !== "--yes");
  if (extra.length > 0) throw new ConfigError(`privacy rekey: unexpected argument "${extra[0]}"`);
  if (config.privacy.key === "") throw new ConfigError("privacy rekey: no [privacy] key is configured (or PRIVACY_KEY); it is the key tokens are moved to");
  if (config.privacy.previousKeys.length === 0) throw new ConfigError("privacy rekey: [privacy] previous_keys is empty (or PRIVACY_PREVIOUS_KEYS); list the key the stored tokens were written with");
  const pseudonymizer = buildPseudonymizer({ ...config, privacy: { ...config.privacy, pseudonymize: true } })!;
  const list = addressFile !== undefined ? await readAddressList(addressFile) : { addresses: [], skipped: 0 };
  if (list.skipped > 0) io.err(`note: ${list.skipped} line(s) of ${addressFile} are not IP addresses and were skipped\n`);

  // One backend at a time, unwrapped (no pseudonymiser in front, no retention sweep), so what is
  // read and written is exactly what is stored.
  const only = (which: "redis" | "elastic" | "postgres"): HackerpotConfig => ({
    ...config,
    privacy: { ...config.privacy, pseudonymize: false },
    store: {
      ...config.store,
      file: { ...config.store.file, enabled: false },
      redis: { ...config.store.redis, enabled: which === "redis", retentionSeconds: 0 },
      elastic: { ...config.store.elastic, enabled: which === "elastic", retentionSeconds: 0 },
      postgres: { ...config.store.postgres, enabled: which === "postgres", retentionSeconds: 0 },
      clickhouse: { ...config.store.clickhouse, enabled: false },
    },
  });
  const onError = (error: Error): void => io.err(`hackerpot: store: ${error.message}\n`);
  const found = new Set<string>();
  const report: Record<string, unknown> = {};
  // Legal holds: a token on a held record is not moved anywhere (a held record is never
  // rewritten), and neither is a token a hold names. Hits held by a time range, case or query are
  // found by reading the file store; Redis and Elasticsearch are not read hit by hit, so while
  // such a hold is active their tokens are left alone.
  const holds = createHolds(config, { pseudonymizer });
  const heldTokens = new Set<string>();
  for (const hold of holds?.active() ?? []) for (const value of [...(hold.ips ?? []), ...(hold.caseMembers?.ips ?? [])]) if (isPseudonym(value)) heldTokens.add(value);
  const broadHold = (holds?.active() ?? []).some((hold) => hold.ips === undefined);
  const opened: Array<{ name: "redis" | "elastic" | "postgres"; store: RedisStore | ElasticStore | PostgresStore; close: () => Promise<void> }> = [];
  try {
    const cipher = config.store.file.enabled ? (() => {
      const encryption = fileEncryption(config);
      return encryption ? new RecordCipher(encryption) : undefined;
    })() : undefined;
    const segments = config.store.file.enabled ? [...listArchives(config.store.file.path).reverse(), config.store.file.path] : [];
    for (const segment of segments) {
      await forEachLine(segment, (line) => {
        const text = cipher ? cipher.open(line) : line;
        if (text !== undefined) {
          collectTokens(text, found, MAX_REKEY_TOKENS);
          if (holds?.hasActive()) {
            try {
              if (holds.isHeld(JSON.parse(text) as HoneypotHit)) collectTokens(text, heldTokens, MAX_REKEY_TOKENS);
            } catch {
              // Not a record: nothing a hold can match.
            }
          }
        }
        return found.size < MAX_REKEY_TOKENS ? undefined : false;
      });
    }
    for (const name of ["redis", "elastic", "postgres"] as const) {
      if (!config.store[name].enabled) continue;
      const built = createStore(only(name), onError);
      await built.start?.();
      opened.push({ name, store: built.store as RedisStore | ElasticStore | PostgresStore, close: built.close });
      for (const token of await (built.store as RedisStore | ElasticStore | PostgresStore).pseudonymTokens(MAX_REKEY_TOKENS - found.size)) found.add(token);
    }
    const plan = buildRekeyMapping(found, pseudonymizer, list.addresses);
    let heldKept = 0;
    for (const token of heldTokens) if (plan.mapping.delete(token)) heldKept += 1;
    if (heldKept > 0) {
      report["held"] = heldKept;
      io.err(`note: ${heldKept} token(s) on records under a legal hold are not moved\n`);
    }
    Object.assign(report, { keyId: pseudonymizer.keyId, previousKeyIds: pseudonymizer.previous.map((p) => p.keyId), tokens: found.size, movable: plan.mapping.size, notMoved: plan.unmapped, candidates: plan.candidates });
    if (found.size >= MAX_REKEY_TOKENS) io.err(`note: stopped collecting at ${MAX_REKEY_TOKENS} tokens; run again after this pass to reach the rest\n`);
    if (plan.truncated) io.err(`note: stopped trying candidates at ${MAX_REKEY_CANDIDATES}; some kept networks were not enumerated\n`);
    if (!yes) {
      io.out(`${JSON.stringify(report, null, 2)}\n`);
      io.err(`would move ${plan.mapping.size} of ${found.size} token(s) to key ${pseudonymizer.keyId}; ${plan.unmapped} are already current or belong to addresses it cannot name, and stay as they are.\nRe-run with --yes to move them. Stop the service first when the file store is configured.\n`);
      return 1;
    }
    if (segments.length > 0) {
      let changed = 0;
      for (const segment of segments) {
        const result = await rewriteSegment(segment, (line) => {
          const sealed = RecordCipher.keyIdOf(line) !== undefined;
          const text = cipher && sealed ? cipher.open(line) : line;
          if (text === undefined) return line;
          const next = remapPseudonymText(text, plan.mapping);
          if (next === text) return line;
          return sealed && cipher?.keyId !== undefined ? cipher.seal(next) : next;
        });
        changed += result.changed;
      }
      report["file"] = { lines: changed };
    }
    for (const { name, store } of opened) {
      if (broadHold) {
        report[name] = { skipped: "a legal hold that names no address is active; lift it, or rekey after it ends" };
        io.err(`note: ${name} was not rekeyed: a legal hold by time range, case or query is active, and its held records cannot be told apart there\n`);
        continue;
      }
      report[name] = await store.remapPseudonyms(plan.mapping);
    }
    io.out(`${JSON.stringify(report, null, 2)}\n`);
    io.err(`moved ${plan.mapping.size} token(s) to key ${pseudonymizer.keyId}. Keep previous_keys until the tokens that could not be moved have aged out, or accept that their history is split from now on.\n`);
    return 0;
  } finally {
    for (const { close } of opened) await close();
  }
}

/**
 * Every file sealed with the file store's key: the hit log and its archives, the triage file and
 * the honeytoken registry file, whichever are configured.
 */
function sealedFiles(config: HackerpotConfig): string[] {
  const out: string[] = [];
  if (config.store.file.enabled) {
    const path = effectiveFilePath(config);
    out.push(...listArchives(path).reverse(), path);
  }
  if (config.triage.enabled && config.triage.store === "file" && existsSync(config.triage.path)) out.push(config.triage.path);
  if (config.honeytokens.enabled && config.honeytokens.backend === "file" && existsSync(config.honeytokens.path)) out.push(config.honeytokens.path);
  return out;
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
    const segments = sealedFiles(config);
    if (segments.length === 0) throw new ConfigError("store rekey: no [store.file] is configured (nor a triage or honeytoken registry file sealed with its key)");
    const encryption = fileEncryption(config);
    const kms = config.store.file.kms !== "";
    if (!plain && encryption?.key === undefined) throw new ConfigError("store rekey: [store.file] encrypt is off or has no key; set encrypt = true with a key, or pass --plain to decrypt everything");
    if (!encryption) throw new ConfigError("store rekey --plain: no key is configured to read encrypted lines with");
    let cipher = new RecordCipher(encryption);
    // With a key service a rekey is a rotation: a new data key becomes current, the old one is
    // kept retired (decrypt-only) in the key file until every line is re-sealed, then dropped.
    let rotated: string | undefined;
    if (kms && !plain) {
      const resolver = new SecretResolver(config.secrets);
      const rotation = await rotateDataKey(config, new KeyService(resolver.providers));
      cipher = new RecordCipher({ key: rotation.key, oldKeys: [...(encryption.oldKeys ?? []), ...(encryption.key !== undefined ? [encryption.key] : []), ...rotation.previous] });
      rotated = rotation.id;
      io.err(`made data key ${rotation.id} with ${config.store.file.kms}; the previous one is kept retired in ${rotation.path} until this rekey completes\n`);
    }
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
    if (rotated !== undefined) {
      // A Redis honeytoken registry is sealed with the same key and is not rewritten here, so
      // the retired key stays until its entries have been re-planted or retired.
      const redisRegistry = config.honeytokens.enabled && config.honeytokens.backend === "redis";
      if (unreadable === 0 && !redisRegistry) {
        const dropped = pruneRetiredDataKeys(config);
        if (dropped > 0) io.err(`dropped ${dropped} retired data key(s) from the key file; backups made before this rekey carry their own key and still open\n`);
      } else {
        io.err(`kept the retired data key(s): ${redisRegistry ? "the Redis honeytoken registry is sealed with them and is not rewritten by this command" : "some lines could not be opened"}\n`);
      }
    }
    return unreadable > 0 ? 1 : 0;
  }
  if (verb === "migrate" || verb === "status") {
    if (rest.length > 0) throw new ConfigError(`store ${verb}: unexpected argument "${rest[0]}"`);
    if (!config.store.postgres.enabled) throw new ConfigError(`store ${verb}: no [store.postgres] is configured; the other stores need no migrations`);
    // Only the Postgres store, without its retention sweep: this command changes the schema and nothing else.
    const built = createStore({ ...config, privacy: { ...config.privacy, pseudonymize: false }, store: { ...config.store, file: { ...config.store.file, enabled: false }, redis: { ...config.store.redis, enabled: false }, elastic: { ...config.store.elastic, enabled: false }, postgres: { ...config.store.postgres, retentionSeconds: 0, migrateOnStart: false } } }, (error) => io.err(`hackerpot: store: ${error.message}\n`));
    try {
      // Started without migrating on its own: `status` must change nothing.
      await built.start?.();
      const store = built.postgres!;
      const status = verb === "migrate" ? await store.migrate() : await store.migrationStatus();
      io.out(`${JSON.stringify(status, null, 2)}\n`);
      if (verb === "migrate") io.err(`${status.table}: ${status.ran.length > 0 ? `applied migration(s) ${status.ran.join(", ")}` : "already up to date"}; schema version ${status.applied[status.applied.length - 1] ?? 0}\n`);
      else io.err(`${status.table}: ${status.pending.length > 0 ? `migration(s) ${status.pending.join(", ")} pending; run \`hackerpot store migrate\`` : "up to date"}\n`);
      return verb === "status" && status.pending.length > 0 ? 1 : 0;
    } finally {
      await built.close();
    }
  }
  io.err(`${verb === undefined ? "store: expects a command" : `store: unknown command "${verb}"`}\n\n${STORE_USAGE}\n`);
  return 1;
}
