/**
 * The file store's data keys, when a key service holds the key that wraps them.
 *
 * With `[store.file] kms` set, the 32-byte key `RecordCipher` seals lines with is not written in
 * config at all. It is made by (or wrapped by) the key service (`secrets/kms.ts`), and only its
 * wrapped form is kept, in a small JSON file beside the data (`kms_key_file`, by default
 * `<path>.keys.json`):
 *
 *     { "format": "hackerpot-data-keys/1",
 *       "keys": [ { "id": "<key id>", "tenant": "", "state": "current", "created": "…",
 *                   "kms": "aws-kms:arn:…", "wrapped": "<base64>", "context": { … } } ] }
 *
 * At startup each entry for this sensor is unwrapped once, under a deadline, and the plain keys
 * are put where `fileEncryption` reads them (`key` for the current one, `old_keys` for retired
 * ones), so everything that already uses the file store's cipher (the hit log and its archives,
 * the triage file, the honeytoken registry) works unchanged. Plain keys are cached in this
 * process's memory only, so a reload or a secrets refresh does not call the key service again;
 * they are never written anywhere.
 *
 * The key id is the same `fileKeyId` a static key has, so a line names the data key that
 * sealed it and `hackerpot store rekey` can rotate: a new data key becomes current, the old one
 * is marked retired (still unwrapped, decrypt-only) until every line is re-sealed, and then it
 * is dropped from the file. A wrapped key is useless without the key service, so the file is
 * safe to back up beside the data; losing it, though, loses the data, which the docs say.
 *
 * `kms_per_tenant` keeps one current data key per `[sensor] tenant` in the same file, each
 * wrapped with the tenant bound as context, and a sensor unwraps only its own tenant's entries.
 */
import { createHash } from "node:crypto";
import { existsSync, linkSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { ConfigError } from "../config/reader.js";
import type { HackerpotConfig } from "../config/schema.js";
import { expandTenantTemplate } from "../tenancy.js";
import type { KeyService, WrappedDataKey } from "../secrets/kms.js";
import { fileKeyId } from "./cipher.js";

/**
 * The first field of a data-key file.
 * @experimental
 */
export const DATA_KEY_FILE_FORMAT = "hackerpot-data-keys/1";

/**
 * Most entries a data-key file may hold, across tenants. A rotation adds one and a completed
 * rekey removes the retired ones, so a file near this means rekeys that never finished.
 * @experimental
 */
export const MAX_DATA_KEYS = 32;

/** Largest data-key file read. 32 entries are a few KB. */
const MAX_DATA_KEY_FILE_BYTES = 256 * 1024;

/** The whole startup unwrap, every entry included, must finish within this. */
export const DATA_KEY_UNWRAP_DEADLINE_MS = 30_000;

/** Unwrapped keys kept in memory, so reloads do not call the key service again. */
const MAX_CACHED_KEYS = 64;

/**
 * One wrapped data key.
 * @experimental
 */
export interface DataKeyEntry extends WrappedDataKey {
  /** `fileKeyId` of the plain key: what sealed lines name. */
  id: string;
  /** The tenant it belongs to with `kms_per_tenant`; empty otherwise. */
  tenant: string;
  /** `current` seals new lines; `retired` only opens old ones. One current entry per tenant. */
  state: "current" | "retired";
  /** ISO-8601. */
  created: string;
}

/** @experimental */
export interface DataKeyFile {
  format: typeof DATA_KEY_FILE_FORMAT;
  keys: DataKeyEntry[];
}

const cache = new Map<string, Buffer>();

function cacheKey(entry: WrappedDataKey): string {
  return createHash("sha256").update(JSON.stringify([entry.kms, entry.wrapped, entry.kmsKey ?? "", entry.context])).digest("hex");
}

/**
 * Where a config's wrapped data keys are kept: `kms_key_file`, else `<path>.keys.json`, with
 * `{tenant}` filled. Throws when there is neither.
 * @experimental
 */
export function dataKeyFilePath(config: HackerpotConfig): string {
  const file = config.store.file;
  const tenant = config.sensor.tenant === "" ? undefined : config.sensor.tenant;
  if (file.kmsKeyFile !== "") return expandTenantTemplate(file.kmsKeyFile, tenant);
  if (file.path !== "") return `${expandTenantTemplate(file.path, tenant)}.keys.json`;
  throw new ConfigError("[store.file] kms is set but neither kms_key_file nor path is, so there is nowhere to keep the wrapped data key");
}

/** The tenant whose entries this sensor uses: `[sensor] tenant` with `kms_per_tenant`, else none. */
export function dataKeyTenant(config: HackerpotConfig): string {
  return config.store.file.kmsPerTenant ? config.sensor.tenant : "";
}

/**
 * The context bound to a wrapped data key where the key service supports one.
 * @experimental
 */
export function dataKeyContext(tenant: string, purpose = "hackerpot-store"): Record<string, string> {
  return tenant === "" ? { purpose } : { purpose, tenant };
}

/**
 * Reads a data-key file. Undefined when it does not exist; a `ConfigError` when it exists and
 * is not one, since guessing would mean sealing new data under a key nobody can unwrap later.
 * @experimental
 */
export function readDataKeyFile(path: string): DataKeyFile | undefined {
  if (!existsSync(path)) return undefined;
  const fail = (why: string): never => {
    throw new ConfigError(`[store.file] kms_key_file "${path}" ${why}`);
  };
  let text = "";
  try {
    if (statSync(path).size > MAX_DATA_KEY_FILE_BYTES) fail(`is larger than ${MAX_DATA_KEY_FILE_BYTES} bytes`);
    text = readFileSync(path, "utf8");
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    fail(`cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail("is not JSON");
  }
  const doc = parsed as Partial<DataKeyFile> | null;
  if (doc === null || typeof doc !== "object" || doc.format !== DATA_KEY_FILE_FORMAT || !Array.isArray(doc.keys)) fail(`is not a ${DATA_KEY_FILE_FORMAT} file`);
  if (doc!.keys!.length > MAX_DATA_KEYS) fail(`holds more than ${MAX_DATA_KEYS} keys`);
  for (const entry of doc!.keys!) {
    const ok =
      entry !== null &&
      typeof entry === "object" &&
      typeof entry.id === "string" &&
      typeof entry.tenant === "string" &&
      (entry.state === "current" || entry.state === "retired") &&
      typeof entry.kms === "string" &&
      typeof entry.wrapped === "string" &&
      entry.context !== null &&
      typeof entry.context === "object";
    if (!ok) fail("holds an entry that is not a wrapped data key");
  }
  return doc as DataKeyFile;
}

/**
 * Writes a data-key file, 0600. `create` refuses to replace a file that appeared meanwhile (two
 * replicas starting at once), so only one data key is ever made for a fresh store; otherwise the
 * write is a temporary file renamed over the old one.
 * @experimental
 */
export function writeDataKeyFile(path: string, file: DataKeyFile, options: { create?: boolean } = {}): void {
  if (file.keys.length > MAX_DATA_KEYS) throw new ConfigError(`[store.file] kms_key_file "${path}" would hold more than ${MAX_DATA_KEYS} keys; finish a pending hackerpot store rekey so retired keys are dropped`);
  mkdirSync(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(temp, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
  try {
    if (options.create) linkSync(temp, path);
    else renameSync(temp, path);
  } finally {
    if (existsSync(temp)) unlinkSync(temp);
  }
}

async function withDeadline<T>(work: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not finish within ${ms}ms`)), ms);
    timer.unref?.();
  });
  try {
    return await Promise.race([work, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The plain key of one entry: from memory when this process has unwrapped it before, else from
 * the key service. The key id is checked, so a wrapped key that unwraps to some other key (an
 * entry edited by hand) is refused rather than used.
 * @experimental
 */
export async function unwrapDataKey(service: KeyService, entry: DataKeyEntry | WrappedDataKey, expectedId?: string): Promise<Buffer> {
  const id = cacheKey(entry);
  let key = cache.get(id);
  if (key === undefined) {
    key = await service.unwrap(entry);
    if (cache.size >= MAX_CACHED_KEYS) cache.delete(cache.keys().next().value!);
    cache.set(id, key);
  }
  const want = expectedId ?? ("id" in entry ? entry.id : undefined);
  if (want !== undefined && fileKeyId(key) !== want) throw new Error(`the key service unwrapped a key whose id is ${fileKeyId(key)}, not the ${want} the entry names`);
  return key;
}

/** Forgets every unwrapped key. For tests, and for a process that wants the key service asked again. */
export function clearDataKeyCache(): void {
  for (const key of cache.values()) key.fill(0);
  cache.clear();
}

/**
 * What `applyDataKeys` did. Key ids only, never a key.
 * @experimental
 */
export interface DataKeyResolution {
  config: HackerpotConfig;
  /** The data-key file used, or undefined when `kms` is not set. */
  path?: string;
  /** Id of the current data key, when there is one. */
  current?: string;
  /** Ids of retired data keys that were unwrapped for reading. */
  retired: string[];
  /** Set when this pass made the first data key. */
  created?: string;
  /** Retired keys that could not be unwrapped: lines they sealed will not open. */
  warnings: string[];
}

async function newEntry(service: KeyService, kms: string, tenant: string): Promise<{ entry: DataKeyEntry; key: Buffer }> {
  const { key, wrapped } = await service.generate(kms, dataKeyContext(tenant));
  const entry: DataKeyEntry = { id: fileKeyId(key), tenant, state: "current", created: new Date().toISOString(), ...wrapped };
  cache.set(cacheKey(entry), key);
  return { entry, key };
}

/**
 * Unwraps this sensor's data keys and returns a copy of `config` whose `[store.file] key` and
 * `old_keys` hold them, ready for `fileEncryption`. With `encrypt` on and no current entry for
 * this tenant, one is made first. A no-op without `kms`.
 *
 * A current key that cannot be unwrapped is a `ConfigError`: a store that cannot seal or read
 * its own data is "looks configured but is not". A retired one that cannot is a warning, since
 * only lines not yet re-sealed are affected.
 * @experimental
 */
export async function applyDataKeys(config: HackerpotConfig, service: KeyService): Promise<DataKeyResolution> {
  const settings = config.store.file;
  if (settings.kms === "") return { config, retired: [], warnings: [] };
  const path = dataKeyFilePath(config);
  const tenant = dataKeyTenant(config);
  if (settings.kmsPerTenant && tenant === "") throw new ConfigError("[store.file] kms_per_tenant needs [sensor] tenant (or SENSOR_TENANT)");
  const warnings: string[] = [];
  let file = readDataKeyFile(path);
  let created: string | undefined;
  if (settings.encrypt && !file?.keys.some((entry) => entry.tenant === tenant && entry.state === "current")) {
    let made: DataKeyEntry;
    try {
      made = (await withDeadline(newEntry(service, settings.kms, tenant), DATA_KEY_UNWRAP_DEADLINE_MS, "making a data key")).entry;
    } catch (err) {
      throw new ConfigError(`[store.file] kms: no data key could be made with ${settings.kms}: ${(err as Error).message}`);
    }
    const next: DataKeyFile = { format: DATA_KEY_FILE_FORMAT, keys: [...(file?.keys ?? []), made] };
    try {
      writeDataKeyFile(path, next, { create: file === undefined });
      created = made.id;
      file = next;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err instanceof ConfigError ? err : new ConfigError(`[store.file] kms_key_file "${path}" could not be written: ${(err as Error).message}`);
      // Another process made the file first: use its key, not ours.
      file = readDataKeyFile(path);
    }
  }
  const mine = (file?.keys ?? []).filter((entry) => entry.tenant === tenant);
  const currentEntry = mine.find((entry) => entry.state === "current");
  const retiredEntries = mine.filter((entry) => entry.state === "retired");
  let current: Buffer | undefined;
  const retired: Array<{ id: string; key: Buffer }> = [];
  const work = (async () => {
    if (currentEntry) {
      try {
        current = await unwrapDataKey(service, currentEntry);
      } catch (err) {
        throw new ConfigError(`[store.file] kms: the current data key ${currentEntry.id} in "${path}" could not be unwrapped with ${currentEntry.kms}: ${(err as Error).message}`);
      }
    }
    // Retired keys a few at a time: they are few, and a key service rate-limits.
    for (let i = 0; i < retiredEntries.length; i += 4) {
      await Promise.all(
        retiredEntries.slice(i, i + 4).map(async (entry) => {
          try {
            retired.push({ id: entry.id, key: await unwrapDataKey(service, entry) });
          } catch (err) {
            warnings.push(`[store.file] kms: retired data key ${entry.id} could not be unwrapped (${(err as Error).message}); lines it sealed will not open until it can`);
          }
        }),
      );
    }
  })();
  try {
    await withDeadline(work, DATA_KEY_UNWRAP_DEADLINE_MS, "unwrapping the data keys");
  } catch (err) {
    throw err instanceof ConfigError ? err : new ConfigError(`[store.file] kms: ${(err as Error).message}`);
  }
  if (settings.encrypt && current === undefined) throw new ConfigError(`[store.file] kms: "${path}" holds no current data key for ${tenant === "" ? "this store" : `tenant ${tenant}`}`);
  const out: HackerpotConfig = {
    ...config,
    store: {
      ...config.store,
      file: {
        ...settings,
        // fileEncryption reads `key` as current with encrypt on, and as decrypt-only without.
        key: current !== undefined ? current.toString("base64") : "",
        keyFile: "",
        oldKeys: [...settings.oldKeys, ...retired.map((entry) => entry.key.toString("base64"))],
      },
    },
  };
  return { config: out, path, ...(currentEntry ? { current: currentEntry.id } : {}), retired: retired.map((entry) => entry.id), ...(created !== undefined ? { created } : {}), warnings };
}

/**
 * Makes a new current data key for this sensor's tenant and marks the old one retired, writing
 * the file before anything is re-sealed, so a rekey that stops part-way leaves both keys
 * readable. Returns the new key and every key the tenant had before (for opening old lines).
 * @experimental
 */
export async function rotateDataKey(config: HackerpotConfig, service: KeyService): Promise<{ path: string; key: Buffer; id: string; previous: Buffer[] }> {
  const path = dataKeyFilePath(config);
  const tenant = dataKeyTenant(config);
  const file = readDataKeyFile(path) ?? { format: DATA_KEY_FILE_FORMAT, keys: [] };
  const previous: Buffer[] = [];
  for (const entry of file.keys.filter((e) => e.tenant === tenant)) previous.push(await withDeadline(unwrapDataKey(service, entry), DATA_KEY_UNWRAP_DEADLINE_MS, "unwrapping a data key"));
  const { entry, key } = await withDeadline(newEntry(service, config.store.file.kms, tenant), DATA_KEY_UNWRAP_DEADLINE_MS, "making a data key");
  const keys = file.keys.map((e): DataKeyEntry => (e.tenant === tenant && e.state === "current" ? { ...e, state: "retired" } : e));
  writeDataKeyFile(path, { format: DATA_KEY_FILE_FORMAT, keys: [...keys, entry] });
  return { path, key, id: entry.id, previous };
}

/**
 * Drops this tenant's retired entries, once a rekey has re-sealed every line they sealed.
 * Returns how many were dropped.
 * @experimental
 */
export function pruneRetiredDataKeys(config: HackerpotConfig): number {
  const path = dataKeyFilePath(config);
  const tenant = dataKeyTenant(config);
  const file = readDataKeyFile(path);
  if (!file) return 0;
  const keys = file.keys.filter((entry) => !(entry.tenant === tenant && entry.state === "retired"));
  const dropped = file.keys.length - keys.length;
  if (dropped > 0) writeDataKeyFile(path, { format: DATA_KEY_FILE_FORMAT, keys });
  return dropped;
}
