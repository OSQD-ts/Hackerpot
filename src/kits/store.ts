import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { readPackSource, verifyBundle, type PackSource, type VerifyPackOptions } from "../rules/pack.js";
import { RuleError } from "../rules/schema.js";
import { KitError, KIT_LIMITS, kitMeta, parseKit, type DeceptionKit } from "./schema.js";

/**
 * Installed kits, kept by version on disk, and which version of each is active.
 *
 * ```
 * <dir>/
 *   kits.json                    the store's manifest: versions installed, the active one, history
 *   internal-wiki/1.0.0/…        one kit version, exactly as it was signed
 *   internal-wiki/1.1.0/…
 * ```
 *
 * A version once installed is never rewritten: installing the same name and version again with
 * different contents is refused, so "1.0.0" means one thing on every sensor. Every version is
 * verified and parsed again whenever it is activated or loaded, so a file changed on disk after
 * installation is refused like a tampered pack. `kits.json` is written whole to a temporary
 * file and renamed into place, so a crash leaves the old state or the new one, never half.
 */

/**
 * The signature checks a kit is read under: `[kits] signers`, `allow_unsigned`, FIPS.
 * @experimental
 */
export type KitVerifyOptions = VerifyPackOptions;

const KIT_KIND = { label: "deception kit", signersKey: "[kits] signers", unsignedKey: "[kits] allow_unsigned", signCommand: "hackerpot kits sign" };
const STATE_FILE = "kits.json";
/** Activations remembered per kit, for rollback. */
const HISTORY = 20;

/** @experimental */
export interface KitVersionRecord {
  installedAt: string;
  /** Who installed it: an operator-log actor. */
  installedBy: string;
  /** The key that signed it, or undefined when it was installed unsigned. */
  keyId?: string | undefined;
}

/** @experimental */
export interface KitRecord {
  versions: Record<string, KitVersionRecord>;
  /** The active version, or undefined when the kit is installed but off. */
  active?: string | undefined;
  /** Versions activated, oldest first; the last is the active one. What `rollback` walks back. */
  history: string[];
}

/** @experimental */
export interface KitStoreState {
  format: 1;
  kits: Record<string, KitRecord>;
}

/**
 * Reads, verifies and parses one kit: the signature against `options`, then every check of
 * `parseKit`. Throws `KitError` (a `RuleError`) saying why it is refused.
 * @experimental
 */
export function loadKit(path: string, options: KitVerifyOptions): DeceptionKit {
  return loadKitSource(readKitSource(path), options);
}

/**
 * A kit's files read into memory, under the pack limits.
 * @experimental
 */
export function readKitSource(path: string): PackSource {
  try {
    return readPackSource(path, KIT_KIND.label);
  } catch (err) {
    if (err instanceof RuleError && !(err instanceof KitError)) throw new KitError(err.message);
    throw err;
  }
}

/**
 * `loadKit` for a kit already read.
 * @experimental
 */
export function loadKitSource(source: PackSource, options: KitVerifyOptions): DeceptionKit {
  let signer: ReturnType<typeof verifyBundle>;
  try {
    signer = verifyBundle(source, options, KIT_KIND, () => kitMeta(source));
  } catch (err) {
    if (err instanceof RuleError && !(err instanceof KitError)) throw new KitError(err.message);
    throw err;
  }
  return { ...parseKit(source), ...(signer !== undefined ? { signer } : {}) };
}

/**
 * Whether a set of kits can be active together: no two plant the same honeytoken value, and
 * there are not too many. Answers the problem, or undefined.
 * @experimental
 */
export function activeSetProblem(kits: readonly DeceptionKit[]): string | undefined {
  if (kits.length > KIT_LIMITS.active) return `at most ${KIT_LIMITS.active} kits can be active at once`;
  const owners = new Map<string, string>();
  for (const kit of kits) {
    for (const token of kit.honeytokens) {
      const other = owners.get(token.value);
      if (other !== undefined && other !== kit.name) return `kits ${other} and ${kit.name} plant the same honeytoken value (${kit.name} "${token.id}"); a use could not say which was harvested`;
      owners.set(token.value, kit.name);
    }
  }
  return undefined;
}

/**
 * `name@version`, split.
 * @experimental
 */
export function parseKitRef(ref: string): { name: string; version: string | undefined } {
  const at = ref.indexOf("@");
  return at === -1 ? { name: ref, version: undefined } : { name: ref.slice(0, at), version: ref.slice(at + 1) };
}

/**
 * The on-disk store of installed kits.
 * @experimental
 */
export class KitStore {
  readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  /** The store's state; an empty store when there is no `kits.json` yet. */
  state(): KitStoreState {
    const path = join(this.dir, STATE_FILE);
    if (!existsSync(path)) return { format: 1, kits: {} };
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(path, "utf8"));
    } catch (err) {
      throw new KitError(`the kit store ${path} cannot be read: ${(err as Error).message}`);
    }
    if (parsed === null || typeof parsed !== "object" || (parsed as KitStoreState).format !== 1 || typeof (parsed as KitStoreState).kits !== "object") throw new KitError(`the kit store ${path} is not a format 1 store`);
    const state = parsed as KitStoreState;
    for (const record of Object.values(state.kits)) {
      record.versions ??= {};
      record.history = Array.isArray(record.history) ? record.history.filter((v) => typeof v === "string") : [];
    }
    return state;
  }

  private write(state: KitStoreState): void {
    mkdirSync(this.dir, { recursive: true });
    const path = join(this.dir, STATE_FILE);
    const temp = `${path}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(temp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o644 });
    renameSync(temp, path);
  }

  /** Where one version's files live. */
  pathOf(name: string, version: string): string {
    return join(this.dir, name, version);
  }

  /** One installed version, verified and parsed now. */
  load(name: string, version: string, options: KitVerifyOptions): DeceptionKit {
    const record = this.state().kits[name];
    if (record?.versions[version] === undefined) throw new KitError(`${name}@${version} is not installed`);
    return loadKit(this.pathOf(name, version), options);
  }

  /** The active version of every kit that has one, by name. */
  activeRefs(): Array<{ name: string; version: string }> {
    return Object.entries(this.state().kits)
      .filter(([, record]) => record.active !== undefined)
      .map(([name, record]) => ({ name, version: record.active! }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  /**
   * Installs a kit from a directory or tarball: verified, parsed, then copied in whole. Answers the
   * kit and whether it was already there (same name, version and files: nothing to do).
   */
  install(path: string, options: KitVerifyOptions, by: string, now: Date = new Date()): { kit: DeceptionKit; already: boolean } {
    const source = readKitSource(path);
    const kit = loadKitSource(source, options);
    const state = this.state();
    const record = state.kits[kit.name] ?? { versions: {}, history: [] };
    const target = this.pathOf(kit.name, kit.version);
    if (record.versions[kit.version] !== undefined) {
      let installed: DeceptionKit | undefined;
      try {
        installed = loadKit(target, { ...options, allowUnsigned: true });
      } catch {
        installed = undefined;
      }
      if (installed !== undefined && JSON.stringify(installed.files) === JSON.stringify(kit.files)) return { kit, already: true };
      throw new KitError(`${kit.name}@${kit.version} is already installed with other contents; a version is never rewritten, so give the new one a new version`);
    }
    // Copied to a staging directory beside the target and renamed into place, so a version is
    // there whole or not at all.
    const staging = join(this.dir, kit.name, `.staging-${randomBytes(4).toString("hex")}`);
    try {
      for (const [file, data] of source.files) {
        const out = join(staging, file);
        mkdirSync(dirname(out), { recursive: true });
        writeFileSync(out, data, { mode: 0o644 });
      }
      if (existsSync(target)) throw new KitError(`${target} exists but the store does not list it; move it away and install again`);
      renameSync(staging, target);
    } catch (err) {
      rmSync(staging, { recursive: true, force: true });
      throw err;
    }
    record.versions[kit.version] = { installedAt: now.toISOString(), installedBy: by, ...(kit.signer !== undefined ? { keyId: kit.signer.keyId } : {}) };
    state.kits[kit.name] = record;
    this.write(state);
    return { kit, already: false };
  }

  /**
   * Makes `version` the active version of `name`, after verifying and parsing it again and
   * checking it fits with the other active kits. A refusal changes nothing.
   */
  activate(name: string, version: string, options: KitVerifyOptions): { kit: DeceptionKit; previous: string | undefined } {
    const state = this.state();
    const record = state.kits[name];
    if (record?.versions[version] === undefined) throw new KitError(`${name}@${version} is not installed; install it first`);
    const kit = loadKit(this.pathOf(name, version), options);
    const others = this.activeRefs().filter((ref) => ref.name !== name).map((ref) => this.load(ref.name, ref.version, options));
    const problem = activeSetProblem([...others, kit]);
    if (problem !== undefined) throw new KitError(`${name}@${version} cannot be activated: ${problem}`);
    const previous = record.active;
    record.active = version;
    if (record.history[record.history.length - 1] !== version) record.history.push(version);
    record.history = record.history.slice(-HISTORY);
    this.write(state);
    return { kit, previous };
  }

  /**
   * Activates the version that was active before the current one. The current one is taken off
   * the history, so a second rollback goes one further back.
   */
  rollback(name: string, options: KitVerifyOptions): { kit: DeceptionKit; from: string } {
    const state = this.state();
    const record = state.kits[name];
    if (record?.active === undefined) throw new KitError(`${name} is not active; there is nothing to roll back`);
    const from = record.active;
    const history = record.history.filter((version) => record.versions[version] !== undefined);
    while (history.length > 0 && history[history.length - 1] === from) history.pop();
    const to = history[history.length - 1];
    if (to === undefined) throw new KitError(`${name} has no earlier version to roll back to; deactivate it instead`);
    const kit = loadKit(this.pathOf(name, to), options);
    const others = this.activeRefs().filter((ref) => ref.name !== name).map((ref) => this.load(ref.name, ref.version, options));
    const problem = activeSetProblem([...others, kit]);
    if (problem !== undefined) throw new KitError(`${name} cannot roll back to ${to}: ${problem}`);
    record.active = to;
    record.history = history;
    this.write(state);
    return { kit, from };
  }

  /** Turns a kit off. Its versions stay installed. */
  deactivate(name: string): { from: string } {
    const state = this.state();
    const record = state.kits[name];
    if (record?.active === undefined) throw new KitError(`${name} is not active`);
    const from = record.active;
    record.active = undefined;
    this.write(state);
    return { from };
  }
}
