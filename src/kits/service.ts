import type { HoneytokenRegistry } from "../honeytokens/registry.js";
import type { OperatorAction } from "../oplog.js";
import { buildLayer, byPrecedence, EMPTY_LAYER, kitTokenRecord, type DeceptionLayer } from "./layer.js";
import { KitError, type DeceptionKit } from "./schema.js";
import { activeSetProblem, KitStore, type KitStoreState, type KitVerifyOptions } from "./store.js";

/**
 * The deception kits a running process serves: the store's active set, loaded, verified and
 * merged into one `DeceptionLayer`, and the changes made to it at runtime.
 *
 * **Fail safe.** A kit that no longer loads (changed on disk, signed by a key no longer trusted,
 * a version that does not parse) is refused whole, and the version of it already running stays
 * running; a kit that was not running is simply not started. Either way it is counted, logged
 * and written to the operator log, and nothing else changes. A store that cannot be read at all
 * keeps every running kit. The request path only ever reads the last good layer.
 */

/** @experimental */
export interface DeceptionKitsOptions {
  /** `[kits] dir`. */
  dir: string;
  verify: KitVerifyOptions;
  /** What `{{sensor}}`, `{{site}}` and, when no kit names one, `{{hostname}}` are. */
  placeholders: { sensor: string; site: string; hostname?: string };
  /** Kit honeytokens are planted here too, when the registry is on, so protocol logins see them. */
  registry?: HoneytokenRegistry | undefined;
  operatorLog?: { record(action: OperatorAction): void } | undefined;
  /** One structured log line per change or refusal. */
  onEvent?: ((event: Record<string, unknown>) => void) | undefined;
  /** The layer changed: rebuild what reads it (the detectors). */
  onChange?: ((layer: DeceptionLayer) => void) | undefined;
  now?: () => number;
}

/** @experimental */
export interface KitListing {
  name: string;
  /** Installed versions, oldest install first. */
  versions: Array<{ version: string; installedAt: string; installedBy: string; keyId?: string | undefined }>;
  /** The version the store marks active. */
  active?: string | undefined;
  /** The version this process serves, when it differs (a refused load keeps the previous one). */
  running?: string | undefined;
  history: string[];
}

/** @experimental */
export interface KitReloadReport {
  /** `name@version` now served. */
  active: string[];
  /** Kits refused on this load, each with why; a running version of one is kept. */
  refused: Array<{ kit: string; error: string; kept?: string | undefined }>;
  /** True when the set served changed. */
  changed: boolean;
}

/** @experimental */
export interface KitCounters {
  /** Kits served now. */
  active: number;
  /** Kit loads refused since start. */
  loadFailures: number;
  /** Activations, rollbacks and deactivations applied since start. */
  changes: number;
}

const key = (kit: { name: string; version: string }): string => `${kit.name}@${kit.version}`;

/** @experimental */
export class DeceptionKits {
  readonly store: KitStore;
  private readonly options: DeceptionKitsOptions;
  private readonly now: () => number;
  /** The kits served, by name: the last version of each that loaded. */
  private running = new Map<string, DeceptionKit>();
  private current: DeceptionLayer = EMPTY_LAYER;
  /** The store as last seen, so a reload can say what a command line changed. */
  private seen: KitStoreState | undefined;
  private failures = 0;
  private changes = 0;
  private built = false;
  private registry: HoneytokenRegistry | undefined;
  private operatorLog: { record(action: OperatorAction): void } | undefined;
  private onChange: ((layer: DeceptionLayer) => void) | undefined;

  constructor(options: DeceptionKitsOptions) {
    this.options = options;
    this.store = new KitStore(options.dir);
    this.now = options.now ?? Date.now;
    this.registry = options.registry;
    this.operatorLog = options.operatorLog;
    this.onChange = options.onChange;
  }

  /**
   * Attaches what exists only once the rest of the process is built: the registry (the running
   * kits' tokens are planted in it now), the operator log, and what to rebuild on a change.
   */
  attach(parts: { registry?: HoneytokenRegistry | undefined; operatorLog?: { record(action: OperatorAction): void } | undefined; onChange?: ((layer: DeceptionLayer) => void) | undefined }): void {
    if (parts.operatorLog !== undefined) this.operatorLog = parts.operatorLog;
    if (parts.onChange !== undefined) this.onChange = parts.onChange;
    if (parts.registry !== undefined) {
      this.registry = parts.registry;
      this.plantTokens();
    }
  }

  /** The merged layer served now. Never throws. */
  layer(): DeceptionLayer {
    return this.current;
  }

  /** The kits served now, in precedence order. */
  active(): DeceptionKit[] {
    return byPrecedence([...this.running.values()]);
  }

  counters(): KitCounters {
    return { active: this.running.size, loadFailures: this.failures, changes: this.changes };
  }

  private event(event: Record<string, unknown>): void {
    try {
      this.options.onEvent?.(event);
    } catch {
      // A log line that cannot be written must not stop a kit from loading.
    }
  }

  private record(action: OperatorAction): void {
    try {
      this.operatorLog?.record(action);
    } catch {
      // As above.
    }
  }

  /**
   * Reads the store's active set and serves it: at startup, on SIGHUP, and after a change made
   * through the API. `actor` is who the operator log credits with what changed in the store
   * since it was last read (`signal` for a SIGHUP after a `hackerpot kits` command).
   */
  reload(actor = "system"): KitReloadReport {
    let state: KitStoreState;
    try {
      state = this.store.state();
    } catch (err) {
      this.failures += 1;
      const error = (err as Error).message;
      this.event({ kind: "kit-load-failed", error, note: "keeping the running kits" });
      this.record({ actor, action: "kit.load", target: this.options.dir, outcome: "failed", detail: { error: error.slice(0, 500) } });
      return { active: [...this.running.values()].map(key), refused: [{ kit: this.options.dir, error }], changed: false };
    }
    this.recordStoreChanges(state, actor);

    const refused: KitReloadReport["refused"] = [];
    const next = new Map<string, DeceptionKit>();
    for (const [name, record] of Object.entries(state.kits).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (record.active === undefined) continue;
      const serving = this.running.get(name);
      if (serving?.version === record.active && this.unchangedOnDisk(serving)) {
        next.set(name, serving);
        continue;
      }
      try {
        next.set(name, this.store.load(name, record.active, this.options.verify));
      } catch (err) {
        const error = (err as Error).message;
        this.failures += 1;
        refused.push({ kit: `${name}@${record.active}`, error, ...(serving !== undefined ? { kept: serving.version } : {}) });
        if (serving !== undefined) next.set(name, serving);
        this.event({ kind: "kit-load-failed", kit: `${name}@${record.active}`, error, note: serving !== undefined ? `keeping ${key(serving)}` : "not served" });
        this.record({ actor, action: "kit.load", target: `${name}@${record.active}`, outcome: "failed", detail: { error: error.slice(0, 500), ...(serving !== undefined ? { kept: serving.version } : {}) } });
      }
    }
    // Two kits planting one value (a store edited by hand): the one later in precedence order
    // goes back to the version it ran before, or out.
    for (;;) {
      const ordered = byPrecedence([...next.values()]);
      if (activeSetProblem(ordered) === undefined) break;
      let culprit: DeceptionKit | undefined;
      for (let i = 1; i <= ordered.length && culprit === undefined; i += 1) if (activeSetProblem(ordered.slice(0, i)) !== undefined) culprit = ordered[i - 1];
      if (culprit === undefined) break;
      const problem = activeSetProblem(ordered.slice(0, ordered.indexOf(culprit) + 1)) ?? "";
      this.failures += 1;
      const previous = this.running.get(culprit.name);
      refused.push({ kit: key(culprit), error: problem, ...(previous !== undefined && previous !== culprit ? { kept: previous.version } : {}) });
      this.event({ kind: "kit-load-failed", kit: key(culprit), error: problem });
      this.record({ actor, action: "kit.load", target: key(culprit), outcome: "failed", detail: { error: problem.slice(0, 500) } });
      if (previous !== undefined && previous !== culprit) next.set(culprit.name, previous);
      else next.delete(culprit.name);
      if (previous !== undefined && previous !== culprit && activeSetProblem(byPrecedence([...next.values()])) !== undefined) next.delete(culprit.name);
    }

    const before = [...this.running.values()].map(key).sort().join(",");
    this.running = next;
    const after = [...next.values()].map(key).sort().join(",");
    const changed = before !== after;
    if (changed || !this.built) this.rebuild();
    if (changed) this.event({ kind: "kits", active: [...next.values()].map(key).sort(), by: actor });
    return { active: [...next.values()].map(key).sort(), refused, changed };
  }

  /** Whether a served kit's files are still what was loaded: cheap enough for a reload, not the request path. */
  private unchangedOnDisk(kit: DeceptionKit): boolean {
    try {
      const fresh = this.store.load(kit.name, kit.version, { ...this.options.verify, allowUnsigned: true });
      return JSON.stringify(fresh.files) === JSON.stringify(kit.files);
    } catch {
      return false;
    }
  }

  private rebuild(): void {
    this.built = true;
    const { sensor, site, hostname } = this.options.placeholders;
    this.current = buildLayer([...this.running.values()], { sensor, site, now: this.now(), ...(hostname !== undefined ? { hostname } : {}) });
    this.plantTokens();
    try {
      this.onChange?.(this.current);
    } catch (err) {
      this.event({ kind: "kit-error", error: (err as Error).message });
    }
  }

  /** Kit honeytokens into the registry, once each; a token already there is left as it is. */
  private plantTokens(): void {
    const registry = this.registry;
    if (registry === undefined) return;
    const at = new Date(this.now());
    for (const kit of this.running.values()) {
      for (const token of kit.honeytokens) {
        const record = kitTokenRecord(kit, token, at);
        if (registry.get(record.id) !== undefined) continue;
        registry.add(record).catch((err: unknown) => this.event({ kind: "kit-error", kit: key(kit), error: `honeytoken ${token.id} not planted in the registry: ${(err as Error).message}` }));
      }
    }
  }

  /** What changed in the store since it was last read, into the operator log: a command line's install, activate or rollback. */
  private recordStoreChanges(state: KitStoreState, actor: string): void {
    const seen = this.seen;
    this.seen = structuredClone(state);
    if (seen === undefined) return;
    for (const [name, record] of Object.entries(state.kits)) {
      const before = seen.kits[name];
      for (const [version, info] of Object.entries(record.versions)) {
        if (before?.versions[version] === undefined) this.record({ actor, action: "kit.install", target: `${name}@${version}`, detail: { installedBy: info.installedBy, ...(info.keyId !== undefined ? { keyId: info.keyId } : {}), via: "store" } });
      }
      if (before?.active === record.active) continue;
      if (record.active === undefined) this.record({ actor, action: "kit.deactivate", target: name, detail: { from: before?.active, via: "store" } });
      else {
        const rolledBack = before?.active !== undefined && !record.history.includes(before.active);
        this.record({ actor, action: rolledBack ? "kit.rollback" : "kit.activate", target: `${name}@${record.active}`, detail: { from: before?.active, via: "store" } });
      }
    }
  }

  /** Every installed kit, its versions and the active one. */
  list(): KitListing[] {
    const state = this.store.state();
    return Object.entries(state.kits)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, record]) => {
        const running = this.running.get(name)?.version;
        return {
          name,
          versions: Object.entries(record.versions)
            .map(([version, info]) => ({ version, ...info }))
            .sort((a, b) => a.installedAt.localeCompare(b.installedAt)),
          ...(record.active !== undefined ? { active: record.active } : {}),
          ...(running !== undefined && running !== record.active ? { running } : {}),
          history: record.history,
        };
      });
  }

  /**
   * Installs a kit (from a path on this host). Recorded as `kit.install`; a refusal is recorded too.
   */
  install(path: string, by: string): { kit: string; already: boolean } {
    try {
      const { kit, already } = this.store.install(path, this.options.verify, by, new Date(this.now()));
      this.seen = this.safeState();
      if (!already) this.record({ actor: by, action: "kit.install", target: key(kit), detail: { ...(kit.signer !== undefined ? { keyId: kit.signer.keyId } : { unsigned: true }) } });
      return { kit: key(kit), already };
    } catch (err) {
      this.record({ actor: by, action: "kit.install", target: path, outcome: "refused", detail: { error: (err as Error).message.slice(0, 500) } });
      throw err;
    }
  }

  /** Activates `name@version` now. A refusal changes nothing and is recorded. */
  activate(name: string, version: string, by: string): KitReloadReport {
    return this.change(by, "kit.activate", `${name}@${version}`, () => {
      const { previous } = this.store.activate(name, version, this.options.verify);
      return { from: previous };
    });
  }

  /** Goes back to the version of `name` active before the current one. */
  rollback(name: string, by: string): KitReloadReport {
    let target = name;
    return this.change(by, "kit.rollback", () => target, () => {
      const { kit, from } = this.store.rollback(name, this.options.verify);
      target = key(kit);
      return { from };
    });
  }

  /** Stops serving `name`. */
  deactivate(name: string, by: string): KitReloadReport {
    return this.change(by, "kit.deactivate", name, () => this.store.deactivate(name));
  }

  private change(by: string, action: string, target: string | (() => string), apply: () => Record<string, unknown>): KitReloadReport {
    const name = (): string => (typeof target === "string" ? target : target());
    let detail: Record<string, unknown>;
    try {
      detail = apply();
    } catch (err) {
      this.record({ actor: by, action, target: name(), outcome: "refused", detail: { error: (err as Error).message.slice(0, 500) } });
      throw err;
    }
    this.seen = this.safeState();
    this.changes += 1;
    const report = this.reload(by);
    const refused = report.refused.find((entry) => entry.kit === name() || entry.kit.startsWith(`${name().split("@")[0]}@`));
    this.record({ actor: by, action, target: name(), outcome: refused !== undefined ? "failed" : "ok", detail: { ...detail, active: report.active, ...(refused !== undefined ? { error: refused.error.slice(0, 500) } : {}) } });
    if (refused !== undefined) throw new KitError(`${name()} was recorded in the store but is not served: ${refused.error}`);
    return report;
  }

  private safeState(): KitStoreState | undefined {
    try {
      return structuredClone(this.store.state());
    } catch {
      return undefined;
    }
  }
}
