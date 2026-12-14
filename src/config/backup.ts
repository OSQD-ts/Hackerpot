import type { Section } from "./reader.js";

/**
 * `[backup.drill]`: the restore drill `hackerpot backup drill` runs on demand, and the service
 * runs on a schedule. Kept beside the schema, like `[cluster]`, so the schema module only calls it.
 *
 * Off by default. A drill restores the newest bundle in `dir` into a scratch directory, starts an
 * isolated copy of the service on it and checks it, so turning it on with nowhere to find a
 * bundle is refused rather than left to fail every run.
 */

/**
 * @experimental
 */
export interface BackupDrillConfig {
  /** Run drills on `schedule` in the service (on the cluster leader only). The command runs whether or not this is on. */
  enabled: boolean;
  /** Where bundles are written: the newest `*.jsonl` / `*.jsonl.gz` with a backup header is drilled. */
  dir: string;
  /** Seconds between scheduled drills. 0: only on demand. */
  scheduleSeconds: number;
  /** Where scratch restores are made, each in a fresh directory removed afterwards. Empty: the system temp directory. */
  scratch: string;
  /** Recovery time objective: restore plus time-to-ready must stay under this. 0: not checked. */
  rtoSeconds: number;
  /** Recovery point objective: the drilled bundle must be younger than this. 0: not checked. */
  rpoSeconds: number;
  /** How long the isolated service may take to answer `/ready` before the drill fails. */
  readyTimeoutSeconds: number;
}

/**
 * @experimental
 */
export interface BackupConfig {
  drill: BackupDrillConfig;
}

/**
 * The defaults: off, weekly when on, no targets checked.
 * @experimental
 */
export function defaultBackupConfig(): BackupConfig {
  return { drill: { enabled: false, dir: "", scheduleSeconds: 7 * 86_400, scratch: "", rtoSeconds: 0, rpoSeconds: 0, readyTimeoutSeconds: 120 } };
}

/** `[backup]`, which holds only `[backup.drill]` for now. Every bound refused rather than clamped. */
export function parseBackup(section: Section): BackupConfig {
  const d = defaultBackupConfig().drill;
  const drill = section.section("drill");
  const config: BackupDrillConfig = {
    enabled: drill.boolean("enabled", d.enabled),
    dir: drill.string("dir", d.dir),
    scheduleSeconds: drill.duration("schedule", d.scheduleSeconds),
    scratch: drill.string("scratch", d.scratch),
    rtoSeconds: drill.duration("rto_seconds", d.rtoSeconds),
    rpoSeconds: drill.duration("rpo_seconds", d.rpoSeconds),
    readyTimeoutSeconds: drill.duration("ready_timeout", d.readyTimeoutSeconds),
  };
  // A drill restores and starts a whole service: more often than hourly is load, not assurance.
  if (config.scheduleSeconds !== 0 && config.scheduleSeconds < 3600) drill.fail("schedule", `must be 0 (only on demand) or at least 1 hour, got ${config.scheduleSeconds} seconds`);
  if (config.readyTimeoutSeconds < 5 || config.readyTimeoutSeconds > 3600) drill.fail("ready_timeout", `must be from 5 seconds to 1 hour, got ${config.readyTimeoutSeconds}`);
  if (config.enabled && config.dir === "") drill.fail("dir", "is required when drills are enabled: it is where the newest bundle is found");
  if (config.enabled && config.scheduleSeconds === 0) drill.fail("schedule", "is 0 (only on demand) but enabled = true schedules drills; set a schedule or leave enabled off and run `hackerpot backup drill`");
  drill.done();
  section.done();
  return { drill: config };
}
