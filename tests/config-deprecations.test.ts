import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ConfigError } from "../src/config/reader.js";
import { applyConfigDeprecations, DEPRECATED_CONFIG_KEYS, type DeprecatedConfigKey } from "../src/config/deprecations.js";
import { configHash, parseConfig } from "../src/index.js";
import { runService } from "../src/service.js";

/** A table standing in for a release's deprecations: the real one is empty in 0.x. */
const TABLE: DeprecatedConfigKey[] = vi.hoisted(() => [
  { key: "logging.burst_window", replacement: "logging.burst_window_ms", since: "1.2.0", removal: "2.0.0" },
  { key: "store.file.max_size", replacement: "store.file.max_bytes", since: "1.3.0", removal: "2.0.0", note: "bytes, as before" },
  { key: "audit.legacy_flag", since: "1.1.0", removal: "2.0.0" },
]);

// The schema reads through the default table; this file swaps in the stand-in so a real config
// file can carry a deprecated key end to end.
vi.mock("../src/config/deprecations.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/config/deprecations.js")>();
  return {
    ...actual,
    applyConfigDeprecations: (raw: Record<string, unknown>, source: string, table: readonly DeprecatedConfigKey[] = TABLE) => actual.applyConfigDeprecations(raw, source, table),
  };
});

describe("deprecated config keys", () => {
  it("rewrites an old key to its replacement and says so, with the removal version", () => {
    const raw = { logging: { burst_window: 9000 } };
    const { raw: rewritten, deprecations } = applyConfigDeprecations(raw, "x.toml", TABLE);
    expect(rewritten).toEqual({ logging: { burst_window_ms: 9000 } });
    expect(deprecations).toEqual([
      {
        key: "logging.burst_window",
        replacement: "logging.burst_window_ms",
        since: "1.2.0",
        removal: "2.0.0",
        message: "x.toml: [logging.burst_window] is deprecated since 1.2.0 and will be removed in 2.0.0; use logging.burst_window_ms instead",
      },
    ]);
    // The caller's table is never mutated.
    expect(raw).toEqual({ logging: { burst_window: 9000 } });
  });

  it("accepts the hyphenated spelling of sections and keys", () => {
    const { raw, deprecations } = applyConfigDeprecations({ store: { file: { "max-size": 1024 } } }, "x.toml", TABLE);
    expect(raw).toEqual({ store: { file: { max_bytes: 1024 } } });
    expect(deprecations[0]!.message).toContain("(bytes, as before)");
  });

  it("drops a retired key with no replacement, saying it is ignored", () => {
    const { raw, deprecations } = applyConfigDeprecations({ audit: { legacy_flag: true, enabled: true } }, "x.toml", TABLE);
    expect(raw).toEqual({ audit: { enabled: true } });
    expect(deprecations[0]!.message).toMatch(/has no effect and is ignored/);
  });

  it("refuses the old key and its replacement together", () => {
    expect(() => applyConfigDeprecations({ logging: { burst_window: 1, burst_window_ms: 2 } }, "x.toml", TABLE)).toThrow(ConfigError);
    expect(() => applyConfigDeprecations({ logging: { burst_window: 1, burst_window_ms: 2 } }, "x.toml", TABLE)).toThrow(/both set; remove logging.burst_window/);
  });

  it("returns the very same object when nothing is deprecated", () => {
    const raw = { logging: { format: "json" } };
    expect(applyConfigDeprecations(raw, "x.toml", TABLE).raw).toBe(raw);
  });

  it("keeps every table entry well-formed: a replacement differs, and removal is a later major", () => {
    for (const entry of DEPRECATED_CONFIG_KEYS) {
      expect(entry.replacement).not.toBe(entry.key);
      expect(Number(entry.removal.split(".")[0])).toBeGreaterThan(Number(entry.since.split(".")[0]));
    }
  });

  it("carries no deprecations on a config that uses none, and they never move the config hash", () => {
    const config = parseConfig({}, "<defaults>");
    expect(config.deprecations).toEqual([]);
    const renamed = parseConfig({ logging: { burst_window: 9000 } }, "<old>");
    expect(renamed.logging.burstWindowMs).toBe(9000);
    expect(renamed.deprecations.map((entry) => entry.key)).toEqual(["logging.burst_window"]);
    expect(configHash(renamed)).toBe(configHash(parseConfig({ logging: { burst_window_ms: 9000 } }, "<new>")));
    const withNotice = { ...config, deprecations: [{ key: "a", since: "1.0.0", removal: "2.0.0", message: "m" }] };
    expect(configHash(withNotice)).toBe(configHash(config));
  });
});

describe("deprecation warnings at startup", () => {
  afterEach(() => vi.restoreAllMocks());

  it("prints each deprecation on stderr for the commands that answer a question", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-deprecation-"));
    const path = join(dir, "hackerpot.toml");
    writeFileSync(path, "[logging]\nburst_window = 9000\n");
    const stderr: string[] = [];
    const stdout: string[] = [];
    vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
      stderr.push(String(chunk));
      return true;
    });
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
      stdout.push(String(chunk));
      return true;
    });
    await runService(["--print-config", "--config", path]);
    expect(stderr.join("")).toContain("warning: ");
    expect(stderr.join("")).toContain("will be removed in 2.0.0; use logging.burst_window_ms instead");
    // stdout stays the artifact: still one JSON document.
    expect(() => JSON.parse(stdout.join(""))).not.toThrow();
  });
});
