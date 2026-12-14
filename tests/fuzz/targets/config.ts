/**
 * The config reader over mutated TOML. Seeds are the shipped hackerpot.toml cut into its
 * sections, each once as shipped and once with its commented examples switched on, so the
 * mutator starts from every key the schema knows rather than from noise the TOML parser
 * rejects on the first byte.
 *
 * The property is the reader's documented boundary: every input parses, or fails with a
 * `ConfigError`. Anything else is an unhandled crash at startup and, through SIGHUP, at run time.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError } from "../../../src/config/index.js";
import { parseConfigText } from "../../../src/config/load.js";
import { check, type FuzzTarget, mutate } from "../harness.js";

let seeds: string[] | undefined;

/** The reference file's sections, plain and with every `# key = value` example uncommented. */
export function configSeeds(): string[] {
  if (seeds !== undefined) return seeds;
  const text = readFileSync(fileURLToPath(new URL("../../../hackerpot.toml", import.meta.url)), "utf8");
  const out: string[] = [];
  const parts = text.split(/\n(?=\[)/);
  for (const part of parts) {
    if (!part.startsWith("[")) continue;
    out.push(part);
    const enabled = part.replace(/^#\s?([a-z_][a-z0-9_-]*\s*=)/gm, "$1");
    if (enabled !== part) out.push(enabled);
  }
  // A few whole-file shapes beside the sections.
  out.push("", "[server]\nport = 8080\n[policy]\nblock_threshold = 40\ntarpit_threshold = 15\n", '__proto__ = "x"\n[allowlist]\nips = ["10.0.0.0/8"]\n');
  seeds = out;
  return out;
}

const DICTIONARY = [
  "\n", "[", "]", "[[", "]]", "=", '"', "'", '"""', "'''", "#", ",", ".", "true", "false", "0", "-1", "65536", "1e400", "nan", "inf",
  "1979-05-27T07:32:00Z", "[]", "{}", "{ a = 1 }", "__proto__", "constructor", "env:HOME", "file:/etc/passwd", "vault:secret/x#y",
  "literal:", "0.0.0.0", "::", "10.0.0.0/33", "https://", "redis://", "(a+)+$", "\\u0000", "\\", "enabled = true\n",
];

export const configTarget: FuzzTarget = {
  name: "config",
  description: "The TOML config reader and schema validation: parses or throws ConfigError, never anything else",
  budgetMs: 1_000,
  generate: (rand) => mutate(rand, configSeeds(), { dictionary: DICTIONARY, maxLength: 32_768 }),
  run(input) {
    try {
      parseConfigText(input, "fuzz.toml");
    } catch (error) {
      if (!(error instanceof ConfigError)) throw error;
    }
    check(({} as Record<string, unknown>)["x"] === undefined, "a config key polluted Object.prototype");
  },
};
