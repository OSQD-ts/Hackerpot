import type { Section } from "./reader.js";
import { RULE_LIMITS } from "../rules/schema.js";
import type { RulesConfig } from "../rules/pack.js";

/**
 * `[rules]`: signed rule packs loaded at startup. See src/rules/pack.ts.
 * @experimental
 */
export function parseRulesSection(section: Section): RulesConfig {
  const config: RulesConfig = {
    packs: section.stringArray("packs", []),
    signers: section.stringArray("signers", []),
    allowUnsigned: section.boolean("allow_unsigned", false),
  };
  if (config.packs.length > RULE_LIMITS.packs) section.fail("packs", `holds more than ${RULE_LIMITS.packs} packs`);
  if (new Set(config.packs).size !== config.packs.length) section.fail("packs", "names one pack twice");
  if (config.packs.some((path) => path.trim() === "")) section.fail("packs", "holds an empty path");
  // A pack list with nobody trusted to sign it loads nothing; say so at load, not at the first refusal.
  if (config.packs.length > 0 && config.signers.length === 0 && !config.allowUnsigned) section.fail("signers", "is empty, so no pack in packs can be verified; add the PEM public keys that sign them (or set allow_unsigned = true, for a lab)");
  section.done();
  return config;
}
