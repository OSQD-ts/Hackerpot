import type { Section } from "./reader.js";

/**
 * `[kits]`: deception kits, installed into a store on disk and activated by version. See src/kits.
 * @experimental
 */
export interface KitsConfig {
  enabled: boolean;
  /** The store: installed versions and `kits.json`. */
  dir: string;
  /** PEM public keys trusted to sign kits: file paths, or the PEM text itself. */
  signers: string[];
  /** Install and serve kits that carry no signature. Default false. */
  allowUnsigned: boolean;
}

/**
 * `[kits]`.
 * @experimental
 */
export function parseKitsSection(section: Section): KitsConfig {
  const config: KitsConfig = {
    enabled: section.boolean("enabled", false),
    dir: section.string("dir", "data/kits"),
    signers: section.stringArray("signers", []),
    allowUnsigned: section.boolean("allow_unsigned", false),
  };
  if (config.dir.trim() === "") section.fail("dir", "is required: the directory installed kits are kept in");
  if (config.signers.some((entry) => entry.trim() === "")) section.fail("signers", "holds an empty entry");
  // Kits on with nobody trusted to sign them serves nothing; say so at load, not at the first refusal.
  if (config.enabled && config.signers.length === 0 && !config.allowUnsigned) section.fail("signers", "is empty, so no kit can be verified; add the PEM public keys that sign them (or set allow_unsigned = true, for a lab)");
  section.done();
  return config;
}
