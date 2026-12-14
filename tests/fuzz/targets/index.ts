import type { FuzzTarget } from "../harness.js";
import { configTarget } from "./config.js";
import { intelTarget, siemTarget, syslogTarget } from "./formats.js";
import { httpTarget, pathTarget } from "./http.js";
import { derTarget, jwtTarget, ruleRegexTarget, xmlTarget } from "./identity.js";
import { globTarget, honeytokenTarget, queryTarget } from "./matchers.js";
import { policyTarget, secretRefsTarget } from "./policy-secrets.js";
import { ftpTarget, shellTarget, smtpTarget, sshTarget, telnetTarget } from "./protocols.js";

/** Every fuzz target, in the order `npm run fuzz` runs them. */
export const TARGETS: readonly FuzzTarget<any>[] = [
  httpTarget,
  pathTarget,
  ftpTarget,
  smtpTarget,
  telnetTarget,
  sshTarget,
  shellTarget,
  configTarget,
  honeytokenTarget,
  globTarget,
  queryTarget,
  siemTarget,
  syslogTarget,
  intelTarget,
  policyTarget,
  secretRefsTarget,
  xmlTarget,
  derTarget,
  jwtTarget,
  ruleRegexTarget,
];

export function targetNamed(name: string): FuzzTarget<any> | undefined {
  return TARGETS.find((target) => target.name === name);
}
