/**
 * Which MITRE ATT&CK technique a detector's finding is evidence of.
 *
 * The one place this mapping lives: the STIX export turns it into `attack-pattern` objects
 * and `indicates` relationships, the MISP export into galaxy tags, and the documentation
 * prints it. A detector is listed only where the finding on its own is honest evidence of
 * the technique. A request for `/.env` is active scanning whatever else it is; a JWT signed
 * with `alg: none` might be exploitation or might be a confused client, so it is not mapped.
 * An unmapped detector still produces an indicator, it only carries no technique claim. A
 * consumer that pivots on the technique trusts this table, so overclaiming here would put
 * a false statement into somebody else's threat model.
 */

export interface AttackTechnique {
  /** The ATT&CK id, `T1595` or `T1595.003`. */
  id: string;
  name: string;
  /** The ATT&CK tactic, as the `mitre-attack` kill chain names it. */
  tactic: string;
}

const ACTIVE_SCANNING: AttackTechnique = { id: "T1595", name: "Active Scanning", tactic: "reconnaissance" };
const VULNERABILITY_SCANNING: AttackTechnique = { id: "T1595.002", name: "Vulnerability Scanning", tactic: "reconnaissance" };
const WORDLIST_SCANNING: AttackTechnique = { id: "T1595.003", name: "Wordlist Scanning", tactic: "reconnaissance" };
const BRUTE_FORCE: AttackTechnique = { id: "T1110", name: "Brute Force", tactic: "credential-access" };
const EXPLOIT_PUBLIC_FACING: AttackTechnique = { id: "T1190", name: "Exploit Public-Facing Application", tactic: "initial-access" };

/**
 * Detector id (or protocol finding) to the technique it evidences. Public so an operator can
 * read, in code, exactly what an export will claim.
 */
export const DETECTOR_ATTACK_TECHNIQUES: Readonly<Record<string, AttackTechnique>> = Object.freeze({
  // Walking a list of paths nobody linked to: decoys, leaked-file names, a burst of misses.
  "decoy-path": WORDLIST_SCANNING,
  "sensitive-file": WORDLIST_SCANNING,
  "path-bruteforce": WORDLIST_SCANNING,
  // A User-Agent naming a vulnerability scanner (nuclei, sqlmap, nikto, ...).
  "scanner-signature": VULNERABILITY_SCANNING,
  // Banner grabs and empty sessions on the protocol emulators.
  "ssh-scan": ACTIVE_SCANNING,
  "ftp-scan": ACTIVE_SCANNING,
  "telnet-scan": ACTIVE_SCANNING,
  // Repeated credential attempts, over HTTP and on every emulated protocol.
  "credential-bruteforce": BRUTE_FORCE,
  "ssh-auth-bruteforce": BRUTE_FORCE,
  "ftp-auth-bruteforce": BRUTE_FORCE,
  "telnet-auth-bruteforce": BRUTE_FORCE,
  "smtp-auth-bruteforce": BRUTE_FORCE,
  // Payloads that only make sense as an attempt on the application itself.
  "payload-injection": EXPLOIT_PUBLIC_FACING,
  "nosql-injection": EXPLOIT_PUBLIC_FACING,
  "insecure-deserialization": EXPLOIT_PUBLIC_FACING,
  "prototype-pollution": EXPLOIT_PUBLIC_FACING,
  "ssrf-probe": EXPLOIT_PUBLIC_FACING,
  "crlf-injection": EXPLOIT_PUBLIC_FACING,
});

/** The distinct techniques a set of detectors evidences, sorted by id. */
export function techniquesFor(detectors: readonly string[]): AttackTechnique[] {
  const byId = new Map<string, AttackTechnique>();
  for (const detector of detectors) {
    const technique = Object.hasOwn(DETECTOR_ATTACK_TECHNIQUES, detector) ? DETECTOR_ATTACK_TECHNIQUES[detector] : undefined;
    if (technique) byId.set(technique.id, technique);
  }
  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
}

/** The technique's page on attack.mitre.org. */
export function techniqueUrl(technique: AttackTechnique): string {
  return `https://attack.mitre.org/techniques/${technique.id.replace(".", "/")}/`;
}
