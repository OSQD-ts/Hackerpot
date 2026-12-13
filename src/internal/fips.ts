import { getFips } from "node:crypto";
import tls from "node:tls";

/**
 * FIPS mode: the process uses only FIPS 140-3 approved algorithms, from a validated module.
 *
 * This project implements no cryptography of its own. Every hash, MAC, cipher and signature
 * goes through `node:crypto`, which is OpenSSL, so what makes the cryptography FIPS-validated
 * is the OpenSSL the Node binary uses: built against or configured for a FIPS provider. Node
 * reports that through `crypto.getFips()`. Turning FIPS mode on here therefore does two
 * things and promises nothing more:
 *
 * - **It refuses to start without the provider.** A setting called `fips = true` on a Node
 *   whose OpenSSL is not in FIPS mode would be the worst kind of configured-but-not: an
 *   auditor reads the file, sees the word, and the process hashes with whatever it likes.
 * - **It stops this code asking for anything outside the approved set**, at each place that
 *   chooses an algorithm: TLS versions, ciphers and curves, the SSH emulator's negotiation
 *   list, the ID-token signature algorithms the dashboard accepts, and the MISP feed's MD5
 *   index, which is refused. The full table is docs/operations/fips.md.
 *
 * The switch is process-wide, because the provider it depends on is: there is no such thing
 * as one listener in FIPS mode and another not.
 */

let enabled = false;

/**
 * True once `enableFipsMode` succeeded. Read by every place that picks an algorithm.
 *
 * @experimental
 */
export function fipsMode(): boolean {
  return enabled;
}

/**
 * Raised when FIPS mode is asked for and the crypto provider is not in FIPS mode.
 *
 * @experimental
 */
export class FipsUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FipsUnavailableError";
  }
}

/**
 * TLS 1.2 cipher suites allowed in FIPS mode: ECDHE key exchange with AES-GCM, per
 * NIST SP 800-52 Rev. 2. TLS 1.3's AES-GCM suites are on by default and ChaCha20-Poly1305,
 * the one TLS 1.3 suite that is not approved, is removed by `FIPS_TLS13_CIPHERSUITES`.
 *
 * @experimental
 */
export const FIPS_TLS_CIPHERS = [
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256",
] as const;

/**
 * TLS 1.3 suites allowed in FIPS mode.
 *
 * @experimental
 */
export const FIPS_TLS13_CIPHERSUITES = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"] as const;

/**
 * Key-exchange groups allowed in FIPS mode: the NIST curves, without X25519.
 *
 * @experimental
 */
export const FIPS_ECDH_CURVES = ["P-256", "P-384", "P-521"] as const;

/**
 * The protocol floor in FIPS mode. TLS 1.2 is already the floor everywhere; it is stated here too.
 *
 * @experimental
 */
export const FIPS_MIN_TLS_VERSION = "TLSv1.2" as const;

/**
 * What the SSH emulator negotiates in FIPS mode. Curve25519 key exchange, ChaCha20-Poly1305,
 * Ed25519 host keys and SHA-1 MACs are left out; what remains is the NIST-curve and
 * finite-field Diffie-Hellman with SHA-2, AES in GCM or CTR mode, RSA and ECDSA host keys,
 * and HMAC-SHA-2.
 *
 * @experimental
 */
export const FIPS_SSH_ALGORITHMS = {
  kex: ["ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512"],
  cipher: ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"],
  serverHostKey: ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
  hmac: ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"],
  compress: ["none"],
};

/**
 * ID-token signature algorithms accepted in FIPS mode. EdDSA is approved by FIPS 186-5, but
 * the OpenSSL FIPS providers with a validation certificate today do not include it, and an
 * algorithm the module cannot perform inside its boundary is not one this mode may use.
 *
 * @experimental
 */
export const FIPS_ID_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"] as const;

/** @experimental */
export interface EnableFipsOptions {
  /** Where the provider's state is read. Default `crypto.getFips`; injectable for tests. */
  getFips?: () => number | boolean;
  /** Also set Node's process-wide TLS defaults. Default true. */
  tlsDefaults?: boolean;
}

/**
 * Switches FIPS mode on, or throws `FipsUnavailableError` saying why it cannot be.
 *
 * With `tlsDefaults` (the default) it also narrows `tls.DEFAULT_CIPHERS`,
 * `tls.DEFAULT_ECDH_CURVE` and `tls.DEFAULT_MIN_VERSION`, so every TLS connection the process
 * makes inherits the approved set: the listeners here, and the outbound ones (webhooks,
 * feeds, the identity provider, SIEM sinks) that go through `fetch` and would otherwise need
 * the setting threaded into every client separately.
 *
 * @experimental
 */
export function enableFipsMode(options: EnableFipsOptions = {}): void {
  const read = options.getFips ?? getFips;
  let state: number | boolean;
  try {
    state = read();
  } catch (err) {
    throw new FipsUnavailableError(`FIPS mode is on, but the crypto provider's FIPS state could not be read: ${(err as Error).message}`);
  }
  if (state !== true && state !== 1) {
    throw new FipsUnavailableError(
      "FIPS mode is on ([security] fips or HACKERPOT_FIPS), but Node's OpenSSL is not running a FIPS provider (crypto.getFips() is 0). " +
        "Start Node with --enable-fips, or with an OpenSSL configuration that activates a validated FIPS provider (OPENSSL_CONF), on a Node built to support it; " +
        "or turn FIPS mode off. Refusing to start rather than run unvalidated cryptography under a setting that says otherwise.",
    );
  }
  if (options.tlsDefaults ?? true) applyFipsTlsDefaults();
  enabled = true;
}

/** Narrows Node's process-wide TLS defaults to the approved set. */
export function applyFipsTlsDefaults(): void {
  tls.DEFAULT_MIN_VERSION = FIPS_MIN_TLS_VERSION;
  tls.DEFAULT_ECDH_CURVE = FIPS_ECDH_CURVES.join(":");
  // TLS 1.3 suites and TLS 1.2 ciphers share one OpenSSL cipher string in Node.
  (tls as { DEFAULT_CIPHERS: string }).DEFAULT_CIPHERS = [...FIPS_TLS13_CIPHERSUITES, ...FIPS_TLS_CIPHERS].join(":");
}

/** Switches FIPS mode off again. For tests; a real process never leaves FIPS mode. */
export function resetFipsModeForTests(): void {
  enabled = false;
}

/**
 * The explicit options a TLS context built here adds in FIPS mode, on top of the process
 * defaults, so a context someone constructs with its own cipher list still cannot widen it.
 * Empty outside FIPS mode.
 */
export function fipsTlsOptions(): { ciphers?: string; ecdhCurve?: string } {
  if (!enabled) return {};
  return { ciphers: [...FIPS_TLS13_CIPHERSUITES, ...FIPS_TLS_CIPHERS].join(":"), ecdhCurve: FIPS_ECDH_CURVES.join(":") };
}
