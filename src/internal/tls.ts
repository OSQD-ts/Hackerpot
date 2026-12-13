import { readFileSync } from "node:fs";
import type { IncomingMessage } from "node:http";
import tls from "node:tls";
import { fipsTlsOptions } from "./fips.js";

/**
 * Certificate handling shared by every listener and client that speaks TLS.
 *
 * Three places grew the same needs at once: the management API, the metrics listener and the
 * syslog forwarder. Each reads PEM files named in the config, each must fail at startup with
 * the key at fault named rather than at the first handshake, and each re-reads the files on
 * SIGHUP so a rotated certificate takes effect without dropping the listener. One module, so
 * the three cannot disagree about what "TLS on" means.
 *
 * The floor is TLS 1.2 everywhere. Node's own default already is, but a default somebody
 * else owns is a default that can move; stating it here makes it part of this project's
 * contract rather than an inherited accident.
 */

/** The protocol floor every listener and client here enforces. */
export const MIN_TLS_VERSION = "TLSv1.2" as const;

/** PEM material, already read: what Node's TLS options take. */
export interface TlsMaterial {
  cert?: Buffer;
  key?: Buffer;
  ca?: Buffer;
}

/** One file to read: the config key that named it (for the error) and its path. */
export interface TlsFile {
  key: string;
  path: string;
}

/**
 * Reads the named PEM files and proves they make a usable context.
 *
 * Reading alone would accept a key that does not belong to the certificate, or a file that
 * is not PEM at all; both would then fail at the first handshake, long after the operator
 * stopped looking at the log. `createSecureContext` parses everything now, so the error
 * names the section while it is still the thing being edited. Empty paths are skipped.
 */
export function readTlsFiles(section: string, files: { cert?: TlsFile | undefined; key?: TlsFile | undefined; ca?: TlsFile | undefined }): TlsMaterial {
  const material: TlsMaterial = {};
  for (const part of ["cert", "key", "ca"] as const) {
    const file = files[part];
    if (file === undefined || file.path === "") continue;
    try {
      material[part] = readFileSync(file.path);
    } catch (err) {
      throw new Error(`[${section}] ${file.key}: cannot read ${file.path}: ${(err as Error).message}`);
    }
  }
  try {
    tls.createSecureContext({ ...material, minVersion: MIN_TLS_VERSION });
  } catch (err) {
    const named = [files.cert, files.key, files.ca].filter((f): f is TlsFile => f !== undefined && f.path !== "").map((f) => f.key);
    throw new Error(`[${section}] ${named.join(" / ")}: not a usable certificate, key or CA bundle: ${(err as Error).message}`);
  }
  return material;
}

/** How a listener treats client certificates. */
export type ClientAuthMode = "none" | "optional" | "require";

/** What a TLS listener needs: its own certificate and key, and how it treats clients. */
export interface ListenerTls {
  cert: string | Buffer;
  key: string | Buffer;
  /** CA bundle client certificates are verified against. Needed unless `clientAuth` is `none`. */
  ca?: string | Buffer;
  clientAuth?: ClientAuthMode;
}

/**
 * Options for `https.createServer` from a listener's TLS settings.
 *
 * `optional` asks for a certificate but lets the handshake finish without one, so the
 * request handler decides; `require` refuses the handshake itself. The handler checks
 * `authorized` in both cases anyway, because with `rejectUnauthorized: false` a client may
 * present a certificate that does NOT verify and still be connected.
 */
export function serverTlsOptions(options: ListenerTls): tls.TlsOptions {
  const mode = options.clientAuth ?? "none";
  return {
    ...secureContextOptions(options),
    requestCert: mode !== "none",
    rejectUnauthorized: mode === "require",
  };
}

/** The part of the options `setSecureContext` replaces on a reload. */
export function secureContextOptions(options: ListenerTls): tls.SecureContextOptions {
  return {
    cert: options.cert,
    key: options.key,
    ...(options.ca !== undefined ? { ca: options.ca } : {}),
    minVersion: MIN_TLS_VERSION,
    // FIPS mode narrows ciphers and curves on every context built here (see internal/fips.ts).
    ...fipsTlsOptions(),
  };
}

/** Refuses a listener TLS setting that could not do what it says, at construction. */
export function validateListenerTls(owner: string, options: ListenerTls): void {
  const mode = options.clientAuth ?? "none";
  if (!["none", "optional", "require"].includes(mode)) throw new Error(`${owner}: clientAuth must be "none", "optional" or "require", got "${String(mode)}"`);
  if (mode !== "none" && options.ca === undefined) {
    throw new Error(`${owner}: clientAuth "${mode}" needs a CA to verify client certificates against; without one no certificate can ever verify`);
  }
}

/**
 * What a request's client certificate amounts to.
 *
 * `rejected` is a certificate that was presented and did not verify: only reachable with
 * `optional`, and treated as a failed authentication rather than as no certificate, because
 * a client offering a forged or expired certificate is not the same as one offering none.
 */
export function clientCertificate(request: IncomingMessage): "verified" | "absent" | "rejected" {
  const socket = request.socket as tls.TLSSocket;
  if (typeof socket.getPeerCertificate !== "function") return "absent";
  if (socket.authorized) return "verified";
  const peer = socket.getPeerCertificate();
  return peer !== null && typeof peer === "object" && Object.keys(peer).length > 0 ? "rejected" : "absent";
}

/** Addresses that only this machine can reach. */
export function isLoopbackHost(host: string): boolean {
  return ["127.0.0.1", "::1", "[::1]", "localhost"].includes(host.toLowerCase()) || host.startsWith("127.");
}
