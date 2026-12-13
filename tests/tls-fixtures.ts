import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Throwaway certificates for the TLS suites, made at test time.
 *
 * Node can generate keys but has no API for signing an X.509 certificate, and writing a DER
 * encoder here to avoid one binary would be more code under test than the feature. So this
 * shells out to `openssl` when it is installed and the suites skip, saying why, when it is
 * not. Nothing is committed: certificates in a repository outlive the test that made them,
 * get copied into real deployments, and expire on a day somebody's CI turns red for no
 * reason anybody remembers.
 */

/** True when an `openssl` binary is on the path. */
export const hasOpenssl: boolean = (() => {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

export const SKIP_REASON = "openssl is not installed, so no test certificates can be made; the TLS suites are skipped";

export interface Pem {
  certPath: string;
  keyPath: string;
  cert: Buffer;
  key: Buffer;
}

export interface TlsFixtures {
  dir: string;
  /** The CA that signed `server`, `server2` and `client`. */
  ca: Pem;
  /** A second CA nobody trusts; signs `strangerClient`. */
  otherCa: Pem;
  /** For `localhost` and 127.0.0.1. */
  server: Pem;
  /** The same names, a different key: what a rotation looks like. */
  server2: Pem;
  client: Pem;
  /** A client certificate the trusted CA never issued. */
  strangerClient: Pem;
  cleanup(): void;
}

function openssl(dir: string, args: string[]): void {
  execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
}

function pem(dir: string, name: string): Pem {
  const certPath = join(dir, `${name}.pem`);
  const keyPath = join(dir, `${name}.key`);
  return { certPath, keyPath, cert: readFileSync(certPath), key: readFileSync(keyPath) };
}

const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];

function makeCa(dir: string, name: string): Pem {
  openssl(dir, ["req", "-x509", ...EC, "-keyout", `${name}.key`, "-out", `${name}.pem`, "-days", "2", "-subj", `/CN=${name}`]);
  return pem(dir, name);
}

function makeLeaf(dir: string, name: string, ca: string, extensions: string): Pem {
  writeFileSync(join(dir, `${name}.ext`), extensions);
  openssl(dir, ["req", ...EC, "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`]);
  openssl(dir, ["x509", "-req", "-in", `${name}.csr`, "-CA", `${ca}.pem`, "-CAkey", `${ca}.key`, "-CAcreateserial", "-out", `${name}.pem`, "-days", "2", "-extfile", `${name}.ext`]);
  return pem(dir, name);
}

/** Makes every certificate the suites use, in a fresh temporary directory. */
export function makeTlsFixtures(): TlsFixtures {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-tls-"));
  const serverExt = "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n";
  const clientExt = "extendedKeyUsage=clientAuth\n";
  const ca = makeCa(dir, "test-ca");
  const otherCa = makeCa(dir, "other-ca");
  return {
    dir,
    ca,
    otherCa,
    server: makeLeaf(dir, "server", "test-ca", serverExt),
    server2: makeLeaf(dir, "server2", "test-ca", serverExt),
    client: makeLeaf(dir, "client", "test-ca", clientExt),
    strangerClient: makeLeaf(dir, "stranger", "other-ca", clientExt),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}
