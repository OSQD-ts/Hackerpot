import { type ChildProcess, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import ssh2 from "ssh2";
import { afterAll, describe, expect, it } from "vitest";
import { enableFipsMode, FIPS_SSH_ALGORITHMS, fipsMode, fipsTlsOptions, resetFipsModeForTests } from "../../src/internal/fips.js";
import { secureContextOptions } from "../../src/internal/tls.js";
import { eventually } from "./backend.js";

/**
 * FIPS mode on a Node whose OpenSSL really runs a FIPS provider, where tests/fips.test.ts can only
 * simulate one. scripts/fips-it.sh builds that Node (tests/integration/fips/Dockerfile: Node 22
 * with the OpenSSL 3.1.2 FIPS provider, activated by OPENSSL_CONF) and runs this file in it with
 * HP_IT_FIPS=1 and a P-256 certificate.
 *
 * Gated on HP_IT_FIPS alone, not on HP_IT_REQUIRE: the backends job in CI requires every
 * backend it starts, and a FIPS provider is not one of them.
 */

const wanted = process.env["HP_IT_FIPS"] === "1";
const certPath = process.env["HP_IT_FIPS_CERT"];
const keyPath = process.env["HP_IT_FIPS_KEY"];
const suite = wanted ? describe : describe.skip;
const title = wanted ? "FIPS mode on a real FIPS provider" : "FIPS mode on a real FIPS provider (skipped: run scripts/fips-it.sh)";

function attempt(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (error) {
    return `refused: ${(error as { code?: string }).code ?? (error as Error).message}`;
  }
}

suite(title, () => {
  afterAll(() => resetFipsModeForTests());

  it("the provider is in FIPS mode, and enableFipsMode accepts it unaided", () => {
    expect(crypto.getFips()).toBe(1);
    enableFipsMode();
    expect(fipsMode()).toBe(true);
    expect(tls.DEFAULT_CIPHERS).not.toMatch(/CHACHA20/);
  });

  it("performs every algorithm the code uses, and refuses the ones the mode says it cannot use", () => {
    const results = {
      sha256: attempt(() => crypto.createHash("sha256").update("x").digest()),
      "sha1 (UUIDv5 ids)": attempt(() => crypto.createHash("sha1").update("x").digest()),
      "hmac-sha256": attempt(() => crypto.createHmac("sha256", "a-key-of-at-least-14b").update("x").digest()),
      "aes-256-gcm": attempt(() => {
        const cipher = crypto.createCipheriv("aes-256-gcm", crypto.randomBytes(32), crypto.randomBytes(12));
        cipher.update("x");
        cipher.final();
        cipher.getAuthTag();
      }),
      randomBytes: attempt(() => crypto.randomBytes(32)),
      randomUUID: attempt(() => crypto.randomUUID()),
      randomInt: attempt(() => crypto.randomInt(10)),
      timingSafeEqual: attempt(() => crypto.timingSafeEqual(Buffer.alloc(32), Buffer.alloc(32))),
      "ecdsa p-256": attempt(() => crypto.sign("sha256", Buffer.from("x"), crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey)),
      "rsa-2048 pss": attempt(() =>
        crypto.sign("sha256", Buffer.from("x"), { key: crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }),
      ),
      pbkdf2: attempt(() => crypto.pbkdf2Sync("password", "a-sixteen-b-salt", 1000, 32, "sha256")),
      md5: attempt(() => crypto.createHash("md5").update("x").digest()),
      "chacha20-poly1305": attempt(() => crypto.createCipheriv("chacha20-poly1305", crypto.randomBytes(32), crypto.randomBytes(12), { authTagLength: 16 })),
      ed25519: attempt(() => crypto.generateKeyPairSync("ed25519")),
    };
    // Printed so the run is evidence on its own (docs/operations/fips.md, "Verified on").
    console.log(JSON.stringify({ openssl: process.versions.openssl, node: process.version, getFips: crypto.getFips(), results }, null, 2));
    for (const name of ["sha256", "sha1 (UUIDv5 ids)", "hmac-sha256", "aes-256-gcm", "randomBytes", "randomUUID", "randomInt", "timingSafeEqual", "ecdsa p-256", "rsa-2048 pss", "pbkdf2"] as const) {
      expect(results[name], name).toBe("ok");
    }
    // The MISP feed's MD5 index, ChaCha20 in TLS and SSH, and EdDSA ID tokens: refused by the
    // provider itself, which is why the mode refuses or removes them before they are asked for.
    expect(results.md5).toMatch(/^refused/);
    expect(results["chacha20-poly1305"]).toMatch(/^refused/);
    expect(results.ed25519).toMatch(/^refused/);
  });

  it("a TLS listener built here negotiates an approved suite and curve, and refuses a client offering only others", async () => {
    if (!fipsMode()) enableFipsMode();
    const cert = readFileSync(certPath!);
    const key = readFileSync(keyPath!);
    const server = tls.createServer(secureContextOptions({ cert, key }), (socket) => socket.end("hi"));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const connect = (options: tls.ConnectionOptions): Promise<string> =>
      new Promise((resolve) => {
        let socket: tls.TLSSocket;
        try {
          socket = tls.connect({ host: "127.0.0.1", port, ca: cert, servername: "localhost", ...options }, () => {
            const cipher = socket.getCipher();
            const curve = socket.getEphemeralKeyInfo() as { name?: string };
            resolve(`ok ${socket.getProtocol()} ${cipher.standardName} ${curve.name ?? ""}`);
            socket.end();
          });
        } catch (error) {
          // The provider cannot even build a client context for an algorithm it does not have.
          resolve(`error ${(error as Error).message}`);
          return;
        }
        socket.on("error", (error) => resolve(`error ${(error as { code?: string }).code ?? error.message}`));
      });
    try {
      const tls13 = await connect({});
      console.log(`TLS default client: ${tls13}`);
      expect(tls13).toMatch(/^ok TLSv1\.3 TLS_AES_(128|256)_GCM_SHA(256|384) prime256v1$/);
      const tls12 = await connect({ maxVersion: "TLSv1.2" });
      console.log(`TLS 1.2 client: ${tls12}`);
      expect(tls12).toMatch(/^ok TLSv1\.2 TLS_ECDHE_ECDSA_WITH_AES_(128|256)_GCM_SHA(256|384) prime256v1$/);
      // A client limited to what FIPS mode removed: ChaCha20 on TLS 1.2 and X25519.
      const chacha = await connect({ maxVersion: "TLSv1.2", ciphers: "ECDHE-ECDSA-CHACHA20-POLY1305" });
      const x25519 = await connect({ ecdhCurve: "X25519" });
      console.log(`ChaCha20-only client: ${chacha}\nX25519-only client: ${x25519}`);
      expect(chacha).toMatch(/^error/);
      expect(x25519).toMatch(/^error/);
    } finally {
      server.close();
    }
    expect(fipsTlsOptions().ecdhCurve).toBe("P-256:P-384:P-521");
  });

  describe("hackerpot serve with [security] fips = true", () => {
    let child: ChildProcess | undefined;
    const output: string[] = [];
    afterAll(() => {
      child?.kill("SIGTERM");
    });

    it("starts, says FIPS mode is on, answers /ready over TLS and an SSH handshake with approved algorithms", { timeout: 60_000 }, async () => {
      const dir = mkdtempSync(join(tmpdir(), "hackerpot-fips-it-"));
      const config = join(dir, "hackerpot.toml");
      const managementPort = 19700 + Math.floor(Math.random() * 100);
      const sshPort = managementPort + 100;
      const httpPort = managementPort + 200;
      writeFileSync(
        config,
        [
          "[security]",
          "fips = true",
          "[server]",
          `port = ${httpPort}`,
          'host = "127.0.0.1"',
          "[management]",
          "enabled = true",
          'host = "127.0.0.1"',
          `port = ${managementPort}`,
          'api_keys = ["fips-it-management-key-0123456789"]',
          `tls_cert = "${certPath}"`,
          `tls_key = "${keyPath}"`,
          "[ssh]",
          "enabled = true",
          'host = "127.0.0.1"',
          `port = ${sshPort}`,
          "",
        ].join("\n"),
      );
      const tsx = join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
      child = spawn(process.execPath, [tsx, "src/standalone.ts", "serve", "-c", config], { env: process.env, stdio: ["ignore", "pipe", "pipe"] });
      child.stdout?.on("data", (chunk) => output.push(String(chunk)));
      child.stderr?.on("data", (chunk) => output.push(String(chunk)));
      const exited = new Promise<number | null>((resolve) => child?.on("exit", resolve));

      const startup = await eventually(
        "the startup record",
        () => {
          const line = output.join("").split("\n").find((l) => l.includes('"kind":"startup"'));
          return line === undefined ? undefined : (JSON.parse(line) as { fips: string; management: string; ssh: string });
        },
        40_000,
      ).catch(async (error) => {
        throw new Error(`${(error as Error).message}\n${output.join("")}\nexit: ${await Promise.race([exited, Promise.resolve("still running")])}`);
      });
      console.log(`startup: fips=${startup.fips} management=${startup.management} ssh=${startup.ssh}`);
      expect(startup.fips).not.toBe("off");

      const cert = readFileSync(certPath!);
      const ready = await eventually(
        "/ready over TLS",
        () =>
          new Promise<string | undefined>((resolve) => {
            const socket = tls.connect({ host: "127.0.0.1", port: managementPort, ca: cert, servername: "localhost" }, () => {
              const negotiated = `${socket.getProtocol()} ${socket.getCipher().standardName}`;
              socket.write("GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
              let body = "";
              socket.on("data", (d) => {
                body += String(d);
              });
              socket.on("end", () => resolve(body.startsWith("HTTP/1.1 200") ? `${negotiated} ${body.split("\r\n\r\n")[1]}` : undefined));
            });
            socket.on("error", () => resolve(undefined));
          }),
        20_000,
      );
      console.log(`management /ready: ${ready}`);
      expect(ready).toMatch(/^TLSv1\.3 TLS_AES_(128|256)_GCM_SHA(256|384) .*"status":"ready"/);

      const handshake = (algorithms: Record<string, string[]>): Promise<string> =>
        new Promise((resolve) => {
          const client = new ssh2.Client();
          const done = (outcome: string): void => {
            client.end();
            resolve(outcome);
          };
          client.on("handshake", (n) => done(`ok ${n.kex} ${n.serverHostKey} ${n.cs.cipher} ${n.cs.mac || "(aead)"}`));
          client.on("error", (error) => done(`error ${error.message}`));
          client.connect({ host: "127.0.0.1", port: sshPort, username: "root", password: "x", algorithms: algorithms as never, readyTimeout: 10_000 });
        });
      const ssh = await handshake({});
      console.log(`ssh: ${ssh}`);
      const [, kex, hostKey, cipher] = ssh.split(" ");
      expect(ssh).toMatch(/^ok /);
      expect(FIPS_SSH_ALGORITHMS.kex).toContain(kex);
      expect(FIPS_SSH_ALGORITHMS.serverHostKey).toContain(hostKey);
      expect(FIPS_SSH_ALGORITHMS.cipher).toContain(cipher);
      expect(await handshake({ kex: ["curve25519-sha256"] })).toMatch(/^error/);

      child.kill("SIGTERM");
      expect(await exited).toBe(0);
      expect(output.join("")).not.toMatch(/ERR_OSSL|unsupported|digital envelope/i);
    });
  });
});
