import { getFips } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import ssh2 from "ssh2";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { applyEnvOverrides, applySecurityConfig, ConfigError, defaultConfig, fipsConfigProblems, planReload, buildMispFeed, SshHoneypot } from "../src/index.js";
import { enableFipsMode, FIPS_ECDH_CURVES, fipsMode, fipsTlsOptions, FipsUnavailableError, resetFipsModeForTests } from "../src/internal/fips.js";
import { secureContextOptions } from "../src/internal/tls.js";
import { main } from "../src/cli.js";

/**
 * FIPS mode. The provider's state is simulated through `getFips`, because the machines this
 * suite runs on do not have a FIPS-enabled OpenSSL: the refusal is tested for real, the
 * approved-algorithm switching with a provider that says yes.
 */

const saved = { ciphers: tls.DEFAULT_CIPHERS, curve: tls.DEFAULT_ECDH_CURVE, min: tls.DEFAULT_MIN_VERSION };

function restoreTls(): void {
  (tls as { DEFAULT_CIPHERS: string }).DEFAULT_CIPHERS = saved.ciphers;
  tls.DEFAULT_ECDH_CURVE = saved.curve;
  tls.DEFAULT_MIN_VERSION = saved.min;
}

afterEach(() => {
  resetFipsModeForTests();
  restoreTls();
});

describe("switching FIPS mode on", () => {
  it("refuses when the provider is not in FIPS mode, and stays off", () => {
    expect(() => enableFipsMode({ getFips: () => 0 })).toThrow(FipsUnavailableError);
    expect(() => enableFipsMode({ getFips: () => 0 })).toThrow(/crypto\.getFips\(\) is 0.*--enable-fips/s);
    expect(fipsMode()).toBe(false);
    expect(tls.DEFAULT_CIPHERS).toBe(saved.ciphers);
  });

  it("refuses when the provider's state cannot be read", () => {
    expect(() =>
      enableFipsMode({
        getFips: () => {
          throw new Error("no provider");
        },
      }),
    ).toThrow(/could not be read: no provider/);
  });

  it("turns on with a FIPS provider and narrows the process TLS defaults", () => {
    enableFipsMode({ getFips: () => 1 });
    expect(fipsMode()).toBe(true);
    expect(tls.DEFAULT_MIN_VERSION).toBe("TLSv1.2");
    expect(tls.DEFAULT_ECDH_CURVE).toBe(FIPS_ECDH_CURVES.join(":"));
    expect(tls.DEFAULT_CIPHERS).not.toMatch(/CHACHA20/i);
    expect(tls.DEFAULT_CIPHERS).toContain("TLS_AES_256_GCM_SHA384");
    expect(tls.DEFAULT_CIPHERS).toContain("ECDHE-RSA-AES128-GCM-SHA256");
  });

  it("puts the approved ciphers and curves on every TLS context built here", () => {
    expect(fipsTlsOptions()).toEqual({});
    expect(secureContextOptions({ cert: "c", key: "k" })).not.toHaveProperty("ciphers");
    enableFipsMode({ getFips: () => true, tlsDefaults: false });
    const options = secureContextOptions({ cert: "c", key: "k" });
    expect(options.minVersion).toBe("TLSv1.2");
    expect(options.ciphers).not.toMatch(/CHACHA20|CBC|RC4|3DES/i);
    expect(options.ecdhCurve).toBe("P-256:P-384:P-521");
    // OpenSSL accepts the list as written.
    expect(() => tls.createSecureContext({ ciphers: options.ciphers!, ecdhCurve: options.ecdhCurve!, minVersion: "TLSv1.2" })).not.toThrow();
  });
});

describe("[security] fips in the config", () => {
  it("is off by default, a restart to change, and turned on by HACKERPOT_FIPS", () => {
    const config = defaultConfig();
    expect(config.security.fips).toBe(false);
    const on = applyEnvOverrides(defaultConfig(), { HACKERPOT_FIPS: "1" });
    expect(on.security.fips).toBe(true);
    expect(planReload(config, on).requiresRestart.map((entry) => entry.key)).toContain("security.fips");
    expect(() => applyEnvOverrides(defaultConfig(), { HACKERPOT_FIPS: "maybe" })).toThrow(/HACKERPOT_FIPS/);
  });

  it("does nothing when off, whatever the provider says", () => {
    applySecurityConfig(defaultConfig(), { getFips: () => 0 });
    expect(fipsMode()).toBe(false);
  });

  it("refuses to start with a config error when the provider is not in FIPS mode", () => {
    const config = defaultConfig();
    config.security.fips = true;
    expect(() => applySecurityConfig(config, { getFips: () => 0 })).toThrow(ConfigError);
    applySecurityConfig(config, { getFips: () => 1, tlsDefaults: false });
    expect(fipsMode()).toBe(true);
  });

  it("refuses an HMAC secret below the 112-bit floor", () => {
    const config = defaultConfig();
    config.security.fips = true;
    config.webhooks.push({ url: "https://user:pw@hooks.example/x", secret: "short" });
    config.blocklist.enforcer.secret = "also-short";
    const problems = fipsConfigProblems(config);
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain("https://hooks.example/x");
    expect(problems[0]).not.toContain("pw");
    expect(() => applySecurityConfig(config, { getFips: () => 1, tlsDefaults: false })).toThrow(/112-bit HMAC key floor/);
    expect(fipsMode()).toBe(false);
  });

  it("makes `hackerpot serve` exit 2 with the reason on a Node without a FIPS provider", async () => {
    if (getFips() === 1) return;
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-fips-"));
    const path = join(dir, "hackerpot.toml");
    writeFileSync(path, "[security]\nfips = true\n[server]\nport = 0\n");
    const stderr: string[] = [];
    const spy = vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
      stderr.push(String(chunk));
      return true;
    });
    try {
      expect(await main(["serve", "-c", path])).toBe(2);
    } finally {
      spy.mockRestore();
    }
    expect(stderr.join("")).toMatch(/hackerpot: FIPS mode is on .*not running a FIPS provider/s);
  });
});

describe("algorithms FIPS mode refuses or switches", () => {
  it("refuses the MISP feed, which MISP indexes with MD5", () => {
    // On a real FIPS provider the feed is refused even with FIPS mode off: the provider has no MD5.
    if (getFips() === 1) expect(() => buildMispFeed([], { sensorName: "s", tlp: "amber" } as Parameters<typeof buildMispFeed>[1])).toThrow(/MD5, which FIPS mode does not allow/);
    else expect(() => buildMispFeed([], { sensorName: "s", tlp: "amber" } as Parameters<typeof buildMispFeed>[1])).not.toThrow();
    enableFipsMode({ getFips: () => 1, tlsDefaults: false });
    expect(() => buildMispFeed([], { sensorName: "s", tlp: "amber" } as Parameters<typeof buildMispFeed>[1])).toThrow(/MD5, which FIPS mode does not allow/);
  });

  describe("the SSH emulator", () => {
    let honeypot: SshHoneypot | undefined;
    beforeEach(() => {
      honeypot = undefined;
    });
    afterEach(async () => {
      await honeypot?.close();
    });

    const handshake = async (port: number, algorithms: Record<string, string[]>): Promise<string> =>
      new Promise((resolve) => {
        const client = new ssh2.Client();
        const done = (outcome: string): void => {
          client.end();
          resolve(outcome);
        };
        client.on("handshake", (negotiated) => done(`ok ${negotiated.kex} ${negotiated.cs.cipher}`));
        client.on("error", (error) => done(`error ${error.message}`));
        // On a real FIPS provider ssh2 drops ChaCha20 from what it supports, and a client asked
        // to offer only that throws here instead of failing the handshake (scripts/fips-it.sh).
        try {
          client.connect({ host: "127.0.0.1", port, username: "root", password: "x", algorithms: algorithms as never, readyTimeout: 5_000 });
        } catch (error) {
          done(`error ${(error as Error).message}`);
        }
      });

    it("negotiates only approved algorithms", { timeout: 20_000 }, async () => {
      enableFipsMode({ getFips: () => 1, tlsDefaults: false });
      honeypot = new SshHoneypot({ host: "127.0.0.1", port: 0 });
      await honeypot.listen();
      const port = (honeypot.address() as { port: number }).port;
      expect(await handshake(port, { kex: ["curve25519-sha256"] })).toMatch(/^error/);
      expect(await handshake(port, { cipher: ["chacha20-poly1305@openssh.com"] })).toMatch(/^error/);
      const outcome = await handshake(port, {});
      expect(outcome).toMatch(/^ok (ecdh-sha2-nistp|diffie-hellman-group1[468]-sha)/);
      expect(outcome).toMatch(/aes(128|256)-(gcm@openssh\.com|ctr)$/);
    });
  });
});
