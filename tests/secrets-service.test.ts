import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * The service end to end with a management key read from a file: it starts on the file's
 * value, a SIGHUP after the file is rewritten swaps the key without a restart, and a SIGHUP
 * while the file is missing keeps the key in use and says so. Runs the entry point as a single
 * `node` process, for the reason tests/service.test.ts gives: `npx tsx` does not forward SIGHUP.
 */

const freePort = (): Promise<number> =>
  new Promise((resolve) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      server.close(() => resolve(port));
    });
  });

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe("the service with a file: reference", () => {
  it("rotates a management key on SIGHUP and keeps it when the file is gone", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-secrets-service-"));
    const keyPath = join(dir, "management-key");
    const write = (value: string): void => {
      writeFileSync(keyPath, `${value}\n`);
      chmodSync(keyPath, 0o600);
    };
    write("first-key-0123456789");
    const configPath = join(dir, "hackerpot.toml");
    const [port, managementPort] = [await freePort(), await freePort()];
    writeFileSync(configPath, [`[server]\nhost = "127.0.0.1"\nport = ${port}`, `[logging]\nstartup = false`, `[management]\nport = ${managementPort}\napi_keys = ["file:${keyPath}"]`].join("\n\n"));

    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
    const status = async (key: string): Promise<number> => {
      try {
        return (await fetch(`http://127.0.0.1:${managementPort}/stats`, { headers: { authorization: `Bearer ${key}` } })).status;
      } catch {
        return 0;
      }
    };
    const reloads = (): number => (out.match(/"kind":"reload"/g) ?? []).length;
    try {
      for (let i = 0; i < 150 && (await status("first-key-0123456789")) !== 200; i += 1) await sleep(100);
      expect(await status("first-key-0123456789")).toBe(200);

      write("second-key-0123456789");
      child.kill("SIGHUP");
      for (let i = 0; i < 50 && reloads() < 1; i += 1) await sleep(100);
      expect(await status("second-key-0123456789")).toBe(200);
      expect(await status("first-key-0123456789")).toBe(401);

      rmSync(keyPath);
      child.kill("SIGHUP");
      for (let i = 0; i < 50 && reloads() < 2; i += 1) await sleep(100);
      expect(out).toMatch(/"kind":"secret-refresh-failed","key":"management.api_keys\[0\]"/);
      expect(await status("second-key-0123456789")).toBe(200);
    } finally {
      child.kill("SIGTERM");
      await exited;
      rmSync(dir, { recursive: true, force: true });
    }
    expect(out).not.toContain("first-key-0123456789");
    expect(out).not.toContain("second-key-0123456789");
  }, 90_000);
});
