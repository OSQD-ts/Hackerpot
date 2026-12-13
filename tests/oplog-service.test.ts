import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyOperatorLog, type OperatorLogEntry } from "../src/oplog.js";

/**
 * The service end to end: startup, a refused key, a SIGHUP that adds a key (which then
 * works without a restart), and shutdown, each in the operator log, in one intact chain.
 * Runs the entry point from source as a single `node` process, for the reason
 * tests/service.test.ts gives: `npx tsx` does not forward SIGHUP.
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

describe("the service's operator log", () => {
  it("records startup, refusals, a key reload and shutdown in one chain", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-oplog-service-"));
    const configPath = join(dir, "hackerpot.toml");
    const oplogPath = join(dir, "oplog.jsonl");
    const [port, managementPort] = [await freePort(), await freePort()];
    const config = (extraKey: boolean): string =>
      [
        `[server]\nhost = "127.0.0.1"\nport = ${port}`,
        `[logging]\nstartup = false`,
        `[oplog]\npath = ${JSON.stringify(oplogPath)}`,
        `[management]\nport = ${managementPort}`,
        `[[management.keys]]\nname = "ops"\nkey = "ops-key-0000000001"\nscopes = ["admin"]`,
        ...(extraKey ? [`[[management.keys]]\nname = "reports"\nkey = "reports-key-000001"\nscopes = ["stats:read"]`] : []),
      ].join("\n\n");
    writeFileSync(configPath, config(false));

    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
    const get = async (path: string, key: string): Promise<number> => {
      try {
        return (await fetch(`http://127.0.0.1:${managementPort}${path}`, { headers: { authorization: `Bearer ${key}` } })).status;
      } catch {
        return 0;
      }
    };
    try {
      for (let i = 0; i < 150 && (await get("/health", "")) !== 200; i += 1) await sleep(100);
      expect(await get("/stats", "wrong-key")).toBe(401);
      expect(await get("/stats", "reports-key-000001")).toBe(401);

      writeFileSync(configPath, config(true));
      child.kill("SIGHUP");
      for (let i = 0; i < 50 && !/"kind":"reload"/.test(out); i += 1) await sleep(100);
      expect(await get("/stats", "reports-key-000001")).toBe(200);
      expect(await get("/incidents", "reports-key-000001")).toBe(403);
      const listed = await fetch(`http://127.0.0.1:${managementPort}/oplog?action=config.reload`, { headers: { authorization: "Bearer ops-key-0000000001" } });
      expect(((await listed.json()) as { entries: OperatorLogEntry[] }).entries).toHaveLength(1);
    } finally {
      child.kill("SIGTERM");
      await exited;
    }

    expect(verifyOperatorLog([oplogPath])).toMatchObject({ ok: true });
    const entries = readFileSync(oplogPath, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as OperatorLogEntry);
    expect(entries.map((e) => `${e.actor} ${e.action} ${e.outcome}`)).toEqual([
      "system service.start ok",
      "anonymous auth.refused refused",
      "anonymous auth.refused refused",
      "signal config.reload ok",
      "reports auth.forbidden refused",
      "signal service.stop ok",
    ]);
    const reload = entries[3]!;
    expect(reload.detail).toMatchObject({ applied: ["management.keys"], requiresRestart: [], keys: { added: ["reports"], removed: [] } });
    expect(JSON.stringify(entries)).not.toContain("reports-key-000001");
  }, 90_000);
});
