import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer } from "node:net";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { KitStore } from "../src/kits/store.js";
import { verifyOperatorLog, type OperatorLogEntry } from "../src/oplog.js";
import { kitToml, tempDir, writeKit } from "./kit-helpers.js";

/**
 * Deception kits in the running service: served from startup, a command-line activation picked
 * up by SIGHUP, a rollback through the management API, each in the operator log. Runs the entry
 * point from source as a single `node` process (see tests/oplog-service.test.ts).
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
const UNSIGNED = { signers: [], allowUnsigned: true };

describe("deception kits in the service", () => {
  it("serves the active kit, applies a store change on SIGHUP and a rollback through the API", async () => {
    const dir = tempDir("hackerpot-kits-service-");
    const kitsDir = join(dir, "kits");
    const oplogPath = join(dir, "oplog.jsonl");
    const configPath = join(dir, "hackerpot.toml");
    const store = new KitStore(kitsDir);
    store.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") }), UNSIGNED, "cli:alice");
    store.activate("wiki", "1.0.0", UNSIGNED);
    const [port, managementPort] = [await freePort(), await freePort()];
    writeFileSync(
      configPath,
      [
        `[server]\nhost = "127.0.0.1"\nport = ${port}`,
        `[logging]\nstartup = false`,
        // Every probe below comes from one address; keep it from being blocked part-way.
        `[policy]\nblock_threshold = 1000000\ntarpit_threshold = 1000000`,
        `[oplog]\npath = ${JSON.stringify(oplogPath)}`,
        `[kits]\nenabled = true\ndir = ${JSON.stringify(kitsDir)}\nallow_unsigned = true`,
        `[management]\nport = ${managementPort}`,
        `[[management.keys]]\nname = "ops"\nkey = "ops-key-0000000001"\nscopes = ["admin"]`,
      ].join("\n\n"),
    );

    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
    const page = async (): Promise<string> => {
      try {
        const response = await fetch(`http://127.0.0.1:${port}/wiki/home`);
        return response.status === 200 ? await response.text() : `status ${response.status}`;
      } catch {
        return "down";
      }
    };
    try {
      for (let i = 0; i < 150 && (await page()) === "down"; i += 1) await sleep(100);
      expect(await page()).toContain("wiki 1.0.0 on wiki-host");

      store.install(writeKit({ "kit.toml": kitToml("wiki", "1.1.0") }), UNSIGNED, "cli:alice");
      store.activate("wiki", "1.1.0", UNSIGNED);
      child.kill("SIGHUP");
      for (let i = 0; i < 50 && !(await page()).includes("1.1.0"); i += 1) await sleep(100);
      expect(await page()).toContain("wiki 1.1.0");

      const rolled = await fetch(`http://127.0.0.1:${managementPort}/kits/wiki/rollback`, { method: "POST", headers: { authorization: "Bearer ops-key-0000000001" } });
      expect(rolled.status).toBe(200);
      expect(await rolled.json()).toEqual({ active: ["wiki@1.0.0"] });
      expect(await page()).toContain("wiki 1.0.0");
      const metrics = await (await fetch(`http://127.0.0.1:${managementPort}/metrics`, { headers: { authorization: "Bearer ops-key-0000000001" } })).text();
      expect(metrics).toContain("hackerpot_kits_active 1");
      expect(metrics).toContain("hackerpot_kit_load_failures_total 0");
    } finally {
      child.kill("SIGTERM");
      await exited;
    }

    expect(verifyOperatorLog([oplogPath])).toMatchObject({ ok: true });
    const entries = readFileSync(oplogPath, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as OperatorLogEntry);
    const kitEntries = entries.filter((entry) => entry.action.startsWith("kit.")).map((entry) => `${entry.actor} ${entry.action} ${entry.target} ${entry.outcome}`);
    expect(kitEntries).toEqual(["signal kit.install wiki@1.1.0 ok", "signal kit.activate wiki@1.1.0 ok", "ops kit.rollback wiki@1.0.0 ok"]);
  }, 90_000);
});
