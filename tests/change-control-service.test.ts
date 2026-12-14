import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { OperatorLogEntry } from "../src/oplog.js";

/**
 * Change control in the running service: a SIGHUP that adds a management key holds it, the
 * proposer cannot approve, a second admin's approval applies it without a restart, and a
 * restart with an unapproved change starts with the approved keys and says so. Runs the entry
 * point from source as one `node` process, as tests/oplog-service.test.ts does.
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

describe("change control in the service", () => {
  it("holds a key added by SIGHUP until a second admin approves, and keeps holding across a restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-change-service-"));
    const configPath = join(dir, "hackerpot.toml");
    const oplogPath = join(dir, "oplog.jsonl");
    const [port, managementPort] = [await freePort(), await freePort()];
    const config = (keys: string[]): string =>
      [
        `[server]\nhost = "127.0.0.1"\nport = ${port}`,
        `[logging]\nstartup = false`,
        `[oplog]\npath = ${JSON.stringify(oplogPath)}`,
        `[change_control]\nenabled = true\nareas = ["auth"]\nstate_path = ${JSON.stringify(join(dir, "changes.json"))}`,
        `[management]\nport = ${managementPort}`,
        ...keys.map((name) => `[[management.keys]]\nname = "${name}"\nkey = "${name}-key-00000000001"\nscopes = ["${name === "reports" || name === "late" ? "stats:read" : "admin"}"]`),
      ].join("\n\n");
    writeFileSync(configPath, config(["ops", "ops2"]));

    let out = "";
    const start = (): { child: ChildProcess; exited: Promise<number | null> } => {
      const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
      child.stdout?.on("data", (d) => (out += d));
      child.stderr?.on("data", (d) => (out += d));
      return { child, exited: new Promise((resolve) => child.on("exit", resolve)) };
    };
    const api = async (method: string, path: string, key: string, body?: unknown): Promise<{ status: number; data: Record<string, unknown> }> => {
      try {
        const response = await fetch(`http://127.0.0.1:${managementPort}${path}`, { method, headers: { authorization: `Bearer ${key}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
        return { status: response.status, data: (await response.json().catch(() => ({}))) as Record<string, unknown> };
      } catch {
        return { status: 0, data: {} };
      }
    };
    const waitUp = async (): Promise<void> => {
      for (let i = 0; i < 150 && (await api("GET", "/health", "")).status !== 200; i += 1) await sleep(100);
    };

    let run = start();
    try {
      await waitUp();
      writeFileSync(configPath, config(["ops", "ops2", "reports"]));
      run.child.kill("SIGHUP");
      for (let i = 0; i < 50 && !/"kind":"change-held"/.test(out); i += 1) await sleep(100);
      // Held: the new key does not work, and the change waits.
      expect((await api("GET", "/stats", "reports-key-00000000001")).status).toBe(401);
      const listed = await api("GET", "/changes", "ops-key-00000000001");
      const id = String(listed.data["pending"]);
      expect(id).toMatch(/^ch_/);
      expect((await api("POST", `/changes/${id}/claim`, "ops-key-00000000001", { note: "reports job" })).status).toBe(200);
      expect((await api("POST", `/changes/${id}/approve`, "ops-key-00000000001")).status).toBe(403);
      expect((await api("POST", `/changes/${id}/approve`, "ops2-key-00000000001", { note: "ok" })).status).toBe(200);
      for (let i = 0; i < 50 && (await api("GET", "/stats", "reports-key-00000000001")).status !== 200; i += 1) await sleep(100);
      expect((await api("GET", "/stats", "reports-key-00000000001")).status).toBe(200);

      // The effective configuration carries no secret.
      const effective = await api("GET", "/config/effective", "ops-key-00000000001");
      expect(effective.status).toBe(200);
      expect(JSON.stringify(effective.data)).not.toContain("-key-00000000001");

      // Another key, never approved, and a restart.
      writeFileSync(configPath, config(["ops", "ops2", "reports", "late"]));
    } finally {
      run.child.kill("SIGTERM");
      await run.exited;
    }
    out = "";
    run = start();
    try {
      await waitUp();
      expect(out).toMatch(/STARTED WITH THE LAST APPROVED VALUES for auth/);
      expect((await api("GET", "/stats", "late-key-00000000001")).status).toBe(401);
      expect((await api("GET", "/stats", "reports-key-00000000001")).status).toBe(200);
      const metrics = await fetch(`http://127.0.0.1:${managementPort}/metrics`, { headers: { authorization: "Bearer ops-key-00000000001" } });
      expect(await metrics.text()).toMatch(/hackerpot_change_pending 1/);
    } finally {
      run.child.kill("SIGTERM");
      await run.exited;
    }

    const actions = readFileSync(oplogPath, "utf8").split("\n").filter(Boolean).map((line) => (JSON.parse(line) as OperatorLogEntry).action);
    expect(actions).toEqual(expect.arrayContaining(["change.baseline", "change.propose", "change.approve", "config.reload"]));
    expect(actions.filter((action) => action === "change.propose").length).toBeGreaterThanOrEqual(3);
  }, 120_000);
});
