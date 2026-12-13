import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { FileStore } from "../src/stores/index.js";
import { hit } from "./helpers.js";

/**
 * `hackerpot export`: reads the configured store from a separate process and writes STIX, a
 * MISP event, or a static MISP feed directory. stdout carries the document, stderr the note.
 */

let dir: string;
let configPath: string;
let stdout: string;
let stderr: string;

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "hackerpot-export-"));
  const log = join(dir, "hits.jsonl");
  const store = new FileStore({ path: log });
  await store.record(hit({ ip: "198.51.100.10", timestamp: "2026-11-01T00:00:00.000Z", score: 50 }));
  await store.record(hit({ ip: "198.51.100.11", timestamp: "2026-11-02T00:00:00.000Z", score: 5 }));
  await store.close();
  configPath = join(dir, "hackerpot.toml");
  writeFileSync(configPath, `[store.file]\nenabled = true\npath = ${JSON.stringify(log)}\n\n[intel.export]\nsensor_name = "cli-sensor"\ntlp = "green"\n`);
  stdout = "";
  stderr = "";
  vi.spyOn(process.stdout, "write").mockImplementation((chunk) => ((stdout += String(chunk)), true));
  vi.spyOn(process.stderr, "write").mockImplementation((chunk) => ((stderr += String(chunk)), true));
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("hackerpot export", () => {
  it("writes a STIX bundle to stdout, and the count to stderr", async () => {
    expect(await main(["export", "--format", "stix", "-c", configPath])).toBe(0);
    const bundle = JSON.parse(stdout) as { type: string; objects: Array<{ type: string; name?: string; pattern?: string }> };
    expect(bundle.type).toBe("bundle");
    expect(bundle.objects.find((o) => o.type === "identity")!.name).toBe("cli-sensor");
    expect(bundle.objects.filter((o) => o.type === "indicator").map((o) => o.pattern)).toEqual(["[ipv4-addr:value = '198.51.100.10']", "[ipv4-addr:value = '198.51.100.11']"]);
    expect(stderr).toBe("2 source addresses exported as stix\n");
  });

  it("writes a MISP event to a file, honouring --min-score", async () => {
    const out = join(dir, "event.json");
    expect(await main(["export", "--format=misp", "--min-score", "10", "--out", out, "--config", configPath])).toBe(0);
    expect(stdout).toBe("");
    const { Event } = JSON.parse(readFileSync(out, "utf8")) as { Event: { Attribute: Array<{ value: string }>; Tag: Array<{ name: string }> } };
    expect(Event.Attribute.map((a) => a.value)).toEqual(["198.51.100.10"]);
    expect(Event.Tag[0]!.name).toBe("tlp:green");
  });

  it("writes a static MISP feed directory", async () => {
    const out = join(dir, "feed");
    expect(await main(["export", "--format", "misp-feed", "--out", out, "-c", configPath])).toBe(0);
    const files = readdirSync(out).sort();
    const manifest = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8")) as Record<string, { info: string }>;
    const [uuid] = Object.keys(manifest);
    expect(files).toEqual([`${uuid}.json`, "hashes.csv", "manifest.json"].sort());
    const event = JSON.parse(readFileSync(join(out, `${uuid}.json`), "utf8")) as { Event: { uuid: string; Attribute: unknown[] } };
    expect(event.Event.uuid).toBe(uuid);
    expect(event.Event.Attribute).toHaveLength(2);
    expect(readFileSync(join(out, "hashes.csv"), "utf8").trim().split("\n")).toHaveLength(2);
  });

  it("refuses bad arguments with exit code 2", async () => {
    expect(await main(["export", "-c", configPath])).toBe(2);
    expect(await main(["export", "--format", "csv", "-c", configPath])).toBe(2);
    expect(await main(["export", "--format", "stix", "--min-score", "lots", "-c", configPath])).toBe(2);
    expect(await main(["export", "--format", "misp-feed", "-c", configPath])).toBe(2);
    expect(await main(["export", "--format", "stix", "extra", "-c", configPath])).toBe(2);
    expect(stderr).toMatch(/--format is required/);
    expect(stderr).toMatch(/"csv" is not one of stix, misp, misp-feed/);
    expect(stderr).toMatch(/--out <dir> is required/);
  });

  it("is listed in --help", async () => {
    expect(await main(["--help"])).toBe(0);
    const help = stdout;
    expect(help).toContain("hackerpot export --format <format>");
    expect(help).toContain("--format stix|misp|misp-feed");
  });
});
