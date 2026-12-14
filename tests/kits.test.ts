import { existsSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotServer } from "../src/adapters/server.js";
import { buildDetectors, ConfigError, parseConfig } from "../src/config/index.js";
import { MemoryHoneytokenRegistry } from "../src/honeytokens/registry.js";
import { buildLayer, diffKits } from "../src/kits/layer.js";
import { KIT_LIMITS, KitError, parseKit } from "../src/kits/schema.js";
import { DeceptionKits } from "../src/kits/service.js";
import { KitStore, loadKit, readKitSource } from "../src/kits/store.js";
import { kitsCommand } from "../src/kits-cli.js";
import type { OperatorAction } from "../src/oplog.js";
import { FtpHoneypot } from "../src/protocols/ftp/index.js";
import { TelnetHoneypot } from "../src/protocols/telnet/index.js";
import type { ProtocolOverlay } from "../src/protocols/overlay.js";
import { fakeShellOutput } from "../src/protocols/shell.js";
import { signerFromPem } from "../src/rules/pack.js";
import { writeTar } from "../src/rules/tar.js";
import { portOf } from "./helpers.js";
import { kitToml, signKit, signingKey, tempDir, writeKit } from "./kit-helpers.js";

const UNSIGNED = { signers: [], allowUnsigned: true };

/** A kit that parses, with one thing replaced: the shape of every refusal test. */
function refusal(files: Record<string, string>): string {
  try {
    parseKit(readKitSource(writeKit(files)));
  } catch (err) {
    expect(err).toBeInstanceOf(KitError);
    return (err as Error).message;
  }
  throw new Error("the kit was accepted");
}

describe("kit validation", () => {
  it("parses a kit: routes, honeytokens, banners, shell files, robots, labels", () => {
    const kit = parseKit(readKitSource(writeKit({ "kit.toml": kitToml("wiki", "1.0.0", '[robots]\ndisallow = ["/wiki/admin"]\n') })));
    expect(kit.name).toBe("wiki");
    expect(kit.routes.map((route) => route.id)).toEqual(["home"]);
    expect(kit.honeytokens[0]?.kind).toBe("database");
    expect(kit.banners.ftp?.banner).toBe("(wiki FTP 1.0.0)");
    expect(kit.shell.files[0]?.path).toBe("/etc/wiki.conf");
    expect(kit.robots.disallow).toEqual(["/wiki/admin"]);
    expect(Object.keys(kit.files)).toEqual(["kit.toml"]);
  });

  it("refuses path traversal and absolute paths, in kit.toml and in a tarball", () => {
    const base = kitToml("wiki", "1.0.0").replace('body = "<h1>wiki 1.0.0 on {{hostname}}</h1> key={{token:db}}"', 'body_file = "BODY"');
    expect(refusal({ "kit.toml": base.replace("BODY", "../../etc/passwd") })).toMatch(/not a relative path inside the kit/);
    expect(refusal({ "kit.toml": base.replace("BODY", "/etc/passwd") })).toMatch(/not a relative path inside the kit/);
    expect(refusal({ "kit.toml": base.replace("BODY", "content/../kit.toml") })).toMatch(/not a relative path inside the kit/);
    expect(refusal({ "kit.toml": base.replace("BODY", "kit.toml") })).toMatch(/must be under content\//);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('path = "/wiki/home"', 'path = "/wiki/../admin"') })).toMatch(/"\." or "\.\." segments/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('path = "/etc/wiki.conf"', 'path = "/etc/../root/x"') })).toMatch(/"\." or "\.\." segments/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0"), "secrets/x.txt": "x" })).toMatch(/not part of a kit/);
    // A tar entry climbing out of the kit is refused by the reader, before anything is parsed.
    const tar = join(tempDir(), "evil.tar");
    writeFileSync(tar, writeTar(new Map([["kit.toml", Buffer.from(kitToml("wiki", "1.0.0"))], ["../escape.txt", Buffer.from("x")]])));
    expect(() => readKitSource(tar)).toThrow(/unusable path/);
  });

  it("refuses oversize content: a body, a banner, a file, the token count", () => {
    const big = "x".repeat(KIT_LIMITS.bodyBytes + 1);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('body = "<h1>wiki 1.0.0 on {{hostname}}</h1> key={{token:db}}"', 'body_file = "content/big.html"'), "content/big.html": big })).toMatch(/larger than 262144 bytes/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('banner = "(wiki FTP 1.0.0)"', `banner = "${"b".repeat(201)}"`) })).toMatch(/one line of 1 to 200/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0"), "content/huge.txt": "y".repeat(1024 * 1024 + 1) })).toMatch(/larger than 1048576 bytes/);
    const tokens = Array.from({ length: KIT_LIMITS.honeytokens + 1 }, (_, i) => `[[honeytokens]]\nid = "t${i}"\nvalue = "token-value-number-${String(i).padStart(4, "0")}-x"\n`).join("\n");
    expect(refusal({ "kit.toml": `name = "many"\nversion = "1"\n${tokens}` })).toMatch(/more than 100 tokens/);
  });

  it("refuses content types, headers and placeholders outside the allowlists, and binary content", () => {
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('labels = ["home"]', 'labels = ["home"]\ncontent_type = "image/svg+xml"') })).toMatch(/is not one of text\/html/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('labels = ["home"]', 'labels = ["home"]\ncontent_type = "text/html; boundary=x"') })).toMatch(/only a charset/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace('X-Powered-By = "Wiki/{{version}}"', 'Content-Length = "5"') })).toMatch(/set by the server/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace("{{hostname}}", "{{request.path}}") })).toMatch(/uses \{\{request\.path\}\}/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0").replace("key={{token:db}}", "key={{token:nope}}") })).toMatch(/plants no honeytoken "nope"/);
    expect(refusal({ "kit.toml": kitToml("wiki", "1.0.0"), "content/a.bin": "\u0000\u0001" })).toMatch(/not UTF-8 text/);
    expect(refusal({ "kit.toml": `${kitToml("wiki", "1.0.0")}\n[extra]\nx = 1\n` })).toMatch(/unknown key/);
  });

  it("refuses honeytokens that are short, repeated, or contained in one another", () => {
    const two = (a: string, b: string): string => `name = "t"\nversion = "1"\n[[honeytokens]]\nid = "a"\nvalue = "${a}"\n[[honeytokens]]\nid = "b"\nvalue = "${b}"\n`;
    expect(refusal({ "kit.toml": two("short", "another-long-token-value") })).toMatch(/12 to 256 characters/);
    expect(refusal({ "kit.toml": two("same-long-token-value", "same-long-token-value") })).toMatch(/same value as another/);
    expect(refusal({ "kit.toml": two("abc-long-token-value", "abc-long-token-value-2") })).toMatch(/contains another's/);
  });
});

describe("kit signatures", () => {
  it("accepts a kit as signed, and refuses one changed after signing, signed by another key, or unsigned", () => {
    const keys = signingKey();
    const dir = writeKit({ "kit.toml": kitToml("wiki", "1.0.0") });
    signKit(dir, keys.privateKey);
    const trusted = { signers: [signerFromPem(keys.publicKey)] };
    expect(loadKit(dir, trusted).signer?.algorithm).toBe("ed25519");
    expect(() => loadKit(dir, { signers: [signerFromPem(signingKey().publicKey)] })).toThrow(/not in \[kits\] signers/);
    writeFileSync(join(dir, "kit.toml"), kitToml("wiki", "1.0.0").replace("FTP", "ftp"));
    expect(() => loadKit(dir, trusted)).toThrow(/does not match its hash/);
    const unsigned = writeKit({ "kit.toml": kitToml("wiki", "1.0.0") });
    expect(() => loadKit(unsigned, trusted)).toThrow(/not signed.*\[kits\] allow_unsigned/);
    expect(loadKit(unsigned, { ...trusted, allowUnsigned: true }).signer).toBeUndefined();
  });

  it("ships an example kit that verifies with the example public key", () => {
    const root = join(import.meta.dirname, "..", "examples", "kits");
    const kit = loadKit(join(root, "internal-wiki"), { signers: [signerFromPem(readFileSync(join(root, "test-signer.pub.pem")))] });
    expect(kit.name).toBe("internal-wiki");
    expect(kit.routes.length).toBeGreaterThan(1);
    expect(kit.banners.ssh?.motd).toBeDefined();
  });
});

describe("the kit store", () => {
  it("installs by version, never rewrites one, activates, rolls back and deactivates", () => {
    const store = new KitStore(tempDir());
    const v1 = writeKit({ "kit.toml": kitToml("wiki", "1.0.0") });
    expect(store.install(v1, UNSIGNED, "alice").already).toBe(false);
    expect(store.install(v1, UNSIGNED, "alice").already).toBe(true);
    expect(() => store.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0").replace("test kit", "changed") }), UNSIGNED, "alice")).toThrow(/never rewritten/);
    store.install(writeKit({ "kit.toml": kitToml("wiki", "1.1.0") }), UNSIGNED, "alice");
    expect(existsSync(join(store.dir, "wiki", "1.1.0", "kit.toml"))).toBe(true);
    expect(() => store.activate("wiki", "2.0.0", UNSIGNED)).toThrow(/not installed/);
    store.activate("wiki", "1.0.0", UNSIGNED);
    expect(store.activate("wiki", "1.1.0", UNSIGNED).previous).toBe("1.0.0");
    expect(store.rollback("wiki", UNSIGNED)).toMatchObject({ from: "1.1.0", kit: { version: "1.0.0" } });
    expect(store.state().kits["wiki"]?.active).toBe("1.0.0");
    expect(() => store.rollback("wiki", UNSIGNED)).toThrow(/no earlier version/);
    expect(store.deactivate("wiki").from).toBe("1.0.0");
    expect(store.activeRefs()).toEqual([]);
  });

  it("refuses an activation that would plant one honeytoken value from two kits", () => {
    const store = new KitStore(tempDir());
    store.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") }), UNSIGNED, "alice");
    const clash = kitToml("jump", "1.0.0").replace('value = "jump-db-100-s3cr3tvalue"', 'value = "wiki-db-100-s3cr3tvalue"');
    store.install(writeKit({ "kit.toml": clash }), UNSIGNED, "alice");
    store.activate("wiki", "1.0.0", UNSIGNED);
    expect(() => store.activate("jump", "1.0.0", UNSIGNED)).toThrow(/plant the same honeytoken value/);
    expect(store.state().kits["jump"]?.active).toBeUndefined();
  });
});

describe("several kits at once", () => {
  it("lets the higher priority win a shared path, banner and shell file, then the name; robots add up", () => {
    const read = (toml: string) => parseKit(readKitSource(writeKit({ "kit.toml": toml })));
    const low = read(kitToml("alpha", "1.0.0").replace('path = "/alpha/home"', 'path = "/shared"').replace('path = "/etc/alpha.conf"', 'path = "/etc/shared.conf"'));
    const high = read(`priority = 500\n${kitToml("zulu", "1.0.0").replace('path = "/zulu/home"', 'path = "/shared"').replace('path = "/etc/zulu.conf"', 'path = "/etc/shared.conf"')}`);
    const layer = buildLayer([low, high], { sensor: "s1", site: "", now: Date.parse("2026-12-14T00:00:00Z") });
    expect(layer.kits.map((kit) => kit.name)).toEqual(["zulu", "alpha"]);
    expect(layer.decoys.map((decoy) => decoy.id)).toEqual(["zulu.home", "alpha.home"]);
    expect(layer.protocols.ftp?.banner).toBe("(zulu FTP 1.0.0)");
    expect(layer.protocols.shell?.files?.get("/etc/shared.conf")).toBe("password=zulu-db-100-s3cr3tvalue\n");
    expect(layer.decoys[0]?.payload?.body).toBe("<h1>zulu 1.0.0 on zulu-host</h1> key=zulu-db-100-s3cr3tvalue");
    expect(layer.decoys[0]?.payload?.headers).toEqual({ "X-Powered-By": "Wiki/1.0.0" });
    expect(layer.robotsDisallow).toEqual(["/shared"]);
    // Equal priority: the name decides.
    const tie = buildLayer([read(kitToml("bravo", "1.0.0")), read(kitToml("alpha", "1.0.0"))], { sensor: "s1", site: "", now: 0 });
    expect(tie.protocols.ftp?.banner).toBe("(alpha FTP 1.0.0)");
  });

  it("diffs two versions by meaning, naming honeytokens without their values", () => {
    const a = parseKit(readKitSource(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") })));
    const b = parseKit(readKitSource(writeKit({ "kit.toml": kitToml("wiki", "1.1.0", '[[routes]]\nid = "login"\npath = "/wiki/login"\nbody = "x"\n') })));
    const diff = diffKits(a, b);
    expect(diff.routes.added).toEqual(["login"]);
    expect(diff.routes.changed).toEqual(["home"]);
    expect(diff.honeytokens.changed).toEqual(["db"]);
    expect(diff.banners).toEqual(["[ftp] banner"]);
    expect(JSON.stringify(diff)).not.toContain("s3cr3t");
  });
});

describe("serving kits", () => {
  let server: HoneypotServer | undefined;
  let ftp: FtpHoneypot | undefined;
  afterEach(async () => {
    await server?.close();
    await ftp?.close();
    server = undefined;
    ftp = undefined;
  });

  it("activates a kit while running: its route is served on the next request, recorded in the operator log", async () => {
    const config = parseConfig({ kits: { enabled: true, allow_unsigned: true } }, "test.toml");
    const entries: OperatorAction[] = [];
    const kits = new DeceptionKits({ dir: tempDir(), verify: UNSIGNED, placeholders: { sensor: "s1", site: "" }, operatorLog: { record: (action) => void entries.push(action) } });
    const shared = { kits };
    kits.reload();
    server = new HoneypotServer({ detectors: buildDetectors(config, shared) });
    kits.attach({ onChange: () => server!.engine.reconfigure({ detectors: buildDetectors(config, shared) }, { by: "kits" }) });
    await server.listen(0);
    const url = `http://127.0.0.1:${portOf(server)}/wiki/home`;
    expect((await fetch(url)).status).not.toBe(200);

    kits.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") }), "alice");
    kits.activate("wiki", "1.0.0", "alice");
    const response = await fetch(url);
    expect(response.status).toBe(200);
    expect(response.headers.get("x-powered-by")).toBe("Wiki/1.0.0");
    expect(await response.text()).toContain("key=wiki-db-100-s3cr3tvalue");
    expect(entries.map((entry) => entry.action)).toEqual(["kit.install", "kit.activate"]);
    expect(kits.counters()).toMatchObject({ active: 1, changes: 1, loadFailures: 0 });

    // The kit's honeytoken, replayed, is proof: watched by the detector without a registry.
    const replay = await server.engine.evaluate({ method: "GET", path: "/api", query: {}, headers: { authorization: "Bearer wiki-db-100-s3cr3tvalue" }, ip: "198.51.100.9" }, { recordHit: false });
    expect(replay.detections.map((detection) => detection.detector)).toContain("honeytoken");
  });

  it("keeps the running version when the store's active version no longer loads, and counts it", () => {
    const keys = signingKey();
    const verify = { signers: [signerFromPem(keys.publicKey)] };
    const dir = tempDir();
    const events: Array<Record<string, unknown>> = [];
    const entries: OperatorAction[] = [];
    const kits = new DeceptionKits({ dir, verify, placeholders: { sensor: "s1", site: "" }, onEvent: (event) => void events.push(event), operatorLog: { record: (action) => void entries.push(action) } });
    const v1 = writeKit({ "kit.toml": kitToml("wiki", "1.0.0") });
    signKit(v1, keys.privateKey);
    const v2 = writeKit({ "kit.toml": kitToml("wiki", "1.1.0") });
    signKit(v2, keys.privateKey);
    kits.install(v1, "alice");
    kits.install(v2, "alice");
    kits.activate("wiki", "1.0.0", "alice");
    // 1.1.0 is tampered with on disk, then activated by a command line and picked up by SIGHUP.
    writeFileSync(join(dir, "wiki", "1.1.0", "kit.toml"), kitToml("wiki", "1.1.0").replace("test kit", "tampered"));
    const state = JSON.parse(readFileSync(join(dir, "kits.json"), "utf8"));
    state.kits.wiki.active = "1.1.0";
    state.kits.wiki.history.push("1.1.0");
    writeFileSync(join(dir, "kits.json"), JSON.stringify(state));
    const report = kits.reload("signal");
    expect(report.refused).toMatchObject([{ kit: "wiki@1.1.0", kept: "1.0.0" }]);
    expect(kits.layer().kits).toEqual([{ name: "wiki", version: "1.0.0", priority: 100 }]);
    expect(kits.counters().loadFailures).toBe(1);
    expect(events.some((event) => event["kind"] === "kit-load-failed")).toBe(true);
    expect(entries.filter((entry) => entry.outcome === "failed").map((entry) => entry.action)).toEqual(["kit.load"]);
    expect(entries.find((entry) => entry.actor === "signal" && entry.action === "kit.activate")?.target).toBe("wiki@1.1.0");
    // Through the API, the same activation is refused and nothing changes.
    expect(() => kits.activate("wiki", "1.1.0", "alice")).toThrow(KitError);
  });

  it("plants kit honeytokens in the registry when there is one, once each", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const kits = new DeceptionKits({ dir: tempDir(), verify: UNSIGNED, placeholders: { sensor: "s1", site: "" } });
    kits.install(writeKit({ "kit.toml": kitToml("wiki", "1.0.0") }), "alice");
    kits.activate("wiki", "1.0.0", "alice");
    kits.attach({ registry });
    kits.attach({ registry });
    await registry.flush();
    const planted = registry.list();
    expect(planted).toHaveLength(1);
    expect(planted[0]).toMatchObject({ kind: "database", system: "deception-kit:wiki", tags: ["kit:wiki@1.0.0"] });
    expect(registry.matcher.scan("x-key: wiki-db-100-s3cr3tvalue")).toBeDefined();
    // With the registry on, the detector does not watch kit tokens itself: one use, one report.
    const config = parseConfig({ kits: { enabled: true, allow_unsigned: true }, honeytokens: { enabled: true } }, "test.toml");
    const detectors = buildDetectors(config, { kits, honeytokens: registry });
    expect(detectors.filter((detector) => detector.id === "honeytoken")).toHaveLength(1);
  });

  it("overrides the FTP banner for the next connection, and the shell's files", async () => {
    let overlay: ProtocolOverlay | undefined;
    ftp = new FtpHoneypot({ host: "127.0.0.1", port: 0, overlay: () => overlay });
    await ftp.listen();
    const banner = async (): Promise<string> => {
      const socket = net.connect(portOf(ftp!), "127.0.0.1");
      const line = await new Promise<string>((resolve) => socket.once("data", (data) => resolve(String(data))));
      socket.destroy();
      return line.trim();
    };
    expect(await banner()).toBe("220 (vsFTPd 3.0.3)");
    overlay = { ftp: { banner: "(jump01 FTP)" } };
    expect(await banner()).toBe("220 (jump01 FTP)");
    // A getter that throws is no overlay: the listener answers with its own.
    await ftp.close();
    ftp = new FtpHoneypot({ host: "127.0.0.1", port: 0, overlay: () => { throw new Error("boom"); } });
    await ftp.listen();
    expect(await banner()).toBe("220 (vsFTPd 3.0.3)");

    // Telnet greets with the kit's banner and hostname.
    const telnet = new TelnetHoneypot({ host: "127.0.0.1", port: 0, overlay: () => ({ telnet: { banner: "Jump host 01" }, shell: { hostname: "jump01" } }) });
    await telnet.listen();
    try {
      const socket = net.connect(portOf(telnet), "127.0.0.1");
      let greeting = "";
      await new Promise<void>((resolve) => {
        socket.on("data", (data) => {
          greeting += data.toString("latin1");
          if (greeting.includes("login: ")) resolve();
        });
      });
      socket.destroy();
      expect(greeting).toContain("Jump host 01");
      expect(greeting).toContain("jump01 login: ");
    } finally {
      await telnet.close();
    }

    const files = new Map([["/etc/passwd", "root:x:0:0::/root:/bin/sh\n"], ["/root/notes.txt", "vpn password: hunter2-long\n"], ["/root/.ssh/config", "Host db\n"]]);
    expect(fakeShellOutput("cat /etc/passwd", { files })).toBe("root:x:0:0::/root:/bin/sh\r\n");
    expect(fakeShellOutput("cat notes.txt", { files })).toBe("vpn password: hunter2-long\r\n");
    expect(fakeShellOutput("ls", { files })).toBe(".ssh  notes.txt\r\n");
    expect(fakeShellOutput("ls /nope", { files })).toContain("No such file or directory");
    expect(fakeShellOutput("ls")).toBe("\r\n");
  });
});

describe("[kits] and `hackerpot kits`", () => {
  it("refuses kits on with nobody trusted, and unknown keys", () => {
    expect(() => parseConfig({ kits: { enabled: true } }, "test.toml")).toThrow(ConfigError);
    expect(() => parseConfig({ kits: { enabled: true, allow_unsigned: true, typo: 1 } }, "test.toml")).toThrow(/unknown key/);
    expect(parseConfig({}, "test.toml").kits).toEqual({ enabled: false, dir: "data/kits", signers: [], allowUnsigned: false });
  });

  it("scaffolds, signs, validates, installs, activates, lists, diffs and rolls back", async () => {
    const keys = signingKey();
    const work = tempDir();
    writeFileSync(join(work, "signer.pem"), keys.privateKey);
    writeFileSync(join(work, "signer.pub.pem"), keys.publicKey);
    const config = parseConfig({ kits: { enabled: true, dir: join(work, "store"), signers: [join(work, "signer.pub.pem")] } }, "test.toml");
    const out: string[] = [];
    const err: string[] = [];
    const run = (...argv: string[]) => kitsCommand(argv, () => config, { out: (text) => void out.push(text), err: (text) => void err.push(text) });

    const kit = join(work, "acme-wiki");
    expect(await run("init", kit)).toBe(0);
    await expect(run("init", kit)).rejects.toThrow(ConfigError);
    expect(await run("validate", kit)).toBe(1);
    expect(err.join("")).toMatch(/not signed/);
    expect(await run("sign", kit, "--key", join(work, "signer.pem"))).toBe(0);
    expect(await run("validate", kit)).toBe(0);
    expect(out.join("")).toMatch(/acme-wiki 0\.1\.0: signature ok \(ed25519/);
    expect(await run("install", kit, "--activate")).toBe(0);

    writeFileSync(join(kit, "kit.toml"), readFileSync(join(kit, "kit.toml"), "utf8").replace('version = "0.1.0"', 'version = "0.2.0"').replace("score = 8", "score = 9"));
    expect(await run("sign", kit, "--key", join(work, "signer.pem"))).toBe(0);
    expect(await run("install", kit)).toBe(0);
    expect(await run("activate", "acme-wiki@0.2.0")).toBe(0);
    out.length = 0;
    expect(await run("diff", "acme-wiki@0.1.0", "acme-wiki@0.2.0")).toBe(0);
    expect(out.join("")).toContain("~ route home");
    out.length = 0;
    expect(await run("list")).toBe(0);
    expect(out.join("")).toMatch(/acme-wiki \(active 0\.2\.0\)/);
    expect(await run("rollback", "acme-wiki")).toBe(0);
    expect(new KitStore(join(work, "store")).state().kits["acme-wiki"]?.active).toBe("0.1.0");
    await expect(run("activate", "acme-wiki")).rejects.toThrow(/name a version/);
    expect(await run("deactivate", "acme-wiki")).toBe(0);
    expect(await run("bogus")).toBe(1);
  });
});
