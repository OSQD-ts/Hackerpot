import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { buildDetectors, ConfigError, parseConfig } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { MemoryStore } from "../src/stores/memory.js";
import { loadRulePacks, parsePack, readPackSource, signPack, signerFromPem, verifyPack } from "../src/rules/pack.js";
import { regexProblem } from "../src/rules/schema.js";
import { exportSigma } from "../src/rules/sigma.js";
import { writeTar } from "../src/rules/tar.js";
import { runPackTests } from "../src/rules/testing.js";
import { rulesCommand } from "../src/rules-cli.js";

const PACK_TOML = `name = "acme-web"\nversion = "1.0.0"\ndescription = "Probes for the ACME stack"\n`;

const RULES_TOML = `
[[rules]]
id = "struts-ognl"
description = "Struts OGNL expression in a query value"
score = 9
attack = ["T1190"]
[[rules.when]]
field = "query"
op = "regex"
value = '%\\{[^}]{0,200}(@java|#context|#_memberAccess)'

[[rules]]
id = "acme-admin-probe"
description = "ACME admin console probe from a scripting client"
score = 7
methods = ["GET"]
[[rules.when]]
field = "path"
op = "prefix"
value = "/acme-admin/"
[[rules.when]]
field = "header:user-agent"
op = "contains"
value = "python-requests"

[[rules]]
id = "acme-canary"
description = "The ACME canary token in a body"
score = 15
certain = true
[[rules.when]]
field = "body"
op = "contains"
value = "acme-canary-7f3a"
case_sensitive = true
`;

const TESTS_TOML = `
[[tests]]
name = "OGNL fires"
expect = "fire"
rule = "struts-ognl"
[tests.request]
path = "/index.action?x=%25%7B%23context%5B'xwork'%5D%7D"

[[tests]]
name = "admin probe fires"
expect = "fire"
rule = "acme-admin-probe"
[tests.request]
path = "/acme-admin/login"
headers = { "User-Agent" = "python-requests/2.31" }

[[tests]]
name = "admin from a browser passes"
expect = "pass"
rule = "acme-admin-probe"
[tests.request]
path = "/acme-admin/login"
headers = { "user-agent" = "Mozilla/5.0" }

[[tests]]
name = "canary in a POST body"
expect = "fire"
rule = "acme-canary"
[tests.request]
method = "POST"
path = "/contact"
body = "msg=hello acme-canary-7f3a"

[[tests]]
name = "ordinary page passes everything"
expect = "pass"
[tests.request]
path = "/about"
`;

function writePack(dir: string, files: Record<string, string> = {}): string {
  mkdirSync(join(dir, "rules"), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });
  const all = { "pack.toml": PACK_TOML, "rules/web.toml": RULES_TOML, "tests/web.toml": TESTS_TOML, ...files };
  for (const [path, content] of Object.entries(all)) writeFileSync(join(dir, path), content);
  return dir;
}

const tmp = (): string => mkdtempSync(join(tmpdir(), "rulepack-"));
const ed25519 = () => generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const p256 = () => generateKeyPairSync("ec", { namedCurve: "P-256", publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });

function signed(dir: string, privateKey: string): void {
  const result = signPack(readPackSource(dir), privateKey);
  writeFileSync(join(dir, "manifest.json"), result.manifest);
  writeFileSync(join(dir, "manifest.sig"), result.signature);
}

describe("restricted regular expressions", () => {
  it("accepts the shapes the built-in signatures use", () => {
    for (const source of ["\\{\\{[^{}]{0,400}(?:constructor|config)[^{}]{0,400}\\}\\}", "^/wp-(admin|login)\\.php$", "(\\.\\.[/\\\\]){2,4}", "sqlmap|nikto", "a+b*", "(?<name>x)y?"]) {
      expect(regexProblem(source, "i"), source).toBeUndefined();
    }
  });

  it("times what passes the shape checks, and refuses patterns that are polynomial but slow at 4 KB", () => {
    // Each of these took from 0.5 s to 9 s on one 4096-character request value before the probe.
    for (const source of [".*admin.*\\.php", "/wp-.*/.*\\.php", "a{0,1000}a{0,1000}b", ".*.*b", "a*a*b", ".*a{0,1000}b"]) {
      expect(regexProblem(source, "i"), source).toMatch(/too slow|slows down/);
    }
    // Repeats anchored by literals, or bounded, stay accepted.
    for (const source of ["admin[^/]{0,400}\\.php", "^/.*\\.php$", "[^/]*/[^/]*\\.env", "union\\s+select"]) {
      expect(regexProblem(source, "i"), source).toBeUndefined();
    }
  });

  it("refuses nested quantifiers, alternation under a star, backreferences, lookaround and long repeats", () => {
    expect(regexProblem("(a+)+")).toMatch(/nested quantifiers/);
    expect(regexProblem("((ab)*c)*")).toMatch(/nested quantifiers/);
    expect(regexProblem("(a|ab)*")).toMatch(/alternation/);
    expect(regexProblem("(a)\\1")).toMatch(/backreference/);
    expect(regexProblem("(?<x>a)\\k<x>")).toMatch(/backreference/);
    expect(regexProblem("a(?=b)")).toMatch(/lookaround/);
    expect(regexProblem("(?<!a)b")).toMatch(/lookaround/);
    expect(regexProblem("a{1,5000}")).toMatch(/more than 1000/);
    expect(regexProblem(".*a.*b.*c")).toMatch(/unbounded quantifiers/);
    expect(regexProblem("a{0,1000}a{0,1000}a{0,1000}b")).toMatch(/unbounded quantifiers \(or bounds above 16\)/);
    expect(regexProblem("a{0,16}a{0,16}a{0,16}a{0,16}b")).toMatch(/multiply past 256/);
    // Found by the rule-regex fuzz target: optional atoms chained, which hung the load-time probe.
    expect(regexProblem(`x+y*${"z?".repeat(70)}z`)).toMatch(/multiply past 256/);
    expect(regexProblem("x".repeat(600))).toMatch(/longer than/);
    expect(regexProblem("(")).toMatch(/not a valid/);
    expect(regexProblem("a", "g")).toMatch(/flags/);
  });
});

describe("rule packs", () => {
  it("parses rules and tests, and matches requests through a real engine", async () => {
    const pack = parsePack(readPackSource(writePack(tmp())));
    expect(pack.rules.map((rule) => rule.id)).toEqual(["struts-ognl", "acme-admin-probe", "acme-canary"]);
    const report = await runPackTests(pack);
    expect(report.results.filter((result) => !result.ok)).toEqual([]);
    expect(report).toMatchObject({ tests: 5, passed: 5, failed: 0, untested: [] });
  });

  it("reports a failing test and an untested rule", async () => {
    const dir = writePack(tmp(), { "tests/web.toml": `[[tests]]\nname = "wrong"\nexpect = "pass"\nrule = "acme-admin-probe"\n[tests.request]\npath = "/acme-admin/x"\nheaders = { "user-agent" = "python-requests/2" }\n` });
    const report = await runPackTests(parsePack(readPackSource(dir)));
    expect(report.failed).toBe(1);
    expect(report.results[0]?.problem).toMatch(/fired: acme-admin-probe/);
    expect(report.untested).toEqual(["struts-ognl", "acme-admin-probe", "acme-canary"]);
  });

  it("refuses malformed rules with the place they are in", () => {
    const bad = (rules: string) => () => parsePack(readPackSource(writePack(tmp(), { "rules/web.toml": rules, "tests/web.toml": "" })));
    expect(bad(`[[rules]]\nid = "x"\n`)).toThrow(/when: is required/);
    expect(bad(`[[rules]]\nid = "Bad Id"\n[[rules.when]]\nfield="path"\nvalue="/"\n`)).toThrow(/id: must be lower-case/);
    expect(bad(`[[rules]]\nid = "x"\n[[rules.when]]\nfield="cookie"\nvalue="a"\n`)).toThrow(/field: must be/);
    expect(bad(`[[rules]]\nid = "x"\n[[rules.when]]\nfield="path"\nop="regex"\nvalue="(a+)+"\n`)).toThrow(/web.toml rules\[0\] \(x\) when\[0\] value: puts a quantifier/);
    expect(bad(`[[rules]]\nid = "x"\nsurprise = 1\n[[rules.when]]\nfield="path"\nvalue="/a"\n`)).toThrow(/unknown key: surprise/);
    expect(bad(`[[rules]]\nid = "x"\n[[rules.when]]\nfield="path"\nvalue="/a"\n[[rules]]\nid = "x"\n[[rules.when]]\nfield="path"\nvalue="/b"\n`)).toThrow(/two rules are called "x"/);
  });

  it("verifies an Ed25519 signature, and refuses a changed, added or removed file", () => {
    const keys = ed25519();
    const dir = writePack(tmp());
    signed(dir, keys.privateKey);
    const signers = [signerFromPem(keys.publicKey)];
    expect(verifyPack(readPackSource(dir), { signers })).toMatchObject({ algorithm: "ed25519" });

    writeFileSync(join(dir, "rules/web.toml"), `${RULES_TOML}\n# changed\n`);
    expect(() => verifyPack(readPackSource(dir), { signers })).toThrow(/changed after signing/);
    writeFileSync(join(dir, "rules/web.toml"), RULES_TOML);
    writeFileSync(join(dir, "rules/extra.toml"), "");
    expect(() => verifyPack(readPackSource(dir), { signers })).toThrow(/added after signing/);
  });

  it("verifies ECDSA, and in FIPS mode accepts only ECDSA", () => {
    const ec = p256();
    const ed = ed25519();
    const ecDir = writePack(tmp());
    signed(ecDir, ec.privateKey);
    const edDir = writePack(tmp());
    signed(edDir, ed.privateKey);
    const signers = [signerFromPem(ec.publicKey), signerFromPem(ed.publicKey)];
    expect(verifyPack(readPackSource(ecDir), { signers, fips: true })).toMatchObject({ algorithm: "ecdsa-p256-sha256" });
    expect(() => verifyPack(readPackSource(edDir), { signers, fips: true })).toThrow(/FIPS mode accepts only ECDSA/);
  });

  it("refuses an unknown signer and an unsigned pack unless allowed", () => {
    const dir = writePack(tmp());
    signed(dir, ed25519().privateKey);
    expect(() => verifyPack(readPackSource(dir), { signers: [signerFromPem(ed25519().publicKey)] })).toThrow(/not in \[rules\] signers/);
    const unsigned = writePack(tmp());
    expect(() => verifyPack(readPackSource(unsigned), { signers: [] })).toThrow(/is not signed/);
    expect(verifyPack(readPackSource(unsigned), { signers: [], allowUnsigned: true })).toBeUndefined();
  });

  it("reads a signed pack from a .tar.gz with one top-level directory", () => {
    const keys = ed25519();
    const dir = writePack(tmp());
    signed(dir, keys.privateKey);
    const files = new Map<string, Buffer>();
    for (const path of ["pack.toml", "rules/web.toml", "tests/web.toml", "manifest.json", "manifest.sig"]) files.set(`acme-web/${path}`, readFileSync(join(dir, path)));
    const archive = join(tmp(), "acme-web-1.0.0.tgz");
    writeFileSync(archive, gzipSync(writeTar(files)));
    const [pack] = loadRulePacks({ packs: [archive], signers: [keys.publicKey], allowUnsigned: false });
    expect(pack?.signer?.algorithm).toBe("ed25519");
    expect(pack?.rules.length).toBe(3);
  });

  it("loads verified packs from [rules] into the detector set, and refuses the config otherwise", async () => {
    const keys = ed25519();
    const dir = writePack(tmp());
    signed(dir, keys.privateKey);
    const config = parseConfig({ rules: { packs: [dir], signers: [keys.publicKey] } }, "test.toml");
    const detectors = buildDetectors(config);
    expect(detectors.map((detector) => detector.id)).toContain("acme-web.struts-ognl");
    const engine = new HoneypotEngine({ detectors, store: new MemoryStore(), enricher: null });
    const result = await engine.evaluate({ method: "GET", path: "/acme-admin/login", query: {}, headers: { "user-agent": "python-requests/2" }, ip: "198.51.100.9" }, { recordHit: false });
    expect(result.detections.map((detection) => detection.detector)).toContain("acme-web.acme-admin-probe");

    const other = parseConfig({ rules: { packs: [dir], signers: [ed25519().publicKey] } }, "test.toml");
    expect(() => buildDetectors(other)).toThrow(ConfigError);
    expect(() => parseConfig({ rules: { packs: [dir] } }, "test.toml")).toThrow(/signers\] is empty|\[rules\.signers\]/);
  });
});

describe("Sigma export", () => {
  it("writes the built-in signatures, pack rules and two pipelines, with ids stable across exports", () => {
    const pack = parsePack(readPackSource(writePack(tmp())));
    const first = exportSigma({ packs: [pack], date: new Date("2026-12-13T00:00:00Z") });
    const second = exportSigma({ packs: [pack], date: new Date("2026-12-13T00:00:00Z") });
    expect(first.files).toEqual(second.files);
    const paths = first.files.map((file) => file.path);
    expect(paths).toContain("hackerpot_attack_tool_user_agent.yml");
    expect(paths).toContain("hackerpot_injection_sql_injection.yml");
    expect(paths).toContain("hackerpot_decoy_paths.yml");
    expect(paths).toContain("packs/acme-web/struts-ognl.yml");
    expect(paths).toContain("pipelines/hackerpot-ecs.yml");
    expect(first.skipped).toEqual(["acme-web.acme-canary: reads the request body, which web server logs do not carry"]);
    const ua = first.files.find((file) => file.path === "hackerpot_attack_tool_user_agent.yml")!.content;
    expect(ua).toMatch(/^title: 'HackerPot: attack tool User-Agent'\nid: [0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n/);
    expect(ua).toContain("        c-useragent|re|i:\n            - 'sqlmap'");
    expect(ua).toContain("logsource:\n    category: webserver");
    const admin = first.files.find((file) => file.path === "packs/acme-web/acme-admin-probe.yml")!.content;
    expect(admin).toContain("cs-uri-stem|startswith:");
    expect(admin).toContain("condition: selection and selection_method");
    const ecs = first.files.find((file) => file.path === "pipelines/hackerpot-ecs.yml")!.content;
    expect(ecs).toContain("c-useragent: user_agent.original");
  });
});

describe("hackerpot rules", () => {
  const io = () => {
    const out: string[] = [];
    const err: string[] = [];
    return { out, err, io: { out: (text: string) => void out.push(text), err: (text: string) => void err.push(text) } };
  };
  const noConfig = () => {
    throw new Error("config not expected");
  };

  it("test exits 0 on a passing pack and 1 on a failing one or with --strict and an untested rule", async () => {
    const good = writePack(tmp());
    const a = io();
    expect(await rulesCommand(["test", good], noConfig, a.io)).toBe(0);
    expect(a.out.join("")).toContain("5 passed, 0 failed");
    const strict = writePack(tmp(), { "tests/web.toml": TESTS_TOML.split("[[tests]]").slice(0, 2).join("[[tests]]") });
    expect(await rulesCommand(["test", strict], noConfig, io().io)).toBe(0);
    expect(await rulesCommand(["test", strict, "--strict"], noConfig, io().io)).toBe(1);
    const none = writePack(tmp(), { "tests/web.toml": "" });
    expect(await rulesCommand(["test", none], noConfig, io().io)).toBe(1);
    const b = io();
    expect(await rulesCommand(["test", good, "--json"], noConfig, b.io)).toBe(0);
    expect(JSON.parse(b.out.join("")).passed).toBe(5);
  });

  it("signs a pack, verifies it with --signer, and fails a tampered one", async () => {
    const keys = p256();
    const dir = writePack(tmp());
    const keyFile = join(tmp(), "signer.pem");
    writeFileSync(keyFile, keys.privateKey);
    const pubFile = join(tmp(), "signer.pub.pem");
    writeFileSync(pubFile, keys.publicKey);
    expect(await rulesCommand(["sign", dir, "--key", keyFile], noConfig, io().io)).toBe(0);
    expect(existsSync(join(dir, "manifest.sig"))).toBe(true);
    const ok = io();
    expect(await rulesCommand(["verify", dir, "--signer", pubFile], noConfig, ok.io)).toBe(0);
    expect(ok.out.join("")).toMatch(/signature ok \(ecdsa-p256-sha256/);
    writeFileSync(join(dir, "pack.toml"), PACK_TOML.replace("1.0.0", "1.0.1"));
    const bad = io();
    expect(await rulesCommand(["verify", dir, "--signer", pubFile], noConfig, bad.io)).toBe(1);
    expect(bad.err.join("")).toMatch(/changed after signing/);
  });

  it("verifies against [rules] signers from the config without --signer", async () => {
    const keys = ed25519();
    const dir = writePack(tmp());
    signed(dir, keys.privateKey);
    const config = parseConfig({ rules: { signers: [keys.publicKey] } }, "test.toml");
    expect(await rulesCommand(["verify", dir], () => config, io().io)).toBe(0);
  });

  it("exports Sigma rules to a directory", async () => {
    const out = join(tmp(), "sigma");
    const run = io();
    expect(await rulesCommand(["export", "--format", "sigma", "--out", out, "--pack", writePack(tmp())], noConfig, run.io)).toBe(0);
    expect(readdirSync(out)).toContain("hackerpot_web_shell.yml");
    expect(readdirSync(join(out, "packs", "acme-web"))).toContain("struts-ognl.yml");
    expect(run.err.join("")).toMatch(/skipped acme-web.acme-canary/);
    await expect(rulesCommand(["export", "--format", "yara", "--out", out], noConfig, io().io)).rejects.toThrow(/--format must be "sigma"/);
  });
});
