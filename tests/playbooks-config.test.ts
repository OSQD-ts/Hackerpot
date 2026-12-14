import { createServer, type Server } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseConfig } from "../src/config/index.js";
import { createHmac } from "node:crypto";
import { createPlaybooks, inlinePlaybookSecrets, playbookEffects, playbookProblems, PlaybookSecrets } from "../src/config/playbooks.js";
import type { SecretReference } from "../src/secrets/refs.js";
import { loadPlaybookFiles, triggerHitOf } from "../src/playbooks/schema.js";
import { playbooksCommand } from "../src/playbooks-cli.js";
import type { PagingContent } from "../src/notify/paging.js";
import type { HoneypotHit } from "../src/types.js";

const parse = (playbooks: Record<string, unknown>, extra: Record<string, unknown> = {}) => parseConfig({ playbooks, ...extra }, "test.toml");

function file(toml: string): string {
  const dir = mkdtempSync(join(tmpdir(), "hp-pbc-"));
  const path = join(dir, "playbooks.toml");
  writeFileSync(path, toml);
  return path;
}

const EVERY_KIND = `
[[playbooks]]
name = "all"
[playbooks.trigger]
proof = true
[[playbooks.steps]]
id = "open"
kind = "case"
[[playbooks.steps]]
id = "note"
kind = "annotate"
text = "x"
[[playbooks.steps]]
id = "block"
kind = "block"
on_failure = "escalate"
[[playbooks.steps]]
id = "page"
kind = "page"
sinks = ["opsgenie"]
[[playbooks.steps]]
id = "hook"
kind = "webhook"
url = "https://hooks.example.test/in"
`;

const proofHit: HoneypotHit = {
  id: "h1",
  timestamp: "2026-12-14T10:00:00.000Z",
  ip: "203.0.113.7",
  method: "GET",
  path: "/.env",
  headers: {},
  detections: [{ detector: "aws-credentials", summary: "replayed", score: 50, certain: true }],
  score: 50,
  totalScore: 80,
  respondedWith: "block",
};

describe("[playbooks] configuration", () => {
  it("is off by default and builds nothing", () => {
    const config = parse({});
    expect(config.playbooks.enabled).toBe(false);
    expect(createPlaybooks(config)).toBeUndefined();
  });

  it("refuses values out of range, unknown keys, and an enabled section with no files", () => {
    expect(() => parse({ enabled: true })).toThrow(/files\] is empty/);
    expect(() => parse({ max_runs_per_minute: 0 })).toThrow(/max_runs_per_minute\] must be from 1/);
    expect(() => parse({ approvers_min: 11 })).toThrow(/approvers_min/);
    expect(() => parse({ approval_ttl: 10 })).toThrow(/approval_ttl/);
    expect(() => parse({ webhook_hosts: ["https://x"] })).toThrow(/webhook_hosts/);
    expect(() => parse({ escalation_paging: ["email"] })).toThrow(/escalation_paging/);
    expect(() => parse({ surprise: 1 })).toThrow(/surprise/);
  });

  it("names every step this configuration cannot run", () => {
    const playbooks = loadPlaybookFiles([file(EVERY_KIND)]);
    const problems = playbookProblems(playbooks, parse({}));
    expect(problems.join("\n")).toMatch(/needs \[cases\] enabled/);
    expect(problems.join("\n")).toMatch(/needs \[triage\] enabled/);
    expect(problems.join("\n")).toMatch(/needs \[blockpush\] enabled/);
    expect(problems.join("\n")).toMatch(/pages "opsgenie", but \[opsgenie\] is not enabled/);
    expect(problems.join("\n")).toMatch(/hooks.example.test, which is not in \[playbooks\] webhook_hosts/);
    expect(problems.join("\n")).toMatch(/escalation_paging is empty/);
    expect(() => createPlaybooks(parse({ enabled: true, files: [file(EVERY_KIND)] }))).toThrow(/\[playbooks\]/);
  });

  it("builds a service from files whose steps the configuration can run", () => {
    const path = file('[[playbooks]]\nname = "ok"\n[playbooks.trigger]\nproof = true\n[[playbooks.steps]]\nid = "hook"\nkind = "webhook"\nurl = "https://hooks.example.test/in"\n');
    const service = createPlaybooks(parse({ enabled: true, files: [path], webhook_hosts: ["hooks.example.test"] }));
    expect(service?.playbooks.map((playbook) => playbook.name)).toEqual(["ok"]);
  });
});

describe("step effects", () => {
  let server: Server | undefined;
  afterEach(async () => {
    await new Promise((resolve) => (server ? server.close(resolve) : resolve(undefined)));
    server = undefined;
  });

  it("posts a signed webhook to a local server, pseudonymised, without following redirects", async () => {
    const seen: Array<{ headers: Record<string, unknown>; body: string }> = [];
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        seen.push({ headers: req.headers, body });
        res.statusCode = req.url === "/moved" ? 302 : 204;
        if (req.url === "/moved") res.setHeader("location", "http://127.0.0.1:1/elsewhere");
        res.end();
      });
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const effects = playbookEffects(parse({}), { outgoingAddress: () => "pseudonym-1" });
    const body = JSON.stringify({ type: "playbook-step", incident: { ip: "203.0.113.7" } });
    expect(await effects.webhook!(`http://127.0.0.1:${port}/in`, "s3cret", body, 2000)).toEqual({ status: 204 });
    expect(seen[0]!.headers["x-hackerpot-signature"]).toMatch(/^sha256=/);
    expect(seen[0]!.body).toContain("pseudonym-1");
    expect(seen[0]!.body).not.toContain("203.0.113.7");
    await expect(effects.webhook!(`http://127.0.0.1:${port}/moved`, undefined, body, 2000)).rejects.toThrow(/HTTP 302/);
    expect(seen).toHaveLength(2);
  });

  it("signs with the value a secret reference resolves to, never sending or showing the reference's value elsewhere", async () => {
    const seen: Array<Record<string, unknown>> = [];
    server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        seen.push(req.headers);
        res.statusCode = 204;
        res.end();
      });
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const path = file(`[[playbooks]]\nname = "ref"\n[playbooks.trigger]\nproof = true\n[[playbooks.steps]]\nid = "hook"\nkind = "webhook"\nurl = "http://127.0.0.1:${port}/in"\nsecret = "env:PLAYBOOK_HOOK_SECRET"\n`);
    const playbooks = loadPlaybookFiles([path]);
    expect(playbooks[0]!.steps[0]!.secret).toBe("env:PLAYBOOK_HOOK_SECRET");
    let value = "rotating-secret-one";
    let reads = 0;
    const providers = {
      read: async (ref: SecretReference) => {
        reads += 1;
        if (ref.scheme !== "env" || ref.name !== "PLAYBOOK_HOOK_SECRET") throw new Error("unexpected reference");
        if (value === "") throw new Error("environment variable PLAYBOOK_HOOK_SECRET is not set");
        return value;
      },
    };
    const secrets = new PlaybookSecrets(providers);
    const effects = playbookEffects(parse({}), { secrets });
    const body = JSON.stringify({ incident: { ip: "203.0.113.7" } });
    // Not read yet: refused rather than sent unsigned or signed with the reference itself.
    await expect(effects.webhook!(`http://127.0.0.1:${port}/in`, "env:PLAYBOOK_HOOK_SECRET", body, 2000)).rejects.toThrow(/has not been read/);
    await secrets.load(playbooks);
    await effects.webhook!(`http://127.0.0.1:${port}/in`, "env:PLAYBOOK_HOOK_SECRET", body, 2000);
    expect(seen[0]!["x-hackerpot-signature"]).toBe(`sha256=${createHmac("sha256", "rotating-secret-one").update(body).digest("hex")}`);
    // A refresh picks up a rotation; a failed one keeps the value in use and says which step.
    value = "rotating-secret-two";
    expect(await secrets.load(playbooks, { keep: true })).toEqual({ kept: [] });
    await effects.webhook!(`http://127.0.0.1:${port}/in`, "env:PLAYBOOK_HOOK_SECRET", body, 2000);
    expect(seen[1]!["x-hackerpot-signature"]).toBe(`sha256=${createHmac("sha256", "rotating-secret-two").update(body).digest("hex")}`);
    value = "";
    expect((await secrets.load(playbooks, { keep: true })).kept).toEqual([{ step: "ref.hook", error: "environment variable PLAYBOOK_HOOK_SECRET is not set" }]);
    expect(secrets.value("env:PLAYBOOK_HOOK_SECRET")).toBe("rotating-secret-two");
    // At load there is nothing to keep: a config error naming the step, never a value.
    await expect(new PlaybookSecrets(providers).load(playbooks)).rejects.toThrow(/\[playbooks\] ref\.hook: the webhook secret could not be read/);
    expect(reads).toBe(4);
    // Inline values still sign, the literal: escape removed; without a resolver a reference is refused.
    expect(secrets.value("inline-key")).toBe("inline-key");
    expect(secrets.value("literal:env:not-a-reference")).toBe("env:not-a-reference");
    await expect(playbookEffects(parse({}), {}).webhook!(`http://127.0.0.1:${port}/in`, "env:PLAYBOOK_HOOK_SECRET", body, 2000)).rejects.toThrow(/no secret resolver/);
    // The service's view of the playbook says signed, and nothing else.
    const service = createPlaybooks(parse({ enabled: true, files: [path], webhook_hosts: [`127.0.0.1:${port}`] }), { secrets });
    expect(JSON.stringify(service!.listPlaybooks())).not.toContain("rotating-secret");
    expect(JSON.stringify(service!.listPlaybooks())).not.toContain("PLAYBOOK_HOOK_SECRET");
  });

  it("refuses a malformed secret reference when the playbook file is read", () => {
    const path = file('[[playbooks]]\nname = "bad"\n[playbooks.trigger]\nproof = true\n[[playbooks.steps]]\nid = "hook"\nkind = "webhook"\nurl = "https://hooks.example.test/in"\nsecret = "vault:only-a-mount"\n');
    expect(() => loadPlaybookFiles([path])).toThrow(/steps\[0\]\.secret\] vault: needs <mount>\/<path>/);
  });

  it("pages through a running sink's escalate, and treats an address already waiting as nominated", async () => {
    const pages: Array<{ key: string; content: PagingContent }> = [];
    const effects = playbookEffects(parse({}), {
      pagingSinks: () => [{ id: "opsgenie", escalate: (key, content) => pages.push({ key, content }) > 0 }],
      blockPush: () => ({
        nominate: () => {
          throw Object.assign(new Error("203.0.113.7 is already waiting for approval as bp-1"), { status: 409 });
        },
      }),
    });
    await effects.page!("opsgenie", "hackerpot-000000000000000000000001", { title: "t", hit: triggerHitOf(proofHit), playbook: "p", run: "pr-1" });
    expect(pages[0]!.content).toMatchObject({ title: "t", source: "203.0.113.7", proven: true, incidentId: "h1" });
    await expect(effects.page!("pagerduty", "k", { title: "t", hit: triggerHitOf(proofHit), playbook: "p", run: "pr-1" })).rejects.toThrow(/not running/);
    expect(await effects.nominateBlock!("203.0.113.7", "playbook:p", "r")).toEqual({ already: true });
  });
});

describe("hackerpot playbooks", () => {
  const io = () => {
    const out: string[] = [];
    const err: string[] = [];
    return { out, err, io: { out: (text: string) => void out.push(text), err: (text: string) => void err.push(text) } };
  };

  it("test is a dry run that needs no configuration", async () => {
    const path = file(EVERY_KIND);
    const captured = io();
    const code = await playbooksCommand(["test", path, "--hit", '{"ip":"198.51.100.4","detectors":["aws-credentials"],"proof":true}'], () => {
      throw new Error("test must not read the configuration");
    }, captured.io);
    expect(code).toBe(0);
    const text = captured.out.join("");
    expect(text).toContain("all: would start");
    expect(text).toContain("nominate 198.51.100.4 for block push approval");
    expect(captured.err.join("")).toContain("dry run");
  });

  it("dry-runs the shipped example", async () => {
    const captured = io();
    const code = await playbooksCommand(["test", "examples/playbooks/proof-to-edge.toml", "--hit", '{"ip":"203.0.113.7","detectors":["aws-credentials"],"proof":true}', "--assume", "lookup.reputation=malicious", "--json"], () => parse({}), captured.io);
    expect(code).toBe(0);
    const report = JSON.parse(captured.out.join("")) as { dryRun: boolean; results: Array<{ steps: Array<{ id: string; verdict: string }> }> };
    expect(report.dryRun).toBe(true);
    expect(report.results[0]!.steps.find((step) => step.id === "block")!.verdict).toBe("would-wait-for-approval");
  });

  it("validate warns about an inline webhook secret without failing, and list shows a reference but never a value", async () => {
    const inline = file('[[playbooks]]\nname = "inline"\n[playbooks.trigger]\nproof = true\n[[playbooks.steps]]\nid = "hook"\nkind = "webhook"\nurl = "https://hooks.example.test/in"\nsecret = "an-inline-hmac-key"\n[[playbooks.steps]]\nid = "hook2"\nkind = "webhook"\nurl = "https://hooks.example.test/in"\nsecret = "vault:secret/hackerpot#hook"\n');
    const config = parse({ files: [inline], webhook_hosts: ["hooks.example.test"] });
    expect(inlinePlaybookSecrets(loadPlaybookFiles([inline]))).toEqual([`${inline}: inline.hook`]);
    const checked = io();
    expect(await playbooksCommand(["validate"], () => config, checked.io)).toBe(0);
    expect(checked.out.join("")).toContain(`WARN ${inline}: inline.hook: the webhook secret is written inline`);
    expect(checked.out.join("")).not.toContain("hook2");
    expect(checked.out.join("")).not.toContain("an-inline-hmac-key");
    const json = io();
    expect(await playbooksCommand(["validate", "--json"], () => config, json.io)).toBe(0);
    expect(JSON.parse(json.out.join(""))).toMatchObject({ ok: true, warnings: [expect.stringContaining("inline.hook")] });
    const listed = io();
    expect(await playbooksCommand(["list", "--json"], () => config, listed.io)).toBe(0);
    expect(listed.out.join("")).not.toContain("an-inline-hmac-key");
    expect(listed.out.join("")).toContain('"secret": "vault:secret/hackerpot#hook"');
    expect(listed.out.join("")).toContain('"secret": "[redacted]"');
  });

  it("validate exits 1 with every problem, and list prints the playbooks", async () => {
    const path = file(EVERY_KIND);
    const config = parse({ files: [path] });
    const bad = io();
    expect(await playbooksCommand(["validate"], () => config, bad.io)).toBe(1);
    expect(bad.out.join("")).toMatch(/FAIL .*\[cases\]/);
    const listed = io();
    expect(await playbooksCommand(["list"], () => config, listed.io)).toBe(0);
    expect(listed.out.join("")).toContain("all  ");
    const missing = io();
    expect(await playbooksCommand(["test", path], () => config, missing.io)).toBe(1);
    expect(missing.err.join("")).toMatch(/--hit/);
  });
});
