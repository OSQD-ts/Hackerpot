import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { DerError, encodeInteger, encodeOid, encodeSequence, parseDer, readGeneralizedTime, readOid, children, encode } from "../src/internal/der.js";
import { resetFipsModeForTests } from "../src/internal/fips.js";
import { FileOperatorLog, verifyOperatorLog } from "../src/oplog.js";
import {
  anchorsPathFor,
  appendAnchor,
  buildTimeStampRequest,
  OperatorLogAnchor,
  parseTimeStampResponse,
  readAnchors,
  requestTimestamp,
  verifyAnchors,
  verifyTimeStampToken,
} from "../src/oplog-anchor.js";
import { buildResponse, buildToken, hasOpenssl, makeTsaFixtures, opensslToken, readRequest, type TsaFixtures } from "./tsa-fixtures.js";

const sha = (text: string): Buffer => createHash("sha256").update(text).digest();

describe("the DER reader and writer", () => {
  it("round-trips object identifiers and integers", () => {
    for (const oid of ["1.2.840.113549.1.9.16.1.4", "2.16.840.1.101.3.4.2.1", "1.3.6.1.5.5.7.3.8", "2.999.1"]) expect(readOid(parseDer(encodeOid(oid)))).toBe(oid);
    expect(encodeInteger(0).toString("hex")).toBe("020100");
    expect(encodeInteger(128).toString("hex")).toBe("02020080");
    expect(encodeInteger(Buffer.from("00ff", "hex")).toString("hex")).toBe("020200ff");
  });

  it("refuses BER, truncation, trailing bytes and oversized input", () => {
    expect(() => parseDer(Buffer.from("3080020100" + "0000", "hex"))).toThrow(DerError);
    expect(() => parseDer(Buffer.from("300502", "hex"))).toThrow(DerError);
    expect(() => parseDer(Buffer.from("020100ff", "hex"))).toThrow(DerError);
    expect(() => parseDer(Buffer.from("3081050201000201", "hex"))).toThrow(DerError);
    expect(() => parseDer(Buffer.alloc(300 * 1024))).toThrow(/larger than/);
    expect(() => children(parseDer(Buffer.from("0400", "hex")))).toThrow(/not a constructed/);
  });

  it("reads GeneralizedTime in its DER form only", () => {
    expect(readGeneralizedTime(parseDer(encode(0x18, Buffer.from("20261213101530.25Z"))))).toBe("2026-12-13T10:15:30.250Z");
    expect(() => readGeneralizedTime(parseDer(encode(0x18, Buffer.from("20261213101530+0100"))))).toThrow(DerError);
  });

  it("builds a time-stamp request carrying the imprint and the nonce", () => {
    const digest = sha("head");
    const nonce = Buffer.from("8000000000000001", "hex");
    const req = buildTimeStampRequest(digest, { nonce, policy: "1.2.3.4" });
    const parsed = readRequest(req);
    expect(parsed.digest.equals(digest)).toBe(true);
    // A set high bit is kept positive with a leading zero.
    expect(parsed.nonce?.toString("hex")).toBe("008000000000000001");
    expect(() => buildTimeStampRequest(Buffer.alloc(20), { nonce })).toThrow(/32 bytes/);
  });
});

describe.skipIf(!hasOpenssl)("time-stamp tokens", () => {
  let f: TsaFixtures;
  beforeAll(() => {
    f = makeTsaFixtures();
  });
  afterAll(() => f?.cleanup());

  it("verifies a hand-built token for the right value and CA", () => {
    const digest = sha("chain head");
    const result = verifyTimeStampToken(buildToken({ digest, certPem: f.tsaCertPem, keyPem: f.tsaKeyPem }), { digest, trusted: f.caPem });
    expect(result).toMatchObject({ ok: true, policy: "1.2.3.4.1", serial: "a1b2c" });
    if (result.ok) expect(result.signer).toContain("CN=tsa");
  });

  it("verifies a token made by openssl ts", () => {
    const digest = sha("openssl head");
    const response = parseTimeStampResponse(opensslToken(f, digest));
    expect(response.status).toBe(0);
    expect(verifyTimeStampToken(response.token!, { digest, trusted: f.caPem })).toMatchObject({ ok: true, policy: "1.2.3.4.1" });
    expect(verifyTimeStampToken(response.token!, { digest: sha("other"), trusted: f.caPem })).toMatchObject({ ok: false });
  });

  it.each([
    ["another value", { digest: sha("x") }, /different value/],
    ["an untrusted CA", { trusted: "other" }, /does not chain/],
    ["edited content", { tamperContent: true }, /message digest/],
    ["no signing-certificate attribute", { omitEss: true }, /signing-certificate/],
    ["the wrong content type", { wrongContentType: true }, /content type/],
    ["a bad signature", { badSignature: true }, /signature does not verify/],
    ["a signer without the time-stamping usage", { plain: true }, /time-stamping/],
  ])("refuses %s", (_name, change, reason) => {
    const digest = sha("head");
    const c = change as { digest?: Buffer; trusted?: string; plain?: boolean; tamperContent?: boolean; omitEss?: boolean; wrongContentType?: boolean; badSignature?: boolean };
    const token = buildToken({
      digest,
      certPem: c.plain ? f.plainCertPem : f.tsaCertPem,
      keyPem: c.plain ? f.plainKeyPem : f.tsaKeyPem,
      ...(c.tamperContent ? { tamperContent: true } : {}),
      ...(c.omitEss ? { omitEss: true } : {}),
      ...(c.wrongContentType ? { wrongContentType: true } : {}),
      ...(c.badSignature ? { badSignature: true } : {}),
    });
    const result = verifyTimeStampToken(token, { digest: c.digest ?? digest, trusted: c.trusted === "other" ? f.otherCaPem : f.caPem });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toMatch(reason);
  });

  it("refuses a token outside its signer's validity, and a missing nonce", () => {
    const digest = sha("head");
    const old = buildToken({ digest, certPem: f.tsaCertPem, keyPem: f.tsaKeyPem, genTime: new Date(Date.now() - 30 * 86_400_000) });
    expect(verifyTimeStampToken(old, { digest, trusted: f.caPem })).toMatchObject({ ok: false, reason: expect.stringMatching(/not valid at the token's time/) });
    const token = buildToken({ digest, certPem: f.tsaCertPem, keyPem: f.tsaKeyPem });
    expect(verifyTimeStampToken(token, { digest, trusted: f.caPem, nonce: randomBytes(8) })).toMatchObject({ ok: false, reason: expect.stringMatching(/nonce/) });
  });

  it("finds the signer in the trusted bundle when the token carries no certificate", () => {
    const digest = sha("head");
    const token = buildToken({ digest, certPem: f.tsaCertPem, keyPem: f.tsaKeyPem, omitCertificate: true });
    expect(verifyTimeStampToken(token, { digest, trusted: f.caPem }).ok).toBe(false);
    expect(verifyTimeStampToken(token, { digest, trusted: Buffer.concat([f.caPem, f.tsaCertPem]) }).ok).toBe(true);
  });

  it("never throws on garbage", () => {
    for (const junk of [Buffer.alloc(0), Buffer.from("3000", "hex"), randomBytes(200), encodeSequence(encodeOid("1.2.840.113549.1.7.2"))]) {
      expect(verifyTimeStampToken(junk, { digest: sha("x"), trusted: f.caPem }).ok).toBe(false);
    }
  });
});

describe.skipIf(!hasOpenssl)("anchoring the operator log", () => {
  let f: TsaFixtures;
  let dir: string;
  let server: http.Server;
  let url: string;
  /** What the test authority does with the next request. */
  let mode: "grant" | "refuse" | "wrong-nonce" | "garbage" = "grant";
  let requests = 0;
  beforeAll(async () => {
    f = makeTsaFixtures();
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        requests += 1;
        const { digest, nonce } = readRequest(Buffer.concat(chunks));
        res.setHeader("content-type", "application/timestamp-reply");
        if (mode === "garbage") return res.end(Buffer.from("not der"));
        if (mode === "refuse") return res.end(buildResponse(undefined, 2, "bad request"));
        const token = buildToken({ digest, certPem: f.tsaCertPem, keyPem: f.tsaKeyPem, ...(mode === "wrong-nonce" ? { nonce: randomBytes(8) } : nonce !== undefined ? { nonce } : {}) });
        res.end(buildResponse(token));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/tsa`;
  });
  afterAll(async () => {
    f?.cleanup();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  afterEach(() => {
    mode = "grant";
    resetFipsModeForTests();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  const freshLog = (): FileOperatorLog => {
    dir = mkdtempSync(join(tmpdir(), "hackerpot-anchor-"));
    return new FileOperatorLog({ path: join(dir, "oplog.jsonl") });
  };
  const chainOf = (path: string): { hashes: Map<number, string>; lastSeq: number | undefined } => {
    const hashes = new Map<number, string>();
    let lastSeq: number | undefined;
    verifyOperatorLog([path], {
      onEntry: (entry) => {
        hashes.set(entry.seq, entry.hash);
        lastSeq = entry.seq;
      },
    });
    return { hashes, lastSeq };
  };

  it("requests, verifies and stores an anchor, and skips an unchanged head", async () => {
    const log = freshLog();
    log.record({ actor: "ops", action: "config.reload" });
    log.record({ actor: "ops", action: "policy.replace" });
    const anchor = new OperatorLogAnchor({ log, tsaUrl: url, trusted: f.caPem, intervalSeconds: 0 });
    const record = await anchor.anchorNow();
    expect(record).toMatchObject({ seq: 2, head: log.chainHead, tsa: url });
    const before = requests;
    expect(await anchor.anchorNow()).toBeUndefined();
    expect(requests).toBe(before);
    expect(anchor.counters).toMatchObject({ ok: 1, failed: 0 });
    const result = verifyAnchors(anchorsPathFor(log.path), chainOf(log.path), f.caPem);
    expect(result).toMatchObject({ ok: true, verified: 1, latest: { seq: 2 } });
    // A restart does not anchor the same head again.
    const again = new OperatorLogAnchor({ log, tsaUrl: url, trusted: f.caPem, intervalSeconds: 0 });
    expect(await again.anchorNow()).toBeUndefined();
  });

  it("finds a rewritten chain and a cut-off tail", async () => {
    const log = freshLog();
    for (let i = 0; i < 3; i += 1) log.record({ actor: "ops", action: `step.${i}` });
    await new OperatorLogAnchor({ log, tsaUrl: url, trusted: f.caPem, intervalSeconds: 0 }).anchorNow();
    const lines = readFileSync(log.path, "utf8").trim().split("\n");

    // Cut the last entry off: still a valid chain, but shorter than what was anchored.
    writeFileSync(log.path, `${lines.slice(0, 2).join("\n")}\n`);
    expect(verifyOperatorLog([log.path]).ok).toBe(true);
    const cut = verifyAnchors(anchorsPathFor(log.path), chainOf(log.path), f.caPem);
    expect(cut.ok).toBe(false);
    expect(cut.problems[0]!.reason).toMatch(/cut off the end/);

    // Rewrite the whole chain with recomputed hashes: valid as a chain, not as anchored.
    const rewritten = new FileOperatorLog({ path: join(dir, "rewritten.jsonl") });
    for (let i = 0; i < 3; i += 1) rewritten.record({ actor: "someone-else", action: `step.${i}` });
    const forged = verifyAnchors(anchorsPathFor(log.path), chainOf(rewritten.path), f.caPem);
    expect(forged.ok).toBe(false);
    expect(forged.problems[0]!.reason).toMatch(/rewritten/);
  });

  it("reports an edited anchors file and anchors for rotated-away entries", () => {
    const log = freshLog();
    log.record({ actor: "ops", action: "a" });
    const path = anchorsPathFor(log.path);
    const token = buildToken({ digest: Buffer.from(log.chainHead, "hex"), certPem: f.tsaCertPem, keyPem: f.tsaKeyPem }).toString("base64");
    // An anchor for seq 1 whose entry is no longer in the files given (a different chain starting later).
    appendAnchor(path, { seq: 1, head: log.chainHead, genTime: "", tsa: url, token });
    writeFileSync(path, `${readFileSync(path, "utf8")}not json\n`);
    expect(readAnchors(path).problems).toEqual([{ line: 2, reason: "not JSON" }]);
    const result = verifyAnchors(path, { hashes: new Map([[5, "f".repeat(64)]]), lastSeq: 5 }, f.caPem);
    expect(result).toMatchObject({ ok: false, outside: 1, verified: 0 });
  });

  it("refuses what a misbehaving authority sends, and counts the failure", async () => {
    const log = freshLog();
    log.record({ actor: "ops", action: "a" });
    const errors: string[] = [];
    const anchor = new OperatorLogAnchor({ log, tsaUrl: url, trusted: f.caPem, intervalSeconds: 0, onError: (e) => errors.push(e.message) });
    for (const [which, reason] of [
      ["refuse", /refused the request \(status 2: bad request\)/],
      ["wrong-nonce", /nonce/],
      ["garbage", /does not parse/],
    ] as const) {
      mode = which;
      await expect(anchor.anchorNow()).rejects.toThrow(reason);
    }
    expect(anchor.counters.failed).toBe(3);
    expect(errors).toHaveLength(3);
    expect(readAnchors(anchorsPathFor(log.path)).anchors).toHaveLength(0);
    await expect(requestTimestamp(sha("x"), { url: "http://127.0.0.1:1/", trusted: f.caPem, timeoutMs: 500 })).rejects.toThrow(/could not reach/);
  });

  it("anchors from the command line, and verify checks the anchors beside the chain", async () => {
    const log = freshLog();
    for (let i = 0; i < 3; i += 1) log.record({ actor: "ops", action: `step.${i}` });
    const config = join(dir, "hackerpot.toml");
    writeFileSync(config, `[oplog]\npath = ${JSON.stringify(log.path)}\n[oplog.anchor]\ntsa_url = ${JSON.stringify(url)}\nca_file = ${JSON.stringify(f.caPath)}\n`);
    const run = async (argv: string[]): Promise<{ code: number; out: string }> => {
      let out = "";
      vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
        out += String(chunk);
        return true;
      });
      const code = await main(argv);
      vi.restoreAllMocks();
      return { code, out };
    };
    const anchored = await run(["oplog", "anchor", "-c", config]);
    expect(anchored).toMatchObject({ code: 0, out: expect.stringMatching(/^anchored seq 3/) });
    const verified = await run(["oplog", "verify", "-c", config]);
    expect(verified.code).toBe(0);
    expect(verified.out).toContain("anchors: 1 verified, latest at seq 3");
    // Named files without a CA: the anchors are noted, not silently passed.
    const unchecked = await run(["oplog", "verify", log.path]);
    expect(unchecked.out).toMatch(/were not checked/);
    const lines = readFileSync(log.path, "utf8").trim().split("\n");
    writeFileSync(log.path, `${lines.slice(0, 2).join("\n")}\n`);
    const cut = await run(["oplog", "verify", "-c", config, "--json"]);
    expect(cut.code).toBe(1);
    expect(JSON.parse(cut.out)).toMatchObject({ ok: false, anchors: { ok: false } });
    // A broken chain is never anchored.
    writeFileSync(log.path, `${lines[0]}\n${lines[2]}\n`);
    const refused = await run(["oplog", "anchor", "-c", config]);
    expect(refused).toMatchObject({ code: 1, out: expect.stringMatching(/not anchored/) });
  });

  it("refuses a bundle without certificates", () => {
    const log = freshLog();
    expect(() => new OperatorLogAnchor({ log, tsaUrl: url, trusted: "nothing here", intervalSeconds: 0 })).toThrow(/no certificate/);
  });
});
