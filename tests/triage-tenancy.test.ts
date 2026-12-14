import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { caseSubject, caseTenant, incidentSubject, TriageError, TriageService } from "../src/triage/service.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { FileTriageStore } from "../src/triage/file.js";
import { SuppressionSet } from "../src/triage/suppressions.js";
import { cleanRecord, cleanSuppression } from "../src/triage/clean.js";
import { MemoryHoneytokenRegistry, sanitizeHoneytoken } from "../src/honeytokens/registry.js";
import { createHoneytoken, HoneytokenScopeError, parseCreateRequest, retireHoneytoken } from "../src/honeytokens/admin.js";
import { HoneytokenGenerateError, generateHoneytoken } from "../src/honeytokens/generate.js";
import { honeytokenInScope } from "../src/honeytokens/types.js";
import type { Suppression } from "../src/triage/types.js";
import { hit } from "./helpers.js";

const acme = hit({ id: "a-1", sensor: { id: "s-acme", tenant: "acme" }, detections: [{ detector: "path-probe", summary: "p", score: 5 }] });
const globex = hit({ id: "g-1", sensor: { id: "s-globex", tenant: "globex" }, detections: [{ detector: "path-probe", summary: "p", score: 5 }] });
const unstamped = hit({ id: "u-1", detections: [{ detector: "path-probe", summary: "p", score: 5 }] });
const ACME = new Set(["acme"]);
const later = (): string => new Date(Date.now() + 3_600_000).toISOString();

function rule(extra: Partial<Suppression> = {}): Suppression {
  return { id: "r", detector: "path-probe", reason: "noise", author: "t", createdAt: new Date().toISOString(), expiresAt: later(), ...extra };
}

describe("suppressions scoped to a tenant", () => {
  it("cover only that tenant's incidents; an unscoped one covers everybody's", () => {
    const scoped = new SuppressionSet([rule({ tenant: "acme" })]);
    expect(scoped.match(acme, Date.now())?.id).toBe("r");
    expect(scoped.match(globex, Date.now())).toBeUndefined();
    expect(scoped.match(unstamped, Date.now())).toBeUndefined();
    const open = new SuppressionSet([rule()]);
    for (const entry of [acme, globex, unstamped]) expect(open.match(entry, Date.now())?.id).toBe("r");
  });

  it("are read back with their tenant, and a scope that does not read back drops the rule rather than widening it", () => {
    expect(cleanSuppression(rule({ tenant: "acme" }))?.tenant).toBe("acme");
    expect(cleanSuppression({ ...rule(), tenant: "-bad tenant" })).toBeUndefined();
    expect(cleanSuppression({ ...rule(), tenant: 7 })).toBeUndefined();
    expect(cleanSuppression(rule())?.tenant).toBeUndefined();
  });

  it("are created scoped for a bound caller, and refused outside the scope or unscoped with several tenants", async () => {
    const triage = new TriageService({ store: new MemoryTriageStore() });
    const input = triage.parseSuppression({ detector: "path-probe", reason: "noise", expiresAt: later() });
    expect((await triage.suppress(input, "k", ACME)).tenant).toBe("acme");
    await expect(triage.suppress({ ...input, tenant: "globex" }, "k", ACME)).rejects.toMatchObject({ status: 403 });
    await expect(triage.suppress(input, "k", new Set(["acme", "globex"]))).rejects.toBeInstanceOf(TriageError);
    expect((await triage.suppress(input, "admin")).tenant).toBeUndefined();
    expect(() => triage.parseSuppression({ detector: "x", reason: "r", expiresAt: later(), tenant: "bad tenant!" })).toThrow(TriageError);
    expect((await triage.suppressions(ACME)).every((entry) => entry.tenant === "acme")).toBe(true);
    expect(await triage.suppressions()).toHaveLength(2);
    // Only an unbound caller removes the unscoped one.
    const open = (await triage.suppressions()).find((entry) => entry.tenant === undefined)!;
    expect(await triage.unsuppress(open.id, "k", ACME)).toBe(false);
    expect(await triage.unsuppress(open.id, "admin")).toBe(true);
  });
});

describe("triage records with a tenant", () => {
  it("take the tenant from the incident, and key a tenant's case apart from the shared one", () => {
    expect(incidentSubject(acme).tenant).toBe("acme");
    expect(incidentSubject(unstamped).tenant).toBeUndefined();
    expect(caseSubject("ip:203.0.113.7")?.target).toBe("case:ip:203.0.113.7");
    expect(caseSubject("ip:203.0.113.7", "acme")).toMatchObject({ target: "case@acme:ip:203.0.113.7", tenant: "acme", ip: "203.0.113.7" });
    expect(caseSubject("actor:fp", "acme")?.target).toBe("case@acme:actor:fp");
    expect(caseSubject("ip:x", "bad tenant")).toBeUndefined();
    expect(caseTenant(undefined)).toBeUndefined();
    expect(caseTenant(ACME)).toBe("acme");
    expect(() => caseTenant(new Set(["acme", "globex"]))).toThrow(/name one/);
  });

  it("are listed, read and written only within the scope; an untenanted record is unbound readers' only", async () => {
    const triage = new TriageService({ store: new MemoryTriageStore() });
    await triage.update(incidentSubject(acme), { status: "acknowledged" }, "admin");
    await triage.update(incidentSubject(globex), { status: "acknowledged" }, "admin");
    await triage.comment(incidentSubject(unstamped), "old note", "admin");
    expect((await triage.list({}, ACME)).map((record) => record.target)).toEqual(["incident:a-1"]);
    expect(await triage.list()).toHaveLength(3);
    await expect(triage.get(incidentSubject(globex), ACME)).rejects.toMatchObject({ status: 404 });
    await expect(triage.update(incidentSubject(globex), { status: "resolved" }, "k", ACME)).rejects.toMatchObject({ status: 404 });
    await expect(triage.comment(incidentSubject(unstamped), "x", "k", ACME)).rejects.toMatchObject({ status: 404 });
    // A batch with one record outside the scope writes nothing at all.
    await expect(triage.bulk([incidentSubject(acme), incidentSubject(globex)], { status: "resolved" }, "k", ACME)).rejects.toMatchObject({ status: 404 });
    expect((await triage.store.get("incident:a-1"))?.status).toBe("acknowledged");
    expect((await triage.bulk([incidentSubject(acme)], { status: "resolved" }, "k", ACME)).updated).toBe(1);
  });

  it("stamps an old untenanted record with its incident's tenant when an unbound analyst edits it", async () => {
    const store = new MemoryTriageStore();
    const at = new Date().toISOString();
    await store.put({ target: "incident:a-1", kind: "incident", status: "new", createdAt: at, updatedAt: at, updatedBy: "old", comments: [] });
    const triage = new TriageService({ store });
    await expect(triage.get(incidentSubject(acme), ACME)).rejects.toMatchObject({ status: 404 });
    await triage.update(incidentSubject(acme), { owner: "sam" }, "admin");
    expect((await triage.get(incidentSubject(acme), ACME)).tenant).toBe("acme");
  });

  it("keep their tenant through a file store's restart", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "hp-triage-tenant-")), "triage.jsonl");
    const first = new TriageService({ store: new FileTriageStore({ path }) });
    await first.update(incidentSubject(acme), { status: "acknowledged" }, "admin");
    await first.suppress({ detector: "path-probe", reason: "noise", expiresAt: later(), tenant: "acme" }, "admin");
    await first.close();
    const reopened = new FileTriageStore({ path });
    expect((await reopened.get("incident:a-1"))?.tenant).toBe("acme");
    expect((await reopened.suppressions())[0]?.tenant).toBe("acme");
    expect(cleanRecord({ ...(await reopened.get("incident:a-1")), tenant: "bad tenant" })?.tenant).toBeUndefined();
  });
});

describe("honeytokens with a tenant", () => {
  it("keep a valid tenant when read back and drop an invalid one, which hides the token from every tenant", () => {
    const { record } = generateHoneytoken({ kind: "aws", location: "repo", tenant: "acme" });
    expect(record.tenant).toBe("acme");
    expect(sanitizeHoneytoken(record)?.tenant).toBe("acme");
    expect(sanitizeHoneytoken({ ...record, tenant: "bad tenant" })?.tenant).toBeUndefined();
    expect(() => generateHoneytoken({ kind: "aws", location: "repo", tenant: "bad tenant" })).toThrow(HoneytokenGenerateError);
    expect(honeytokenInScope({ tenant: "acme" }, ACME)).toBe(true);
    expect(honeytokenInScope({}, ACME)).toBe(false);
    expect(honeytokenInScope({}, undefined)).toBe(true);
    expect(parseCreateRequest({ kind: "aws", location: "x", tenant: "acme" }).tenant).toBe("acme");
  });

  it("are planted and retired within a bound caller's scope only", async () => {
    const admin = { registry: new MemoryHoneytokenRegistry() };
    expect((await createHoneytoken(admin, { kind: "aws", location: "a" }, "k", ACME)).honeytoken.tenant).toBe("acme");
    await expect(createHoneytoken(admin, { kind: "aws", location: "b", tenant: "globex" }, "k", ACME)).rejects.toBeInstanceOf(HoneytokenScopeError);
    await expect(createHoneytoken(admin, { kind: "aws", location: "b" }, "k", new Set(["acme", "globex"]))).rejects.toBeInstanceOf(HoneytokenGenerateError);
    const theirs = (await createHoneytoken(admin, { kind: "aws", location: "c", tenant: "globex" }, "admin")).honeytoken.id;
    const nobody = (await createHoneytoken(admin, { kind: "aws", location: "d" }, "admin")).honeytoken.id;
    expect(await retireHoneytoken(admin, theirs, "k", ACME)).toBeUndefined();
    expect(await retireHoneytoken(admin, nobody, "k", ACME)).toBeUndefined();
    expect(admin.registry.get(theirs)?.status).toBe("active");
    expect((await retireHoneytoken(admin, theirs, "admin"))?.status).toBe("retired");
  });
});
