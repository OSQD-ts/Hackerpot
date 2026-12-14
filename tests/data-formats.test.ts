import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BACKUP_FORMAT } from "../src/backup.js";
import { FilePolicyHistory, POLICY_HISTORY_FORMAT } from "../src/policy/history.js";
import { DATA_KEY_FILE_FORMAT } from "../src/stores/data-keys.js";
import { ENCRYPTED_LINE_PREFIX } from "../src/stores/cipher.js";
import { CaseService } from "../src/triage/case-service.js";
import { FileTriageStore, TRIAGE_FILE_FORMAT } from "../src/triage/file.js";

// The version markers of the on-disk formats (docs/start/upgrading.md#on-disk-formats). A marker
// that changes is a format change: a reader of the old marker refuses or skips the new file, so
// changing one belongs in the changelog and in that table, not only here.

const dir = (): string => mkdtempSync(join(tmpdir(), "hp-formats-"));

describe("on-disk format markers", () => {
  it("keeps the markers the documentation lists", () => {
    expect(BACKUP_FORMAT).toBe("hackerpot-backup/1");
    expect(DATA_KEY_FILE_FORMAT).toBe("hackerpot-data-keys/1");
    expect(ENCRYPTED_LINE_PREFIX).toBe("hpe1:");
    expect(TRIAGE_FILE_FORMAT).toBe("hackerpot-triage/1");
    expect(POLICY_HISTORY_FORMAT).toBe("hackerpot-policy-history/1");
  });

  it("lists every marker in the upgrading guide", () => {
    const doc = readFileSync(join(import.meta.dirname, "..", "docs", "start", "upgrading.md"), "utf8");
    for (const marker of [BACKUP_FORMAT, DATA_KEY_FILE_FORMAT, ENCRYPTED_LINE_PREFIX, TRIAGE_FILE_FORMAT, POLICY_HISTORY_FORMAT]) expect(doc).toContain(marker);
  });

  it("triage: reads a format line as a no-op, and counts a later format as damaged", async () => {
    const path = join(dir(), "triage.jsonl");
    const store = new FileTriageStore({ path });
    const opened = await new CaseService({ store }).create({ title: "marked" }, "ana");
    await store.close();
    // A file a later version wrote, with its marker in front.
    writeFileSync(path, `${JSON.stringify({ op: "format", format: TRIAGE_FILE_FORMAT })}\n${readFileSync(path, "utf8")}`);
    const reopened = new FileTriageStore({ path });
    expect(reopened.damaged).toBe(0);
    expect((await new CaseService({ store: reopened }).get(opened.id)).title).toBe("marked");
    await reopened.close();
    writeFileSync(path, `${JSON.stringify({ op: "format", format: "hackerpot-triage/2" })}\n${readFileSync(path, "utf8")}`);
    const later = new FileTriageStore({ path });
    expect(later.damaged).toBe(1);
    expect((await new CaseService({ store: later }).get(opened.id)).title).toBe("marked");
    await later.close();
  });

  it("policy history: skips a format line without reporting damage", async () => {
    const path = join(dir(), "history.jsonl");
    const version = { type: "version", id: "v1", seq: 1, createdAt: "2026-12-14T00:00:00.000Z", expiresAt: "", author: "ana", source: "api", reason: "marked", hash: "h1", spec: { rules: [] } };
    writeFileSync(path, `${JSON.stringify({ type: "format", format: POLICY_HISTORY_FORMAT })}\n${JSON.stringify(version)}\n`);
    const errors: Error[] = [];
    const history = new FilePolicyHistory(path, 10, (error) => errors.push(error));
    expect((await history.versions()).map((v) => v.reason)).toEqual(["marked"]);
    expect(errors).toEqual([]);
    await history.close();
  });
});
