/// <reference path="../scripts/release-scripts.d.mts" />
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { baseVersion, bumpVersion, classify, declaredRelease, distTagFor, maintenanceMajor, maintenanceVersion, nextVersion } from "../scripts/next-version.mjs";
import { setVersion } from "../scripts/set-version.mjs";
import { cutChangelog } from "../scripts/cut-changelog.mjs";

describe("next-version", () => {
  it.each([
    ["feat: add a detector", "patch"],
    ["fix(core): normalise the path", "patch"],
    ["perf: skip the body read", "patch"],
    ["feat!: rename the package", "major"],
    ["docs: explain Release-As: 1.0.0", "none"],
    ["Add protocol emulators and syslog output", "none"],
  ])("%s -> %s", (message, expected) => {
    expect(classify(message)).toBe(expected);
  });

  it("reads a BREAKING CHANGE footer as a major bump", () => {
    expect(classify("fix: drop the old option\n\nBREAKING CHANGE: `countOnly` is gone")).toBe("major");
  });

  it("keeps breaking changes on the minor while the major is 0", () => {
    expect(bumpVersion("0.4.2", "major")).toBe("0.5.0");
    expect(bumpVersion("1.4.2", "major")).toBe("2.0.0");
  });

  it("publishes nothing for commits that change nothing", () => {
    expect(nextVersion("0.1.0", ["docs: fix a typo", "Tidy the README"])).toBeUndefined();
  });

  it("honours Release-As, and refuses one that is invalid or goes backwards", () => {
    expect(declaredRelease("docs: note\n\nRelease-As: 1.0.0")).toEqual({ kind: "version", value: "1.0.0" });
    expect(nextVersion("0.1.0", ["chore: stable\n\nRelease-As: 1.0.0"])).toBe("1.0.0");
    expect(nextVersion("0.1.0", ["fix: x\n\nRelease-As: minor"])).toBe("0.2.0");
    expect(() => nextVersion("0.1.0", ["fix: x\n\nRelease-As: soon"])).toThrow(/neither a version nor a bump/);
    expect(() => nextVersion("1.2.0", ["fix: x\n\nRelease-As: 1.0.0"])).toThrow(/not ahead/);
  });

  // A tagged release is not committed back to package.json, so the automatic path must
  // build on the tag or it would publish a version below the one already out.
  it("builds on the newest tag when it is ahead of package.json", () => {
    expect(baseVersion("0.1.0", "v1.2.0")).toBe("1.2.0");
    expect(baseVersion("1.3.0", "v1.2.0")).toBe("1.3.0");
    expect(baseVersion("0.1.0", undefined)).toBe("0.1.0");
    expect(nextVersion(baseVersion("0.1.0", "v1.2.0"), ["fix: after the tagged release"])).toBe("1.2.1");
  });
});

describe("set-version", () => {
  const repo = (): string => {
    const root = mkdtempSync(join(tmpdir(), "hackerpot-version-"));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "package.json"), `${JSON.stringify({ name: "@osqd/hackerpot", version: "0.1.0" }, null, 2)}\n`);
    writeFileSync(join(root, "package-lock.json"), `${JSON.stringify({ name: "@osqd/hackerpot", version: "0.1.0", packages: { "": { name: "@osqd/hackerpot", version: "0.1.0" } } }, null, 2)}\n`);
    writeFileSync(join(root, "src", "version.ts"), '/** doc */\nexport const VERSION = "0.1.0";\n');
    return root;
  };

  it("writes the version into package.json, the lockfile and src/version.ts", () => {
    const root = repo();
    setVersion(root, "1.2.3-rc.1");
    expect(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version).toBe("1.2.3-rc.1");
    const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
    expect([lock.version, lock.packages[""].version]).toEqual(["1.2.3-rc.1", "1.2.3-rc.1"]);
    expect(readFileSync(join(root, "src", "version.ts"), "utf8")).toContain('export const VERSION = "1.2.3-rc.1";');
  });

  it("keeps the Helm chart and the plain manifests on the released image when they exist", () => {
    const root = repo();
    mkdirSync(join(root, "deploy", "helm", "hackerpot"), { recursive: true });
    mkdirSync(join(root, "deploy", "kubernetes"), { recursive: true });
    writeFileSync(join(root, "deploy", "helm", "hackerpot", "Chart.yaml"), 'apiVersion: v2\nname: hackerpot\nversion: 0.1.0\nappVersion: "0.1.0"\n');
    writeFileSync(join(root, "deploy", "kubernetes", "hackerpot.yaml"), '    app.kubernetes.io/version: "0.1.0"\n          image: ghcr.io/osqd-ts/hackerpot:0.1.0\n');
    setVersion(root, "1.2.3");
    expect(readFileSync(join(root, "deploy", "helm", "hackerpot", "Chart.yaml"), "utf8")).toBe('apiVersion: v2\nname: hackerpot\nversion: 1.2.3\nappVersion: "1.2.3"\n');
    expect(readFileSync(join(root, "deploy", "kubernetes", "hackerpot.yaml"), "utf8")).toBe('    app.kubernetes.io/version: "1.2.3"\n          image: ghcr.io/osqd-ts/hackerpot:1.2.3\n');
  });

  it("refuses a version that is not semver", () => {
    expect(() => setVersion(repo(), "v1.2")).toThrow(/not a semver version/);
  });
});

describe("cut-changelog", () => {
  const changelog = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n### Added\n\n- A thing.\n\n## [0.1.0] - 2026-01-01\n\n### Added\n\n- The first thing.\n";

  it("moves [Unreleased] into the release and leaves an empty heading for the next change", () => {
    const cut = cutChangelog(changelog, "0.2.0", "2026-11-25");
    expect(cut).toContain("## [Unreleased]\n\n## [0.2.0] - 2026-11-25\n\n### Added\n\n- A thing.\n\n## [0.1.0]");
    expect(cut.indexOf("The first thing")).toBeGreaterThan(cut.indexOf("A thing"));
  });

  it("says so when a release recorded nothing", () => {
    const empty = cutChangelog("# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n", "0.1.1", "2026-11-25");
    expect(empty).toContain("## [0.1.1] - 2026-11-25\n\nNo user-facing changes recorded.");
  });

  it("refuses a version it already has, a bad version or date, and a file with no [Unreleased]", () => {
    expect(() => cutChangelog(changelog, "0.1.0", "2026-11-25")).toThrow(/already/);
    expect(() => cutChangelog(changelog, "next", "2026-11-25")).toThrow(/semver/);
    expect(() => cutChangelog(changelog, "0.2.0", "25.11.2026")).toThrow(/date/);
    expect(() => cutChangelog("# Changelog\n", "0.2.0", "2026-11-25")).toThrow(/Unreleased/);
  });
});

describe("maintenance branches and dist-tags", () => {
  it("recognises release/<major>.x and nothing else", () => {
    expect(maintenanceMajor("release/1.x")).toBe(1);
    expect(maintenanceMajor("refs/heads/release/12.x")).toBe(12);
    expect(maintenanceMajor("main")).toBeUndefined();
    expect(maintenanceMajor("release/1.2")).toBeUndefined();
    expect(maintenanceMajor("release/01.x")).toBeUndefined();
    expect(maintenanceMajor(undefined)).toBeUndefined();
  });

  it("releases a patch on the line for a fix", () => {
    expect(maintenanceVersion("1.4.2", ["fix: backport the path fix"], 1)).toBe("1.4.3");
    expect(maintenanceVersion("1.4.2", ["docs: a note"], 1)).toBeUndefined();
    expect(maintenanceVersion("1.4.2", ["fix: x\n\nRelease-As: 1.4.5"], 1)).toBe("1.4.5");
  });

  it("refuses anything that would leave the line", () => {
    expect(() => maintenanceVersion("1.4.2", ["feat!: drop the old option"], 1)).toThrow(/breaking change/);
    expect(() => maintenanceVersion("1.4.2", ["fix: x\n\nBREAKING CHANGE: gone"], 1)).toThrow(/breaking change/);
    expect(() => maintenanceVersion("1.4.2", ["fix: x\n\nRelease-As: minor"], 1)).toThrow(/patches only/);
    expect(() => maintenanceVersion("1.4.2", ["fix: x\n\nRelease-As: 2.0.0"], 1)).toThrow(/outside the 1.x line/);
    expect(() => maintenanceVersion("1.4.2", ["fix: x\n\nRelease-As: 1.5.0"], 1)).toThrow(/changes the minor/);
    expect(() => maintenanceVersion("1.4.2", ["fix: x\n\nRelease-As: 1.4.3-rc.1"], 1)).toThrow(/stable versions only/);
    expect(() => maintenanceVersion("2.0.1", ["fix: x"], 1)).toThrow(/not a 1.x version/);
  });

  it("publishes a maintenance release under v<major>-lts, never latest", () => {
    expect(distTagFor("1.4.3", { branch: "release/1.x", latest: "2.0.1" })).toBe("v1-lts");
    // Even when 1.x is still the newest line: the branch alone decides.
    expect(distTagFor("1.4.3", { branch: "release/1.x", latest: "1.4.2" })).toBe("v1-lts");
    expect(() => distTagFor("2.0.0", { branch: "release/1.x" })).toThrow(/outside the 1.x line/);
    expect(() => distTagFor("1.5.0-rc.1", { branch: "release/1.x" })).toThrow(/stable versions only/);
  });

  it("never moves latest backwards for a tagged older version", () => {
    expect(distTagFor("1.4.4", { latest: "2.0.1" })).toBe("v1-lts");
    expect(distTagFor("2.0.0", { latest: "2.0.1" })).toBe("v2-lts");
    expect(distTagFor("2.0.2", { latest: "2.0.1" })).toBe("latest");
    expect(distTagFor("2.0.1", { latest: "2.0.1" })).toBe("latest");
  });

  it("sends prereleases to next and everything else from main to latest", () => {
    expect(distTagFor("2.1.0-rc.1", { branch: "main", latest: "2.0.1" })).toBe("next");
    expect(distTagFor("2.1.0", { branch: "main" })).toBe("latest");
    expect(distTagFor("2.1.0", { branch: "main", latest: "" })).toBe("latest");
    expect(() => distTagFor("two")).toThrow(/not a semver/);
  });
});
