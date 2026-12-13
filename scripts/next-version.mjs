#!/usr/bin/env node
// The next version to publish, derived from the commits since the last release tag.
//
//   node scripts/next-version.mjs            → prints the version, or nothing
//   node scripts/next-version.mjs --explain  → also prints the reasoning to stderr
//
// Adapted from bothandlerjs. A push to main publishes only when a commit says what it
// changes:
//
//   feat: / fix: / perf:          → patch
//   `type!:` or BREAKING CHANGE:  → major, or minor while the major is 0
//   anything else                 → nothing (docs, tests, chores, unprefixed commits)
//
// A feature is a patch on purpose. This runs on every push, so if features bumped the
// minor, the minor would measure how often somebody pushed rather than anything about
// the package. A bigger release is said out loud with a footer on any commit in range:
//
//   Release-As: 1.0.0   → exactly that version
//   Release-As: minor   → that bump, whatever the commits imply
//
// The newest footer wins. An override that is not semver, or does not move forwards,
// stops the release with a non-zero exit rather than quietly publishing something else.
//
// A pushed `v*` tag is the other way to release (see .github/workflows/publish.yml): it
// publishes exactly the tagged version and does not commit that version back to
// package.json. So the base here is whichever is higher, package.json or the newest tag.
// Without that, the next automatic release after a tagged 1.2.0 would derive 0.1.1 from a
// stale package.json and publish a version below the one already out.
//
// Maintenance branches. A push to `release/<major>.x` releases that major line under long-term
// support (docs/start/stability.md): the base is the newest `v<major>.*` tag, every releasing
// commit is a patch, and anything that would leave the line (a breaking change, a minor bump,
// a Release-As naming another major) stops the release. Such a version is published under the
// dist-tag `v<major>-lts`, never `latest`, so a backport cannot move what a plain install gets.
//
//   node scripts/next-version.mjs --branch release/1.x            → the next 1.x patch
//   node scripts/next-version.mjs --dist-tag 1.4.3 --branch release/1.x --latest 2.0.1
//                                                                  → v1-lts

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** `type(scope)!: subject` → the parts that decide a version. */
const HEADER = /^(?<type>[a-z]+)(?:\((?<scope>[^)]*)\))?(?<breaking>!)?:\s/;

/** `Release-As:` at the start of a footer line, so describing the mechanism does not invoke it. */
const RELEASE_AS = /^Release[ -]As:\s*(?<value>.+?)\s*$/im;

/** A version this script is willing to publish: semver, with an optional prerelease. */
const SEMVER = /^(?<major>0|[1-9]\d*)\.(?<minor>0|[1-9]\d*)\.(?<patch>0|[1-9]\d*)(?<pre>-[0-9A-Za-z.-]+)?$/;

export const RANK = { none: 0, patch: 1, minor: 2, major: 3 };

/** What one commit does to the version: "none", "patch" or "major". */
export function classify(message) {
  const [header, ...rest] = message.split("\n");
  const body = rest.join("\n");
  if (/^BREAKING[ -]CHANGE:/m.test(body)) return "major";
  const match = HEADER.exec(header ?? "");
  if (match === null) return "none";
  if (match.groups.breaking === "!") return "major";
  if (match.groups.type === "feat" || match.groups.type === "fix" || match.groups.type === "perf") return "patch";
  return "none";
}

/**
 * What one commit declares outright: `{ kind: "version" | "bump" | "invalid", value }`,
 * or undefined. The subject line is ignored, because a subject is not a footer.
 */
export function declaredRelease(message) {
  const body = message.split("\n").slice(1).join("\n");
  const match = RELEASE_AS.exec(body);
  if (match === null) return undefined;
  const value = match.groups.value;
  const named = value.toLowerCase();
  if (named === "major" || named === "minor" || named === "patch") return { kind: "bump", value: named };
  if (SEMVER.test(value)) return { kind: "version", value };
  return { kind: "invalid", value };
}

/** True when `to` is a later version than `from`. A prerelease sorts below its own release. */
export function isForwards(from, to) {
  const parse = (version) => {
    const match = SEMVER.exec(version);
    if (match === null) return undefined;
    return [Number(match.groups.major), Number(match.groups.minor), Number(match.groups.patch), match.groups.pre === undefined ? 1 : 0];
  };
  const a = parse(from);
  const b = parse(to);
  if (a === undefined || b === undefined) return false;
  for (let i = 0; i < 4; i++) {
    if (b[i] > a[i]) return true;
    if (b[i] < a[i]) return false;
  }
  return false;
}

/** Applies a bump. While the major is 0 a breaking change lands on the minor, as SemVer intends for 0.x. */
export function bumpVersion(current, bump) {
  const [major, minor, patch] = current.split("-")[0].split(".").map(Number);
  const effective = bump === "major" && major === 0 ? "minor" : bump;
  if (effective === "major") return `${major + 1}.0.0`;
  if (effective === "minor") return `${major}.${minor + 1}.0`;
  if (effective === "patch") return `${major}.${minor}.${patch + 1}`;
  return current;
}

/** The version releases build on: the higher of package.json and the newest `v*` tag. */
export function baseVersion(packageVersion, tag) {
  const tagged = tag?.startsWith("v") ? tag.slice(1) : undefined;
  return tagged !== undefined && SEMVER.test(tagged) && isForwards(packageVersion, tagged) ? tagged : packageVersion;
}

/**
 * The next version for a list of commit messages (newest first) on top of `current`, or
 * undefined when nothing in them releases. Throws on an unusable `Release-As`.
 */
export function nextVersion(current, commits, say = () => undefined) {
  let bump = "none";
  let declared;
  for (const commit of commits) {
    const kind = classify(commit);
    if (RANK[kind] > RANK[bump]) bump = kind;
    const said = declaredRelease(commit);
    const mark = said === undefined ? "" : `  [Release-As: ${said.value}${declared === undefined ? "" : ", superseded"}]`;
    if (said !== undefined && declared === undefined) declared = said;
    say(`  ${kind.padEnd(5)}  ${commit.split("\n")[0].slice(0, 72)}${mark}`);
  }

  if (declared !== undefined) {
    if (declared.kind === "invalid") {
      throw new Error(`Release-As: ${declared.value} is neither a version nor a bump. Write a semver version like 1.0.0, or one of major, minor, patch.`);
    }
    const next = declared.kind === "version" ? declared.value : bumpVersion(current, declared.value);
    if (!isForwards(current, next)) {
      throw new Error(`Release-As: ${declared.value} asks for ${next}, which is not ahead of ${current}. A published version cannot be replaced.`);
    }
    say(`${current} → ${next}  (declared: Release-As: ${declared.value})`);
    return next;
  }

  if (bump === "none") {
    say(commits.length === 0 ? "nothing new since the last release" : "no commit here changes what the package does");
    return undefined;
  }
  const next = bumpVersion(current, bump);
  say(`${current} → ${next}  (${bump})`);
  return next;
}

/** `release/<major>.x` → the major, as a number; anything else → undefined. */
export function maintenanceMajor(branch) {
  const match = /^(?:refs\/heads\/)?release\/(0|[1-9]\d*)\.x$/.exec(branch ?? "");
  return match === null ? undefined : Number(match[1]);
}

/** The dist-tag a long-term-support line publishes under. */
export function ltsTag(major) {
  return `v${major}-lts`;
}

/**
 * The next version on a maintenance branch for `major`: patches only, and never out of the
 * line. Throws when a commit asks for more than a patch, naming why.
 */
export function maintenanceVersion(current, commits, major, say = () => undefined) {
  const currentMajor = Number(current.split(".")[0]);
  if (currentMajor !== major) throw new Error(`release/${major}.x is based on ${current}, which is not a ${major}.x version; tag the line's last release v${major}.y.z first`);
  for (const commit of commits) {
    if (classify(commit) === "major") {
      throw new Error(`release/${major}.x takes fixes only, but "${commit.split("\n")[0].slice(0, 72)}" is a breaking change; land it on main for the next major`);
    }
    const said = declaredRelease(commit);
    if (said?.kind === "bump" && said.value !== "patch") throw new Error(`release/${major}.x releases patches only; Release-As: ${said.value} belongs on main`);
    if (said?.kind === "version" && Number(said.value.split(".")[0]) !== major) throw new Error(`release/${major}.x cannot release ${said.value}: it is outside the ${major}.x line`);
    if (said?.kind === "version" && said.value.split(".")[1] !== current.split(".")[1]) throw new Error(`release/${major}.x releases patches only; Release-As: ${said.value} changes the minor`);
  }
  const next = nextVersion(current, commits, say);
  if (next !== undefined && next.includes("-")) throw new Error(`release/${major}.x publishes stable versions only, not ${next}`);
  return next;
}

/** Compares two release versions numerically, ignoring prerelease parts: -1, 0 or 1. */
function compareCore(a, b) {
  const pa = a.split("-")[0].split(".").map(Number);
  const pb = b.split("-")[0].split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

/**
 * The npm dist-tag a version is published under.
 *
 *   on release/<N>.x                → v<N>-lts (the version must be N.y.z)
 *   below the current `latest`      → v<major>-lts: an older line, never `latest`, because
 *                                     `npm publish --tag latest` of an older version moves
 *                                     every plain install backwards
 *   a prerelease                    → next
 *   otherwise                       → latest
 *
 * `latest` is the registry's current `latest` version, when known (the tag-push path reads it
 * with `npm view`); without it a stable version off a maintenance branch is `latest`.
 */
export function distTagFor(version, { branch, latest } = {}) {
  if (!SEMVER.test(version)) throw new Error(`"${version}" is not a semver version`);
  const major = Number(version.split(".")[0]);
  const line = maintenanceMajor(branch);
  if (line !== undefined) {
    if (line !== major) throw new Error(`release/${line}.x cannot publish ${version}: it is outside the ${line}.x line`);
    if (version.includes("-")) throw new Error(`release/${line}.x publishes stable versions only, not ${version}`);
    return ltsTag(line);
  }
  if (latest !== undefined && latest !== "" && SEMVER.test(latest) && !version.includes("-") && compareCore(version, latest) < 0) return ltsTag(major);
  if (version.includes("-")) return "next";
  return "latest";
}

/** `--name value` from argv, or undefined. */
function flag(name) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return undefined;
  const value = process.argv[index + 1];
  return value === undefined || value.startsWith("--") ? "" : value;
}

function main() {
  const explain = process.argv.includes("--explain");
  const say = (message) => {
    if (explain) process.stderr.write(`${message}\n`);
  };
  const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();

  const branch = flag("branch") || process.env.GITHUB_REF_NAME || undefined;
  const line = maintenanceMajor(branch);
  // A maintenance branch builds on its own line's newest tag, never on a newer major's.
  const pattern = line === undefined ? "v*" : `v${line}.*`;
  const tag = git("tag", "--list", pattern, "--sort=-v:refname").split("\n").filter(Boolean)[0];
  const packageVersion = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
  const current = baseVersion(packageVersion, tag);
  if (line !== undefined) say(`maintenance branch ${branch}: patches only, published under ${ltsTag(line)}`);
  say(tag === undefined ? "no v* tag yet, reading every commit" : `commits since ${tag}`);
  if (current !== packageVersion) say(`building on ${tag}, which is ahead of package.json (${packageVersion})`);

  // NUL between commits: a body may contain any text a person can type.
  const range = tag === undefined ? "HEAD" : `${tag}..HEAD`;
  const commits = git("log", range, "--format=%B%x00")
    .split("\0")
    .map((commit) => commit.trim())
    .filter(Boolean);
  return line === undefined ? nextVersion(current, commits, say) : maintenanceVersion(current, commits, line, say);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const tagged = flag("dist-tag");
    if (tagged !== undefined) {
      process.stdout.write(`${distTagFor(tagged, { branch: flag("branch") || undefined, latest: flag("latest") || undefined })}\n`);
      process.exit(0);
    }
    const next = main();
    if (next !== undefined) process.stdout.write(`${next}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
