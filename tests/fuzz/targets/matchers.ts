/**
 * The matchers on the hit path and the dashboard's search box: the honeytoken registry's
 * matcher, the triage suppression glob, and the filter-query parser. Each is checked against an
 * oracle where one is cheap to write (a plain `includes`, a dynamic-programming glob), so a
 * fuzzer finds wrong answers as well as crashes.
 */
import { parseQuery, queryMatcher, suggestFor } from "../../../src/dashboard/client/query.js";
import type { Incident } from "../../../src/dashboard/client/types.js";
import { HoneytokenMatcher, MAX_SCAN_CHARS, sha256Hex } from "../../../src/honeytokens/matcher.js";
import { globMatch } from "../../../src/triage/suppressions.js";
import { check, type FuzzTarget, hash32, int, mutate, pick } from "../harness.js";
import { FUZZ_TOKENS, fuzzTokenRecords, hasBearer } from "./http.js";

// ── Honeytoken matcher ──────────────────────────────────────────────────────

const SUBSTRING_MATERIAL = [FUZZ_TOKENS.aws, FUZZ_TOKENS.database];

const TOKEN_SEEDS = [
  `aws_access_key_id = ${FUZZ_TOKENS.aws}\naws_secret_access_key = x`,
  `postgres://app:${FUZZ_TOKENS.database}@db.example:5432/app`,
  `Authorization: Bearer ${FUZZ_TOKENS.bearer}`,
  `${FUZZ_TOKENS.aws}${FUZZ_TOKENS.aws}${FUZZ_TOKENS.database}`,
  `x${FUZZ_TOKENS.bearer}`,
  `${FUZZ_TOKENS.bearer}_tail ${FUZZ_TOKENS.bearer}.`,
  "AKIAFUZZFUZZFUZZ000 AKIAFUZZFUZZFUZZ00011 hp_FFFF",
  "",
];

/** True where the bearer token occurs at `at` with the boundaries its generated shape has. */
function bearerAt(text: string, at: number): boolean {
  const before = at === 0 ? "" : text[at - 1]!;
  const after = text[at + FUZZ_TOKENS.bearer.length] ?? "";
  return !/[A-Za-z0-9_]/.test(before) && !/[A-Za-z0-9]/.test(after);
}

function occurrences(text: string, needle: string): number[] {
  const out: number[] = [];
  for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + 1)) out.push(at);
  return out;
}

export const honeytokenTarget: FuzzTarget<HoneytokenMatcher> = {
  name: "honeytokens",
  description: "The honeytoken matcher: finds every planted token in its window, and scrub() leaves no material anywhere",
  budgetMs: 500,
  generate(rand) {
    const text = mutate(rand, TOKEN_SEEDS, { dictionary: [...SUBSTRING_MATERIAL, FUZZ_TOKENS.bearer, "_", " ", "\n", "AKIA"], maxLength: 70_000 });
    // Sometimes push a token past the scan window, where only scrub() must still find it.
    if (rand() < 0.15) return `${"y".repeat(MAX_SCAN_CHARS - 8 + int(rand, 64))}${pick(rand, [...SUBSTRING_MATERIAL, ` ${FUZZ_TOKENS.bearer}`])}${text}`;
    return text;
  },
  setup: () => new HoneytokenMatcher(fuzzTokenRecords(), "/t/"),
  run(input, matcher) {
    const found = matcher.scan(input);
    if (found !== undefined) {
      const slice = input.slice(found.start, found.end);
      const record = found.record;
      check(record.match === "sha256" ? sha256Hex(slice) === record.sha256 : slice === record.value, "scan() reported a match that is not the token");
    }
    // The oracle: a substring token wholly inside the window must be found.
    const window = input.slice(0, MAX_SCAN_CHARS);
    const expected = SUBSTRING_MATERIAL.some((m) => window.includes(m)) || occurrences(window, FUZZ_TOKENS.bearer).some((at) => bearerAt(window, at));
    check(!expected || found !== undefined, "scan() missed a token inside its window");

    const scrubbed = matcher.scrub(input);
    for (const material of SUBSTRING_MATERIAL) check(!scrubbed.includes(material), `scrub() left substring material at ${scrubbed.indexOf(material)} of ${scrubbed.length}`);
    check(!hasBearer(scrubbed), "scrub() left a bearer token");
    check(scrubbed.length <= input.length * 3 + 64, "scrub() output grew out of proportion");

    const path = `/t/${input.slice(0, 64)}`;
    const scrubbedPath = matcher.scrubPath(path);
    if (matcher.matchPath(path) !== undefined) check(!scrubbedPath.startsWith(`/t/${FUZZ_TOKENS.url}`), "scrubPath() left a URL token");
  },
};

// ── Triage suppression glob ─────────────────────────────────────────────────

/** The reference: `*` any run, everything else literal, by dynamic programming over a row. */
function globOracle(pattern: string, text: string): boolean {
  const s = text.slice(0, 8192);
  let prev = new Uint8Array(s.length + 1);
  prev[0] = 1;
  for (let p = 0; p < pattern.length; p++) {
    const next = new Uint8Array(s.length + 1);
    if (pattern[p] === "*") {
      let any = 0;
      for (let t = 0; t <= s.length; t++) {
        any |= prev[t]!;
        next[t] = any;
      }
    } else {
      for (let t = 1; t <= s.length; t++) next[t] = prev[t - 1]! && s[t - 1] === pattern[p] ? 1 : 0;
    }
    prev = next;
  }
  return prev[s.length] === 1;
}

const GLOB_SEEDS = [
  "/wp-*\u0000/wp-login.php",
  "*.php\u0000/index.php",
  "/api/*/users/*\u0000/api/v1/users/42",
  "*a*a*a*a*a*b\u0000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "**\u0000",
  "\u0000/",
  "/admin\u0000/admin/",
  "*\u0000anything",
];

export const globTarget: FuzzTarget = {
  name: "triage-glob",
  description: "The suppression glob: agrees with a reference matcher and stays fast for any pattern and path",
  budgetMs: 250,
  generate: (rand) => mutate(rand, GLOB_SEEDS, { dictionary: ["*", "**", "/", "a", "b", ".", "?", "[", "\\", "\u0000"], maxLength: 9_000 }),
  run(input) {
    const split = input.indexOf("\u0000");
    // Patterns are capped at 256 characters where a suppression is accepted (TRIAGE_LIMITS).
    const pattern = (split === -1 ? input : input.slice(0, split)).slice(0, 256);
    const text = split === -1 ? "" : input.slice(split + 1);
    const got = globMatch(pattern, text);
    check(got === globOracle(pattern, text), `globMatch(${JSON.stringify(pattern.slice(0, 40))}, …${text.length} chars) = ${got}, reference disagrees`);
  },
};

// ── Dashboard filter query ──────────────────────────────────────────────────

const INCIDENT = {
  id: "a",
  timestamp: "2026-09-16T12:00:00.000Z",
  ip: "203.0.113.40",
  method: "GET",
  path: "/wp-login.php",
  headers: { "user-agent": "curl/8.4.0" },
  detections: [{ detector: "decoy-path", summary: "probe for a bait path", score: 10 }],
  score: 10,
  totalScore: 25,
  respondedWith: "tarpit",
} as unknown as Incident;

const QUERY_SEEDS = [
  "path:wp-login", "detector:decoy $and score:>10", "$not (ip:203.0.113.0/24 $or method:POST)", 'reason:"bait path"', "ua:\u201ccurl\u201d",
  "score:10..30", "method:$in(GET,POST)", "has:actor", "-action:tarpit", "ip:$notin(1.2.3.4)", "((((", '"unclosed', "path:", "$or $and",
];

export const queryTarget: FuzzTarget = {
  name: "dashboard-query",
  description: "The dashboard's search-box parser, matcher and completion: never throws, whatever is half-typed",
  budgetMs: 250,
  generate: (rand) => mutate(rand, QUERY_SEEDS, { dictionary: ["$and", "$or", "$not", "(", ")", ":", '"', "'", "..", ">", "<", "=", ",", "$in(", "-", "!", "path:", "score:", "ip:", " "], maxLength: 2_048 }),
  run(input) {
    parseQuery(input);
    const result = queryMatcher(input)(INCIDENT);
    check(typeof result === "boolean", "the matcher answered something other than a boolean");
    const caret = hash32(input) % (input.length + 1);
    const suggestions = suggestFor(input, caret, { detector: ["decoy-path"], action: ["tarpit"] });
    check(Array.isArray(suggestions.options), "completion answered without options");
  },
};
