/**
 * Two parsers that take text from people with access rather than from attackers, and still sit
 * where a crash or a wrong answer costs: the policy draft reader and diff (the dashboard's editor
 * and the management API post JSON into it, and an approver reviews the diff it prints), and the
 * secret-reference parser (every secret-bearing config value goes through it, and its messages
 * reach logs).
 */
import { ConfigError } from "../../../src/config/reader.js";
import { DRAFT_DEFAULTS, diffPolicies, draftSpec, formatPolicyDiff, normalizeSpec, policyHash } from "../../../src/policy/spec.js";
import { isSecretReference, LITERAL_PREFIX, parseSecretReference, SECRET_SCHEMES, SecretReferenceError, schemeOf, unescapeLiteral } from "../../../src/secrets/refs.js";
import { check, type FuzzTarget, mutate } from "../harness.js";

const POLICY_SEEDS = [
  JSON.stringify({ rules: [{ id: "scanners", respondWith: "tarpit", match: { detector: ["scanner-signature"], minScore: 10 } }], blockThreshold: 40, tarpitThreshold: 15 }),
  JSON.stringify({ rules: [{ id: "a", respond_with: "block", match: { certain: true, pathPrefix: ["/admin"], method: ["POST"] }, reason: "proof" }, { id: "b", respondWith: "not-found", match: { pathPattern: ["^/\\.git/"], ip: ["10.0.0.0/8"] }, fallbackAction: "tarpit" }], preset: "strict" }),
  JSON.stringify({ rules: [{ id: "c", respondWith: "pass", match: { minConfidence: 0.2, maxConfidence: 0.9, minTotalScore: 0, maxTotalScore: 100, detectorResponds: false } }], blockThreshold: 0, tarpitThreshold: 0 }),
  JSON.stringify({ rules: [] }),
  JSON.stringify({ rules: [{ id: "x\ny", respondWith: "tarpit", match: { path: ["/a"], detector: "decoy-path" } }] }),
];

const POLICY_DICT = ['"', ",", ":", "{", "}", "[", "]", "null", "true", "1e309", "-1", "0.5", '"id"', '"match"', '"rules"', '"respondWith"', '"pathPattern"', '"(a+)+$"', '"__proto__"', '"preset"', "\\n", "\\u0000", '"detector"'];

/** What `draftSpec` may throw: its own messages (`Error`) and the rule reader's (`ConfigError`). */
function documented(error: unknown): boolean {
  return error instanceof ConfigError || (error instanceof Error && error.constructor === Error);
}

export const policyTarget: FuzzTarget = {
  name: "policy-spec",
  description: "Policy drafts, hashes and diffs: documented errors only, a version read back posts again unchanged, the diff is one line per change",
  budgetMs: 500,
  generate: (rand) => mutate(rand, POLICY_SEEDS, { dictionary: POLICY_DICT, maxLength: 8_192 }),
  run(input) {
    let payload: unknown;
    try {
      payload = JSON.parse(input);
    } catch {
      return; // Malformed JSON is refused by the HTTP layer before it reaches the reader.
    }
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return;
    let spec: ReturnType<typeof draftSpec>;
    try {
      spec = draftSpec(payload as Record<string, unknown>);
    } catch (error) {
      if (documented(error)) return;
      throw error;
    }
    check(policyHash(spec) === policyHash(normalizeSpec(spec)), "policyHash changes under normalizeSpec");
    check(diffPolicies(spec, spec).same, "a policy differs from itself");
    // What the API serves back must be accepted again and mean the same thing.
    const again = draftSpec(JSON.parse(JSON.stringify(spec)) as Record<string, unknown>);
    check(policyHash(again) === policyHash(spec), "a policy read back from the API does not post again unchanged");
    const baseline = draftSpec({ rules: [], blockThreshold: DRAFT_DEFAULTS.blockThreshold, tarpitThreshold: DRAFT_DEFAULTS.tarpitThreshold });
    for (const diff of [diffPolicies(baseline, spec), diffPolicies(spec, baseline)]) {
      for (const line of formatPolicyDiff(diff)) check(!/[\r\n\u2028\u2029]/.test(line), `a diff line spans lines: ${JSON.stringify(line.slice(0, 80))}`);
    }
  },
};

const SECRET_SEEDS = [
  "file:/run/secrets/api_key", "env:DASHBOARD_PASSWORD", "vault:secret/hackerpot#api_key", "aws-sm:prod/hackerpot#api_key",
  "aws-sm:arn:aws:secretsmanager:eu-west-1:000000000000:secret:hp-AbCdEf", "gcp-sm:projects/p/secrets/s", "gcp-sm:projects/p/secrets/s/versions/3#field",
  "azure-kv:my-vault/hackerpot-api-key", "azure-kv:my-vault/k/0123abcd", "literal:env:NOT_A_REF", "plain secret value", "vault:../../sys/raw#x",
];

export const secretRefsTarget: FuzzTarget = {
  name: "secret-refs",
  description: "Secret references: a literal, a parsed reference, or a SecretReferenceError whose message never repeats the value",
  budgetMs: 250,
  generate: (rand) => mutate(rand, SECRET_SEEDS, { dictionary: [...SECRET_SCHEMES.map((s) => `${s}:`), LITERAL_PREFIX, "/", "#", "..", ".", ":", "@", "%2f", "\u0000", " "], maxLength: 2_048 }),
  run(input) {
    let parsed: ReturnType<typeof parseSecretReference>;
    try {
      parsed = parseSecretReference(input);
    } catch (error) {
      if (!(error instanceof SecretReferenceError)) throw error;
      const scheme = schemeOf(input);
      check(scheme !== undefined, "a value with no scheme was refused instead of read as a literal");
      // The value may itself be a secret mistyped into the wrong place: it must not reach the log.
      const rest = input.slice(scheme.length + 1);
      // The messages' own examples ("such as vault:secret/hackerpot#api_key") are left out.
      const message = error.message.replace(/such as \S+/g, "").replace(/needs \S+/g, "");
      if (rest.length >= 12) check(!message.includes(rest), "a SecretReferenceError message repeats the value");
      return;
    }
    if (parsed === undefined) {
      check(schemeOf(input) === undefined, "a value with a scheme was taken as a literal");
      if (input.startsWith(LITERAL_PREFIX)) check(unescapeLiteral(input) === input.slice(LITERAL_PREFIX.length), "unescapeLiteral did not strip the prefix");
      return;
    }
    check(isSecretReference(input), "a parsed reference is not recognised as one");
    check(parsed.scheme === schemeOf(input), "parsed scheme disagrees with schemeOf");
    if (parsed.scheme === "file") check(parsed.path.startsWith("/") && !parsed.path.includes("\u0000"), "a file reference that is not an absolute path");
    if (parsed.scheme === "vault") check(![parsed.mount, ...parsed.path.split("/")].some((s) => s === ".." || s === "." || s === ""), "a vault path with a dot segment");
  },
};
