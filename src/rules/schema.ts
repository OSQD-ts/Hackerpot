/**
 * The declarative detector rule: what a rule pack holds.
 *
 * A rule is data, not code: a few conditions on the request (its path, a query value, a header,
 * the body, the method), each a literal comparison or a restricted regular expression, joined
 * by "all" or "any", and a score. Nothing in a pack runs as JavaScript, so a pack from a vendor
 * or another team can be reviewed as a diff and loaded without handing it the process.
 *
 * Bounded everywhere, like every other detector: the values compared are cut to a fixed length
 * before anything looks at them, the number of rules, conditions and characters is capped, and
 * regular expressions are refused unless they are of the shape that cannot backtrack
 * catastrophically (see `regexProblem`).
 */

/** @experimental */
export type RuleField = "path" | "method" | "query" | "body" | `query:${string}` | `header:${string}`;

/** @experimental */
export type RuleOp = "equals" | "prefix" | "suffix" | "contains" | "regex";

/** @experimental */
export interface RuleCondition {
  field: RuleField;
  op: RuleOp;
  value: string;
  /** Compare case-sensitively. Default false. */
  caseSensitive: boolean;
}

/** @experimental */
export interface DetectorRule {
  /** Lower-case letters, digits and dashes; unique in its pack. The detector is `<pack>.<id>`. */
  id: string;
  description: string;
  /** Points a match adds. */
  score: number;
  /** A match is proof: only for a request no legitimate client can make. Default false. */
  certain: boolean;
  /** Shared root cause with other detections; see `Detection.family`. */
  family?: string | undefined;
  /** Response action id to ask the policy for. */
  respondWith?: string | undefined;
  /** Only these methods, upper case. Empty: any. */
  methods: string[];
  /** `all` conditions must hold (the default), or `any` one of them. */
  match: "all" | "any";
  conditions: RuleCondition[];
  /** ATT&CK technique ids, for the Sigma export's tags. */
  attack: string[];
}

/** @experimental */
export interface RuleTestRequest {
  method: string;
  /** Path with an optional query string. */
  path: string;
  headers: Record<string, string>;
  body?: string | undefined;
  ip: string;
}

/** @experimental */
export interface RuleTest {
  name: string;
  /** `fire`: the rule (or, without one, any rule in the pack) must match. `pass`: it must not. */
  expect: "fire" | "pass";
  rule?: string | undefined;
  request: RuleTestRequest;
}

/**
 * The caps a pack must stay within.
 * @experimental
 */
export const RULE_LIMITS = Object.freeze({
  packs: 32,
  rulesPerPack: 500,
  conditionsPerRule: 16,
  testsPerPack: 2000,
  valueChars: 1024,
  regexChars: 512,
  /** Wide quantifiers in one expression: unbounded (`*`, `+`, `{n,}`) or bounded above `narrowRepeat`. */
  unboundedQuantifiers: 2,
  /** The largest bound a quantifier may have and still count as narrow. */
  narrowRepeat: 16,
  /** The product of `(bound + 1)` over every narrow quantifier, `?` included (a factor of 2). */
  narrowProduct: 256,
  /** Milliseconds a pattern may take on one probe input of `regexScanChars` characters when the pack loads. */
  regexProbeMs: 25,
  /** Largest bound in `{n,m}`. */
  maxRepeat: 1000,
  /** Characters of a value a literal comparison reads: the convention every detector follows. */
  scanChars: 16_384,
  /** Characters of a value a regular expression reads: less, since a pattern costs more per character. */
  regexScanChars: 4096,
  score: 100,
});

/**
 * A rule or pack refused, with the place it is in.
 * @experimental
 */
export class RuleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RuleError";
  }
}

const ID = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HEADER = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const METHOD = /^[A-Z]{1,16}$/;
const ATTACK = /^T\d{4}(\.\d{3})?$/;

/**
 * Why a regular expression may not be used in a rule, or undefined when it may.
 *
 * Refused: backreferences and lookaround (neither is needed to recognise a probe, and both
 * defeat any reasoning about cost); a quantifier over a group that already contains a
 * quantifier (`(a+)+`, the classic catastrophic shape); `*`, `+` or `{n,}` over a group that
 * contains an alternation (`(a|ab)*`, the same thing spelled differently); more than
 * `RULE_LIMITS.unboundedQuantifiers` wide quantifiers (unbounded, or bounded above
 * `RULE_LIMITS.narrowRepeat`) in all; narrow quantifiers whose bounds multiply past
 * `RULE_LIMITS.narrowProduct`; a bound above `RULE_LIMITS.maxRepeat`; anything longer than
 * `RULE_LIMITS.regexChars`. What is left runs in time polynomial in the input, but polynomial is
 * not cheap at `RULE_LIMITS.regexScanChars` characters: `.*admin.*\.php` takes over a second on
 * a 4 KB path of repeated `admin`. So a pattern that passes the shape checks is also timed, once,
 * against inputs built from its own literals and classes (see `regexCostProblem`), and refused
 * when it is slow or grows faster than quadratically. Prefer a negated class with a bound,
 * `[^{}]{0,400}`, to `.*?`, anchored by a literal: it is what the built-in signatures do.
 * @experimental
 */
export function regexProblem(source: string, flags = ""): string | undefined {
  if (source.length > RULE_LIMITS.regexChars) return `is longer than ${RULE_LIMITS.regexChars} characters`;
  if (/[^ims]/.test(flags)) return `uses flags other than i, m and s ("${flags}")`;
  try {
    new RegExp(source, flags);
  } catch (err) {
    return `is not a valid regular expression: ${(err as Error).message}`;
  }
  interface Frame {
    quantified: boolean;
    alternation: boolean;
  }
  const stack: Frame[] = [{ quantified: false, alternation: false }];
  let unbounded = 0;
  let narrowProduct = 1;
  /** What the previous token was: a group just closed (with its frame), another atom, or a quantifier. */
  let previous: { kind: "group"; frame: Frame } | { kind: "atom" } | { kind: "quantifier" } | { kind: "none" } = { kind: "none" };
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i]!;
    if (c === "\\") {
      const next = source[i + 1] ?? "";
      if (/[1-9]/.test(next)) return "uses a backreference";
      if (next === "k" && source[i + 2] === "<") return "uses a named backreference";
      // Without the u flag every escape is two characters (`\u{41}` is `u` repeated, and the
      // brace is read as a quantifier on the next turn, as the engine reads it).
      i += 1;
      previous = { kind: "atom" };
      continue;
    }
    if (c === "[") {
      // Skip the class, minding escapes and a leading `]`.
      let j = i + 1;
      if (source[j] === "^") j += 1;
      if (source[j] === "]") j += 1;
      for (; j < source.length && source[j] !== "]"; j += 1) if (source[j] === "\\") j += 1;
      i = j;
      previous = { kind: "atom" };
      continue;
    }
    if (c === "(") {
      if (source.startsWith("(?=", i) || source.startsWith("(?!", i) || source.startsWith("(?<=", i) || source.startsWith("(?<!", i)) return "uses lookaround";
      stack.push({ quantified: false, alternation: false });
      previous = { kind: "none" };
      continue;
    }
    if (c === ")") {
      const frame = stack.pop()!;
      const parent = stack[stack.length - 1]!;
      // What is inside a group is inside its parent too, for the parent's own quantifier.
      parent.quantified ||= frame.quantified;
      parent.alternation ||= frame.alternation;
      previous = { kind: "group", frame };
      continue;
    }
    if (c === "|") {
      stack[stack.length - 1]!.alternation = true;
      previous = { kind: "none" };
      continue;
    }
    const brace = c === "{" ? /^\{(\d+)(,(\d*))?\}/.exec(source.slice(i)) : null;
    if (c === "*" || c === "+" || c === "?" || brace) {
      if (previous.kind === "quantifier" && c === "?") continue; // lazy modifier
      let isUnbounded = c === "*" || c === "+";
      let high = c === "?" ? 1 : Number.POSITIVE_INFINITY;
      if (brace) {
        const low = Number(brace[1]);
        high = brace[2] === undefined ? low : brace[3] === "" ? Number.POSITIVE_INFINITY : Number(brace[3]);
        if (low > RULE_LIMITS.maxRepeat || (Number.isFinite(high) && high > RULE_LIMITS.maxRepeat)) return `repeats more than ${RULE_LIMITS.maxRepeat} times`;
        isUnbounded = !Number.isFinite(high);
        i += brace[0].length - 1;
      }
      if (previous.kind === "group") {
        if (previous.frame.quantified) return "puts a quantifier on a group that already contains one (nested quantifiers can backtrack catastrophically)";
        if (isUnbounded && previous.frame.alternation) return "puts an unbounded quantifier on a group containing an alternation; use a character class";
      }
      if (isUnbounded || high > RULE_LIMITS.narrowRepeat) unbounded += 1;
      // `?` counts too: a chain of optional atoms (`z?z?z?…z`) is the textbook exponential case.
      else if (high >= 1) narrowProduct *= high + 1;
      if (unbounded > RULE_LIMITS.unboundedQuantifiers) return `has more than ${RULE_LIMITS.unboundedQuantifiers} unbounded quantifiers (or bounds above ${RULE_LIMITS.narrowRepeat}); anchor them with literals and keep the rest short`;
      if (narrowProduct > RULE_LIMITS.narrowProduct) return `has short repeats whose bounds multiply past ${RULE_LIMITS.narrowProduct}; each one multiplies how far a failed match backtracks`;
      stack[stack.length - 1]!.quantified = true;
      previous = { kind: "quantifier" };
      continue;
    }
    previous = { kind: "atom" };
  }
  return regexCostProblem(source, flags);
}

/** Lengths `regexCostProblem` probes at, smallest first, ending at the scan length. */
const PROBE_LENGTHS = [64, 256, 1024, RULE_LIMITS.regexScanChars];

/**
 * Times a pattern that passed the shape checks against inputs that make backtracking patterns
 * slow: its own skeleton (literals kept, each class, `.` and quantified atom replaced by a few
 * characters it accepts), the same with its last character dropped so a match fails late, and
 * each literal run and class representative alone, each repeated to 64, 256, 1024 and then
 * `RULE_LIMITS.regexScanChars` characters. Refused when one input takes longer than its share of
 * `RULE_LIMITS.regexProbeMs`, or when four times the input costs more than forty times the time
 * (cubic or worse) once it is measurable. The small sizes come first, so a pattern that would be
 * slow at full length is caught before it is run there.
 *
 * A heuristic, not a proof: the shape checks bound the exponent, and this catches the patterns
 * where it is high enough to matter. Runs once per pattern, when a pack loads.
 */
function regexCostProblem(source: string, flags = ""): string | undefined {
  const pattern = new RegExp(source, flags);
  for (const unit of probeUnits(source)) {
    let previous: number | undefined;
    for (const length of PROBE_LENGTHS) {
      const input = unit.repeat(Math.ceil(length / unit.length)).slice(0, length);
      const budget = Math.max(2, (RULE_LIMITS.regexProbeMs * length) / RULE_LIMITS.regexScanChars);
      const time = (): number => {
        const started = performance.now();
        pattern.test(input);
        return performance.now() - started;
      };
      let took = time();
      // A busy machine or a collection pause must not refuse a pack that is fine: a slow run is
      // measured again and the faster of the two counts.
      if (took > budget || (previous !== undefined && took > 2 && took > previous * 40)) took = Math.min(took, time());
      const shown = JSON.stringify(unit.slice(0, 24));
      if (took > budget) return `is too slow on ${length} characters of ${shown} repeated (${Math.round(took)} ms); anchor its repeats with literals, or bound them`;
      if (previous !== undefined && took > 2 && took > previous * 40) return `slows down far faster than its input grows (${previous.toFixed(1)} ms to ${took.toFixed(1)} ms for four times as much ${shown}); anchor its repeats with literals, or bound them`;
      previous = took;
    }
  }
  return undefined;
}

/** A character a class body accepts, for building probe inputs. */
function classMember(body: string): string {
  if (body.startsWith("^")) {
    for (const candidate of ["a", "0", "-", " ", ".", "/", "x", "é"]) if (!body.includes(candidate)) return candidate;
    return "é";
  }
  const first = body[0] === "\\" ? escapeMember(body[1] ?? "a") : body[0];
  return first ?? "a";
}

/** A character an escape matches: the class escapes' members, or the escaped character itself. */
function escapeMember(c: string): string {
  return ({ d: "1", w: "a", s: " ", D: "a", W: "-", S: "a", n: "\n", t: "\t", r: "\r" } as Record<string, string>)[c] ?? c;
}

/** The inputs `regexCostProblem` repeats: the pattern's skeleton, failing late, and its pieces. */
function probeUnits(source: string): string[] {
  const pieces = new Set<string>();
  let literal = "";
  let skeleton = "";
  let last = "";
  const endLiteral = (): void => {
    if (literal !== "") pieces.add(literal);
    literal = "";
  };
  for (let i = 0; i < source.length; i += 1) {
    const c = source[i]!;
    let atom: string;
    if (c === "\\") {
      const next = source[i + 1] ?? "";
      i += 1;
      atom = escapeMember(next);
      if (/[dwsDWS]/.test(next)) {
        endLiteral();
        pieces.add(atom);
      } else literal += atom;
    } else if (c === "[") {
      let j = i + 1;
      if (source[j] === "^") j += 1;
      if (source[j] === "]") j += 1;
      for (; j < source.length && source[j] !== "]"; j += 1) if (source[j] === "\\") j += 1;
      atom = classMember(source.slice(i + 1, j));
      i = j;
      endLiteral();
      pieces.add(atom);
    } else if (c === ".") {
      atom = "a";
      endLiteral();
    } else if (c === "*" || c === "+" || c === "?" || c === "{") {
      const brace = c === "{" ? /^\{\d+(,\d*)?\}/.exec(source.slice(i)) : null;
      if (c === "{" && !brace) {
        atom = c;
        literal += c;
      } else {
        if (brace) i += brace[0].length - 1;
        // The atom just added stands for a run of itself.
        skeleton += last.repeat(3);
        endLiteral();
        continue;
      }
    } else if ("()|^$".includes(c)) {
      if (c === "(" && source[i + 1] === "?") {
        const group = /^\(\?(?::|<[A-Za-z_][A-Za-z0-9_]*>)/.exec(source.slice(i));
        if (group) i += group[0].length - 1;
      }
      endLiteral();
      last = "";
      continue;
    } else {
      atom = c;
      literal += c;
    }
    skeleton += atom;
    last = atom;
  }
  endLiteral();
  const units = [skeleton.slice(0, -1), skeleton, ...pieces, "a"].filter((unit) => unit !== "");
  return [...new Set(units)].slice(0, 24);
}

type Raw = Record<string, unknown>;

function isTable(value: unknown): value is Raw {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Date);
}

/** A tiny strict reader over one table of a pack file, naming the place on every refusal. */
class Reader {
  private readonly seen = new Set<string>();
  constructor(
    private readonly where: string,
    private readonly raw: Raw,
  ) {}
  fail(key: string | undefined, message: string): never {
    throw new RuleError(`${this.where}${key !== undefined ? ` ${key}` : ""}: ${message}`);
  }
  take(key: string): unknown {
    this.seen.add(key);
    return this.raw[key];
  }
  string(key: string, fallback?: string, max: number = RULE_LIMITS.valueChars): string {
    const value = this.take(key);
    if (value === undefined) {
      if (fallback === undefined) this.fail(key, "is required");
      return fallback;
    }
    if (typeof value !== "string") this.fail(key, "must be a string");
    if (value.length > max) this.fail(key, `is longer than ${max} characters`);
    return value;
  }
  optionalString(key: string, max: number = RULE_LIMITS.valueChars): string | undefined {
    return this.raw[key] === undefined ? (this.take(key), undefined) : this.string(key, undefined, max);
  }
  integer(key: string, fallback: number): number {
    const raw = this.take(key);
    const value = typeof raw === "bigint" ? Number(raw) : raw;
    if (value === undefined) return fallback;
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0) this.fail(key, "must be a non-negative integer");
    return value;
  }
  boolean(key: string, fallback: boolean): boolean {
    const value = this.take(key);
    if (value === undefined) return fallback;
    if (typeof value !== "boolean") this.fail(key, "must be true or false");
    return value;
  }
  strings(key: string): string[] {
    const value = this.take(key);
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) this.fail(key, "must be an array of strings");
    return value as string[];
  }
  tables(key: string): Raw[] {
    const value = this.take(key);
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.some((entry) => !isTable(entry))) this.fail(key, "must be an array of tables");
    return value as Raw[];
  }
  table(key: string): Raw | undefined {
    const value = this.take(key);
    if (value === undefined) return undefined;
    if (!isTable(value)) this.fail(key, "must be a table");
    return value;
  }
  done(): void {
    const unknown = Object.keys(this.raw).filter((key) => !this.seen.has(key));
    if (unknown.length > 0) this.fail(undefined, `has unknown key${unknown.length > 1 ? "s" : ""}: ${unknown.join(", ")}`);
  }
}

function parseField(reader: Reader, text: string): RuleField {
  if (text === "path" || text === "method" || text === "query" || text === "body") return text;
  const colon = text.indexOf(":");
  const kind = colon === -1 ? "" : text.slice(0, colon);
  const name = text.slice(colon + 1).toLowerCase();
  if (kind === "header" && HEADER.test(name)) return `header:${name}`;
  if (kind === "query" && name.length > 0 && name.length <= 64) return `query:${text.slice(colon + 1)}`;
  return reader.fail("field", `must be path, method, query, query:<name>, body or header:<name>, got "${text}"`);
}

/**
 * Parses the `[[rules]]` of one pack file.
 * @experimental
 */
export function parseDetectorRules(raw: Raw, where: string): DetectorRule[] {
  const file = new Reader(where, raw);
  const tables = file.tables("rules");
  file.done();
  return tables.map((table, index) => {
    const r = new Reader(`${where} rules[${index}]`, table);
    const id = r.string("id");
    if (!ID.test(id)) r.fail("id", `must be lower-case letters, digits and dashes (at most 63), got "${id}"`);
    const score = r.integer("score", 5);
    if (score > RULE_LIMITS.score) r.fail("score", `must be from 0 to ${RULE_LIMITS.score}`);
    const methods = r.strings("methods").map((method) => method.toUpperCase());
    for (const method of methods) if (!METHOD.test(method)) r.fail("methods", `"${method}" is not an HTTP method`);
    const attack = r.strings("attack");
    for (const technique of attack) if (!ATTACK.test(technique)) r.fail("attack", `"${technique}" is not an ATT&CK technique id such as T1190 or T1595.003`);
    const match = r.string("match", "all");
    if (match !== "all" && match !== "any") r.fail("match", `must be "all" or "any", got "${match}"`);
    const whens = r.tables("when");
    if (whens.length === 0 && methods.length === 0) r.fail("when", "is required: a rule with no condition would match every request");
    if (whens.length > RULE_LIMITS.conditionsPerRule) r.fail("when", `has more than ${RULE_LIMITS.conditionsPerRule} conditions`);
    const conditions = whens.map((when, ci) => {
      const c = new Reader(`${where} rules[${index}] (${id}) when[${ci}]`, when);
      const field = parseField(c, c.string("field"));
      const op = c.string("op", "contains");
      if (!["equals", "prefix", "suffix", "contains", "regex"].includes(op)) c.fail("op", `must be equals, prefix, suffix, contains or regex, got "${op}"`);
      const value = c.string("value");
      if (value === "") c.fail("value", "is empty, which every value matches");
      const caseSensitive = c.boolean("case_sensitive", false);
      if (op === "regex") {
        const problem = regexProblem(value, caseSensitive ? "" : "i");
        if (problem !== undefined) c.fail("value", problem);
      }
      c.done();
      return { field, op: op as RuleOp, value, caseSensitive };
    });
    const rule: DetectorRule = {
      id,
      description: r.string("description", id),
      score,
      certain: r.boolean("certain", false),
      family: r.optionalString("family"),
      respondWith: r.optionalString("respond_with"),
      methods,
      match: match as "all" | "any",
      conditions,
      attack,
    };
    r.done();
    return rule;
  });
}

/**
 * Parses the `[[tests]]` of one pack file.
 * @experimental
 */
export function parseRuleTests(raw: Raw, where: string): RuleTest[] {
  const file = new Reader(where, raw);
  const tables = file.tables("tests");
  file.done();
  return tables.map((table, index) => {
    const t = new Reader(`${where} tests[${index}]`, table);
    const name = t.string("name", `test ${index + 1}`);
    const expect = t.string("expect");
    if (expect !== "fire" && expect !== "pass") t.fail("expect", `must be "fire" or "pass", got "${expect}"`);
    const rule = t.optionalString("rule");
    const requestTable = t.table("request") ?? t.fail("request", "is required");
    const q = new Reader(`${where} tests[${index}] (${name}) request`, requestTable);
    const headersRaw = q.table("headers") ?? {};
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(headersRaw)) {
      if (typeof value !== "string") q.fail(`headers.${key}`, "must be a string");
      headers[key.toLowerCase()] = value as string;
    }
    const path = q.string("path", "/", 8192);
    if (!path.startsWith("/")) q.fail("path", `must start with "/", got "${path}"`);
    const request: RuleTestRequest = { method: q.string("method", "GET").toUpperCase(), path, headers, body: q.optionalString("body", 65_536), ip: q.string("ip", "198.51.100.23") };
    q.done();
    t.done();
    return { name, expect: expect as "fire" | "pass", rule, request };
  });
}
