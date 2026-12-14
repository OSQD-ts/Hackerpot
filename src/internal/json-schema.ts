/**
 * A JSON Schema validator for the subset `src/management/openapi.ts` writes, and nothing more.
 *
 * The management API's answer schemas are checked against real answers in the test suite, and
 * the honeypot takes no runtime dependency for a test-time job, so the keywords the schemas use
 * are implemented here: `type` (one or a list, `integer` included), `properties`, `required`,
 * `additionalProperties` (a boolean or a schema), `items`, `enum`, `const`, `anyOf`, `oneOf`,
 * `$ref` to `#/components/schemas/<name>`, `minimum`, `maximum`, `minLength`, `maxLength`,
 * `minItems`, `maxItems` and `pattern`. Annotations (`description`, `format`, `examples`,
 * `deprecated`) are ignored, as JSON Schema says they may be.
 *
 * A keyword outside the subset is reported as an error rather than skipped: a schema that
 * says more than the validator checks would pass answers it was written to refuse, which is
 * the one way a validator can be quietly wrong.
 *
 * Bounded: at most `MAX_ERRORS` errors are collected and nesting deeper than `MAX_DEPTH` (a
 * `$ref` cycle, or a pathological value) is an error, never a stack overflow.
 */

/** The subset of JSON Schema (2020-12, as OpenAPI 3.1 uses it) the management API's schemas use. */
export interface JsonSchema {
  type?: JsonType | JsonType[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  enum?: readonly (string | number | boolean | null)[];
  const?: string | number | boolean | null;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  $ref?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  pattern?: string;
  description?: string;
  format?: string;
  examples?: unknown[];
  deprecated?: boolean;
}

export type JsonType = "string" | "number" | "integer" | "boolean" | "object" | "array" | "null";

const KNOWN = new Set([
  "type",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "enum",
  "const",
  "anyOf",
  "oneOf",
  "$ref",
  "minimum",
  "maximum",
  "minLength",
  "maxLength",
  "minItems",
  "maxItems",
  "pattern",
  "description",
  "format",
  "examples",
  "deprecated",
]);

const MAX_ERRORS = 50;
const MAX_DEPTH = 64;
const REF_PREFIX = "#/components/schemas/";

function typeOf(value: unknown): JsonType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value as JsonType;
}

function typeMatches(actual: JsonType, wanted: JsonType): boolean {
  return actual === wanted || (wanted === "number" && actual === "integer");
}

/**
 * Every way `value` fails `schema`, as `<path>: <problem>` lines; empty when it conforms.
 * `components` resolves `$ref`s.
 */
export function validateJsonSchema(value: unknown, schema: JsonSchema, components: Readonly<Record<string, JsonSchema>> = {}): string[] {
  const errors: string[] = [];
  const add = (path: string, problem: string): void => {
    if (errors.length < MAX_ERRORS) errors.push(`$${path}: ${problem}`);
  };

  const check = (node: unknown, s: JsonSchema, path: string, depth: number): void => {
    if (errors.length >= MAX_ERRORS) return;
    if (depth > MAX_DEPTH) {
      add(path, "nested too deeply (a $ref cycle?)");
      return;
    }
    for (const key of Object.keys(s)) if (!KNOWN.has(key)) add(path, `the schema uses "${key}", which this validator does not check`);
    if (s.$ref !== undefined) {
      const target = s.$ref.startsWith(REF_PREFIX) ? components[s.$ref.slice(REF_PREFIX.length)] : undefined;
      if (target === undefined) add(path, `unresolved $ref ${s.$ref}`);
      else check(node, target, path, depth + 1);
    }
    const actual = typeOf(node);
    if (s.type !== undefined) {
      const wanted = Array.isArray(s.type) ? s.type : [s.type];
      if (!wanted.some((type) => typeMatches(actual, type))) {
        add(path, `expected ${wanted.join(" | ")}, got ${actual}`);
        return;
      }
    }
    if (s.const !== undefined && node !== s.const) add(path, `expected ${JSON.stringify(s.const)}`);
    if (s.enum !== undefined && !s.enum.includes(node as string | number | boolean | null)) add(path, `expected one of ${s.enum.map((v) => JSON.stringify(v)).join(", ")}, got ${JSON.stringify(node)?.slice(0, 60)}`);
    if (typeof node === "number") {
      if (s.minimum !== undefined && node < s.minimum) add(path, `below the minimum ${s.minimum}`);
      if (s.maximum !== undefined && node > s.maximum) add(path, `above the maximum ${s.maximum}`);
    }
    if (typeof node === "string") {
      if (s.minLength !== undefined && node.length < s.minLength) add(path, `shorter than ${s.minLength}`);
      if (s.maxLength !== undefined && node.length > s.maxLength) add(path, `longer than ${s.maxLength}`);
      if (s.pattern !== undefined && !new RegExp(s.pattern, "u").test(node)) add(path, `does not match ${s.pattern}`);
    }
    if (Array.isArray(node)) {
      if (s.minItems !== undefined && node.length < s.minItems) add(path, `fewer than ${s.minItems} items`);
      if (s.maxItems !== undefined && node.length > s.maxItems) add(path, `more than ${s.maxItems} items`);
      if (s.items !== undefined) node.forEach((item, i) => check(item, s.items!, `${path}[${i}]`, depth + 1));
    }
    if (actual === "object") {
      const object = node as Record<string, unknown>;
      for (const name of s.required ?? []) if (!Object.hasOwn(object, name)) add(path, `missing required "${name}"`);
      for (const [name, field] of Object.entries(object)) {
        const declared = s.properties?.[name];
        if (declared !== undefined) check(field, declared, `${path}.${name}`, depth + 1);
        else if (s.additionalProperties === false) add(path, `unexpected field "${name}"`);
        else if (typeof s.additionalProperties === "object") check(field, s.additionalProperties, `${path}.${name}`, depth + 1);
      }
    }
    if (s.anyOf !== undefined && !s.anyOf.some((option) => validateJsonSchema(node, option, components).length === 0)) add(path, "matches none of anyOf");
    if (s.oneOf !== undefined) {
      const matched = s.oneOf.filter((option) => validateJsonSchema(node, option, components).length === 0).length;
      if (matched !== 1) add(path, `matches ${matched} of oneOf, expected exactly 1`);
    }
  };

  check(value, schema, "", 0);
  return errors;
}
