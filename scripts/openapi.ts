/**
 * The management API's OpenAPI document, checked in at `openapi/hackerpot.openapi.json`.
 *
 *   npm run openapi          rewrite it from src/management/openapi.ts
 *   npm run openapi:check    exit 1 when the checked-in copy is out of date
 *
 * `tests/openapi.test.ts` runs the same comparison in `npm test`, so a route or a schema
 * changed without the document fails the suite, the way `api/` does for the other surfaces.
 * The served copy (`GET /v1/openapi.json`) is built from the same function and never stale.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { buildOpenApiDocument } from "../src/management/openapi.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Where the document is checked in. */
export const OPENAPI_PATH = join(ROOT, "openapi", "hackerpot.openapi.json");

/** The document as the file holds it: two-space JSON with a final newline. */
export function openApiText(): string {
  return `${JSON.stringify(buildOpenApiDocument(), null, 2)}\n`;
}

/** True when the checked-in copy differs from what the source generates now. */
export function openApiStale(path = OPENAPI_PATH): boolean {
  try {
    return readFileSync(path, "utf8") !== openApiText();
  } catch {
    return true;
  }
}

function run(): number {
  if (process.argv.includes("--check")) {
    if (openApiStale()) {
      process.stderr.write("openapi/hackerpot.openapi.json is out of date: run `npm run openapi` and commit the result.\n");
      return 1;
    }
    process.stderr.write("openapi/hackerpot.openapi.json matches the source.\n");
    return 0;
  }
  mkdirSync(dirname(OPENAPI_PATH), { recursive: true });
  writeFileSync(OPENAPI_PATH, openApiText());
  process.stderr.write("wrote openapi/hackerpot.openapi.json\n");
  return 0;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) process.exit(run());
