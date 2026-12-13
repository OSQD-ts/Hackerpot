import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { configKeys, generateReports, staleReports } from "../scripts/api-report.js";
import { EXPERIMENTAL_COMMANDS, EXPERIMENTAL_CONFIG_KEYS, EXPERIMENTAL_ROUTE_PREFIXES, isExperimentalConfigKey, isExperimentalRoute } from "../src/internal/stability.js";

/**
 * The public surface, frozen in `api/` for 1.0.
 *
 * A change to the TypeScript API, the config keys, the command line or the management API
 * fails this suite until `npm run api:report` has rewritten the report, so the change reaches
 * review as a diff in `api/` rather than as a surprise in somebody's upgrade.
 */
describe("the public surface reports", () => {
  it("match what the source generates now", { timeout: 120_000 }, async () => {
    const reports = await generateReports();
    const stale = staleReports(reports);
    expect(stale, `run \`npm run api:report\` and commit api/: ${stale.join(", ")} changed`).toEqual([]);
  });

  it("finds every config key with its type and default", async () => {
    const keys = await configKeys();
    const byPath = new Map(keys.map((key) => [key.path, key]));
    expect(byPath.get("server.port")).toMatchObject({ type: "port", default: "`4004`" });
    expect(byPath.get("security.fips")).toMatchObject({ type: "boolean", default: "`false`" });
    expect(byPath.get("logging.format")).toMatchObject({ type: '"json" \\| "text" \\| "ecs"' });
    // Keys read only when another is set, and keys inside arrays of tables, are reached too.
    expect(byPath.has("server.trusted_proxies")).toBe(true);
    expect(byPath.has("management.keys[].scopes")).toBe(true);
  });

  it("names experimental config keys and routes by prefix", () => {
    expect(isExperimentalConfigKey("security.fips")).toBe(true);
    expect(isExperimentalConfigKey("otel.endpoint")).toBe(true);
    expect(isExperimentalConfigKey("dashboard.sources[].name".replace(/\[\]/g, ""))).toBe(true);
    expect(isExperimentalConfigKey("dashboard.port")).toBe(false);
    expect(isExperimentalConfigKey("otel_like")).toBe(false);
    expect(isExperimentalRoute("/taxii2/api/")).toBe(true);
    expect(isExperimentalRoute("^\\/taxii2(\\/.*)?$")).toBe(true);
    expect(isExperimentalRoute("/incidents")).toBe(false);
  });

  it("lists only experimental config keys the schema actually reads", async () => {
    const paths = (await configKeys()).map((key) => key.path.replace(/\[\]/g, ""));
    const unread = EXPERIMENTAL_CONFIG_KEYS.filter((entry) => !paths.some((path) => path === entry || path.startsWith(`${entry}.`)));
    expect(unread).toEqual([]);
  });

  it("names every experimental surface on the stability page", () => {
    const page = readFileSync("docs/start/stability.md", "utf8");
    const missing = [
      ...EXPERIMENTAL_CONFIG_KEYS.filter((key) => !page.includes(key.split(".").at(-1)!)),
      ...EXPERIMENTAL_ROUTE_PREFIXES.filter((prefix) => !page.includes(prefix)),
      ...EXPERIMENTAL_COMMANDS.filter((command) => !page.includes(`hackerpot ${command}`)),
    ];
    expect(missing).toEqual([]);
  });
});
