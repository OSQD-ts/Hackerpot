/**
 * `hackerpot tokens …`: plant, list, retire and report on honeytokens from a shell.
 *
 * Offline, like `hackerpot store`: these open the registry the configuration describes (the
 * file, or Redis) directly, so an operator can plant a token without a running service or a
 * management key. A running service re-reads the registry every `refresh_seconds` and starts
 * watching a new token then; the management API's `POST /honeytokens` takes effect at once.
 *
 * stdout is the artifact: the material to plant, or the list. stderr is the conversation. The
 * material is printed once, by `new`, and never again by anything: `list` and `report` show the
 * fingerprint.
 */
import { writeFile } from "node:fs/promises";
import { Redis } from "ioredis";
import { ConfigError } from "./config/reader.js";
import { createHoneytokenRegistry, honeytokenDefaults } from "./config/build.js";
import type { HackerpotConfig } from "./config/schema.js";
import { createHoneytoken, retireHoneytoken, type CreatedHoneytoken } from "./honeytokens/admin.js";
import { HoneytokenGenerateError, type GenerateHoneytokenOptions } from "./honeytokens/generate.js";
import { HoneytokenRegistryError, type HoneytokenRegistry } from "./honeytokens/registry.js";
import { HONEYTOKEN_KINDS, type HoneytokenKind, type HoneytokenView } from "./honeytokens/types.js";

export const TOKENS_USAGE = `tokens commands
  hackerpot tokens list [--json]          Every planted token: id, kind, where, state, uses
  hackerpot tokens new <kind> --location <text> [options]
                                          Generate a token, register it and print what to
                                          plant (shown once). Kinds: ${HONEYTOKEN_KINDS.join(", ")}
  hackerpot tokens retire <id>            Stop watching a token
  hackerpot tokens report [--json]        Tokens that have been used: where planted, first and
                                          last use, how often

tokens new options
  --owner <name>  --system <name>  --tag <tag> (repeatable)  --expires <date>
  --tenant <id>         the customer the token is planted for (only readers bound to it see it)
  --host <host>         database: the host the URL names (default [honeytokens] database_host)
  --engine postgres|mysql  --database <name>    database: engine and database name
  --prefix <prefix>     bearer: the part before "_" (default "api")
  --public-url <url>    url, document: this honeypot's public URL (default [honeytokens] public_url)
  --zone <zone>         hostname: a DNS zone you own (default [honeytokens] dns_zone)
  --format html|docx  --title <title>  --out <file>
                        document: the file to write (required for document tokens)
  --json                print the token, the material and the snippet as JSON`;

interface Io {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: Io = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

/** Flags that take a value, and whether they may repeat. */
const VALUE_FLAGS = new Set(["location", "owner", "system", "tenant", "tag", "expires", "host", "engine", "database", "prefix", "public-url", "zone", "format", "title", "out"]);

function parseFlags(argv: string[], command: string): { positional: string[]; values: Map<string, string[]>; json: boolean } {
  const positional: string[] = [];
  const values = new Map<string, string[]>();
  let json = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = arg.slice(2, eq === -1 ? undefined : eq);
      if (!VALUE_FLAGS.has(name)) throw new ConfigError(`${command}: unknown flag --${name}`);
      let value: string | undefined;
      if (eq !== -1) value = arg.slice(eq + 1);
      else {
        value = argv[i + 1];
        if (value === undefined || value.startsWith("--")) throw new ConfigError(`${command}: --${name} expects a value`);
        i++;
      }
      if (name !== "tag" && values.has(name)) throw new ConfigError(`${command}: --${name} given twice`);
      values.set(name, [...(values.get(name) ?? []), value]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, values, json };
}

/** Opens the registry the config describes, without timers, whether or not the service has it on. */
async function openRegistry(config: HackerpotConfig, io: Io): Promise<{ registry: HoneytokenRegistry; close: () => Promise<void> }> {
  if (!config.honeytokens.enabled) io.err("note: [honeytokens] enabled is false, so no running service watches these tokens until it is turned on\n");
  const settings = { ...config.honeytokens, enabled: true, refreshSeconds: 0 };
  let redis: Redis | undefined;
  if (settings.backend === "redis") {
    if (!config.store.redis.enabled) throw new ConfigError('[honeytokens] backend = "redis" needs a configured [store.redis]');
    redis = new Redis(config.store.redis.url, { maxRetriesPerRequest: 1, lazyConnect: false });
  }
  const onError = (error: Error): void => io.err(`hackerpot: honeytokens: ${error.message}\n`);
  const registry = createHoneytokenRegistry({ ...config, honeytokens: settings }, redis, onError)!;
  if (redis) await registry.refresh();
  return {
    registry,
    close: async () => {
      await registry.close();
      if (redis) await redis.quit();
    },
  };
}

function row(view: HoneytokenView): string {
  const used = view.uses > 0 ? `${view.uses} use(s), last ${view.lastUsedAt ?? "?"}` : "unused";
  return `${view.id.padEnd(16)} ${view.kind.padEnd(9)} ${view.status.padEnd(9)} ${view.fingerprint}  ${used}  ${view.location}${view.owner !== undefined ? ` (owner ${view.owner})` : ""}${view.tenant !== undefined ? ` [tenant ${view.tenant}]` : ""}\n`;
}

/** `hackerpot tokens <list|new|retire|report> …`. Resolves to the exit code. */
export async function tokensCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb !== "list" && verb !== "new" && verb !== "retire" && verb !== "report") {
    io.err(`${verb === undefined ? "tokens: expects a command" : `tokens: unknown command "${verb}"`}\n\n${TOKENS_USAGE}\n`);
    return 1;
  }
  const { positional, values, json } = parseFlags(rest, `tokens ${verb}`);
  const one = (name: string): string | undefined => values.get(name)?.[0];
  if (verb !== "new" && values.size > 0) throw new ConfigError(`tokens ${verb}: unexpected flag --${[...values.keys()][0]}`);

  if (verb === "new") {
    const [kind, ...extra] = positional;
    if (kind === undefined) throw new ConfigError(`tokens new: expects a kind (${HONEYTOKEN_KINDS.join(", ")})`);
    if (!(HONEYTOKEN_KINDS as readonly string[]).includes(kind)) throw new ConfigError(`tokens new: unknown kind "${kind}" (expected ${HONEYTOKEN_KINDS.join(", ")})`);
    if (extra.length > 0) throw new ConfigError(`tokens new: unexpected argument "${extra[0]}"`);
    if (kind === "document" && one("out") === undefined) throw new ConfigError("tokens new document: --out <file> is required: the document is written there, not to the terminal");
    const engine = one("engine");
    if (engine !== undefined && engine !== "postgres" && engine !== "mysql") throw new ConfigError(`tokens new: --engine must be postgres or mysql, got "${engine}"`);
    const format = one("format");
    if (format !== undefined && format !== "html" && format !== "docx") throw new ConfigError(`tokens new: --format must be html or docx, got "${format}"`);
    const options: Omit<GenerateHoneytokenOptions, "publicUrl" | "urlPrefix" | "dnsZone" | "databaseHost"> = { kind: kind as HoneytokenKind, location: one("location") ?? "" };
    const owner = one("owner");
    if (owner !== undefined) options.owner = owner;
    const system = one("system");
    if (system !== undefined) options.system = system;
    const tenant = one("tenant");
    if (tenant !== undefined) options.tenant = tenant;
    const tags = values.get("tag");
    if (tags) options.tags = tags;
    const expires = one("expires");
    if (expires !== undefined) options.expiresAt = expires;
    if (engine !== undefined) options.databaseEngine = engine as "postgres" | "mysql";
    const database = one("database");
    if (database !== undefined) options.databaseName = database;
    const prefix = one("prefix");
    if (prefix !== undefined) options.bearerPrefix = prefix;
    if (format !== undefined) options.documentFormat = format as "html" | "docx";
    const title = one("title");
    if (title !== undefined) options.documentTitle = title;
    // A shell user holds the files; the flags may aim a token where the config does not.
    const defaults = honeytokenDefaults(config);
    const publicUrl = one("public-url");
    if (publicUrl !== undefined) defaults.publicUrl = publicUrl;
    const zone = one("zone");
    if (zone !== undefined) defaults.dnsZone = zone;
    const host = one("host");
    if (host !== undefined) defaults.databaseHost = host;

    const opened = await openRegistry(config, io);
    let created: CreatedHoneytoken;
    try {
      created = await createHoneytoken({ registry: opened.registry, defaults }, options, process.env["USER"] ? `cli:${process.env["USER"]}` : "cli");
    } catch (err) {
      if (err instanceof HoneytokenGenerateError || err instanceof HoneytokenRegistryError) throw new ConfigError(`tokens new: ${err.message}`);
      throw err;
    } finally {
      await opened.close();
    }
    const out = one("out");
    if (created.file && out !== undefined) {
      await writeFile(out, Buffer.from(created.file.base64, "base64"), { mode: 0o600 });
      io.err(`wrote ${out} (${created.file.contentType})\n`);
    }
    if (json) {
      const { file, ...rest2 } = created;
      io.out(`${JSON.stringify({ ...rest2, ...(file ? { file: { name: file.name, contentType: file.contentType, ...(out === undefined ? { base64: file.base64 } : { path: out }) } } : {}) }, null, 2)}\n`);
    } else {
      io.out(created.snippet);
    }
    io.err(`planted ${created.honeytoken.id} (${created.honeytoken.kind}, fingerprint ${created.honeytoken.fingerprint}) at "${created.honeytoken.location}". The material above is not shown again.\n`);
    return 0;
  }

  if (verb === "retire") {
    const [id, ...extra] = positional;
    if (id === undefined) throw new ConfigError("tokens retire: expects a token id");
    if (extra.length > 0) throw new ConfigError(`tokens retire: unexpected argument "${extra[0]}"`);
    const opened = await openRegistry(config, io);
    try {
      const view = await retireHoneytoken({ registry: opened.registry }, id, process.env["USER"] ? `cli:${process.env["USER"]}` : "cli");
      if (!view) {
        io.err(`tokens retire: no token with id "${id}"\n`);
        return 1;
      }
      io.out(row(view));
      return 0;
    } finally {
      await opened.close();
    }
  }

  if (positional.length > 0) throw new ConfigError(`tokens ${verb}: unexpected argument "${positional[0]}"`);
  const opened = await openRegistry(config, io);
  let views: HoneytokenView[];
  try {
    views = opened.registry.list();
  } finally {
    await opened.close();
  }
  if (verb === "report") views = views.filter((view) => view.uses > 0).sort((a, b) => (b.lastUsedAt ?? "").localeCompare(a.lastUsedAt ?? ""));
  if (json) io.out(`${JSON.stringify({ honeytokens: views }, null, 2)}\n`);
  else {
    for (const view of views) {
      if (verb === "report") io.out(`token planted in ${view.location}${view.owner !== undefined ? ` (owner ${view.owner})` : ""} was used ${view.uses} time(s), first ${view.firstUsedAt ?? "?"}, last ${view.lastUsedAt ?? "?"} [${view.id} ${view.kind} ${view.fingerprint}${view.status === "retired" ? ", retired" : ""}]\n`);
      else io.out(row(view));
    }
  }
  io.err(verb === "report" ? `${views.length} token(s) used\n` : `${views.length} token(s) planted\n`);
  return 0;
}
