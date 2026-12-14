/**
 * `hackerpot kits …`: deception kits, authored, signed, installed and rolled out by version.
 *
 * `init` writes a scaffold; `validate` and `sign` work on a kit's directory, like `rules verify`
 * and `rules sign`. `install`, `activate`, `rollback` and `deactivate` change the store `[kits]
 * dir` names, on this host; the running service picks a change up on its next SIGHUP, and writes
 * it to the operator log then. `list` and `diff` only read.
 *
 * None of them binds a port. stdout is the report; stderr is the conversation.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { fipsMode } from "./internal/fips.js";
import { diffKits, type KitDiff } from "./kits/layer.js";
import { kitMeta, parseKit, type DeceptionKit } from "./kits/schema.js";
import { KitStore, loadKit, parseKitRef, readKitSource, type KitVerifyOptions } from "./kits/store.js";
import { loadSigners, signBundle } from "./rules/pack.js";
import { RuleError } from "./rules/schema.js";

export const KITS_USAGE = `kits commands
  hackerpot kits init <dir> [--name <name>]          Write a kit scaffold to start from
  hackerpot kits validate <kit> [--signer <pem>…]    Check a kit: signature, schema, limits, paths
  hackerpot kits sign <kit-dir> --key <pem>          Write manifest.json and manifest.sig
  hackerpot kits list [--json]                       Installed kits, their versions, the active one
  hackerpot kits install <kit> [--activate]          Verify a kit and add it to the store
  hackerpot kits activate <name>@<version>           Serve that version (from the next SIGHUP)
  hackerpot kits rollback <name>                     Go back to the version active before
  hackerpot kits deactivate <name>                   Stop serving a kit; its versions stay
  hackerpot kits diff <a> <b> [--json]               What changed: each a name@version or a path
  <kit> is a directory or a .tar/.tar.gz. --signer: a trusted PEM public key (repeat; default
  [kits] signers). After install, activate, rollback or deactivate, send the service SIGHUP.`;

export interface KitsCliIo {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: KitsCliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

function flag(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === `--${name}`) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith("--")) throw new ConfigError(`--${name}: expects a value`);
      args.splice(i, 2);
      return value;
    }
    if (arg.startsWith(`--${name}=`)) {
      args.splice(i, 1);
      return arg.slice(name.length + 3);
    }
  }
  return undefined;
}

function flags(args: string[], name: string): string[] {
  const out: string[] = [];
  for (let value = flag(args, name); value !== undefined; value = flag(args, name)) out.push(value);
  return out;
}

function boolFlag(args: string[], name: string): boolean {
  const index = args.indexOf(`--${name}`);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

function positional(args: string[], what: string, count: number): string[] {
  const values = args.splice(0, count);
  if (values.length < count || values.some((value) => value.startsWith("-"))) throw new ConfigError(`kits ${what}: ${count === 1 ? "one argument" : `${count} arguments`} expected; see hackerpot kits help`);
  if (args.length > 0) throw new ConfigError(`kits ${what}: unexpected ${args.join(" ")}`);
  return values;
}

/** The `[kits]` checks, or `--signer` keys in their place. */
function verifyOptions(config: () => HackerpotConfig, signerArgs: string[]): KitVerifyOptions {
  if (signerArgs.length > 0) return { signers: loadSigners(signerArgs.map((entry) => (existsSync(entry) ? readFileSync(entry, "utf8") : entry))), fips: fipsMode() };
  const loaded = config();
  if (loaded.kits.signers.length === 0 && !loaded.kits.allowUnsigned) throw new ConfigError("no signers; pass --signer <pem> or set [kits] signers");
  return { signers: loadSigners(loaded.kits.signers), allowUnsigned: loaded.kits.allowUnsigned, fips: fipsMode() || loaded.security.fips };
}

function storeOf(config: () => HackerpotConfig): KitStore {
  return new KitStore(config().kits.dir);
}

function summary(kit: DeceptionKit): string {
  const parts = [`${kit.routes.length} route(s)`, `${kit.honeytokens.length} honeytoken(s)`, `${kit.shell.files.length} shell file(s)`];
  const banners = Object.keys(kit.banners);
  if (banners.length > 0) parts.push(`banners: ${banners.join(", ")}`);
  return parts.join(", ");
}

function formatDiff(diff: KitDiff): string {
  const lines = [`${diff.from} → ${diff.to}`];
  const section = (title: string, change: { added: string[]; removed: string[]; changed: string[] }): void => {
    for (const name of change.added) lines.push(`  + ${title} ${name}`);
    for (const name of change.removed) lines.push(`  - ${title} ${name}`);
    for (const name of change.changed) lines.push(`  ~ ${title} ${name}`);
  };
  section("route", diff.routes);
  section("honeytoken", diff.honeytokens);
  section("shell file", diff.shellFiles);
  for (const banner of diff.banners) lines.push(`  ~ ${banner}`);
  for (const setting of diff.settings) lines.push(`  ~ ${setting}`);
  section("file", diff.files);
  if (lines.length === 1) lines.push("  no changes");
  return `${lines.join("\n")}\n`;
}

const SCAFFOLD_TOML = (name: string): string => `# A deception kit: decoy pages, banners, fake shell files and honeytokens, rolled out by version.
# See docs/detection/deception-kits.md. Sign it with \`hackerpot kits sign\` before installing.
name = "${name}"
version = "0.1.0"
description = "What this kit pretends to be"
# Higher wins where two active kits set the same thing.
priority = 100
labels = ["deception:${name}"]

[[routes]]
id = "home"
path = "/${name}"
match = "prefix"                 # exact (default), prefix or anywhere
score = 8
status = 200
content_type = "text/html; charset=utf-8"
body_file = "content/index.html"
[routes.headers]
X-Powered-By = "Example/{{version}}"

[[honeytokens]]
id = "service-password"
value = "replace-me-with-a-long-random-value"
kind = "database"                # aws, database, bearer or hostname
location = "kit ${name}: /${name} page"

# [ssh]
# ident = "OpenSSH_8.9p1"        # applied from the next start
# hostname = "jump01"
# motd = "Authorised use only."
# [ftp]
# banner = "(vsFTPd 3.0.5)"
# [smtp]
# banner = "Postfix"
# [telnet]
# banner = "Ubuntu 22.04 LTS"

[shell]
# hostname = "jump01"
[[shell.files]]
path = "/etc/${name}.conf"
content = "password={{token:service-password}}\\n"

[robots]
disallow = []
advertise_routes = true
`;

const SCAFFOLD_HTML = `<!doctype html>
<html>
<head><title>{{hostname}}</title></head>
<body>
<h1>Internal</h1>
<p>Service account password: <code>{{token:service-password}}</code></p>
<footer>&copy; {{year}}</footer>
</body>
</html>
`;

/**
 * Runs `hackerpot kits …` and resolves to the exit code. `loadConfig` is called by the commands
 * that need `[kits]`: the store, or the trusted signers when no `--signer` is given.
 */
export async function kitsCommand(argv: string[], loadConfig: () => HackerpotConfig, io: KitsCliIo = defaultIo): Promise<number> {
  const args = [...argv];
  const command = args.shift();
  let cached: HackerpotConfig | undefined;
  const config = (): HackerpotConfig => (cached ??= loadConfig());
  try {
    if (command === "init") {
      const name = flag(args, "name");
      const [dir] = positional(args, "init", 1) as [string];
      if (existsSync(dir) && (!statSync(dir).isDirectory() || readdirSync(dir).length > 0)) throw new ConfigError(`kits init: ${dir} exists and is not an empty directory`);
      const kitName = name ?? (dir.split(/[\\/]/).filter((part) => part !== "").pop() ?? "my-kit").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+/, "").slice(0, 63);
      if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(kitName)) throw new ConfigError(`kits init: "${kitName}" is not a kit name; pass --name with lower-case letters, digits and dashes`);
      mkdirSync(join(dir, "content"), { recursive: true });
      writeFileSync(join(dir, "kit.toml"), SCAFFOLD_TOML(kitName));
      writeFileSync(join(dir, "content", "index.html"), SCAFFOLD_HTML);
      writeFileSync(join(dir, "README.md"), `# ${kitName}\n\nA HackerPot deception kit. Edit kit.toml and content/, then:\n\n    hackerpot kits validate . --signer signer.pub.pem\n    hackerpot kits sign . --key signer.pem\n    hackerpot kits install .\n`);
      parseKit(readKitSource(dir));
      io.err(`wrote a kit scaffold to ${dir}; replace the honeytoken value with a long random one, then sign it\n`);
      return 0;
    }
    if (command === "validate") {
      const signerArgs = flags(args, "signer");
      const [path] = positional(args, "validate", 1) as [string];
      const kit = loadKit(path, verifyOptions(config, signerArgs));
      io.out(kit.signer !== undefined ? `${kit.name} ${kit.version}: signature ok (${kit.signer.algorithm}, key ${kit.signer.keyId}), ${summary(kit)}\n` : `${kit.name} ${kit.version}: UNSIGNED, accepted only because allow_unsigned is on, ${summary(kit)}\n`);
      return 0;
    }
    if (command === "sign") {
      const keyPath = flag(args, "key");
      if (keyPath === undefined) throw new ConfigError("kits sign: --key <private key PEM> is required");
      const [path] = positional(args, "sign", 1) as [string];
      if (!existsSync(path) || !statSync(path).isDirectory()) throw new ConfigError(`kits sign: ${path} must be the kit's directory; sign first, then tar it`);
      const source = readKitSource(path);
      // Parsed first: signing a kit that does not load would sign a mistake.
      parseKit(source);
      const signed = signBundle(source, kitMeta(source), readFileSync(keyPath));
      writeFileSync(join(path, "manifest.json"), signed.manifest);
      writeFileSync(join(path, "manifest.sig"), signed.signature);
      io.err(`signed ${path} (${signed.algorithm}, key ${signed.keyId}); trust it with [kits] signers = ["<the public key PEM>"]\n`);
      return 0;
    }
    if (command === "list") {
      const json = boolFlag(args, "json");
      positional(args, "list", 0);
      const state = storeOf(config).state();
      if (json) {
        io.out(`${JSON.stringify(state.kits, null, 2)}\n`);
        return 0;
      }
      const names = Object.keys(state.kits).sort();
      if (names.length === 0) io.out("no kits installed\n");
      for (const name of names) {
        const record = state.kits[name]!;
        io.out(`${name}${record.active !== undefined ? ` (active ${record.active})` : " (inactive)"}\n`);
        for (const [version, info] of Object.entries(record.versions).sort(([, a], [, b]) => a.installedAt.localeCompare(b.installedAt))) {
          io.out(`  ${version === record.active ? "*" : " "} ${version}  installed ${info.installedAt} by ${info.installedBy}${info.keyId !== undefined ? `, key ${info.keyId}` : ", unsigned"}\n`);
        }
      }
      return 0;
    }
    if (command === "install") {
      const activate = boolFlag(args, "activate");
      const [path] = positional(args, "install", 1) as [string];
      const options = verifyOptions(config, []);
      const store = storeOf(config);
      const by = `cli:${process.env["USER"] ?? "unknown"}`;
      const { kit, already } = store.install(path, options, by);
      io.out(`${already ? "already installed" : "installed"} ${kit.name}@${kit.version}: ${summary(kit)}\n`);
      if (activate) {
        const { previous } = store.activate(kit.name, kit.version, options);
        io.out(`activated ${kit.name}@${kit.version}${previous !== undefined ? ` (was ${previous})` : ""}\n`);
      }
      io.err("send the running service SIGHUP to pick this up\n");
      return 0;
    }
    if (command === "activate") {
      const [ref] = positional(args, "activate", 1) as [string];
      const { name, version } = parseKitRef(ref);
      if (version === undefined || version === "") throw new ConfigError("kits activate: name a version, as <name>@<version>");
      const { previous } = storeOf(config).activate(name, version, verifyOptions(config, []));
      io.out(`activated ${name}@${version}${previous !== undefined ? ` (was ${previous})` : ""}\n`);
      io.err("send the running service SIGHUP to serve it\n");
      return 0;
    }
    if (command === "rollback") {
      const [name] = positional(args, "rollback", 1) as [string];
      const { kit, from } = storeOf(config).rollback(name, verifyOptions(config, []));
      io.out(`rolled ${name} back from ${from} to ${kit.version}\n`);
      io.err("send the running service SIGHUP to serve it\n");
      return 0;
    }
    if (command === "deactivate") {
      const [name] = positional(args, "deactivate", 1) as [string];
      const { from } = storeOf(config).deactivate(name);
      io.out(`deactivated ${name} (was ${from})\n`);
      io.err("send the running service SIGHUP to stop serving it\n");
      return 0;
    }
    if (command === "diff") {
      const json = boolFlag(args, "json");
      const [a, b] = positional(args, "diff", 2) as [string, string];
      // Read for comparison only: a diff is how a reviewer looks at a kit before trusting it.
      const read = (ref: string): DeceptionKit => {
        if (existsSync(ref)) return parseKit(readKitSource(ref));
        const { name, version } = parseKitRef(ref);
        if (version === undefined) throw new ConfigError(`kits diff: ${ref} is neither a path nor <name>@<version>`);
        const store = storeOf(config);
        if (store.state().kits[name]?.versions[version] === undefined) throw new ConfigError(`kits diff: ${ref} is not installed`);
        return parseKit(readKitSource(store.pathOf(name, version)));
      };
      const diff = diffKits(read(a), read(b));
      io.out(json ? `${JSON.stringify(diff, null, 2)}\n` : formatDiff(diff));
      return 0;
    }
    io.err(`${KITS_USAGE}\n`);
    return command === undefined || command === "help" ? 0 : 1;
  } catch (err) {
    if (err instanceof RuleError) {
      io.err(`hackerpot: ${err.message}\n`);
      return 1;
    }
    throw err;
  }
}
