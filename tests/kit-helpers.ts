import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { readKitSource } from "../src/kits/store.js";
import { signBundle } from "../src/rules/pack.js";
import { kitMeta } from "../src/kits/schema.js";

/** A fresh temporary directory. */
export function tempDir(prefix = "hp-kits-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** A kit directory written from `kit.toml` text and content files. */
export function writeKit(files: Record<string, string>, dir: string = tempDir("hp-kit-")): string {
  for (const [path, text] of Object.entries(files)) {
    const out = join(dir, path);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, text);
  }
  return dir;
}

/** An Ed25519 signing key pair as PEM. */
export function signingKey(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), publicKey: publicKey.export({ type: "spki", format: "pem" }).toString() };
}

/** Writes manifest.json and manifest.sig into a kit directory. */
export function signKit(dir: string, privateKey: string): void {
  const source = readKitSource(dir);
  const signed = signBundle(source, kitMeta(source), privateKey);
  writeFileSync(join(dir, "manifest.json"), signed.manifest);
  writeFileSync(join(dir, "manifest.sig"), signed.signature);
}

/** A small valid kit.toml: one route, one token, banners and a shell file. */
export function kitToml(name: string, version: string, extra = ""): string {
  return `name = "${name}"
version = "${version}"
description = "test kit"
labels = ["deception:${name}"]

[[routes]]
id = "home"
path = "/${name}/home"
body = "<h1>${name} ${version} on {{hostname}}</h1> key={{token:db}}"
labels = ["home"]
[routes.headers]
X-Powered-By = "Wiki/{{version}}"

[[honeytokens]]
id = "db"
value = "${name}-db-${version.replace(/\./g, "")}-s3cr3tvalue"
location = "test kit ${name}"

[ftp]
banner = "(${name} FTP ${version})"

[shell]
hostname = "${name}-host"
[[shell.files]]
path = "/etc/${name}.conf"
content = "password={{token:db}}\\n"
${extra}`;
}
