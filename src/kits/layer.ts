import type { DecoyPath } from "../detectors/decoy-paths.js";
import type { Honeytoken } from "../detectors/honeytoken.js";
import { tokenFingerprint } from "../honeytokens/matcher.js";
import type { HoneytokenRecord } from "../honeytokens/types.js";
import type { ProtocolOverlay } from "../protocols/overlay.js";
import { fillPlaceholders, type DeceptionKit, type KitHoneytoken, type PlaceholderValues } from "./schema.js";

/**
 * Several active kits, merged into what the honeypot serves.
 *
 * **Precedence.** Kits are ordered by `priority`, highest first, then by name. Where two kits set
 * the same thing, the first in that order wins: the same banner, the same shell file path, an
 * overlapping route (the decoy detector answers with the first decoy that matches, and the kits'
 * decoys are listed in this order). Kit routes come before the decoys of the config file and the
 * built-in set, so a kit can answer for `/.env` with its own fake; a kit banner replaces the
 * banner `[ftp]`, `[smtp]` or `[telnet]` configures. Robots entries and honeytokens add up.
 */

/** @experimental */
export interface DeceptionLayer {
  /** The kits in force, in precedence order. */
  kits: Array<{ name: string; version: string; priority: number }>;
  /** Their routes as decoys, in precedence order, bodies filled in. */
  decoys: DecoyPath[];
  /** Their honeytokens, for the honeytoken detector. */
  honeytokens: Honeytoken[];
  /** What the protocol listeners read when a connection opens. */
  protocols: ProtocolOverlay;
  /** The SSH identification string a kit asks for; applied at startup only. */
  sshIdent?: string | undefined;
  /** Extra robots.txt Disallow entries. */
  robotsDisallow: string[];
}

/**
 * No kit active.
 * @experimental
 */
export const EMPTY_LAYER: DeceptionLayer = Object.freeze({ kits: [], decoys: [], honeytokens: [], protocols: {}, robotsDisallow: [] }) as DeceptionLayer;

/**
 * Kits in precedence order: priority, highest first, then name.
 * @experimental
 */
export function byPrecedence(kits: readonly DeceptionKit[]): DeceptionKit[] {
  return [...kits].sort((a, b) => b.priority - a.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/**
 * The merged layer of a set of kits, placeholders filled with `values`.
 * @experimental
 */
export function buildLayer(kits: readonly DeceptionKit[], values: Omit<PlaceholderValues, "hostname"> & { hostname?: string }): DeceptionLayer {
  if (kits.length === 0) return EMPTY_LAYER;
  const ordered = byPrecedence(kits);
  const decoys: DecoyPath[] = [];
  const honeytokens: Honeytoken[] = [];
  const robots = new Set<string>();
  const files = new Map<string, string>();
  const first = <T>(pick: (kit: DeceptionKit) => T | undefined): T | undefined => {
    for (const kit of ordered) {
      const value = pick(kit);
      if (value !== undefined) return value;
    }
    return undefined;
  };
  // One hostname for the whole fiction: the kit's own, else the one the caller knows.
  const hostname = first((kit) => kit.shell.hostname ?? kit.banners.ssh?.hostname ?? kit.banners.telnet?.hostname) ?? values.hostname ?? "srv01";
  const fill = (kit: DeceptionKit, text: string | undefined): string | undefined => (text === undefined ? undefined : fillPlaceholders(text, kit, { ...values, hostname }));
  const firstText = (pick: (kit: DeceptionKit) => string | undefined): string | undefined => {
    for (const kit of ordered) {
      const value = pick(kit);
      if (value !== undefined) return fill(kit, value);
    }
    return undefined;
  };

  for (const kit of ordered) {
    for (const route of kit.routes) {
      const headers = Object.fromEntries(Object.entries(route.headers).map(([name, value]) => [name, fill(kit, value)!]));
      decoys.push({
        id: `${kit.name}.${route.id}`,
        description: route.description,
        path: route.path,
        match: route.match,
        ...(route.method !== undefined ? { method: route.method } : {}),
        score: route.score,
        respondWith: route.respondWith,
        payload: { status: route.status, contentType: route.contentType, body: fill(kit, route.body)!, ...(Object.keys(headers).length > 0 ? { headers } : {}) },
        labels: [...new Set([...kit.labels, ...route.labels])],
        kit: `${kit.name}@${kit.version}`,
      });
      if (kit.robots.advertiseRoutes && route.match === "exact") robots.add(route.path);
    }
    for (const path of kit.robots.disallow) robots.add(path);
    for (const token of kit.honeytokens) honeytokens.push({ value: token.value, label: `kit ${kit.name}@${kit.version} ${token.id}: ${token.location}` });
    for (const file of kit.shell.files) if (!files.has(file.path)) files.set(file.path, fill(kit, file.content)!);
  }

  const protocols: ProtocolOverlay = {};
  const sshHostname = first((kit) => kit.banners.ssh?.hostname);
  const sshMotd = firstText((kit) => kit.banners.ssh?.motd);
  if (sshHostname !== undefined || sshMotd !== undefined) protocols.ssh = { hostname: sshHostname, motd: sshMotd };
  const ftpBanner = firstText((kit) => kit.banners.ftp?.banner);
  if (ftpBanner !== undefined) protocols.ftp = { banner: ftpBanner };
  const smtpBanner = firstText((kit) => kit.banners.smtp?.banner);
  const smtpHostname = first((kit) => kit.banners.smtp?.hostname);
  if (smtpBanner !== undefined || smtpHostname !== undefined) protocols.smtp = { banner: smtpBanner, hostname: smtpHostname };
  const telnetBanner = firstText((kit) => kit.banners.telnet?.banner);
  const telnetHostname = first((kit) => kit.banners.telnet?.hostname);
  const telnetMotd = firstText((kit) => kit.banners.telnet?.motd);
  if (telnetBanner !== undefined || telnetHostname !== undefined || telnetMotd !== undefined) protocols.telnet = { banner: telnetBanner, hostname: telnetHostname, motd: telnetMotd };
  const shellHostname = first((kit) => kit.shell.hostname);
  if (shellHostname !== undefined || files.size > 0) protocols.shell = { hostname: shellHostname, ...(files.size > 0 ? { files } : {}) };

  return {
    kits: ordered.map((kit) => ({ name: kit.name, version: kit.version, priority: kit.priority })),
    decoys,
    honeytokens,
    protocols,
    sshIdent: first((kit) => kit.banners.ssh?.ident),
    robotsDisallow: [...robots].sort(),
  };
}

/**
 * The registry record a kit's honeytoken is planted as. The id carries the value's fingerprint,
 * so a later version that changes the value plants a new token rather than colliding with the
 * old one, which stays watched: bait already handed out is still bait.
 * @experimental
 */
export function kitTokenRecord(kit: Pick<DeceptionKit, "name" | "version">, token: KitHoneytoken, now: Date): HoneytokenRecord {
  const fingerprint = tokenFingerprint(token.value);
  const at = now.toISOString();
  return {
    id: `kit-${kit.name}-${token.id}-${fingerprint.slice(0, 8)}`.slice(0, 64),
    kind: token.kind,
    match: "substring",
    value: token.value,
    fingerprint,
    location: token.location,
    system: `deception-kit:${kit.name}`,
    tags: [`kit:${kit.name}@${kit.version}`],
    createdAt: at,
    status: "active",
    uses: 0,
    updatedAt: at,
  };
}

/** @experimental */
export interface KitDiff {
  from: string;
  to: string;
  files: { added: string[]; removed: string[]; changed: string[] };
  routes: { added: string[]; removed: string[]; changed: string[] };
  honeytokens: { added: string[]; removed: string[]; changed: string[] };
  shellFiles: { added: string[]; removed: string[]; changed: string[] };
  /** `[ssh] motd`, `[ftp] banner`… that differ. */
  banners: string[];
  /** Top-level settings that differ: priority, labels, description, robots. */
  settings: string[];
}

function compare<T>(a: readonly T[], b: readonly T[], key: (item: T) => string): { added: string[]; removed: string[]; changed: string[] } {
  const before = new Map(a.map((item) => [key(item), JSON.stringify(item)]));
  const after = new Map(b.map((item) => [key(item), JSON.stringify(item)]));
  return {
    added: [...after.keys()].filter((k) => !before.has(k)).sort(),
    removed: [...before.keys()].filter((k) => !after.has(k)).sort(),
    changed: [...after.keys()].filter((k) => before.has(k) && before.get(k) !== after.get(k)).sort(),
  };
}

/**
 * What changed between two kits (two versions of one, usually), by file and by meaning.
 * Honeytokens are compared by id and named, never shown.
 * @experimental
 */
export function diffKits(a: DeceptionKit, b: DeceptionKit): KitDiff {
  const fileEntries = (kit: DeceptionKit): Array<[string, string]> => Object.entries(kit.files);
  const banners: string[] = [];
  for (const protocol of ["ssh", "ftp", "smtp", "telnet"] as const) {
    const before = (a.banners[protocol] ?? {}) as Record<string, string | undefined>;
    const after = (b.banners[protocol] ?? {}) as Record<string, string | undefined>;
    for (const key of [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()) if (before[key] !== after[key]) banners.push(`[${protocol}] ${key}`);
  }
  if (a.shell.hostname !== b.shell.hostname) banners.push("[shell] hostname");
  const settings = (["priority", "labels", "description", "robots"] as const).filter((key) => JSON.stringify(a[key]) !== JSON.stringify(b[key]));
  return {
    from: `${a.name}@${a.version}`,
    to: `${b.name}@${b.version}`,
    files: compare(fileEntries(a), fileEntries(b), ([path]) => path),
    routes: compare(a.routes, b.routes, (route) => route.id),
    honeytokens: compare(a.honeytokens, b.honeytokens, (token) => token.id),
    shellFiles: compare(a.shell.files, b.shell.files, (file) => file.path),
    banners,
    settings,
  };
}
