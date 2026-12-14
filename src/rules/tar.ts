import { gunzipSync } from "node:zlib";

/**
 * Just enough of tar to read a rule pack: regular files and directories from a ustar, GNU or
 * pax archive, optionally gzipped, into memory.
 *
 * A pack is a handful of small text files, so this refuses anything else rather than
 * interpreting it: links (a symlink in a pack points somewhere the signature never covered),
 * devices, absolute paths, `..`, more than `maxFiles` entries or `maxBytes` in all. Nothing is
 * written to disk.
 */

/** @experimental */
export interface TarLimits {
  maxFiles: number;
  maxBytes: number;
}

function text(block: Buffer, start: number, length: number): string {
  const slice = block.subarray(start, start + length);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString("utf8");
}

function octal(block: Buffer, start: number, length: number): number {
  const raw = text(block, start, length).trim();
  if (raw === "") return 0;
  if (!/^[0-7]+$/.test(raw)) throw new Error("the archive has a malformed size field");
  return parseInt(raw, 8);
}

/**
 * A path inside a pack: relative, `/`-separated, no `.` or `..` segments. Undefined when unusable.
 * @experimental
 */
export function cleanPackPath(path: string): string | undefined {
  const parts = path.replace(/\\/g, "/").split("/").filter((part) => part !== "" && part !== ".");
  if (parts.length === 0 || parts.some((part) => part === "..")) return undefined;
  if (path.startsWith("/")) return undefined;
  return parts.join("/");
}

/**
 * The files in a tar archive (`.tar`, `.tar.gz`, `.tgz`), by cleaned path. When every file sits
 * under one top-level directory (`tar czf pack.tgz mypack/`), that directory is dropped.
 * @experimental
 */
export function readTar(archive: Buffer, limits: TarLimits): Map<string, Buffer> {
  let data = archive;
  if (data.length >= 2 && data[0] === 0x1f && data[1] === 0x8b) {
    try {
      data = gunzipSync(data, { maxOutputLength: limits.maxBytes + 1024 * 1024 });
    } catch (err) {
      throw new Error(`the archive does not decompress within ${limits.maxBytes} bytes (${(err as Error).message})`);
    }
  }
  const files = new Map<string, Buffer>();
  let total = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  for (let offset = 0; offset + 512 <= data.length; ) {
    const header = data.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156] ?? 0);
    const magic = text(header, 257, 6);
    const prefix = magic.startsWith("ustar") ? text(header, 345, 155) : "";
    const body = data.subarray(offset + 512, offset + 512 + size);
    if (body.length < size) throw new Error("the archive is truncated");
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") {
      longName = body.toString("utf8").replace(/\0+$/, "");
      continue;
    }
    if (type === "x") {
      for (const record of body.toString("utf8").split("\n")) {
        const match = /^\d+ path=(.*)$/.exec(record);
        if (match) paxPath = match[1];
      }
      continue;
    }
    if (type === "g") continue;
    const name = paxPath ?? longName ?? (prefix !== "" ? `${prefix}/${text(header, 0, 100)}` : text(header, 0, 100));
    paxPath = undefined;
    longName = undefined;
    if (type === "5") continue;
    if (type !== "0" && type !== "\0" && type !== "7") throw new Error(`the archive holds "${name}", which is not a regular file (links and devices are refused)`);
    const path = cleanPackPath(name);
    if (path === undefined) throw new Error(`the archive holds an unusable path "${name}"`);
    total += size;
    if (files.size >= limits.maxFiles) throw new Error(`the archive holds more than ${limits.maxFiles} files`);
    if (total > limits.maxBytes) throw new Error(`the archive holds more than ${limits.maxBytes} bytes`);
    if (files.has(path)) throw new Error(`the archive holds "${path}" twice`);
    files.set(path, Buffer.from(body));
  }
  // One shared top-level directory is the packaging, not part of the pack.
  const tops = new Set([...files.keys()].map((path) => (path.includes("/") ? path.slice(0, path.indexOf("/")) : "")));
  if (tops.size === 1 && !tops.has("")) {
    const top = [...tops][0]!;
    return new Map([...files.entries()].map(([path, content]) => [path.slice(top.length + 1), content]));
  }
  return files;
}

/**
 * Writes a minimal ustar archive (gzipped when asked), for tests and for `rules sign --tar`.
 * @experimental
 */
export function writeTar(files: Map<string, Buffer>): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, content] of [...files.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (Buffer.byteLength(path) > 100) throw new Error(`"${path}" is longer than 100 bytes, which this writer does not support`);
    const header = Buffer.alloc(512);
    header.write(path, 0, "utf8");
    header.write("0000644\0", 100);
    header.write("0000000\0", 108);
    header.write("0000000\0", 116);
    header.write(`${content.length.toString(8).padStart(11, "0")}\0`, 124);
    header.write(`${"0".padStart(11, "0")}\0`, 136);
    header.write("        ", 148);
    header.write("0", 156);
    header.write("ustar\0", 257);
    header.write("00", 263);
    let sum = 0;
    for (const byte of header) sum += byte;
    header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
    blocks.push(header, content, Buffer.alloc((512 - (content.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
