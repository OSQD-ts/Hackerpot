/**
 * A minimal DER reader and writer, for the few ASN.1 structures this project has to touch:
 * an RFC 3161 time-stamp request it sends, and the response and token it reads back.
 *
 * Not a general ASN.1 library, on purpose. It reads definite-length DER only (no BER
 * indefinite lengths, which a time-stamp token must not use), low tag numbers only, and
 * refuses anything outside those rules rather than guessing. Every read is bounded: the input
 * size and the number of children one node may have, because the bytes come from a server on
 * the network and a parser without bounds is a way to make this process spend its memory on
 * somebody else's behalf. Nothing recurses: a caller walks the one structure it expects, node
 * by node, so nesting depth is bounded by the code reading it rather than by the input.
 */

/** Largest input accepted. A token with a full certificate chain is a few kilobytes. */
export const MAX_DER_BYTES = 256 * 1024;
/** Most children one constructed node may have. */
const MAX_CHILDREN = 4096;

/** Raised for any input this reader will not accept. */
export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DerError";
  }
}

/** One TLV. Offsets index into `source`. */
export interface DerNode {
  /** The identifier octet: class, constructed bit and tag number together. */
  tag: number;
  constructed: boolean;
  /** The whole encoding, header included: what a signature over the node covers. */
  raw: Buffer;
  /** The contents octets. */
  value: Buffer;
}

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  PRINTABLE_STRING: 0x13,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

/** Reads one TLV at `offset`; `end` is where the enclosing node's contents stop. */
function readAt(source: Buffer, offset: number, end: number): DerNode {
  if (offset + 2 > end) throw new DerError("truncated header");
  const tag = source[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError("high tag numbers are not used here");
  let length = source[offset + 1]!;
  let header = 2;
  if (length === 0x80) throw new DerError("indefinite length is BER, not DER");
  if (length > 0x80) {
    const count = length & 0x7f;
    // Four length octets already describe four gigabytes; anything longer is not a real token.
    if (count > 4) throw new DerError("length field too long");
    if (offset + 2 + count > end) throw new DerError("truncated length");
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + source[offset + 2 + i]!;
    if (length < 0x80) throw new DerError("length not minimally encoded");
    header += count;
  }
  const start = offset + header;
  if (start + length > end) throw new DerError("contents run past the end of the enclosing value");
  return { tag, constructed: (tag & 0x20) !== 0, raw: source.subarray(offset, start + length), value: source.subarray(start, start + length) };
}

/** Parses a whole buffer as exactly one TLV. Trailing bytes are refused. */
export function parseDer(input: Buffer): DerNode {
  if (input.length > MAX_DER_BYTES) throw new DerError(`larger than ${MAX_DER_BYTES} bytes`);
  const node = readAt(input, 0, input.length);
  if (node.raw.length !== input.length) throw new DerError("trailing bytes after the value");
  return node;
}

/** The children of a constructed node, in order. */
export function children(node: DerNode): DerNode[] {
  if (!node.constructed) throw new DerError("not a constructed value");
  const out: DerNode[] = [];
  let offset = 0;
  while (offset < node.value.length) {
    if (out.length >= MAX_CHILDREN) throw new DerError("too many elements");
    const child = readAt(node.value, offset, node.value.length);
    out.push(child);
    offset += child.raw.length;
  }
  return out;
}

/** Asserts a node's tag, naming what was expected. */
export function expectTag(node: DerNode | undefined, tag: number, what: string): DerNode {
  if (node === undefined) throw new DerError(`${what} is missing`);
  if (node.tag !== tag) throw new DerError(`${what} has tag 0x${node.tag.toString(16)}, expected 0x${tag.toString(16)}`);
  return node;
}

/** An OBJECT IDENTIFIER's dotted form. */
export function readOid(node: DerNode): string {
  if (node.tag !== TAG.OID || node.value.length === 0 || node.value.length > 64) throw new DerError("not an object identifier");
  const arcs: number[] = [];
  let value = 0;
  for (let i = 0; i < node.value.length; i += 1) {
    const byte = node.value[i]!;
    if (value === 0 && byte === 0x80) throw new DerError("object identifier arc not minimally encoded");
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER / 128) throw new DerError("object identifier arc too large");
    if ((byte & 0x80) === 0) {
      arcs.push(value);
      value = 0;
    }
  }
  if ((node.value[node.value.length - 1]! & 0x80) !== 0) throw new DerError("object identifier truncated");
  const first = arcs.shift()!;
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...arcs].join(".");
}

/** An INTEGER's magnitude as lower-case hex without leading zeros ("0" for zero). */
export function readIntegerHex(node: DerNode): string {
  if (node.tag !== TAG.INTEGER || node.value.length === 0) throw new DerError("not an integer");
  const hex = node.value.toString("hex").replace(/^0+/, "");
  return hex === "" ? "0" : hex;
}

/** A small non-negative INTEGER as a number. */
export function readSmallInteger(node: DerNode): number {
  if (node.tag !== TAG.INTEGER || node.value.length === 0 || node.value.length > 4 || (node.value[0]! & 0x80) !== 0) throw new DerError("not a small non-negative integer");
  return node.value.readUIntBE(0, node.value.length);
}

/** A GeneralizedTime as an ISO-8601 string, UTC. Fractional seconds are kept to milliseconds. */
export function readGeneralizedTime(node: DerNode): string {
  if (node.tag !== TAG.GENERALIZED_TIME) throw new DerError("not a GeneralizedTime");
  const text = node.value.toString("latin1");
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(text);
  if (match === null) throw new DerError("GeneralizedTime is not in the DER form YYYYMMDDHHMMSS[.f]Z");
  const [, y, mo, d, h, mi, s, frac] = match;
  const ms = frac === undefined ? "000" : frac.padEnd(3, "0").slice(0, 3);
  const iso = `${y}-${mo}-${d}T${h}:${mi}:${s}.${ms}Z`;
  if (!Number.isFinite(Date.parse(iso))) throw new DerError("GeneralizedTime is not a real instant");
  return iso;
}

// --- writing ---------------------------------------------------------------------------

function lengthBytes(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** One TLV from a tag and its contents. */
export function encode(tag: number, ...contents: Buffer[]): Buffer {
  const value = Buffer.concat(contents);
  return Buffer.concat([Buffer.from([tag]), lengthBytes(value.length), value]);
}

export const encodeSequence = (...items: Buffer[]): Buffer => encode(TAG.SEQUENCE, ...items);
export const encodeSet = (...items: Buffer[]): Buffer => encode(TAG.SET, ...items);
export const encodeOctetString = (bytes: Buffer): Buffer => encode(TAG.OCTET_STRING, bytes);
export const encodeNull = (): Buffer => encode(TAG.NULL);
export const encodeBoolean = (value: boolean): Buffer => encode(TAG.BOOLEAN, Buffer.from([value ? 0xff : 0x00]));

/** An INTEGER from a non-negative number or big-endian magnitude bytes. */
export function encodeInteger(value: number | Buffer): Buffer {
  let bytes: Buffer;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) throw new DerError("only non-negative safe integers are encoded");
    const hex = value.toString(16);
    bytes = Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, "hex");
  } else {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start += 1;
    bytes = value.subarray(start);
    if (bytes.length === 0) bytes = Buffer.from([0]);
  }
  // A set high bit would read as negative; a leading zero keeps the magnitude positive.
  if ((bytes[0]! & 0x80) !== 0) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return encode(TAG.INTEGER, bytes);
}

/** An OBJECT IDENTIFIER from its dotted form. */
export function encodeOid(oid: string): Buffer {
  const arcs = oid.split(".").map((arc) => {
    if (!/^\d+$/.test(arc)) throw new DerError(`"${oid}" is not a dotted object identifier`);
    return Number(arc);
  });
  if (arcs.length < 2 || arcs[0]! > 2 || (arcs[0]! < 2 && arcs[1]! >= 40)) throw new DerError(`"${oid}" is not a valid object identifier`);
  const out: number[] = [];
  for (const arc of [arcs[0]! * 40 + arcs[1]!, ...arcs.slice(2)]) {
    if (!Number.isSafeInteger(arc)) throw new DerError(`"${oid}" has an arc too large`);
    const group: number[] = [arc & 0x7f];
    for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) group.unshift((rest & 0x7f) | 0x80);
    out.push(...group);
  }
  return encode(TAG.OID, Buffer.from(out));
}
