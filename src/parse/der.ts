// DER reading and writing for the parse results. Reading walks what ber.ts made DER (the signed part's fields) and the
// bytes an extension holds, which may be anything: a reader that finds what it doesn't expect throws, and the part it
// was reading comes back raw (ADR 0003 decision 5). Writing makes what signing writes for a typed part (ADR 0003's
// table), so a part is typed only when writing it gives the bytes the certificate holds.

/** One element: its identifier octet (the first, which holds the class, the constructed bit and a low tag number), the
 * tag number as decoded, where its content starts and ends, and where it ends (after the end-of-contents octets of
 * an indefinite length) */
export interface Tlv {
  identifier: number;
  number: number;
  start: number;
  contentStart: number;
  contentEnd: number;
  end: number;
}

/** Why an element isn't what the reader expected: the part around it comes back raw */
export class DerError extends Error {
  override name = 'DerError';
}

/** The identifier, tag number and length of the element at `offset`, as ASN1_get_object reads them */
function readHeader(bytes: Uint8Array, offset: number, limit: number) {
  const identifier = bytes[offset];
  if (identifier === undefined || offset >= limit) throw new DerError('no element');
  let at = offset + 1;
  let number = identifier & 0x1f;
  if (number === 0x1f) {
    number = 0;
    let octet: number;
    do {
      if (at >= limit) throw new DerError('tag runs past the end');
      octet = bytes[at++] ?? 0;
      number = number * 128 + (octet & 0x7f);
      if (number > 0x7fffffff) throw new DerError('tag number too large');
    } while (octet & 0x80);
  }
  if (at >= limit) throw new DerError('no length');
  const first = bytes[at++] ?? 0;
  let length: number | undefined = first;
  if (first === 0x80) {
    if (!(identifier & 0x20)) throw new DerError('indefinite length on a primitive element');
    length = undefined;
  } else if (first > 0x80) {
    // leading zero octets are skipped, as asn1_get_length skips them
    const count = first & 0x7f;
    if (at + count > limit) throw new DerError('length runs past the end');
    length = 0;
    let significant = 0;
    for (let i = 0; i < count; i++) {
      const octet = bytes[at++] ?? 0;
      if (length === 0 && octet === 0) continue;
      if (++significant > 6) throw new DerError('length too long');
      length = length * 256 + octet;
    }
  }
  return { identifier, number, contentStart: at, length };
}

/**
 * Where the content of an indefinite element starting at `start` ends (its end-of-contents octets), as
 * asn1_find_end finds it: from headers alone, counting the indefinite elements inside and never reading into a
 * definite one, so its time grows with the input and it has no depth limit
 */
function findEnd(bytes: Uint8Array, start: number, limit: number): number {
  let open = 1;
  let at = start;
  while (at < limit) {
    if (bytes[at] === 0 && bytes[at + 1] === 0 && at + 2 <= limit) {
      if (--open === 0) return at;
      at += 2;
      continue;
    }
    const header = readHeader(bytes, at, limit);
    if (header.length === undefined) open++;
    at = header.contentStart + (header.length ?? 0);
  }
  throw new DerError('no end-of-contents');
}

/**
 * The element at `offset`, which must end by `limit`: any tag number (high tags too), a length in any form. A
 * constructed element may have an indefinite length, which ends at its end-of-contents octets. A length that runs
 * past `limit` throws. Only the element's header is read, so a value nothing looks into is never walked.
 */
export function readTlv(bytes: Uint8Array, offset: number, limit: number): Tlv {
  const { identifier, number, contentStart, length } = readHeader(bytes, offset, limit);
  if (length === undefined) {
    const contentEnd = findEnd(bytes, contentStart, limit);
    return { identifier, number, start: offset, contentStart, contentEnd, end: contentEnd + 2 };
  }
  const end = contentStart + length;
  if (end > limit) throw new DerError('element runs past the end');
  return { identifier, number, start: offset, contentStart, contentEnd: end, end };
}

/** The one element `bytes` holds, which must fill it */
export function onlyTlv(bytes: Uint8Array): Tlv {
  const tlv = readTlv(bytes, 0, bytes.length);
  if (tlv.end !== bytes.length) throw new DerError('more than one element');
  return tlv;
}

/** The elements that fill a constructed element's content */
export function children(bytes: Uint8Array, parent: Tlv): Tlv[] {
  if (!(parent.identifier & 0x20)) throw new DerError('not constructed');
  const out: Tlv[] = [];
  for (let at = parent.contentStart; at < parent.contentEnd;) {
    const child = readTlv(bytes, at, parent.contentEnd);
    // end-of-contents octets (00 00) inside a definite length are an element here, as node-openssl-cert3 reads an
    // extension's value, which OpenSSL decodes only when asked: the smallest part that holds them is raw
    out.push(child);
    at = child.end;
  }
  return out;
}

/** The element's content, with `identifier` checked: an element with another identifier throws */
export function content(bytes: Uint8Array, tlv: Tlv, identifier: number): Uint8Array {
  if (tlv.identifier !== identifier || (identifier & 0x1f) === 0x1f) throw new DerError('unexpected tag');
  return bytes.subarray(tlv.contentStart, tlv.contentEnd);
}

export const whole = (bytes: Uint8Array, tlv: Tlv): Uint8Array => bytes.subarray(tlv.start, tlv.end);

export const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** The children of the element with this identifier, which must hold exactly them */
export function childrenOf(bytes: Uint8Array, tlv: Tlv, identifier: number): Tlv[] {
  if (tlv.identifier !== identifier) throw new DerError('unexpected tag');
  return children(bytes, tlv);
}

// Object identifiers read from the input, by their text, while a part is read and written back (withOidContents):
// writing one back takes its content as read, so a long arc never goes from text to a number and back
let oidContents: Map<string, Uint8Array> | undefined;

/** Runs `read` with the contents of the object identifiers it reads kept for oidContent, then forgets them */
export function withOidContents<T>(read: () => T): T {
  const outer = oidContents;
  oidContents = new Map();
  try {
    return read();
  } finally {
    oidContents = outer;
  }
}

/**
 * One arc's value from its 7-bit groups, `value` from `start` to `end`: a number while it is safe, else read in one go
 * from its bits, written out once, so the time and memory grow with its length.
 */
function arcValue(value: Uint8Array, start: number, end: number): number | bigint {
  // 7 groups are 49 bits, a safe number
  if (end - start <= 7) {
    let arc = 0;
    for (let at = start; at < end; at++) arc = arc * 128 + ((value[at] ?? 0) & 0x7f);
    return arc;
  }
  const bits = new Uint8Array(7 * (end - start));
  for (let at = start, out = 0; at < end; at++) {
    const group = (value[at] ?? 0) & 0x7f;
    for (let bit = 6; bit >= 0; bit--) bits[out++] = 0x30 + ((group >> bit) & 1);
  }
  return BigInt(`0b${Buffer.from(bits.buffer, bits.byteOffset, bits.length).toString('latin1')}`);
}

/**
 * An OBJECT IDENTIFIER's content as dotted text (node-pki-signer 0.5's readOid), whatever the element's tag: refused
 * unless minimally encoded and complete, as OpenSSL refuses it. Every step takes time and memory in proportion to the
 * content's length, except the decimal text of an arc too long for a safe number, which no reader can write in
 * linear time: V8 writes it in a little more (node-openssl-cert3 writes the same text the same way).
 */
export function oidText(value: Uint8Array): string {
  const last = value.at(-1);
  if (last === undefined || last & 0x80) throw new DerError('invalid OBJECT IDENTIFIER');
  const arcs: (number | bigint)[] = [];
  let start = 0;
  for (let at = 0; at < value.length; at++) {
    const octet = value[at] ?? 0;
    // a leading 0x80 would pad a subidentifier, which DER forbids
    if (at === start && octet === 0x80) throw new DerError('invalid OBJECT IDENTIFIER');
    if (octet & 0x80) continue;
    const arc = arcValue(value, start, at + 1);
    start = at + 1;
    if (arcs.length > 0) {
      arcs.push(arc);
    } else if (typeof arc === 'number') {
      const first = arc < 40 ? 0 : arc < 80 ? 1 : 2;
      arcs.push(first, arc - first * 40);
    } else {
      // an arc this long is past 80: the second arc under 2
      arcs.push(2, arc - 80n);
    }
  }
  const text = arcs.join('.');
  oidContents?.set(text, value);
  return text;
}

/** An INTEGER's content as a whole number of 0 or more that is safe in JavaScript; anything else throws */
export function smallInteger(value: Uint8Array): number {
  const [first, second] = value;
  if (first === undefined || first & 0x80) throw new DerError('not a whole number of 0 or more');
  if (first === 0 && second !== undefined && !(second & 0x80)) throw new DerError('INTEGER is not minimal');
  // a safe integer, minimal and not negative, takes at most 7 octets
  if (value.length > 7) throw new DerError('INTEGER too large');
  const number = BigInt(`0x${hex(value)}`);
  if (number > BigInt(Number.MAX_SAFE_INTEGER)) throw new DerError('INTEGER too large');
  return Number(number);
}

// the most octets of named bits any typed BIT STRING has (keyUsage's 9 bits, a distribution point's 9 reasons), as
// node-openssl-cert3 caps them: a longer one has no typed form, and is never walked bit by bit
const MAX_BIT_OCTETS = 2;

/**
 * The positions of the one bits of a BIT STRING's content, first bit 0. One with more than MAX_BIT_OCTETS octets of
 * bits, or that isn't a BIT STRING's content, throws. The unused bits aren't checked here: writing the typed form back
 * and comparing bytes refuses set ones.
 */
export function bitPositions(value: Uint8Array): number[] {
  const unused = value[0];
  if (unused === undefined || unused > 7 || (value.length === 1 && unused !== 0))
    throw new DerError('invalid BIT STRING');
  if (value.length > MAX_BIT_OCTETS + 1) throw new DerError('more bits than any typed form has');
  const positions: number[] = [];
  for (let i = 1; i < value.length; i++) {
    const byte = value[i] ?? 0;
    for (let bit = 0; bit < 8; bit++) if (byte & (0x80 >> bit)) positions.push((i - 1) * 8 + bit);
  }
  return positions;
}

// --- writing ---

/** The shortest length octets for a content of `length` octets */
export function lengthOctets(length: number): number[] {
  if (length < 0x80) return [length];
  const octets: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) octets.unshift(rest % 256);
  return [0x80 | octets.length, ...octets];
}

/** An element with a one-octet identifier and the shortest length */
export function element(identifier: number, ...parts: Uint8Array[]): Uint8Array {
  return elementOf(identifier, parts);
}

/** An element whose content is `parts` joined: for lists of any length, which are never spread into a call */
export function elementOf(identifier: number, parts: readonly Uint8Array[]): Uint8Array {
  const body = Buffer.concat(parts);
  return new Uint8Array(Buffer.concat([Buffer.from([identifier, ...lengthOctets(body.length)]), body]));
}

/**
 * A dotted object identifier's content octets: as read, where the identifier was read under withOidContents, and
 * otherwise each arc's 7-bit groups from its base-2 digits, in time that grows with the length of the result
 */
export function oidContent(oid: string): Uint8Array {
  const read = oidContents?.get(oid);
  if (read !== undefined) return read;
  const arcs = oid.split('.').map(BigInt);
  const [first = 0n, second = 0n, ...rest] = arcs;
  const parts: Buffer[] = [];
  for (const arc of [first * 40n + second, ...rest]) {
    const bits = arc.toString(2);
    const count = Math.ceil(bits.length / 7);
    const padded = bits.padStart(count * 7, '0');
    const groups = Buffer.alloc(count);
    for (let i = 0; i < count; i++) {
      groups[i] = parseInt(padded.slice(i * 7, i * 7 + 7), 2) | (i < count - 1 ? 0x80 : 0);
    }
    parts.push(groups);
  }
  return new Uint8Array(Buffer.concat(parts));
}

/** A whole number of 0 or more as minimal INTEGER content */
export function integerContent(value: number): Uint8Array {
  let digits = BigInt(value).toString(16);
  if (digits.length % 2) digits = `0${digits}`;
  if (parseInt(digits.slice(0, 2), 16) & 0x80) digits = `00${digits}`;
  return new Uint8Array(Buffer.from(digits, 'hex'));
}

/** A BIT STRING's content with these bits set, minimal: no trailing zero bits, the fewest unused bits */
export function bitStringContent(positions: readonly number[]): Uint8Array {
  const size = positions.reduce((largest, position) => Math.max(largest, position + 1), 0);
  const octets = new Uint8Array(Math.ceil(size / 8));
  for (const position of positions) octets[position >> 3] = (octets[position >> 3] ?? 0) | (0x80 >> (position & 7));
  return new Uint8Array(Buffer.concat([Buffer.from([(8 - (size % 8)) % 8]), octets]));
}

/** The first of `fields` when it has this identifier, taken off the list: an optional field of a SEQUENCE */
export function take(fields: Tlv[], identifier: number): Tlv | undefined {
  return fields[0]?.identifier === identifier ? fields.shift() : undefined;
}
