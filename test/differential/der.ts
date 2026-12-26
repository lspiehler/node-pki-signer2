// Just enough DER for the harness to take a signed structure apart and put it back together: the outer SEQUENCE of a
// certificate, CSR or CRL holds the signed part, the signature algorithm and the signature as a BIT STRING.

export interface Tlv {
  tag: number;
  /** the whole element, tag and length included */
  bytes: Uint8Array;
  /** the value, without tag and length */
  content: Uint8Array;
}

/** The DER element at `offset`; single-byte tags and definite lengths only, as DER requires */
export function readTlv(der: Uint8Array, offset = 0): Tlv {
  const tag = der[offset];
  const first = der[offset + 1];
  if (tag === undefined || first === undefined) throw new Error(`no DER element at ${offset}`);
  let length = first;
  let header = 2;
  if (first & 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4) throw new Error(`unsupported DER length at ${offset}`);
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (der[offset + 2 + i] ?? 0);
    header += count;
  }
  const end = offset + header + length;
  if (end > der.length) throw new Error(`DER element at ${offset} runs past the end`);
  return { tag, bytes: der.subarray(offset, end), content: der.subarray(offset + header, end) };
}

/** The elements inside a constructed element's content */
export function children(content: Uint8Array): Tlv[] {
  const out: Tlv[] = [];
  for (let offset = 0; offset < content.length;) {
    const tlv = readTlv(content, offset);
    out.push(tlv);
    offset += tlv.bytes.length;
  }
  return out;
}

export interface SignedParts {
  /** the signed part, such as the TBSCertificate, as its whole DER element */
  tbs: Uint8Array;
  /** the signature AlgorithmIdentifier, as its whole DER element */
  algorithm: Uint8Array;
  /** the signature value, without the BIT STRING's unused-bits byte */
  signature: Uint8Array;
}

export function signedParts(der: Uint8Array): SignedParts {
  const outer = readTlv(der);
  if (outer.tag !== 0x30 || outer.bytes.length !== der.length) throw new Error('not one DER SEQUENCE');
  const [tbs, algorithm, bits, ...rest] = children(outer.content);
  if (tbs === undefined || algorithm === undefined || bits?.tag !== 0x03 || rest.length > 0 || bits.content[0] !== 0) {
    throw new Error('not a signed structure: SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING }');
  }
  return { tbs: tbs.bytes, algorithm: algorithm.bytes, signature: bits.content.subarray(1) };
}

function encodeLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return [0x80 | bytes.length, ...bytes];
}

export function element(tag: number, ...content: Uint8Array[]): Uint8Array {
  const length = content.reduce((sum, part) => sum + part.length, 0);
  return new Uint8Array(Buffer.concat([Buffer.from([tag, ...encodeLength(length)]), ...content]));
}

/** The signed structure with this signature, the inverse of signedParts */
export function assemble(parts: SignedParts): Uint8Array {
  return element(0x30, parts.tbs, parts.algorithm, element(0x03, new Uint8Array([0]), parts.signature));
}

/** The DER inside a PEM's first block */
export function pemToDer(pem: string): Uint8Array {
  const body = /-----BEGIN [^-]+-----([^-]+)-----END [^-]+-----/.exec(pem)?.[1];
  if (body === undefined) throw new Error('no PEM block');
  return new Uint8Array(Buffer.from(body.replace(/\s+/g, ''), 'base64'));
}
