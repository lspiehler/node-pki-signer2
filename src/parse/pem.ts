// PEM read exactly as OpenSSL 3.5's `openssl req` and `openssl x509` read their standard input, which is how
// node-openssl-cert2 passes certificates and CSRs to them, and as `openssl req -x509 -CA` reads the CA certificate's
// file, which is how node-openssl-cert3 passes it: a port of crypto/pem/pem_lib.c (PEM_read_bio_ex with
// PEM_FLAG_EAY_COMPATIBLE, PEM_bytes_read_bio), crypto/evp/encode.c (EVP_DecodeUpdate, EVP_DecodeFinal), and of how
// each command finds its object (apps/lib/apps.c load_csr_autofmt; load_cert_pass through OSSL_STORE, with
// providers/implementations/storemgmt/file_store.c and decode_pem2der.c). The function and constant names follow
// OpenSSL's so the two can be read side by side.

import { createDecipheriv, createHash } from 'node:crypto';
import { readStreamValue } from './ber.ts';
import { PEM_CIPHERS, UNPADDED_CIPHERS } from './openssl-ciphers.ts';

/**
 * Why OpenSSL refuses a PEM input: `noObject` when it found nothing of the type it reads, `otherContent` when what
 * else the input holds (an encrypted block, a key blob header) is what the native reader can't follow.
 */
export class PemError extends Error {
  override name = 'PemError';
  readonly noObject: boolean;
  readonly otherContent: boolean;
  constructor(message: string, { noObject = false, otherContent = false } = {}) {
    super(message);
    this.noObject = noObject;
    this.otherContent = otherContent;
  }
}

// BIO_gets reads at most LINESIZE - 1 bytes of a line
const LINESIZE = 255;
const BEGINSTR = Buffer.from('-----BEGIN ');
const ENDSTR = Buffer.from('-----END ');
const TAILSTR = Buffer.from('-----\n');
const NEWLINE = 0x0a;

/**
 * How a line is read, which decides what a NUL byte does. `openssl req` reads stdin with fgets(), and so does
 * OSSL_STORE a file it opens itself (-CA): a line's length is its strlen(), so a NUL ends the line's text (the rest of
 * the line is still consumed) and a line that starts with one reads as the end of the input. `openssl x509` reads
 * stdin through the read buffer OSSL_STORE puts on input it can't seek in, one byte at a time: NULs count.
 */
type LineReading = 'fgets' | 'readbuffer';

/** The input and how far OpenSSL has read it. */
class Stream {
  readonly bytes: Uint8Array;
  readonly reading: LineReading;
  pos: number;
  reach: number;
  constructor(bytes: Uint8Array, reading: LineReading, pos = 0) {
    this.bytes = bytes;
    this.reading = reading;
    this.pos = pos;
    this.reach = pos;
  }

  /** BIO_gets(bp, buf, LINESIZE): the bytes up to and including a newline, at most 254; empty at the end. */
  gets(): Uint8Array {
    const start = this.pos;
    let end = start;
    while (end < this.bytes.length && end - start < LINESIZE - 1) {
      if (this.bytes[end++] === NEWLINE) break;
    }
    this.pos = end;
    this.reach = Math.max(this.reach, end);
    const line = this.bytes.subarray(start, end);
    if (this.reading === 'readbuffer') return line;
    const nul = line.indexOf(0);
    return nul === -1 ? line : line.subarray(0, nul);
  }
}

/** The bytes before the first NUL, as C's string functions see them. */
function cString(bytes: Uint8Array): Uint8Array {
  const nul = bytes.indexOf(0);
  return nul === -1 ? bytes : bytes.subarray(0, nul);
}

const hasPrefix = (bytes: Uint8Array, prefix: Uint8Array) =>
  bytes.length >= prefix.length && Buffer.from(bytes.subarray(0, prefix.length)).equals(prefix);

/** sanitize_line with PEM_FLAG_EAY_COMPATIBLE: a UTF-8 BOM removed on the first line, then trailing bytes up to ' '
 * removed, then a newline. Bytes from 0x80 count too: `char` is signed on x86-64 (on AArch64 it is unsigned, and OpenSSL
 * keeps them). */
function sanitizeLine(line: Uint8Array, firstCall: boolean): Uint8Array {
  let text = line;
  if (firstCall && text.length > 3 && text[0] === 0xef && text[1] === 0xbb && text[2] === 0xbf) text = text.subarray(3);
  let len = text.length;
  while (len > 0 && ((text[len - 1] ?? 0) <= 0x20 || (text[len - 1] ?? 0) >= 0x80)) len--;
  return new Uint8Array(Buffer.concat([text.subarray(0, len), Buffer.from([NEWLINE])]));
}

/** get_name: lines are skipped up to one that is `-----BEGIN <name>-----`. */
function getName(bp: Stream): string {
  for (let firstCall = true; ; firstCall = false) {
    const line = bp.gets();
    if (line.length === 0) throw new PemError('no start line', { noObject: true });
    const linebuf = sanitizeLine(line, firstCall);
    const len = linebuf.length;
    if (
      hasPrefix(cString(linebuf), BEGINSTR) &&
      len >= TAILSTR.length &&
      Buffer.from(linebuf.subarray(len - TAILSTR.length)).equals(TAILSTR)
    ) {
      return Buffer.from(cString(linebuf.subarray(BEGINSTR.length, len - TAILSTR.length))).toString('latin1');
    }
  }
}

const HeaderStatus = { MAYBE_HEADER: 0, IN_HEADER: 1, POST_HEADER: 2 } as const;

/** get_header_and_data: the header lines (up to a blank line, if there is one) and the data lines, up to the END
 * line, which must name the same type. */
function getHeaderAndData(bp: Stream, name: string): { header: Uint8Array[]; data: Uint8Array[] } {
  let header: Uint8Array[] = [];
  let data: Uint8Array[] = [];
  let tmp = header;
  let gotHeader: number = HeaderStatus.MAYBE_HEADER;
  let end = false;
  let partialLineRead = false;
  const endName = Buffer.from(name, 'latin1');
  for (;;) {
    const line = bp.gets();
    if (line.length === 0) throw new PemError('bad end line');
    const prevPartialLineRead = partialLineRead;
    partialLineRead = line.length === LINESIZE - 1 && line[LINESIZE - 2] !== NEWLINE;
    if (gotHeader === HeaderStatus.MAYBE_HEADER && line.includes(0x3a)) gotHeader = HeaderStatus.IN_HEADER;
    const linebuf = sanitizeLine(line, false);
    if (linebuf[0] === NEWLINE) {
      // a newline left over from a line longer than BIO_gets reads ends that line; it isn't a blank line
      if (!prevPartialLineRead) {
        if (gotHeader === HeaderStatus.POST_HEADER) throw new PemError('bad end line');
        gotHeader = HeaderStatus.POST_HEADER;
        tmp = data;
      }
      continue;
    }
    const text = cString(linebuf);
    if (hasPrefix(text, ENDSTR)) {
      const rest = text.subarray(ENDSTR.length);
      if (!hasPrefix(rest, endName) || !hasPrefix(rest.subarray(endName.length), TAILSTR)) {
        throw new PemError('bad end line');
      }
      if (gotHeader === HeaderStatus.MAYBE_HEADER) [header, data] = [data, tmp];
      return { header, data };
    } else if (end) {
      throw new PemError('bad end line');
    }
    tmp.push(text);
    // only encrypted files need the line length check
    if (gotHeader === HeaderStatus.POST_HEADER) {
      if (linebuf.length > 65) throw new PemError('data line too long');
      if (linebuf.length < 65) end = true;
    }
  }
}

// EVP_DecodeUpdate's table: B64_WS, B64_EOLN, B64_CR, B64_EOF, B64_ERROR or the 6-bit value
const B64_EOLN = 0xf0;
const B64_CR = 0xf1;
const B64_EOF = 0xf2;
const B64_WS = 0xe0;
const B64_ERROR = 0xff;
const B64_NOT_BASE64 = (a: number) => (a | 0x13) === 0xf3;
const B64_BASE64 = (a: number) => !B64_NOT_BASE64(a);
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function convAscii2bin(a: number): number {
  if (a & 0x80) return B64_ERROR;
  if (a === 0x09 || a === 0x20) return B64_WS;
  if (a === 0x0a) return B64_EOLN;
  if (a === 0x0d) return B64_CR;
  if (a === 0x2d) return B64_EOF;
  if (a === 0x3d) return 0;
  const value = ALPHABET.indexOf(String.fromCharCode(a));
  return value === -1 ? B64_ERROR : value;
}

/** Where decoded bytes go: an array as long as the most the input can decode to, and how much of it is used */
interface Decoded {
  bytes: Uint8Array;
  length: number;
}

const put = (out: Decoded, ...bytes: number[]) => {
  for (const byte of bytes) out.bytes[out.length++] = byte;
};

/** evp_decodeblock_int: one block of base64 characters; -1 when it can't be decoded. */
function decodeBlock(f: number[], eof: number, out: Decoded): number {
  let start = 0;
  let n = f.length;
  while (n > 0 && convAscii2bin(f[start] ?? 0) === B64_WS) {
    start++;
    n--;
  }
  while (n > 3 && B64_NOT_BASE64(convAscii2bin(f[start + n - 1] ?? 0))) n--;
  if (n % 4 !== 0) return -1;
  if (n === 0) return 0;
  let ret = 0;
  const quad = (i: number) => {
    const at = (k: number) => convAscii2bin(f[start + i + k] ?? 0);
    const [a, b, c, d] = [at(0), at(1), at(2), at(3)];
    return (a | b | c | d) & 0x80 ? undefined : (a << 18) | (b << 12) | (c << 6) | d;
  };
  for (let i = 0; i < n - 4; i += 4) {
    const l = quad(i);
    if (l === undefined) return -1;
    put(out, (l >> 16) & 0xff, (l >> 8) & 0xff, l & 0xff);
    ret += 3;
  }
  const l = quad(n - 4);
  if (l === undefined) return -1;
  // the last group's padding: eof '=' characters, which decode to no byte
  if (eof < 3) put(out, (l >> 16) & 0xff);
  if (eof < 2) put(out, (l >> 8) & 0xff);
  if (eof < 1) put(out, l & 0xff);
  return ret + 3 - eof;
}

/** EVP_DecodeUpdate over the whole input, then EVP_DecodeFinal. */
function decodeBase64(input: Uint8Array): Uint8Array {
  // every 4 characters decode to at most 3 bytes
  const out: Decoded = { bytes: new Uint8Array(Math.ceil(input.length / 4) * 3), length: 0 };
  let d: number[] = [];
  let eof = 0;
  let seof = false;
  const fail = () => new PemError('bad base64 decode');
  for (const tmp of input) {
    const v = convAscii2bin(tmp);
    if (v === B64_ERROR) throw fail();
    if (tmp === 0x3d) eof++;
    else if (eof > 0 && B64_BASE64(v)) throw fail();
    if (eof > 2) throw fail();
    if (v === B64_EOF) {
      seof = true;
      break;
    }
    if (B64_BASE64(v)) d.push(tmp);
    if (d.length === 64) {
      const decoded = decodeBlock(d, eof, out);
      d = [];
      if (decoded < 0 || (decoded === 0 && eof > 0)) throw fail();
    }
  }
  if (d.length > 0) {
    if ((d.length & 3) === 0) {
      const decoded = decodeBlock(d, eof, out);
      d = [];
      if (decoded < 0 || (decoded === 0 && eof > 0)) throw fail();
    } else if (seof) {
      throw fail();
    }
  }
  // EVP_DecodeFinal: what is left is never a whole block (a whole one was decoded above), so it is refused
  if (d.length !== 0) throw fail();
  return out.bytes.subarray(0, out.length);
}

/** One PEM block as PEM_read_bio reads it. */
interface PemBlock {
  name: string;
  /** the header lines, joined as OpenSSL keeps them */
  header: Uint8Array;
  data: Uint8Array;
}

/** PEM_read_bio_ex with PEM_FLAG_EAY_COMPATIBLE: the next block in the stream. */
function pemReadBio(bp: Stream): PemBlock {
  const name = getName(bp);
  const { header, data } = getHeaderAndData(bp, name);
  const base64 = Buffer.concat(data);
  if (base64.length === 0) throw new PemError('no data');
  const decoded = decodeBase64(base64);
  // node-pki-signer2: PEM_read_bio_ex fails a block that decodes to nothing (a '-' first, where decoding stops),
  // which node-pki-signer 0.5 reads
  if (decoded.length === 0) throw new PemError('no data');
  return { name, header: Buffer.concat(header), data: decoded };
}

/** The number of characters from `at` in `text` that are in `set` (strspn) */
function span(text: string, at: number, set: string): number {
  let end = at;
  while (end < text.length && set.includes(text.charAt(end))) end++;
  return end - at;
}

/** The cipher and IV a block's header names (PEM_get_EVP_CIPHER_INFO) */
interface CipherInfo {
  name: string;
  keyLength: number;
  decrypts: boolean;
  iv: Buffer;
}

/**
 * PEM_get_EVP_CIPHER_INFO: the cipher and IV a header names, null for a block without a header, or undefined
 * where OpenSSL refuses the header. Names are looked up in the ciphers OpenSSL knows, case ignored
 * (openssl-ciphers.ts).
 */
function getCipherInfo(headerBytes: Uint8Array): CipherInfo | null | undefined {
  const header = Buffer.from(cString(headerBytes)).toString('latin1');
  if (header === '') return null;
  if (!header.startsWith('Proc-Type:')) return undefined;
  let at = 'Proc-Type:'.length;
  at += span(header, at, ' \t');
  if (header.charAt(at++) !== '4' || header.charAt(at++) !== ',') return undefined;
  at += span(header, at, ' \t');
  // OpenSSL allows spaces between ENCRYPTED and the line feed, which sanitizeLine took off the line already
  if (!header.startsWith('ENCRYPTED\n', at)) return undefined;
  at += 'ENCRYPTED\n'.length;
  // DEK-Info: the cipher's name, up to a space, a tab or a comma, then its IV in hex where it takes one
  if (!header.startsWith('DEK-Info:', at)) return undefined;
  at += 'DEK-Info:'.length;
  at += span(header, at, ' \t');
  const start = at;
  while (at < header.length && !' \t,'.includes(header.charAt(at))) at++;
  const name = header.slice(start, at).toLowerCase();
  at += span(header, at, ' \t');
  const cipher = PEM_CIPHERS.get(name);
  if (cipher === undefined) return undefined;
  const [keyLength, ivLength, decrypts] = cipher;
  if (ivLength > 0 && header.charAt(at++) !== ',') return undefined;
  if (ivLength === 0 && header.charAt(at) === ',') return undefined;
  // load_iv: exactly two hex digits a byte; what follows them isn't looked at
  const hexIv = header.slice(at, at + 2 * ivLength);
  if (!/^[0-9a-fA-F]*$/.test(hexIv) || hexIv.length !== 2 * ivLength) return undefined;
  return { name, keyLength, decrypts, iv: Buffer.from(hexIv, 'hex') };
}

/**
 * PEM_do_header with the empty pass phrase, which node-openssl-cert3 gives `openssl x509` (-passin pass:): the key is
 * EVP_BytesToKey's with MD5 and one round, salted with the IV's first 8 bytes (zeros past its end). Undefined where the
 * decryption fails: a cipher OpenSSL knows and doesn't decrypt with, or padding that doesn't check. The bytes of a block
 * sent with a real pass phrase can come back too, as garbage: nothing checks them for a stream cipher or UNPADDED_CIPHERS.
 */
function decryptWithEmptyPassPhrase(cipher: CipherInfo, data: Uint8Array): Uint8Array | undefined {
  if (!cipher.decrypts) return undefined;
  const salt = Buffer.alloc(8);
  cipher.iv.copy(salt, 0, 0, 8);
  const digests: Buffer[] = [];
  for (let last = Buffer.alloc(0), total = 0; total < cipher.keyLength; total += last.length) {
    last = createHash('md5').update(last).update(salt).digest();
    digests.push(last);
  }
  const key = Buffer.concat(digests).subarray(0, cipher.keyLength);
  const unpadded = UNPADDED_CIPHERS.get(cipher.name);
  try {
    const decipher = createDecipheriv(unpadded ?? cipher.name, key, cipher.iv.length === 0 ? null : cipher.iv);
    // the padding left on follows the certificate's DER, where nothing looks at it
    if (unpadded !== undefined) decipher.setAutoPadding(false);
    return Buffer.concat([decipher.update(data), decipher.final()]);
  } catch {
    return undefined;
  }
}

/** check_pem for the names a certificate request is read under. */
const isRequestName = (name: string) => name === 'CERTIFICATE REQUEST' || name === 'NEW CERTIFICATE REQUEST';

/**
 * PEM_read_bio_X509_REQ: the bytes of the first PEM block named CERTIFICATE REQUEST or NEW CERTIFICATE REQUEST, or
 * 'encrypted' for one whose header names a cipher OpenSSL would ask for a pass phrase for. Blocks of other types before
 * it are skipped, but one that can't be read ends the search. Throws a PemError where OpenSSL's PEM read fails, which
 * it does without asking for a pass phrase on a block with any other header.
 */
function requestBlock(bp: Stream): Uint8Array | 'encrypted' {
  let block: PemBlock;
  do block = pemReadBio(bp);
  while (!isRequestName(block.name));
  const cipher = getCipherInfo(block.header);
  if (cipher === undefined) throw new PemError('the PEM block has a header');
  return cipher === null ? block.data : 'encrypted';
}

/**
 * The bytes of the CSR block in `input`, for certificate.sign, which takes a CSR as PEM only: undefined where there is
 * none OpenSSL reads without a pass phrase. Whether the bytes are a CSR isn't looked at.
 */
export function requestBytes(input: Uint8Array): Uint8Array | undefined {
  try {
    const block = requestBlock(new Stream(input, 'fgets'));
    return block === 'encrypted' ? undefined : block;
  } catch (error) {
    if (error instanceof PemError) return undefined;
    throw error;
  }
}

/**
 * The CSR `openssl req` reads from `input`, given to it on standard input (load_csr_autofmt): the first CSR block
 * (requestBlock), decoded by `decode`. When the PEM read fails, the DER read that follows gets what is left of standard
 * input, except after an encrypted block, which is refused. `decode` throws when the bytes are not a CSR. Throws why
 * the PEM read failed.
 */
export function readRequest<T>(input: Uint8Array, decode: (der: Uint8Array) => T): T {
  const bp = new Stream(input, 'fgets');
  try {
    const block = requestBlock(bp);
    if (block !== 'encrypted') return decode(block);
  } catch (pemFailure) {
    // load_csr(FORMAT_ASN1) opens standard input again, where the PEM read stopped
    const der = input.subarray(bp.pos);
    const value = readStreamValue(der, 0);
    if (value.end === undefined) throw pemFailure;
    try {
      return decode(der.subarray(0, value.end));
    } catch {
      throw pemFailure;
    }
  }
  // openssl req would ask for a pass phrase, which node-openssl-cert3 can't give it: it refuses the input before
  // running OpenSSL, and so does this reader
  throw new PemError('the CSR block is encrypted, and openssl req would ask for a pass phrase');
}

// decode_pem2der.c: the length of 'Proc-Type:' in bytes. A longer header, line feeds counted, is read as encryption,
// whatever it says; any other ('A: b') is ignored
const MAX_IGNORED_HEADER = 10;

// pem2der's names, with what OSSL_STORE makes of them: a certificate, or an object of another type
const CERTIFICATE_NAMES = new Set(['CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE']);
const OTHER_OBJECT_NAMES = new Set([
  'ENCRYPTED PRIVATE KEY',
  'PRIVATE KEY',
  'PUBLIC KEY',
  'DH PARAMETERS',
  'X9.42 DH PARAMETERS',
  'DSA PRIVATE KEY',
  'DSA PUBLIC KEY',
  'DSA PARAMETERS',
  'EC PRIVATE KEY',
  'EC PARAMETERS',
  'SM2 PRIVATE KEY',
  'SM2 PARAMETERS',
  'RSA PRIVATE KEY',
  'RSA PUBLIC KEY',
  'X509 CRL',
]);

// msblob2obj and pvk2obj read a header of this size whatever the input
const BLOB_HEADER_SIZE = 24;
// include/crypto/pem.h
const MS_PUBLICKEYBLOB = 0x6;
const MS_PRIVATEKEYBLOB = 0x7;
const PUBLIC_MAGICS = [0x31415352, 0x31535344]; // RSA1, DSS1
const PRIVATE_MAGICS = [0x32415352, 0x32535344]; // RSA2, DSS2
const MS_PVKMAGIC = 0xb0b5f11e;
const MS_KEYTYPES = [0x1, 0x2]; // KEYX, SIGN
const PVK_MAX_KEYLEN = 102400;
const PVK_MAX_SALTLEN = 10240;

/**
 * Whether msblob2obj or pvk2obj reads a key header at the start of `bytes` (crypto/pem/pvkfmt.c ossl_do_blob_header,
 * ossl_do_PVK_header). OpenSSL then reads on for the length the header gives, which the native reader doesn't follow:
 * it refuses such input (ADR 0007).
 */
function isKeyBlobHeader(bytes: Uint8Array): boolean {
  const data = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length);
  if (data.length >= 16 && data[1] === 0x2) {
    const magic = data.readUInt32LE(8);
    if (data[0] === MS_PUBLICKEYBLOB && PUBLIC_MAGICS.includes(magic)) return true;
    if (data[0] === MS_PRIVATEKEYBLOB && PRIVATE_MAGICS.includes(magic)) return true;
  }
  if (data.length < 24 || data.readUInt32LE(0) !== MS_PVKMAGIC) return false;
  const [keyType, encrypted, saltLength, keyLength] = [8, 12, 16, 20].map((at) => data.readUInt32LE(at));
  return (
    MS_KEYTYPES.includes(keyType ?? 0) &&
    (keyLength ?? 0) <= PVK_MAX_KEYLEN &&
    (saltLength ?? 0) <= PVK_MAX_SALTLEN &&
    !(encrypted && saltLength === 0)
  );
}

/** One OSSL_STORE_load at `loc`: the certificate it decodes, if any, and how far its decoders read. */
function storeLoad<T>(
  input: Uint8Array,
  loc: number,
  decode: (der: Uint8Array) => T,
): { value?: T; error?: Error; reach: number; encrypted?: boolean } {
  // pem2der runs first; when it finds a block, the load ends with it
  const bp = new Stream(input, 'readbuffer', loc);
  let block: PemBlock | undefined;
  try {
    block = pemReadBio(bp);
  } catch {
    block = undefined;
  }
  // pem2der reads a header of more than 10 bytes as encryption, whatever the block's name, and node-openssl-cert3
  // runs openssl x509 with the empty pass phrase (-passin pass:), what a terminal user pressing Enter gives. A header
  // it refuses, or a block it can't decrypt, fails pem2der, which ends the load: the next object starts after the block
  let data = block?.data;
  let decrypted = false;
  if (block && cString(block.header).length > MAX_IGNORED_HEADER) {
    const cipher = getCipherInfo(block.header);
    if (cipher === undefined) return { reach: bp.reach };
    if (cipher !== null) {
      // a key or another object OpenSSL knows is no certificate whether it decrypts or not, so it isn't decrypted
      if (OTHER_OBJECT_NAMES.has(block.name)) return { reach: bp.reach, encrypted: true };
      data = decryptWithEmptyPassPhrase(cipher, block.data);
      if (data === undefined) return { reach: bp.reach, encrypted: CERTIFICATE_NAMES.has(block.name) };
      decrypted = true;
    }
  }
  if (block && data && (CERTIFICATE_NAMES.has(block.name) || OTHER_OBJECT_NAMES.has(block.name))) {
    if (!CERTIFICATE_NAMES.has(block.name)) return { reach: bp.reach };
    try {
      return { value: decode(data), reach: bp.reach };
    } catch (error) {
      // a stream cipher, or padding that happens to check, gives bytes from a wrong key without failing: a decrypted
      // block that isn't a certificate is one encrypted with a pass phrase
      return decrypted ? { reach: bp.reach, encrypted: true } : { error: error as Error, reach: bp.reach };
    }
  }
  // no block it knows: the DER decoders try from the same place
  if (isKeyBlobHeader(input.subarray(loc))) {
    throw new PemError('the input has bytes OpenSSL reads as a Microsoft key blob or PVK header', {
      otherContent: true,
    });
  }
  const value = readStreamValue(input, loc);
  const reach = Math.max(bp.reach, value.reach, Math.min(input.length, loc + BLOB_HEADER_SIZE));
  if (value.end === undefined) return { reach };
  try {
    return { value: decode(input.subarray(loc, value.end)), reach };
  } catch (error) {
    // node-pki-signer2: why a DER certificate (a SEQUENCE) couldn't be decoded says more than that none was found
    return input[loc] === 0x30 ? { error: error as Error, reach } : { reach };
  }
}

/**
 * The certificate `openssl x509` reads from `input`, given to it on standard input (load_cert_pass through
 * OSSL_STORE): each object in turn, PEM or DER, until one is a certificate `decode` reads. PEM blocks of other types,
 * and ones that can't be read, are skipped. Each object starts where the decoders that tried the one before it
 * stopped reading. `decode` throws when the bytes are not a certificate. Throws why the first certificate block
 * couldn't be decoded, else a PemError.
 */
export function readCertificate<T>(input: Uint8Array, decode: (der: Uint8Array) => T): T {
  let firstError: Error | undefined;
  let encrypted = false;
  for (let loc = 0; loc < input.length;) {
    const load = storeLoad(input, loc, decode);
    if (load.value !== undefined) return load.value;
    firstError ??= load.error;
    encrypted ||= load.encrypted === true;
    if (load.reach <= loc) break;
    loc = load.reach;
  }
  // an encrypted block, and no certificate after it: one the caller meant to send encrypted, which this reader can't
  // decrypt (ADR 0005 decision 3)
  if (encrypted && firstError === undefined) {
    throw new PemError('a PEM block is encrypted, and no certificate follows it', {
      otherContent: true,
    });
  }
  // why the first certificate block couldn't be read says more than that none was found
  throw firstError ?? new PemError('no certificate found', { noObject: true });
}

/**
 * The CA certificate `openssl req -x509 -CA` reads from a file that holds `input` (load_cert_pass through OSSL_STORE,
 * which opens the file itself): its first PEM block, decoded by `decode`. OpenSSL goes on to later objects where that
 * block isn't a certificate, and decrypts one with the CA key's pass phrase, but node-openssl-cert3 refuses such input
 * before it runs OpenSSL (its readPemFile), and so does this reader. Throws why the block can't be read, or what
 * `decode` throws.
 */
export function readCaCertificateFile<T>(input: Uint8Array, decode: (der: Uint8Array) => T): T {
  const { name, header, data } = pemReadBio(new Stream(input, 'fgets'));
  // certificate.sign lets no other label through but one onePem doesn't take for a block: with a dash or a CR, or empty
  if (name !== 'CERTIFICATE') throw new PemError('the first PEM block is no CERTIFICATE', { noObject: true });
  if (header.length > MAX_IGNORED_HEADER) {
    throw new PemError('the PEM block has a header, which OpenSSL reads as encryption');
  }
  return decode(data);
}
