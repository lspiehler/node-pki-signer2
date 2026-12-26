// What the reader's tests share: the openssl binary as node-openssl-cert2 and cert3 run it (the input on standard
// input, an empty config), PEM framing, and certificates and CSRs built byte by byte, so a test can hold any field to
// any encoding OpenSSL reads.
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, generateKeyPair, getCipherInfo, type KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { berChildren } from '../../src/parse/ber.ts';
import { element, integerContent, oidContent } from '../../src/parse/der.ts';
import { readCertificate, readRequest } from '../../src/parse/pem.ts';
import { certificateHeldEncoding, csrHeldEncoding } from '../../src/parse/read.ts';

export interface OpenSSLRun {
  code: number | null;
  stdout: Buffer;
  stderr: string;
}

let env: NodeJS.ProcessEnv | undefined;

/** An environment whose OPENSSL_CONF is an empty file, made once per test process */
async function emptyConfig(): Promise<NodeJS.ProcessEnv> {
  if (env === undefined) {
    const dir = await mkdtemp(join(tmpdir(), 'signer2-reader-'));
    const config = join(dir, 'openssl.cnf');
    await writeFile(config, '');
    process.once('exit', () => void rm(dir, { recursive: true, force: true }));
    env = { ...process.env, OPENSSL_CONF: config };
  }
  return env;
}

/**
 * openssl with `input` on standard input, whatever its exit code. It runs in its own session, without a terminal to
 * ask a PEM pass phrase on. `variables` are added to its environment, for a pass phrase it reads there.
 */
export async function opensslRun(
  args: string[],
  input: string | Uint8Array,
  variables: Record<string, string> = {},
): Promise<OpenSSLRun> {
  const environment = { ...(await emptyConfig()), ...variables };
  return new Promise((resolve, reject) => {
    const child = spawn('openssl', args, { env: environment, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr).toString() });
    });
    // openssl stops reading after the object it wants
    child.stdin.on('error', () => undefined);
    child.stdin.end(input);
  });
}

/** openssl's text output with LF line ends (Windows builds write CRLF), failing with its standard error */
export async function openssl(
  args: string[],
  input: string | Uint8Array = '',
  variables: Record<string, string> = {},
): Promise<string> {
  const run = await opensslRun(args, input, variables);
  if (run.code !== 0) throw new Error(`openssl ${args.join(' ')} failed: ${run.stderr}`);
  return run.stdout.toString().replace(/\r\n/g, '\n');
}

/**
 * Whether the openssl binary keeps bytes from 0x80 at a line's end, which sanitize_line takes off where `char` is
 * signed and the readers take off everywhere: `char` is unsigned on Linux for arm64, POWER and s390x (Apple's arm64 is
 * signed). A test that asks the binary leaves such line ends out there, as node-openssl-cert3's pem.test.ts does.
 */
export const UNSIGNED_CHAR = process.platform !== 'darwin' && ['arm64', 'ppc64', 's390x'].includes(process.arch);

let version: Promise<number[]> | undefined;

/** The openssl binary's version, as [major, minor, patch] */
export function opensslVersion(): Promise<number[]> {
  version ??= openssl(['version']).then((text) =>
    (/OpenSSL (\d+)\.(\d+)\.(\d+)/.exec(text) ?? []).slice(1).map(Number),
  );
  return version;
}

/**
 * Whether openssl refuses a long-form zero length at the end of its container, as 3.5.5 does and 3.5.9 doesn't
 * (ADR 0005). The patch releases between weren't tried, so they are taken to refuse it.
 */
export async function refusesZeroLongForm(): Promise<boolean> {
  const [major = 0, minor = 0, patch = 0] = await opensslVersion();
  return major * 1e6 + minor * 1e3 + patch < 3_005_009;
}

/** `der`, a value with a definite length, with an outer header of 8 octets: a length of 6 octets, leading zeros in it */
export function withEightOctetHeader(der: Uint8Array): Buffer {
  const { size = 0, length = 0 } = header(der, 0) ?? {};
  const long = Buffer.alloc(8, 0);
  long[0] = der[0] ?? 0;
  long[1] = 0x86;
  long.writeUIntBE(length, 2, 6);
  return Buffer.concat([long, der.subarray(size)]);
}

let eightOctetHeaderRefused: Promise<boolean> | undefined;

/**
 * Whether openssl refuses a certificate in DER whose outer header is 8 octets, which asn1_d2i_read_bio takes for one
 * longer than it read. Asked of the binary, since its version doesn't tell: 3.5.5 and the Windows job's 3.5.9 refuse
 * it, Alpine's 3.5.9-r1 and 3.5.10 read it
 */
export function refusesEightOctetHeader(): Promise<boolean> {
  eightOctetHeaderRefused ??= opensslRead('certificate', withEightOctetHeader(certificateDer())).then(
    (read) => read === undefined,
  );
  return eightOctetHeaderRefused;
}

/**
 * The certificate or CSR the reader reads in `input`, its bytes as they were sent, and whether they are DER in the
 * input rather than a PEM block's; undefined where it reads none
 */
function objectRead(
  kind: 'certificate' | 'csr',
  input: string | Uint8Array,
): { bytes: Uint8Array; inDer: boolean } | undefined {
  // a copy with a buffer of its own: only what is cut from it shares that buffer
  const sent = new Uint8Array(Buffer.from(input));
  const ifRead = (bytes: Uint8Array) => {
    if (kind === 'csr') csrHeldEncoding(derToPem(bytes, 'CERTIFICATE REQUEST'));
    else certificateHeldEncoding(derToPem(bytes, 'CERTIFICATE'));
    return bytes;
  };
  try {
    const bytes = kind === 'csr' ? readRequest(sent, ifRead) : readCertificate(sent, ifRead);
    return { bytes, inDer: bytes.buffer === sent.buffer };
  } catch {
    return undefined;
  }
}

/** Whether the certificate or CSR the reader reads in `input` is in DER, with an outer header of 8 octets */
export function eightOctetHeader(kind: 'certificate' | 'csr', input: string | Uint8Array): boolean {
  const object = objectRead(kind, input);
  return object !== undefined && object.inDer && header(object.bytes, 0)?.size === 8;
}

/**
 * Whether OpenSSL 3.5.5 refuses the certificate or CSR in `input` for what 3.5.9 reads (ADR 0005): an element whose
 * long-form length is zero and ends the bytes OpenSSL reads it from, where its templates read it (zeroLongFormAtEnd),
 * in the object the reader reads
 */
export function refusedForZeroLongForm(kind: 'certificate' | 'csr', input: string | Uint8Array): boolean {
  const object = objectRead(kind, input);
  return object !== undefined && zeroLongFormAtEnd(object.bytes, 0, object.bytes.length);
}

/** The identifier and length at `at`: their size, the content's length (undefined for an indefinite one), and
 * whether the length is long-form with only zero octets */
function header(bytes: Uint8Array, at: number): { size: number; length?: number; zeroLongForm: boolean } | undefined {
  let p = at + 1;
  if (((bytes[at] ?? 0) & 0x1f) === 0x1f) while ((bytes[p++] ?? 0) & 0x80);
  const first = bytes[p++];
  if (first === undefined) return undefined;
  if (first === 0x80) return { size: p - at, zeroLongForm: false };
  const count = first > 0x80 ? first & 0x7f : 0;
  const octets = bytes.subarray(p, p + count);
  const length = first < 0x80 ? first : octets.reduce((total, octet) => total * 256 + octet, 0);
  return { size: p + count - at, length, zeroLongForm: count > 0 && length === 0 };
}

/**
 * Whether an element from `start` to `end` (the content of a definite container), or one inside them, has a long-form
 * zero length and ends its container: OpenSSL 3.5.5 wants a byte after the length octets, so it refuses it there.
 * Inside an indefinite container the end-of-contents octets follow, so it reads it. Only what OpenSSL's templates
 * read is looked into: a SEQUENCE, a SET or a non-universal value at an ANY (after an OBJECT IDENTIFIER, or in the SET
 * of values that follows one) is kept as sent, and a primitive value (an extension's OCTET STRING) isn't decoded.
 */
export function zeroLongFormAtEnd(
  bytes: Uint8Array,
  start: number,
  end: number,
  atAny = false,
  bounded = true,
): boolean {
  let afterOid = false;
  for (let at = start; at < end;) {
    const found = header(bytes, at);
    if (found === undefined) return false;
    const identifier = bytes[at] ?? 0;
    const contentStart = at + found.size;
    let next: number;
    try {
      next =
        found.length === undefined
          ? (berChildren(bytes, at).at(-1)?.end ?? contentStart) + 2
          : contentStart + found.length;
    } catch {
      return false;
    }
    if (next > end) return false;
    if (bounded && found.zeroLongForm && next === end) return true;
    const constructed = (identifier & 0x20) !== 0;
    const universal = (identifier & 0xc0) === 0;
    const number = identifier & 0x1f;
    const any = atAny || afterOid;
    // an ANY's SET after an OBJECT IDENTIFIER is a CSR attribute's SET OF values, each at an ANY
    const valuesSet = any && !atAny && universal && number === 17;
    const keptAsSent = any && !valuesSet && (!universal || number === 16 || number === 17);
    // inside an indefinite container, the end-of-contents octets come after the last element
    const contentEnd = found.length === undefined ? next - 2 : next;
    const definite = found.length !== undefined;
    if (constructed && !keptAsSent && zeroLongFormAtEnd(bytes, contentStart, contentEnd, valuesSet, definite)) {
      return true;
    }
    afterOid = identifier === 0x06 && !atAny;
    at = next;
  }
  return false;
}

let ciphers: Promise<ReadonlySet<string>> | undefined;

/**
 * The names the openssl binary lists ciphers by, lower case, and the object identifiers of those names. A build or CPU
 * can lack some of the reader's table (openssl-ciphers.ts): AES-CBC-HMAC off x86-64, SEED on Alpine. IDEA and RC5, which
 * the build the table comes from leaves out, aren't given (ADR 0005)
 */
export function hostCiphers(): Promise<ReadonlySet<string>> {
  ciphers ??= Promise.all([openssl(['list', '-cipher-algorithms']), openssl(['list', '-objects'])]).then(
    ([listing, objects]) => {
      const names = new Set(
        [...listing.matchAll(/[^\s{},]+/g)]
          .map(([name]) => name.toLowerCase())
          .filter((name) => !/^(idea|rc5)/.test(name)),
      );
      for (const [, name = '', oid = ''] of objects.matchAll(/^(\S+) = (?:.+, )?([\d.]+)$/gm)) {
        if (names.has(name.toLowerCase())) names.add(oid);
      }
      return names;
    },
  );
  return ciphers;
}

/** What `openssl x509|req -outform DER` writes for `input`, or undefined when it refuses it */
export async function opensslRead(
  kind: 'certificate' | 'csr',
  input: string | Uint8Array,
): Promise<Buffer | undefined> {
  // x509 as node-openssl-cert3 runs it: an empty pass phrase for any encrypted block, which is then skipped
  const args = kind === 'csr' ? ['req'] : ['x509', '-passin', 'pass:'];
  const run = await opensslRun([...args, '-outform', 'DER'], input);
  return run.code === 0 ? run.stdout : undefined;
}

export function derToPem(der: Uint8Array, label: string): string {
  const lines =
    Buffer.from(der)
      .toString('base64')
      .match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * `bytes` in a PEM block encrypted as PEM_write_bio encrypts one, with `pass`: Proc-Type and DEK-Info headers, the key
 * from EVP_BytesToKey with MD5 and one round, salted with the IV's first 8 bytes. `dekInfo` writes another DEK-Info
 * value over the one the cipher and IV give. With `padded` false the bytes are encrypted as they are, without padding.
 */
export function encryptedPem(
  bytes: Uint8Array,
  label: string,
  pass: string,
  { cipher = 'AES-128-CBC', iv = '00112233445566778899AABBCCDDEEFF', dekInfo = '', padded = true } = {},
): string {
  const info = getCipherInfo(cipher);
  if (info === undefined) throw new Error(`Node has no cipher ${cipher}`);
  const ivBytes = Buffer.from(iv, 'hex');
  const salt = Buffer.concat([ivBytes, Buffer.alloc(8)]).subarray(0, 8);
  const digests: Buffer[] = [];
  for (let last = Buffer.alloc(0), total = 0; total < info.keyLength; total += last.length) {
    last = createHash('md5').update(last).update(pass).update(salt).digest();
    digests.push(last);
  }
  const key = Buffer.concat(digests).subarray(0, info.keyLength);
  const encrypt = createCipheriv(cipher, key, ivBytes.length === 0 ? null : ivBytes);
  if (!padded) encrypt.setAutoPadding(false);
  const body = Buffer.concat([encrypt.update(bytes), encrypt.final()]).toString('base64');
  const header = `Proc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo || (iv ? `${cipher},${iv}` : cipher)}\n\n`;
  return `-----BEGIN ${label}-----\n${header}${(body.match(/.{1,64}/g) ?? []).join('\n')}\n-----END ${label}-----\n`;
}

export const pemToDer = (pem: string): Uint8Array =>
  new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64'));

export const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
export const fromHex = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'hex'));

// --- building certificates and CSRs ---

export { element };
export const sequence = (...parts: Uint8Array[]): Uint8Array => element(0x30, ...parts);
export const set = (...parts: Uint8Array[]): Uint8Array => element(0x31, ...parts);
export const oid = (dotted: string): Uint8Array => element(0x06, oidContent(dotted));
export const integer = (value: number): Uint8Array => element(0x02, integerContent(value));
export const utf8 = (text: string): Uint8Array => element(0x0c, Buffer.from(text, 'utf8'));
export const ia5 = (text: string): Uint8Array => element(0x16, Buffer.from(text, 'latin1'));
export const octets = (bytes: Uint8Array): Uint8Array => element(0x04, bytes);
export const TRUE = fromHex('0101ff');

/** A Name of RDNs, each a list of [type identifier, value TLV] */
export const name = (...rdns: [string, Uint8Array][][]): Uint8Array =>
  sequence(...rdns.map((rdn) => set(...rdn.map(([type, value]) => sequence(oid(type), value)))));

export const commonName = (text: string): Uint8Array => name([['2.5.4.3', utf8(text)]]);

/** An Extension: its identifier, the extnValue's content, and its critical BOOLEAN as an element when there is one */
export const extension = (identifier: string, value: Uint8Array, critical?: Uint8Array): Uint8Array =>
  sequence(oid(identifier), ...(critical === undefined ? [] : [critical]), octets(value));

const ECDSA_SHA256 = sequence(oid('1.2.840.10045.4.3.2'));

export const generate = promisify(generateKeyPair) as (
  type: string,
  options: Record<string, unknown>,
) => Promise<{ privateKey: KeyObject; publicKey: KeyObject }>;

export const spkiOf = (key: KeyObject): Uint8Array => new Uint8Array(key.export({ type: 'spki', format: 'der' }));

/** A P-256 SubjectPublicKeyInfo, the same for the whole test process */
export const SPKI = spkiOf((await generate('ec', { namedCurve: 'prime256v1' })).publicKey);

export interface CertificateParts {
  /** the [0] version element, or null for none (version 1) */
  version?: Uint8Array | null;
  serial?: Uint8Array;
  signature?: Uint8Array;
  issuer?: Uint8Array;
  notBefore?: Uint8Array;
  notAfter?: Uint8Array;
  subject?: Uint8Array;
  spki?: Uint8Array;
  /** the unique identifiers, as whole elements */
  uniqueIds?: Uint8Array[];
  /** each Extension element, or undefined for no [3] at all */
  extensions?: Uint8Array[];
}

/** A certificate with these parts, the rest a fixed self-issued P-256 certificate; its signature is 64 zero bytes */
export function certificateDer(parts: CertificateParts = {}): Uint8Array {
  const version = parts.version === undefined ? element(0xa0, integer(2)) : parts.version;
  const tbs = sequence(
    ...(version === null ? [] : [version]),
    parts.serial ?? integer(1),
    parts.signature ?? ECDSA_SHA256,
    parts.issuer ?? commonName('reader test CA'),
    sequence(
      parts.notBefore ?? element(0x17, Buffer.from('261224000000Z')),
      parts.notAfter ?? element(0x17, Buffer.from('361224000000Z')),
    ),
    parts.subject ?? commonName('reader test'),
    parts.spki ?? SPKI,
    ...(parts.uniqueIds ?? []),
    ...(parts.extensions === undefined ? [] : [element(0xa3, sequence(...parts.extensions))]),
  );
  return sequence(tbs, ECDSA_SHA256, element(0x03, new Uint8Array(65)));
}

export interface CsrParts {
  version?: Uint8Array;
  subject?: Uint8Array;
  spki?: Uint8Array;
  /** each Attribute element; undefined for no [0] at all */
  attributes?: Uint8Array[];
  /** the signature algorithm outside the signed part */
  signature?: Uint8Array;
}

/** An Attribute: its identifier and its values, each a whole element */
export const attribute = (identifier: string, ...values: Uint8Array[]): Uint8Array =>
  sequence(oid(identifier), set(...values));

/** A CSR with these parts; its signature is 64 zero bytes */
export function csrDer(parts: CsrParts = {}): Uint8Array {
  const info = sequence(
    parts.version ?? integer(0),
    parts.subject ?? commonName('reader test'),
    parts.spki ?? SPKI,
    ...(parts.attributes === undefined ? [] : [element(0xa0, ...parts.attributes)]),
  );
  return sequence(info, parts.signature ?? ECDSA_SHA256, element(0x03, new Uint8Array(65)));
}

/** The extensions of a CSR attribute, as PKCS #9's or Microsoft's extension request holds them */
export const extensionRequest = (identifier: string, ...extensions: Uint8Array[]): Uint8Array =>
  attribute(identifier, sequence(...extensions));
